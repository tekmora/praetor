package adopt

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/cavemansource"
	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// The modules checkpoint.py and common.py import. Each script stays below the 500 lines of code
// an adopter's Codacy allows per file, which the adopter cannot change in a file Praetor writes
// (TestRenderedPythonScriptsFitTheCeiling).
const (
	checkpointCommonTools   = ".config/lefthook/scripts/common_tools.py"
	checkpointCommonProcess = ".config/lefthook/scripts/common_process.py"
	checkpointCommonGitenv  = ".config/lefthook/scripts/common_gitenv.py"
	checkpointCommonSession = ".config/lefthook/scripts/common_session.py"
	checkpointBase          = ".config/lefthook/scripts/checkpoint_base.py"
	checkpointPolicyModule  = ".config/lefthook/scripts/checkpoint_policy.py"
	checkpointTree          = ".config/lefthook/scripts/checkpoint_tree.py"
	checkpointLanded        = ".config/lefthook/scripts/checkpoint_landed.py"
	checkpointPublication   = ".config/lefthook/scripts/checkpoint_publication.py"
)

// checkpointBundle lists the files adoption copies from the verified source root, in the order it
// installs them: each file after the modules it imports, so an interrupted run leaves no script
// that names a missing module.
var checkpointBundle = []string{
	checkpointCommonTools, checkpointCommonProcess, checkpointCommonGitenv, checkpointCommonSession,
	checkpointCommon,
	checkpointBase, checkpointPolicyModule, checkpointTree, checkpointLanded, checkpointPublication,
	checkpointScript,
	checkpointLauncher,
}

// vendoredScripts names the bundle's Python files a repository lacks and those that differ from
// their verified source, and holds the text of every one it has by its path.
type vendoredScripts struct {
	missing, other []string
	texts          map[string][]byte
}

// vendoredScriptsOf observes every Python file of the bundle, the evaluator and its helper first,
// so a file that cannot be read is reported under the name an operator knows.
func vendoredScriptsOf(ctx context.Context, s *adoptSession, sources []checkpointSource) (vendoredScripts, error) {
	names := []string{checkpointScript, checkpointCommon}
	for _, name := range checkpointBundle {
		if isBundleScript(name) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	found := vendoredScripts{texts: map[string][]byte{}}
	for _, name := range names {
		state, text, err := bundleFileStateOf(ctx, s, sources, name)
		if err != nil {
			return vendoredScripts{}, err
		}
		switch state {
		case bundleFileMissing:
			found.missing = append(found.missing, name)
		case bundleFileCurrent:
			found.texts[name] = text
		case bundleFileOther:
			found.other = append(found.other, name)
			found.texts[name] = text
		}
	}
	return found, nil
}

// isBundleScript reports whether the bundle file at rel is a Python file. The launcher is not:
// it imports nothing, so it never mixes versions with the others.
func isBundleScript(rel string) bool {
	return path.Ext(rel) == ".py"
}

// vendoredHelperFits decides which bundle files a vendored repository still needs. Only filling a
// gap can introduce a version mismatch, so the plan depends on the Python files that differ:
//
//   - none differs: every gap is filled.
//   - one differs while checkpoint.py or common.py is missing: refused.
//   - one differs and the evaluator, edited or not, reaches a missing module by its imports:
//     refused, because it cannot run without that module, and installed now the module would come
//     from another version than the file that differs.
//   - one differs otherwise, an older pair without modules or a complete set: the Python files
//     stay as they are and none is added. One script often changes alone.
func vendoredHelperFits(ctx context.Context, s *adoptSession, sources []checkpointSource) ([]checkpointSource, error) {
	found, err := vendoredScriptsOf(ctx, s, sources)
	if err != nil {
		return nil, err
	}
	if len(found.other) == 0 {
		return sources, nil
	}
	if missing := neededMissingScript(found); missing != "" {
		return nil, fmt.Errorf("%s is missing, and the kept %s differs from the verified source: "+
			"restore the checkpoint scripts and their modules from the same reviewed checkout, then adopt again", missing, found.other[0])
	}
	s.report.addWarning("Kept the checkpoint scripts together. These differ from the verified source: %s.",
		strings.Join(found.other, ", "))
	return slices.DeleteFunc(slices.Clone(sources), func(source checkpointSource) bool {
		return isBundleScript(source.path)
	}), nil
}

// neededMissingScript returns the first missing Python file the repository's evaluator cannot run
// without: checkpoint.py or common.py, or a module that these two import, directly or through
// another module. It returns "" when there is none. A file that neither of them reaches, such as
// one left behind by a rollback, asks for nothing.
func neededMissingScript(found vendoredScripts) string {
	needed := []string{checkpointScript, checkpointCommon}
	for at := 0; at < len(needed) && at < len(checkpointBundle); at++ {
		if slices.Contains(found.missing, needed[at]) {
			return needed[at]
		}
		imported := importedModules(found.texts[needed[at]])
		for _, name := range checkpointBundle {
			if isBundleScript(name) && !slices.Contains(needed, name) && slices.Contains(imported, moduleName(name)) {
				needed = append(needed, name)
			}
		}
	}
	return ""
}

// moduleName returns the name a Python file imports the bundle file at rel by.
func moduleName(rel string) string {
	return strings.TrimSuffix(path.Base(rel), path.Ext(rel))
}

// pythonImport matches one import statement: the module after "from", or the list after "import".
// A statement starts a line, or follows a colon or a semicolon.
var pythonImport = regexp.MustCompile(`(?m)(?:^|[;:])[ \t]*(?:from[ \t]+(\w+)|import[ \t]+([^;\n]+))`)

// importedModules returns the top-level name of every module the Python text imports, at any
// indentation. Text in strings and comments is no import. In a text whose string has no end,
// which Python cannot run either, strings and comments count too.
func importedModules(text []byte) []string {
	code, err := cavemansource.PythonCode(string(text))
	if err != nil {
		code = string(text)
	}
	code = strings.NewReplacer("\r\n", "\n", "\\\r\n", " ", "\\\n", " ").Replace(code)
	var modules []string
	for _, statement := range pythonImport.FindAllStringSubmatch(code, -1) {
		if statement[1] != "" {
			modules = append(modules, statement[1])
			continue
		}
		for _, entry := range strings.Split(statement[2], ",") {
			if words := strings.Fields(entry); len(words) > 0 {
				name, _, _ := strings.Cut(words[0], ".")
				modules = append(modules, name)
			}
		}
	}
	return modules
}

// checkpointFilesPresent reports whether the repository holds every file its checkpoint jobs run:
// the launcher, the policy, checkpoint.py, common.py and each module these two reach by their
// imports. A pair from before the split imports none, so it counts as whole without them. A bundle
// file that is no regular file counts as absent. One that cannot be read fails the check.
func checkpointFilesPresent(ctx context.Context, root string) bool {
	found := vendoredScripts{texts: map[string][]byte{}}
	for _, name := range append(slices.Clone(checkpointBundle), checkpointPolicy) {
		full := filepath.Join(root, filepath.FromSlash(name))
		info, err := os.Lstat(full)
		absent := errors.Is(err, fs.ErrNotExist) || (err == nil && !info.Mode().IsRegular())
		if absent && isBundleScript(name) {
			found.missing = append(found.missing, name)
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			return false
		}
		if !isBundleScript(name) {
			continue
		}
		text, exists, err := contextopt.ObserveSnapshot(ctx, full)
		if err != nil || !exists {
			return false
		}
		found.texts[name] = text
	}
	return neededMissingScript(found) == ""
}

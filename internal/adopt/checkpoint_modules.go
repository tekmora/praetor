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
// their verified source, and holds the text of every one it has.
type vendoredScripts struct {
	missing, other []string
	texts          [][]byte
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
	var found vendoredScripts
	for _, name := range names {
		state, text, err := bundleFileStateOf(ctx, s, sources, name)
		if err != nil {
			return vendoredScripts{}, err
		}
		switch state {
		case bundleFileMissing:
			found.missing = append(found.missing, name)
		case bundleFileCurrent:
			found.texts = append(found.texts, text)
		case bundleFileOther:
			found.other = append(found.other, name)
			found.texts = append(found.texts, text)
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
//   - one differs and a file of the repository, edited or not, imports a missing module: refused,
//     because the evaluator cannot run without that module, and installed now it would come from
//     another version than the file that differs.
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
// without: checkpoint.py or common.py, or a module one of its files imports. It returns "" when
// there is none.
func neededMissingScript(found vendoredScripts) string {
	for _, missing := range found.missing {
		if missing == checkpointScript || missing == checkpointCommon {
			return missing
		}
		for _, text := range found.texts {
			if importsBundleModule(text, missing) {
				return missing
			}
		}
	}
	return ""
}

// importsBundleModule reports whether the Python text imports the bundle module at rel by a line
// that starts with that import. The bundle's files import at the top level; an edited file may
// import inside a function or a condition, so an indented line counts too.
func importsBundleModule(text []byte, rel string) bool {
	module := strings.TrimSuffix(path.Base(rel), path.Ext(rel))
	return regexp.MustCompile(`(?m)^[ \t]*(?:from|import)[ \t]+` + regexp.QuoteMeta(module) + `\b`).Match(text)
}

// checkpointFilesPresent reports whether the repository holds every file its checkpoint jobs run:
// the launcher, the policy, checkpoint.py, common.py and each module one of its Python files
// imports. A pair from before the split imports none, so it counts as whole without them. A bundle
// file that is no regular file counts as absent. One that cannot be read fails the check.
func checkpointFilesPresent(ctx context.Context, root string) bool {
	var found vendoredScripts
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
		found.texts = append(found.texts, text)
	}
	return neededMissingScript(found) == ""
}

package adopt

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// checkpointModulePaths returns the bundle's Python files beside checkpoint.py and common.py, in
// install order.
func checkpointModulePaths() []string {
	return slices.DeleteFunc(slices.Clone(checkpointBundle), func(rel string) bool {
		return !isBundleScript(rel) || rel == checkpointScript || rel == checkpointCommon
	})
}

// Boundary: every loop over the bundle stops at maxCheckpointSources, so a longer bundle would
// lose its last files without a word.
func TestCheckpointBundle_FitsItsBound(t *testing.T) {
	if len(checkpointBundle) > maxCheckpointSources {
		t.Fatalf("the bundle holds %d files, the loops over it stop at %d", len(checkpointBundle), maxCheckpointSources)
	}
	if modules := checkpointModulePaths(); len(modules) != len(checkpointBundle)-3 {
		t.Fatalf("modules = %q", modules)
	}
}

// Positive: the bundle holds every sibling its files import, each before the file that imports
// it, so an interrupted installation leaves no script that names a missing module.
func TestCheckpointBundle_HoldsEveryImportInOrder(t *testing.T) {
	siblings, err := filepath.Glob(filepath.Join("..", "..", ".config", "lefthook", "scripts", "*.py"))
	if err != nil || len(siblings) < len(checkpointModulePaths()) {
		t.Fatalf("siblings = %q: %v", siblings, err)
	}
	for position, rel := range checkpointBundle {
		if !isBundleScript(rel) {
			continue
		}
		text := []byte(shippedCheckpointText(t, rel))
		modules := importedModules(text)
		for _, sibling := range siblings {
			imported := ".config/lefthook/scripts/" + filepath.Base(sibling)
			if !slices.Contains(modules, moduleName(imported)) {
				continue
			}
			if at := slices.Index(checkpointBundle, imported); at < 0 || at > position {
				t.Errorf("%s imports %s, which the bundle holds at %d, not before %d", rel, imported, at, position)
			}
		}
	}
}

// Negative: a longer name and a mention in a comment or a string are no import. Positive: both
// import forms are, at every place of a list. Boundary: an import inside a function, after a
// colon, over two lines or beside a string without an end is one too.
func TestImportedModules(t *testing.T) {
	for text, want := range map[string]bool{
		"from common_tools import HookError\n":                                       true,
		"import os\nimport common_tools\n":                                           true,
		"from common_tools_extra import x\n":                                         false,
		"# from common_tools import HookError\n":                                     false,
		"    import common_tools\n":                                                  true,
		"\tfrom  common_tools import HookError\n":                                    true,
		"import common\nfrom common import run\n":                                    false,
		"import os, common_tools\n":                                                  true,
		"import os as o, common_tools as c\n":                                        true,
		"import os, common_tools_extra\n":                                            false,
		"import os; import common_tools\n":                                           true,
		"try: import common_tools\n":                                                 true,
		"import os, \\\n    common_tools\n":                                          true,
		"import os, \\\r\n    common_tools\r\n":                                      true,
		"import common_tools.part\n":                                                 true,
		"import os  # , common_tools\n":                                              false,
		"def f():\n    \"\"\"Example:\n    from common_tools import x\n    \"\"\"\n": false,
		"TEXT = '''\nimport common_tools\n'''\n":                                     false,
		"TEXT = \"# '''\"\nimport common_tools\n":                                    true,
		"\"\"\"Note \\\"\"\" more\nimport common_tools\n\"\"\"\nimport os\n":         false,
		"import common_tools\nTEXT = '''no end\n":                                    true,
	} {
		if got := slices.Contains(importedModules([]byte(text)), moduleName(checkpointCommonTools)); got != want {
			t.Errorf("%q: imports = %v, want %v", text, got, want)
		}
	}
}

// vendoredModuleSession places kept files of a bundle whose checkpoint.py imports the policy
// module in a vendored repository.
func vendoredModuleSession(t *testing.T, kept map[string]string) (*adoptSession, string) {
	t.Helper()
	source := checkpointSourceFixture(t, true)
	script := "from checkpoint_policy import POLICY\n"
	mustWrite(t, filepath.Join(source, filepath.FromSlash(checkpointScript)), script)
	session := checkpointSession(t, source)
	placeBundleFiles(t, session, kept)
	return session, script
}

// checkRefusedBundle requires that reconciling session is refused with an error holding every
// want, and that none of the absent files was installed.
func checkRefusedBundle(t *testing.T, session *adoptSession, absent []string, want ...string) {
	t.Helper()
	ready, err := reconcileCheckpointBundle(t.Context(), session, true)
	if err == nil || ready {
		t.Fatalf("ready=%v err=%v, want a refusal", ready, err)
	}
	for _, text := range want {
		if !strings.Contains(err.Error(), text) {
			t.Errorf("error %q lacks %q", err, text)
		}
	}
	if got := missingBundleFiles(session, absent...); len(got) != len(absent) {
		t.Errorf("only %q are missing, want nothing installed", got)
	}
}

// Negative: a verified checkpoint.py that imports a missing module cannot run, and the module
// would be of another version than the common.py that differs: nothing is installed, and the
// error names both files.
func TestVendoredModules_NeededOneMissingIsRefused(t *testing.T) {
	kept := map[string]string{
		checkpointScript: "from checkpoint_policy import POLICY\n",
		checkpointCommon: checkpointFixtureTexts[checkpointCommon] + olderBundleText,
	}
	session, _ := vendoredModuleSession(t, kept)
	checkRefusedBundle(t, session, checkpointModulePaths(),
		checkpointPolicyModule+" is missing", "the kept "+checkpointCommon)
}

// Negative: an edited script that alone imports a missing module cannot run either, whichever of
// the two scripts it is and whether the import is its own or a shipped one: the run is refused,
// names both files and installs nothing. Boundary: the same edited scripts beside a complete set
// are kept, and an older pair that imports no module needs none, not even for a module left behind
// that imports one.
func TestVendoredModules_EditedImporterIsCounted(t *testing.T) {
	complete := map[string]string{}
	for _, rel := range checkpointBundle {
		if isBundleScript(rel) {
			complete[rel] = checkpointFixtureTexts[rel]
		}
	}
	complete[checkpointScript] = "import checkpoint_tree\n"
	source := checkpointSourceFixture(t, true)
	mustWrite(t, filepath.Join(source, filepath.FromSlash(checkpointScript)), complete[checkpointScript])
	for _, tc := range []struct{ importer, module string }{
		{checkpointCommon, checkpointCommonSession},
		{checkpointScript, checkpointPublication},
		{checkpointTree, checkpointBase},
	} {
		t.Run(filepath.Base(tc.importer), func(t *testing.T) {
			module := strings.TrimSuffix(filepath.Base(tc.module), ".py")
			kept := maps.Clone(complete)
			kept[tc.importer] = "from " + module + " import VALUE\n# local change\n"
			whole := checkpointSession(t, source)
			placeBundleFiles(t, whole, kept)
			checkPreservedPair(t, whole, kept)

			delete(kept, tc.module)
			session := checkpointSession(t, source)
			placeBundleFiles(t, session, kept)
			checkRefusedBundle(t, session, []string{tc.module, checkpointLauncher, checkpointPolicy},
				tc.module+" is missing", "the kept "+tc.importer)
		})
	}
	older := map[string]string{
		checkpointScript: checkpointFixtureTexts[checkpointScript] + olderBundleText,
		checkpointCommon: checkpointFixtureTexts[checkpointCommon] + olderBundleText,
	}
	pair := checkpointSession(t, checkpointSourceFixture(t, true))
	placeBundleFiles(t, pair, older)
	checkPreservedPair(t, pair, older)
	older[checkpointLanded] = "from checkpoint_tree import VALUE\n"
	rolledBack := checkpointSession(t, checkpointSourceFixture(t, true))
	placeBundleFiles(t, rolledBack, older)
	checkPreservedPair(t, rolledBack, older)
}

// Positive: a verified pair without modules gets all of them. Boundary: a complete set with one
// edited module is kept as it is, with one note.
func TestVendoredModules_GapsAreFilledAndEditsKept(t *testing.T) {
	session, script := vendoredModuleSession(t, map[string]string{
		checkpointScript: "from checkpoint_policy import POLICY\n",
		checkpointCommon: checkpointFixtureTexts[checkpointCommon],
	})
	if ready, err := reconcileCheckpointBundle(t.Context(), session, true); err != nil || !ready {
		t.Fatalf("ready=%v err=%v", ready, err)
	}
	if got := missingBundleFiles(session, checkpointBundle...); len(got) != 0 {
		t.Errorf("not installed: %q", got)
	}
	kept := map[string]string{checkpointScript: script}
	for _, rel := range checkpointBundle {
		if isBundleScript(rel) && rel != checkpointScript {
			kept[rel] = checkpointFixtureTexts[rel]
		}
	}
	kept[checkpointTree] += "# local change\n"
	edited, _ := vendoredModuleSession(t, kept)
	checkPreservedPair(t, edited, kept)
}

// Positive: without a vendored policy an unedited earlier pair, which has no modules, is renewed
// to the full bundle without --force. Negative: an edited module keeps the bundle and is named.
func TestReconcileCheckpointBundle_ModulesFollowTheBundle(t *testing.T) {
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	placeBundleFiles(t, session, map[string]string{
		checkpointScript: firstPriorCheckpointText(t, checkpointScript),
		checkpointCommon: firstPriorCheckpointText(t, checkpointCommon),
	})
	if ready, err := reconcileCheckpointBundle(t.Context(), session, false); err != nil || !ready {
		t.Fatalf("ready=%v err=%v", ready, err)
	}
	for _, rel := range checkpointBundle {
		if got := mustRead(t, filepath.Join(session.repoPath, filepath.FromSlash(rel))); got != checkpointFixtureTexts[rel] {
			t.Errorf("%s is not the verified source: %q", rel, got)
		}
	}
	edited := checkpointSession(t, checkpointSourceFixture(t, true))
	edited.opts.Force = true
	placeBundleFiles(t, edited, map[string]string{
		checkpointScript: firstPriorCheckpointText(t, checkpointScript), checkpointBase: "VALUE = 'edited'\n",
	})
	ready, err := reconcileCheckpointBundle(t.Context(), edited, false)
	if err == nil || ready || !strings.Contains(err.Error(), checkpointBase+" differs") {
		t.Fatalf("ready=%v err=%v, want the edited module named", ready, err)
	}
}

// scriptLineCeiling is the most lines of code a Python script adoption writes may hold: an
// adopter's Codacy reports a file of 500, and the adopter cannot change a file Praetor writes.
const scriptLineCeiling = 499

// scriptsOverCeiling names each script that does not fit yet with the most lines it may hold.
// The number may only fall; an entry whose script fits is refused.
var scriptsOverCeiling = map[string]int{
	// Split by the block_evasion slice of engine-codacy-split-sequence-20261222.
	evasionHookFile: 1552,
}

// pythonCodeLines counts the lines of a Python text that are neither blank nor a comment alone.
// Lizard, which Codacy runs, counts the same lines, docstrings included.
func pythonCodeLines(text string) int {
	count := 0
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			count++
		}
	}
	return count
}

// ceilingFindings returns one line per script of texts that breaks the ceiling or its entry in
// over, and per entry without a script.
func ceilingFindings(texts map[string]string, over map[string]int) []string {
	var findings []string
	for rel, text := range texts {
		lines, bound := pythonCodeLines(text), scriptLineCeiling
		if held, ok := over[rel]; ok {
			if lines <= scriptLineCeiling {
				findings = append(findings, fmt.Sprintf("%s fits with %d lines: remove its entry", rel, lines))
			}
			bound = held
		}
		if lines > bound {
			findings = append(findings, fmt.Sprintf("%s holds %d lines of code, limit %d", rel, lines, bound))
		}
	}
	for rel := range over {
		if _, ok := texts[rel]; !ok {
			findings = append(findings, rel+" is no script adoption writes: remove its entry")
		}
	}
	slices.Sort(findings)
	return findings
}

// writtenPythonScripts returns the text of every Python script adoption writes, read from the
// tree the emitted adopter checks scan.
func writtenPythonScripts(t *testing.T) map[string]string {
	t.Helper()
	root := emittedAdopterTree(t)
	texts := map[string]string{}
	err := filepath.WalkDir(root, func(file string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(file) != ".py" {
			return err
		}
		data, readErr := os.ReadFile(file)
		rel, relErr := filepath.Rel(root, file)
		if failed := errors.Join(readErr, relErr); failed != nil {
			return fmt.Errorf("read %s: %w", file, failed)
		}
		texts[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return texts
}

// Positive: every Python script adoption writes fits the ceiling or holds its named entry.
func TestRenderedPythonScriptsFitTheCeiling(t *testing.T) {
	texts := writtenPythonScripts(t)
	for _, rel := range checkpointBundle {
		if _, ok := texts[rel]; isBundleScript(rel) && !ok {
			t.Errorf("%s is not measured", rel)
		}
	}
	for _, finding := range ceilingFindings(texts, scriptsOverCeiling) {
		t.Error(finding)
	}
}

// Negative: 500 lines, a script past its entry, an entry whose script fits, an entry without a
// script and both scripts as shipped before the split are reported. Boundary: 499 lines beside
// blank and comment lines pass.
func TestScriptCeilingPlanted(t *testing.T) {
	lines := func(count int) string { return "# note\n\n" + strings.Repeat("VALUE = 1\n", count) }
	for _, tc := range []struct {
		name  string
		texts map[string]string
		over  map[string]int
		want  []string
	}{
		{"fits", map[string]string{"a.py": lines(499)}, nil, nil},
		{"one over", map[string]string{"a.py": lines(500)}, nil, []string{"a.py holds 500 lines of code, limit 499"}},
		{"held", map[string]string{"a.py": lines(600)}, map[string]int{"a.py": 600}, nil},
		{"grown", map[string]string{"a.py": lines(601)}, map[string]int{"a.py": 600}, []string{"a.py holds 601 lines of code, limit 600"}},
		{"settled", map[string]string{"a.py": lines(499)}, map[string]int{"a.py": 600}, []string{"a.py fits with 499 lines: remove its entry"}},
		{"gone", nil, map[string]int{"a.py": 600}, []string{"a.py is no script adoption writes: remove its entry"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ceilingFindings(tc.texts, tc.over); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %q, want %q", got, tc.want)
			}
		})
	}
	before := map[string]string{
		checkpointScript: mustRead(t, filepath.Join(checkpointFixtureDir(checkpointScript), "stop-shares.checkpoint.py.txt")),
		checkpointCommon: mustRead(t, filepath.Join(checkpointFixtureDir(checkpointCommon), "stop-shares.common.py.txt")),
	}
	if got := ceilingFindings(before, nil); len(got) != len(before) {
		t.Errorf("a script as shipped before the split passes: %q", got)
	}
}

// Positive: an older pair without modules, and a complete split set, hold every file their jobs
// run, and a module left behind by a rollback asks for nothing. Negative: a missing imported module, launcher, policy or helper does not. Boundary: a
// directory in place of a module counts as absent, so it is refused only when a script imports it.
func TestCheckpointFilesPresent_NeedsWhatTheScriptsImport(t *testing.T) {
	jobs := map[string]string{checkpointLauncher: "#!/bin/sh\n", checkpointPolicy: "{}\n"}
	older := maps.Clone(jobs)
	older[checkpointScript] = "import common\n"
	older[checkpointCommon] = "import os\n"
	split := maps.Clone(older)
	split[checkpointCommon] = "from common_tools import HookError\n"
	split[checkpointCommonTools] = "import os\n"
	directory := maps.Clone(older)
	directory[checkpointTree+"/inside.txt"] = "makes the module path a directory\n"
	needed := maps.Clone(directory)
	needed[checkpointCommon] = "from checkpoint_tree import dirty\n"
	leftover := maps.Clone(older)
	leftover[checkpointLanded] = "from checkpoint_tree import dirty\n"
	reached := maps.Clone(leftover)
	reached[checkpointScript] = "import common, checkpoint_landed\n"
	listed := maps.Clone(older)
	listed[checkpointCommon] = "import os, common_tools\n"
	without := func(files map[string]string, rel string) map[string]string {
		rest := maps.Clone(files)
		delete(rest, rel)
		return rest
	}
	for name, tc := range map[string]struct {
		files map[string]string
		want  bool
	}{
		"older pair":                 {older, true},
		"split set":                  {split, true},
		"leftover module":            {leftover, true},
		"missing through a module":   {reached, false},
		"missing from a list":        {listed, false},
		"directory, not imported":    {directory, true},
		"directory, imported":        {needed, false},
		"imported module missing":    {without(split, checkpointCommonTools), false},
		"older pair without helper":  {without(older, checkpointCommon), false},
		"older pair without script":  {without(older, checkpointScript), false},
		"older pair without starter": {without(older, checkpointLauncher), false},
		"older pair without policy":  {without(older, checkpointPolicy), false},
	} {
		t.Run(name, func(t *testing.T) {
			session := checkpointSession(t, "")
			placeBundleFiles(t, session, tc.files)
			if got := checkpointFilesPresent(t.Context(), session.repoPath); got != tc.want {
				t.Errorf("present = %v, want %v", got, tc.want)
			}
		})
	}
}

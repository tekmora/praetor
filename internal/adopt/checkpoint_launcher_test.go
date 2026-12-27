package adopt

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The generated checkpoint jobs start through the launcher (lefthookPythonCommand), so the
// launcher is a file of the checkpoint bundle: installed with the scripts, and required for
// the jobs (#339).

// Positive: a complete source installs the launcher with the source's bytes, the rendering
// that calls it counts as activatable only while it is there, and an unedited CRLF checkout
// of it is the current file, not a drifted one.
func TestCheckpointLauncher_Positive_InstalledWithTheBundle(t *testing.T) {
	source := checkpointSourceFixture(t, true)
	session := checkpointSession(t, source)
	if ready, err := reconcileCheckpointBundle(context.Background(), session, false); err != nil || !ready {
		t.Fatalf("ready=%v err=%v", ready, err)
	}
	installed := filepath.Join(session.repoPath, filepath.FromSlash(checkpointLauncher))
	if got := mustRead(t, installed); got != checkpointFixtureTexts[checkpointLauncher] {
		t.Fatalf("installed launcher = %q, want the source's", got)
	}
	if !checkpointFilesPresent(t.Context(), session.repoPath) {
		t.Fatal("a complete bundle is not reported present")
	}
	mustWrite(t, installed, crlfText(checkpointFixtureTexts[checkpointLauncher]))
	if ready, err := reconcileCheckpointBundle(context.Background(), session, false); err != nil || !ready {
		t.Fatalf("a CRLF checkout of the launcher: ready=%v err=%v", ready, err)
	}
	if err := os.Remove(installed); err != nil {
		t.Fatal(err)
	}
	if checkpointFilesPresent(t.Context(), session.repoPath) {
		t.Fatal("a bundle without its launcher is reported present, so jobs that call it would be activated")
	}
}

// Negative: a source root without the launcher installs no part of the bundle and enables no
// checkpoint job, since every job would call a file that is not there.
func TestCheckpointLauncher_Negative_SourceWithoutItInstallsNothing(t *testing.T) {
	source := checkpointSourceFixture(t, true)
	if err := os.Remove(filepath.Join(source, filepath.FromSlash(checkpointLauncher))); err != nil {
		t.Fatal(err)
	}
	session := checkpointSession(t, source)
	ready, err := reconcileCheckpointBundle(context.Background(), session, false)
	if err == nil || ready || !strings.Contains(err.Error(), "checkpoint source "+checkpointLauncher) {
		t.Fatalf("ready=%v err=%v, want the missing launcher named", ready, err)
	}
	for _, name := range checkpointBundle {
		if fileExists(filepath.Join(session.repoPath, filepath.FromSlash(name))) {
			t.Errorf("%s was installed from a bundle without its launcher", name)
		}
	}
	if strings.Contains(buildLefthookYAMLFor(lefthookShape{languages: lefthookJobLanguages}, ready), checkpointLauncher) {
		t.Fatal("the rendering calls a launcher that was not installed")
	}
}

// Boundary: an edited launcher is the repository's and is kept, --force included; the
// lifecycle is then unavailable and no other bundle file is written beside it. Beside the
// canonical hook policy the launcher belongs to the vendored bundle: an existing one stays as
// it is and a missing one is installed.
func TestCheckpointLauncher_Boundary_EditedOneIsKept(t *testing.T) {
	edited := checkpointFixtureTexts[checkpointLauncher] + "# repository note\n"
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	session.opts.Force = true
	installed := filepath.Join(session.repoPath, filepath.FromSlash(checkpointLauncher))
	mustWrite(t, installed, edited)
	ready, err := reconcileCheckpointBundle(context.Background(), session, false)
	if err == nil || ready || !strings.Contains(err.Error(), checkpointLauncher+" differs") {
		t.Fatalf("ready=%v err=%v, want the kept launcher named", ready, err)
	}
	if got := mustRead(t, installed); got != edited {
		t.Error("--force replaced an edited launcher")
	}
	if fileExists(filepath.Join(session.repoPath, filepath.FromSlash(checkpointScript))) {
		t.Error("checkpoint.py was installed beside a kept launcher")
	}
	vendored := checkpointSession(t, checkpointSourceFixture(t, true))
	kept := filepath.Join(vendored.repoPath, filepath.FromSlash(checkpointLauncher))
	mustWrite(t, kept, edited)
	if ready, err := reconcileCheckpointBundle(context.Background(), vendored, true); err != nil || !ready {
		t.Fatalf("vendored bundle: ready=%v err=%v", ready, err)
	}
	if got := mustRead(t, kept); got != edited {
		t.Error("a vendored launcher was replaced")
	}
	missing := checkpointSession(t, checkpointSourceFixture(t, true))
	if ready, err := reconcileCheckpointBundle(context.Background(), missing, true); err != nil || !ready {
		t.Fatalf("vendored bundle without a launcher: ready=%v err=%v", ready, err)
	}
	if !fileExists(filepath.Join(missing.repoPath, filepath.FromSlash(checkpointLauncher))) {
		t.Error("the launcher a vendored bundle lacks was not installed")
	}
}

// Boundary: an earlier rendering whose checkpoint jobs named python3 migrates on a plain run
// from a source bundle, a reconcile with no replace: the jobs then call the launcher, and the
// launcher is installed with them, so no job calls a file that is absent.
func TestAdopt_Boundary_Python3ByNameRenderingMigratesToTheLauncher(t *testing.T) {
	prior := string(readPriorLefthookFixtures(t)["python3-name-go-rust-checkpoint.lefthook.yml"])
	if !strings.Contains(prior, "python3 -B "+checkpointScript) {
		t.Fatal("the fixture does not name python3 in its checkpoint jobs")
	}
	repoPath := newTestRepo(t, "python3-by-name")
	mustWrite(t, filepath.Join(repoPath, lefthookFile), prior)
	rep := adoptWithSource(t, repoPath, checkpointLockSource(t), false)
	got := mustRead(t, filepath.Join(repoPath, lefthookFile))
	if got != buildLefthookYAMLFor(lefthookShape{languages: lefthookJobLanguages}, true) {
		t.Fatalf("not migrated to the current rendering with checkpoint jobs:\n%s", got)
	}
	if strings.Contains(got, "python3") || strings.Count(got, "sh "+checkpointLauncher) != len(checkpointEvents(true)) {
		t.Errorf("the migrated checkpoint jobs do not start through the launcher:\n%s", got)
	}
	if !fileExists(filepath.Join(repoPath, filepath.FromSlash(checkpointLauncher))) {
		t.Error("the launcher the migrated jobs call was not installed")
	}
	if !hasAction(rep, lefthookFile, actionReconcile) || hasAction(rep, lefthookFile, actionReplace) {
		t.Errorf("want a reconcile and no replace: %+v", rep.ActionDetails)
	}
}

// olderBundleText marks a bundle file that holds another text than its source.
const olderBundleText = "# older text\n"

// placeBundleFiles writes the given texts as the repository's own bundle files.
func placeBundleFiles(t *testing.T, s *adoptSession, texts map[string]string) {
	t.Helper()
	for name, text := range texts {
		mustWrite(t, filepath.Join(s.repoPath, filepath.FromSlash(name)), text)
	}
}

// missingBundleFiles lists which of names the repository lacks.
func missingBundleFiles(s *adoptSession, names ...string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool {
		return fileExists(filepath.Join(s.repoPath, filepath.FromSlash(name)))
	})
}

// Negative: beside an older vendored common.py a missing checkpoint.py is not installed, nor is
// any other file, and the error names both files and the remedy.
func TestVendoredHelper_OlderOneStopsANewEvaluator(t *testing.T) {
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	placeBundleFiles(t, session, map[string]string{checkpointCommon: checkpointFixtureTexts[checkpointCommon] + olderBundleText})
	ready, err := reconcileCheckpointBundle(t.Context(), session, true)
	if err == nil || ready {
		t.Fatalf("ready=%v err=%v, want a refusal", ready, err)
	}
	for _, want := range []string{checkpointScript + " is missing", "the kept " + checkpointCommon, "restore the checkpoint scripts and their modules"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	absent := []string{checkpointScript, checkpointLauncher, checkpointPolicy}
	if got := missingBundleFiles(session, absent...); len(got) != len(absent) {
		t.Errorf("only %q are missing, want nothing installed beside an older helper", got)
	}
}

// A missing partner beside a differing script would introduce a mix.
func TestVendoredHelper_RefusesMixedPair(t *testing.T) {
	for _, kept := range []string{checkpointScript, checkpointCommon} {
		session := checkpointSession(t, checkpointSourceFixture(t, true))
		session.opts.Force = true
		placeBundleFiles(t, session, map[string]string{kept: checkpointFixtureTexts[kept] + olderBundleText})
		ready, err := reconcileCheckpointBundle(t.Context(), session, true)
		if err == nil || ready || !strings.Contains(err.Error(), checkpointScript) || !strings.Contains(err.Error(), checkpointCommon) {
			t.Errorf("kept %s: ready=%v err=%v, want both files named", kept, ready, err)
		}
		if got := missingBundleFiles(session, checkpointScript, checkpointCommon, checkpointLauncher, checkpointPolicy); len(got) != 3 {
			t.Errorf("unexpected write beside kept %s: missing %v", kept, got)
		}
	}
}

// TestVendoredHelper_OneScriptRelease replays 12229aae4 over its parent, with the same helper.
func TestVendoredHelper_OneScriptRelease(t *testing.T) {
	source := checkpointSourceFixture(t, true)
	session := checkpointSession(t, source)
	scripts := readFixtureDir(t, checkpointFixtureDir(checkpointScript))
	common := readFixtureDir(t, checkpointFixtureDir(checkpointCommon))["go-session-owner.common.py"]
	mustWrite(t, filepath.Join(source, checkpointScript), string(scripts["landed-merged-pr.checkpoint.py"]))
	mustWrite(t, filepath.Join(source, checkpointCommon), string(common))
	kept := map[string]string{checkpointScript: string(scripts["pr-lookup-retry.checkpoint.py"]), checkpointCommon: string(common)}
	placeBundleFiles(t, session, kept)
	checkPreservedPair(t, session, kept)
}

// TestVendoredHelper_CustomConfig keeps either edited script through preview and application.
func TestVendoredHelper_CustomConfig(t *testing.T) {
	for _, edited := range []string{checkpointScript, checkpointCommon} {
		for _, dry := range []bool{false, true} {
			session := checkpointSession(t, checkpointSourceFixture(t, true))
			session.opts.DryRun = dry
			kept := map[string]string{checkpointScript: checkpointFixtureTexts[checkpointScript], checkpointCommon: checkpointFixtureTexts[checkpointCommon]}
			kept[edited] += "# local change\n"
			mustWrite(t, filepath.Join(session.repoPath, lefthookFile), "pre-commit: {}\n")
			placeBundleFiles(t, session, kept)
			if !keptConfigOwnsCheckpoint(t.Context(), session) {
				t.Fatal("edited script must stay with the custom configuration")
			}
			checkPreservedPair(t, session, kept)
		}
	}
}

// checkPreservedPair verifies the status note, missing lifecycle files and untouched scripts.
func checkPreservedPair(t *testing.T, session *adoptSession, kept map[string]string) {
	t.Helper()
	if ready, err := reconcileCheckpointBundle(t.Context(), session, true); !ready || err != nil {
		t.Fatalf("complete pair: ready=%v err=%v", ready, err)
	}
	if len(session.report.Warnings) != 1 || !hasWarningContaining(session.report, "Kept the checkpoint scripts together") {
		t.Errorf("want one pair status note, got %q", session.report.Warnings)
	}
	for name, text := range kept {
		source := mustRead(t, filepath.Join(session.opts.LockSourceRoot, filepath.FromSlash(name)))
		if edited := text != source; hasWarningContaining(session.report, name) != edited {
			t.Errorf("%s: edited=%t, note %q", name, edited, session.report.Warnings)
		}
		if got := mustRead(t, filepath.Join(session.repoPath, name)); got != text {
			t.Errorf("changed %s", name)
		}
	}
	for _, name := range []string{checkpointLauncher, checkpointPolicy} {
		if !hasAction(session.report, name, actionCreate) || fileExists(filepath.Join(session.repoPath, name)) == session.opts.DryRun {
			t.Errorf("missing planned or applied %s, dry=%t", name, session.opts.DryRun)
		}
	}
}

// Two unreadable scripts cannot establish a complete older pair.
func TestVendoredHelper_UnreadablePair(t *testing.T) {
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	for _, rel := range []string{checkpointScript, checkpointCommon} {
		mustWrite(t, filepath.Join(session.repoPath, filepath.FromSlash(rel), "child"), "directory")
	}
	ready, err := reconcileCheckpointBundle(t.Context(), session, true)
	if err == nil || ready || !strings.Contains(err.Error(), checkpointScript) {
		t.Fatalf("ready=%v err=%v, want the unreadable evaluator named", ready, err)
	}
	if got := missingBundleFiles(session, checkpointLauncher, checkpointPolicy); len(got) != 2 {
		t.Fatalf("unexpected write beside unreadable scripts: missing %v", got)
	}
}

// assertFilesKept reports each file below root whose text is no longer the one in kept.
func assertFilesKept(t *testing.T, root string, kept map[string]string) {
	t.Helper()
	for file, text := range kept {
		if got := mustRead(t, filepath.Join(root, filepath.FromSlash(file))); got != text {
			t.Errorf("the vendored %s was replaced", file)
		}
	}
}

// Complete a verified half and preserve a complete older pair, which gets the launcher and no
// module: its scripts import none, and a module of another version beside them would be a mix.
func TestVendoredHelper_FittingOnesAreCompleted(t *testing.T) {
	script, helper := checkpointFixtureTexts[checkpointScript]+olderBundleText, checkpointFixtureTexts[checkpointCommon]
	for name, kept := range map[string]map[string]string{
		"verified helper":    {checkpointCommon: helper},
		"verified evaluator": {checkpointScript: checkpointFixtureTexts[checkpointScript]},
		"older pair":         {checkpointScript: script, checkpointCommon: helper + olderBundleText},
	} {
		t.Run(name, func(t *testing.T) {
			session := checkpointSession(t, checkpointSourceFixture(t, true))
			placeBundleFiles(t, session, kept)
			if ready, err := reconcileCheckpointBundle(t.Context(), session, true); err != nil || !ready {
				t.Fatalf("ready=%v err=%v", ready, err)
			}
			assertFilesKept(t, session.repoPath, kept)
			var want []string
			if name == "older pair" {
				want = checkpointModulePaths()
			}
			if got := missingBundleFiles(session, checkpointBundle...); !slices.Equal(got, want) {
				t.Errorf("not installed: %q, want %q", got, want)
			}
		})
	}
}

// Negative: an older source root without any common_*.py or checkpoint_*.py module is refused,
// names the missing file, and installs no part of the bundle.
func TestCheckpointLauncher_Negative_SourceWithoutModuleInstallsNothing(t *testing.T) {
	modules := slices.DeleteFunc(slices.Clone(checkpointBundle), func(rel string) bool {
		return !isBundleScript(rel) || slices.Contains([]string{checkpointScript, checkpointCommon}, rel)
	})
	if len(modules) == 0 {
		t.Fatal("checkpointBundle lists no common_*.py or checkpoint_*.py modules")
	}
	for _, missing := range modules {
		t.Run(filepath.Base(missing), func(t *testing.T) {
			source := checkpointSourceFixture(t, true)
			if err := os.Remove(filepath.Join(source, filepath.FromSlash(missing))); err != nil {
				t.Fatal(err)
			}
			session := checkpointSession(t, source)
			ready, err := reconcileCheckpointBundle(t.Context(), session, false)
			if err == nil || ready || !strings.Contains(err.Error(), "checkpoint source "+missing) {
				t.Fatalf("ready=%v err=%v, want the missing %s named", ready, err, missing)
			}
			installed := append(slices.Clone(checkpointBundle), checkpointPolicy)
			if at := slices.IndexFunc(installed, func(name string) bool {
				return fileExists(filepath.Join(session.repoPath, filepath.FromSlash(name)))
			}); at >= 0 {
				t.Errorf("%s was installed from a bundle without %s", installed[at], missing)
			}
		})
	}
}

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
	if !checkpointFilesPresent(session.repoPath) {
		t.Fatal("a complete bundle is not reported present")
	}
	mustWrite(t, installed, crlfText(checkpointFixtureTexts[checkpointLauncher]))
	if ready, err := reconcileCheckpointBundle(context.Background(), session, false); err != nil || !ready {
		t.Fatalf("a CRLF checkout of the launcher: ready=%v err=%v", ready, err)
	}
	if err := os.Remove(installed); err != nil {
		t.Fatal(err)
	}
	if checkpointFilesPresent(session.repoPath) {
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
	for _, want := range []string{checkpointScript + " is missing", "the kept " + checkpointCommon, "restore both"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	absent := []string{checkpointScript, checkpointLauncher, checkpointPolicy}
	if got := missingBundleFiles(session, absent...); len(got) != len(absent) {
		t.Errorf("only %q are missing, want nothing installed beside an older helper", got)
	}
}

// Negative: beside a kept launch.py or checkpoint_session.py that is not the verified text, a
// missing common.py is not installed, nor is any other file: common.py imports both and would
// fail at its first run. The report says which file is kept and which is missing, and the
// lifecycle is not ready.
func TestVendoredHelper_OlderHelpersStopANewCommon(t *testing.T) {
	for _, kept := range []string{checkpointLaunch, checkpointSessionFile} {
		t.Run(filepath.Base(kept), func(t *testing.T) { assertOlderHelperStopsCommon(t, kept) })
	}
}

// assertOlderHelperStopsCommon places an older text of the helper kept in a vendored repository
// and checks that adoption warns, installs nothing and leaves the kept text as it was.
func assertOlderHelperStopsCommon(t *testing.T, kept string) {
	t.Helper()
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	older := checkpointFixtureTexts[kept] + olderBundleText
	placeBundleFiles(t, session, map[string]string{kept: older})
	ready, err := reconcileCheckpointLifecycle(t.Context(), session, true)
	if err != nil || ready {
		t.Fatalf("ready=%v err=%v, want a warning and no readiness", ready, err)
	}
	warnings := strings.Join(session.report.Warnings, "\n")
	for _, want := range []string{"checkpoint lifecycle unavailable", checkpointCommon + " is missing", "the kept " + kept, "restore both"} {
		if !strings.Contains(warnings, want) {
			t.Errorf("warnings %q lack %q", warnings, want)
		}
	}
	if got := mustRead(t, filepath.Join(session.repoPath, filepath.FromSlash(kept))); got != older {
		t.Errorf("the kept %s was replaced", kept)
	}
	absent := slices.DeleteFunc(slices.Clone(checkpointBundle), func(name string) bool { return name == kept })
	if got := missingBundleFiles(session, slices.Concat(absent, []string{checkpointPolicy})...); len(got) != len(absent)+1 {
		t.Errorf("only %q are missing, want nothing installed beside an older %s", got, kept)
	}
}

// Negative: a verified importer beside a kept helper that is not the verified text is refused as a
// missing one is: nothing the refusal names is installed, the kept helper stays, and the error
// names the importer as the verified text, the kept helper and the remedy. Boundary: a verified
// importer beside a missing helper, or beside the verified helper, is fine; an older or edited
// importer beside an edited helper is skipped, as before.
func TestVendoredHelper_VerifiedImporterBesideAnEditedHelperIsRefused(t *testing.T) {
	for _, link := range checkpointImports {
		t.Run(filepath.Base(link.importer)+" beside "+filepath.Base(link.helper), func(t *testing.T) {
			assertVerifiedImporterRefused(t, link.importer, link.helper)
		})
	}
	for name, kept := range map[string]map[string]string{
		"verified importer, missing helper": {checkpointCommon: checkpointFixtureTexts[checkpointCommon]},
		"older importers, edited helpers": {
			checkpointScript:      checkpointFixtureTexts[checkpointScript] + olderBundleText,
			checkpointCommon:      checkpointFixtureTexts[checkpointCommon] + olderBundleText,
			checkpointSessionFile: checkpointFixtureTexts[checkpointSessionFile] + olderBundleText,
			checkpointLaunch:      checkpointFixtureTexts[checkpointLaunch] + olderBundleText,
		},
	} {
		t.Run(name, func(t *testing.T) {
			session := checkpointSession(t, checkpointSourceFixture(t, true))
			placeBundleFiles(t, session, kept)
			if err := vendoredHelperFits(t.Context(), session, mustReadCheckpointSources(t, session)); err != nil {
				t.Fatalf("refused: %v", err)
			}
		})
	}
}

// assertVerifiedImporterRefused places the verified importer beside an edited copy of its helper
// and checks the refusal, and that the edited helper stays as it was.
func assertVerifiedImporterRefused(t *testing.T, importer, helper string) {
	t.Helper()
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	edited := checkpointFixtureTexts[helper] + olderBundleText
	placeBundleFiles(t, session, map[string]string{importer: checkpointFixtureTexts[importer], helper: edited})
	ready, err := reconcileCheckpointBundle(t.Context(), session, true)
	if err == nil || ready {
		t.Fatalf("ready=%v err=%v, want a refusal", ready, err)
	}
	for _, want := range []string{importer + " is the verified text", "the kept " + helper, "restore both"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if got := mustRead(t, filepath.Join(session.repoPath, filepath.FromSlash(helper))); got != edited {
		t.Errorf("the kept %s was replaced", helper)
	}
}

// Boundary: both older helpers refuse together, each named once, and a complete older set of
// helpers with its importers stays as it is.
func TestVendoredHelper_EveryOlderHelperIsNamed(t *testing.T) {
	session := checkpointSession(t, checkpointSourceFixture(t, true))
	placeBundleFiles(t, session, map[string]string{
		checkpointLaunch:      checkpointFixtureTexts[checkpointLaunch] + olderBundleText,
		checkpointSessionFile: checkpointFixtureTexts[checkpointSessionFile] + olderBundleText,
	})
	err := vendoredHelperFits(t.Context(), session, mustReadCheckpointSources(t, session))
	if err == nil {
		t.Fatal("older launch.py and checkpoint_session.py were accepted")
	}
	for _, kept := range []string{checkpointLaunch, checkpointSessionFile} {
		if got := strings.Count(err.Error(), "the kept "+kept); got != 1 {
			t.Errorf("%s named %d times in %q, want once", kept, got, err)
		}
	}
	complete := checkpointSession(t, checkpointSourceFixture(t, true))
	older := map[string]string{}
	for _, name := range checkpointBundle {
		older[name] = checkpointFixtureTexts[name] + olderBundleText
	}
	placeBundleFiles(t, complete, older)
	if ready, err := reconcileCheckpointBundle(t.Context(), complete, true); err != nil || !ready {
		t.Fatalf("a complete older set: ready=%v err=%v", ready, err)
	}
}

// mustReadCheckpointSources reads the verified bundle of the session's source root.
func mustReadCheckpointSources(t *testing.T, s *adoptSession) []checkpointSource {
	t.Helper()
	sources, err := readCheckpointSources(t.Context(), s.opts.LockSourceRoot)
	if err != nil {
		t.Fatal(err)
	}
	return sources
}

// Positive: beside the verified helper a missing checkpoint.py is installed. Boundary: an older
// evaluator still gets the missing helper, and a complete older pair stays as it is.
func TestVendoredHelper_FittingOnesAreCompleted(t *testing.T) {
	script, helper := checkpointFixtureTexts[checkpointScript]+olderBundleText, checkpointFixtureTexts[checkpointCommon]
	for name, kept := range map[string]map[string]string{
		"verified helper":      {checkpointCommon: helper},
		"verified CRLF helper": {checkpointCommon: crlfText(helper)},
		"older evaluator":      {checkpointScript: script},
		"older pair":           {checkpointScript: script, checkpointCommon: helper + olderBundleText},
	} {
		t.Run(name, func(t *testing.T) {
			session := checkpointSession(t, checkpointSourceFixture(t, true))
			placeBundleFiles(t, session, kept)
			if ready, err := reconcileCheckpointBundle(t.Context(), session, true); err != nil || !ready {
				t.Fatalf("ready=%v err=%v", ready, err)
			}
			for file, text := range kept {
				if got := mustRead(t, filepath.Join(session.repoPath, filepath.FromSlash(file))); got != text {
					t.Errorf("the vendored %s was replaced", file)
				}
			}
			if got := missingBundleFiles(session, checkpointBundle...); len(got) != 0 {
				t.Errorf("not installed: %q", got)
			}
		})
	}
}

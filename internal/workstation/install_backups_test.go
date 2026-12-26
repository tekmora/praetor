// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package workstation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The names of the markers, as an install writes them into its backup.
const (
	rolledBack     = "install-rolled-back"
	rollbackFailed = "install-rollback-failed"
)

// plantingBuild builds like fakeBuild, and runs plant before it builds the binary at.
func plantingBuild(at string, plant func(checkout string) error) BuildFunc {
	return func(ctx context.Context, checkout, name, destination string) error {
		if name == at {
			if err := plant(checkout); err != nil {
				return err
			}
		}
		return fakeBuild("v2")(ctx, checkout, name, destination)
	}
}

// inTheWay puts a folder with a file in it where the file or link path stands, so nothing can be renamed onto it.
func inTheWay(path string) error {
	return errors.Join(os.Remove(path),
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder, not a file: 0o600, the most this rule allows, leaves it without the search bit
		os.Mkdir(path, 0o700),
		os.WriteFile(filepath.Join(path, "in-the-way"), nil, 0o600))
}

// breakingBuild fails for praetor-mcp after it put a folder in the place of the praetorctl this run placed, so the
// rollback cannot put the old one back.
func breakingBuild(binDir string) BuildFunc {
	return plantingBuild("praetor-mcp", func(string) error {
		return errors.Join(errors.New("planted"), inTheWay(filepath.Join(binDir, "praetorctl")))
	})
}

// repairPraetorctl puts a praetorctl back where breakingBuild left a folder.
func repairPraetorctl(t *testing.T, binDir string) {
	t.Helper()
	path := filepath.Join(binDir, "praetorctl")
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		return
	}
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stand-in for an installed binary, which runs
	if err := errors.Join(os.RemoveAll(path), os.WriteFile(path, []byte("v1:praetorctl"), 0o755)); err != nil { // #nosec G306 -- a stand-in for an installed binary
		t.Fatal(err)
	}
}

// installTwice leaves a good backup, the one of the second install, which holds the binaries of the first.
func installTwice(t *testing.T) (opts Options, good string) {
	t.Helper()
	opts = testOptions(t, fakeBuild("v0"))
	if _, err := Install(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	opts.Build = fakeBuild("v1")
	result, err := Install(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	return opts, result.Manifest.Previous.Backup
}

// listed lists the backups of an install.
func listed(t *testing.T, binDir, inUse string) []Backup {
	t.Helper()
	backups, err := listBackups(t.Context(), binDir, inUse)
	if err != nil {
		t.Fatal(err)
	}
	return backups
}

// failInstalls runs KeptBackups failed installs, each of which says says and leaves one backup more.
func failInstalls(t *testing.T, opts Options, failing func(binDir string) BuildFunc, says string) {
	t.Helper()
	for i := range KeptBackups {
		opts.Build = failing(opts.BinDir)
		if _, err := Install(t.Context(), opts); err == nil || !strings.Contains(err.Error(), says) {
			t.Fatalf("failed install %d: %v", i, err)
		}
		if got := len(listed(t, opts.BinDir, "")); got != i+2 {
			t.Fatalf("failed install %d leaves %d backups, want %d", i, got, i+2)
		}
		repairPraetorctl(t, opts.BinDir)
	}
}

// Positive: the backups of failed installs do not push a good one out. After three failed installs, whether their
// rollback worked or not, the next install still has the good backup. A failed install removes none; the next one
// removes those of the installs that put everything back.
func TestInstall_Positive_FailedInstallsDoNotFillTheCount(t *testing.T) {
	plain := func(string) BuildFunc { return failingBuild("praetor-mcp", errors.New("planted")) }
	for name, tc := range map[string]struct {
		failing                func(binDir string) BuildFunc
		says                   string
		went, left, failedStay int
	}{
		"rolled back":     {plain, "; rolled back;", KeptBackups, 2, 0},
		"rollback failed": {breakingBuild, "rollback also failed", 0, KeptBackups + 2, KeptBackups},
	} {
		t.Run(name, func(t *testing.T) {
			opts, good := installTwice(t)
			failInstalls(t, opts, tc.failing, tc.says)
			opts.Build = fakeBuild("v2")
			result, err := Install(t.Context(), opts)
			if _, gone := os.Stat(good); err != nil || gone != nil {
				t.Fatalf("after the next install the good backup is gone: %v, %v", gone, err)
			}
			backups := listed(t, opts.BinDir, result.Manifest.Previous.Backup)
			failed := slices.DeleteFunc(slices.Clone(backups), func(b Backup) bool { return !strings.Contains(b.Keep, "rollback") })
			if result.BackupProblem != "" || result.RemovedBackups != tc.went || len(backups) != tc.left || len(failed) != tc.failedStay {
				t.Fatalf("removed %d, %q, %d of a failed rollback in %+v", result.RemovedBackups, result.BackupProblem, len(failed), backups)
			}
		})
	}
}

// plantMarked plants a backup taken hours ago with the files extra, taken then as well.
func plantMarked(t *testing.T, binDir, number string, hours int, extra ...string) string {
	t.Helper()
	path := plantBackup(t, binDir, backupPrefix+number, hours)
	info, err := os.Stat(filepath.Join(path, "praetorctl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range extra {
		file := filepath.Join(path, name)
		if err := errors.Join(os.WriteFile(file, nil, 0o600), os.Chtimes(file, info.ModTime(), info.ModTime())); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// keeps maps the number of each listed backup to its reason to stay.
func keeps(backups []Backup) map[string]string {
	reasons := make(map[string]string, len(backups))
	for i := range backups {
		reasons[strings.TrimPrefix(filepath.Base(backups[i].Path), backupPrefix)] = backups[i].Keep
	}
	return reasons
}

// Boundary: a marker takes a backup out of the newest ones. One rolled back can go unless the manifest names it,
// one whose rollback failed stays, also with both markers, and a folder that holds a marker alone is a backup.
func TestListBackups_Boundary_Markers(t *testing.T) {
	binDir := t.TempDir()
	plantMarked(t, binDir, "1", 1, rolledBack)
	plantMarked(t, binDir, "2", 2, rollbackFailed)
	for i, number := range []string{"3", "4", "5", "6"} {
		plantMarked(t, binDir, number, 3+i)
	}
	named := plantMarked(t, binDir, "7", 7, rolledBack)
	plantMarked(t, binDir, "8", 8, rollbackFailed, rolledBack, "tribunusctl")
	if err := os.Remove(filepath.Join(plantMarked(t, binDir, "9", 9, rolledBack), "praetorctl")); err != nil {
		t.Fatal(err)
	}
	newest, failed := "one of the newest 3", "the rollback of its install failed"
	want := map[string]string{"1": "", "2": failed, "3": newest, "4": newest, "5": newest, "6": "",
		"7": "named by the install manifest", "8": failed, "9": ""}
	backups := listed(t, binDir, named)
	for number, reason := range keeps(backups) {
		if reason != want[number] {
			t.Errorf("backup %s: %q, want %q", number, reason, want[number])
		}
	}
	if got := inspectBackup(openRoot(t, binDir), backupPrefix+"8").files; len(got) != 4 || !slices.Equal(got[2:], []string{rolledBack, rollbackFailed}) {
		t.Errorf("the markers are not removed last: %v", got)
	}
	pruned, err := pruneBackups(t.Context(), binDir, named)
	gone := removed(pruned)
	slices.Sort(gone)
	if err != nil || len(backups) != len(want) || !slices.Equal(gone, []string{"1", "6", "9"}) {
		t.Fatalf("%d listed, removed %v, %v", len(backups), gone, err)
	}
}

// Negative: a marker is a plain file of exactly that name.
func TestInspectBackup_Negative_Marker(t *testing.T) {
	binDir := t.TempDir()
	plantMarked(t, binDir, "1", 9, rolledBack+".exe")
	plantMarked(t, binDir, "2", 9, "install-failed")
	link := filepath.Join(plantMarked(t, binDir, "3", 9), rolledBack)
	numbers := []string{"1", "2"}
	if err := os.Symlink("praetorctl", link); err != nil {
		t.Logf("no planted link: %v", err)
	} else {
		numbers = append(numbers, "3")
	}
	bin := openRoot(t, binDir)
	for _, number := range numbers {
		if got := inspectBackup(bin, backupPrefix+number).Keep; !strings.HasPrefix(got, "holds something an install does not write") {
			t.Errorf("backup %s: %q", number, got)
		}
	}
}

// Negative: a binary placed before its alias could not be is rolled back too.
func TestInstall_Negative_RollbackTakesTheHalfPlacedBinary(t *testing.T) {
	opts := testOptions(t, fakeBuild("v1"))
	if _, err := Install(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	opts.Build = plantingBuild("praetor-mcp", func(string) error { return inTheWay(filepath.Join(opts.BinDir, "standards-mcp")) })
	if _, err := Install(t.Context(), opts); err == nil || !strings.Contains(err.Error(), "place "+filepath.Join(opts.BinDir, "standards-mcp")) {
		t.Fatalf("an alias that cannot be placed: %v", err)
	}
	assertContent(t, filepath.Join(opts.BinDir, "praetorctl"), "v1:praetorctl")
	assertContent(t, filepath.Join(opts.BinDir, "praetor-mcp"), "v1:praetor-mcp")
}

// Negative: a swap that cannot start changes nothing, so the rollback does not write that target again, and the
// install counts as rolled back.
func TestInstall_Negative_SwapThatCannotStart(t *testing.T) {
	if runtime.GOOS == goosWindows || os.Geteuid() == 0 {
		t.Skip("the mode of a folder does not keep this user out")
	}
	opts := testOptions(t, fakeBuild("v1"))
	if _, err := Install(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	opts.Build = plantingBuild("praetorctl", func(string) error {
		closeFolder(t, opts.BinDir, 0o500)
		return nil
	})
	if _, err := Install(t.Context(), opts); err == nil || !strings.Contains(err.Error(), "; rolled back;") {
		t.Fatalf("a binary directory that takes nothing new: %v", err)
	}
	if backups := listed(t, opts.BinDir, ""); len(backups) != 1 || backups[0].Keep != "" {
		t.Fatalf("the backup of that install: %+v", backups)
	}
}

// Positive and negative: a target is one to roll back once it changed, which includes one that is gone after a
// swap that failed, as Windows can leave it.
func TestSwapTarget(t *testing.T) {
	opts := Options{BinDir: t.TempDir(), GOOS: "linux"}
	path := filepath.Join(opts.BinDir, "praetorctl")
	write := func(path string) error { return os.WriteFile(path, []byte("new"), 0o600) }
	kept := func(string) error { return errors.New("planted") }
	gone := func(string) error { return errors.Join(os.Remove(path), errors.New("planted")) }
	for _, step := range []struct {
		name   string
		write  func(string) error
		done   int
		failed bool
	}{{"placed", write, 1, false}, {"failed, old one there", kept, 0, true}, {"failed, old one gone", gone, 1, true}} {
		var done []string
		if err := swapTarget(opts, "praetorctl", &done, step.write); (err != nil) != step.failed || len(done) != step.done {
			t.Errorf("%s: done %v, %v", step.name, done, err)
		}
	}
}

// Boundary: a failed first install has no backup to mark and writes no marker anywhere, whether its rollback
// worked or not. What it placed goes again, also when only the manifest could not be written.
func TestInstall_Boundary_FailedFirstInstallMarksNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		plant func(t *testing.T, opts Options) Options
		says  string
		left  int
	}{
		"build": {func(_ *testing.T, opts Options) Options {
			opts.Build = failingBuild("praetor-mcp", errors.New("planted"))
			return opts
		}, "; rolled back", 0},
		"rollback": {func(_ *testing.T, opts Options) Options {
			opts.Build = breakingBuild(opts.BinDir)
			return opts
		}, "rollback also failed", 1},
		"manifest": {unwritableManifest, "; rolled back", 0},
	} {
		t.Run(name, func(t *testing.T) {
			opts := tc.plant(t, testOptions(t, fakeBuild("v1")))
			t.Chdir(t.TempDir()) // where a marker without a folder would land
			if _, err := Install(t.Context(), opts); err == nil || !strings.Contains(err.Error(), tc.says) {
				t.Fatalf("a failed first install: %v", err)
			}
			if cwd, bin := left(t, "."), left(t, opts.BinDir); len(cwd) != 0 || len(bin) != tc.left {
				t.Errorf("the working directory holds %v, the bin directory %v", cwd, bin)
			}
		})
	}
}

// unwritableManifest points the manifest below a file.
func unwritableManifest(t *testing.T, opts Options) Options {
	t.Helper()
	dir := t.TempDir()
	plantFile(t, dir, "file")
	opts.ManifestPath = filepath.Join(dir, "file", "install.json")
	return opts
}

// blockedMarker fails for praetor-mcp after it put a folder where the marker of this install goes, and with
// breaks one where its praetorctl is, so that the rollback fails too.
func blockedMarker(binDir, marker string, breaks bool, cause error) BuildFunc {
	return plantingBuild("praetor-mcp", func(string) error {
		folders, err := filepath.Glob(filepath.Join(binDir, backupPrefix+"*"))
		if err != nil || len(folders) != 1 {
			return fmt.Errorf("want the one backup of this install, got %v: %w", folders, err)
		}
		if breaks {
			err = inTheWay(filepath.Join(binDir, "praetorctl"))
		}
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder, not a file: 0o600, the most this rule allows, leaves it without the search bit
		return errors.Join(cause, err, os.Mkdir(filepath.Join(folders[0], marker), 0o700))
	})
}

// Negative: a marker that cannot be written is reported with the failure of the install.
func TestInstall_Negative_MarkerCannotBeWritten(t *testing.T) {
	for marker, breaks := range map[string]bool{rolledBack: false, rollbackFailed: true} {
		t.Run(marker, func(t *testing.T) {
			opts := testOptions(t, fakeBuild("v1"))
			if _, err := Install(t.Context(), opts); err != nil {
				t.Fatal(err)
			}
			cause := errors.New("planted")
			opts.Build = blockedMarker(opts.BinDir, marker, breaks, cause)
			_, err := Install(t.Context(), opts)
			if !errors.Is(err, cause) || !strings.Contains(err.Error(), "mark the backup of the failed install") || !strings.Contains(err.Error(), marker) {
				t.Fatalf("a marker that cannot be written: %v", err)
			}
		})
	}
}

// setMode sets the mode of an installed binary.
func setMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- an installed binary, which the test closes and opens again
	if err := os.Chmod(path, mode); err != nil { // #nosec G302 -- the installed binary runs again
		t.Fatal(err)
	}
}

// Negative: an install that could not finish its backup changed no target, and its folder does not count.
func TestInstall_Negative_PartialBackupIsMarked(t *testing.T) {
	if runtime.GOOS == goosWindows || os.Geteuid() == 0 {
		t.Skip("the mode of a file does not keep this user out")
	}
	opts := testOptions(t, fakeBuild("v1"))
	if _, err := Install(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	closed := filepath.Join(opts.BinDir, "tribunusctl")
	setMode(t, closed, 0)
	if _, err := Install(t.Context(), opts); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("a target that cannot be read: %v", err)
	}
	backups := listed(t, opts.BinDir, "")
	if len(backups) != 1 || backups[0].Keep != "" || !slices.Contains(left(t, backups[0].Path), rolledBack) {
		t.Fatalf("the partial backup: %+v", backups)
	}
	setMode(t, closed, 0o755)
	if result, err := Install(t.Context(), opts); err != nil || result.RemovedBackups != 1 {
		t.Fatalf("the install after it: %+v, %v", result, err)
	}
}

// stuckClone puts a file into the scratch clone that cannot be removed until the test ends.
func stuckClone(t *testing.T, checkout string) error {
	t.Helper()
	stuck := filepath.Join(checkout, "stuck")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder, not a file: 0o600, the most this rule allows, leaves it without the search bit
	err := errors.Join(os.Mkdir(stuck, 0o700), os.WriteFile(filepath.Join(stuck, "file"), nil, 0o600))
	closeFolder(t, stuck, 0o500)
	return err
}

// lateProblems plant what fails only after the build: the removal of the scratch clone, the release of the lock.
func lateProblems(t *testing.T, binDir string) map[string]func(checkout string) error {
	held := func(string) error { return os.WriteFile(filepath.Join(lockPath(binDir), "stuck"), nil, 0o600) }
	plants := map[string]func(string) error{"release installation lock": held}
	if runtime.GOOS != goosWindows && os.Geteuid() != 0 {
		plants["remove source clone"] = func(checkout string) error { return stuckClone(t, checkout) }
	}
	return plants
}

// installLate runs one install with the planted late problems and the build failure cause, when not nil.
func installLate(t *testing.T, names []string, cause error) (Result, Options, error) {
	t.Helper()
	t.Setenv("TMPDIR", t.TempDir()) // the scratch clone that stays goes with the test
	opts := testOptions(t, nil)
	plants := lateProblems(t, opts.BinDir)
	opts.Build = plantingBuild("praetorctl", func(checkout string) error {
		var failures error
		for _, name := range names {
			if plants[name] == nil {
				t.Skip("the mode of a folder does not keep this user out")
			}
			failures = errors.Join(failures, plants[name](checkout))
		}
		return failures
	})
	if cause != nil {
		build := opts.Build
		opts.Build = func(ctx context.Context, checkout, name, destination string) error {
			if name == "praetor-mcp" {
				return cause
			}
			return build(ctx, checkout, name, destination)
		}
	}
	result, err := Install(t.Context(), opts)
	return result, opts, err
}

// lateCases are the late problems alone and together.
var lateCases = [][]string{
	{"release installation lock"}, {"remove source clone"}, {"remove source clone", "release installation lock"},
}

// Positive: what fails after a complete install is reported beside the result, and the install counts.
func TestInstall_Positive_LateProblemsKeepTheInstall(t *testing.T) {
	for _, names := range lateCases {
		t.Run(strings.Join(names, " and "), func(t *testing.T) {
			result, opts, err := installLate(t, names, nil)
			if err != nil {
				t.Fatalf("a complete install: %v", err)
			}
			report, err := json.Marshal(result)
			if err != nil || !strings.Contains(string(report), `"cleanup_problem":"`) {
				t.Fatalf("the report: %s, %v", report, err)
			}
			for _, name := range names {
				if !strings.Contains(string(report), name) {
					t.Errorf("the report does not name %q: %s", name, report)
				}
			}
			assertContent(t, filepath.Join(opts.BinDir, "praetorctl"), "v2:praetorctl")
		})
	}
}

// Negative: the same problems of an install that failed stay part of its error.
func TestInstall_Negative_LateProblemsOfAFailedInstall(t *testing.T) {
	for _, names := range lateCases {
		t.Run(strings.Join(names, " and "), func(t *testing.T) {
			cause := errors.New("planted")
			result, _, err := installLate(t, names, cause)
			if !errors.Is(err, cause) || result.ManifestPath != "" {
				t.Fatalf("a failed install: %+v, %v", result, err)
			}
			for _, name := range names {
				if !strings.Contains(err.Error(), name) {
					t.Errorf("the error does not name %q: %v", name, err)
				}
			}
		})
	}
}

// Boundary: a backup is told apart by its name, never by its bytes. A folder of another name with the same bytes is
// neither listed nor touched, and backups with the same bytes count each.
func TestPruneBackups_Boundary_NamesNotBytes(t *testing.T) {
	binDir := t.TempDir()
	plantBackups(t, binDir, KeptBackups+1) // all with the same bytes
	others := []string{plantBackup(t, binDir, backupPrefix+"keep", 900), plantBackup(t, binDir, "praetor-backup", 900)}
	backups, err := pruneBackups(t.Context(), binDir, "")
	if err != nil || len(backups) != KeptBackups+1 || !slices.Equal(removed(backups), []string{"3"}) {
		t.Fatalf("%d listed, removed %v, %v", len(backups), removed(backups), err)
	}
	for _, path := range others {
		if got := left(t, path); !slices.Equal(got, []string{"praetorctl"}) {
			t.Errorf("%s holds %v", path, got)
		}
	}
}

// onlyNew returns the one folder of binDir that before does not name, a backup, and fails when there is no other.
func onlyNew(t *testing.T, binDir string, before []string) string {
	t.Helper()
	after := left(t, binDir)
	added := slices.DeleteFunc(slices.Clone(after), func(name string) bool { return slices.Contains(before, name) })
	if len(added) != 1 || len(after) != len(before)+1 || !backupName.MatchString(added[0]) {
		t.Fatalf("before %v, after %v", before, after)
	}
	return filepath.Join(binDir, added[0])
}

// assertAgrees checks that the installed praetorctl is the one the manifest records.
func assertAgrees(t *testing.T, opts Options) {
	t.Helper()
	manifest, err := config.ReadInstallManifest(t.Context(), opts.ManifestPath)
	digest, _, hashErr := hashFile(filepath.Join(opts.BinDir, "praetorctl"))
	if err != nil || hashErr != nil || manifest.Binaries["praetorctl"].SHA256 != digest {
		t.Errorf("the manifest and the installed binary differ: %v, %v", err, hashErr)
	}
}

// Negative: a manifest that cannot be written after the binaries were placed fails the install, which puts the old
// binaries back, so that they and the manifest agree. It marks its backup and removes nothing.
func TestInstall_Negative_ManifestWriteFailureKeepsTheBackup(t *testing.T) {
	opts := testOptions(t, fakeBuild("v0"))
	if _, err := Install(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	plantBackups(t, opts.BinDir, KeptBackups+2)
	before := left(t, opts.BinDir)
	failing := unwritableManifest(t, opts)
	failing.Build = fakeBuild("v1")
	_, err := Install(t.Context(), failing)
	backup := onlyNew(t, opts.BinDir, before)
	if err == nil || !strings.Contains(err.Error(), "write install manifest") || !strings.Contains(err.Error(), "; rolled back; backup kept at "+backup) {
		t.Fatalf("a manifest that cannot be written: %v", err)
	}
	assertContent(t, filepath.Join(opts.BinDir, "praetorctl"), "v0:praetorctl")
	assertAgrees(t, opts)
	if got := left(t, backup); !slices.Contains(got, rolledBack) || slices.Contains(got, rollbackFailed) {
		t.Errorf("the markers of the backup: %v", got)
	}
}

// failurePoint makes an install fail at one step. It returns the options of that install and what puts the planting
// right again.
type failurePoint func(t *testing.T, opts Options) (Options, func())

// buildsBadly plants build in the place of the build of praetor-mcp.
func buildsBadly(build func(destination string) error) failurePoint {
	return func(_ *testing.T, opts Options) (Options, func()) {
		opts.Build = func(ctx context.Context, checkout, name, destination string) error {
			if name == "praetor-mcp" {
				return build(destination)
			}
			return fakeBuild("v2")(ctx, checkout, name, destination)
		}
		return opts, func() {}
	}
}

// swapsBadly puts a folder where target stands while praetor-mcp is built, and put puts the target back.
func swapsBadly(target string, put func(path string) error) failurePoint {
	return func(t *testing.T, opts Options) (Options, func()) {
		path := filepath.Join(opts.BinDir, target)
		opts.Build = plantingBuild("praetor-mcp", func(string) error { return inTheWay(path) })
		return opts, func() {
			if err := errors.Join(os.RemoveAll(path), put(path)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// failurePoints is one planting for each step that can fail once the backup folder exists.
func failurePoints() map[string]failurePoint {
	points := map[string]failurePoint{
		"build folder": func(t *testing.T, opts Options) (Options, func()) {
			old, missing := os.TempDir(), filepath.Join(t.TempDir(), "missing")
			set := func(dir string) {
				for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
					t.Setenv(name, dir)
				}
			}
			set(missing)
			return opts, func() { set(old) }
		},
		"build": buildsBadly(func(string) error { return errors.New("planted") }),
		"hash":  buildsBadly(func(string) error { return nil }),
		"swap": swapsBadly("praetor-mcp", func(path string) error {
			// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stand-in for an installed binary, which runs
			return os.WriteFile(path, []byte("v1:praetor-mcp"), 0o755) // #nosec G306 -- a stand-in for an installed binary
		}),
		"alias": swapsBadly("standards-mcp", func(path string) error { return os.Symlink("praetor-mcp", path) }),
		"settings document": func(t *testing.T, opts Options) (Options, func()) {
			opts.FleetSettings = config.SettingsDocument{Path: filepath.Join(t.TempDir(), "missing"), Origin: config.SettingsFromFlag}
			return opts, func() {}
		},
		"manifest write": func(t *testing.T, opts Options) (Options, func()) { return unwritableManifest(t, opts), func() {} },
	}
	if runtime.GOOS != goosWindows {
		points["mode"] = buildsBadly(func(destination string) error { return os.WriteFile(destination, nil, 0o600) })
	}
	if runtime.GOOS != goosWindows && os.Geteuid() != 0 {
		points["backup copy"] = func(t *testing.T, opts Options) (Options, func()) {
			closed := filepath.Join(opts.BinDir, "tribunusctl")
			setMode(t, closed, 0)
			return opts, func() { setMode(t, closed, 0o755) }
		}
	}
	return points
}

// dirtyCheckout leaves a tracked change in checkout, so an install builds it in place and clones nothing.
func dirtyCheckout(t *testing.T, checkout string) {
	t.Helper()
	ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	plantFile(t, checkout, "tracked")
	for _, args := range [][]string{{"add", "tracked"}, {"commit", "-q", "-m", "tracked"}} {
		if _, err := util.RunGit(ctx, checkout, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(checkout, "tracked"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// failAt runs one install that fails at point and checks that it put every binary back and marked its own backup.
func failAt(t *testing.T, opts Options, point failurePoint, good string) {
	t.Helper()
	failing, repair := point(t, opts)
	_, err := Install(t.Context(), failing)
	repair()
	if err == nil || !strings.Contains(err.Error(), "; rolled back; backup kept at ") {
		t.Fatalf("the planted failure: %v", err)
	}
	for _, name := range binaryNames {
		assertContent(t, filepath.Join(opts.BinDir, name), "v1:"+name)
	}
	for _, backup := range listed(t, opts.BinDir, "") {
		if marked := slices.Contains(left(t, backup.Path), rolledBack); marked == (backup.Path == good) {
			t.Fatalf("marked %v: %s", marked, backup.Path)
		}
	}
}

// Negative: whatever fails once the backup folder exists, the install puts back what it placed and marks its backup,
// so that no number of such failures pushes the good backup out.
func TestInstall_Negative_EveryFailureAfterTheBackup(t *testing.T) {
	for name, point := range failurePoints() {
		t.Run(name, func(t *testing.T) {
			opts, good := installTwice(t)
			dirtyCheckout(t, opts.Checkout)
			for range KeptBackups + 1 {
				failAt(t, opts, point, good)
			}
			opts.Build = fakeBuild("v2")
			result, err := Install(t.Context(), opts)
			if _, gone := os.Stat(good); err != nil || gone != nil || result.RemovedBackups != KeptBackups+1 {
				t.Fatalf("the install after them: %d removed, the good backup %v, %v", result.RemovedBackups, gone, err)
			}
		})
	}
}

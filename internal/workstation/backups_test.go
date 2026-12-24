// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package workstation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
)

// plantBackup writes a backup folder as an install leaves it, taken hours ago.
func plantBackup(t *testing.T, binDir, name string, hours int) string {
	t.Helper()
	path := filepath.Join(binDir, name)
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder, not a file: 0o600, the most this rule allows, leaves it without the search bit
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "praetorctl"), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	taken := time.Now().Add(-time.Duration(hours) * time.Hour)
	if err := os.Chtimes(filepath.Join(path, "praetorctl"), taken, taken); err != nil {
		t.Fatal(err)
	}
	return path
}

// plantBackups writes count backups, one hour apart, the newest first.
func plantBackups(t *testing.T, binDir string, count int) {
	t.Helper()
	for i := range count {
		plantBackup(t, binDir, fmt.Sprintf("%s%d", backupPrefix, i), i+1)
	}
}

// plantFile writes a file into dir.
func plantFile(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// plantManifest writes an install manifest that names binDir and the backup in use.
func plantManifest(t *testing.T, path, binDir, inUse string) string {
	t.Helper()
	document := config.InstallManifest{
		Version: config.InstallManifestVersion, InstalledAt: time.Now().UTC().Format(time.RFC3339),
		EngineCommit: strings.Repeat("a", 40), BinDir: binDir,
		Binaries: map[string]config.InstalledBinary{"praetorctl": {SHA256: strings.Repeat("b", 64)}},
	}
	if inUse != "" {
		document.Previous = &config.InstalledPrevious{EngineCommit: strings.Repeat("c", 40), Backup: inUse}
	}
	if err := config.WriteInstallManifest(path, document); err != nil {
		t.Fatal(err)
	}
	return path
}

// left lists what is still in dir.
func left(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for i := range entries {
		names = append(names, entries[i].Name())
	}
	return names
}

// removed names the folders a run removed.
func removed(backups []Backup) []string {
	var names []string
	for i := range backups {
		if backups[i].Removed {
			names = append(names, strings.TrimPrefix(filepath.Base(backups[i].Path), backupPrefix))
		}
	}
	return names
}

// sums is a report in one line: folders, removable folders and bytes, removed folders and bytes.
func sums(report BackupReport) string {
	return fmt.Sprintf("%d: %d of %d bytes can go, %d of %d bytes went", len(report.Backups), report.Removable, report.RemovableBytes, report.Removed, report.RemovedBytes)
}

// Positive: the newest folders and the one the manifest names stay, every older one goes. The time
// of the files decides, not the number in the name and not the time of the folder.
func TestPruneBackups_Positive_KeepsNewestAndInUse(t *testing.T) {
	binDir := t.TempDir()
	for name, hours := range map[string]int{"900": 9, "100": 1, "200": 2, "50": 3, "300": 40, "400": 50} {
		plantBackup(t, binDir, backupPrefix+name, hours)
	}
	manifest := plantManifest(t, filepath.Join(t.TempDir(), "install.json"), binDir, filepath.Join(binDir, backupPrefix+"400"))
	for _, step := range []struct {
		name string
		act  func(context.Context, string) (BackupReport, error)
		want string
		left int
	}{
		{"list", ListBackups, "6: 2 of 10 bytes can go, 0 of 0 bytes went", 6},
		{"remove", PruneBackups, "6: 0 of 0 bytes can go, 2 of 10 bytes went", 4},
		{"again", PruneBackups, "4: 0 of 0 bytes can go, 0 of 0 bytes went", 4},
	} {
		report, err := step.act(t.Context(), manifest)
		if err != nil || sums(report) != step.want || len(left(t, binDir)) != step.left {
			t.Fatalf("%s: %s, want %s, %d folders left, %v", step.name, sums(report), step.want, len(left(t, binDir)), err)
		}
	}
	want := []string{backupPrefix + "100", backupPrefix + "200", backupPrefix + "400", backupPrefix + "50"}
	if got := left(t, binDir); !slices.Equal(got, want) {
		t.Fatalf("left %v, want %v", got, want)
	}
}

// plantForeign plants what has the name of a backup and is none: folders with something else in them,
// an empty one, a file, and a link to a backup outside, whose folder it returns.
func plantForeign(t *testing.T, binDir string) (target string) {
	t.Helper()
	for _, folder := range []string{filepath.Join(plantBackup(t, binDir, backupPrefix+"77", 900), "standardsctl"), filepath.Join(binDir, backupPrefix+"75")} {
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder, not a file: 0o600, the most this rule allows, leaves it without the search bit
		if err := os.Mkdir(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	plantFile(t, plantBackup(t, binDir, backupPrefix+"76", 900), "my-notes.txt")
	plantFile(t, binDir, backupPrefix+"78")
	target = plantBackup(t, t.TempDir(), backupPrefix+"79", 900)
	if err := os.Symlink(target, filepath.Join(binDir, backupPrefix+"79")); err != nil {
		t.Logf("no planted link: %v", err)
	}
	return target
}

// Negative: whatever does not look exactly like a backup of an install stays, however old it is, and
// the listing says why.
func TestPruneBackups_Negative_KeepsWhatItDidNotWrite(t *testing.T) {
	binDir := t.TempDir()
	plantBackups(t, binDir, KeptBackups)
	for _, name := range []string{backupPrefix, backupPrefix + "12a", backupPrefix + "12.old", "x" + backupPrefix + "12", "praetor-workstation-backup-12"} {
		plantBackup(t, binDir, name, 900)
	}
	target := plantForeign(t, binDir)
	before := left(t, binDir)
	backups, err := pruneBackups(t.Context(), binDir, "")
	if err != nil || len(removed(backups)) != 0 || !slices.Equal(left(t, binDir), before) || len(left(t, target)) != 1 {
		t.Fatalf("removed %v, %v; left %v", removed(backups), err, left(t, binDir))
	}
	if len(backups) != KeptBackups+3 {
		t.Errorf("a file or a link is listed: %+v", backups)
	}
	for name, want := range map[string]string{"77": "standardsctl", "76": "my-notes.txt", "75": "empty", "0": "newest 3"} {
		assertListed(t, backups, filepath.Join(binDir, backupPrefix+name), want, name == "0")
	}
}

// assertListed looks up a folder that stays: with its reason, a size only when it is a backup, and a
// time of the last hours in either case.
func assertListed(t *testing.T, backups []Backup, path, want string, backup bool) {
	t.Helper()
	at := slices.IndexFunc(backups, func(b Backup) bool { return b.Path == path })
	if at < 0 || !strings.Contains(backups[at].Keep, want) {
		t.Errorf("%s is not listed with %q: %+v", path, want, backups)
		return
	}
	if (backups[at].Bytes != 0) != backup || time.Since(backups[at].Taken) > 2*time.Hour {
		t.Errorf("%s: %d bytes, taken %s", path, backups[at].Bytes, backups[at].Taken)
	}
}

// Negative: a folder of another user is no backup.
func TestInspectBackup_Negative_OtherUser(t *testing.T) {
	if runtime.GOOS == goosWindows || os.Geteuid() == 0 {
		t.Skip("no folder of another user here")
	}
	if got := inspectBackup(openRoot(t, "/"), "usr").Keep; got != "no folder of this user" {
		t.Fatalf("a folder of root: %q", got)
	}
}

// Positive: the folder that was looked at is read.
func TestReadFolder_Positive(t *testing.T) {
	binDir := t.TempDir()
	itself := plantBackup(t, binDir, "itself", 9)
	bin := openRoot(t, binDir)
	seen, err := bin.Lstat("itself")
	if err != nil {
		t.Fatal(err)
	}
	if info, files, err := readFolder(bin, "itself", seen); err != nil || !os.SameFile(info, seen) || len(files) != 1 || files[0].Name() != "praetorctl" {
		t.Fatalf("the folder itself: %v, %v", files, err)
	}
	if err := os.Symlink("praetorctl", filepath.Join(itself, "standardsctl")); err != nil {
		t.Skipf("no link here: %v", err)
	}
	if _, files, err := readFolder(bin, "itself", seen); err != nil || len(files) != 2 || files[0].Mode().IsRegular() == files[1].Mode().IsRegular() {
		t.Fatalf("an alias is read as a link: %v, %v", files, err)
	}
}

// Negative: what takes the place of the folder that was looked at is not read, a folder behind a link
// included, and a pipe does not hold the run up.
func TestReadFolder_Negative_Replaced(t *testing.T) {
	for name, put := range map[string]func(path string) error{
		"link": func(path string) error { return os.Symlink("other", path) },
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder, not a file: 0o600, the most this rule allows, leaves it without the search bit
		"folder": func(path string) error { return os.Mkdir(path, 0o700) },
		"file":   func(path string) error { return os.WriteFile(path, nil, 0o600) },
		"pipe":   makePipe,
		"gone":   func(string) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			binDir := t.TempDir()
			path, other := plantBackup(t, binDir, backupPrefix+"1", 9), plantBackup(t, binDir, "other", 9)
			bin := openRoot(t, binDir)
			seen, err := bin.Lstat(backupPrefix + "1")
			if err := errors.Join(err, os.Rename(path, path+"-moved")); err != nil {
				t.Fatal(err)
			}
			if err := put(path); err != nil {
				t.Skipf("not planted here: %v", err)
			}
			if _, files, err := readFolder(bin, backupPrefix+"1", seen); err == nil || len(files) != 0 {
				t.Errorf("read %v, %v", files, err)
			}
			if got := left(t, other); !slices.Equal(got, []string{"praetorctl"}) {
				t.Errorf("the other folder holds %v", got)
			}
		})
	}
}

// Negative: a link that took the place of a folder after the listing is no folder of this user.
func TestInspectBackup_Negative_Link(t *testing.T) {
	binDir := t.TempDir()
	path := filepath.Join(binDir, backupPrefix+"1")
	if err := os.Symlink(plantBackup(t, binDir, "other", 9), path); err != nil {
		t.Skipf("no link here: %v", err)
	}
	if got := inspectBackup(openRoot(t, binDir), backupPrefix+"1"); got.Keep != "no folder of this user" || got.unread != nil {
		t.Errorf("a link: %q, %v", got.Keep, got.unread)
	}
}

// Boundary: a pipe with the name of a backup is not listed, and one listed as a folder is kept.
func TestInspectBackup_Boundary_Pipe(t *testing.T) {
	binDir := t.TempDir()
	path := filepath.Join(binDir, backupPrefix+"1")
	if err := makePipe(path); err != nil {
		t.Skipf("no pipe here: %v", err)
	}
	if got := inspectBackup(openRoot(t, binDir), backupPrefix+"1").Keep; got != "no folder of this user" {
		t.Errorf("a pipe: %q", got)
	}
	if listed, err := listBackups(t.Context(), binDir, ""); err != nil || len(listed) != 0 {
		t.Errorf("listed %+v, %v", listed, err)
	}
}

// endingContext is canceled after a number of looks at it.
type endingContext struct {
	context.Context
	looks *int
}

func (ctx endingContext) Err() error {
	if *ctx.looks--; *ctx.looks < 0 {
		return context.Canceled
	}
	return nil
}

// Negative: a run canceled between two removals ends there.
func TestPruneBackups_Negative_CanceledBetweenRemovals(t *testing.T) {
	binDir := t.TempDir()
	plantBackups(t, binDir, KeptBackups+2)
	looks := (KeptBackups + 2) + (KeptBackups + 1) // the listing, then the removal up to the fourth folder
	backups, err := pruneBackups(endingContext{t.Context(), &looks}, binDir, "")
	if !errors.Is(err, context.Canceled) || !slices.Equal(removed(backups), []string{fmt.Sprint(KeptBackups)}) {
		t.Fatalf("removed %v, %v", removed(backups), err)
	}
}

// closeFolder sets the mode of a folder for the length of the test.
func closeFolder(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the closed folder opens again so that the test folder can be removed
		if err := os.Chmod(path, 0o700); err != nil { // #nosec G302 -- so the test folder can be removed
			t.Error(err)
		}
	})
}

// Negative: a folder that cannot be read and one that cannot be emptied stay and are reported, and the
// others still go.
func TestPruneBackups_Negative_ProblemsAreReported(t *testing.T) {
	if runtime.GOOS == goosWindows || os.Geteuid() == 0 {
		t.Skip("the mode of a folder does not keep this user out")
	}
	binDir := t.TempDir()
	plantBackups(t, binDir, KeptBackups+1)
	half := plantBackup(t, binDir, backupPrefix+"85", 850)
	closeFolder(t, half, 0o600) // its names can be read, its files cannot
	unread, full := plantBackup(t, binDir, backupPrefix+"90", 900), plantBackup(t, binDir, backupPrefix+"80", 800)
	plantBackup(t, binDir, backupPrefix+"95", 950)
	closeFolder(t, unread, 0o300)
	closeFolder(t, full, 0o500)
	backups, err := pruneBackups(t.Context(), binDir, "")
	if !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "read backup "+unread) ||
		!strings.Contains(err.Error(), "read backup "+half) || !strings.Contains(err.Error(), "remove backup "+filepath.Base(full)) {
		t.Fatalf("problems: %v", err)
	}
	at := slices.IndexFunc(backups, func(b Backup) bool { return b.Path == unread })
	if at < 0 || time.Since(backups[at].Taken) > time.Hour {
		t.Fatalf("the folder that cannot be read has no time: %+v", backups)
	}
	if got := removed(backups); !slices.Equal(got, []string{"3", "95"}) {
		t.Fatalf("removed %v", got)
	}
}

// Negative: a held installation lock, a canceled context and too many folders remove nothing.
func TestPruneBackups_Negative_LockCancelAndBound(t *testing.T) {
	binDir := t.TempDir()
	plantBackups(t, binDir, KeptBackups+2)
	manifest := plantManifest(t, filepath.Join(t.TempDir(), "install.json"), binDir, "")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if backups, err := listBackups(ctx, binDir, ""); !errors.Is(err, context.Canceled) || len(backups) != 0 {
		t.Fatalf("canceled: %+v, %v", backups, err)
	}
	release, err := acquireLock(binDir)
	if err != nil {
		t.Fatal(err)
	}
	if report, err := PruneBackups(t.Context(), manifest); !errors.Is(err, ErrLockHeld) || report.Removed != 0 {
		t.Fatalf("held lock: %+v, %v", report, err)
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	bound := maxBackupFolders
	t.Cleanup(func() { maxBackupFolders = bound })
	maxBackupFolders = KeptBackups + 1
	if _, err := PruneBackups(t.Context(), manifest); err == nil || len(left(t, binDir)) != KeptBackups+2 {
		t.Fatalf("bound: %v, left %v", err, left(t, binDir))
	}
	maxBackupFolders = KeptBackups + 2
	if report, err := PruneBackups(t.Context(), manifest); err != nil || report.Removed != 2 {
		t.Fatalf("at the bound: %+v, %v", report, err)
	}
}

// Boundary: folders of the same time have one order, a folder dated in the future stays without taking
// the place of a newest one, and the folder in use counts as one of the newest.
func TestMarkKept_Boundary(t *testing.T) {
	now := time.Now()
	row := func(name string, age time.Duration) Backup {
		return Backup{Path: filepath.Join("bin", name), Taken: now.Add(-age)}
	}
	found := []Backup{row("f", -time.Hour), row("e", -clockSlack), row("d", time.Hour), row("c", 2*time.Hour), row("b", 3*time.Hour), row("a", 4*time.Hour)}
	markKept(found, "bin//d", now)
	got := make([]string, 0, len(found))
	for i := range found {
		got = append(got, found[i].Keep)
	}
	newest := fmt.Sprintf("one of the newest %d", KeptBackups)
	if want := []string{"dated in the future", newest, "named by the install manifest", newest, "", ""}; !slices.Equal(got, want) {
		t.Fatalf("kept %q, want %q", got, want)
	}
	binDir := t.TempDir()
	same := now.Add(-time.Hour)
	for i := range 3 {
		path := plantBackup(t, binDir, fmt.Sprintf("%s%d", backupPrefix, i), 1)
		if err := os.Chtimes(filepath.Join(path, "praetorctl"), same, same); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := listBackups(t.Context(), binDir, "")
	if err != nil || filepath.Base(listed[0].Path) != backupPrefix+"2" || filepath.Base(listed[2].Path) != backupPrefix+"0" {
		t.Fatalf("order of equal times: %+v, %v", listed, err)
	}
}

// openRoot opens dir for the length of the test.
func openRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

// Negative: a file that appears after the listing keeps the folder.
func TestRemoveBackup_Negative_NewFile(t *testing.T) {
	binDir := t.TempDir()
	late := plantListed(t, binDir, backupPrefix+"1")
	plantFile(t, late.Path, "late")
	if err := removeBackup(openRoot(t, binDir), late); err == nil || !slices.Equal(left(t, late.Path), []string{"late", "praetorctl"}) {
		t.Fatalf("new file: %v, left %v", err, left(t, late.Path))
	}
	during := plantListed(t, binDir, backupPrefix+"2")
	beforeLastLook = func() { plantFile(t, during.Path, "during") }
	defer func() { beforeLastLook = func() {} }()
	if err := removeBackup(openRoot(t, binDir), during); err == nil || !slices.Equal(left(t, during.Path), []string{"during"}) {
		t.Fatalf("new file during the removal: %v, left %v", err, left(t, during.Path))
	}
}

// Negative: a folder made again under the name of a deleted one is another one, also where the file system gives it
// the identity of the old one, as ext4 does. An own time stands in for that.
func TestRemoveBackup_Negative_SameIdentityLaterTime(t *testing.T) {
	binDir := t.TempDir()
	listed := plantListed(t, binDir, backupPrefix+"1")
	later := listed.info.ModTime().Add(time.Minute) // more than the coarsest step a file system stores, 2 s on FAT
	if err := os.Chtimes(listed.Path, later, later); err != nil {
		t.Fatal(err)
	}
	if err := removeBackup(openRoot(t, binDir), listed); err == nil || !strings.Contains(err.Error(), "it changed since it was listed") || len(left(t, listed.Path)) != 1 {
		t.Fatalf("a folder of a later time: %v, left %v", err, left(t, listed.Path))
	}
}

// Positive: the identity of a listed folder stays its own until its removal ends.
func TestRemoveBackup_Positive_HoldsTheIdentity(t *testing.T) {
	binDir := t.TempDir()
	for round := range 20 { // ext4 gives a freed identity to the next folder
		listed := plantListed(t, binDir, backupPrefix+strconv.Itoa(round))
		taken, err := removeWhileReplaced(t, binDir, listed)
		if taken != nil && runtime.GOOS == "windows" {
			t.Skipf("Windows keeps the name of a removed folder until its last handle closes, so no new one takes its place: %v", taken)
		}
		if taken != nil {
			t.Fatal(taken)
		}
		if _, gone := os.Lstat(listed.Path); err == nil || gone != nil {
			t.Fatalf("round %d: a new folder in the place went: %v, %v", round, err, gone)
		}
		if heldOpen(t, listed.Path+" (deleted)") {
			t.Error("the folder stays open after the removal")
		}
	}
}

// removeWhileReplaced removes a listed backup while another folder takes its place before the last look. It returns what
// making that folder and what the removal said, and fails when the removal ends before that look.
func removeWhileReplaced(t *testing.T, binDir string, listed Backup) (taken, err error) {
	t.Helper()
	looked := false
	beforeLastLook = func() {
		looked = true
		if runtime.GOOS == "linux" && !heldOpen(t, listed.Path) {
			t.Error("the folder is closed before the last look")
		}
		if err := os.Remove(listed.Path); err != nil {
			t.Error(err)
		}
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a folder, not a file: 0o600, the most this rule allows, leaves it without the search bit
		taken = os.Mkdir(listed.Path, 0o700)
	}
	defer func() { beforeLastLook = func() {} }()
	err = removeBackup(openRoot(t, binDir), listed)
	if !looked {
		t.Fatalf("%s: the removal ended before its last look: %v", listed.Path, err)
	}
	return taken, err
}

// heldOpen reports whether this process has the folder at path open. Only Linux tells it.
func heldOpen(t *testing.T, path string) bool {
	t.Helper()
	links, err := filepath.Glob("/proc/self/fd/*")
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(links, func(link string) bool {
		target, err := os.Readlink(link)
		return err == nil && target == path
	})
}

// plantListed plants a backup and returns it as a listing does. Its folder is an hour old: where the clock of the
// file system moves in steps, as on Windows, a change right after the listing would else leave the time as it was.
func plantListed(t *testing.T, binDir, name string) Backup {
	t.Helper()
	path := plantBackup(t, binDir, name, 9)
	earlier := time.Now().Add(-time.Hour)
	if err := os.Chtimes(path, earlier, earlier); err != nil {
		t.Fatal(err)
	}
	return inspectBackup(openRoot(t, binDir), name)
}

// assertReplacedStays checks that a removal refuses what stands in the place of the listed folder, and leaves it
// and its files there. The listed folder, moved away, keeps the files moved.
func assertReplacedStays(t *testing.T, binDir string, listed Backup, moved ...string) {
	t.Helper()
	if err := removeBackup(openRoot(t, binDir), listed); err == nil {
		t.Error("removed what was not listed")
	}
	if got := left(t, filepath.Join(binDir, "moved")); !slices.Equal(got, moved) {
		t.Errorf("the folder that was moved away holds %v, want %v", got, moved)
	}
	after, err := os.Lstat(listed.Path)
	if err != nil {
		t.Fatalf("what took the place is gone: %v", err)
	}
	if after.IsDir() && len(left(t, listed.Path)) != 1 {
		t.Errorf("the folder that took the place holds %v", left(t, listed.Path))
	}
}

// intruders put something in the place of a listed folder, each in its own way.
var intruders = map[string]func(binDir, path string) error{
	"link":                      func(_, path string) error { return os.Symlink("other", path) },
	"pipe":                      func(_, path string) error { return makePipe(path) },
	"link to the listed folder": func(_, path string) error { return os.Symlink("moved", path) },
	"link to a pipe": func(binDir, path string) error {
		return errors.Join(makePipe(filepath.Join(binDir, "pipe")), os.Symlink("pipe", path))
	},
}

// Negative: what was put in the place of the listed folder is left alone, before the removal and after the listed
// files went, and a pipe does not hold the run up.
func TestRemoveBackup_Negative_Intruder(t *testing.T) {
	for name, put := range intruders {
		for _, early := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, before the removal %v", name, early), func(t *testing.T) {
				assertSwapRefused(t, early, func(binDir, path string) {
					if err := put(binDir, path); err != nil {
						t.Skipf("not planted here: %v", err)
					}
				})
			})
		}
	}
}

// Negative: another folder in the place is left alone as well, also one with the time of the listed one.
func TestRemoveBackup_Negative_OtherFolder(t *testing.T) {
	for _, early := range []bool{true, false} {
		assertSwapRefused(t, early, func(binDir, path string) { plantBackup(t, binDir, filepath.Base(path), 9) })
		assertSwapRefused(t, early, func(binDir, path string) {
			plantBackup(t, binDir, filepath.Base(path), 9)
			moved, err := os.Stat(filepath.Join(binDir, "moved"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, moved.ModTime(), moved.ModTime()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// assertSwapRefused moves a listed folder away, lets put place something else there and checks that the removal
// leaves that, its files and a third folder alone.
func assertSwapRefused(t *testing.T, early bool, put func(binDir, path string)) {
	t.Helper()
	binDir := t.TempDir()
	other := plantBackup(t, binDir, "other", 9)
	listed := plantListed(t, binDir, backupPrefix+"2")
	swap := func() {
		if err := os.Rename(listed.Path, filepath.Join(binDir, "moved")); err != nil {
			t.Fatal(err)
		}
		put(binDir, listed.Path)
	}
	if early {
		swap()
		assertReplacedStays(t, binDir, listed, "praetorctl")
	} else { // after the listed files went, before the last look
		beforeLastLook = swap
		defer func() { beforeLastLook = func() {} }()
		assertReplacedStays(t, binDir, listed)
	}
	if got := left(t, other); !slices.Equal(got, []string{"praetorctl"}) {
		t.Errorf("the other folder holds %v", got)
	}
}

// Positive: a run started with an old manifest judges by the one an install wrote before it got the
// lock. Negative: a manifest that moved to another folder ends the run.
func TestPruneBackups_ReadsTheManifestUnderTheLock(t *testing.T) {
	binDir := t.TempDir()
	plantBackups(t, binDir, KeptBackups+2)
	path := filepath.Join(t.TempDir(), "install.json")
	oldest := filepath.Join(binDir, fmt.Sprintf("%s%d", backupPrefix, KeptBackups+1))
	reads := 0
	readManifest = func(ctx context.Context, path string) (config.InstallManifest, error) {
		if reads++; reads == 2 {
			if _, err := acquireLock(binDir); !errors.Is(err, ErrLockHeld) {
				t.Errorf("the second read is not under the lock: %v", err)
			}
			plantManifest(t, path, binDir, oldest)
		}
		return config.ReadInstallManifest(ctx, path)
	}
	t.Cleanup(func() { readManifest = config.ReadInstallManifest })
	report, err := PruneBackups(t.Context(), plantManifest(t, path, binDir, ""))
	if err != nil || !slices.Equal(removed(report.Backups), []string{fmt.Sprint(KeptBackups)}) {
		t.Fatalf("removed %v, %v", removed(report.Backups), err)
	}
	reads = 0
	readManifest = func(ctx context.Context, path string) (config.InstallManifest, error) {
		if reads++; reads == 2 {
			plantManifest(t, path, t.TempDir(), "")
		}
		return config.ReadInstallManifest(ctx, path)
	}
	if report, err := PruneBackups(t.Context(), plantManifest(t, path, binDir, "")); err == nil || report.BinDir != "" {
		t.Fatalf("moved manifest: %+v, %v", report, err)
	}
}

// ageBackups moves the files of every backup one hour back, so that the next install is later on every file system, also
// on one that stores times in steps. The links of a backup go: nothing here sets the time of a link portably, and the
// newest file of a folder decides its time.
func ageBackups(t *testing.T, binDir string) {
	t.Helper()
	found, err := listBackups(t.Context(), binDir, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, backup := range found {
		for _, name := range left(t, backup.Path) {
			if err := ageFile(filepath.Join(backup.Path, name), backup.Taken.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// ageFile gives a regular file the time earlier and removes anything else.
func ageFile(path string, earlier time.Time) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return os.Remove(path)
	}
	return os.Chtimes(path, earlier, earlier)
}

// Positive: installs in a row leave KeptBackups folders, the newest among them, which the manifest
// names. A failed install removes none.
func TestInstall_Positive_BoundsItsBackups(t *testing.T) {
	opts := testOptions(t, fakeBuild("v0"))
	count := func() int {
		found, err := listBackups(t.Context(), opts.BinDir, "")
		if err != nil {
			t.Fatal(err)
		}
		return len(found)
	}
	for i := range KeptBackups + 3 {
		opts.Build = fakeBuild(fmt.Sprintf("v%d", i))
		result, err := Install(t.Context(), opts)
		if err != nil || result.BackupProblem != "" || result.RemovedBackups != max(0, min(1, i-KeptBackups)) {
			t.Fatalf("install %d: %+v, %v", i, result, err)
		}
		if want := min(i, KeptBackups); count() != want {
			t.Fatalf("install %d leaves %d backups, want %d", i, count(), want)
		}
		if i > 0 {
			if _, err := os.Stat(result.Manifest.Previous.Backup); err != nil {
				t.Fatalf("install %d: the backup in the manifest is gone: %v", i, err)
			}
		}
		ageBackups(t, opts.BinDir)
	}
	opts.Build = failingBuild(binaryNames[0], errors.New("planted"))
	if _, err := Install(t.Context(), opts); err == nil || count() != KeptBackups+1 {
		t.Fatalf("a failed install: %v, %d backups", err, count())
	}
}

// Negative: a clean-up that fails leaves the install complete and says so. The backup of this install
// stays although every other one has a later time.
func TestInstall_Negative_BackupProblemKeepsTheInstall(t *testing.T) {
	opts := testOptions(t, fakeBuild("v0"))
	if _, err := Install(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	for i := range KeptBackups {
		path := plantBackup(t, opts.BinDir, fmt.Sprintf("%s%d", backupPrefix, i), 0)
		soon := time.Now().Add(clockSlack / 2)
		if err := os.Chtimes(filepath.Join(path, "praetorctl"), soon, soon); err != nil {
			t.Fatal(err)
		}
	}
	opts.Build = fakeBuild("v1")
	result, err := Install(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(result.Manifest.Previous.Backup); err != nil {
		t.Fatalf("the backup of this install is gone: %v", err)
	}
	bound := maxBackupFolders
	t.Cleanup(func() { maxBackupFolders = bound })
	maxBackupFolders = 1
	opts.Build = fakeBuild("v2")
	result, err = Install(t.Context(), opts)
	if err != nil || !strings.Contains(result.BackupProblem, "more than 1 folders") || result.Manifest.Previous == nil {
		t.Fatalf("install with a failing clean-up: %+v, %v", result, err)
	}
}

// Boundary: a backup of Windows holds the binaries with their ending, and a file with another ending is none.
func TestInspectBackup_Boundary_Ending(t *testing.T) {
	binDir := t.TempDir()
	plantFile(t, plantBackup(t, binDir, backupPrefix+"1", 9), "standardsctl.exe")
	plantFile(t, plantBackup(t, binDir, backupPrefix+"2", 9), "standardsctl.bat")
	bin := openRoot(t, binDir)
	if got := inspectBackup(bin, backupPrefix+"1"); got.Keep != "" || len(got.files) != 2 {
		t.Errorf("a binary with .exe: %q, %v", got.Keep, got.files)
	}
	if got := inspectBackup(bin, backupPrefix+"2").Keep; !strings.HasPrefix(got, "holds something an install does not write") {
		t.Errorf("a file with .bat: %q", got)
	}
}

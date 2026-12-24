// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package workstation

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
)

const (
	// KeptBackups is how many of the newest backup folders stay after an install, its own included. The
	// folder the install manifest names stays as well, however old it is.
	KeptBackups = 3
	// clockSlack is how far a backup may lie in the future before its time counts as wrong.
	clockSlack = time.Minute

	backupPrefix = ".praetor-workstation-backup-"

	// rolledBackMarker is the file an install writes into its backup when it failed and every target is as it
	// was before. Such a backup does not count among the newest, and a removal run takes it.
	rolledBackMarker = "install-rolled-back"
	// rollbackFailedMarker is the file for a failed install whose rollback failed as well. Such a backup stays
	// and does not count either.
	rollbackFailedMarker = "install-rollback-failed"
)

// maxBackupFolders bounds how many folders one run looks at. More of them refuse the run, since the
// newest could be among those it did not see. A variable so a test can reach it.
var maxBackupFolders = 10_000

// readManifest is config.ReadInstallManifest; a test plants an install that ends between two reads.
var readManifest = config.ReadInstallManifest

// backupName is the shape os.MkdirTemp gives a backup folder: the prefix and a number, here of any length.
var backupName = regexp.MustCompile(`^` + regexp.QuoteMeta(backupPrefix) + `[0-9]+$`)

// Backup is one backup folder of an earlier install.
type Backup struct {
	Path string `json:"path"`
	// Taken is the time of the newest file of a backup, and of the folder itself for any other.
	Taken time.Time `json:"taken"`
	// Bytes is the size of the files of a backup. It is left out for any other folder.
	Bytes int64 `json:"bytes,omitempty"`
	// Keep says why the folder stays; empty for one that can go or went.
	Keep    string `json:"keep,omitempty"`
	Removed bool   `json:"removed,omitempty"`

	files  []string
	marker string
	info   os.FileInfo
	unread error
}

// BackupReport is every folder with the name of a backup beside the binaries of one install manifest.
type BackupReport struct {
	BinDir string `json:"bin_dir"`
	// Removable and RemovableBytes sum up the folders that can go and are still there.
	Removable      int   `json:"removable"`
	RemovableBytes int64 `json:"removable_bytes"`
	Removed        int   `json:"removed"`
	RemovedBytes   int64 `json:"removed_bytes"`
	// Backups is ordered from the newest to the oldest.
	Backups []Backup `json:"backups"`
}

// ListBackups reports the backup folders beside the binaries the install manifest names and removes
// nothing.
func ListBackups(ctx context.Context, manifestPath string) (BackupReport, error) {
	manifest, err := readManifest(ctx, manifestPath)
	if err != nil {
		return BackupReport{}, fmt.Errorf("workstation: backups: %w", err)
	}
	backups, err := listBackups(ctx, manifest.BinDir, backupInUse(manifest))
	return backupReport(manifest.BinDir, backups), err
}

// PruneBackups removes the folders ListBackups would report without a reason to keep them. It holds the
// installation lock and reads the manifest again under it: an install may have ended in between.
func PruneBackups(ctx context.Context, manifestPath string) (report BackupReport, err error) {
	before, err := readManifest(ctx, manifestPath)
	if err != nil {
		return BackupReport{}, fmt.Errorf("workstation: backups: %w", err)
	}
	release, err := acquireLock(before.BinDir)
	if err != nil {
		return BackupReport{}, err
	}
	defer func() { err = errors.Join(err, release()) }()
	manifest, err := readManifest(ctx, manifestPath)
	if err != nil {
		return BackupReport{}, fmt.Errorf("workstation: backups: %w", err)
	}
	if manifest.BinDir != before.BinDir {
		return BackupReport{}, fmt.Errorf("workstation: backups: the manifest moved from %s to %s, run it again", before.BinDir, manifest.BinDir)
	}
	backups, err := pruneBackups(ctx, manifest.BinDir, backupInUse(manifest))
	return backupReport(manifest.BinDir, backups), err
}

// backupInUse is the backup folder a manifest names, or "".
func backupInUse(manifest config.InstallManifest) string {
	if manifest.Previous == nil {
		return ""
	}
	return manifest.Previous.Backup
}

// backupReport sums up a listing.
func backupReport(binDir string, backups []Backup) BackupReport {
	report := BackupReport{BinDir: binDir, Backups: backups}
	for i := range backups {
		switch {
		case backups[i].Removed:
			report.Removed++
			report.RemovedBytes += backups[i].Bytes
		case backups[i].Keep == "":
			report.Removable++
			report.RemovableBytes += backups[i].Bytes
		}
	}
	return report
}

// listBackups reads every folder in binDir that has the exact name of a backup, newest first, and marks
// those that stay. A link of that name is no backup and is not listed.
func listBackups(ctx context.Context, binDir, inUse string) (_ []Backup, err error) {
	bin, err := os.OpenRoot(binDir)
	if err != nil {
		return nil, fmt.Errorf("workstation: list backups: %w", err)
	}
	defer func() { err = errors.Join(err, bin.Close()) }()
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return nil, fmt.Errorf("workstation: list backups: %w", err)
	}
	var found []Backup
	for i := range entries {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("workstation: list backups: %w", err)
		}
		if !entries[i].Type().IsDir() || !backupName.MatchString(entries[i].Name()) {
			continue
		}
		if len(found) == maxBackupFolders {
			return nil, fmt.Errorf("workstation: list backups: more than %d folders in %s", maxBackupFolders, binDir)
		}
		found = append(found, inspectBackup(bin, entries[i].Name()))
	}
	slices.SortFunc(found, func(a, b Backup) int {
		return cmp.Or(b.Taken.Compare(a.Taken), cmp.Compare(b.Path, a.Path))
	})
	markKept(found, inUse, time.Now())
	return found, nil
}

// markKept gives every backup that stays its reason. found is ordered from the newest to the oldest. A folder
// that already has a reason is no backup and does not count.
func markKept(found []Backup, inUse string, now time.Time) {
	newest := 0
	for i := range found {
		if found[i].Keep != "" {
			continue
		}
		reason, counts := keepReason(&found[i], inUse, now, newest)
		found[i].Keep = reason
		if counts {
			newest++
		}
	}
}

// keepReason says why a backup stays, "" for one that can go, and whether it counts among the newest, of which
// newest are counted already. The backup of a failed install never counts, so no number of them pushes the
// backup of a complete one out.
func keepReason(backup *Backup, inUse string, now time.Time, newest int) (reason string, counts bool) {
	complete := backup.marker == ""
	switch {
	case inUse != "" && filepath.Base(backup.Path) == filepath.Base(inUse):
		return "named by the install manifest", complete
	case backup.Taken.After(now.Add(clockSlack)):
		return "dated in the future", false
	case backup.marker == rollbackFailedMarker:
		return "the rollback of its install failed", false
	case !complete || newest >= KeptBackups:
		return "", complete
	}
	return fmt.Sprintf("one of the newest %d", KeptBackups), true
}

// inspectBackup reads one folder. Only a folder that holds nothing but targets of an install, as
// backupTargets writes them, and the marker of a failed one is a backup. Where files have a numeric
// owner, it has to be this user's. Any other folder gets a reason to stay.
func inspectBackup(bin *os.Root, name string) Backup {
	backup := Backup{Path: filepath.Join(bin.Name(), name)}
	seen, err := bin.Lstat(name)
	if err != nil {
		return unreadBackup(backup, err)
	}
	backup.Taken = seen.ModTime()
	if !seen.IsDir() || !ownedByUser(seen) {
		backup.Keep = "no folder of this user"
		return backup
	}
	info, files, err := readFolder(bin, name, seen)
	if err != nil {
		return unreadBackup(backup, err)
	}
	backup.info = info
	if len(files) == 0 {
		backup.Keep = "empty"
		return backup
	}
	var newest time.Time
	var size int64
	for i := range files {
		if !backupFile(files[i]) {
			backup.Keep = "holds something an install does not write: " + files[i].Name()
			return backup
		}
		if files[i].Mode().IsRegular() {
			size += files[i].Size()
		}
		if files[i].ModTime().After(newest) {
			newest = files[i].ModTime()
		}
		backup.files = append(backup.files, files[i].Name())
	}
	backup.Taken, backup.Bytes = newest, size
	backup.marker = markersLast(backup.files)
	return backup
}

// markersLast orders the files of a backup for their removal, the markers behind the binaries, so that a removal
// that ends halfway leaves a backup that still does not count. It returns the marker that decides, "" for none.
func markersLast(files []string) string {
	slices.SortStableFunc(files, func(a, b string) int { return cmp.Compare(markerRank(a), markerRank(b)) })
	if last := files[len(files)-1]; markerRank(last) > 0 {
		return last
	}
	return ""
}

// markerRank is 0 for a name that is no marker. The marker of a failed rollback ranks highest, so it decides for
// a folder that holds both.
func markerRank(name string) int {
	return slices.Index([]string{rolledBackMarker, rollbackFailedMarker}, name) + 1
}

// openBackup opens the folder name of bin. The dot makes name a folder on the way, and os.Root opens those as
// nothing but directories: a pipe in the place is refused and not waited for. A link to a folder passes, so
// the caller compares what it got with the folder it saw.
func openBackup(bin *os.Root, name string) (*os.Root, error) { return bin.OpenRoot(name + "/.") }

// readFolder returns the state and the entries of the folder seen as name in bin, all through one handle.
func readFolder(bin *os.Root, name string, seen os.FileInfo) (info os.FileInfo, files []os.FileInfo, err error) {
	folder, err := openBackup(bin, name)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, folder.Close()) }()
	if info, err = folder.Stat("."); err != nil {
		return nil, nil, err
	}
	if !os.SameFile(info, seen) {
		return nil, nil, errors.New("another folder took its place")
	}
	names, err := folderNames(folder)
	if err != nil {
		return nil, nil, err
	}
	for i := range names {
		file, err := folder.Lstat(names[i])
		if err != nil {
			return nil, nil, err
		}
		files = append(files, file)
	}
	return info, files, nil
}

// folderNames lists the names in an open folder.
func folderNames(folder *os.Root) (names []string, err error) {
	listing, err := folder.Open(".")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, listing.Close()) }()
	return listing.Readdirnames(-1)
}

// unreadBackup marks a folder that could not be read. It stays, and a removal run reports it.
func unreadBackup(backup Backup, err error) Backup {
	backup.Keep = "unreadable: " + err.Error()
	backup.unread = fmt.Errorf("workstation: read backup %s: %w", backup.Path, err)
	return backup
}

// backupFile reports whether an entry is what an install writes into a backup: a file or a link with the name
// of an installation target, or a file with the name of a marker.
func backupFile(info os.FileInfo) bool {
	if markerRank(info.Name()) > 0 {
		return info.Mode().IsRegular()
	}
	if !info.Mode().IsRegular() && info.Mode().Type() != os.ModeSymlink {
		return false
	}
	return slices.Contains(allTargetNames(), strings.TrimSuffix(info.Name(), ".exe"))
}

// pruneBackups removes the backup folders that listBackups gives no reason to stay, for a caller that
// holds the installation lock. It returns the whole listing with the removed ones marked. A folder
// that cannot be read or removed is reported, and the others still go.
func pruneBackups(ctx context.Context, binDir, inUse string) (backups []Backup, err error) {
	backups, err = listBackups(ctx, binDir, inUse)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(binDir)
	if err != nil {
		return backups, fmt.Errorf("workstation: remove backups: %w", err)
	}
	var failures error
	for i := range backups {
		if err := ctx.Err(); err != nil {
			failures = errors.Join(failures, fmt.Errorf("workstation: remove backups: %w", err))
			break
		}
		failures = errors.Join(failures, backups[i].unread)
		if backups[i].Keep != "" {
			continue
		}
		if err := removeBackup(root, backups[i]); err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		backups[i].Removed = true
	}
	return backups, errors.Join(failures, root.Close())
}

// beforeLastLook runs between the removal of the files and the last look; a test puts something in the
// place of the folder there.
var beforeLastLook = func() {}

// removeBackup removes the files that were listed, then the folder. It opens the folder first and closes it
// last: while it is open, no new folder can get its identity, so each look at the name tells whether it still
// leads there. What was put in the place is refused, a folder, a link or a pipe, and so is a folder whose
// time changed since the listing. What takes the name between the last look and the removal goes in its stead when
// it is a file, a link, a pipe or an empty folder. It never descends: a folder with an entry in it makes the
// last step fail and stays.
func removeBackup(bin *os.Root, backup Backup) (err error) {
	name := filepath.Base(backup.Path)
	defer func() {
		if err != nil {
			err = fmt.Errorf("workstation: remove backup %s: %w", name, err)
		}
	}()
	folder, err := openBackup(bin, name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, folder.Close()) }()
	opened, err := folder.Stat(".")
	if err := sameFolder(backup.info)(opened, err); err != nil {
		return err
	}
	if !opened.ModTime().Equal(backup.info.ModTime()) {
		return errors.New("it changed since it was listed")
	}
	if err := sameFolder(opened)(bin.Lstat(name)); err != nil {
		return err
	}
	for i := range backup.files {
		if err := folder.Remove(backup.files[i]); err != nil {
			return err
		}
	}
	beforeLastLook()
	if err := sameFolder(opened)(bin.Lstat(name)); err != nil {
		return err
	}
	return bin.Remove(name)
}

// sameFolder checks the result of a stat against the folder that was listed.
func sameFolder(listed os.FileInfo) func(os.FileInfo, error) error {
	return func(found os.FileInfo, err error) error {
		if err == nil && !os.SameFile(found, listed) {
			return errors.New("something else than the folder listed stands there")
		}
		return err
	}
}

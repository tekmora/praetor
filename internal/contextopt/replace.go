package contextopt

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// ReplaceOptions binds a write to observed contents or explicit absence. Mode is
// a permission ceiling unless VerifiedExecutable requests the exact mode of a script.
type ReplaceOptions struct {
	Expected []byte
	Exists   bool
	Mode     os.FileMode
	// ExpectedLimit raises only the prior snapshot read bound for a bounded recovery.
	ExpectedLimit int64
	// VerifiedExecutable permits mode 0755 for a shebang script from a verified source.
	VerifiedExecutable bool
	// KeepAccess publishes a verified script with the permission bits of the file it replaces,
	// capped by Mode, as every other replacement does, instead of with Mode itself. It gives
	// the replacement up with ErrAccessWouldChange when the new file would have another owner,
	// group, access list or number of hard links, or when the platform does not tell
	// (comparesAccess).
	KeepAccess bool
}

// ErrStageRefused and ErrAccessWouldChange mark a replacement that was given up with the old file
// untouched and no pending file left, so another way of writing may follow.
var (
	// ErrSnapshotChanged means comparison failed before publication. Only
	// this conflict is safe to retry after observing the new contents.
	ErrSnapshotChanged = errors.New("snapshot changed before replacement")
	// ErrStageRefused: the directory takes no new file.
	ErrStageRefused = errors.New("the directory takes no new file")
	// ErrAccessWouldChange: the new file is not proven to be as reachable as the old one (KeepAccess).
	ErrAccessWouldChange = errors.New("a new file would not keep the owner, group, hard links and extended attributes, such as an access list")
)

// ReplaceSnapshot publishes bounded UTF-8 text through a pinned parent directory.
// Cooperative writers serialize on that directory (LockDirectory: the writers of one process
// take turns, and another process's writer is waited for within DirectoryLockBudget);
// replacement checks the prior
// snapshot again before rename. External writers can still race the final check.
// Creation uses an exclusive hard link and never replaces an existing name.
// Any failure once the staging entry exists retains the staged bytes under the
// private .pending name the error reports, so the partial write can be found and
// recovered; only a decided publish drops them.
func ReplaceSnapshot(ctx context.Context, path string, data []byte, options ReplaceOptions) (err error) {
	if err := validateReplacement(ctx, data, options); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, MaxDuration)
	defer cancel()
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := validatePath(abs); err != nil {
		return err
	}
	root, err := OpenDirectory(ctx, filepath.Dir(abs))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return replaceInRoot(ctx, root, filepath.Base(abs), data, options)
}

// ReplaceRootSnapshot is ReplaceSnapshot for a flat name inside an already pinned
// directory. The caller owns how that directory was opened, so a writer that must stay
// confined below a repository root can pin the directory through that root first and
// still publish through the one locked compare-and-swap implementation.
func ReplaceRootSnapshot(ctx context.Context, root *os.Root, name string, data []byte, options ReplaceOptions) error {
	if root == nil || !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return errors.New("snapshot replacement requires a pinned directory and a flat filename")
	}
	if err := validatePath(name); err != nil {
		return err
	}
	if err := validateReplacement(ctx, data, options); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, MaxDuration)
	defer cancel()
	return replaceInRoot(ctx, root, name, data, options)
}

// replaceInRoot is the locked compare-and-swap publish shared by ReplaceSnapshot and
// ReplaceRootSnapshot: it serializes on root, re-checks the prior snapshot, stages the
// replacement and publishes it.
func replaceInRoot(ctx context.Context, root *os.Root, name string, data []byte, options ReplaceOptions) (err error) {
	if options.KeepAccess && !comparesAccess {
		return ErrAccessWouldChange
	}
	unlock, err := LockDirectory(ctx, root)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	mode, err := verifyReplacement(ctx, root, name, options)
	if err != nil {
		return err
	}
	stage := ".praetor-" + rand.Text() + ".pending"
	file, err := stageSnapshot(ctx, root, stage, data)
	if err != nil {
		return fmt.Errorf("stage snapshot (inspect %s): %w", stagedPath(root, stage), err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	err = publishSnapshot(ctx, root, name, stage, file, mode, options)
	if errors.Is(err, ErrAccessWouldChange) {
		return withdrawStage(root, stage, err)
	}
	if err != nil {
		return fmt.Errorf("publish snapshot (inspect %s): %w", stagedPath(root, stage), err)
	}
	return SyncDirectory(ctx, root)
}

// withdrawStage removes the pending file of a replacement given up for reason. A file it cannot
// remove is named, and the error is then no longer reason, so no other write hides it.
func withdrawStage(root *os.Root, stage string, reason error) error {
	if err := root.Remove(stage); err != nil {
		return fmt.Errorf("%s; remove the pending file %s: %w", reason.Error(), stagedPath(root, stage), err)
	}
	return reason
}

// verifyAccess compares the sealed stage with the file it would replace.
func verifyAccess(root *os.Root, name string, stage *os.File) (err error) {
	old, err := openSource(root, name)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, old.Close()) }()
	same, err := sameAccess(old, stage)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrAccessWouldChange, err)
	}
	if !same {
		return ErrAccessWouldChange
	}
	return nil
}

// stagedPath names the staging entry the way the operator has to look for it. Every
// publisher reports a retained partial write through this one form (HISS-19); an error
// that names the target ledger instead leaves an orphan nothing can identify, because the
// staging name is random and the audit only knows the five ledger names.
func stagedPath(root *os.Root, stage string) string {
	return filepath.Join(root.Name(), stage)
}

// CreateRootSnapshot writes bounded UTF-8 text under name inside an already pinned
// directory, and only when that name is still free. The content is staged under a private
// random name, written and synced there, and published with an exclusive hard link, so no
// reader and no concurrent creator ever observes name holding a half-written file: it is
// either absent or complete. It reports whether this call published it; losing the race to
// another creator is not an error, because the file that won is the file this call would
// have written. An existing name is left byte-for-byte alone.
func CreateRootSnapshot(ctx context.Context, root *os.Root, name string, data []byte, mode os.FileMode) (created bool, err error) {
	if err := validateReplacement(ctx, data, ReplaceOptions{Mode: mode}); err != nil {
		return false, err
	}
	if root == nil || !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return false, errors.New("snapshot creation requires a pinned directory and a flat filename")
	}
	if err := validatePath(name); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, MaxDuration)
	defer cancel()
	stage := ".praetor-" + rand.Text() + ".pending"
	file, err := stageSnapshot(ctx, root, stage, data)
	if err != nil {
		return false, fmt.Errorf("stage snapshot %s (inspect %s): %w", name, stagedPath(root, stage), err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	if err := sealStage(ctx, file, mode); err != nil {
		return false, fmt.Errorf("publish snapshot %s (inspect %s): %w", name, stagedPath(root, stage), err)
	}
	created, err = linkStagedSnapshot(root, name, stage)
	if err != nil {
		return false, fmt.Errorf("publish snapshot %s (inspect %s): %w", name, stagedPath(root, stage), err)
	}
	return created, SyncDirectory(ctx, root)
}

// validateReplacement bounds both the new text and the recovery snapshot expectation.
func validateReplacement(ctx context.Context, data []byte, options ReplaceOptions) error {
	if ctx == nil {
		return errors.New("snapshot replacement requires a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateReplacementLimits(data, options); err != nil {
		return err
	}

	if err := validateReplacementMode(data, options); err != nil {
		return err
	}
	if !options.Exists && len(options.Expected) != 0 {
		return errors.New("absent snapshot cannot have expected content")
	}
	return errors.Join(validateText(data), validateText(options.Expected))
}

// verifiedScriptMode is the exact mode reserved for executable distribution scripts.
const verifiedScriptMode os.FileMode = 0o755

// validateReplacementMode restricts exact executable mode to explicitly verified scripts.
func validateReplacementMode(data []byte, options ReplaceOptions) error {
	if options.VerifiedExecutable {
		if options.Mode != verifiedScriptMode || !bytes.HasPrefix(data, []byte("#!")) {
			return errors.New("verified executable replacement requires a shebang script and mode 0755")
		}
		return nil
	}
	if options.Mode == 0 || options.Mode&^0o644 != 0 {
		return errors.New("snapshot mode must be nonzero owner read/write and optional group/other read bits")
	}
	return nil
}

// validateReplacementLimits bounds new bytes independently from the prior recovery snapshot.
func validateReplacementLimits(data []byte, options ReplaceOptions) error {
	if options.ExpectedLimit < 0 || options.ExpectedLimit > MaxTotalBytes {
		return fmt.Errorf("snapshot expectation limit must be 0..%d bytes", MaxTotalBytes)
	}
	if len(data) > MaxSourceBytes || int64(len(options.Expected)) > replacementReadLimit(options) {
		return fmt.Errorf("snapshot replacement exceeds %d bytes", MaxSourceBytes)
	}
	return nil
}

// replacementReadLimit preserves the default bound unless a recovery explicitly raises it.
func replacementReadLimit(options ReplaceOptions) int64 {
	if options.ExpectedLimit == 0 {
		return MaxSourceBytes
	}
	return options.ExpectedLimit
}

// verifyReplacement checks identity and expected bytes through the shared snapshot copy.
func verifyReplacement(ctx context.Context, root *os.Root, name string, options ReplaceOptions) (os.FileMode, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) && !options.Exists {
		return options.Mode, nil
	}
	if err != nil {
		return 0, err
	}
	if !options.Exists {
		return 0, fmt.Errorf("snapshot already exists: %s", name)
	}
	var current bytes.Buffer
	_, err = snapshotRootCopy(ctx, root, name, &current, replacementReadLimit(options))
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(current.Bytes(), options.Expected) {
		return 0, fmt.Errorf("%w: %s", ErrSnapshotChanged, name)
	}
	if options.VerifiedExecutable && !options.KeepAccess {
		return options.Mode, nil
	}
	return options.Mode & info.Mode().Perm(), nil
}

func stageSnapshot(ctx context.Context, root *os.Root, name string, data []byte) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrPermission) {
		return nil, fmt.Errorf("%w: %w", ErrStageRefused, err)
	}
	if err != nil {
		return nil, err
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Sync()); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	return file, nil
}

// publishSnapshot seals the staged file before rename or link. A failed link cleanup
// can leave both names on the published inode, so only an unpublished stage is re-privatized.
func publishSnapshot(ctx context.Context, root *os.Root, name, stage string, file *os.File, mode os.FileMode, options ReplaceOptions) (err error) {
	if _, err := verifyReplacement(ctx, root, name, options); err != nil {
		return err
	}
	var created bool
	defer func() {
		if err != nil && !created {
			err = errors.Join(err, file.Chmod(0o600))
		}
	}()
	if err := sealStage(ctx, file, mode); err != nil {
		return err
	}
	if options.KeepAccess {
		if err := verifyAccess(root, name, file); err != nil {
			return err
		}
	}
	// A per-call observer can sample the sealed stage at the last boundary before
	// publication. Cancellation here races the rename or link, as it does for any caller.
	if observe, ok := ctx.Value((*ReplaceOptions)(nil)).(func(string)); ok {
		observe(stagedPath(root, stage))
	}
	if options.Exists {
		return root.Rename(stage, name)
	}
	created, err = linkStagedSnapshot(root, name, stage)
	if err != nil {
		return err
	}
	if !created {
		return fmt.Errorf("snapshot already exists: %s", name)
	}
	return nil
}

// sealStage makes the staged bytes and their published mode durable while the file still
// has no name a reader can reach, so every publish links a file that is already complete.
func sealStage(ctx context.Context, file *os.File, mode os.FileMode) error {
	return errors.Join(ctx.Err(), file.Chmod(mode), file.Sync())
}

// linkStagedSnapshot publishes the staged entry under name with an exclusive hard link.
// It is the one create path ReplaceSnapshot and CreateRootSnapshot both take (HISS-19);
// two copies of it drifted apart on exactly the two questions below.
//
// It reports whether this call published name. os.ErrExist is not a failure: another
// creator won the race, and the file that won is the file this call would have written.
// A decided outcome, published or lost, drops the staging entry; a link that failed for
// any other reason leaves it, because the staged bytes are then the only complete copy
// and the caller names them in its error.
func linkStagedSnapshot(root *os.Root, name, stage string) (bool, error) {
	linkErr := root.Link(stage, name)
	if linkErr != nil && !errors.Is(linkErr, os.ErrExist) {
		return false, fmt.Errorf("link snapshot %s: %w", name, linkErr)
	}
	return linkErr == nil, root.Remove(stage)
}

// SyncDirectory persists directory entry changes through an already pinned root.
func SyncDirectory(ctx context.Context, root *os.Root) error {
	if ctx == nil || root == nil {
		return errors.New("directory sync requires a context and pinned root")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	// Directory fsync is POSIX-only. Windows refuses it on a directory handle with
	// "Zugriff verweigert"/access denied, which failed the commit-msg live-state gate on every
	// Windows commit. Closing is the whole contract there: NTFS metadata durability does not
	// depend on a caller-issued directory flush the way a POSIX filesystem's does.
	if runtime.GOOS == "windows" {
		return dir.Close()
	}
	return errors.Join(dir.Sync(), dir.Close())
}

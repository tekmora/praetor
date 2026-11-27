// SPDX-License-Identifier: EUPL-1.2
// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>

package contextopt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/util"
)

func validateOptions(options Options) (Options, error) {
	if options.Root == "" || len(options.Sources) == 0 || len(options.Sources) > MaxSources {
		return Options{}, fmt.Errorf("explicit root and 1..%d sources required", MaxSources)
	}
	root, err := filepath.Abs(options.Root)
	if err != nil {
		return Options{}, err
	}
	if err := validatePath(root); err != nil {
		return Options{}, err
	}
	selected := Options{Root: root, Sources: make([]string, len(options.Sources))}
	// A source is an identity compared against the compiler's vendor targets, which are
	// slash paths (".cursor/rules/hiss-invariants.mdc"), not a host path. Normalising here
	// means a Windows user's backslash spelling names the same source and still matches
	// drift detection, instead of being judged -- and compared -- in a different form.
	// filepath.ToSlash is a no-op where the separator is already '/'.
	for i := range options.Sources {
		selected.Sources[i] = filepath.ToSlash(options.Sources[i])
	}
	if err := validateSources(selected.Sources); err != nil {
		return Options{}, err
	}
	return selected, nil
}

func validateSources(sources []string) error {
	seen := make(map[string]bool)
	for i := 0; i < len(sources); i++ {
		name := sources[i]
		if err := validatePath(name); err != nil {
			return err
		}
		// Cleanliness is judged with slash semantics, since the name is now in slash form:
		// filepath.Clean returns backslashes on Windows and never equalled a slash name, so
		// every documented spelling was refused. filepath.IsLocal is kept because containment
		// is a host question, and it is what still rejects an escaping or drive-qualified name.
		if !filepath.IsLocal(name) || path.Clean(name) != name || name == "." || seen[name] {
			return fmt.Errorf("source %d must be a unique clean relative file path", i+1)
		}
		seen[name] = true
	}
	return nil
}

func validatePath(path string) error {
	if path == "" || len(path) > MaxPathBytes || !utf8.ValidString(path) || strings.ContainsFunc(path, unicode.IsControl) {
		return fmt.Errorf("path must be nonempty UTF-8 without controls, at most %d bytes", MaxPathBytes)
	}
	// Count components across every separator the host accepts. Splitting on
	// filepath.Separator alone split only on '\' on Windows, which also accepts '/', so
	// "x/x/.../x" counted as one component and the depth bound never fired: a fail-open
	// input bound. Sources are normalised to slash form before reaching here, which would
	// have made the bound unreachable for every source on Windows. ToSlash is a no-op on
	// POSIX, where '\' is an ordinary filename character and must not be counted.
	if len(strings.Split(filepath.ToSlash(path), "/")) > MaxPathDepth {
		return fmt.Errorf("path exceeds %d components", MaxPathDepth)
	}
	return nil
}

// openDirectory pins a directory the caller names as its own confinement root.
//
// The named directory is the boundary. Its ancestry is the operator's filesystem, not praetor's
// threat surface, and treating it as hostile had a concrete cost: macOS ships /var and /tmp as
// symlinks, so rejecting a symlinked ancestor rejected every path under the platform's own
// temporary directory and left 30 of 56 packages unable to run there at all (#109). An attacker
// who controls /var does not need a symlink to defeat this.
//
// Strictness moves to where the untrusted content actually is. Everything *below* a root is
// walked component by component with no symlink tolerated -- see OpenDirectoryIn -- and the
// os.Root returned here confines every subsequent open to this subtree.
func openDirectory(ctx context.Context, absolute string) (*os.Root, error) {
	anchor, leaf, err := resolveDirectoryAnchor(ctx, absolute)
	if err != nil {
		return nil, err
	}
	root, err := openCheckedRoot(ctx, anchor)
	if err != nil || leaf == "" {
		return root, err
	}
	child, err := walkComponents(ctx, root, []string{leaf}, childDirectory)
	if errors.Is(util.SoleCause(err), errNotDirectoryComponent) {
		return nil, fmt.Errorf("confinement root must be a directory, never a symlink: %s", absolute)
	}
	return child, err
}

// resolveDirectoryAnchor resolves only the operator-supplied ancestry. A filesystem
// root is its own anchor and has no named leaf to acquire relative to it.
func resolveDirectoryAnchor(ctx context.Context, absolute string) (anchor, leaf string, err error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if err := validatePath(absolute); err != nil {
		return "", "", err
	}
	parent := filepath.Dir(absolute)
	if parent == absolute {
		return absolute, "", nil
	}
	anchor, err = util.CheckedIO(ctx, func() (string, error) { return filepath.EvalSymlinks(parent) })
	if err != nil {
		return "", "", err
	}
	if err := validatePath(anchor); err != nil {
		return "", "", err
	}
	return anchor, filepath.Base(absolute), nil
}

// openCheckedRoot releases the confinement root if its acquisition finishes late.
func openCheckedRoot(ctx context.Context, path string) (*os.Root, error) {
	root, err := util.CheckedIO(ctx, func() (*os.Root, error) { return os.OpenRoot(path) })
	if err != nil && root != nil {
		return nil, errors.Join(err, root.Close())
	}
	return root, err
}

// OpenDirectoryIn pins root/rel, with root as the confinement boundary.
//
// The root's ancestry is resolved once; every component of rel is then walked strictly, so a
// symlink introduced inside the tree under audit is rejected rather than followed. That is the
// direction that matters. Repository content is attacker-influenceable; the operator's own
// filesystem above the root is not, and conflating the two is what #109 was.
//
// Prefer this over OpenDirectory wherever the caller already holds a root and a path beneath it.
func OpenDirectoryIn(ctx context.Context, root, rel string) (*os.Root, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context is required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	parts, err := relativeComponents(rel)
	if err != nil {
		return nil, err
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	current, err := openDirectory(ctx, absRoot)
	if err != nil {
		return nil, err
	}
	return walkComponents(ctx, current, parts, childDirectory)
}

// relativeComponents splits a root-relative path into the components to walk.
//
// An over-deep path is refused rather than truncated: walking a prefix would return a root for
// a directory the caller never named. HISS-02 bounds the loop; it does not license a different
// answer than the one asked for.
func relativeComponents(rel string) ([]string, error) {
	if !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("path %q must stay inside the confinement root", rel)
	}
	parts := strings.Split(filepath.Clean(rel), string(filepath.Separator))
	if len(parts) > MaxPathDepth {
		return nil, fmt.Errorf("path exceeds %d components: %q", MaxPathDepth, rel)
	}
	return parts, nil
}

// directoryHandle covers the two owned directory handles used in component walks.
type directoryHandle interface {
	*os.Root | *SnapshotDirectory
	Close() error
}

// walkComponents descends each component strictly, closing whichever handle it does not return.
func walkComponents[D directoryHandle](ctx context.Context, current D, parts []string, open func(context.Context, D, string) (D, error)) (D, error) {
	for i := 0; i < len(parts) && i < MaxPathDepth; i++ {
		if parts[i] == "" || parts[i] == "." {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, errors.Join(err, current.Close())
		}
		next, openErr := open(ctx, current, parts[i])
		if err := errors.Join(openErr, current.Close(), ctx.Err()); err != nil {
			if next != nil {
				err = errors.Join(err, next.Close(), ctx.Err())
			}
			return nil, err
		}
		current = next
	}
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(err, current.Close())
	}
	return current, nil
}

var errNotDirectoryComponent = errors.New("path component must be a directory, never a symlink")

func childDirectory(ctx context.Context, parent *os.Root, name string) (*os.Root, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before, err := util.CheckedIO(ctx, func() (os.FileInfo, error) { return parent.Lstat(name) })
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		return nil, errNotDirectoryComponent
	}
	child, err := util.CheckedIO(ctx, func() (*os.Root, error) { return parent.OpenRoot(name) })
	if err != nil {
		if child != nil {
			err = errors.Join(err, child.Close(), ctx.Err())
		}
		return nil, err
	}
	after, err := util.CheckedIO(ctx, func() (os.FileInfo, error) { return child.Stat(".") })
	if err == nil {
		var same bool
		same, err = util.CheckedIO(ctx, func() (bool, error) { return os.SameFile(before, after), nil })
		if err == nil && !same {
			err = fmt.Errorf("directory changed while opening")
		}
	}
	if err != nil {
		return nil, errors.Join(err, child.Close(), ctx.Err())
	}
	return child, nil
}

func snapshots(ctx context.Context, options Options) ([][]byte, error) {
	data := make([][]byte, 0, len(options.Sources))
	total := 0
	for i := 0; i < len(options.Sources); i++ {
		content, err := snapshot(ctx, filepath.Join(options.Root, options.Sources[i]))
		if err != nil {
			return nil, fmt.Errorf("source %d: %w", i+1, err)
		}
		total += len(content)
		if total > MaxTotalBytes {
			return nil, fmt.Errorf("selected sources exceed %d total bytes", MaxTotalBytes)
		}
		data = append(data, content)
	}
	return data, nil
}

func snapshot(ctx context.Context, absolute string) (data []byte, err error) {
	if err := validatePath(absolute); err != nil {
		return nil, err
	}
	root, err := openDirectory(ctx, filepath.Dir(absolute))
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	name := filepath.Base(absolute)
	return snapshotRoot(ctx, root, name)
}

func snapshotRoot(ctx context.Context, root *os.Root, name string) (data []byte, err error) {
	data, err = snapshotRootBytes(ctx, root, name)
	if err != nil {
		return nil, err
	}
	if err := validateText(data); err != nil {
		return nil, err
	}
	return data, nil
}

func snapshotRootBytes(ctx context.Context, root *os.Root, name string) ([]byte, error) {
	var buffer bytes.Buffer
	if _, err := snapshotRootCopy(ctx, root, name, &buffer, MaxSourceBytes); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

// ErrSourceNotRegular identifies a source whose link or opened file is not regular.
var ErrSourceNotRegular = errors.New("source must be regular")

// snapshotRootCopy streams one regular file of at most limit bytes from a pinned
// directory into dst, rejecting symlinks, non-regular files and any change to the
// file's identity, size or modification time during the copy. dst may hold a partial
// copy when an error is returned; callers discard it.
func snapshotRootCopy(ctx context.Context, root *os.Root, name string, dst io.Writer, limit int64) (size int64, err error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	before, err := root.Lstat(name)
	if err != nil {
		return 0, err
	}
	file, err := openListedSource(ctx, root, name, before, limit)
	if err != nil {
		return 0, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	size, err = stableCopy(ctx, dst, file, before, limit)
	if err != nil {
		return 0, err
	}
	linked, err := root.Lstat(name)
	if err != nil || !os.SameFile(before, linked) {
		return 0, errors.Join(fmt.Errorf("source replaced during snapshot"), err)
	}
	return size, nil
}

// openSource opens a regular-file candidate relative to the pinned root.
func openSource(ctx context.Context, root *os.Root, name string) (*os.File, error) {
	if err := ValidateLeafName(name); err != nil {
		return nil, &os.PathError{Op: "openat", Path: name, Err: err}
	}
	parent, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	file, openErr := openLeafAt(ctx, parent, name, readLeafData)
	if err := parent.Close(); err != nil {
		if file != nil {
			err = errors.Join(err, file.Close())
		}
		return nil, errors.Join(openErr, err)
	}
	return file, openErr
}

// openListedSource enforces the listed type and size before opening the leaf without following links.
func openListedSource(ctx context.Context, root *os.Root, name string, listed os.FileInfo, limit int64) (*os.File, error) {
	if err := checkListedSource(listed, limit); err != nil {
		return nil, err
	}
	file, err := openSource(ctx, root, name)
	if err != nil {
		// A refused replacement link or device has platform-specific open errors.
		current, statErr := root.Lstat(name)
		if statErr == nil && !current.Mode().IsRegular() {
			return nil, errors.Join(ErrSourceNotRegular, err)
		}
		return nil, errors.Join(err, statErr)
	}
	return file, nil
}

// checkListedSource verifies the listed type and the byte bound before opening a leaf.
func checkListedSource(listed os.FileInfo, limit int64) error {
	if listed == nil || !listed.Mode().IsRegular() {
		return ErrSourceNotRegular
	}
	if listed.Size() < 0 {
		return fmt.Errorf("negative source size: %w", os.ErrInvalid)
	}
	if listed.Size() > limit {
		return fmt.Errorf("source exceeds %d bytes: %w", limit, util.ErrFileTooLarge)
	}
	return nil
}

func validateText(data []byte) error {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return fmt.Errorf("source must be UTF-8 text without NUL bytes")
	}
	return nil
}

// contextReader applies the capture deadline to each synchronous byte read.
type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

// Read preserves the byte count and both causes when a read finishes late.
func (r contextReader) Read(buffer []byte) (int, error) {
	return util.CheckedIO(r.ctx, func() (int, error) { return r.reader.Read(buffer) })
}

// stableRead allocates only the observed payload size. A growing file cannot enlarge
// the capture buffer before stableCopy detects that the observation has changed.
func stableRead(ctx context.Context, file *os.File, before os.FileInfo) ([]byte, error) {
	if err := checkListedSource(before, MaxSourceBytes); err != nil {
		return nil, err
	}
	data := make([]byte, before.Size())
	dst := snapshotDestination(data)
	if _, err := stableCopy(ctx, &dst, file, before, MaxSourceBytes); err != nil {
		return nil, err
	}
	return data, nil
}

// snapshotDestination fills a single pre-sized fixture array during the stable copy.
type snapshotDestination []byte

// Write rejects bytes beyond the observed size without allocating another backing array.
func (dst *snapshotDestination) Write(p []byte) (int, error) {
	n := copy(*dst, p)
	*dst = (*dst)[n:]
	if n != len(p) {
		return n, fmt.Errorf("source grew during snapshot: %w", io.ErrShortWrite)
	}
	return n, nil
}

// stableCopy copies at most limit bytes of an opened file into dst and fails unless
// exactly the size observed before opening was read and the file kept its identity,
// size and modification time throughout.
func stableCopy(ctx context.Context, dst io.Writer, file *os.File, before os.FileInfo, limit int64) (int64, error) {
	if err := checkOpenedSource(ctx, before, file); err != nil {
		return 0, err
	}
	count, err := io.Copy(dst, io.LimitReader(contextReader{ctx, file}, limit+1))
	if err != nil {
		return 0, err
	}
	after, err := statCopySource(ctx, file, before)
	if err != nil {
		return 0, err
	}
	if count > limit {
		return 0, fmt.Errorf("source exceeds %d bytes: %w", limit, util.ErrFileTooLarge)
	}
	if count != before.Size() || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return 0, fmt.Errorf("source changed during snapshot")
	}
	return count, ctx.Err()
}

// pinnedListing selects descriptor-relative identity checks for a SnapshotDirectory listing.
type pinnedListing struct{ os.FileInfo }

// ErrSourceIdentityUnavailable identifies a listing or open without the required file identity.
var ErrSourceIdentityUnavailable = errors.New("source identity unavailable")

// errSourceChangedWhileOpening identifies a mismatch between listing and copy handles.
var errSourceChangedWhileOpening = errors.New("source changed while opening")

// statCopySource preserves standard Go metadata for the os.Root snapshot identity check.
func statCopySource(ctx context.Context, file *os.File, listed os.FileInfo) (os.FileInfo, error) {
	if _, ok := listed.(pinnedListing); ok {
		return statDescriptor(ctx, file)
	}
	return util.CheckedIO(ctx, file.Stat)
}

// checkOpenedSource checks the open handle against the observation supplied by its caller.
func checkOpenedSource(ctx context.Context, listed os.FileInfo, file *os.File) error {
	opened, err := statCopySource(ctx, file, listed)
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() {
		return ErrSourceNotRegular
	}
	if pinned, ok := listed.(pinnedListing); ok {
		return pinned.checkIdentity(ctx, file, opened)
	}
	return checkStatIdentity(listed, opened)
}

// checkStatIdentity compares the standard Go stat records used by the os.Root snapshot APIs.
func checkStatIdentity(listed, opened os.FileInfo) error {
	if !os.SameFile(listed, opened) {
		return errSourceChangedWhileOpening
	}
	return nil
}

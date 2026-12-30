// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package decisions

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// An output directory holds two folders of records:
//
//	decisions/adr/                  the export: the records of the last export
//	.served/<digest>/decisions/adr/ one folder per set of records, for decisions serve
//
// Both are built complete under another name and then renamed into place. No file below a folder in place is written or removed; a folder
// that was replaced stays for corpusRetention. decided-mcp reads no name that begins with a dot, so a server on the output directory sees
// the export alone.
const (
	exportFolder  = "decisions"
	recordFolder  = "adr"
	servedFolder  = ".served"
	exportBuild   = ".decisions.new-"
	exportRetired = ".decisions.old-"
	servedBuild   = ".new-"
	servedDiscard = ".old-"
)

const (
	// maxServeLifetime bounds one server. corpusRetention is longer, so the folder of a running server is not removed, unless its host
	// is suspended for days.
	maxServeLifetime = 24 * time.Hour
	// corpusRetention is how long a folder stays after the last server start on it, or after an export replaced it.
	corpusRetention = 7 * 24 * time.Hour
	// generationCopies bounds the folders of one set of records: a further one is made only when an earlier one holds something else.
	generationCopies = 8
	// restoreTimeout bounds the step that puts the old export folder back after a failed rename.
	restoreTimeout = 5 * time.Second
)

// On Windows a file that a reader has open cannot be removed, and its folder cannot be renamed. A change waits, a second at most.
const (
	readerAttempts = 50
	readerPause    = 20 * time.Millisecond
)

// generationName matches the folders that publishGeneration makes.
var generationName = regexp.MustCompile(`^[0-9a-f]{32}(-[1-7])?$`)

// errNoExchange marks a platform without a call that swaps two names.
var errNoExchange = errors.New("no exchange of two names on this platform")

// corpusOps are the calls that change the disk; tests replace one to make it fail.
type corpusOps struct {
	write    func(root *os.Root, name string, data []byte, mode os.FileMode) error
	rename   func(root *os.Root, from, to string) error
	remove   func(root *os.Root, name string) error
	exchange func(root *os.Root, a, b string) error
	warn     *log.Logger
}

// diskOps are the calls of an export on a real disk.
func diskOps() corpusOps {
	return corpusOps{write: createFile, rename: (*os.Root).Rename, remove: (*os.Root).RemoveAll, exchange: exchangeNames,
		warn: log.New(os.Stderr, "decision corpus: ", 0)}
}

// createFile writes a new file. A name that is there is an error: where the filesystem ignores case, two records can share one.
func createFile(root *os.Root, name string, data []byte, mode os.FileMode) (err error) {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	_, err = file.Write(data)
	return err
}

// move renames from to to below root.
func (o corpusOps) move(ctx context.Context, root *os.Root, from, to string) error {
	if err := whileRead(ctx, runtime.GOOS, func() error { return o.rename(root, from, to) }); err != nil {
		return fmt.Errorf("move corpus folder %s to %s: %w", from, to, err)
	}
	return nil
}

// discard removes name below root with everything in it. A name that is gone is no error.
func (o corpusOps) discard(ctx context.Context, root *os.Root, name string) error {
	if err := whileRead(ctx, runtime.GOOS, func() error { return o.remove(root, name) }); err != nil {
		return fmt.Errorf("remove corpus folder %s: %w", name, err)
	}
	return nil
}

// warning reports what did not stop the export. A nil error is not reported.
func (o corpusOps) warning(err error) {
	if err != nil {
		o.warn.Printf("warning: %v", err)
	}
}

// whileRead repeats change as long as Windows refuses it because a reader has a file open.
func whileRead(ctx context.Context, goos string, change func() error) error {
	var err error
	for range readerAttempts {
		if err = change(); !util.WindowsFileInUse(err, goos) {
			return err
		}
		if waitErr := admission.SleepContext(ctx, readerPause); waitErr != nil {
			return errors.Join(err, waitErr)
		}
	}
	return err
}

// withCorpus runs change on the output directory while no other export or server start changes it. change reads the sources, so the last
// writer has the newest records.
func withCorpus(ctx context.Context, outDir string, change func(base *os.Root) error) (err error) {
	if err := contextopt.EnsureDirectory(ctx, outDir, 0o755); err != nil {
		return err
	}
	base, err := contextopt.OpenDirectory(ctx, outDir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, base.Close()) }()
	unlock, err := lockCorpus(ctx, outDir, base)
	if err != nil {
		return fmt.Errorf("wait for another export: %w", err)
	}
	defer func() { err = errors.Join(err, unlock()) }()
	return change(base)
}

// listFolder lists the folder name below root. It lists nothing where name is missing or no folder.
func listFolder(root *os.Root, name string) ([]os.DirEntry, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) || err == nil && !info.IsDir() {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect corpus folder %s: %w", name, err)
	}
	entries, err := readEntries(root, name)
	if err != nil {
		return nil, fmt.Errorf("list corpus folder %s: %w", name, err)
	}
	return entries, nil
}

// holdsCorpus reports whether folder below root holds the record folder with the records, and nothing else.
func holdsCorpus(root *os.Root, folder string, records []exportedRecord) (bool, error) {
	top, err := listFolder(root, folder)
	if err != nil || len(top) != 1 || top[0].Name() != recordFolder || !top[0].IsDir() {
		return false, err
	}
	return holdsRecords(root, filepath.Join(folder, recordFolder), records)
}

// holdsRecords reports whether folder holds one file for each record and no more: each with its content, and each name spelled as here,
// also where the filesystem ignores case.
func holdsRecords(root *os.Root, folder string, records []exportedRecord) (bool, error) {
	entries, err := listFolder(root, folder)
	if err != nil || len(entries) != len(records) {
		return false, err
	}
	contents := make(map[string][]byte, len(records))
	for i := 0; i < len(records) && i < MaxRecords; i++ {
		contents[records[i].name] = records[i].content
	}
	for i := 0; i < len(entries) && i < MaxRecords; i++ {
		content, known := contents[entries[i].Name()]
		if !known {
			return false, nil
		}
		same, err := holdsRecord(root, filepath.Join(folder, entries[i].Name()), content)
		if err != nil || !same {
			return false, err
		}
	}
	return true, nil
}

// holdsRecord reports whether path is a regular file with the content. One that cannot be opened does not hold it.
func holdsRecord(root *os.Root, path string, content []byte) (bool, error) {
	info, err := root.Lstat(path)
	if err != nil {
		return false, fmt.Errorf("inspect corpus record %s: %w", path, err)
	}
	if !info.Mode().IsRegular() || info.Size() != int64(len(content)) {
		return false, nil
	}
	data, err := root.ReadFile(path)
	if errors.Is(err, os.ErrPermission) {
		return false, nil // a new folder takes the place of one that cannot be read
	}
	if err != nil {
		return false, fmt.Errorf("read corpus record %s: %w", path, err)
	}
	return bytes.Equal(data, content), nil
}

// writeCorpus makes folder below root with the records in it. folder must not exist.
func writeCorpus(ctx context.Context, ops corpusOps, root *os.Root, folder string, records []exportedRecord) error {
	for _, dir := range []string{folder, filepath.Join(folder, recordFolder)} {
		if err := makeServedFolder(root, dir); err != nil {
			return fmt.Errorf("create corpus folder %s: %w", dir, err)
		}
	}
	for i := 0; i < len(records) && i < MaxRecords; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := ops.write(root, filepath.Join(folder, recordFolder, records[i].name), records[i].content, 0o644); err != nil {
			return fmt.Errorf("write corpus record %s: %w", records[i].name, err)
		}
	}
	return nil
}

// replaceExport puts the records in the place of the export folder below base, and writes nothing when it holds them already. A failure
// leaves the export folder as it was, except where renameAside has to remove it first.
func replaceExport(ctx context.Context, ops corpusOps, base *os.Root, records []exportedRecord) error {
	same, err := holdsCorpus(base, exportFolder, records)
	if err != nil || same {
		return err
	}
	build := exportBuild + rand.Text()
	err = writeCorpus(ctx, ops, base, build, records)
	if err == nil {
		err = swapExport(ctx, ops, base, build)
	}
	if err != nil {
		return errors.Join(err, ops.discard(ctx, base, build))
	}
	ops.warning(sweep(ctx, ops, base, exportLeftovers, ""))
	return nil
}

// swapExport puts build in the place of the export folder and retires what was there. Linux exchanges the two names in one step where
// the kernel and the filesystem can. Elsewhere two renames leave a moment without the folder.
func swapExport(ctx context.Context, ops corpusOps, base *os.Root, build string) error {
	info, err := base.Lstat(exportFolder)
	if errors.Is(err, os.ErrNotExist) {
		return ops.move(ctx, base, build, exportFolder)
	}
	if err != nil {
		return fmt.Errorf("inspect export folder: %w", err)
	}
	if info.IsDir() {
		if err := touch(base, exportFolder); err != nil {
			return err
		}
	}
	retired := exportRetired + rand.Text()
	err = ops.exchange(base, build, exportFolder)
	if err == nil {
		// The export is in place. The old folder has the name of the build now.
		ops.warning(ops.move(ctx, base, build, retired))
		return nil
	}
	if !exchangeRefused(err) {
		return fmt.Errorf("exchange the export folder: %w", err)
	}
	if !errors.Is(err, errNoExchange) {
		ops.warning(fmt.Errorf("replacing the export folder with two renames: %w", err))
	}
	return renameAside(ctx, ops, base, build, retired)
}

// exchangeRefused reports that the platform, the kernel, a system call filter or the filesystem cannot exchange two names.
func exchangeRefused(err error) bool {
	return errors.Is(err, errNoExchange) || errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EXDEV)
}

// renameAside moves the export folder away and then build to its name. When the second step fails, the old folder is moved back. A folder
// from a lower layer of an overlay, such as the image of a container, can be removed but not renamed: it is removed.
func renameAside(ctx context.Context, ops corpusOps, base *os.Root, build, retired string) error {
	err := ops.move(ctx, base, exportFolder, retired)
	if errors.Is(err, syscall.EXDEV) {
		ops.warning(fmt.Errorf("removing the export folder before the new one takes its place: %w", err))
		if err := ops.discard(ctx, base, exportFolder); err != nil {
			return err
		}
		return ops.move(ctx, base, build, exportFolder)
	}
	if err != nil {
		return err
	}
	if err := ops.move(ctx, base, build, exportFolder); err != nil {
		// The old folder goes back also when the time of the export ended.
		restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), restoreTimeout)
		defer cancel()
		return errors.Join(err, ops.move(restore, base, retired, exportFolder))
	}
	return nil
}

// touch marks now as the time from which the age of a folder counts.
func touch(root *os.Root, name string) error {
	now := time.Now()
	if err := root.Chtimes(name, now, now); err != nil {
		return fmt.Errorf("mark corpus folder %s as used: %w", name, err)
	}
	return nil
}

// leftovers tells the names that earlier calls left in a folder. dead ones go at once: the lock is held, so nobody writes them. aged ones
// go when nothing touched them for corpusRetention. discard is the dead prefix that an aged folder is renamed to before it is removed.
type leftovers struct {
	dead, aged func(name string) bool
	discard    string
}

var exportLeftovers = leftovers{
	dead:    func(name string) bool { return strings.HasPrefix(name, exportBuild) },
	aged:    func(name string) bool { return strings.HasPrefix(name, exportRetired) },
	discard: exportBuild,
}

var servedLeftovers = leftovers{
	dead: func(name string) bool {
		return strings.HasPrefix(name, servedBuild) || strings.HasPrefix(name, servedDiscard)
	},
	aged:    generationName.MatchString,
	discard: servedDiscard,
}

// sweep removes the leftovers below root, but never keep.
func sweep(ctx context.Context, ops corpusOps, root *os.Root, rule leftovers, keep string) error {
	entries, err := readEntries(root, ".")
	if err != nil {
		return fmt.Errorf("list old corpus folders in %s: %w", root.Name(), err)
	}
	var failed []error
	for i := 0; i < len(entries) && i < maxScanEntries; i++ {
		name := entries[i].Name()
		switch {
		case name == keep:
		case rule.dead(name):
			failed = append(failed, ops.discard(ctx, root, name))
		case rule.aged(name):
			failed = append(failed, removeAged(ctx, ops, root, rule, name))
		}
	}
	return errors.Join(failed...)
}

// removeAged removes name when it is old enough. It leaves its name in one step first, so no folder is ever half there under it.
func removeAged(ctx context.Context, ops corpusOps, root *os.Root, rule leftovers, name string) error {
	info, err := root.Lstat(name)
	if err != nil {
		return fmt.Errorf("inspect old corpus folder %s: %w", name, err)
	}
	if time.Since(info.ModTime()) <= corpusRetention {
		return nil
	}
	discard := rule.discard + rand.Text()
	if err := ops.move(ctx, root, name, discard); err != nil {
		return err
	}
	return ops.discard(ctx, root, discard)
}

// corpusDigest names a set of records: the same records give the same name on every host.
func corpusDigest(records []exportedRecord) string {
	hash := sha256.New()
	for i := 0; i < len(records) && i < MaxRecords; i++ {
		hash.Write(fmt.Appendf(nil, "%d:%s%d:", len(records[i].name), records[i].name, len(records[i].content)))
		hash.Write(records[i].content)
	}
	return hex.EncodeToString(hash.Sum(nil)[:16])
}

// serveCorpus returns the folder a server of the repository starts on. It holds the records of this moment and is never changed.
func serveCorpus(ctx context.Context, repo, outDir string, ops corpusOps) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, exportTimeout)
	defer cancel()
	base := corpusRoot(repo, outDir)
	var name string
	err := withCorpus(ctx, base, func(root *os.Root) error {
		records, err := readRecords(ctx, repo)
		if err != nil {
			return err
		}
		name, err = useGeneration(ctx, ops, root, records)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("export ADR decision corpus: %w", err)
	}
	return filepath.Join(base, servedFolder, name), nil
}

// useGeneration publishes the records below base, marks their folder as used and, after a new one, removes old ones.
func useGeneration(ctx context.Context, ops corpusOps, base *os.Root, records []exportedRecord) (name string, err error) {
	if err := ensureCorpusFolder(base, servedFolder); err != nil {
		return "", err
	}
	served, err := base.OpenRoot(servedFolder)
	if err != nil {
		return "", fmt.Errorf("open corpus folder %s: %w", servedFolder, err)
	}
	defer func() { err = errors.Join(err, served.Close()) }()
	name, created, err := publishGeneration(ctx, ops, served, records)
	if err != nil {
		return "", err
	}
	if err := touch(served, name); err != nil {
		return "", err
	}
	if created {
		ops.warning(sweep(ctx, ops, served, servedLeftovers, name))
	}
	return name, nil
}

// makeServedFolder makes one folder of the corpus. Its records are documents of the repository, and
// the server that reads them may run as another user, as in a container image.
func makeServedFolder(root *os.Root, name string) error {
	// #nosec G301 -- the folder holds published records and its reader is not always its owner.
	return root.Mkdir(name, 0o755)
}

// ensureCorpusFolder makes name a folder; anything else at that name is removed.
func ensureCorpusFolder(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if err == nil && info.IsDir() {
		return nil
	}
	if err == nil {
		err = root.RemoveAll(name)
	}
	if err == nil || errors.Is(err, os.ErrNotExist) {
		err = makeServedFolder(root, name)
	}
	if err != nil {
		return fmt.Errorf("create corpus folder %s: %w", name, err)
	}
	return nil
}

// holdsGeneration reports whether the folder name holds the export folder with the records and nothing else that decided-mcp would serve.
func holdsGeneration(served *os.Root, name string, records []exportedRecord) (bool, error) {
	entries, err := listFolder(served, name)
	if err != nil {
		return false, err
	}
	for i := 0; i < len(entries) && i < maxScanEntries; i++ {
		if entry := entries[i].Name(); entry != exportFolder && !strings.HasPrefix(entry, ".") {
			return false, nil
		}
	}
	return holdsCorpus(served, filepath.Join(name, exportFolder), records)
}

// publishGeneration returns the name of the folder below served that holds the records, and creates it where there is none. A folder that
// holds something else under that name, edited by hand or half written when the host stopped, stays as it is and gets a numbered sibling.
func publishGeneration(ctx context.Context, ops corpusOps, served *os.Root, records []exportedRecord) (string, bool, error) {
	digest := corpusDigest(records)
	name := digest
	for copyNumber := range generationCopies {
		if copyNumber > 0 {
			name = digest + "-" + strconv.Itoa(copyNumber)
		}
		info, err := served.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			return name, true, createGeneration(ctx, ops, served, name, records)
		}
		if err != nil {
			return "", false, fmt.Errorf("inspect corpus folder %s: %w", name, err)
		}
		if !info.IsDir() {
			continue
		}
		same, err := holdsGeneration(served, name, records)
		if err != nil || same {
			return name, false, err
		}
	}
	return "", false, fmt.Errorf("%d folders %s* in %s hold something else than the records; remove them when no server runs on them",
		generationCopies, digest, served.Name())
}

// createGeneration builds the folder of the records under another name and renames it to name when it is complete.
func createGeneration(ctx context.Context, ops corpusOps, served *os.Root, name string, records []exportedRecord) error {
	build := servedBuild + rand.Text()
	if err := makeServedFolder(served, build); err != nil {
		return fmt.Errorf("create corpus folder %s: %w", build, err)
	}
	err := writeCorpus(ctx, ops, served, filepath.Join(build, exportFolder), records)
	if err == nil {
		err = ops.move(ctx, served, build, name)
	}
	if err != nil {
		return errors.Join(err, ops.discard(ctx, served, build))
	}
	return nil
}

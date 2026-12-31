// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/state"
	"github.com/cordanaLLM/praetor/internal/util"
)

// errCheckpointEntry identifies a conflicting entry that retrying this restore cannot repair.
var errCheckpointEntry = errors.New("the checkpoints entry is not a folder")

// One record per session, <ledger root>/.workingdir/checkpoints/<sha256(session id)[:16]>.json,
// owner-only, published through the compare-and-swap writer the state ledger uses.
const (
	checkpointDirName       = "checkpoints"
	compactionRecordVersion = 1
	maxCheckpointBytes      = 64 << 10
	// maxCheckpointFiles bounds the records kept; the oldest are removed past it.
	maxCheckpointFiles = 64
	// maxCheckpointScan bounds one prune's directory read (HISS-02).
	maxCheckpointScan = 1024
	// compactionAttempts bounds the retries of one update while other hook calls write.
	compactionAttempts = 5
	// maxCheckpointShrinks halves 50 dirty paths and 25 task rows to none with room.
	maxCheckpointShrinks = 16
	// maxNotices bounds what waits to be shown in the context.
	maxNotices = 3
)

var (
	errRecoveryIncomplete = errors.New("compaction record recovery interrupted")
	errConcurrentCreation = errors.New("compaction record created concurrently")
	checkpointFileShape   = regexp.MustCompile(`^[0-9a-f]{16}\.json$`)
	// stagedCopyShape is the name contextopt stages a replacement under and keeps when the
	// publish fails.
	stagedCopyShape = regexp.MustCompile(`^\.praetor-[A-Z0-9]+\.pending$`)
)

// compactionRecord is one session's checkpoint and loop state.
type compactionRecord struct {
	Version    int                   `json:"version"`
	Client     string                `json:"client,omitempty"`
	Checkpoint *compactionCheckpoint `json:"checkpoint,omitempty"`
	Loop       compactionLoop        `json:"loop"`
}

// compactionLoop is what the loop defence remembers. A size or fill that could not be read is
// recorded as "unavailable (reason)", never as zero.
type compactionLoop struct {
	Compactions int    `json:"compactions"`
	Run         int    `json:"consecutive_high"`
	Summary     string `json:"last_summary_chars,omitempty"`
	StartFill   string `json:"last_start_fill,omitempty"`
	// Boundary names the last transcript compaction marker whose start fill was read.
	Boundary string `json:"measured_boundary,omitempty"`
	// Measure marks a compaction whose start fill is still to be read.
	Measure bool `json:"measure_pending,omitempty"`
	// Restore marks a compaction whose tasks a per-turn restore row still has to return.
	Restore bool `json:"restore_pending,omitempty"`
	// AutoWindow is the token count before the last automatic compaction, the window a manual
	// one is measured against.
	AutoWindow int64    `json:"auto_window_tokens,omitempty"`
	Raised     []string `json:"raised,omitempty"`
	// Pending holds the lines the operator's command has not taken.
	Pending []pendingLine `json:"pending_lines,omitempty"`
	// Notices wait to be shown in the context.
	Notices []string `json:"notices,omitempty"`
}

// pendingLine is one line stored before the operator's command starts and removed only when
// that command ends with exit status 0.
type pendingLine struct {
	Line  string `json:"line"`
	Tries int    `json:"tries,omitempty"`
	// Cause is why the last try failed: fixed text and an exit status.
	Cause string `json:"cause,omitempty"`
	// Shown marks a line already put into the context.
	Shown bool `json:"shown,omitempty"`
	// Started is when the running try began; zero while none runs.
	Started time.Time `json:"try_started,omitzero"`
}

// compactionStore locates one session's record.
type compactionStore struct {
	repo, ledger, dir, path string
	shared                  bool // this linked checkout reads the main worktree state
	// say states what a write replaced; nil where a row states nothing.
	say        func(string)
	keepDamage bool // an automatic check cannot consume a pending restore
}

// sessionHash is the file-name form of a session id, the one the checkpoint session records of
// .config/lefthook/scripts/common.py use. The raw id is never stored.
func sessionHash(session string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(session)))
	return hex.EncodeToString(sum[:])[:16]
}

// openCompactionStore resolves the state folder of root (its own, else for a linked worktree
// the main one's, state.ResolveWorkingDir) and, with create, makes its checkpoints folder. A repository
// without a state folder is an error: creating a partial one would pass for a ledger. A checkpoints
// entry that is not a folder, a link inside the repository included, is an error too.
func openCompactionStore(ctx context.Context, root, session string, create bool) (compactionStore, error) {
	location, err := state.ResolveWorkingDir(ctx, root)
	if err != nil {
		return compactionStore{}, err
	}
	dir := filepath.Join(location.WorkingDir, checkpointDirName)
	store := compactionStore{repo: location.RepoDir, shared: location.IsLinked, ledger: filepath.Join(location.WorkingDir, "OPEN.md"),
		dir: dir, path: filepath.Join(dir, sessionHash(session)+".json")}
	if info, err := os.Lstat(dir); err == nil && !info.IsDir() {
		return compactionStore{}, errCheckpointEntry
	}
	if !create {
		return store, nil
	}
	if err := util.MkdirConfined(location.RepoDir, filepath.Join(state.WorkingDirName, checkpointDirName), util.SecureDirPerm); err != nil {
		return compactionStore{}, fmt.Errorf("create the checkpoints folder: %w", err)
	}
	return store, nil
}

// decodeCompactionRecord reads stored bytes. No bytes and unreadable ones are a fresh record;
// the error says which unreadable ones are about to be replaced.
func decodeCompactionRecord(data []byte, exists bool) (compactionRecord, error) {
	fresh := compactionRecord{Version: compactionRecordVersion}
	if !exists {
		return fresh, nil
	}
	var record compactionRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return fresh, fmt.Errorf("decode: %w", err)
	}
	if record.Version != compactionRecordVersion {
		return fresh, fmt.Errorf("record version %d is not %d", record.Version, compactionRecordVersion)
	}
	return record, nil
}

// encodeCompactionRecord renders record within maxCheckpointBytes. A checkpoint that escaping
// makes larger loses the later half of its dirty paths, then of its task rows, and says so.
func encodeCompactionRecord(record *compactionRecord) ([]byte, error) {
	for range maxCheckpointShrinks {
		var buffer bytes.Buffer
		encoder := json.NewEncoder(&buffer)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(record); err != nil {
			return nil, fmt.Errorf("encode the compaction record: %w", err)
		}
		if buffer.Len() <= maxCheckpointBytes {
			return buffer.Bytes(), nil
		}
		if record.Checkpoint == nil || !record.Checkpoint.shrink() {
			break
		}
	}
	return nil, fmt.Errorf("compaction record is over its %d byte bound", maxCheckpointBytes)
}

// shrink halves the dirty paths, or once there are none the task rows. It reports false when
// nothing is left to drop.
func (p *compactionCheckpoint) shrink() bool {
	const cut = "checkpoint cut to fit its size bound"
	switch {
	case len(p.Dirty) > 0:
		p.Dirty = p.Dirty[:len(p.Dirty)/2]
	case len(p.Tasks) > 0:
		p.Tasks = p.Tasks[:len(p.Tasks)/2]
	default:
		return false
	}
	if !slices.Contains(p.Notes, cut) {
		p.note(cut)
	}
	return true
}

// read returns the stored record, fresh when there is none, and why stored bytes were not
// usable.
func (s compactionStore) read(ctx context.Context) (compactionRecord, error) {
	data, exists, err := s.observe(ctx)
	if err != nil {
		return compactionRecord{Version: compactionRecordVersion}, fmt.Errorf("read the compaction record: %w", err)
	}
	return decodeCompactionRecord(data, exists)
}

// observe distinguishes an interrupted directory replacement from a new session.
func (s compactionStore) observe(ctx context.Context) ([]byte, bool, error) {
	data, exists, err := contextopt.ObserveSnapshot(ctx, s.path)
	if err != nil || exists {
		return data, exists, err
	}
	return s.confirmAbsent(ctx)
}

// confirmAbsent closes the race where recovery published its replacement
// and removed the marker after the reader first saw no record.
func (s compactionStore) confirmAbsent(ctx context.Context) ([]byte, bool, error) {
	if s.recovering() {
		return nil, false, errRecoveryIncomplete
	}
	return contextopt.ObserveSnapshot(ctx, s.path)
}

// recovering reports an interrupted replacement of a directory by a record.
func (s compactionStore) recovering() bool {
	info, err := os.Lstat(s.path + ".recovering")
	return err == nil && info.IsDir()
}

// installRecord publishes by rename. Only an empty directory needs a separate
// removal, so mark that gap before removing it and never descend into it.
func (s compactionStore) installRecord(ctx context.Context, root *os.Root, staged string) error {
	name := filepath.Base(s.path)
	marker := name + ".recovering"
	if info, err := root.Lstat(name); err == nil && info.IsDir() {
		if !s.recovering() {
			if err := root.Mkdir(marker, util.SecureDirPerm); err != nil {
				return err
			}
			if err := contextopt.SyncDirectory(ctx, root); err != nil {
				return err
			}
		}
		if err := root.Remove(name); err != nil {
			return err
		}
	}
	if err := root.Rename(staged, name); err != nil {
		return err
	}
	if err := contextopt.SyncDirectory(ctx, root); err != nil {
		return err
	}
	if s.recovering() {
		return root.Remove(marker)
	}
	return nil
}

// locked runs use while holding the lock every writer of the folder holds.
func (s compactionStore) locked(ctx context.Context, use func() error) error {
	return s.lockedRoot(ctx, func(*os.Root) error { return use() })
}

func (s compactionStore) lockedRoot(ctx context.Context, use func(*os.Root) error) (err error) {
	root, err := contextopt.OpenDirectory(ctx, s.dir)
	if err != nil {
		return fmt.Errorf("open the checkpoints folder: %w", err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	unlock, err := contextopt.LockDirectory(ctx, root)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unlock()) }()
	return use(root)
}

// maintain replaces damaged records atomically. Until the rename succeeds,
// an interrupted recovery leaves the original damage visible to the next turn.
func (s compactionStore) maintain(ctx context.Context, retry bool) (why string, err error) {
	err = s.lockedRoot(ctx, func(root *os.Root) error {
		swept := s.sweepStaged()
		why = s.damage()
		if why == "" {
			return swept
		}
		record := compactionRecord{Version: compactionRecordVersion}
		record.Loop.Restore = retry
		record.notice(replacedNotice(why))
		data, encodeErr := encodeCompactionRecord(&record)
		if encodeErr != nil {
			return errors.Join(swept, encodeErr)
		}
		name := ".praetor-" + rand.Text() + ".pending"
		made, stageErr := contextopt.CreateRootSnapshot(ctx, root, name, data, util.SecureFilePerm)
		if stageErr != nil {
			return errors.Join(swept, stageErr)
		}
		if !made {
			return errors.Join(swept, errConcurrentCreation)
		}
		return errors.Join(swept, s.installRecord(ctx, root, name))
	})
	return why, err
}

// damage says why the stored record cannot be used: "" when it can, or when there is none.
func (s compactionStore) damage() string {
	info, err := os.Lstat(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist) && s.recovering():
		return errRecoveryIncomplete.Error()
	case err != nil:
		return ""
	case !info.Mode().IsRegular():
		return "it is not a regular file"
	case info.Size() > maxCheckpointBytes:
		return fmt.Sprintf("it is over the %d byte bound", maxCheckpointBytes)
	}
	data, err := util.ReadFileLimited(s.path, maxCheckpointBytes)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return ""
	case err != nil:
		return "it cannot be read"
	case !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0:
		return "it is not text"
	}
	if _, err := decodeCompactionRecord(data, true); err != nil {
		return err.Error()
	}
	return ""
}

// sweepStaged removes the staged copies in the folder; nothing recovers a checkpoint.
func (s compactionStore) sweepStaged() error {
	entries, err := s.entries()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !stagedCopyShape.MatchString(entry.Name()) {
			continue
		}
		if err := os.Remove(filepath.Join(s.dir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove a staged copy: %w", err)
		}
	}
	return nil
}

// entries reads at most maxCheckpointScan entries of the checkpoints folder.
func (s compactionStore) entries() (entries []os.DirEntry, err error) {
	dir, err := os.Open(s.dir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	entries, err = dir.ReadDir(maxCheckpointScan)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return entries, nil
}

// writeContext is ctx for a write that follows the reads of an event: it ends with the event's
// budget, and where reading used that up the write still has recordFloor. A ctx without a deadline
// belongs to no event and leaves no budget to keep; the write has the longest one then.
func writeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	until := time.Now().Add(recordFloor)
	deadline, bounded := ctx.Deadline()
	switch {
	case !bounded:
		until = time.Now().Add(preCompactBudget)
	case deadline.After(until):
		until = deadline
	case deadline.Add(recordFloor).Before(until):
		until = deadline.Add(recordFloor)
	}
	return context.WithDeadline(context.WithoutCancel(ctx), until)
}

// keep is update for what an event found or returned: its lock waits stay inside the event's
// budget, and where reading used that up the write still has recordFloor.
func (s compactionStore) keep(ctx context.Context, change func(*compactionRecord) bool) error {
	ctx, cancel := writeContext(ctx)
	defer cancel()
	return s.update(ctx, change)
}

// update applies change to the stored record and publishes it, unless change reports that it
// left the record alone. change runs again on the newer bytes when another call wrote first.
func (s compactionStore) update(ctx context.Context, change func(*compactionRecord) bool) error {
	return s.apply(ctx, change, s.publish)
}

// apply retries only a conflict known to precede publication.
func (s compactionStore) apply(ctx context.Context, change func(*compactionRecord) bool,
	publish func(context.Context, []byte, []byte, bool) error) error {
	var failure error
	for attempt := 0; attempt < compactionAttempts && ctx.Err() == nil; attempt++ {
		data, exists, err := s.observe(ctx)
		switch {
		case errors.Is(err, contextopt.ErrSnapshotChanged):
			// A writer swapped the regular file before we could read it.
			// Spend one of the same bounded attempts on a fresh observation.
			failure = err
			continue
		case err != nil:
			return fmt.Errorf("read the compaction record: %w", err)
		}
		record, unusable := decodeCompactionRecord(data, exists)
		if unusable != nil && s.keepDamage {
			return unusable
		}
		if !change(&record) {
			return nil
		}
		// Unreadable bytes are written over by the fresh record. clearFolder removes and names
		// them first, but not where it never got the folder lock: this write then names them.
		replaced := record.noticeReplaced(unusable)
		encoded, err := encodeCompactionRecord(&record)
		if err != nil {
			return err
		}
		failure = publish(ctx, encoded, data, exists)
		if failure == nil {
			s.tell(replaced)
			return nil
		}
		if !publicationConflict(failure) {
			break // a sync or cleanup error can follow a successful publication
		}
	}
	// A failed write keeps its staged copy; a full disk would fill the folder with them. An
	// unreadable record stays for the next cleanup or write, which names it.
	sweepErr := s.locked(ctx, s.sweepStaged)
	return errors.Join(failure, sweepErr, ctx.Err())
}

// publicationConflict names only failures known to precede a publication.
func publicationConflict(err error) bool {
	return errors.Is(err, errConcurrentCreation) || errors.Is(err, contextopt.ErrSnapshotChanged)
}

// publish serializes new records and retention under one folder lock. Existing
// records keep the regular compare-and-swap writer.
func (s compactionStore) publish(ctx context.Context, encoded, data []byte, exists bool) error {
	if exists {
		return contextopt.ReplaceSnapshot(ctx, s.path, encoded, contextopt.ReplaceOptions{Expected: data, Exists: true, Mode: util.SecureFilePerm})
	}
	return s.create(ctx, encoded, contextopt.CreateRootSnapshot)
}

// create owns the folder lock for both publication and retention.
func (s compactionStore) create(ctx context.Context, encoded []byte,
	publish func(context.Context, *os.Root, string, []byte, os.FileMode) (bool, error)) error {
	return s.lockedRoot(ctx, func(root *os.Root) error {
		remove, err := s.disposable(ctx)
		if err != nil {
			return err
		}
		created, err := publish(ctx, root, filepath.Base(s.path), encoded, util.SecureFilePerm)
		if !created {
			if err != nil {
				return err
			}
			return errConcurrentCreation
		}
		// Directory sync can fail after the link already occupies a slot.
		for _, name := range remove {
			if err := root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				s.tell(fmt.Sprintf("checkpoint saved, but pruning an older record failed: %v", err))
			}
		}
		return err
	})
}

// disposable selects the oldest disposable records before admitting a new one.
// Never remove records with an unreadable format or work awaiting delivery.
func (s compactionStore) disposable(ctx context.Context) ([]string, error) {
	others, err := s.otherRecords()
	if err != nil {
		return nil, fmt.Errorf("list compaction records: %w", err)
	}
	need := len(others) - (maxCheckpointFiles - 1)
	if need <= 0 {
		return nil, nil
	}
	slices.SortFunc(others, func(a, b recordFile) int {
		if order := a.modified.Compare(b.modified); order != 0 {
			return order
		}
		return strings.Compare(a.name, b.name)
	})
	var remove []string
	for _, file := range others {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !s.delivered(file.name) {
			continue
		}
		remove = append(remove, file.name)
		if len(remove) == need {
			return remove, nil
		}
	}
	return nil, errors.New("compaction records full: no room without dropping pending or unreadable records")
}

func (s compactionStore) delivered(name string) bool {
	data, err := util.ReadFileLimited(filepath.Join(s.dir, name), maxCheckpointBytes)
	if err != nil {
		return false
	}
	record, err := decodeCompactionRecord(data, true)
	return err == nil && !record.Loop.Restore && len(record.Loop.Notices) == 0 &&
		!slices.ContainsFunc(record.Loop.Pending, pendingLine.needsSlot)
}

type recordFile struct {
	name     string
	modified time.Time
}

// otherRecords lists the record files beside this one.
func (s compactionStore) otherRecords() ([]recordFile, error) {
	entries, err := s.entries()
	if err != nil {
		return nil, err
	}
	var records []recordFile
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !checkpointFileShape.MatchString(entry.Name()) || entry.Name() == filepath.Base(s.path) {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			continue // removed by another call between the listing and here
		}
		records = append(records, recordFile{name: entry.Name(), modified: info.ModTime()})
	}
	return records, nil
}

// queue stores the line of reason as pending, once per session record, and answers it.
func (r *compactionRecord) queue(reason string, line func() string) string {
	if slices.Contains(r.Loop.Raised, reason) {
		return ""
	}
	r.Loop.Raised = append(r.Loop.Raised, reason)
	text := cutText(line(), maxStoredPathBytes)
	r.Loop.Pending = append(r.Loop.Pending, pendingLine{Line: text})
	return text
}

// notice keeps text to be shown in the context, the newest maxNotices of them.
func (r *compactionRecord) notice(text string) {
	r.Loop.Notices = append(r.Loop.Notices, cutText(text, maxStoredNoteBytes))
	r.Loop.Notices = r.Loop.Notices[max(0, len(r.Loop.Notices)-maxNotices):]
}

// replacedNotice names an unreadable record that a new one took the place of.
func replacedNotice(why string) string {
	return "the compaction record was unreadable (" + why + ") and was replaced by a new one"
}

// noticeReplaced keeps the notice of a record written over unreadable bytes and answers it, ""
// where the bytes were read.
func (r *compactionRecord) noticeReplaced(unusable error) string {
	if unusable == nil {
		return ""
	}
	text := replacedNotice(unusable.Error())
	r.notice(text)
	return text
}

// tell says text, where there is one and the row states anything.
func (s compactionStore) tell(text string) {
	if text != "" && s.say != nil {
		s.say(text)
	}
}

// pendingOf answers the stored entry of line.
func (r *compactionRecord) pendingOf(line string) *pendingLine {
	for i := range r.Loop.Pending {
		if r.Loop.Pending[i].Line == line {
			return &r.Loop.Pending[i]
		}
	}
	return nil
}

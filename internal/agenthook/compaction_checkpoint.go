// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/state"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/internal/worktree"
)

// Bounds of one checkpoint, in entries and bytes, so the record stays far below
// maxCheckpointBytes (HISS-02).
const (
	maxDirtyPaths      = 50
	maxDirtyBytes      = 200
	maxStoredRowBytes  = 600
	maxStoredPathBytes = 4096
	maxStoredNoteBytes = 300
	// unmatchedRows is how many of the newest rows return when none names this session.
	unmatchedRows   = 5
	maxSessionNames = 1024
	// The instructions file is refused past the cap a client puts on the text (Claude Code
	// cuts PreCompact output at 10,000 characters).
	// maxAnswerChars is what Claude Code takes of one hook's output before it saves it to a
	// file instead. Summary rules of maxInstructionChars and their line break fill it.
	maxAnswerChars      = 10000
	maxInstructionChars = maxAnswerChars - 1
	maxInstructionBytes = 4 * maxInstructionChars
	// gitStatusBound is how long the walk for dirty paths may take; the tasks are read
	// before it, so a slow worktree costs the dirty paths alone.
	gitStatusBound = 3 * time.Second
	// recordReserve is what the walk leaves of the event's time for the rest of the call.
	recordReserve = 2 * time.Second
	// maxCheckpointAge is how old a saved checkpoint may be and still belong to the
	// compaction a session restarts from.
	maxCheckpointAge = 30 * time.Minute
)

// builtinInstructions is the neutral summary instruction text; {max} is the summary budget.
// An operator replaces it with hooks.compaction.instructions_file.
const builtinInstructions = `Summary rules for this compaction:
1. Write the summary new from the current state. Do not carry an earlier summary forward.
2. Keep it under {max} characters.
3. Record open work as one line per item: id or title, state, next step, file paths.
4. Name files, commands and commits; quote no file contents, logs or diffs.
5. Keep each decision and limit the user gave, one line each.
6. Finished work: one line per result with its commit or path. Drop the rest.`

// compactionCheckpoint is what is saved before a compaction.
type compactionCheckpoint struct {
	CompactionID string   `json:"compaction_id,omitempty"`
	Time         string   `json:"time"`
	Trigger      string   `json:"trigger,omitempty"`
	Branch       string   `json:"branch,omitempty"`
	Head         string   `json:"head,omitempty"`
	DirtyCount   int      `json:"dirty_count"`
	DirtyRead    bool     `json:"dirty_read,omitempty"`
	Dirty        []string `json:"dirty,omitempty"`
	OpenTasks    int      `json:"open_tasks"`
	Tasks        []string `json:"tasks,omitempty"`
	// SessionTasks reports that Tasks name a worktree or branch of this session.
	SessionTasks bool   `json:"session_tasks"`
	TasksRead    bool   `json:"tasks_read"`
	Transcript   string `json:"transcript,omitempty"`
	Ledger       string `json:"ledger"`
	// LedgerBytes is the size of an OPEN.md past its read limit, 0 otherwise.
	LedgerBytes int64    `json:"ledger_over_limit_bytes,omitempty"`
	Notes       []string `json:"notes,omitempty"`
	// Used marks a checkpoint a restore already returned: it is not a later compaction's.
	Used bool `json:"used,omitempty"`
}

func (p *compactionCheckpoint) note(format string, args ...any) {
	p.Notes = append(p.Notes, cutText(fmt.Sprintf(format, args...), maxStoredNoteBytes))
}

// cutText keeps at most limit bytes of s as valid UTF-8.
func cutText(s string, limit int) string {
	if len(s) > limit {
		s = s[:limit]
	}
	return strings.ToValidUTF8(s, "")
}

// checkpoint reads the open tasks, branch, head and dirty paths as they are now. A part that
// cannot be read is noted and left out.
func (c compactionCall) checkpoint(ctx context.Context) compactionCheckpoint {
	point := compactionCheckpoint{Time: c.now.UTC().Format(time.RFC3339Nano), Trigger: cutText(c.input.Trigger, maxDirtyBytes),
		Transcript: cutText(c.input.Transcript, maxStoredPathBytes), Ledger: cutText(c.store.ledger, maxStoredPathBytes)}
	branch, head, err := state.InspectHead(ctx, c.root)
	if err != nil {
		point.note("git state unavailable: %v", err)
	}
	point.Branch, point.Head = cutText(branch, maxDirtyBytes), cutText(head, maxDirtyBytes)
	c.addTasks(ctx, &point)
	c.addDirty(ctx, &point)
	return point
}

// addDirty lists the dirty paths under gitStatusBound, or under what the event has left after
// recordReserve when that is less.
func (c compactionCall) addDirty(ctx context.Context, point *compactionCheckpoint) {
	limit := gitStatusBound
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline)-recordReserve)
	}
	if limit <= 0 {
		point.note("dirty paths unavailable: no time left for the walk")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	snapshot, err := state.InspectGit(ctx, c.root)
	if err != nil {
		point.note("dirty paths unavailable: %v", err)
		return
	}
	point.DirtyCount = snapshot.DirtyCount
	point.DirtyRead = true
	for _, row := range snapshot.DirtyPaths[:min(len(snapshot.DirtyPaths), maxDirtyPaths)] {
		point.Dirty = append(point.Dirty, cutText(strings.TrimSpace(row), maxDirtyBytes))
	}
}

// openRows reads the ledger's rows. Past the read limit they are read within the archive
// recovery bound, and the ledger's size is noted: open rows are never dropped in silence.
func (c compactionCall) openRows(ctx context.Context, point *compactionCheckpoint) ([]state.TaskItem, error) {
	items, err := state.ListTasksContext(ctx, c.root)
	if !errors.Is(err, util.ErrFileTooLarge) {
		return items, err
	}
	info, statErr := os.Stat(c.store.ledger)
	if statErr != nil {
		return nil, errors.Join(err, statErr)
	}
	point.LedgerBytes = info.Size()
	return state.ListTasksRecoveryContext(ctx, c.root)
}

// addTasks selects the pending rows naming a worktree or branch of this session, newest first;
// with none, the newest unmatchedRows rows.
func (c compactionCall) addTasks(ctx context.Context, point *compactionCheckpoint) {
	items, err := c.openRows(ctx, point)
	if err != nil {
		point.note("open tasks unavailable: %v", err)
		return
	}
	var pending []string
	for _, item := range slices.Backward(items) {
		if !item.Completed {
			pending = append(pending, item.Description)
		}
	}
	point.TasksRead, point.OpenTasks = true, len(pending)
	names, err := sessionNames(ctx, c.root, c.input.Session, point.Branch)
	if err != nil {
		point.note("session worktree record unavailable: %v", err)
	}
	var selected []string
	for _, row := range pending {
		if len(selected) < config.MaxRestoreRows && namesAny(row, names) {
			selected = append(selected, row)
		}
	}
	point.SessionTasks = len(selected) > 0
	if !point.SessionTasks {
		selected = pending[:min(len(pending), unmatchedRows)]
	}
	for _, row := range selected {
		point.Tasks = append(point.Tasks, cutText(row, maxStoredRowBytes))
	}
}

// nameSet is the names a task row may use for this session's work. A default branch name is
// left out: rows use it for everyone.
type nameSet []string

// add records a non-default worktree or branch name once, within maxSessionNames.
func (s *nameSet) add(name string) {
	if name != "" && name != "." && name != "main" && name != "master" && len(*s) < maxSessionNames && !slices.Contains(*s, name) {
		*s = append(*s, name)
	}
}

// sessionNames lists the branch the session is on, and the folder and branch of each worktree
// its checkpoint session record owns, plus the linked worktree it runs in.
func sessionNames(ctx context.Context, root, session, branch string) (nameSet, error) {
	var names nameSet
	names.add(branch)
	commonDir, err := gitCommonDir(ctx, root)
	if err != nil {
		return names, err
	}
	owned, ownedErr := sessionWorktrees(commonDir, session)
	if !util.SameDirectory(filepath.Dir(commonDir), root) {
		owned = append(owned, root)
	}
	if len(owned) == 0 {
		return names, ownedErr
	}
	trees, listErr := worktree.NewManager(root).List(ctx)
	for _, path := range owned {
		if base := filepath.Base(path); path != "" && base != string(filepath.Separator) {
			names.add(base)
		}
		for _, tree := range trees {
			if util.SameDirectory(filepath.FromSlash(tree.Path), path) {
				names.add(tree.Branch)
			}
		}
	}
	return names, errors.Join(ownedErr, listErr)
}

// sessionWorktrees reads the worktrees the checkpoint session record of session names: its
// list, and the marker file a recorder writes beside it for each one
// (.config/lefthook/scripts/common.py, session_worktrees). No record is no worktree. A file
// that cannot be read is reported and the others still count.
func sessionWorktrees(commonDir, session string) ([]string, error) {
	record := filepath.Join(filepath.FromSlash(checkpointSessionsDir), sessionHash(session))
	var paths []string
	listErr := readCheckpointRecord(commonDir, record+".json", &paths)
	if errors.Is(listErr, os.ErrNotExist) {
		listErr = nil
	}
	marked, marksErr := markedWorktrees(commonDir, record+".d")
	for _, path := range marked {
		if !slices.Contains(paths, path) {
			paths = append(paths, path)
		}
	}
	return paths[:min(len(paths), maxSessionNames)], errors.Join(listErr, marksErr)
}

// markedWorktrees reads the worktree each marker file in marks, below commonDir, names. An
// unfinished observation (checkpointPendingPrefix) names none yet.
func markedWorktrees(commonDir, marks string) (paths []string, err error) {
	names, err := checkpointMarkNames(filepath.Join(commonDir, marks))
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if strings.HasPrefix(name, checkpointPendingPrefix) {
			continue
		}
		var path *string // stays nil for a marker that names no worktree
		readErr := readCheckpointRecord(commonDir, filepath.Join(marks, name), &path)
		switch {
		case readErr != nil:
			err = errors.Join(err, readErr)
		case path == nil:
			err = errors.Join(err, fmt.Errorf("marker %s names no worktree", name))
		default:
			paths = append(paths, *path)
		}
	}
	return paths, err
}

// namesAny reports whether row uses one of names as a whole word: not as part of a longer
// name of letters, digits, '-', '_' or an internal '.'.
func namesAny(row string, names []string) bool {
	return slices.ContainsFunc(names, func(name string) bool { return containsWord(row, name) })
}

// containsWord reports whether text holds word bounded by non-name characters.
func containsWord(text, word string) bool {
	for from := 0; word != "" && from < len(text); {
		at := strings.Index(text[from:], word)
		if at < 0 {
			return false
		}
		start := from + at
		if !namePrefix(text[:start]) && !nameSuffix(text[start+len(word):]) {
			return true
		}
		from = start + 1
	}
	return false
}

// namePrefix reports whether before ends inside a name that continues into the match,
// including an internal dot after a name character (as in feat/topic.old).
func namePrefix(before string) bool {
	r, size := utf8.DecodeLastRuneInString(before)
	if nameRune(r) {
		return true
	}
	if r == '.' {
		prev, _ := utf8.DecodeLastRuneInString(before[:len(before)-size])
		return nameRune(prev)
	}
	return false
}

// nameSuffix reports whether after continues a name past the match, distinguishing an
// internal dot before a name character (feat/topic.old) from sentence punctuation (feat/topic.).
func nameSuffix(after string) bool {
	r, size := utf8.DecodeRuneInString(after)
	if nameRune(r) {
		return true
	}
	if r == '.' {
		next, _ := utf8.DecodeRuneInString(after[size:])
		return nameRune(next)
	}
	return false
}

// nameRune reports whether r is an ASCII letter, digit, '-' or '_'.
func nameRune(r rune) bool {
	return r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

// instructions is the text printed before a compaction: the operator's file, else the built-in
// one. The second value names a configured file that was not used.
func (c compactionCall) instructions() (string, string) {
	builtin := strings.ReplaceAll(builtinInstructions, "{max}", strconv.Itoa(c.settings.SummaryMaxChars))
	if c.settings.InstructionsFile == "" {
		return builtin, ""
	}
	text, err := readInstructions(c.settings.InstructionsFile)
	if err != nil {
		return builtin, "instructions file not used (" + err.Error() + "); built-in instructions printed"
	}
	return text, ""
}

func readInstructions(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%q is not an absolute path", path)
	}
	data, err := util.ReadFileLimited(path, maxInstructionBytes)
	if err != nil {
		return "", err
	}
	text := strings.TrimSpace(string(data))
	switch {
	case text == "" || !utf8.ValidString(text):
		return "", errors.New("it holds no UTF-8 text")
	case utf8.RuneCountInString(text) > maxInstructionChars:
		return "", fmt.Errorf("it is over %d characters", maxInstructionChars)
	}
	return text, nil
}

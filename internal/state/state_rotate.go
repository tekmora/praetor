package state

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// STATE.md history rotation bounds (HISS-02). Separate trigger and retention
// thresholds leave room for subsequent appends between rotations.
const (
	// stateRotateEntries and stateRotateBytes trigger a rotation when either is exceeded.
	stateRotateEntries = 200
	stateRotateBytes   = 256 << 10
	// stateKeepEntries and stateKeepBytes limit the window and target size of retained history.
	// Recent worktree markers take priority over the byte target within the snapshot cap.
	stateKeepEntries = 100
	stateKeepBytes   = 128 << 10
	// stateKeepMarkedBytes bounds the entries kept for their worktree marker alone. Half the
	// snapshot cap leaves room for the next entries.
	stateKeepMarkedBytes = contextopt.MaxSourceBytes / 2
	// maxStateEntryBytes bounds one rendered entry, so a single --log text can never
	// exceed the bound rotation keeps the log under.
	maxStateEntryBytes = 16 << 10
	// stateHistoryPrefix names the archive files in the working directory.
	stateHistoryPrefix = "STATE.history-"
	// stateHistoryStamp is the UTC timestamp in an archive name; it carries no ':' so
	// the name is valid on Windows too.
	stateHistoryStamp = "20060102T150405.000000000Z"
)

// stateRotation is the plan for one history rotation.
type stateRotation struct {
	// body is STATE.md before the new entry: the preamble and the kept entries.
	body string
	// archived holds the verbatim entries moved out in order, if any.
	archived string
	// entries counts the archived entries.
	entries int
}

// planStateRotation keeps whole entries in order. Reserve the newest entry
// for each recent worktree first, then fill the byte budget from newest to oldest.
func planStateRotation(body string) (stateRotation, error) {
	starts, err := entryOffsets(body)
	if err != nil {
		return stateRotation{}, err
	}
	if len(starts) <= stateRotateEntries && len(body) <= stateRotateBytes || len(starts) == 0 {
		return stateRotation{body: body}, nil
	}
	keep, markedBytes := recentWorktrees(body, starts, stateKeepEntries, stateKeepMarkedBytes)
	// Preserve the normal gap between rotations when retained markers alone
	// exceed the target. Only other entries can make the next archive useful. A log that
	// has no room for two more entries is rotated in any case, whatever its preamble holds.
	if len(starts) <= stateRotateEntries && len(body)-starts[0]-markedBytes <= stateRotateBytes-stateKeepBytes &&
		len(body) <= contextopt.MaxSourceBytes-2*maxStateEntryBytes {
		return stateRotation{body: body}, nil
	}
	keepRecentHistory(body, starts, keep, stateKeepBytes-markedBytes)
	var kept, archived strings.Builder
	kept.WriteString(body[:starts[0]])
	for i := range starts {
		entry := logEntry(body, starts, i)
		if keep[i] {
			kept.WriteString(entry)
		} else {
			archived.WriteString(entry)
		}
	}
	return stateRotation{body: kept.String(), archived: archived.String(), entries: len(starts) - len(keep)}, nil
}

// keepRecentHistory fills the remaining byte budget with whole entries, newest first.
func keepRecentHistory(body string, starts []int, keep map[int]bool, remaining int) {
	for i := len(starts) - 1; i >= 0 && len(starts)-i <= stateKeepEntries; i-- {
		if keep[i] {
			continue
		}
		remaining -= len(logEntry(body, starts, i))
		if remaining < 0 {
			break
		}
		keep[i] = true
	}
}

// logEntry is entry i of body, from its heading to the next one.
func logEntry(body string, starts []int, i int) string {
	end := len(body)
	if i+1 < len(starts) {
		end = starts[i+1]
	}
	return body[starts[i]:end]
}

// recentWorktrees returns the newest entry per worktree and their combined size.
// Entries without a marker count toward the window but consume no marker budget.
func recentWorktrees(body string, starts []int, window, budget int) (map[int]bool, int) {
	keep := make(map[int]bool)
	seen := make(map[string]bool)
	used := 0
	for i := len(starts) - 1; i >= 0 && len(starts)-i <= window; i-- {
		entry := logEntry(body, starts, i)
		fields := worktreeMarker.FindStringSubmatch(entry)
		if fields == nil || seen[fields[markerAt]] {
			continue
		}
		if used+len(entry) > budget {
			break
		}
		used += len(entry)
		seen[fields[markerAt]] = true
		keep[i] = true
	}
	return keep, used
}

// entryOffsets returns the byte offset of every entry heading line in body.
func entryOffsets(body string) ([]int, error) {
	offsets := make([]int, 0, stateRotateEntries+1)
	pos := 0
	for lines := 0; pos < len(body); lines++ {
		if lines >= maxScannedLines {
			return nil, fmt.Errorf("STATE.md exceeds %d lines", maxScannedLines)
		}
		next := len(body)
		if end := strings.IndexByte(body[pos:], '\n'); end >= 0 {
			next = pos + end + 1
		}
		if isEntryHeading(body[pos:next]) {
			offsets = append(offsets, pos)
		}
		pos = next
	}
	return offsets, nil
}

// archiveStateHistory publishes the rotated entries under a fresh name in the working
// directory and returns that name. The name is claimed exclusively: an existing file is
// never replaced, so archived history is only ever added, never overwritten or deleted.
func archiveStateHistory(ctx context.Context, rootPath, archived string, now time.Time) (name string, err error) {
	root, err := contextopt.OpenDirectoryIn(ctx, ledgerRoot(ctx, rootPath), WorkingDirName)
	if err != nil {
		return "", fmt.Errorf("open %s for the STATE.md history archive: %w", WorkingDirName, err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	name = stateHistoryPrefix + now.UTC().Format(stateHistoryStamp) + ".md"
	created, err := contextopt.CreateRootSnapshot(ctx, root, name, []byte(archived), 0o600)
	if err != nil {
		return "", fmt.Errorf("archive STATE.md history to %s: %w", name, err)
	}
	if !created {
		return "", fmt.Errorf("STATE.md history archive %s already exists; nothing was rotated", name)
	}
	return name, nil
}

// rotateStateHistory archives older entries once the log crosses a trigger and
// returns the body the new entry is appended to. The archive is written before STATE.md is
// replaced: a failed replacement leaves the rotated entries in both files, never in
// neither. It records the rotation on snap and in the activity text of the new entry.
func rotateStateHistory(ctx context.Context, rootPath, body string, snap *StateSnapshot, summary string) (string, string, error) {
	rotation, err := planStateRotation(body)
	if err != nil || rotation.entries == 0 {
		return rotation.body, summary, err
	}
	name, err := archiveStateHistory(ctx, rootPath, rotation.archived, snap.LastUpdated)
	if err != nil {
		return "", "", err
	}
	snap.ArchivedEntries, snap.HistoryArchive = rotation.entries, name
	return rotation.body, fmt.Sprintf("%s; archived %d entries to %s", compactActivity(summary), rotation.entries, name), nil
}

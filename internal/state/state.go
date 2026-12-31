package state

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// WorkingDirName is the canonical working directory identifier.
const WorkingDirName = ".workingdir"

// LegacyWorkingDirName is the second private scratch root an earlier Praetor layout kept beside
// WorkingDirName. Adoption ignores it by default; a repository may retire it (#641).
const LegacyWorkingDirName = ".workingdir2"

// StateSnapshot captures the active git and working directory state.
type StateSnapshot struct {
	RepoPath       string    `json:"repo_path"`
	Branch         string    `json:"branch"`
	HeadSHA        string    `json:"head_sha"`
	GitState       string    `json:"git_state"`
	Clean          bool      `json:"clean"`
	DirtyCount     int       `json:"dirty_count"`
	OpenTasks      int       `json:"open_tasks"`
	CompletedTasks int       `json:"completed_tasks"`
	OpenBugs       int       `json:"open_bugs"`
	PendingQs      int       `json:"pending_questions"`
	LastUpdated    time.Time `json:"last_updated"`
	StateHash      string    `json:"state_hash,omitempty"`
	// ArchivedEntries counts the STATE.md entries this sync rotated into
	// HistoryArchive; zero when the log stayed within its rotation triggers.
	ArchivedEntries int `json:"archived_entries,omitempty"`
	// HistoryArchive names the working-directory file that received the rotated entries.
	HistoryArchive string `json:"history_archive,omitempty"`
	// DirtyPaths holds one porcelain status row per dirty path. It is for in-process readers
	// and is not part of the serialized snapshot.
	DirtyPaths []string `json:"-"`
}

// SyncState captures git HEAD and updates STATE.md with a session activity entry. Once
// the log crosses its rotation trigger, older entries move verbatim into a new
// STATE.history-*.md file beside it before the entry is appended.
func SyncState(ctx context.Context, rootPath string, sessionSummary string) (*StateSnapshot, error) {
	if ctx == nil {
		return nil, fmt.Errorf("state sync requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := ResolveWorkingDir(ctx, rootPath); err != nil {
		if _, initErr := InitWorkingDirIfAbsentContext(ctx, rootPath); initErr != nil {
			return nil, initErr
		}
		if _, err := ResolveWorkingDir(ctx, rootPath); err != nil {
			return nil, err
		}
	}

	snap, err := InspectState(ctx, rootPath)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	lRoot := ledgerRoot(ctx, rootPath)
	if err := warnOpenLedgerSize(ctx, lRoot); err != nil {
		return nil, err
	}
	if err := appendStateLog(ctx, lRoot, snap, sessionSummary); err != nil {
		return snap, err
	}
	return snap, VerifyStateSync(ctx, rootPath)
}

// InspectState reads Git and ledger state without initialization or log writes.
// Roots outside a worktree are explicitly marked not_repository; failures in an
// existing worktree are errors rather than fabricated clean snapshots.
func InspectState(ctx context.Context, rootPath string) (*StateSnapshot, error) {
	snap, err := InspectGit(ctx, rootPath)
	if err != nil {
		return nil, err
	}
	if err := populateLedgerSnapshot(ctx, ledgerRoot(ctx, rootPath), snap); err != nil {
		return nil, err
	}
	return snap, nil
}

// InspectHead reads the branch and HEAD of the worktree at rootPath and nothing else: what a
// caller records when the status walk of InspectGit fails or takes too long.
func InspectHead(ctx context.Context, rootPath string) (branch, head string, err error) {
	if ctx == nil {
		return "", "", fmt.Errorf("state inspection requires a context")
	}
	if branch, err = stateGitString(ctx, rootPath, "branch", "--show-current"); err != nil {
		return "", "", fmt.Errorf("read state Git branch: %w", err)
	}
	if head, err = stateGitHead(ctx, rootPath); err != nil {
		return "", "", fmt.Errorf("read state Git HEAD: %w", err)
	}
	return branch, head, nil
}

// InspectGit is the Git side of InspectState alone: branch, HEAD and dirty paths. A caller
// that must record them even when the task ledger cannot be read uses it.
func InspectGit(ctx context.Context, rootPath string) (*StateSnapshot, error) {
	if ctx == nil {
		return nil, fmt.Errorf("state inspection requires a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	snap := &StateSnapshot{RepoPath: rootPath, LastUpdated: time.Now().UTC()}
	if err := populateGitSnapshot(ctx, rootPath, snap); err != nil {
		return nil, err
	}
	return snap, nil
}

func populateGitSnapshot(ctx context.Context, rootPath string, snap *StateSnapshot) error {
	present, err := util.GitWorktreePresent(ctx, rootPath)
	if err != nil {
		return fmt.Errorf("inspect state Git worktree: %w", err)
	}
	if !present {
		snap.GitState = "not_repository"
		snap.Branch, snap.HeadSHA = "(not a git worktree)", "(unavailable)"
		return nil
	}
	if err := rejectStateGitFilters(ctx, rootPath); err != nil {
		return err
	}
	snap.Branch, err = stateGitString(ctx, rootPath, "branch", "--show-current")
	if err != nil {
		return fmt.Errorf("read state Git branch: %w", err)
	}
	snap.HeadSHA, err = stateGitHead(ctx, rootPath)
	if err != nil {
		return fmt.Errorf("read state Git HEAD: %w", err)
	}
	status, err := stateGitStatus(ctx, rootPath)
	if err != nil {
		return fmt.Errorf("read state Git status: %w", err)
	}
	snap.GitState = "available"
	if snap.HeadSHA == unbornHead {
		snap.GitState = "unborn"
	}
	snap.Clean = status == ""
	if !snap.Clean {
		snap.DirtyPaths = strings.Split(status, "\n")
		snap.DirtyCount = len(snap.DirtyPaths)
	}
	return nil
}

func populateLedgerSnapshot(ctx context.Context, rootPath string, snap *StateSnapshot) error {
	tasks, err := ListTasksContext(ctx, rootPath)
	if err != nil {
		return fmt.Errorf("state sync list tasks: %w", err)
	}
	for _, t := range tasks {
		if t.Completed {
			snap.CompletedTasks++
		} else {
			snap.OpenTasks++
		}
	}

	bugs, err := ListBugsContext(ctx, rootPath, "open")
	if err != nil {
		return fmt.Errorf("state sync list bugs: %w", err)
	}
	snap.OpenBugs = len(bugs)

	qs, err := ListQuestionsContext(ctx, rootPath, "pending")
	if err != nil {
		return fmt.Errorf("state sync list questions: %w", err)
	}
	snap.PendingQs = len(qs)
	return nil
}

// appendStateLog adds the entry of snap to STATE.md with a new marker, and rotates the history where it has grown past its bounds.
func appendStateLog(ctx context.Context, rootPath string, snap *StateSnapshot, summary string) error {
	lRoot := ledgerRoot(ctx, rootPath)
	stateFile := filepath.Join(lRoot, WorkingDirName, "STATE.md")
	content, err := contextopt.ReadSnapshot(ctx, stateFile)
	if err != nil {
		return fmt.Errorf("read STATE.md before append: %w", err)
	}
	if size := len(entryFromSnapshot(snap, summary).render()); size > maxStateEntryBytes {
		return fmt.Errorf("STATE.md entry is %d bytes, above the %d-byte bound for one entry; shorten the --log text", size, maxStateEntryBytes)
	}
	binding, err := bindStateWrite(ctx, lRoot, snap)
	if err != nil {
		return err
	}
	base, summary, err := rotateStateHistory(ctx, lRoot, withoutLegacyMarker(content), snap, summary)
	if err != nil {
		return err
	}
	_, err = binding.writeStateEntry(ctx, stateFile, content, base, snap, summary)
	return err
}

// withoutLegacyMarker drops only a terminal v1 marker. Earlier v2 markers
// still carry the newest tree digest for other worktrees.
func withoutLegacyMarker(content []byte) string {
	if body, had := withoutCompanion(content); had {
		return string(body)
	}
	if match := syncMarker.FindIndex(content); match != nil {
		return string(content[:match[0]])
	}
	return string(content)
}

// writeStateEntry appends one compact entry and its sync marker to base and
// replaces STATE.md only if it still holds expected. StateHash reports the log digest.
func (b syncBinding) writeStateEntry(ctx context.Context, stateFile string, expected []byte, base string,
	snap *StateSnapshot, summary string) (int, error) {
	updated := supersedeMarkers(base) + "\n" + entryFromSnapshot(snap, summary).render() + "\n"
	marker, digest := b.marker(updated)
	snap.StateHash = digest
	updated += marker
	updated += b.companion(updated)

	if len(updated) > contextopt.MaxSourceBytes {
		return 0, fmt.Errorf("STATE.md append exceeds %d bytes", contextopt.MaxSourceBytes)
	}
	options := contextopt.ReplaceOptions{Expected: expected, Exists: true, Mode: 0o600}
	return len(updated), contextopt.ReplaceSnapshot(ctx, stateFile, []byte(updated), options)
}

func defaultStateMD() string {
	return `# Session State & Active Working Context

> Persistent local session state across workstations and AI agents.
> Auto-updated via praetorctl state sync and Git post-commit hooks.

## Active Session Overview
`
}

// defaultOpenMD is the empty task ledger. It seeds headings only: a scaffolded
// task row would be counted as real work by state sync and completable by
// state task complete, so the ledger starts out honestly empty.
func defaultOpenMD() string {
	return `# Open Items & In-Flight Blockers

> Track active, immediate operational blockers and current research spikes.

## In-Flight Tasks
`
}

// defaultBacklogMD is the empty backlog ledger. Like OPEN.md it seeds headings
// only; the discharged and future sections start empty rather than claiming
// milestones the repository never recorded.
func defaultBacklogMD() string {
	return `# Project Backlog & Longer-Horizon Workstreams

> Long-horizon architectural goals, deferred feature requests, and discharged milestones.

## Discharged Milestones

## Future Workstreams
`
}

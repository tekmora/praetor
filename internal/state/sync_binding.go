package state

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// maxSyncRecords bounds the records state sync reads from one Git listing, the tracked index or
// the untracked names (HISS-02). It guards the binding's loops; it is not a repository-size
// limit. The work is bounded by bytes and time, as every other binding input is: each listing
// arrives through a probe capped in bytes (syncIndexBytes for the index, contextopt.MaxTotalBytes
// for the rest) within scaledSyncProbeTimeout, and untracked content is read within
// contextopt.MaxTotalBytes. 1<<20 lies above every count the index cap admits: an index record
// is at least 54 bytes ("H 100644 <40-hex id> 0", a tab, a one-byte path and the NUL), so
// 16 MiB holds at most 310,689 of them, and a growing repository reaches the byte or time bound,
// which reports its own size, long before this count. An untracked name can take two bytes, so
// for that listing the count is reachable and caps the per-path inspection.
const maxSyncRecords = 1 << 20

// syncIndexBytes caps the tracked-index listing the binding reads. It is
// util.MaxCommandOutputBytes, the largest cap a bounded command accepts and the one
// util.RefuseGitStatusFilters uses for its own listings of the same tracked paths before every
// state inspection. The index listing grows with the repository; the other listings grow only
// with uncommitted changes and keep contextopt.MaxTotalBytes.
const syncIndexBytes = util.MaxCommandOutputBytes

// A 10,052-entry fixture took 2.9–9.0s on macOS and 6.1–21.6s on Windows,
// including setup. Give tree walks one extra second per 1,000 index records;
// cap each at a minute so a stalled Git still fails on slow hosts (HISS-02).
const (
	syncProbeEntriesPerSecond = 1_000
	syncProbeTimeoutCeiling   = 60 * time.Second
)

func scaledSyncProbeTimeout(ctx context.Context, indexEntries int) time.Duration {
	groups := min(indexEntries/syncProbeEntriesPerSecond, int((syncProbeTimeoutCeiling-util.GitProbeTimeout)/time.Second))
	timeout := util.GitProbeTimeout + time.Duration(groups)*time.Second
	if deadline, ok := ctx.Deadline(); ok {
		// Keep the command bound positive even when the parent already expired;
		// the command then reports the parent's cancellation, not an invalid bound.
		timeout = min(timeout, max(time.Nanosecond, time.Until(deadline)))
	}
	return timeout
}

var syncMarker = regexp.MustCompile(`\n<!-- praetor-state:v1 sha256:([a-f0-9]{64}) -->\n$`)

// VerifyStateSync checks the latest STATE entry against current local inputs.
// It never initializes, repairs or writes a ledger. Historical entries without
// a binding must be superseded by an explicit successful SyncState call.
func VerifyStateSync(ctx context.Context, rootPath string) error {
	content, err := contextopt.ReadSnapshot(ctx, filepath.Join(ledgerRoot(ctx, rootPath), WorkingDirName, "STATE.md"))
	if err != nil {
		return fmt.Errorf("read state synchronization: %w", err)
	}
	return verifyStateContent(ctx, rootPath, content)
}

// verifyStateContent checks the last sync marker of one STATE.md snapshot, so a
// caller that rewrites the file verifies exactly the bytes it read.
func verifyStateContent(ctx context.Context, rootPath string, content []byte) error {
	match := syncMarker.FindSubmatchIndex(content)
	if match == nil {
		return fmt.Errorf("state synchronization missing; run `praetorctl state sync .`")
	}
	snap, err := InspectState(ctx, rootPath)
	if err != nil {
		return err
	}
	binding, err := stateBinding(ctx, ledgerRoot(ctx, rootPath), snap)
	if err != nil {
		return err
	}
	if string(content[match[2]:match[3]]) != stateLogHash(binding, content[:match[0]]) {
		return fmt.Errorf("state synchronization stale; run praetorctl state sync . after staging and ledger updates")
	}
	return nil
}

// stateBinding derives the value the ledger entry is bound to. The repository path is one of
// its inputs, canonicalised rather than merely made absolute.
//
// Two callers reaching one repository must derive one binding, and the path they hold is not
// spelled the same way. On Windows the harness runs praetorctl from a Python temporary
// directory, whose name is the 8.3 short form C:\Users\RUNNER~1\AppData\Local\Temp that Go
// reports verbatim, while the hook first moves to the top level git reports, and git resolves
// its working directory through GetFinalPathNameByHandleW, which always answers with the long
// C:\Users\runneradmin\... Under filepath.Abs alone those are two bindings for one repository,
// so the verification that follows every commit and push refused them all as stale (#135).
//
// util.ResolveExistingPath is the one helper for this (HISS-19), and the Go counterpart of
// common.resolved_relative_to on the hook side. filepath.EvalSymlinks re-reads every component
// through FindFirstFile on Windows, which is what turns the short name into the long one; on
// POSIX it collapses an aliased ancestor such as macOS's /var to /private/var.
//
// The praetor-state:v1 marker is deliberately unchanged: existing ledgers report stale once
// and are reconciled by one sync. Bumping it would make them report missing instead, which is
// a worse message for the same situation.
// bindWorkingDirLedgers reads and hashes the primary working directory ledgers.
func bindWorkingDirLedgers(ctx context.Context, root string) ([]string, error) {
	var parts []string
	for _, name := range []string{"OPEN.md", "BACKLOG.md", "BUGS.md", "QUESTIONS.md"} {
		content, err := readTaskLedger(ctx, filepath.Join(root, WorkingDirName, name))
		if err != nil {
			return nil, ledgerInputError(root, name, err)
		}
		parts = append(parts, name, fmt.Sprintf("%x", sha256.Sum256(content)))
	}
	return parts, nil
}

// bindWorkingDirSidecars reads and hashes the ledger metadata sidecars.
func bindWorkingDirSidecars(ctx context.Context, root string) ([]string, error) {
	var parts []string
	for _, name := range []string{bugMetaName, questionMetaName} {
		sidecar, err := bindSidecar(ctx, root, name)
		if err != nil {
			return nil, err
		}
		parts = append(parts, sidecar...)
	}
	return parts, nil
}

func stateBinding(ctx context.Context, rootPath string, snap *StateSnapshot) (string, error) {
	root, err := util.ResolveExistingPath(ctx, rootPath)
	if err != nil {
		return "", err
	}
	parts := []string{"praetor-state:v1", root, snap.GitState, snap.Branch, snap.HeadSHA}
	ledgerParts, err := bindWorkingDirLedgers(ctx, root)
	if err != nil {
		return "", err
	}
	parts = append(parts, ledgerParts...)
	sidecarParts, err := bindWorkingDirSidecars(ctx, root)
	if err != nil {
		return "", err
	}
	parts = append(parts, sidecarParts...)
	gitRoot := snap.RepoPath
	if gitRoot == "" {
		gitRoot = root
	}
	if snap.GitState == "available" || snap.GitState == "unborn" {
		gitParts, err := stateGitBinding(ctx, gitRoot, snap.GitState)
		if err != nil {
			return "", err
		}
		parts = append(parts, gitParts...)
	}
	data, err := json.Marshal(parts)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

// bindSidecar binds one ledger metadata sidecar when it exists. Ledgers without
// one keep the binding they had before that sidecar was introduced.
func bindSidecar(ctx context.Context, root, name string) ([]string, error) {
	content, present, err := contextopt.ObserveSnapshot(ctx, filepath.Join(root, WorkingDirName, name))
	if err != nil {
		return nil, ledgerInputError(root, name, err)
	}
	if !present {
		return nil, nil
	}
	return []string{name, fmt.Sprintf("%x", sha256.Sum256(content))}, nil
}

// syncGitProbe is one Git observation the state binding hashes: the name its errors use, the
// byte cap on its output, whether the output is a NUL-terminated listing whose records an
// overflow can count, what an operator does when the output outgrows the cap, and its argv.
type syncGitProbe struct {
	label   string
	limit   int
	listing bool
	remedy  string
	args    []string
}

const (
	// syncShrinkChanges is the remedy for a probe whose output grows with uncommitted changes.
	syncShrinkChanges = "commit, stash, ignore or remove working-tree changes, then sync again"
	// syncReportIndex is the remedy for an index listing over its cap, which only growth reaches.
	syncReportIndex = "the cap holds the listing in memory, so report the repository's tracked-file count to the Praetor maintainers"
)

// stateGitProbes lists the Git observations in the order their output is hashed.
func stateGitProbes(gitState string) []syncGitProbe {
	head := []string{"rev-parse", "--verify", "HEAD"}
	if gitState == "unborn" {
		head = []string{"symbolic-ref", "--quiet", "HEAD"}
	}
	return []syncGitProbe{
		{label: "HEAD", limit: contextopt.MaxTotalBytes, args: head},
		{label: "index listing", limit: syncIndexBytes, listing: true, remedy: syncReportIndex,
			// Git otherwise clears skip-worktree in memory when it sees the path on disk.
			args: []string{"-c", "core.sparseCheckout=false", "ls-files", "-v", "--stage", "-z", "--", ".", ":(top,exclude).workingdir", gateReceiptExclude}},
		{label: "status", limit: contextopt.MaxTotalBytes, listing: true, remedy: syncShrinkChanges,
			args: []string{"status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=all", "--", ".", ":(top,exclude).workingdir", gateReceiptExclude}},
		{label: "staged diff", limit: contextopt.MaxTotalBytes, remedy: syncShrinkChanges,
			args: []string{"diff", "--no-ext-diff", "--no-textconv", "--binary", "--ignore-submodules=all", "--cached", "--", ".", ":(top,exclude).workingdir", gateReceiptExclude}},
		{label: "unstaged diff", limit: contextopt.MaxTotalBytes, remedy: syncShrinkChanges,
			args: []string{"diff", "--no-ext-diff", "--no-textconv", "--binary", "--ignore-submodules=all", "--", ".", ":(top,exclude).workingdir", gateReceiptExclude}},
		{label: "untracked listing", limit: contextopt.MaxTotalBytes, listing: true, remedy: syncShrinkChanges,
			args: []string{"ls-files", "--others", "--exclude-standard", "-z", "--", ".", ":(top,exclude).workingdir", gateReceiptExclude}},
	}
}

// stateGitBinding validates the index before hashing the worktree observations.
func stateGitBinding(ctx context.Context, root, gitState string) ([]string, error) {
	probes := stateGitProbes(gitState)
	parts := make([]string, 0, len(probes))
	indexEntries := 0
	for _, probe := range probes {
		output, err := runSyncProbe(ctx, root, probe, indexEntries)
		if err != nil {
			return nil, err
		}
		if probe.label == "index listing" {
			indexEntries, _, err = validateSyncIndex(ctx, root, output)
			if err != nil {
				return nil, err
			}
		}
		parts = append(parts, output)
	}
	untracked, err := stateUntrackedBinding(ctx, root, parts[len(parts)-1])
	if err != nil {
		return nil, err
	}
	return append(parts, untracked...), nil
}

// runSyncProbe runs one probe within the bound scaled to the validated index count.
// HEAD and the index listing receive zero entries and keep util.GitProbeTimeout.
// Output that outgrows the probe's cap fails with the cap, for a listing the records
// read before it, and the remedy. Any
// other failure carries git's own diagnostic, which names the path git could not read, such as a
// tracked file replaced by a named pipe: a tracked path is a state input and fails closed.
func runSyncProbe(ctx context.Context, root string, probe syncGitProbe, indexEntries int) (string, error) {
	timeout := scaledSyncProbeTimeout(ctx, indexEntries)
	result, err := util.RunGitTreeProbe(ctx, root, probe.limit, timeout, probe.args...)
	if err == nil {
		return string(result.Stdout), nil
	}
	if len(result.Stdout) < probe.limit {
		return "", fmt.Errorf("bind state Git %s (%d index entries, bound %s): %w",
			probe.label, indexEntries, timeout, util.CommandDiagnostic(err, result.Stderr))
	}
	read := ""
	if probe.listing {
		read = fmt.Sprintf(" after %d records", bytes.Count(result.Stdout, []byte{0}))
	}
	return "", fmt.Errorf("state synchronization cannot bind the Git %s: it exceeds %d bytes%s; %s (%d index entries, bound %s): %w",
		probe.label, probe.limit, read, probe.remedy, indexEntries, timeout, err)
}

// validateSyncIndex returns the record count and how many entries are sparse-excluded.
func validateSyncIndex(ctx context.Context, root, listing string) (int, int, error) {
	count := listingRecords(listing)
	if count > maxSyncRecords {
		return 0, 0, fmt.Errorf("state synchronization lists %d index entries, over its bound of %d records per Git listing; "+
			"the bound guards a loop, not the repository's size, so report the count to the Praetor maintainers", count, maxSyncRecords)
	}
	var skipped []string
	for row := range strings.SplitSeq(strings.TrimSuffix(listing, "\x00"), "\x00") {
		if row == "" {
			continue
		}
		name, err := skippedSyncPath(row)
		if err != nil {
			return 0, 0, err
		}
		if name != "" {
			skipped = append(skipped, name)
		}
	}
	if err := validateSparseSyncPaths(ctx, root, skipped, count); err != nil {
		return 0, 0, err
	}
	return count, len(skipped), nil
}

// skippedSyncPath returns the path of a skip-worktree record that can be checked
// against sparse rules. A lowercase tag carries assume-unchanged, including 's'.
func skippedSyncPath(row string) (string, error) {
	fields, name, ok := strings.Cut(row, "\t")
	if len(fields) < 2 || fields[1] != ' ' || !ok || name == "" {
		return "", fmt.Errorf("state synchronization index record is malformed")
	}
	if strings.HasPrefix(fields[2:], "160000 ") {
		return "", fmt.Errorf("state synchronization cannot verify nested submodule worktree %q", name)
	}
	if row[0] == 'S' {
		return name, nil
	}
	if util.GitHiddenIndexReason(row[0]) != "" {
		return "", refuseHiddenSyncPath(name)
	}
	return "", nil
}

// refuseHiddenSyncPath names an index path whose edits could be hidden from Git status.
func refuseHiddenSyncPath(name string) error {
	return fmt.Errorf("state synchronization refuses assume-unchanged or skip-worktree index entry %q", name)
}

// validateSparseSyncPaths requires both exclusion by Git and absence from the
// worktree. An empty set needs no sparse-checkout configuration or matcher.
func validateSparseSyncPaths(ctx context.Context, root string, paths []string, indexEntries int) error {
	if len(paths) == 0 {
		return nil
	}
	enabled, err := sparseSyncConfigBool(ctx, root, "core.sparseCheckout")
	if err != nil {
		return err
	}
	if !enabled {
		return refuseHiddenSyncPath(paths[0])
	}
	if err := checkSparseSyncRules(ctx, root, paths, indexEntries); err != nil {
		return err
	}
	for _, name := range paths {
		_, err := lstatSyncPath(ctx, root, name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			return fmt.Errorf("inspect skip-worktree index entry %q: %w", name, err)
		default:
			return refuseHiddenSyncPath(name)
		}
	}
	return nil
}

// sparseSyncConfigBool asks Git for the current worktree's effective boolean.
// The repository configuration defaults to false when the setting is absent.
func sparseSyncConfigBool(ctx context.Context, root, key string) (bool, error) {
	out, err := util.RunGitProbe(ctx, root, contextopt.MaxSourceBytes, "config", "--type=bool", "--get", "--default=false", key)
	if err != nil {
		return false, fmt.Errorf("git config %s: %w", key, util.CommandDiagnostic(err, out.Stderr))
	}
	switch strings.TrimSpace(string(out.Stdout)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("git config %s did not return a boolean", key)
	}
}

// checkSparseSyncRules checks all skip-worktree paths in one call. Git's
// NUL-delimited answer contains only the paths included by its sparse rules.
func checkSparseSyncRules(ctx context.Context, root string, paths []string, indexEntries int) error {
	cone, err := sparseSyncConfigBool(ctx, root, "core.sparseCheckoutCone")
	if err != nil {
		return err
	}
	mode := "--no-cone"
	if cone {
		mode = "--cone"
	}
	prefix, err := runSyncProbe(ctx, root, syncGitProbe{
		label: "worktree prefix", limit: contextopt.MaxSourceBytes, args: []string{"rev-parse", "--show-prefix"},
	}, 0)
	if err != nil {
		return err
	}
	prefix = strings.TrimSuffix(prefix, "\n")
	stdinCtx, err := sparseSyncStdin(ctx, prefix, paths)
	if err != nil {
		return fmt.Errorf("git sparse-checkout check-rules input: %w", err)
	}
	result, err := util.RunGitProbeWithin(stdinCtx, root, syncIndexBytes, scaledSyncProbeTimeout(ctx, indexEntries),
		"sparse-checkout", "check-rules", mode, "-z")
	if err != nil {
		return fmt.Errorf("git sparse-checkout check-rules: %w", util.CommandDiagnostic(err, result.Stderr))
	}
	if len(result.Stdout) != 0 {
		included, _, ok := strings.Cut(string(result.Stdout), "\x00")
		if !ok {
			return fmt.Errorf("git sparse-checkout check-rules returned an unterminated path")
		}
		return refuseHiddenSyncPath(strings.TrimPrefix(included, prefix))
	}
	return nil
}

// sparseSyncStdin translates paths relative to root into worktree-relative paths
// for Git's matcher. The index listing already bounds the number of paths.
func sparseSyncStdin(ctx context.Context, prefix string, paths []string) (context.Context, error) {
	var input strings.Builder
	for _, name := range paths {
		if !filepath.IsLocal(name) || name == "." {
			return nil, fmt.Errorf("skip-worktree index path %q is not local", name)
		}
		if len(prefix)+len(name)+1 > util.MaxCommandStdinBytes-input.Len() {
			return nil, fmt.Errorf("path list exceeds %d bytes", util.MaxCommandStdinBytes)
		}
		input.WriteString(prefix)
		input.WriteString(name)
		input.WriteByte(0)
	}
	return util.WithCommandStdin(ctx, []byte(input.String()))
}

// stateGitStatus sizes the snapshot's tree walk with the same validated listing
// and deadline as the binding. Snapshot status runs before stateGitBinding.
func stateGitStatus(ctx context.Context, root string) (string, int, error) {
	probes := stateGitProbes("available")
	listing, err := runSyncProbe(ctx, root, probes[1], 0)
	if err != nil {
		return "", 0, err
	}
	indexEntries, sparseExcluded, err := validateSyncIndex(ctx, root, listing)
	if err != nil {
		return "", 0, err
	}
	probe := probes[2]
	// Preserve the snapshot's line-based output and receipt visibility.
	probe.listing = false
	probe.args = []string{"status", "--porcelain", "--untracked-files=all", "--ignore-submodules=all", "--", ".", ":(top,exclude).workingdir"}
	output, err := runSyncProbe(ctx, root, probe, indexEntries)
	return strings.TrimSpace(output), sparseExcluded, err
}

// listingRecords counts the records of one NUL-terminated (-z) Git listing; a final record
// left unterminated still counts.
func listingRecords(listing string) int {
	count := strings.Count(listing, "\x00")
	if listing != "" && !strings.HasSuffix(listing, "\x00") {
		count++
	}
	return count
}

// stateUntrackedBinding binds each untracked path git lists, in git's sorted order, so the
// records are deterministic. A regular file of at most contextopt.MaxSourceBytes is bound by the
// SHA-256 of its bytes while the content budget of contextopt.MaxTotalBytes lasts. Every other
// path -- a symlink, a named pipe, socket or device, an untracked nested repository (git lists
// it as a directory), a file over the per-file bound, or one past the budget -- is bound by its
// metadata: type, size and modification time. Such a path is rarely a state input, and one stray
// file must not stop the ledger from being written. A name that is not local, or a path that
// cannot be inspected, still fails and names the path. The ledgers and tracked files are state
// inputs and fail closed instead (ledgerInputError, runSyncProbe).
func stateUntrackedBinding(ctx context.Context, root, listing string) ([]string, error) {
	if listing == "" {
		return nil, nil
	}
	if count := listingRecords(listing); count > maxSyncRecords {
		return nil, fmt.Errorf("state synchronization lists %d untracked paths, over its bound of %d records per Git listing; "+
			"add generated paths to .gitignore or remove them, then sync again", count, maxSyncRecords)
	}
	names := strings.Split(strings.TrimSuffix(listing, "\x00"), "\x00")
	parts, budget := make([]string, 0, len(names)), int64(contextopt.MaxTotalBytes)
	for _, name := range names {
		record, spent, err := untrackedRecord(ctx, root, name, budget)
		if err != nil {
			return nil, err
		}
		parts, budget = append(parts, record), budget-spent
	}
	return parts, nil
}

// untrackedRecord binds one untracked path and returns its record and the content bytes it
// spent from budget. A content record is the 64-hex SHA-256 of the bytes; a metadata record
// starts with "metadata", so the two can never be mistaken for each other.
func untrackedRecord(ctx context.Context, root, name string, budget int64) (string, int64, error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	if !filepath.IsLocal(name) || name == "." {
		return "", 0, fmt.Errorf("state synchronization untracked path %q is not local", name)
	}
	info, err := lstatSyncPath(ctx, root, name)
	if err != nil {
		return "", 0, fmt.Errorf("bind untracked path %q: %w", name, err)
	}
	if contentRefusal(info, min(contextopt.MaxSourceBytes, budget)) != "" {
		return fmt.Sprintf("metadata %s %d %d", info.Mode().Type(), info.Size(), info.ModTime().UnixNano()), 0, nil
	}
	digest, size, err := contextopt.DigestBinarySnapshot(ctx, filepath.Join(root, name), contextopt.MaxSourceBytes)
	if err != nil {
		return "", 0, fmt.Errorf("bind untracked path %q: %w", name, err)
	}
	return digest, size, nil
}

// lstatSyncPath inspects one path without following a symlink at any component
// below root, through the confinement contextopt reads with. git lists an untracked nested
// repository with a trailing slash; cleaning the name inspects the directory itself.
func lstatSyncPath(ctx context.Context, root, name string) (_ fs.FileInfo, err error) {
	clean := filepath.Clean(filepath.FromSlash(name))
	dir, err := contextopt.OpenDirectoryIn(ctx, root, filepath.Dir(clean))
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	return dir.Lstat(filepath.Base(clean))
}

// ledgerInputError names a ledger input that failed to bind by its repository-relative path,
// with the reason when it is not a regular file or is over the per-file bound. Ledger inputs
// fail closed: the binding covers their bytes, and metadata in their place would let an edit
// that keeps size and modification time pass as synchronized.
func ledgerInputError(root, name string, err error) error {
	rel := filepath.ToSlash(filepath.Join(WorkingDirName, name))
	if info, statErr := os.Lstat(filepath.Join(root, WorkingDirName, name)); statErr == nil {
		if reason := contentRefusal(info, contextopt.MaxSourceBytes); reason != "" {
			return fmt.Errorf("bind state ledger %s: %s, and ledger inputs fail closed: %w", rel, reason, err)
		}
	}
	return fmt.Errorf("bind state ledger %s: %w", rel, err)
}

// contentRefusal says why a path cannot be bound by its bytes, or "" when it can: a regular
// file of at most limit bytes.
func contentRefusal(info fs.FileInfo, limit int64) string {
	if !info.Mode().IsRegular() {
		return fmt.Sprintf("not a regular file (mode %s)", info.Mode().Type())
	}
	if info.Size() > limit {
		return fmt.Sprintf("%d bytes, over the %d-byte limit", info.Size(), limit)
	}
	return ""
}

func stateLogHash(binding string, content []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(append([]byte(binding+"\x00"), content...)))
}

// stateGitString runs one state observation through util.RunGitTreeProbe, the line-ending
// model every working-tree comparison shares: git's live index can carry stat entries an
// ordinary command refreshed under core.autocrlf=true, and reading that cache with the implicit
// false default made unchanged CRLF files alternate between dirty and clean on Windows.
func stateGitString(ctx context.Context, root string, args ...string) (string, error) {
	result, err := util.RunGitTreeProbe(ctx, root, contextopt.MaxTotalBytes, util.GitProbeTimeout, args...)
	return strings.TrimSpace(string(result.Stdout)), err
}

// rejectStateGitFilters refuses a repository in which a tracked path selects a clean or process
// filter that its own configuration defines, through the one probe util.GitWorkingTreeChanges
// uses: state observations run status and diff, which would execute it.
func rejectStateGitFilters(ctx context.Context, root string) error {
	err := util.RefuseGitStatusFilters(ctx, root)
	if errors.Is(err, util.ErrGitStatusFilters) {
		return fmt.Errorf("state inspection refuses configured Git clean/process filters: %w", err)
	}
	if err != nil {
		return fmt.Errorf("inspect state Git filters: %w", err)
	}
	return nil
}

// unbornHead is what stateGitHead reports for a branch that has no commit yet.
const unbornHead = "(unborn)"

// RecordedCommit returns the commit a record made at root names: the HEAD SHA, or "" when
// root is outside a Git worktree or its branch has no commit yet, since neither has a commit
// to name. A Git read that fails for any other reason (broken metadata, a timeout) is an
// error, never an empty commit. `state task archive`, `baseline --record` and adoption's
// baseline all stamp their records through it.
func RecordedCommit(ctx context.Context, root string) (string, error) {
	present, err := util.GitWorktreePresent(ctx, root)
	if err != nil {
		return "", fmt.Errorf("detect Git worktree: %w", err)
	}
	if !present {
		return "", nil
	}
	head, err := stateGitHead(ctx, root)
	if err != nil {
		return "", fmt.Errorf("read Git HEAD: %w", err)
	}
	if head == unbornHead {
		return "", nil
	}
	return head, nil
}

func stateGitHead(ctx context.Context, root string) (string, error) {
	head, err := stateGitString(ctx, root, "rev-parse", "--verify", "--quiet", "HEAD")
	if err == nil {
		return head, nil
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		return "", err
	}
	ref, err := stateGitString(ctx, root, "symbolic-ref", "--quiet", "HEAD")
	if err != nil || !strings.HasPrefix(ref, "refs/heads/") {
		return "", errors.Join(fmt.Errorf("missing HEAD is not an unborn branch"), err)
	}
	_, err = stateGitString(ctx, root, "show-ref", "--verify", "--quiet", ref)
	if errors.As(err, &exit) && exit.ExitCode() == 1 {
		return unbornHead, nil
	}
	return "", errors.Join(fmt.Errorf("missing HEAD has an invalid branch reference"), err)
}

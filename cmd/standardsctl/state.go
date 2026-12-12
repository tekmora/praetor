package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/gating"
	"github.com/cordanaLLM/praetor/internal/state"
)

// stateCommandTimeout bounds one state subcommand's ledger reads and writes and the
// .gitignore reconciliation that follows them (HISS-02).
const stateCommandTimeout = 30 * time.Second

// stateCommands maps each state subcommand to its handler.
var stateCommands = map[string]func([]string) error{
	"init":         runStateInit,
	"sync":         runStateSync,
	"history":      runStateHistory,
	"status":       runStateStatus,
	"audit":        runStateAudit,
	"compact":      runStateCompact,
	"batch":        runStateBatch,
	"migrate-bugs": runStateMigrateBugs,
	"task":         runStateTask,
	"bug":          runStateBug,
	"question":     runStateQuestion,
}

func runState(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printStateUsage()
		return nil
	}
	run, ok := stateCommands[args[0]]
	if !ok {
		return fmt.Errorf("unknown state subcommand: %s", args[0])
	}
	return run(args[1:])
}

// printStateUsage lists the state commands and their supported arguments.
func printStateUsage() {
	fmt.Println("Usage: praetorctl state <subcommand> [args]")
	fmt.Println("\nSubcommands:")
	fmt.Println("  init [dir|--dir=.] [--if-absent] Initialize private state; --if-absent creates or seeds, never repairs a ledger")
	fmt.Println("  sync [dir|--dir=.] [--log=\"message\"] [--verify] Synchronize state, or verify its freshness without writes")
	fmt.Println("  history [dir|--dir=.]          List published STATE.md history archives (read-only)")
	fmt.Println("  status [dir|--dir=.]           Inspect active session state and backlog caps (read-only; never writes)")
	fmt.Println("  batch [dir|--dir=.] [--date=YYYY-MM-DD] Write a batch file per category over its backlog cap")
	fmt.Println("  audit [dir|--dir=.]            Audit .workingdir/ for required files and P0 blockers")
	fmt.Println("  compact [dir|--dir=.]          One-time: rewrite old STATE.md entries compact, drop old markers, resync")
	fmt.Println("  migrate-bugs [dir|--dir=.]     One-time: move BUGS.md inline metadata to bugs.meta.json, verify, resync")
	fmt.Println("  task [add|complete|list|archive] Manage active tasks in OPEN.md & BACKLOG.md")
	fmt.Println("  bug [add|list|resolve|kind] [args] Manage bugs ledger (BUGS.md)")
	fmt.Println("  question [add|list|decide]     Manage user questions and decisions (QUESTIONS.md)")
}

// stateArgs parses a state subcommand argument list. Flags may appear before or after the
// positional arguments (Go's flag package alone stops at the first positional, which is
// what silently dropped `state sync <dir> --log=...`). It returns the value of --dir and
// the remaining positional arguments.
func stateArgs(name string, args []string, extra func(*flag.FlagSet)) (dirFlag string, rest []string, err error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	dir := fs.String("dir", "", "Repository directory (defaults to the positional argument, else .)")
	if extra != nil {
		extra(fs)
	}
	if _, parseErr := parseInterspersed(fs, args); parseErr != nil {
		return "", nil, parseErr
	}
	return *dir, fs.Args(), nil
}

// stateDir picks the repository directory: --dir wins, then the positional argument at
// index, then the current directory.
func stateDir(dirFlag string, rest []string, index int) string {
	if dirFlag != "" {
		return dirFlag
	}
	if len(rest) > index && rest[index] != "" {
		return rest[index]
	}
	return "."
}

// resolveStateDir resolves the state folder for dir, announcing when the main worktree's
// .workingdir is used in a linked worktree.
func resolveStateDir(ctx context.Context, dir string) (state.StateLocation, error) {
	loc, err := state.ResolveWorkingDir(ctx, dir)
	if err != nil {
		return state.StateLocation{}, err
	}
	if loc.Notice() != "" {
		fmt.Println(loc.Notice())
	}
	return loc, nil
}

// resolveNotice announces when a linked worktree uses the main worktree's .workingdir.
func resolveNotice(ctx context.Context, dir string) state.StateLocation {
	loc, err := state.ResolveWorkingDir(ctx, dir)
	if err == nil && loc.Notice() != "" {
		fmt.Println(loc.Notice())
	}
	return loc
}

// resolvedWorkingDir returns the resolved working directory or falls back to dir/.workingdir.
func resolvedWorkingDir(loc state.StateLocation, fallbackDir string) string {
	if loc.WorkingDir != "" {
		return loc.WorkingDir
	}
	return filepath.Join(fallbackDir, state.WorkingDirName)
}

// stateInitFlags registers the flags of `state init`. The usage string is the
// only statement of the contract an operator reads before running the command,
// so it is registered here, next to the behaviour, and asserted directly in
// state_bootstrap_test.go rather than restated there.
func stateInitFlags(fs *flag.FlagSet) *bool {
	return fs.Bool("if-absent", false, "Initialize only what is missing: create .workingdir when absent, seed an existing one that holds no ledger file at all, never repair a partial ledger")
}

func runStateInit(args []string) error {
	var ifAbsent *bool
	dirFlag, rest, err := stateArgs("state init", args, func(fs *flag.FlagSet) {
		ifAbsent = stateInitFlags(fs)
	})
	if err != nil {
		return err
	}
	dir := stateDir(dirFlag, rest, 0)
	if *ifAbsent {
		return bootstrapState(dir)
	}
	if err := state.InitWorkingDir(dir); err != nil {
		return fmt.Errorf("state init failed: %w", err)
	}
	fmt.Printf("Initialized %s/ in %s\n", state.WorkingDirName, dir)
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	return ignoreStateLedger(ctx, dir, true)
}

func bootstrapState(dir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	outcome, err := state.InitWorkingDirIfAbsentContext(ctx, dir)
	if err != nil {
		return fmt.Errorf("state bootstrap failed: %w", err)
	}
	fmt.Printf("%s; audit still required\n", bootstrapReport(outcome, dir))
	if outcome == state.BootstrapUnseedable || outcome == state.BootstrapNestedRepository {
		return nil
	}
	return ignoreStateLedger(ctx, dir, true)
}

// ignoreStateLedger makes Git exclude the ledger a command wrote or kept, through
// the same .gitignore writer adoption uses, and says so whenever it had to act. Standalone
// initialization used to leave the private files unignored in every repository that had
// not been adopted, so the next broad staging command would have published them.
//
// warnDecline prints the warning for a repository whose manifest declines git-ignore. It
// is set when the command wrote the ledger in this run; a command that merely writes into
// a ledger an operator keeps unignored on purpose repeats nothing on every call.
func ignoreStateLedger(ctx context.Context, dir string, warnDecline bool) error {
	outcome, err := adopt.EnsurePrivateIgnore(ctx, dir)
	if err != nil {
		return fmt.Errorf("could not make Git ignore %s/ in %s: %w", state.WorkingDirName, dir, err)
	}
	printPrivateIgnoreNotice(outcome, dir, warnDecline)
	return nil
}

// printPrivateIgnoreNotice prints what an ignore reconciliation did (adopt.PrivateIgnoreNotice):
// the written block to standard output, and the decline warning to standard error when
// warnDecline is set.
func printPrivateIgnoreNotice(outcome adopt.PrivateIgnoreOutcome, dir string, warnDecline bool) {
	line, warning := adopt.PrivateIgnoreNotice(outcome, dir)
	switch {
	case line == "":
	case !warning:
		fmt.Println(line)
	case warnDecline:
		fmt.Fprintln(os.Stderr, line)
	}
}

// withLedgerIgnore runs a command that writes into the private ledger, creating it on
// first use, and keeps Git ignoring that ledger. `state sync`, `task add`, `bug add`,
// `bug resolve`, `question add` and `flavor apply` all seed the ledger on first use, while
// only `state init` followed that with the ignore step, so the first sync in an unadopted
// repository left .workingdir/ one `git add .` away from publication.
//
// A ledger present before the command runs is reconciled first, whoever created it: an
// older binary, a run before `git init`, or a first run whose ignore step failed. An
// unmergeable .gitignore then refuses the command before it writes anything, so a retry
// never records the same change twice. A ledger the command creates is reconciled after
// it; see runSeedingLedger. When the first probe fails the ledger is treated as absent,
// so the ignore step is still attempted after the run rather than skipped.
func withLedgerIgnore(ctx context.Context, dir string, run func() error) error {
	existed, probeErr := ledgerPresent(ctx, dir)
	if probeErr == nil && existed {
		if err := ignoreStateLedger(ctx, dir, false); err != nil {
			return fmt.Errorf("%w; nothing was written: repair .gitignore and run the command again", err)
		}
		return run()
	}
	return runSeedingLedger(ctx, dir, run)
}

// runSeedingLedger runs a command over an absent ledger and, when the run created one,
// makes Git ignore it. The second probe runs whatever the command returned: `bug resolve`
// of an unknown ID seeds the ledger before it fails. When that probe fails too, the
// command's own error names the cause.
func runSeedingLedger(ctx context.Context, dir string, run func() error) error {
	runErr := run()
	created, err := ledgerPresent(ctx, dir)
	switch {
	case err != nil && runErr != nil:
		return runErr
	case err != nil:
		return fmt.Errorf("could not tell whether Git must ignore the %s/ ledger in %s: %w", state.WorkingDirName, dir, err)
	case !created:
		return runErr
	}
	if err := ignoreStateLedger(ctx, dir, true); err != nil {
		return errors.Join(runErr, seededUnignored(err, runErr))
	}
	return runErr
}

// seededUnignored explains a failed ignore step after the run already wrote the ledger,
// so the operator neither repeats a change that was recorded nor believes that nothing
// happened. The next ledger command reconciles before it writes; see withLedgerIgnore.
func seededUnignored(ignoreErr, runErr error) error {
	kept := "the command's change was recorded, so do not repeat it"
	if runErr != nil {
		kept = "the ledger this run seeded was kept"
	}
	return fmt.Errorf("%w; %s: repair .gitignore, and the next ledger command, state sync included, makes Git ignore %s/ before it writes",
		ignoreErr, kept, state.WorkingDirName)
}

// seedIgnoredLedger seeds a missing ledger the way SyncState would and makes Git ignore
// the ledger, new or existing, before the sync records the working tree. The ignore step
// may write .gitignore, and a snapshot recorded ahead of that write is stale the moment
// the command returns, so the commit-msg hook's `state sync --verify` would refuse the
// very next commit.
func seedIgnoredLedger(ctx context.Context, dir string) error {
	return withLedgerIgnore(ctx, dir, func() error {
		_, err := state.InitWorkingDirIfAbsentContext(ctx, dir)
		return err
	})
}

// ledgerPresent bounds one state.LedgerPresent probe (HISS-02).
func ledgerPresent(ctx context.Context, dir string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return state.LedgerPresent(ctx, dir)
}

// bootstrapReport states what the bootstrap actually did. Three of the five
// outcomes write nothing, so one fixed sentence for every non-creating return
// told the operator a ledger had been seeded when none was - and in the partial
// ledger case claimed the very repair the bootstrap deliberately refuses.
func bootstrapReport(outcome state.BootstrapOutcome, dir string) string {
	switch outcome {
	case state.BootstrapCreated:
		return fmt.Sprintf("Initialized private %s/ in %s", state.WorkingDirName, dir)
	case state.BootstrapSeeded:
		return fmt.Sprintf("Seeded a ledger into the existing %s/ in %s", state.WorkingDirName, dir)
	case state.BootstrapKept:
		return fmt.Sprintf("Existing %s/ in %s already holds ledger files and was left untouched; repair a partial ledger explicitly", state.WorkingDirName, dir)
	case state.BootstrapUnseedable:
		return fmt.Sprintf("%s in %s is not a directory; nothing was written", state.WorkingDirName, dir)
	case state.BootstrapNestedRepository:
		return fmt.Sprintf("Existing %s/ in %s is another Git repository's working tree and holds no ledger; nothing was written, run state init to seed it deliberately", state.WorkingDirName, dir)
	}
	return fmt.Sprintf("Bootstrap of %s/ in %s reported no outcome", state.WorkingDirName, dir)
}

func runStateSync(args []string) error {
	var logMsg *string
	var verify *bool
	dirFlag, rest, err := stateArgs("state sync", args, func(fs *flag.FlagSet) {
		logMsg = fs.String("log", "", "Optional log message to append to STATE.md")
		verify = fs.Bool("verify", false, "Verify current state synchronization without writes")
	})
	if err != nil {
		return err
	}
	dir := stateDir(dirFlag, rest, 0)

	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	loc, resolveErr := resolveStateDir(ctx, dir)
	if *verify {
		return verifyStateSync(ctx, dir, *logMsg, resolveErr)
	}

	if resolveErr != nil || !loc.IsLinked {
		if err := seedIgnoredLedger(ctx, dir); err != nil {
			return fmt.Errorf("state sync failed: %w", err)
		}
	}
	snap, err := state.SyncState(ctx, dir, *logMsg)
	if err != nil {
		return fmt.Errorf("state sync failed: %w", err)
	}

	printStateSyncSummary(snap)
	return nil
}

// verifyStateSync verifies state sync without writing when --verify is passed.
func verifyStateSync(ctx context.Context, dir string, logMsg string, resolveErr error) error {
	if logMsg != "" {
		return fmt.Errorf("state sync --verify does not accept --log")
	}
	if resolveErr != nil {
		return fmt.Errorf("state sync --verify: %w", resolveErr)
	}
	return state.VerifyStateSync(ctx, dir)
}

// printStateSyncSummary prints the branch, status, bug and rotation summary of a synchronized state snapshot.
func printStateSyncSummary(snap *state.StateSnapshot) {
	statusStr := "clean"
	if !snap.Clean {
		statusStr = fmt.Sprintf("dirty (%d modified)", snap.DirtyCount)
	}
	fmt.Printf("Synchronized state for %s (%s, %s, bugs: %d, questions: %d)\n",
		filepath.Base(snap.RepoPath), snap.Branch, statusStr, snap.OpenBugs, snap.PendingQs)
	if snap.ArchivedEntries > 0 {
		fmt.Printf("Rotated %d oldest STATE.md entries into %s/%s\n", snap.ArchivedEntries, state.WorkingDirName, snap.HistoryArchive)
	}
}

// runStateHistory prints the working-directory paths of published archives for the resolved ledger.
func runStateHistory(args []string) error {
	dirFlag, rest, err := stateArgs("state history", args, nil)
	if err != nil {
		return err
	}
	if len(rest) > 1 {
		return fmt.Errorf("state history: unexpected argument %q", rest[1])
	}
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	loc, err := resolveStateDir(ctx, stateDir(dirFlag, rest, 0))
	if err != nil {
		return fmt.Errorf("state history: %w", err)
	}
	archives, err := state.ListStateHistory(ctx, loc.RepoDir)
	if err != nil {
		return err
	}
	for _, archive := range archives {
		if _, err := fmt.Printf("%s/%s\n", state.WorkingDirName, archive); err != nil {
			return fmt.Errorf("print state history: %w", err)
		}
	}
	return nil
}

func runStateStatus(args []string) error {
	var policy config.EffectiveOptions
	dirFlag, rest, err := stateArgs("state status", args, func(fs *flag.FlagSet) {
		registerPolicySourceFlags(fs, &policy, "repository root")
	})
	if err != nil {
		return err
	}
	dir := stateDir(dirFlag, rest, 0)

	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()

	if _, err := resolveStateDir(ctx, dir); err != nil {
		return fmt.Errorf("state status: %w", err)
	}

	snap, err := inspectState(ctx, dir)
	if err != nil {
		return fmt.Errorf("state status failed: %w", err)
	}

	fmt.Printf("=== Praetor Session State: %s ===\n", filepath.Base(snap.RepoPath))
	fmt.Printf("  Branch:            %s\n", snap.Branch)
	fmt.Printf("  Head SHA:          %s\n", snap.HeadSHA)
	fmt.Printf("  Git State:         %s\n", snap.GitState)
	fmt.Printf("  Working Tree:      %v (%d dirty)\n", snap.Clean, snap.DirtyCount)
	fmt.Printf("  Tasks:             %d open, %d completed\n", snap.OpenTasks, snap.CompletedTasks)
	fmt.Printf("  Open Bugs:         %d\n", snap.OpenBugs)
	fmt.Printf("  Pending Questions: %d\n", snap.PendingQs)
	fmt.Printf("  Inspected At:      %s\n", snap.LastUpdated.Format(time.RFC3339))
	printStateBacklogCaps(ctx, dir, policy)
	return nil
}

func runStateCompact(args []string) error {
	dirFlag, rest, err := stateArgs("state compact", args, nil)
	if err != nil {
		return err
	}
	dir := stateDir(dirFlag, rest, 0)
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	resolveNotice(ctx, dir)
	report, err := state.CompactState(ctx, dir)
	if err != nil {
		return fmt.Errorf("state compact failed: %w", err)
	}
	if !report.Changed {
		fmt.Printf("compact: already compact, no change (%d bytes)\n", report.BytesBefore)
		return nil
	}
	fmt.Printf("compact: %d entries rewritten, %d kept, %d markers dropped, %d -> %d bytes, resynced\n",
		report.Rewritten, report.Kept, report.MarkersDropped, report.BytesBefore, report.BytesAfter)
	return nil
}

func runStateMigrateBugs(args []string) error {
	dirFlag, rest, err := stateArgs("state migrate-bugs", args, nil)
	if err != nil {
		return err
	}
	dir := stateDir(dirFlag, rest, 0)
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	resolveNotice(ctx, dir)
	report, err := state.MigrateBugMetadata(ctx, dir)
	if err != nil {
		return fmt.Errorf("state migrate-bugs failed: %w", err)
	}
	if !report.Changed {
		fmt.Printf("migrate-bugs: nothing to migrate, no change (%d rows)\n", report.Rows)
		return nil
	}
	fmt.Printf("migrate-bugs: %d of %d rows moved, round trip ok, BUGS.md %d -> %d bytes, bugs.meta.json %d bytes, resynced\n",
		report.Migrated, report.Rows, report.BytesBefore, report.BytesAfter, report.SidecarBytes)
	return nil
}

// inspectState builds a read-only snapshot of the session ledger. Unlike state.SyncState
// it neither scaffolds .workingdir/ nor appends an entry to STATE.md, so `state status`
// cannot mutate the ledger it reports on.
func inspectState(ctx context.Context, dir string) (*state.StateSnapshot, error) {
	return state.InspectState(ctx, dir)
}

// stateAuditNotApplicableReason is printed when state audit runs inside the declared-verify
// stage worktree without a private ledger.
const stateAuditNotApplicableReason = "state audit: not applicable inside the declared-verify stage worktree: the private ledger (.workingdir) is git-ignored and never part of the pushed tree; the commit hook and the checkout's own verify-all audit it"

// stateAuditNotApplicable reports whether state audit runs inside the declared-verify
// stage worktree without a private ledger, where the audit is not applicable.
func stateAuditNotApplicable(rep *state.StateAuditReport) bool {
	return os.Getenv(gating.DeclaredVerifyGuardEnv) != "" && !rep.WorkingDirExists
}

func runStateAudit(args []string) error {
	dirFlag, rest, err := stateArgs("state audit", args, nil)
	if err != nil {
		return err
	}
	dir := stateDir(dirFlag, rest, 0)
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	resolveNotice(ctx, dir)

	report, err := state.AuditWorkingDir(dir)
	if err != nil {
		return fmt.Errorf("state audit failed: %w", err)
	}

	if stateAuditNotApplicable(report) {
		fmt.Println(stateAuditNotApplicableReason)
		return nil
	}

	fmt.Printf("=== State Audit: %s (Valid: %v) ===\n", dir, report.Valid)
	fmt.Printf("  WorkingDir Exists: %v\n", report.WorkingDirExists)
	fmt.Printf("  Total Bugs:        %d (Open: %d, P0: %d)\n", report.TotalBugs, report.OpenBugs, report.P0Bugs)
	fmt.Printf("  Pending Questions: %d\n", report.PendingQuestions)

	if len(report.MissingFiles) > 0 {
		fmt.Printf("  Missing Files:     %s\n", strings.Join(report.MissingFiles, ", "))
	}
	if len(report.Violations) > 0 {
		fmt.Printf("  Violations (%d):\n", len(report.Violations))
		for _, v := range report.Violations {
			fmt.Printf("    - %s\n", v)
		}
	}
	if !report.Valid {
		return fmt.Errorf("state audit failed with %d violations", len(report.Violations))
	}
	return nil
}

func runStateBug(args []string) error {
	if len(args) == 0 {
		return runStateBugList(".")
	}
	switch args[0] {
	case "add":
		return runStateBugAdd(args[1:])
	case "list":
		dirFlag, rest, err := stateArgs("state bug list", args[1:], nil)
		if err != nil {
			return err
		}
		return runStateBugList(stateDir(dirFlag, rest, 0))
	case "resolve":
		return runStateBugResolve(args[1:])
	case "kind":
		return runStateBugKind(args[1:])
	default:
		return fmt.Errorf("unknown bug action: %s", args[0])
	}
}

func runStateBugAdd(args []string) error {
	fs := flag.NewFlagSet("state bug add", flag.ContinueOnError)
	title := fs.String("title", "", "Bug title")
	sev := fs.String("severity", "p2", "Severity (p0, p1, p2, p3)")
	loc := fs.String("location", "core", "File or component location")
	ctxStr := fs.String("context", "", "Additional context")
	kind := fs.String("kind", state.BugKindDefect, "Row kind: defect, or scope for tracked work that is not a defect")
	dir := fs.String("dir", ".", "Repository directory")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("state bug add accepts no positional arguments, got %q", fs.Args())
	}
	if *title == "" {
		return fmt.Errorf("--title is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	resolveNotice(ctx, *dir)
	return withLedgerIgnore(ctx, *dir, func() error {
		entry, err := state.AddBug(*dir, state.BugEntry{
			Title:    *title,
			Severity: *sev,
			Location: *loc,
			Context:  *ctxStr,
			Status:   "open",
			Kind:     *kind,
		})
		if err != nil {
			return err
		}
		fmt.Printf("Added bug [%s] %s (%s, %s, %s)\n", entry.ID, entry.Title, entry.Severity, entry.Location, entry.Kind)
		return nil
	})
}

func runStateBugList(dir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	resolveNotice(ctx, dir)
	bugs, err := state.ListBugs(dir, "all")
	if err != nil {
		return err
	}
	fmt.Printf("=== Bug Ledger (%d total) ===\n", len(bugs))
	for _, b := range bugs {
		res := strings.ToUpper(b.Status)
		if b.Resolution != "" {
			res += ": " + b.Resolution
		}
		fmt.Printf("  [%s] %-4s | %-15s | %s [%s]\n", b.ID, b.Severity, b.Location, b.Title, res)
	}
	return nil
}

func runStateBugResolve(args []string) error {
	dirFlag, rest, err := stateArgs("state bug resolve", args, nil)
	if err != nil {
		return err
	}
	if len(rest) < 2 {
		return fmt.Errorf("usage: praetorctl state bug resolve <id> <resolution> [--dir=.]")
	}
	id := rest[0]
	res := rest[1]
	dir := stateDir(dirFlag, rest, 2)
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	resolveNotice(ctx, dir)
	return withLedgerIgnore(ctx, dir, func() error {
		if err := state.ResolveBug(dir, id, res); err != nil {
			return err
		}
		fmt.Printf("Resolved bug %s: %s\n", id, res)
		return nil
	})
}

func runStateQuestion(args []string) error {
	if len(args) == 0 {
		return runStateQuestionList(".")
	}
	switch args[0] {
	case "add":
		return runStateQuestionAdd(args[1:])
	case "list":
		dirFlag, rest, err := stateArgs("state question list", args[1:], nil)
		if err != nil {
			return err
		}
		return runStateQuestionList(stateDir(dirFlag, rest, 0))
	case "decide":
		return runStateQuestionDecide(args[1:])
	default:
		return fmt.Errorf("unknown question action: %s", args[0])
	}
}

func runStateQuestionAdd(args []string) error {
	fs := flag.NewFlagSet("state question add", flag.ContinueOnError)
	prompt := fs.String("prompt", "", "Question prompt")
	opts := fs.String("options", "", "Comma-separated options")
	ctxStr := fs.String("context", "", "Context for decision")
	dir := fs.String("dir", ".", "Repository directory")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("state question add accepts no positional arguments, got %q", fs.Args())
	}
	if *prompt == "" {
		return fmt.Errorf("--prompt is required")
	}

	var optList []string
	if *opts != "" {
		for _, o := range strings.Split(*opts, ",") {
			trimmed := strings.TrimSpace(o)
			if trimmed != "" {
				optList = append(optList, trimmed)
			}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	resolveNotice(ctx, *dir)
	return withLedgerIgnore(ctx, *dir, func() error {
		entry, err := state.AddQuestion(*dir, state.QuestionEntry{
			Question: *prompt,
			Options:  optList,
			Context:  *ctxStr,
			Status:   "pending",
		})
		if err != nil {
			return err
		}
		fmt.Printf("Added question [%s] %s\n", entry.ID, entry.Question)
		return nil
	})
}

func runStateQuestionList(dir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	resolveNotice(ctx, dir)
	qs, err := state.ListQuestions(dir, "all")
	if err != nil {
		return err
	}
	fmt.Printf("=== Questions Ledger (%d total) ===\n", len(qs))
	for _, q := range qs {
		status := strings.ToUpper(q.Status)
		if q.SelectedAnswer != "" {
			status += ": " + q.SelectedAnswer
		}
		fmt.Printf("  [%s] %s [%s]\n", q.ID, q.Question, status)
		if len(q.Options) > 0 {
			fmt.Printf("       Options: %s\n", strings.Join(q.Options, " | "))
		}
		if q.Context != "" {
			fmt.Printf("       Context: %s\n", q.Context)
		}
	}
	return nil
}

func runStateQuestionDecide(args []string) error {
	dirFlag, rest, err := stateArgs("state question decide", args, nil)
	if err != nil {
		return err
	}
	if len(rest) < 2 {
		return fmt.Errorf("usage: praetorctl state question decide <id> <decision> [--dir=.]")
	}
	id := rest[0]
	dec := rest[1]
	dir := stateDir(dirFlag, rest, 2)
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	resolveNotice(ctx, dir)
	if err := state.DecideQuestion(dir, id, dec); err != nil {
		return err
	}
	fmt.Printf("Recorded decision for question %s: %s\n", id, dec)
	return nil
}

func runStateTask(args []string) error {
	if len(args) == 0 {
		return printTaskUsage()
	}

	action := args[0]
	subArgs := args[1:]

	switch action {
	case "add":
		return runTaskAdd(subArgs)
	case "complete", "done":
		return runTaskComplete(subArgs)
	case "list":
		return runTaskList(subArgs)
	case "archive":
		return runTaskArchive(subArgs)
	default:
		return fmt.Errorf("unknown task action: %s", action)
	}
}

func printTaskUsage() error {
	fmt.Println("Usage: praetorctl state task <action> [args]")
	fmt.Println("\nActions:")
	fmt.Println("  add <description> [--dir=.]     Add a pending task to OPEN.md")
	fmt.Println("  complete <number|text> [--dir=.] Mark one task completed in OPEN.md;")
	fmt.Println("                                  the number is the one list prints, and")
	fmt.Println("                                  ambiguous text is refused, not guessed")
	fmt.Println("  list [--dir=.]                  List all tasks from OPEN.md")
	fmt.Println("  archive [--dir=.]               Move completed tasks to BACKLOG.md")
	return nil
}

func runTaskAdd(args []string) error {
	dirFlag, rest, err := stateArgs("state task add", args, nil)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		return fmt.Errorf("usage: praetorctl state task add <description> [--dir=.]")
	}
	desc := rest[0]
	dir := stateDir(dirFlag, rest, 1)
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	loc := resolveNotice(ctx, dir)
	return withLedgerIgnore(ctx, dir, func() error {
		if err := state.AddTask(dir, desc); err != nil {
			return err
		}
		fmt.Printf("[PASS] Task added to %s: %s\n", filepath.Join(resolvedWorkingDir(loc, dir), "OPEN.md"), desc)
		return nil
	})
}

func runTaskComplete(args []string) error {
	dirFlag, rest, err := stateArgs("state task complete", args, nil)
	if err != nil {
		return err
	}
	if len(rest) == 0 {
		return fmt.Errorf("usage: praetorctl state task complete <index|text> [--dir=.]")
	}
	selector := rest[0]
	dir := stateDir(dirFlag, rest, 1)
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	loc := resolveNotice(ctx, dir)
	if err := state.CompleteTask(dir, selector); err != nil {
		return err
	}
	fmt.Printf("[PASS] Task marked completed in %s: %s\n", filepath.Join(resolvedWorkingDir(loc, dir), "OPEN.md"), selector)
	return nil
}

func runTaskList(args []string) error {
	dirFlag, rest, err := stateArgs("state task list", args, nil)
	if err != nil {
		return err
	}
	dir := stateDir(dirFlag, rest, 0)
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	loc := resolveNotice(ctx, dir)
	tasks, err := state.ListTasks(dir)
	if err != nil {
		return err
	}
	fmt.Printf("=== Tasks in %s: %d total ===\n", filepath.Join(resolvedWorkingDir(loc, dir), "OPEN.md"), len(tasks))
	for _, t := range tasks {
		status := "[ ]"
		if t.Completed {
			status = "[x]"
		}
		fmt.Printf("  %d. %s %s\n", t.Index, status, t.Description)
	}
	return nil
}

func runTaskArchive(args []string) error {
	dirFlag, rest, err := stateArgs("state task archive", args, nil)
	if err != nil {
		return err
	}
	dir := stateDir(dirFlag, rest, 0)
	ctx, cancel := context.WithTimeout(context.Background(), stateCommandTimeout)
	defer cancel()
	resolveNotice(ctx, dir)
	// Outside a Git worktree, or before the first commit, there is no commit to name and the
	// archive keeps its "local" stamp; a Git read that fails is an error, not that stamp.
	commitSHA, err := state.RecordedCommit(ctx, dir)
	if err != nil {
		return fmt.Errorf("state task archive: %w", err)
	}
	count, err := state.ArchiveCompletedTasks(dir, commitSHA)
	if err != nil {
		return err
	}
	fmt.Printf("[PASS] Archived %d completed tasks from OPEN.md to BACKLOG.md\n", count)
	return nil
}

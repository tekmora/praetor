package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

// maxUnblockTransitions is the scalar upper bound (HISS-02) on the status transitions of a
// single command invocation. The repository fan-out is bounded by config.MaxReconcileRepos,
// the cap forge.reconcile_repos is validated against.
const maxUnblockTransitions = 1000

// readyLabel is the label an unblocked issue is transitioned to.
const readyLabel = "status/ready-for-work"

// blockedLabels are the labels removed when an issue becomes unblocked.
var blockedLabels = []string{"status/blocked", "blocked"}

func runIssue(args []string) error {
	if len(args) < 1 {
		printIssueUsage()
		return nil
	}

	sub := args[0]
	subArgs := args[1:]
	timeout := 2 * time.Minute
	if sub == "reconcile" { // it reads each child of a parent again before a write; planning-sync.yml gives the job ten minutes
		timeout = 8 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	switch sub {
	case "-h", "--help", "help":
		printIssueUsage()
		return nil
	case "reconcile":
		return runIssueReconcile(ctx, subArgs)
	case "claim", "status", "release":
		return runIssueClaim(ctx, sub, subArgs)
	default:
		return fmt.Errorf("unknown issue subcommand: %s", sub)
	}
}

func printIssueUsage() {
	fmt.Println("Usage: praetorctl issue <subcommand> [arguments]")
	fmt.Println("\nSubcommands:")
	fmt.Println("  reconcile [--repos=<owner>/<name>,...] [--owner=<owner>] [--dry-run|--apply] [--max-planning-writes=N]")
	fmt.Println("            Reconcile cross-repo issue dependencies and planning state (parent task lists, epics, milestones);")
	fmt.Println("            a dry run listing every intended write is the default")
	printIssueClaimUsage()
}

// reconcileRequest is what the flags of one `issue reconcile` asked for. reposSet tells an
// explicit --repos (even an empty one, which is refused) from an unset one.
type reconcileRequest struct {
	owner, repos string
	reposSet     bool
}

// reconcileScope is the repository set of one reconciliation and the owner that qualified
// its bare names. owner is empty when no resolution step names one and no bare name needs it.
type reconcileScope struct {
	owner string
	repos []string
}

// reconcileRun is what one `issue reconcile` was asked to do once its flags are resolved.
type reconcileRun struct {
	scope     reconcileScope
	token     string
	endpoint  string
	apply     bool
	writeCap  int
	labels    issueLabelIndex
	engine    *forge.ReconcileEngine
	unblocked *forge.ReconciliationReport
	planning  *forge.PlanningReport
}

func runIssueReconcile(ctx context.Context, args []string) error {
	run, err := parseReconcileRun(ctx, args)
	if err != nil {
		return err
	}
	if err := run.load(ctx); err != nil {
		return err
	}
	if err := run.plan(ctx); err != nil {
		return err
	}

	// Every write is made before the summary is printed: printing "[PASS] applied" ahead of
	// the PATCH calls reported success for updates that had not happened yet.
	applied, failed, planningFailed := 0, 0, 0
	if run.apply {
		applied, failed = applyUnblockTransitions(ctx, run.token, run.endpoint, run.unblocked.UnblockedIssues, run.labels)
		planningFailed = run.engine.ApplyPlanning(ctx, run.planning, planningForgeFor(run.token, run.endpoint))
	}

	printReconciliationSummary(run.scope, run.unblocked, !run.apply, applied, failed)
	printPlanningSummary(run.planning, run.apply)
	if failed > 0 || planningFailed > 0 {
		return fmt.Errorf("%d of %d status transitions and %d planning writes failed", failed, applied+failed, planningFailed)
	}
	return nil
}

// parseReconcileRun parses the flags of one `issue reconcile` and resolves its scope and
// token. Nothing is read from the forge yet.
func parseReconcileRun(ctx context.Context, args []string) (*reconcileRun, error) {
	fs := flag.NewFlagSet("issue reconcile", flag.ContinueOnError)
	owner := fs.String("owner", "", "Owner qualifying bare repository names "+ownerDefaultHelp)
	reposFlag := fs.String("repos", "", "Comma-separated repositories to reconcile "+
		"(default: forge.reconcile_repos, else the current repository)")
	dryRun := fs.Bool("dry-run", true, "List every intended write and make none (the default)")
	apply := fs.Bool("apply", false, "Make the listed writes: label transitions, box ticks, parent and milestone closes")
	writeCap := fs.Int("max-planning-writes", forge.DefaultPlanningWriteCap,
		fmt.Sprintf("Planning writes one run makes, 1..%d; the rest are reported as deferred", forge.MaxPlanningWriteCap))
	tokenFlag := fs.String("token", "", "Forge API token (default: GITHUB_TOKEN or gh auth token)")
	endpoint := fs.String("endpoint", "", "Forge API endpoint (default: https://api.github.com)")
	settings := registerOperatorSettingsFlags(fs)
	if _, err := parseInterspersed(fs, args); err != nil {
		return nil, err
	}
	writes, err := reconcileWrites(fs, *dryRun, *apply)
	if err != nil {
		return nil, err
	}
	if *writeCap < 1 || *writeCap > forge.MaxPlanningWriteCap {
		return nil, fmt.Errorf("--max-planning-writes=%d is outside 1..%d", *writeCap, forge.MaxPlanningWriteCap)
	}
	if strings.Count(*reposFlag, ",") >= config.MaxReconcileRepos {
		return nil, fmt.Errorf("repository selection exceeds limit of %d comma-separated entries", config.MaxReconcileRepos)
	}
	scope, err := selectReconcileScope(ctx, reconcileRequest{owner: *owner, repos: *reposFlag,
		reposSet: flagWasSet(fs, "repos")}, settings)
	if err != nil {
		return nil, err
	}
	tok := resolveForgeAuthToken(ctx, *tokenFlag)
	if writes && tok == "" {
		return nil, fmt.Errorf("--apply needs a forge token: set GITHUB_TOKEN, sign in with gh, or pass --token")
	}
	return &reconcileRun{scope: scope, token: tok, endpoint: *endpoint, apply: writes, writeCap: *writeCap,
		labels: newIssueLabelIndex(), engine: forge.NewReconcileEngine(scope.owner)}, nil
}

// reconcileWrites decides whether the run writes. Every run is a dry run that lists the
// writes it would make unless it is asked to write: --apply, or the older --dry-run=false.
// The first run on a repository is no exception, so its drift is always listed before it
// is repaired. --apply together with an explicit --dry-run is refused.
func reconcileWrites(fs *flag.FlagSet, dryRun, apply bool) (bool, error) {
	if apply && dryRun && flagWasSet(fs, "dry-run") {
		return false, errors.New("--apply and --dry-run contradict each other: pass one of them")
	}
	return apply || !dryRun, nil
}

// load reads every selected repository's issues and milestones. Any listing failure stops
// the run before anything is planned or written.
func (r *reconcileRun) load(ctx context.Context) error {
	if err := loadFleetIssues(ctx, r.token, r.endpoint, r.scope.repos, r.engine, r.labels); err != nil {
		return fmt.Errorf("failed loading fleet issues: %w", err)
	}
	if err := loadFleetMilestones(ctx, r.token, r.endpoint, r.scope.repos, r.engine); err != nil {
		return fmt.Errorf("failed loading fleet milestones: %w", err)
	}
	return nil
}

// plan computes the unblock transitions and the planning sync's writes and findings.
func (r *reconcileRun) plan(ctx context.Context) error {
	unblocked, err := r.engine.Reconcile(ctx)
	if err != nil {
		return fmt.Errorf("issue reconciliation failed: %w", err)
	}
	planning, err := r.engine.PlanPlanning(r.writeCap)
	if err != nil {
		return fmt.Errorf("planning sync failed: %w", err)
	}
	r.unblocked, r.planning = unblocked, planning
	return nil
}

// selectReconcileScope resolves the repositories to reconcile (ADR-0014 §3): --repos, then
// forge.reconcile_repos, then the current repository, then a refusal. The owner qualifying
// bare --repos names is resolveForgeOwner's over the working directory; an unknown owner is
// an error only when a bare name needs one.
func selectReconcileScope(ctx context.Context, req reconcileRequest, settings *operatorSettingsFlags) (reconcileScope, error) {
	forgeSettings, err := loadForgeSettings(ctx, settings)
	if err != nil {
		return reconcileScope{}, fmt.Errorf("issue reconcile: %w", err)
	}
	owner, err := resolveForgeOwner(ctx, ".", req.owner, forgeSettings.DefaultOwner)
	if err != nil && !errors.Is(err, config.ErrOwnerUnknown) {
		return reconcileScope{}, fmt.Errorf("issue reconcile: %w", err)
	}
	switch {
	case req.reposSet:
		// An empty selection reconciles nothing; reporting that as a successful run exits 0
		// on a scope typo such as --repos= or --repos=",", so it is refused (BUG-727).
		repos, err := parseTargetRepos(req.repos, owner)
		if err != nil {
			return reconcileScope{}, err
		}
		if len(repos) == 0 {
			return reconcileScope{}, fmt.Errorf("issue reconcile needs at least one repository; --repos=%q selects none", req.repos)
		}
		return reconcileScope{owner: owner, repos: repos}, nil
	case len(forgeSettings.ReconcileRepos) > 0:
		return reconcileScope{owner: owner, repos: slices.Clone(forgeSettings.ReconcileRepos)}, nil
	}
	return currentRepositoryScope(ctx, req.owner, forgeSettings.DefaultOwner)
}

// currentRepositoryScope reconciles the repository in the working directory, identified by
// config.ResolveRepositoryIdentity. Without an identity there is nothing to reconcile.
func currentRepositoryScope(ctx context.Context, explicitOwner, defaultOwner string) (reconcileScope, error) {
	owner, name, err := config.ResolveRepositoryIdentity(ctx, ".", explicitOwner, defaultOwner)
	if err != nil {
		return reconcileScope{}, fmt.Errorf("issue reconcile needs at least one repository: pass --repos, "+
			"set forge.reconcile_repos, or run it inside a repository whose identity resolves: %w", err)
	}
	return reconcileScope{owner: owner, repos: []string{owner + "/" + name}}, nil
}

// parseTargetRepos splits a --repos value into coordinates, qualifying a bare name with
// owner. A bare name without an owner is an error naming it: no owner is guessed.
func parseTargetRepos(reposFlag, owner string) ([]string, error) {
	parts := strings.Split(reposFlag, ",")
	res := make([]string, 0, len(parts))
	for i := 0; i < len(parts) && i < config.MaxReconcileRepos; i++ {
		clean := strings.TrimSpace(parts[i])
		if clean == "" {
			continue
		}
		if !strings.Contains(clean, "/") {
			if owner == "" {
				return nil, fmt.Errorf("--repos entry %q names no owner: write <owner>/<name> or pass --owner: %w",
					clean, config.ErrOwnerUnknown)
			}
			clean = owner + "/" + clean
		}
		res = append(res, clean)
	}
	return res, nil
}

// issueLabelIndex remembers the label set each tracked issue carries, keyed by
// "<owner>/<repo>#<number>". GitHub's PATCH .../issues/{n} `labels` field REPLACES the
// whole label set, so an unblock transition has to merge against the current labels
// instead of sending the single status label on its own.
type issueLabelIndex map[string][]string

func newIssueLabelIndex() issueLabelIndex {
	return make(issueLabelIndex)
}

func issueLabelKey(repo string, number int) string {
	return fmt.Sprintf("%s#%d", repo, number)
}

func (idx issueLabelIndex) record(repo string, issue forge.IssueSpec) {
	if idx == nil {
		return
	}
	idx[issueLabelKey(repo, issue.ID)] = issue.Labels
}

// mergedReadyLabels returns the label set an unblocked issue must end up with: its known
// labels minus the blocked markers, plus the ready label. known is false when the issue's
// current labels were never observed, in which case no replacing PATCH may be sent.
func (idx issueLabelIndex) mergedReadyLabels(repo string, number int) (merged []string, known bool) {
	current, known := idx[issueLabelKey(repo, number)]
	if !known {
		return nil, false
	}
	merged = make([]string, 0, len(current)+1)
	for _, label := range current {
		if isBlockedLabel(label) || strings.EqualFold(label, readyLabel) {
			continue
		}
		merged = append(merged, label)
	}
	return append(merged, readyLabel), true
}

func isBlockedLabel(label string) bool {
	for _, blocked := range blockedLabels {
		if strings.EqualFold(label, blocked) {
			return true
		}
	}
	return false
}

func loadFleetIssues(ctx context.Context, token, endpoint string, repos []string,
	engine *forge.ReconcileEngine, labels issueLabelIndex) error {
	for i := 0; i < len(repos) && i < config.MaxReconcileRepos; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A malformed coordinate is refused, not skipped: skipping reported a clean
		// reconciliation for a repository that was never read.
		owner, name, err := util.SplitGitHubRepository(repos[i])
		if err != nil {
			return fmt.Errorf("reconcile %s: %w", repos[i], err)
		}
		ghDriver := forge.NewGitHubDriver(token, endpoint)
		ghDriver.SetRepository(owner, name)

		issues, err := ghDriver.ListIssues(ctx, "all")
		if err != nil {
			return fmt.Errorf("list issues for %s: %w", repos[i], err)
		}
		for _, issue := range issues {
			engine.TrackIssue(repos[i], issue)
			labels.record(repos[i], issue)
		}
	}
	return nil
}

// applyUnblockTransitions performs the label transitions and returns how many succeeded
// and how many failed, so the caller can report the real outcome and exit non-zero.
func applyUnblockTransitions(ctx context.Context, token, endpoint string,
	unblocked []forge.UnblockAction, labels issueLabelIndex) (applied, failed int) {
	if len(unblocked) > maxUnblockTransitions {
		fmt.Printf("[WARN] Refusing %d transitions: maximum is %d\n", len(unblocked), maxUnblockTransitions)
		return 0, len(unblocked)
	}
	for i := 0; i < len(unblocked) && i < maxUnblockTransitions; i++ {
		u := unblocked[i]
		if ctx.Err() != nil {
			fmt.Printf("[WARN] Aborting transitions: %v\n", ctx.Err())
			return applied, failed + (len(unblocked) - i)
		}
		owner, name, err := util.SplitGitHubRepository(u.Repo)
		if err != nil {
			fmt.Printf("[WARN] Skipping %s#%d: %v\n", u.Repo, u.IssueNumber, err)
			failed++
			continue
		}
		ghDriver := forge.NewGitHubDriver(token, endpoint)
		ghDriver.SetRepository(owner, name)

		_, known := labels.mergedReadyLabels(u.Repo, u.IssueNumber)
		if !known {
			fmt.Printf("[WARN] Skipping %s#%d: the issue was not observed in this reconciliation\n",
				u.Repo, u.IssueNumber)
			failed++
			continue
		}
		if err := transitionUnblocked(ctx, ghDriver, u.IssueNumber); err != nil {
			fmt.Printf("[WARN] Failed updating issue %s#%d: %v\n", u.Repo, u.IssueNumber, err)
			failed++
			continue
		}
		fmt.Printf("[APPLIED] %s#%d transitioned to %s\n", u.Repo, u.IssueNumber, readyLabel)
		applied++
	}
	return applied, failed
}

// transitionUnblocked uses additive APIs to preserve labels added since the scan.
func transitionUnblocked(ctx context.Context, gh *forge.GitHubDriver, number int) error {
	if err := gh.AddLabels(ctx, number, []string{readyLabel}); err != nil {
		return err
	}
	for _, label := range blockedLabels {
		if err := gh.RemoveLabel(ctx, number, label); err != nil {
			return err
		}
	}
	return nil
}

func printReconciliationSummary(scope reconcileScope, rep *forge.ReconciliationReport, dryRun bool, applied, failed int) {
	fmt.Printf("=== Cross-Repo Dependency Reconciliation: %d repositories ===\n", len(scope.repos))
	if scope.owner != "" {
		fmt.Printf("Owner of bare repository names: %s\n", scope.owner)
	}
	fmt.Printf("Evaluated Issues: %d | Unblocked: %d | Still Blocked: %d\n\n",
		rep.EvaluatedCount, len(rep.UnblockedIssues), len(rep.StillBlocked))

	for _, unblocked := range rep.UnblockedIssues {
		fmt.Printf("  [UNBLOCKED] %s#%d: %s\n", unblocked.Repo, unblocked.IssueNumber, unblocked.Title)
		fmt.Printf("     Resolved: %s | Action: %s\n", strings.Join(unblocked.ResolvedPrereqs, ", "), unblocked.ActionTaken)
	}

	for _, blocked := range rep.StillBlocked {
		fmt.Printf("  [BLOCKED]   %s#%d (Pending: %s)\n",
			blocked.Repo, blocked.IssueNumber, strings.Join(blocked.PendingPrereqs, ", "))
	}

	if dryRun {
		fmt.Println("\n[INFO] Dry run: nothing was written. Pass --apply to make the status transitions and the planning writes below.")
		return
	}
	if failed > 0 {
		fmt.Printf("\n[FAIL] %d status transition(s) applied, %d failed.\n", applied, failed)
		return
	}
	fmt.Printf("\n[PASS] %d status transition(s) applied across forge issue trackers.\n", applied)
}

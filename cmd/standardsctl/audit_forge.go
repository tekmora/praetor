// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// actionsForgeHost is the only forge the live Actions and branch protection checks read:
	// the origin remote must name the manifest's repository on it.
	actionsForgeHost = "github.com"
	// actionsForgeTimeout bounds every live forge read of one audit or plan run, the Actions
	// reads and the branch protection read together (HISS-02).
	actionsForgeTimeout = 3 * time.Minute
	// offlineFlagUsage is the --offline help text of audit and plan.
	offlineFlagUsage = "Read nothing from the forge: the live Actions permission, workflow run and branch protection checks report as not made"
)

var (
	// actionsForgeEndpoint is the GitHub REST API the live forge checks read. Tests point it
	// at a stand-in forge; nothing else changes it.
	actionsForgeEndpoint = util.DefaultGitHubAPIBase
	// resolveActionsToken finds the token the live forge checks read with: GITHUB_TOKEN,
	// GH_TOKEN, then the gh CLI session, and the reason a gh on PATH refused the read for a
	// temporary cause (util.ResolveAuthTokenRefusal). TestMain replaces it, so no test reads
	// the operator's credential or asks the real forge.
	resolveActionsToken = func(ctx context.Context) (string, string) { return util.ResolveAuthTokenRefusal(ctx, "") }
)

// missingForgeLogin is the reason a live forge check gives when no token was found.
const missingForgeLogin = "no forge token: set GITHUB_TOKEN or GH_TOKEN, or sign in with gh"

// actionsToken resolves the live forge checks' token, or the reason they are not made: a gh
// that refused the token read for a temporary cause, such as a guard wrapper while the login
// keyring is locked, is a skip naming that refusal (skipped), reported at once instead of after
// the forge deadline and never as a pass; no token at all is missingForgeLogin.
func actionsToken(ctx context.Context) (token, notMade string, skipped bool) {
	token, refusal := resolveActionsToken(ctx)
	switch {
	case refusal != "":
		return "", "forge not read, skipped: gh refused the token read: " + refusal, true
	case token == "":
		return "", missingForgeLogin, false
	default:
		return token, "", false
	}
}

// visibilityReader reads what visibility the repository has on the forge: forge.GitHubDriver,
// or a stand-in in tests.
type visibilityReader interface {
	RepositoryVisibility(ctx context.Context) (string, error)
}

// actionsForge is the live forge reader of one audit or plan run, or why there is none: the
// Actions reads, the branch protection read and the repository visibility read go through the
// same driver.
type actionsForge struct {
	reader     auditActionsReader
	protection protectionReader
	visibility visibilityReader
	runs       *forge.WorkflowRunReport
	notMade    string
	// skipped marks a notMade that a temporary refusal caused (actionsToken).
	skipped bool
}

// auditActionsReader supplies the live Actions checks and job duration measurements.
type auditActionsReader interface {
	forge.ActionsReader
	forge.JobTimeoutReader
}

// openActionsForge decides whether the live forge checks may ask the forge: not with
// --offline, not without the manifest's repository identity, not unless the origin remote
// names that repository on github.com (so a read never describes another repository), and
// not without a token. Each refusal is the reason the report gives for the check not made.
func openActionsForge(ctx context.Context, rootDir string, repo config.RepositoryMetadata, offline bool) actionsForge {
	if offline {
		return actionsForge{notMade: "--offline"}
	}
	if repo.Owner == "" || repo.Name == "" {
		return actionsForge{notMade: "the manifest sets no repository.owner and repository.name"}
	}
	if err := verifyOriginIdentity(ctx, rootDir, actionsForgeHost, repo.Owner, repo.Name); err != nil {
		return actionsForge{notMade: err.Error()}
	}
	token, notMade, skipped := actionsToken(ctx)
	if token == "" {
		return actionsForge{notMade: notMade, skipped: skipped}
	}
	driver := forge.NewGitHubDriver(token, actionsForgeEndpoint)
	driver.SetRepository(repo.Owner, repo.Name)
	return actionsForge{reader: driver, protection: driver, visibility: driver}
}

// readActionsPermissions compares declared with the live workflow permissions, or returns why
// the comparison was not made.
func readActionsPermissions(ctx context.Context, declared config.ActionsPolicy, live actionsForge) (forge.ActionsFinding, string) {
	if live.reader == nil {
		return forge.ActionsFinding{}, live.notMade
	}
	state, err := live.reader.WorkflowPermissions(ctx)
	if err != nil {
		return forge.ActionsFinding{}, err.Error()
	}
	return forge.EvaluateLiveActionsPermissions(declared, state), ""
}

// auditLiveForge is the audit gate that reads the forge (#611, #612, #159). The live workflow
// permissions are compared with overrides.actions and fail the audit on drift. Each
// workflow's recent runs on the default branch are reported, and never fail it: the operator
// chose read-and-report for them. The repository visibility is compared with repository.visibility
// and fails the audit on drift (auditRepositoryVisibility). The branch protection the default
// branch enforces is compared with the declared policy and fails the audit on drift
// (auditLiveBranchProtection). Every check runs whatever an earlier one found, and the failures
// are joined, so one drift never hides another. A check the forge did not answer is named as not
// made, never passed. sync --remote reconciles the branch protection and neither Actions setting.
func auditLiveForge(ctx context.Context, manifest *config.Manifest, rootDir string, policy *config.ResolvedPolicy, offline bool) error {
	ctx, cancel := context.WithTimeout(ctx, actionsForgeTimeout)
	defer cancel()
	live := openActionsForge(ctx, rootDir, manifest.Repository, offline)
	permissions := auditActionsPermissions(ctx, manifest.Overrides.Actions, live)
	visibility := auditRepositoryVisibility(ctx, manifest.Repository, live)
	live.runs = auditWorkflowRuns(ctx, manifest, rootDir, live)
	return errors.Join(permissions, visibility, auditLiveBranchProtection(ctx, manifest, rootDir, policy, live))
}

// auditLiveBranchProtection compares the branch protection the default branch enforces on the
// forge, from its rulesets and its legacy protection object alike, with the declared policy and
// the status checks rendered from this checkout's declaration (auditProtectionTarget), through the
// comparison plan --remote prints (compareLiveProtection). The committed ruleset gate reads only the file
// (adopt.AuditBranchProtectionWithPolicy), so a ruleset GitHub never applied passed it (#159).
// Drift fails the audit and names every property that differs; a setting stricter than declared
// passes. Like the committed ruleset gate, it compares nothing when adoption.decline declines
// the branch-ruleset step or the policy requires no ruleset. A read the forge did not answer is a
// check not made ([SKIP]); a comparison that cannot be evaluated, such as an invalid review
// requirement or more required checks than a ruleset holds, is a local defect and fails.
func auditLiveBranchProtection(ctx context.Context, manifest *config.Manifest, rootDir string, policy *config.ResolvedPolicy, live actionsForge) error {
	notCompared, err := liveProtectionNotCompared(manifest, policy, live)
	if err != nil {
		return err
	}
	if notCompared != "" {
		fmt.Println(notCompared)
		return nil
	}
	skip, info := unadoptedDefaultBranchNote(ctx, rootDir, manifest)
	if info != "" {
		fmt.Println(info)
	}
	if skip != "" {
		fmt.Println(skip)
		return nil
	}
	target, notes, err := auditProtectionTarget(ctx, rootDir, manifest, policy.BranchProtection, live.runs)
	if err != nil {
		return fmt.Errorf("[FAIL] Live branch protection audit failed: %w", err)
	}
	protection, findings, err := compareLiveProtection(ctx, live.protection, target)
	var unread *forgeReadError
	switch {
	case errors.As(err, &unread):
		fmt.Printf("[SKIP] Live branch protection not compared with the forge: %v\n", err)
		return nil
	case err != nil:
		return fmt.Errorf("[FAIL] Live branch protection audit failed: %w", err)
	}
	printLines(notes)
	return errors.Join(liveProtectionVerdict(target, protection, findings), liveMergeQueueVerdict(ctx, rootDir, target, protection))
}

// auditProtectionTarget uses the same declared checks as plan and ruleset apply, less any check
// that the default branch does not report yet (from origin/<branch> or the forge workflow-run
// report). The fetched default branch also supplies evidence of a pending rename.
func auditProtectionTarget(ctx context.Context, rootDir string, manifest *config.Manifest, policy config.BranchProtectionPolicy, runs ...*forge.WorkflowRunReport) (protectionTarget, []string, error) {
	target, err := liveProtectionTarget(ctx, rootDir, manifest, policy)
	if err != nil {
		return protectionTarget{}, nil, err
	}
	report := firstRunReport(runs)
	ref := "origin/" + target.branch
	commit, err := originBranchTip(ctx, rootDir, target.branch)
	if err != nil {
		return protectionTarget{}, nil, err
	}
	if commit == "" {
		return pendingProtectionRenames(ctx, rootDir, "", ref, target, nil, report)
	}
	target.additions, err = pushedWorkflowAdditions(ctx, rootDir, commit, target)
	if errors.Is(err, forge.ErrCommittedWorkflowAbsent) {
		return target, absentWorkflowNote(ref, err), nil
	}
	if err != nil {
		return protectionTarget{}, nil, fmt.Errorf("discover added status checks since %s: %w", ref, err)
	}
	ancestor, err := util.RunGitProbe(ctx, rootDir, 128, "merge-base", "HEAD", commit)
	if err != nil {
		note := fmt.Sprintf("[INFO] Pending status check renames not evaluated: no common ancestor of HEAD and %s (%v).", ref, err)
		target, notes, pendingErr := pendingProtectionRenames(ctx, rootDir, commit, ref, target, nil, report)
		return target, append([]string{note}, notes...), pendingErr
	}
	renamed, err := forge.RequiredStatusContextRenames(ctx, rootDir, strings.TrimSpace(string(ancestor.Stdout)),
		target.repository, forge.ForMergeQueue(policy.MergeQueue))
	if errors.Is(err, forge.ErrCommittedWorkflowAbsent) {
		return target, absentWorkflowNote(ref, err), nil
	}
	if err != nil {
		return protectionTarget{}, nil, fmt.Errorf("discover pending status check renames from %s: %w", ref, err)
	}
	return pendingProtectionRenames(ctx, rootDir, commit, ref, target, renamed, report)
}

// pushedWorkflowAdditions requires a named feature branch at its exact origin tip.
func pushedWorkflowAdditions(ctx context.Context, rootDir, commit string, target protectionTarget) ([]string, error) {
	ref, status, err := util.RunGitProbeStatus(ctx, rootDir, 4096, "symbolic-ref", "--quiet", "HEAD")
	if err != nil || status != 0 {
		return nil, err
	}
	localRef := strings.TrimSuffix(string(ref.Stdout), "\n")
	branch, named := strings.CutPrefix(localRef, "refs/heads/")
	if !named || branch == target.branch {
		return nil, nil
	}
	tracking, err := originBranchTip(ctx, rootDir, branch)
	if err != nil || tracking == "" {
		return nil, err
	}
	head, err := exactRefTip(ctx, rootDir, localRef)
	if err != nil || tracking != head {
		return nil, err
	}
	return forge.AddedWorkflowContexts(ctx, rootDir, commit, target.repository)
}

// originBranchTip returns the exact tracking ref's object ID, or empty if the ref is absent.
func originBranchTip(ctx context.Context, rootDir, branch string) (string, error) {
	if _, err := util.RunGitProbe(ctx, rootDir, 4096, "check-ref-format", "--branch", branch); err != nil {
		return "", fmt.Errorf("validate branch %q: %w", branch, err)
	}
	return exactRefTip(ctx, rootDir, "refs/remotes/origin/"+branch)
}

// exactRefTip reads only the given full ref. Revision lookup can substitute a tag
// named after a missing local branch or remote-tracking ref.
func exactRefTip(ctx context.Context, rootDir, ref string) (string, error) {
	// Only the quiet form distinguishes a missing ref (exit 1) from a fatal read error.
	_, status, err := util.RunGitProbeStatus(ctx, rootDir, 4096, "show-ref", "--verify", "--quiet", "--", ref)
	if err != nil || status != 0 {
		return "", err
	}
	tip, err := util.RunGitProbe(ctx, rootDir, 128, "show-ref", "--verify", "--hash", "--", ref)
	if err != nil {
		return "", fmt.Errorf("read ref %q: %w", ref, err)
	}
	return strings.TrimSuffix(string(tip.Stdout), "\n"), nil
}

// firstRunReport returns the first workflow run report in runs, or nil if runs is empty.
func firstRunReport(runs []*forge.WorkflowRunReport) *forge.WorkflowRunReport {
	if len(runs) == 0 {
		return nil
	}
	return runs[0]
}

// A squash or rebase merge can leave HEAD's merge-base before an already landed rename.
// The fetched branch's own checks close that window, and checks the default branch does not
// report yet (on origin/<branch> or in the forge workflow-run report) are excused as not compared.
func pendingProtectionRenames(ctx context.Context, rootDir, commit, ref string, target protectionTarget, renames []forge.StatusContextRename, report *forge.WorkflowRunReport) (protectionTarget, []string, error) {
	opts := []forge.ContextOption{forge.ForMergeQueue(target.policy.MergeQueue), forge.WithDeclaredStatusContexts(target.policy.StatusContexts)}
	var notes []string
	if len(renames) > 0 {
		contexts, err := forge.RequiredStatusContextsAt(ctx, rootDir, commit, target.repository, opts...)
		if errors.Is(err, forge.ErrCommittedWorkflowAbsent) {
			return target, absentWorkflowNote(ref, err), nil
		}
		if err != nil {
			return protectionTarget{}, nil, fmt.Errorf("read landed status check renames from %s: %w", ref, err)
		}
		target.renames, notes = filterUnlandedRenames(ref, renames, contexts)
	}
	unreported, err := forge.UnreportedStatusContexts(ctx, rootDir, commit, target.repository, report, opts...)
	if errors.Is(err, forge.ErrCommittedWorkflowAbsent) {
		target.renames = nil
		return target, absentWorkflowNote(ref, err), nil
	}
	if err != nil {
		return protectionTarget{}, nil, fmt.Errorf("read unreported status checks from %s: %w", ref, err)
	}
	// Keep pushed additions in the full app-aware comparison, even for an unreported file.
	unreported = slices.DeleteFunc(unreported, func(name string) bool { return slices.Contains(target.additions, name) })
	target, notes = excuseUnreportedChecks(commit, ref, target, unreported, report != nil, notes)
	return target, notes, nil
}

// filterUnlandedRenames drops renames whose target context is already declared in contexts, returning unlanded renames and advisory notes.
func filterUnlandedRenames(ref string, renames []forge.StatusContextRename, contexts []string) ([]forge.StatusContextRename, []string) {
	var unlanded []forge.StatusContextRename
	var notes []string
	for _, rename := range renames {
		if slices.Contains(contexts, rename.New) {
			notes = append(notes, fmt.Sprintf("[INFO] Pending status check rename dropped: %q -> %q; %s already declares %q.",
				rename.Old, rename.New, ref, rename.New))
			continue
		}
		unlanded = append(unlanded, rename)
	}
	return unlanded, notes
}

// absentWorkflowNote formats an informational note indicating pending status check renames were not evaluated because the workflow file is absent.
func absentWorkflowNote(ref string, err error) []string {
	return []string{fmt.Sprintf("[INFO] Pending status check renames not evaluated: %s (%v); declared checks remain compared.", ref, err)}
}

// excuseUnreportedChecks excludes status checks that ref does not report yet, recording informational notes on target.
func excuseUnreportedChecks(commit, ref string, target protectionTarget, unreported []string, hasRuns bool, notes []string) (protectionTarget, []string) {
	if commit == "" && hasRuns {
		notes = append(notes, fmt.Sprintf("[INFO] Live branch protection of %s: %s is not in this checkout, so status checks are compared with the ones the forge default branch (%s) reports.",
			target.branch, ref, target.branch))
	}
	excused := slices.DeleteFunc(slices.Clone(target.contexts), func(check string) bool { return !slices.Contains(unreported, check) })
	if len(excused) == 0 {
		return target, notes
	}
	if commit != "" {
		notes = append(notes, fmt.Sprintf("[INFO] Live branch protection of %s: status checks compared with the ones %s (%s) reports.",
			target.branch, ref, shortHead(commit)))
	}
	notes = append(notes, fmt.Sprintf("[INFO] Live branch protection of %s: not compared yet, as %s does not report them: %s. "+
		"Once they are on %s, 'praetorctl sync --remote' requires them.", target.branch, ref, strings.Join(excused, ", "), target.branch))
	target.contexts = slices.DeleteFunc(slices.Clone(target.contexts), func(check string) bool { return slices.Contains(excused, check) })
	return target, notes
}

// liveProtectionNotCompared returns the line of a live branch protection check that is not
// made, and why: the branch-ruleset step declined, a policy that requires no ruleset, or a forge
// the audit may not ask (openActionsForge). It returns "" when the comparison runs.
func liveProtectionNotCompared(manifest *config.Manifest, policy *config.ResolvedPolicy, live actionsForge) (string, error) {
	decline, err := adopt.AuditDecline(manifest, "branch-ruleset")
	switch {
	case err != nil:
		return "", fmt.Errorf("[FAIL] Live branch protection audit failed: %w", err)
	case decline.Declined:
		return "[INFO] Live branch protection not compared with the forge: branch-ruleset declined by adoption.decline.", nil
	case policy == nil:
		return "", errors.New("[FAIL] Live branch protection audit failed: policy is required")
	case !adopt.RulesetRequired(policy.BranchProtection):
		return "[INFO] Live branch protection not compared with the forge: policy requires neither linear history nor signed commits, so it declares no branch protection ruleset.", nil
	case live.protection == nil:
		return "[SKIP] Live branch protection not compared with the forge: " + live.notMade, nil
	}
	return "", nil
}

// maxManifestListBytes bounds git's answer to the listing of the manifest path in one commit: at
// most its name and a newline.
const maxManifestListBytes = 1024

// unadoptedDefaultBranchNote returns the [SKIP] line of a live branch protection comparison that
// is not made because origin's default branch carries no manifest yet, as on the first push of an
// adoption, or "" when the comparison runs. The second value is an [INFO] line naming a presence
// that could not be read: that is not a skip, so the comparison runs and fails as it does today.
func unadoptedDefaultBranchNote(ctx context.Context, rootDir string, manifest *config.Manifest) (string, string) {
	branch, err := forge.RepositoryDefaultBranch(ctx, rootDir, manifest)
	if err != nil {
		return "", fmt.Sprintf("[INFO] Live branch protection not compared yet: could not read the default branch (%v); the comparison runs.", err)
	}
	present, err := defaultBranchHasManifest(ctx, rootDir, branch)
	if err != nil {
		return "", fmt.Sprintf("[INFO] Live branch protection of %s: could not read whether origin/%s carries %s (%v); the comparison runs.",
			branch, branch, config.ManifestFileName, err)
	}
	if present {
		return "", ""
	}
	return fmt.Sprintf("[SKIP] Live branch protection of %[1]s not compared with the forge: %[1]s carries no %[2]s yet, "+
		"so the adoption that adds it has not reached it. The comparison starts with the first push after the manifest reaches %[1]s.",
		branch, config.ManifestFileName), ""
}

// defaultBranchHasManifest reports whether the commit origin/<branch> points at in this checkout
// holds the manifest. It reads the fetched ref, as the evidence for a pending rename is read,
// so no second forge read is made. An origin ref this checkout does not hold is an error, not an
// absent manifest.
func defaultBranchHasManifest(ctx context.Context, rootDir, branch string) (bool, error) {
	commit, err := originBranchTip(ctx, rootDir, branch)
	if err != nil {
		return false, err
	}
	if commit == "" {
		return false, fmt.Errorf("origin/%s is not in this checkout", branch)
	}
	out, err := util.RunGitProbe(ctx, rootDir, maxManifestListBytes, "ls-tree", "--name-only", commit, "--", config.ManifestFileName)
	if err != nil {
		return false, fmt.Errorf("list %s at %s: %w", config.ManifestFileName, shortHead(commit), err)
	}
	return strings.TrimSpace(string(out.Stdout)) == config.ManifestFileName, nil
}

// liveProtectionReconcileHint is the remedy a drift failure names. plan --remote and sync --remote
// require the checks of the workflows of the checkout they run in, not the default branch's, and a
// sync keeps every check it finds required, so only a sync from an up-to-date default branch
// requires what that branch runs. sync --remote also writes the labels and repository metadata,
// which plan --remote does not preview.
const liveProtectionReconcileHint = "To reconcile it, run 'praetorctl plan --remote' and then 'praetorctl sync --remote' " +
	"from an up-to-date checkout of %[1]s, not from another branch:\n" +
	"  both require the status checks of the workflows of the checkout they run in, and sync keeps every check it finds " +
	"required, so a sync from another branch requires its jobs that %[1]s does not run, and they block every pull request until removed by hand.\n" +
	"  sync --remote also writes the labels in .config/labels.yaml and the repository description, homepage and topics; " +
	"plan --remote previews only the branch protection, so review those first.\n" +
	"  Both read the token from --token, GITHUB_TOKEN or GH_TOKEN, never from the gh session."

// liveProtectionVerdict passes a branch that enforces every declared property and fails one that
// does not, naming each differing property with its declared and live value and the remedy
// (liveProtectionReconcileHint). A default branch GitHub does not have yet enforces nothing, so
// it is reported as not compared, in one line, until it is pushed.
func liveProtectionVerdict(target protectionTarget, live *forge.LiveBranchProtection, findings []forge.ProtectionFinding) error {
	if live.Missing {
		fmt.Printf("[SKIP] Live branch protection of %[1]s not compared with the forge: %[1]s does not exist on GitHub yet, "+
			"so nothing is enforced on it. The audit compares it once it is pushed; 'praetorctl plan --remote' shows what "+
			"the rulesets that target it require.\n", target.branch)
		return nil
	}
	var drift []string
	var additions, rename bool
	for _, finding := range findings {
		switch finding.Verdict {
		case forge.ProtectionDrift:
			drift = append(drift, "  "+describeProtectionFinding(finding))
		case forge.ProtectionPending:
			line := describeProtectionFinding(finding)
			if finding.Property == forge.InFlightStatusChecks {
				additions = true
				line += fmt.Sprintf(". Run 'praetorctl plan --remote' then 'praetorctl sync --remote' after merge from an up-to-date checkout of %s.", target.branch)
			} else {
				rename = true
			}
			fmt.Printf("[INFO] Live branch protection of %s: %s\n", target.branch, line)
		case forge.ProtectionStricter:
			fmt.Printf("[PASS] Live branch protection of %s: live is stricter than declared: %s declared %s, live %s\n",
				target.branch, finding.Property, finding.Declared, finding.Live)
		}
	}
	switch {
	case len(drift) != 0:
		return fmt.Errorf("[FAIL] Live branch protection of %s on GitHub does not match the declared policy (%s):\n%s\n%s",
			target.branch, describeMechanisms(live), strings.Join(drift, "\n"), fmt.Sprintf(liveProtectionReconcileHint, target.branch))
	case rename:
		fmt.Printf("[PASS] Live branch protection of %s: declared policy satisfied within one pending rename window (%s).\n", target.branch, describeMechanisms(live))
	case !additions:
		fmt.Printf("[PASS] Live branch protection of %s compared with the forge: GitHub enforces every declared property (%s).\n",
			target.branch, describeMechanisms(live))
	}
	return nil
}

// auditActionsPermissions prints the permission check and returns the failure of a drifted one.
func auditActionsPermissions(ctx context.Context, declared *config.ActionsPolicy, live actionsForge) error {
	if declared == nil {
		fmt.Println("[INFO] Actions workflow permissions: overrides.actions declares none; nothing compared with the forge.")
		return nil
	}
	finding, notMade := readActionsPermissions(ctx, *declared, live)
	switch {
	case notMade != "":
		fmt.Printf("[SKIP] Actions workflow permissions not compared with the forge: %s\n", notMade)
	case finding.Verdict.Failed():
		return fmt.Errorf("[FAIL] Actions workflow permissions %s: %s", finding.Verdict, finding.Detail)
	default:
		fmt.Printf("[PASS] Actions workflow permissions compared with the forge: %s.\n", finding.Detail)
	}
	return nil
}

// auditRepositoryVisibility compares the declared repository visibility with what the forge
// reports, or reports why the comparison was not made. Drift fails the audit and changing
// visibility is left to the operator.
func auditRepositoryVisibility(ctx context.Context, repo config.RepositoryMetadata, live actionsForge) error {
	if strings.TrimSpace(repo.Visibility) == "" {
		fmt.Println("[INFO] Repository visibility not compared with the forge: repository.visibility declares none.")
		return nil
	}
	if live.visibility == nil {
		fmt.Printf("[SKIP] Repository visibility not compared with the forge: %s\n", live.notMade)
		return nil
	}
	liveVisibility, err := live.visibility.RepositoryVisibility(ctx)
	if err != nil {
		fmt.Printf("[SKIP] Repository visibility not compared with the forge: %v\n", err)
		return nil
	}
	drift := forge.VisibilityDrift(repo.Visibility, liveVisibility)
	if drift != "" {
		return fmt.Errorf("[FAIL] Repository visibility compared with the forge: %s; changing visibility is the operator's decision", drift)
	}
	fmt.Printf("[PASS] Repository visibility compared with the forge: GitHub reports %s.\n", liveVisibility)
	return nil
}

// auditWorkflowRuns prints the workflow run report, or why the runs were not read, and returns
// the report when read.
func auditWorkflowRuns(ctx context.Context, manifest *config.Manifest, rootDir string, live actionsForge) *forge.WorkflowRunReport {
	if live.reader == nil {
		fmt.Printf("[SKIP] Workflow runs not read from the forge: %s\n", live.notMade)
		return nil
	}
	branch, err := forge.RepositoryDefaultBranch(ctx, rootDir, manifest)
	if err != nil {
		fmt.Printf("[SKIP] Workflow runs not read from the forge: %v\n", err)
		return nil
	}
	report, err := forge.AuditWorkflowRunHealth(ctx, rootDir, branch, live.reader, manifest.WorkflowRuns)
	if err != nil {
		fmt.Printf("[SKIP] Workflow runs on %s not read from the forge: %v\n", branch, err)
		return nil
	}
	printLines(report.Lines())
	return &report
}

// printPlanActionsPermissions previews the live workflow permission comparison. plan reports
// the verdict and never fails on it, as it reports file drift; the audit fails.
func printPlanActionsPermissions(ctx context.Context, manifest *config.Manifest, rootDir string, offline bool) {
	fmt.Println("\nLive Actions workflow permissions (read-only; sync does not change them):")
	declared := manifest.Overrides.Actions
	if declared == nil {
		fmt.Println("  - overrides.actions declares none; nothing compared")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, actionsForgeTimeout)
	defer cancel()
	finding, notMade := readActionsPermissions(ctx, *declared, openActionsForge(ctx, rootDir, manifest.Repository, offline))
	if notMade != "" {
		fmt.Printf("  - not compared: %s\n", notMade)
		return
	}
	fmt.Printf("  - %s: %s\n", finding.Verdict, finding.Detail)
}

// liveMergeQueueVerdict fails a branch the forge protects with a merge queue and a required
// status check whose workflow lacks the merge_group trigger (#893): no group reports it, so
// every queued group waits for it until the queue's check timeout. It passes silently for a
// branch without a merge_queue rule, and names the workflow path and the missing trigger. A queue
// the policy does not declare fails first: the declared key alone selects the merge_group
// contexts, so the branch is not judged against a selection the policy never made.
func liveMergeQueueVerdict(ctx context.Context, rootDir string, target protectionTarget, live *forge.LiveBranchProtection) error {
	if !target.policy.MergeQueue && live != nil && live.HasActiveRule(forge.MergeQueueRule) {
		return errors.New("[FAIL] " + forge.UndeclaredMergeQueueFailure(target.branch))
	}
	findings, err := forge.LiveMergeQueueFindings(ctx, rootDir, live)
	if err != nil {
		return fmt.Errorf("[FAIL] Live branch protection of %s: read the merge_group triggers: %w", target.branch, err)
	}
	if text := forge.MergeQueueFailure("Live branch protection of "+target.branch, findings); text != "" {
		return errors.New("[FAIL] " + text)
	}
	return nil
}

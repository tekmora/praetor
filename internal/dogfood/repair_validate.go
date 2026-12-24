package dogfood

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/harvester"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/secretscan"
)

var errRepairPublicRerun = errors.New("verified public report lacks current policy or baseline evidence; rerun required")

// errRepairUnreadRerun answers a report without the decision, one saved before it was recorded or one it was taken out of, that
// holds a changed shell unit no rule ran over.
var errRepairUnreadRerun = errors.New("verified public report holds a changed shell unit that was not read and no " +
	"unread_shell_decision to replay it with; rerun required")

// errRepairUnreadManifest answers a report that records shell-unread entries where the manifest to hold them against cannot be read.
var errRepairUnreadManifest = errors.New("verified public report records shell-unread entries that cannot be checked against " +
	"the manifest committed at its source commit in the retained checkout; rerun required")

// maxRepairManifestBytes bounds the committed manifest read for one public case (HISS-02).
const maxRepairManifestBytes = 1 << 20

// RepairUnprovenCase names a verified case whose recorded shell-unread entries could not be held against the manifest committed
// at its source commit, and why. Its verification is not proven by this replay.
type RepairUnprovenCase struct {
	CaseID string `json:"case_id"`
	Reason string `json:"reason"`
}

// repairRefusals collects the refusals that stay with their case.
type repairRefusals struct {
	unproven []RepairUnprovenCase
	// first is the first of them as the refusal of the whole report, for a suite with nothing else to plan.
	first error
}

// take keeps err, the refusal of case number, when the case answers for it alone, and returns every other one as the refusal of
// the whole report.
func (r *repairRefusals) take(number int, caseID string, err error) error {
	if err == nil {
		return nil
	}
	refusal := fmt.Errorf("repair case %d: %w", number, err)
	if !errors.Is(err, errRepairUnreadManifest) {
		return refusal
	}
	if r.first == nil {
		r.first = refusal
	}
	r.unproven = append(r.unproven, RepairUnprovenCase{CaseID: caseID, Reason: repairExcerpt(err.Error())})
	return nil
}

// outcome is what the cases leave: the unproven ones, or with no failed case to plan the first refusal. What could not be read
// after the context ended says nothing of a checkout, so no case is then named unproven and the context's error is the answer.
func (r *repairRefusals) outcome(ctx context.Context, failed int) ([]RepairUnprovenCase, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("replay the cases of the repair report: %w", err)
	}
	if failed == 0 && r.first != nil {
		return nil, r.first
	}
	return r.unproven, nil
}

// repairBounds is what a replay holds a retained suite to: the time it ran in, and the folder its checkouts are read below.
type repairBounds struct {
	started, finished time.Time
	folder            string
}

// validateRepairReport refuses a report a plan cannot rest on, and returns its hash with the verified cases it could not prove.
func validateRepairReport(ctx context.Context, report *SuiteReport) (string, []RepairUnprovenCase, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if err := validateRepairHeader(report); err != nil {
		return "", nil, err
	}
	data, err := json.Marshal(report)
	if err != nil || len(data) > maxRepairReportBytes {
		return "", nil, errors.New("repair report cannot encode within its 8 MiB bound")
	}
	if err := validateRepairJSON(data); err != nil {
		return "", nil, err
	}
	unproven, err := validateRepairCases(ctx, report)
	if err != nil {
		return "", nil, err
	}
	return repairBytesHash(data), unproven, nil
}

func validateRepairHeader(report *SuiteReport) error {
	if report == nil || report.Version != 1 || len(report.Cases) < 1 || len(report.Cases) > MaxSuiteCases {
		return errors.New("repair report requires version 1 and 1..8 cases")
	}
	if report.Options.Stage != "verify" || report.StartedAt.IsZero() || report.FinishedAt.IsZero() || report.FinishedAt.Before(report.StartedAt) || !suiteSHA.MatchString(report.ConfigSHA256) {
		return errors.New("repair report requires completed verification and a config fingerprint")
	}
	return nil
}

// validateRepairCases validates each case. A verified case whose manifest cannot be read refuses itself alone, so that the failed
// cases beside it are planned as ever; with no failed case there is nothing else to plan, and the report is refused with it.
func validateRepairCases(ctx context.Context, report *SuiteReport) ([]RepairUnprovenCase, error) {
	failed := 0
	var refusals repairRefusals
	seen := make(map[string]bool)
	run := repairBounds{started: report.StartedAt, finished: report.FinishedAt, folder: report.retained}
	for i := 0; i < len(report.Cases) && i < MaxSuiteCases; i++ {
		result := report.Cases[i]
		if !suiteID.MatchString(result.ID) || seen[result.ID] {
			return nil, errors.New("repair report case IDs must be valid and unique")
		}
		seen[result.ID] = true
		if err := refusals.take(i+1, result.ID, validateRepairCase(ctx, result, run)); err != nil {
			return nil, err
		}
		if result.Status != "verified" {
			failed++
		}
	}
	if err := validateRepairAggregate(report, failed); err != nil {
		return nil, err
	}
	return refusals.outcome(ctx, failed)
}

func validateRepairAggregate(report *SuiteReport, failed int) error {
	if (failed == 0 && (report.Status != "verified" || !report.Verified)) || (failed > 0 && (report.Status != "failed" || report.Verified)) {
		return errors.New("repair report aggregate status contradicts case outcomes")
	}
	return nil
}

func validateRepairCase(ctx context.Context, result SuiteCase, run repairBounds) error {
	if result.Status != "failed" && result.Status != "skipped_due_to_context" && result.Status != "verified" {
		return errors.New("case is not a completed result")
	}
	if (result.Status == "verified") != (result.Error == "") {
		return errors.New("case error contradicts status")
	}
	switch result.Kind {
	case "transcript":
		return validateRepairTranscriptCase(result)
	case "public":
		return validateRepairPublicCase(ctx, result, run)
	default:
		return errors.New("unknown case kind")
	}
}

func validateRepairTranscriptCase(result SuiteCase) error {
	if result.Transcript == nil || result.Repository != "" || result.Public != nil {
		return errors.New("transcript case input mismatch")
	}
	if result.Transcript.ID != result.ID {
		return errors.New("transcript ID differs from case")
	}
	if err := validateSuiteTranscript(*result.Transcript); err != nil {
		return err
	}
	if result.Status == "verified" {
		return validateRepairReplay(result)
	}
	return nil
}

func validateRepairPublicCase(ctx context.Context, result SuiteCase, run repairBounds) error {
	if result.Transcript != nil || result.Ingestion != nil || result.Replay != nil {
		return errors.New("public case input mismatch")
	}
	sources, err := parsePublicSources([]string{result.Repository})
	if err != nil || len(sources) != 1 || sources[0].sha == "" {
		return errors.New("public case requires curated immutable source")
	}
	if result.Status == "verified" {
		return validateRepairPublic(ctx, result, sources[0], run)
	}
	return nil
}

func validateRepairReplay(result SuiteCase) error {
	first, last := result.Ingestion, result.Replay
	if err := validateRepairPass(*result.Transcript, first); err != nil {
		return err
	}
	if err := validateRepairPass(*result.Transcript, last); err != nil {
		return err
	}
	if first.Stored < 1 || first.AlreadyPresent != 0 || last.Stored != 0 || last.AlreadyPresent != first.Stored || last.Scanned != first.Scanned || last.Skipped != first.Skipped || first.Pages[0].Source != last.Pages[0].Source {
		return errors.New("verified transcript lacks consistent fresh ingestion and idempotent replay")
	}
	return nil
}

func validateRepairPass(source SuiteTranscript, pass *SuiteReplayPass) error {
	if pass == nil || !pass.Complete || len(pass.Pages) < 1 || len(pass.Pages) > maxSuitePages {
		return errors.New("verified transcript pass is incomplete")
	}
	accumulated := &SuiteReplayPass{Pages: pass.Pages}
	for i := 0; i < len(pass.Pages) && i < maxSuitePages; i++ {
		page := pass.Pages[i]
		if err := validateRepairPassPage(source, pass, accumulated, i); err != nil {
			return err
		}
		accumulateSuitePage(accumulated, page)
	}
	return validateRepairPassTotals(pass, accumulated)
}

func validateRepairPassPage(source SuiteTranscript, pass, accumulated *SuiteReplayPass, index int) error {
	page := pass.Pages[index]
	if page == nil || pass.Pages[0] == nil {
		return errors.New("transcript page is null")
	}
	if err := validateSuitePage(source, accumulated, page); err != nil {
		return err
	}
	if !repairSourcePathMatches(source, page.Source.Path) || page.Complete != (index == len(pass.Pages)-1) {
		return errors.New("transcript page identity or completion mismatch")
	}
	return nil
}

func validateRepairPassTotals(pass, accumulated *SuiteReplayPass) error {
	if pass.Scanned != accumulated.Scanned || pass.Stored != accumulated.Stored || pass.AlreadyPresent != accumulated.AlreadyPresent || pass.Skipped != accumulated.Skipped || pass.Scanned > harvester.MaxTranscriptRecords {
		return errors.New("transcript pass counters contradict page evidence")
	}
	return nil
}

func validateRepairPublic(ctx context.Context, result SuiteCase, source publicSource, run repairBounds) error {
	report := result.Public
	if err := validateRepairPublicEnvelope(report, result.Repository); err != nil {
		return err
	}
	repo := report.Results[0]
	if err := validateRepairPublicIdentity(repo, source); err != nil {
		return err
	}
	anchor, err := repairPublicAnchor(repo)
	if err != nil {
		return err
	}
	anchor.run = run
	var unreadable error
	if anchor.declared, unreadable = repairDeclaredUnread(ctx, repo, run); unreadable != nil {
		if !errors.Is(unreadable, errRepairUnreadManifest) {
			return unreadable
		}
		anchor.unreadable = true
	}
	// Every other check of the attempts holds for a case without its manifest too, and refuses the whole report.
	if err := validateRepairPublicAttempts(repo, anchor); err != nil {
		return err
	}
	return unreadable
}

// validateRepairPublicAttempts replays the attempts of one verified public case and holds the last two against each other.
func validateRepairPublicAttempts(repo PublicRepositoryResult, anchor publicPolicyAnchor) error {
	for i := 0; i < len(repo.Attempts) && i < MaxPublicAttempts; i++ {
		if err := validateRepairAttempt(repo.Attempts[i], i+1, anchor); err != nil {
			return err
		}
	}
	count := len(repo.Attempts)
	if repo.Attempts[count-1].TreeDigest != repo.Attempts[count-2].TreeDigest {
		return errors.New("public verification did not stabilize")
	}
	if repo.Attempts[count-1].Verification.BaselineSHA256 != repo.Attempts[count-2].Verification.BaselineSHA256 {
		return errors.New("stable public tree has contradictory baseline digests")
	}
	return nil
}

func validateRepairPublicEnvelope(report *PublicLoopReport, repository string) error {
	if report == nil || !report.Verified || !report.Options.Apply || len(report.Results) != 1 || len(report.Options.Repositories) != 1 {
		return errors.New("verified public case lacks matching applied report")
	}
	if report.Options.Repositories[0] != repository {
		return errors.New("public input mismatch")
	}
	return nil
}

func validateRepairPublicIdentity(repo PublicRepositoryResult, source publicSource) error {
	if repo.Repository != source.url || repo.RequestedSHA != source.sha || repo.SourceSHA != source.sha || repo.Status != "verified" || repo.Error != "" || len(repo.Attempts) < 2 || len(repo.Attempts) > MaxPublicAttempts {
		return errors.New("verified public case lacks pinned stable attempts")
	}
	return nil
}

func repairPublicAnchor(repo PublicRepositoryResult) (publicPolicyAnchor, error) {
	if repo.Plan == nil || repo.Plan.EffectivePolicy == nil || repo.OriginalScan == nil || repo.OriginalTreeDigest == "" {
		return publicPolicyAnchor{}, errRepairPublicRerun
	}
	if err := validateRepairOriginalImageRefs(repo.OriginalImageRefs); err != nil {
		return publicPolicyAnchor{}, err
	}
	if err := validateRepairOriginalSecretFindings(repo.OriginalSecretFindings); err != nil {
		return publicPolicyAnchor{}, err
	}
	anchor := publicPolicyAnchor{
		Policy:         repo.Plan.EffectivePolicy,
		Scan:           repo.OriginalScan,
		ImageRefs:      repo.OriginalImageRefs,
		SecretFindings: repo.OriginalSecretFindings,
	}
	if err := publicAdoptionError(repo.Plan, nil); err != nil {
		return anchor, err
	}
	if !repo.Plan.DryRun {
		return anchor, errors.New("public policy plan must be a dry-run report")
	}
	if err := validatePublicAnchor(anchor); err != nil {
		return anchor, err
	}
	if err := validateRepairPublicScan(anchor.Scan); err != nil {
		return anchor, err
	}
	return anchor, validateRepairOriginalMetadata(repo)
}

func validateRepairOriginalImageRefs(refs []baseline.Infraction) error {
	return validateRepairOriginalInfractions(refs, baseline.ImageRefRuleID, "image references")
}

func validateRepairOriginalSecretFindings(findings []baseline.Infraction) error {
	return validateRepairOriginalInfractions(findings, secretscan.BaselineRuleID, "secret findings")
}

func validateRepairOriginalInfractions(refs []baseline.Infraction, expectedRuleID, label string) error {
	if len(refs) > hiss.MaxInfractionsCap {
		return fmt.Errorf("public %s exceed capacity", label)
	}
	for i := 0; i < len(refs) && i < hiss.MaxInfractionsCap; i++ {
		ref := refs[i]
		if ref.RuleID != expectedRuleID || !repairPublicRelativePath(ref.FilePath) || ref.LineNumber <= 0 || ref.Fingerprint == "" {
			return fmt.Errorf("public %s contain an invalid infraction identity", label)
		}
	}
	return nil
}

func validateRepairOriginalMetadata(repo PublicRepositoryResult) error {
	if !suiteSHA.MatchString(repo.OriginalTreeDigest) {
		return errors.New("public original tree requires a valid SHA-256 identity")
	}
	if repo.Plan.LegacyDebtCount != publicExpectedBaseline(repo.OriginalScan, repo.OriginalImageRefs, repo.OriginalSecretFindings).Count() {
		return errors.New("planned adoption debt count differs from the independent original scan")
	}
	return nil
}

func validateRepairAttempt(attempt PublicAttempt, number int, anchor publicPolicyAnchor) error {
	if attempt.Number != number || attempt.Error != "" || !suiteSHA.MatchString(attempt.TreeDigest) {
		return errors.New("public attempt identity mismatch")
	}
	if err := validateRepairAppliedPolicy(attempt, anchor); err != nil {
		return err
	}
	if err := validateRepairChangedFiles(attempt.ChangedFiles); err != nil {
		return err
	}
	return validateRepairVerification(attempt.Verification, anchor, attempt.Adoption.EffectivePolicy.SHA256, attempt.ChangedFiles)
}

func validateRepairAppliedPolicy(attempt PublicAttempt, anchor publicPolicyAnchor) error {
	if attempt.Adoption == nil || attempt.Adoption.EffectivePolicy == nil {
		return errRepairPublicRerun
	}
	if err := publicAdoptionError(attempt.Adoption, nil); err != nil {
		return err
	}
	if attempt.Adoption.DryRun {
		return errors.New("public verification requires an applied adoption report")
	}
	if attempt.Adoption.LegacyDebtCount != publicExpectedBaseline(anchor.Scan, anchor.ImageRefs, anchor.SecretFindings).Count() {
		return errors.New("applied adoption debt count differs from the independent original scan")
	}
	return matchPublicPolicy(anchor.Policy, attempt.Adoption.EffectivePolicy)
}

// validateRepairVerification replays one retained public verification from its evidence and refuses what contradicts it.
func validateRepairVerification(check *PublicVerification, anchor publicPolicyAnchor, appliedPolicySHA string, changed []string) error {
	if !completeRepairVerification(check) {
		return errors.New("public verification attempt is incomplete")
	}
	if err := validateRepairPolicyEvidence(check, anchor, appliedPolicySHA); err != nil {
		return err
	}
	if err := validateRepairPublicScan(check.Scan); err != nil {
		return err
	}
	if err := replayPublicUnread(check, changed, anchor); err != nil {
		return err
	}
	return validateRepairRatchet(anchor.Scan, check, changed)
}

// completeRepairVerification reports whether check holds everything a replay of it needs.
func completeRepairVerification(check *PublicVerification) bool {
	return check != nil && check.LockVerified && check.ContextVerified && check.Scan != nil && !check.Scan.Truncated &&
		check.Ratchet != nil && check.Ratchet.Passed
}

// replayPublicUnread gives the unread-shell verdict of one retained verification again, on the entries and the day it recorded,
// so that a case an entry excused stays accepted after that entry expired and nothing is judged on the day of the replay.
func replayPublicUnread(check *PublicVerification, changed []string, anchor publicPolicyAnchor) error {
	decision := check.UnreadDecision
	if decision != nil {
		if err := validateRepairUnreadDecision(check, anchor); err != nil {
			return err
		}
	}
	err := judgePublicUnread(check.Scan, changed, decision)
	switch {
	case err == nil:
		return nil
	case decision == nil:
		return fmt.Errorf("%w: %w", errRepairUnreadRerun, err)
	}
	return fmt.Errorf("public verification evidence holds a changed shell unit that was not read: %w", err)
}

// validateRepairUnreadDecision refuses a recorded decision the run could not have made (validateRepairUnreadEntries), or one with
// an entry that the manifest at the source commit does not declare. Without that manifest the case is unproven, and the second
// comparison is left out.
func validateRepairUnreadDecision(check *PublicVerification, anchor publicPolicyAnchor) error {
	if err := validateRepairUnreadEntries(check, anchor.run); err != nil || anchor.unreadable {
		return err
	}
	return validateRepairDeclared(check.UnreadDecision.Exceptions, anchor.declared)
}

// validateRepairUnreadEntries judges the recorded decision of one verification from the report alone: one dated outside the days
// of the run, one whose entries are not shell-unread entries a manifest of that day may declare, or one with an entry that names
// no unread unit of the scan. Nothing outside the report is read for it.
func validateRepairUnreadEntries(check *PublicVerification, run repairBounds) error {
	if check.Scan == nil {
		return errors.New("public verification attempt is incomplete")
	}
	decision := check.UnreadDecision
	zone := decision.DecidedAt.Location()
	day := config.ExceptionDay(decision.DecidedAt)
	if day.Before(config.ExceptionDay(run.started.In(zone))) || day.After(config.ExceptionDay(run.finished.In(zone))) {
		return errors.New("public unread_shell_decision is dated outside its run")
	}
	for i := 0; i < len(decision.Exceptions) && i < config.MaxExceptions; i++ {
		if decision.Exceptions[i].Rule != config.ExceptionRuleShellUnread {
			return errors.New("public unread_shell_decision holds an entry of another rule")
		}
	}
	if err := config.ValidateExceptions(decision.Exceptions, day); err != nil {
		return fmt.Errorf("public unread_shell_decision: %w", err)
	}
	// Without a change set the verdict fails exactly the entries that name no unread unit.
	if err := config.JudgeUnreadShell(check.Scan.Unread, nil, decision.Exceptions, decision.DecidedAt).Err(); err != nil {
		return fmt.Errorf("public unread_shell_decision: %w", err)
	}
	return nil
}

// validateRepairDeclared refuses a recorded entry that declared does not hold with every field, compared as the report saves
// them.
func validateRepairDeclared(recorded, declared []config.Exception) error {
	known := make(map[string]bool, len(declared))
	for i := 0; i < len(declared) && i < config.MaxExceptions; i++ {
		saved, err := json.Marshal(declared[i])
		if err != nil {
			return fmt.Errorf("encode a declared shell-unread entry: %w", err)
		}
		known[string(saved)] = true
	}
	for i := 0; i < len(recorded) && i < config.MaxExceptions; i++ {
		saved, err := json.Marshal(recorded[i])
		if err != nil {
			return fmt.Errorf("encode a recorded shell-unread entry: %w", err)
		}
		if !known[string(saved)] {
			return fmt.Errorf("public unread_shell_decision holds an entry for %q that the manifest at the source commit does not declare",
				recorded[i].Path)
		}
	}
	return nil
}

// repairRecordsUnread reports whether a verification of repo records a shell-unread entry, and refuses a recorded decision that
// does not hold up on the report alone.
func repairRecordsUnread(repo PublicRepositoryResult, run repairBounds) (bool, error) {
	recorded := false
	for i := 0; i < len(repo.Attempts) && i < MaxPublicAttempts; i++ {
		check := repo.Attempts[i].Verification
		if check == nil || check.UnreadDecision == nil || len(check.UnreadDecision.Exceptions) == 0 {
			continue
		}
		if err := validateRepairUnreadEntries(check, run); err != nil {
			return false, err
		}
		recorded = true
	}
	return recorded, nil
}

// repairDeclaredUnread returns the shell-unread entries of the manifest committed at the source commit of repo, read from the
// retained checkout. A recorded decision sits in the report it is checked in; the commit names its content, so neither an edit
// of the report nor one of the working tree adds an entry to it. The checkout is named by the report too, so it is opened only
// after every recorded decision holds up on its own (validateRepairUnreadEntries) and only below the folder of the run
// (repairRetainedCheckout). It reads nothing for a report that records no entry.
func repairDeclaredUnread(ctx context.Context, repo PublicRepositoryResult, run repairBounds) ([]config.Exception, error) {
	recorded, err := repairRecordsUnread(repo, run)
	if err != nil || !recorded {
		return nil, err
	}
	checkout, err := repairRetainedCheckout(ctx, run.folder, repo.Checkout)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRepairUnreadManifest, err)
	}
	blob := repo.SourceSHA + ":" + config.ManifestFileName
	data, err := repairCommittedBlob(ctx, checkout, repo.SourceSHA, blob)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errRepairUnreadManifest, err)
	}
	manifest, err := config.DecodeManifest(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", errRepairUnreadManifest, blob, err)
	}
	return config.ExceptionsFor(manifest.Exceptions, config.ExceptionRuleShellUnread), nil
}

func validateRepairPolicyEvidence(check *PublicVerification, anchor publicPolicyAnchor, appliedPolicySHA string) error {
	if check.PolicySHA256 == "" || check.MaxFuncLOC == 0 || check.BaselineSHA256 == "" || !check.BaselineVerified {
		return errRepairPublicRerun
	}
	if check.PolicySHA256 != appliedPolicySHA || check.MaxFuncLOC != anchor.Policy.Policy.Complexity.MaxFuncLOC {
		return errors.New("public verification policy differs from the planned policy")
	}
	if !suiteSHA.MatchString(check.BaselineSHA256) {
		return errors.New("public verification requires a valid baseline SHA-256")
	}
	return nil
}

func validateRepairPublicScan(scan *hiss.ScanReport) error {
	if err := validatePublicScan(scan); err != nil {
		return err
	}
	if err := scan.Coverage.Validate(); err != nil {
		return fmt.Errorf("public scan coverage: %w", err)
	}
	counts, err := countRepairPublicViolations(scan.Violations)
	if err != nil {
		return err
	}
	return validateRepairScanBreakdown(scan.Breakdown, counts)
}

// countRepairPublicViolations validates violation identities and tallies occurrences per rule.
func countRepairPublicViolations(violations []hiss.InvariantViolation) (map[string]int, error) {
	counts := make(map[string]int)
	for i := 0; i < len(violations) && i < hiss.MaxInfractionsCap; i++ {
		entry := violations[i]
		if entry.RuleID == "" || entry.LineNumber <= 0 || !repairPublicRelativePath(entry.FilePath) {
			return nil, errors.New("public scan contains an invalid violation identity")
		}
		counts[entry.RuleID]++
	}
	return counts, nil
}

// validateRepairScanBreakdown verifies that scan breakdown matches tabulated rule counts.
func validateRepairScanBreakdown(breakdown, counts map[string]int) error {
	if len(counts) != len(breakdown) {
		return errors.New("public scan breakdown contradicts its entries")
	}
	for rule, count := range counts {
		if breakdown[rule] != count {
			return errors.New("public scan breakdown contradicts its entries")
		}
	}
	return nil
}

func validateRepairChangedFiles(changed []string) error {
	// The union of the bounded original and final inventories can be twice as large.
	if len(changed) > 2*maxPublicTreeEntries {
		return errors.New("public changed-file evidence exceeds its inventory bound")
	}
	seen := make(map[string]bool, len(changed))
	for i := 0; i < len(changed) && i < 2*maxPublicTreeEntries; i++ {
		path := changed[i]
		if !repairPublicRelativePath(path) || seen[path] {
			return errors.New("public changed files must be unique canonical relative paths")
		}
		seen[path] = true
	}
	return nil
}

func repairPublicRelativePath(path string) bool {
	return filepath.IsLocal(path) && path != "." && filepath.ToSlash(filepath.Clean(path)) == path
}

func validateRepairRatchet(original *hiss.ScanReport, check *PublicVerification, changed []string) error {
	base := publicScanBaseline(original)
	expected := baseline.EvaluateRatchet(base, publicInfractions(check.Scan), changed)
	actual := check.Ratchet
	if !expected.Passed || actual.PreviousCount != expected.PreviousCount || actual.CurrentCount != expected.CurrentCount ||
		actual.Passed != expected.Passed || !slices.Equal(actual.NewViolations, expected.NewViolations) ||
		!slices.Equal(actual.TouchedCleanViolations, expected.TouchedCleanViolations) {
		return errors.New("public ratchet contradicts original scan, verified scan or changed-file evidence")
	}
	return nil
}

// Antigravity deliberately prefers the same-directory full counterpart. This is
// a declaration/evidence comparison only; it never probes either source path.
func repairSourcePathMatches(source SuiteTranscript, actual string) bool {
	if actual == source.SourcePath {
		return true
	}
	if source.Format != "antigravity-jsonl-v1" || filepath.Base(source.SourcePath) != "transcript.jsonl" {
		return false
	}
	return actual == filepath.Join(filepath.Dir(source.SourcePath), "transcript_full.jsonl")
}

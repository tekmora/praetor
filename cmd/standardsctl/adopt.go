package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/adoptclients"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/devcontainer"
	"github.com/cordanaLLM/praetor/internal/harvester"
	"github.com/cordanaLLM/praetor/internal/secretscan"
	"github.com/cordanaLLM/praetor/internal/util"
)

// adoptTimeout bounds one adoption run, including git and scanner subprocesses. Its secret scan reads the full history and has a bound
// of its own, so the run's bound lies above it: with two minutes for everything the scan of a long history was stopped, and the
// repository could not be adopted. With --all-missing the repositories share it.
const adoptTimeout = 2*time.Minute + secretscan.ScanTimeout

// adoptContext is the context of one adoption run.
func adoptContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), adoptTimeout)
}

// errAdoptIncomplete prevents a partially successful report from returning success.
var errAdoptIncomplete = errors.New("adoption completed with errors")

// splitCommaList splits a comma-separated flag value, dropping empty entries.
func splitCommaList(value string) []string {
	if value == "" {
		return nil
	}
	items := make([]string, 0, strings.Count(value, ",")+1)
	for _, f := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			items = append(items, trimmed)
		}
	}
	return items
}

// adoptCollaborators counts the collaborators with write access adoption asks the forge about
// (adopt.AdoptOptions.Collaborators, #1075); TestMain clears it so no test reaches the forge.
var adoptCollaborators adopt.CollaboratorCounter = adopt.GitHubWriteCollaborators

func runAdopt(args []string) error {
	fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
	profile := fs.String("profile", "", "Primary repository profile (auto-detected if empty)")
	facets := fs.String("facets", "", "Comma-separated facets written when adoption creates .standards.yaml "+
		"(default when omitted: "+config.DescribeDefaultFacets()+"); an existing .standards.yaml keeps the facets it declares, "+
		"change them with praetorctl profile set --facets")
	dryRun := fs.Bool("dry-run", false, "Simulate adoption without writing files")
	force := fs.Bool("force", false, adopt.ForceContract+". --force needs --lock-source-root, --dry-run included")
	baselineFlags := registerAdoptBaselineFlags(fs)
	lockSource, fromEngine := registerAdoptSourceFlags(fs)
	allMissing := fs.Bool("all-missing", false, "Adopt all detected unmanaged repositories under --dev-dir")
	devDir := fs.String("dev-dir", "", "Root directory scanned by --all-missing "+devRootUsageDefault)
	path := fs.String("path", ".", "Target repository path to adopt")
	limitFlags := registerVerificationLimitFlags(fs)

	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}

	if fs.NArg() > 0 && *path == "." {
		*path = fs.Arg(0)
	}

	ctx, cancel := adoptContext()
	defer cancel()
	resolvedLockSource, err := resolveLockSourceRoot(*lockSource, "--lock-source-root")
	if err != nil {
		return err
	}

	// The options every adopted repository shares; --all-missing passes exactly these.
	opts := newCommandAdoptOptions(resolvedLockSource, *dryRun, *force)
	baselineFlags.apply(&opts)
	if *allMissing {
		root, err := resolveDevRootDir(*devDir, "--dev-dir")
		if err != nil {
			return fmt.Errorf("adopt --all-missing: %w", err)
		}
		return batchAdoptMissing(ctx, root, opts)
	}

	opts.Path = *path
	opts.Profile = *profile
	opts.Facets = splitCommaList(*facets)
	opts.SetFacets = flagWasSet(fs, "facets")
	opts.VerificationLimits = limitFlags.limits()
	opts.FromEngine = *fromEngine

	report, err := adopt.Adopt(ctx, opts)
	if report != nil {
		printAdoptReport(report)
	}
	if err != nil {
		return fmt.Errorf("adopt repository failed: %w", devcontainer.NameSource(err, "--lock-source-root"))
	}
	if len(report.Errors) > 0 {
		return fmt.Errorf("%w: %d error(s) listed above", errAdoptIncomplete, len(report.Errors))
	}
	return nil
}

func newCommandAdoptOptions(source string, dryRun, force bool) adopt.AdoptOptions {
	return adopt.AdoptOptions{LockSourceRoot: source, DryRun: dryRun, Force: force, Engine: runningBuild(),
		Collaborators: adoptCollaborators, DecisionMCPReconcile: adoptclients.ReconcileAsDecided}
}

// registerAdoptSourceFlags adds the engine sources of an adoption: the one it renders from and the
// one the repository ran before.
func registerAdoptSourceFlags(fs *flag.FlagSet) (lockSource, fromEngine *string) {
	lockSource = fs.String("lock-source-root", "", devcontainer.SourceRootForms+" with validated pins and local archetypes for missing lockfiles"+devcontainer.SourceRootGitNote)
	fromEngine = fs.String("from-engine", "", "Engine commit or tag the repository ran before this update: a rule newer than it gets "+
		"a dated exceptions entry instead of failing at once (default: the pin at the merge base with the default branch). Needs --lock-source-root")
	return lockSource, fromEngine
}

// adoptBaselineFlags holds adopt's baseline flags. --record-baseline records a first baseline and
// keeps an existing one; replacing an existing one takes --rerecord-baseline, under the rules of
// `praetorctl baseline --record`, whose --allow-increase and --reason it shares (#358).
type adoptBaselineFlags struct {
	record, rerecord, allowIncrease *bool
	reason                          *string
}

func registerAdoptBaselineFlags(fs *flag.FlagSet) adoptBaselineFlags {
	return adoptBaselineFlags{
		record: fs.Bool("record-baseline", true, "Record the legacy debt into .standards-baseline.json when the repository has none, "+
			"using verified local pins and catalog, or --lock-source-root (a --dry-run estimates it). An existing baseline is kept: "+
			"adoption rescans, reports what 'praetorctl baseline --verify' says and never rewrites the file; false skips the scan"),
		rerecord: fs.Bool("rerecord-baseline", false, "Replace an existing .standards-baseline.json with a rescan, as "+
			"'praetorctl baseline --record' does: a higher infraction count is refused without --allow-increase --reason"),
		allowIncrease: fs.Bool("allow-increase", false, "Permit --rerecord-baseline to raise the infraction count (HISS-13 exception); requires --reason"),
		reason:        fs.String("reason", "", "Rationale stored in the baseline when --allow-increase raises the count"),
	}
}

// apply copies the parsed flags into opts; adopt.Adopt refuses the combinations that contradict
// each other (adopt.ErrBaselineOptions).
func (f adoptBaselineFlags) apply(opts *adopt.AdoptOptions) {
	opts.RecordBaseline = *f.record
	opts.RerecordBaseline = *f.rerecord
	opts.AllowBaselineIncrease = *f.allowIncrease
	opts.BaselineIncreaseReason = *f.reason
}

// verificationLimitFlags holds the --verification-max-* flags. `adopt` and `paperclip harness`
// both register them through registerVerificationLimitFlags, so the two commands accept the same
// overrides under the same names and help text (issue #535).
type verificationLimitFlags struct {
	entries, files, depth *int
}

// registerVerificationLimitFlags adds the discovery bound flags to fs. Each defaults to 0, which
// keeps the bound the manifest's verification section declares, or adoption's default. The names
// are literals, not adopt.Verification*Flag: `praetorctl docs references` reads a flag name only
// from a string literal, so a constant would hide these flags from it. TestRegisterVerificationLimitFlags_NamesMatchAdopt keeps both equal.
func registerVerificationLimitFlags(fs *flag.FlagSet) verificationLimitFlags {
	defaults := adopt.DefaultVerificationLimits()
	return verificationLimitFlags{
		entries: fs.Int("verification-max-entries", 0, fmt.Sprintf("Directory entries verification discovery and the editor language scan may walk (default verification.max_entries in .standards.yaml, else %d; ceiling %d)", defaults.MaxEntries, adopt.VerificationEntriesCeiling)),
		files:   fs.Int("verification-max-files", 0, fmt.Sprintf("Verification input files discovery may read (default verification.max_files in .standards.yaml, else %d; ceiling %d)", defaults.MaxFiles, adopt.VerificationFilesCeiling)),
		depth:   fs.Int("verification-max-depth", 0, fmt.Sprintf("Directory depth verification discovery may descend (default verification.max_depth in .standards.yaml, else %d; ceiling %d)", defaults.MaxDepth, adopt.VerificationDepthCeiling)),
	}
}

// limits returns the parsed flags as the bounds this run raises, nil when none was raised.
func (f verificationLimitFlags) limits() *adopt.VerificationLimits {
	return verificationLimitsFromFlags(*f.entries, *f.files, *f.depth)
}

// verificationLimitsFromFlags returns the bounds the flags raise, nil when none was raised. A
// bound no flag raises stays zero, so adopt.ResolveVerificationLimits keeps the value the
// manifest's verification section declares for it, or the default; adoption validates every
// resolved value against its ceilings, nothing is widened here.
func verificationLimitsFromFlags(entries, files, depth int) *adopt.VerificationLimits {
	if entries == 0 && files == 0 && depth == 0 {
		return nil
	}
	return &adopt.VerificationLimits{MaxEntries: entries, MaxFiles: files, MaxDepth: depth}
}

// batchAdoptMissing adopts every unmanaged repository under devDir with shared, the options that
// do not name one repository (lock source, dry run, force and the baseline flags).
func batchAdoptMissing(ctx context.Context, devDir string, shared adopt.AdoptOptions) error {
	scan, err := harvester.ScanLocalWorkstation(ctx, devDir)
	if err != nil {
		return fmt.Errorf("scanning workstation: %w", err)
	}

	fmt.Printf("=== Batch Repository Adoption (%d unmanaged repos found) ===\n", len(scan.MissingRulesRepos))
	failed := 0
	for i := 0; i < len(scan.MissingRulesRepos) && i < harvester.MaxDevScanEntries; i++ {
		repoName := scan.MissingRulesRepos[i]
		opts := shared
		opts.Path = filepath.Join(devDir, repoName)
		rep, err := adopt.Adopt(ctx, opts)
		if !printBatchResult(repoName, shared.DryRun, rep, err) {
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%w: %d of %d repositories failed", errAdoptIncomplete, failed, len(scan.MissingRulesRepos))
	}
	return nil
}

// printBatchResult reports one --all-missing adoption. repoName is relative to the dev root
// and built with the host separator; it is shown in slash form on every platform.
func printBatchResult(repoName string, dryRun bool, rep *adopt.AdoptReport, err error) bool {
	repoName = util.NormalizeSlashes(repoName)
	if err != nil {
		fmt.Printf("[FAIL] %s: %v\n", repoName, devcontainer.NameSource(err, "--lock-source-root"))
		if rep != nil {
			fmt.Printf("  Written before failure: %d created, %d reconciled, %d replaced\n",
				len(rep.CreatedFiles), len(rep.ReconciledNotReplaced()), len(rep.Replaced()))
		}
		return false
	}
	fmt.Printf("\n[ADOPTED] %s (State: %s, Archetype: %s, DryRun: %v)\n", repoName, rep.State, rep.Archetype, dryRun)
	fmt.Printf("  Created:    %d files\n", len(rep.CreatedFiles))
	fmt.Printf("  Reconciled: %d files\n", len(rep.ReconciledNotReplaced()))
	fmt.Printf("  Replaced:   %d files\n", len(rep.Replaced()))
	if rep.LegacyDebtCount > 0 {
		fmt.Printf("  Legacy Debt Baselined: %d infractions in .standards-baseline.json\n", rep.LegacyDebtCount)
	}
	printAdoptIssues(rep)
	return len(rep.Errors) == 0
}

func findDetail(details []adopt.ActionDetail, path string) string {
	for _, d := range details {
		if d.Path == path {
			return d.Details
		}
	}
	return ""
}

// printAdoptReport renders the adoption execution summary, engine pin status, and governance pillars.
func printAdoptReport(rep *adopt.AdoptReport) {
	fmt.Println("=== Praetor Universal Repository Adoption ===")
	if rep.DryRun {
		fmt.Println("[DRY-RUN SIMULATION: No filesystem mutations performed]")
	}
	fmt.Printf("Target State:       %s\n", rep.State)
	fmt.Printf("Archetype:          %s\n", rep.Archetype)
	fmt.Printf("Facets:             %v\n", rep.Facets)
	for _, note := range rep.FacetNotes {
		fmt.Printf("  %s\n", note)
	}

	printDebtSummary(rep)
	printAdoptedFiles(rep)
	printAdoptEnginePinStatus(rep)
	printAdoptPreviews(rep.Previews)
	printAdoptIssues(rep)

	// Each pillar line is derived from the step that owns it (adopt.AdoptReport.Pillars), so a
	// warned, failed, declined or unreached step never prints a success mark (BUG-871).
	outcome := rep.Outcome()
	fmt.Println("\n--- Governance Pillars " + pillarHeadings[outcome] + " ---")
	for _, pillar := range rep.Pillars() {
		fmt.Println("  " + pillar.Line())
	}

	switch outcome {
	case adopt.OutcomeIncomplete:
		fmt.Printf("\nAdoption finished with %d error(s); the repository is not fully governed yet.\n", len(rep.Errors))
	case adopt.OutcomeSimulated:
		fmt.Println("\nSimulated adoption plan completed. Run without -dry-run to apply.")
	default:
		printAppliedOutcome(rep)
	}
}

// printAdoptEnginePinStatus makes an absent pin visible without listing it as a written file.
func printAdoptEnginePinStatus(rep *adopt.AdoptReport) {
	if detail := findDetail(rep.ActionDetails, ".github/workflows"); detail != "" {
		fmt.Printf("\nEngine pin: %s\n", detail)
	}
}

func adoptReportIdentity(rep *adopt.AdoptReport) config.RepositoryMetadata {
	if rep != nil && rep.EffectivePolicy != nil && rep.EffectivePolicy.Manifest != nil {
		return rep.EffectivePolicy.Manifest.Repository
	}
	return config.RepositoryMetadata{}
}

// printAppliedOutcome closes an applied run. A Verification Gate left short of ready, such as one
// whose verify-all can only exit 1, qualifies the line, so the run never ends with an unqualified
// success its verify-all contradicts (#594). A kept baseline the rescan rejects qualifies it the
// same way, followed by the verdict and what resolves it, so the run never ends with a success
// `praetorctl audit` contradicts (#358). Neither changes the exit status: a pending pillar is
// not an error of the run. An informational warning on another pillar, such as a preserved
// DevContainer, stays on that pillar's line and leaves the success line as it is (PendingPillars).
func printAppliedOutcome(rep *adopt.AdoptReport) {
	identity := adoptReportIdentity(rep)
	pending := rep.PendingPillars()
	if len(pending) == 0 {
		fmt.Println("\n" + onboardedMessage(identity))
		return
	}
	fmt.Println("\n" + onboardedMessage(identity, pending...))
	for _, line := range rep.PendingBaseline() {
		fmt.Println("  " + line)
	}
}

var pillarHeadings = map[adopt.AdoptOutcome]string{
	adopt.OutcomeIncomplete: "Not Synchronized (incomplete adoption)",
	adopt.OutcomeSimulated:  "Planned (dry-run; not written)",
	adopt.OutcomeApplied:    "Synchronized",
}

// printDebtSummary prints the baselined legacy debt breakdown.
func printDebtSummary(rep *adopt.AdoptReport) {
	switch rep.BaselineStatus {
	case "scanned":
		printScannedDebt(rep)
	case "existing":
		printExistingDebt(rep)
	case "skipped":
		fmt.Println("\n--- Legacy Technical Debt: scan skipped (baseline recording disabled) ---")
	default:
		status := rep.BaselineStatus
		if status == "" {
			status = "not_run"
		}
		fmt.Printf("\n--- Legacy Technical Debt: baseline %s; no usable baseline result ---\n", status)
	}
	for _, line := range rep.BaselineLines() {
		fmt.Println("  " + line)
	}
	if rep.BaselineStatus == "scanned" && !rep.DryRun && rep.LegacyDebtCount > 0 {
		fmt.Println("  (Infractions recorded into .standards-baseline.json to prevent CI breaks while ratcheting)")
	}
}

func printScannedDebt(rep *adopt.AdoptReport) {
	label := "Baselined"
	if rep.DryRun {
		label = "Scanned (dry-run; not written)"
	}
	if rep.LegacyDebtCount == 0 {
		fmt.Printf("\n--- Legacy Technical Debt: 0 infractions (%s) in .standards-baseline.json ---\n", label)
		return
	}
	fmt.Printf("\n--- Legacy Technical Debt %s (%d infractions) in .standards-baseline.json ---\n", label, rep.LegacyDebtCount)
	printDebtBreakdown(rep)
}

// printExistingDebt opens the debt summary with the kept HISS snapshot count.
func printExistingDebt(rep *adopt.AdoptReport) {
	fmt.Printf("\n--- Existing Legacy Technical Debt Baseline: %d infractions in .standards-baseline.json ---\n", rep.LegacyDebtCount)
}

func printDebtBreakdown(rep *adopt.AdoptReport) {
	var ruleKeys []string
	for r := range rep.DebtBreakdown {
		ruleKeys = append(ruleKeys, r)
	}
	sort.Strings(ruleKeys)
	for _, r := range ruleKeys {
		fmt.Printf("  • %-8s: %d infractions in .standards-baseline.json\n", r, rep.DebtBreakdown[r])
	}
}

// printAdoptIssues prints the warnings and errors an adoption run recorded.
func printAdoptIssues(rep *adopt.AdoptReport) {
	if len(rep.Warnings) > 0 {
		fmt.Printf("\nWarnings (%d):\n", len(rep.Warnings))
		for _, w := range rep.Warnings {
			fmt.Printf("  ! %s\n", w)
		}
	}
	if len(rep.Errors) > 0 {
		fmt.Printf("\nErrors (%d):\n", len(rep.Errors))
		for _, e := range rep.Errors {
			fmt.Printf("  x %s\n", e)
		}
	}
}

// fileSections names the file sections of an adoption report and the tag of each entry, for a
// run that wrote (appliedFileSections) or a dry run that only plans (plannedFileSections).
type fileSections struct {
	created, createdTag       string
	reconciled, reconciledTag string
	replaced, replacedTag     string
}

var (
	appliedFileSections = fileSections{
		created: "Files Created", createdTag: "+ [NEW] ",
		reconciled: "Files Reconciled", reconciledTag: "~ [SYNC]",
		replaced: "Files Replaced", replacedTag: "! [REPL]",
	}
	plannedFileSections = fileSections{
		created: "Files Planned for Creation", createdTag: "+ [PLAN] ",
		reconciled: "Files Planned for Reconciliation", reconciledTag: "~ [PLAN] ",
		replaced: "Files Planned for Replacement", replacedTag: "! [PLAN] ",
	}
)

// printAdoptedFiles prints the created, reconciled and replaced files. A replaced file, whose
// adopter bytes were overwritten, gets its own section with its replace entry (line delta and
// backup), and is not repeated among the reconciled files.
func printAdoptedFiles(rep *adopt.AdoptReport) {
	sections := appliedFileSections
	if rep.DryRun {
		sections = plannedFileSections
	}
	if len(rep.CreatedFiles) > 0 {
		fmt.Printf("\n%s (%d):\n", sections.created, len(rep.CreatedFiles))
		for _, f := range rep.CreatedFiles {
			printAdoptedFile(sections.createdTag, f, adoptFileDetail(rep, f))
		}
	}
	replaced := rep.Replaced()
	reconciled := rep.ReconciledNotReplaced()
	if len(reconciled) > 0 {
		fmt.Printf("\n%s (%d):\n", sections.reconciled, len(reconciled))
		for _, f := range reconciled {
			printAdoptedFile(sections.reconciledTag, f, adoptFileDetail(rep, f))
		}
	}
	if len(replaced) > 0 {
		fmt.Printf("\n%s (%d):\n", sections.replaced, len(replaced))
		for _, entry := range replaced {
			printAdoptedFile(sections.replacedTag, entry.Path, entry.Details)
		}
	}
}

// printAdoptPreviews prints what a dry run found each previewed file would come to
// (adopt.FilePreview.Text, the text the MCP adopt tool prints too). A real run records no
// previews and prints nothing here.
func printAdoptPreviews(previews []adopt.FilePreview) {
	for _, p := range previews {
		fmt.Print(p.Text())
	}
}

func printAdoptedFile(prefix, file, detail string) {
	if detail != "" {
		fmt.Printf("  %s %-36s : %s\n", prefix, file, detail)
		return
	}
	fmt.Printf("  %s %s\n", prefix, file)
}

func adoptFileDetail(rep *adopt.AdoptReport, file string) string {
	detail := findDetail(rep.ActionDetails, file)
	for i := 0; i < len(rep.BaselineRatchets); i++ {
		detail = strings.ReplaceAll(detail, rep.BaselineRatchets[i].Line(), "Kept existing baseline; ratchet verdict in debt summary")
	}
	return detail
}

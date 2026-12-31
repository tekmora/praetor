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
	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/bestpractices"
	"github.com/cordanaLLM/praetor/internal/compiler"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/devcontainer"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/paperclip"
	"github.com/cordanaLLM/praetor/internal/runner"
	"github.com/cordanaLLM/praetor/internal/state"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// auditTimeout bounds the whole governance audit, including its git and scan I/O.
	auditTimeout = 5 * time.Minute
	// preMigrationEpicFile is the pre-migration epic tracked under .workingdir/.
	preMigrationEpicFile = "PRE_MIGRATION_EPIC.md"
	// maxAuditGates bounds the governance gate loop (HISS-02).
	maxAuditGates = 64
	// maxLegacyChecks bounds the legacy-reference loop in auditRepoIdentity (HISS-02).
	maxLegacyChecks = 8
	// legacyModulePath is the pre-rename module path no repository may reference.
	legacyModulePath = "github.com/cordanaLLM/standards"
)

// auditOptions carries the resolved audit inputs. Every companion file defaults to the
// directory of the manifest, so `audit --config=/repo/.standards.yaml` audits /repo and
// never the process working directory.
type auditOptions struct {
	rootDir      string
	manifestPath string
	baselinePath string
	agentsPath   string
	baseRef      string
	touched      []string
	// debtDeltaReason, when non-empty, judges touched files on whether their debt grew rather
	// than on whether they were touched. It is a reason rather than a boolean so the exception
	// cannot be taken without saying why (#150).
	debtDeltaReason string
	policy          config.EffectiveOptions
	effective       *config.EffectivePolicy
	baseline        *baseline.Baseline
	baselineKnown   bool
	// offline skips every forge read; the live forge checks report as not made.
	offline bool
	// verification is the --verification-max-* discovery bounds the Rust MSRV and Paperclip
	// gates read repository inputs under, as adoption does; nil raises none, which keeps the
	// manifest's verification section or the defaults through the shared resolver.
	verification *adopt.VerificationLimits

	// allViolations lists every violation of a ratchet rejection instead of a bounded few (#598).
	allViolations bool
	// maxStale is the --max-stale-baseline-entries bound: the audit fails when more baseline
	// entries than this match nothing in the tree (#349). Negative, the default, sets no bound,
	// and stale entries are reported without failing, so a tree that passed keeps passing.
	maxStale  int
	linterLog string
	release   bool
}

func runAudit(args []string) error {
	opts, err := parseAuditOptions(args)
	if err != nil {
		return err
	}

	// HISS-02: every filesystem, git and scanner call below runs under this deadline.
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()

	effective, err := auditManifestAndLockfile(ctx, opts)
	if err != nil {
		return err
	}
	opts.effective = effective
	manifest := effective.Manifest

	fmt.Printf("=== %s/%s Governance Audit ===\n", manifest.Repository.Owner, manifest.Repository.Name)
	fmt.Printf("[PASS] %s\n", effective.Evidence())

	if err := runAuditGates(ctx, manifest, opts); err != nil {
		return auditDeadlineError(ctx, err)
	}

	fmt.Printf("\nAudit Summary: configured governance gates passed for %s/%s; source analysis is limited to the reported HISS file scope.\n", manifest.Repository.Owner, manifest.Repository.Name)
	return nil
}

// auditDeadlineError says that the whole audit ran out of time when it did. The gate running at that moment reports the
// deadline as its own, and on 2026-12-17 a red main was read as a fault of git check-attr for that reason.
func auditDeadlineError(ctx context.Context, err error) error {
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("the audit passed its deadline of %s, which all gates share, so the gate named here need not be at fault: %w", auditTimeout, err)
}

// parseAuditOptions parses the audit flags and anchors every companion path on the
// manifest directory unless it was set explicitly.
func parseAuditOptions(args []string) (*auditOptions, error) {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	manifestPath := fs.String("config", ".standards.yaml", "Path to .standards.yaml; its directory is the audited root")
	baselinePath := fs.String("baseline", "", "Path to .standards-baseline.json (default: <root>/.standards-baseline.json)")
	agentsPath := fs.String("agents", "", "Path to AGENTS.md (default: <root>/AGENTS.md)")
	baseRef := fs.String("base", "", "Git ref the change set is compared against (e.g. origin/main); enables the touched-file clean rule over that range and the baseline growth guard")
	touched := fs.String("touched", "", "Comma-separated files, relative to the audited root, to treat as touched instead of asking git")
	debtDelta := fs.String("touched-debt-delta-reason", "",
		"Judge touched files on whether their debt grew rather than on whether they were touched, for a provably mechanical change; the value is the recorded reason. Also read from "+debtDeltaReasonEnv)
	allViolations := fs.Bool("all-violations", false, "List every violation of a HISS ratchet rejection instead of the first three per class")
	offline := fs.Bool("offline", false, offlineFlagUsage)
	maxStale := fs.Int(maxStaleFlag, 0,
		"Fail when more than N baseline entries match nothing in the tree; unset, stale entries are reported and the audit passes")
	linterLog := fs.String("linter-log", "", "Path to golangci-lint log output for stale exclusion checks")
	releaseFlag := fs.Bool("release", false, "Enforce release-context gates such as release.e2e end-to-end evidence per feat/fix commit")
	var policy config.EffectiveOptions
	registerPolicySourceFlags(fs, &policy, "audited root")
	limitFlags := registerVerificationLimitFlags(fs)

	if _, err := parseInterspersed(fs, args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("audit accepts no positional arguments, got %q", fs.Args())
	}
	staleBound, err := resolveStaleBound(fs, *maxStale)
	if err != nil {
		return nil, err
	}

	touchedFiles, err := util.SplitCSV(*touched)
	if err != nil {
		return nil, fmt.Errorf("[FAIL] --touched: %w", err)
	}

	rootDir := filepath.Dir(*manifestPath)
	policy.Root, policy.ManifestPath, policy.Audit = rootDir, *manifestPath, true
	return &auditOptions{
		rootDir:         rootDir,
		manifestPath:    *manifestPath,
		baselinePath:    resolveCompanion(rootDir, *baselinePath, ".standards-baseline.json"),
		agentsPath:      resolveCompanion(rootDir, *agentsPath, "AGENTS.md"),
		baseRef:         *baseRef,
		touched:         touchedFiles,
		debtDeltaReason: resolveDebtDeltaReason(*debtDelta),
		allViolations:   *allViolations,
		offline:         *offline,
		verification:    limitFlags.limits(),
		maxStale:        staleBound,
		policy:          policy,
		linterLog:       *linterLog,
		release:         *releaseFlag,
	}, nil
}

// registerPolicySourceFlags registers the explicit policy sources the effective policy
// resolves besides the repository: the catalog of pinned profiles and facets and the external
// fleet, organization, deployment and workstation documents. The audit, `state status` and
// `state batch` share them, so each reads the same layers when given the same flags; none of
// them discovers a document implicitly. root names the default catalog root in the help text.
func registerPolicySourceFlags(fs *flag.FlagSet, policy *config.EffectiveOptions, root string) {
	fs.StringVar(&policy.CatalogRoot, "catalog-root", "", "Root containing pinned .config/archetypes (default: "+root+")")
	fs.StringVar(&policy.FleetPath, "fleet-config", "", "Explicit fleet policy file (complexity, backlog caps, operator settings)")
	fs.StringVar(&policy.OrganizationPath, "organization-config", "", "Explicit organization policy file")
	fs.StringVar(&policy.DeploymentPath, "deployment-config", "", "Explicit deployment policy file")
	fs.StringVar(&policy.WorkstationPath, "workstation-config", "", "Explicit workstation policy file")
}

// resolveCompanion returns explicit when set, otherwise name joined onto rootDir.
func resolveCompanion(rootDir, explicit, name string) string {
	if explicit != "" {
		return explicit
	}
	return filepath.Join(rootDir, name)
}

// runAuditGates executes every governance gate in order, stopping at the first failure.
func runAuditGates(ctx context.Context, manifest *config.Manifest, opts *auditOptions) error {
	ctx = workflowAuditContext(ctx, opts.offline)
	rootDir := opts.rootDir
	gates := []func() error{
		func() error { return auditRepoIdentity(manifest, rootDir) },
		// Order: engine-fr-rule-checks-20261027; CLI and MCP share these gates.
		func() error { return printRepositoryAudit(adopt.AuditEditorSelection(ctx, manifest, rootDir)) },
		func() error {
			return printRepositoryAudit(adopt.AuditRenovateEngineBumps(ctx, rootDir, runningBuild()))
		},
		func() error {
			return printRepositoryAudit(adopt.AuditRustMSRV(ctx, manifest, rootDir, opts.verification))
		},
		func() error { return printRepositoryAudit(bestpractices.Audit(ctx, rootDir)) },
		func() error { return auditLockDigestsContext(ctx, manifest, rootDir, opts.policy.CatalogRoot) },
		func() error { return auditExceptionsExpiry(ctx, manifest, rootDir, time.Now()) },
		func() error { return auditBaselineAndInvariants(ctx, opts) },
		func() error { return auditMutationExclusions(ctx, manifest, rootDir, time.Now()) },
		func() error { return auditReadmeGovernance(ctx, manifest, opts) },
		func() error { return auditReadmePresentation(ctx, manifest, opts) },
		func() error {
			return auditDocumentationGate(ctx, manifest, rootDir, opts.effective.Policy.BranchProtection)
		},
		func() error { return auditAPICompatibilityGate(ctx, manifest, rootDir) },
		func() error { return auditTidyCoverage(ctx, manifest, rootDir, &opts.effective.Policy) },
		func() error { return auditLicensing(ctx, manifest, rootDir, time.Now()) },
		func() error { return auditAgentContextAndDevcontainer(ctx, manifest, opts) },
		func() error { return auditAgentProjections(ctx, rootDir) },
		func() error { return auditCavemanAgentSurfaces(ctx, rootDir, opts.agentsPath) },
		func() error {
			return auditBranchProtectionAndSupplyChain(ctx, manifest, rootDir, &opts.effective.Policy)
		},
		func() error { return auditWorkflowTriggers(ctx, manifest, rootDir, opts.offline) },
		func() error { return auditTestTimeouts(ctx, manifest, rootDir) },
		func() error { return auditJobTimeouts(ctx, manifest, rootDir, opts.offline) },
		func() error { return auditBuildWarnings(ctx, manifest, rootDir) },
		func() error { return auditReleaseToken(ctx, manifest, rootDir) },
		func() error { return auditReleaseE2E(ctx, manifest, rootDir, opts.release) },
		func() error { return auditReleaseTestLevels(ctx, manifest, rootDir, opts.release, opts.offline) },
		func() error { return auditDeclaredLinters(ctx, manifest, rootDir, opts.effective, opts.linterLog) },
		func() error { return auditPaperclipHarness(ctx, manifest, opts) },
		func() error { return auditCavemanConfiguredSources(ctx, manifest, rootDir) },
		func() error { return auditRunnerMatrix(ctx, manifest, rootDir) },
		func() error { return auditPinnedFixturesEOL(ctx, manifest, rootDir) },
		func() error { return auditPreMigrationTracking(ctx, rootDir) },
		func() error { return auditAgentDefinitions(ctx, manifest, rootDir) },
		func() error { return auditGitHooks(ctx, manifest, rootDir) },
		func() error { return auditCheckpointBundle(ctx, rootDir, opts.policy.CatalogRoot) },
		func() error { return auditBacklogCaps(ctx, rootDir, opts.effective) },
		func() error { return auditModelCatalog(ctx, rootDir, time.Now()) },
		func() error { return auditUIGates(rootDir, manifest) },
		func() error { return auditLiveForge(ctx, manifest, rootDir, &opts.effective.Policy, opts.offline) },
		func() error { return auditExpiredExceptions(manifest, time.Now()) },
	}
	return runAuditGateSequence(ctx, gates)
}

// runAuditGateSequence stops on a failed gate or an exhausted audit context.
func runAuditGateSequence(ctx context.Context, gates []func() error) error {
	for i := 0; i < len(gates) && i < maxAuditGates; i++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("audit stopped before the next gate: %w", err)
		}
		if err := gates[i](); err != nil {
			return err
		}
	}
	return nil
}

func auditManifestAndLockfile(ctx context.Context, opts *auditOptions) (*config.EffectivePolicy, error) {
	manifestBytes, err := contextopt.ReadSnapshot(ctx, opts.manifestPath)
	if err != nil {
		return nil, fmt.Errorf("[FAIL] Manifest audit failed: %w", err)
	}
	// The effective policy decodes the manifest without its validators, so "Manifest verified"
	// printed over a manifest a later step refused (an exception entry with a wrong expiry or an
	// unknown category). The step runs every manifest validator on the bytes it read.
	if _, err := config.ParseManifest(opts.manifestPath, manifestBytes); err != nil {
		return nil, fmt.Errorf("[FAIL] Manifest audit failed: %w", err)
	}
	lockPath := filepath.Join(opts.rootDir, ".standards.lock")
	lockBytes, err := contextopt.ReadSnapshot(ctx, lockPath)
	if err != nil {
		return nil, fmt.Errorf("[FAIL] .standards.lock is missing or unreadable: %w", err)
	}
	// Resolve exactly the snapshots just read; diagnostics and scan policy cannot
	// accidentally describe separate reads of a concurrently changed input file.
	effective, err := config.LoadEffectivePolicyInputsContext(ctx, opts.policy, manifestBytes, lockBytes)
	if err != nil {
		return nil, fmt.Errorf("[FAIL] Effective policy audit failed: %w", err)
	}
	manifest := effective.Manifest
	fmt.Printf("[PASS] Manifest verified: %s/%s (Version %d)\n", manifest.Repository.Owner, manifest.Repository.Name, manifest.Version)
	fmt.Printf("       Profiles: %v | Facets: %v\n", manifest.Profiles, manifest.Facets)
	return effective, nil
}

// auditBaselineAndInvariants scans the audited root, evaluates the HISS-13 ratchet with
// the real change set (touched-file clean rule) and, when a base ref is given, refuses a
// baseline that grew versus the one committed on that ref.
func auditBaselineAndInvariants(ctx context.Context, opts *auditOptions) error {
	base, err := baseline.LoadClassBaseline(opts.baselinePath, baseline.HISSClass)
	if err != nil {
		return fmt.Errorf("[FAIL] Baseline audit failed: %w", err)
	}
	opts.baselineKnown = !base.Absent
	opts.baseline = base
	hissBase := base

	scanOpts := auditScanOptions(opts)
	scanRep, err := hiss.Scan(ctx, opts.rootDir, scanOpts)
	if err != nil {
		return fmt.Errorf("[FAIL] Invariant audit failed: %w", err)
	}
	fmt.Printf("[INFO] %s\n", scanRep.CoverageEvidence())
	if scanRep.Truncated {
		return fmt.Errorf("[FAIL] Invariant audit failed: %w (%d infractions recorded before truncation)", hiss.ErrScanTruncated, scanRep.TotalInfractions)
	}
	printLines(scanRep.Complexity.Lines())
	current, err := auditedInfractions(scanRep, opts)
	if err != nil {
		return err
	}

	touched, err := resolveTouchedFiles(ctx, opts)
	if err != nil {
		return err
	}

	// A touched unit no shell rule ran over fails unless an exceptions entry holds for it. The failure follows the ratchet
	// verdict, so that one run shows both.
	changed, err := unreadChangeSet(ctx, opts, scanRep.Unread, touched)
	if err != nil {
		return err
	}
	unread := config.JudgeUnreadShell(scanRep.Unread, changed, opts.effective.ManifestExceptions(), time.Now())
	printLines(unread.Notices)

	ratchet := baseline.EvaluateRatchetWithOptions(hissBase, current, touched,
		baseline.RatchetOptions{DebtDelta: opts.debtDeltaReason != ""})
	if opts.debtDeltaReason != "" {
		// Stated on every run that takes the exception, so it is visible in the hook output and
		// in CI rather than being a silent relaxation of the boy-scout rule.
		fmt.Printf("[WARN] Touched-file clean rule judged by debt delta, not by touch; recorded reason: %s\n",
			opts.debtDeltaReason)
	}
	if !ratchet.Passed {
		return errors.Join(auditRatchetRejection(ctx, opts, scanOpts, hissBase, current, ratchet), unread.Err())
	}
	printInvariantVerdict(scanRep, fmt.Sprintf("%d active violations within %d baselined limit (%s) (skipped: %d ignored directories, %d symlinks, %d oversize files, %d non-regular files)",
		ratchet.CurrentCount, base.Count(), touchedSummary(len(changed), unread.Held), scanRep.Skips.DirCount,
		scanRep.Skips.Symlinks, scanRep.Skips.Oversize, scanRep.Skips.Irregular)+" ("+opts.baselinePath+")")
	fmt.Printf("[PASS] %s: %d active infractions within %d recorded\n", opts.baselinePath, ratchet.CurrentCount, base.Count())

	return errors.Join(auditRatchetPassed(ctx, opts, base, ratchet), unread.Err())
}

// auditRatchetRejection returns an error describing why the ratchet failed.
func auditRatchetRejection(ctx context.Context, opts *auditOptions, scanOpts hiss.ScanOptions, base *baseline.Baseline, current []baseline.Infraction, ratchet *baseline.RatchetResult) error {
	if base.Absent && len(current) > 0 {
		return missingBaselineFailure(opts.baselinePath, len(current))
	}
	return fmt.Errorf("[FAIL] %s: %s", opts.baselinePath, describeRejection(ctx, opts.rootDir, opts.baselinePath, scanOpts, base, current, ratchet, opts.allViolations))
}

// auditedInfractions returns the scan's findings the ratchet judges: those no HISS scanner exception of the manifest excuses.
func auditedInfractions(scanRep *hiss.ScanReport, opts *auditOptions) ([]baseline.Infraction, error) {
	violations, err := applyHISSExceptions(scanRep, opts.effective.ManifestExceptions(), config.ExceptionDay(time.Now()))
	if err != nil {
		return nil, err
	}
	return hiss.ConvertToBaseline(violations), nil
}

// printInvariantVerdict prints the HISS scan verdict for the languages the scan examined and
// names every source language it did not. A clean scan used to print an unqualified PASS over
// a tree whose JavaScript, TypeScript and Svelte no rule had read (#589); now the PASS names its
// languages, and source no rule examined is reported as unscanned rather than passed. A tree
// with source in no scanned language gets no PASS line at all.
func printInvariantVerdict(scanRep *hiss.ScanReport, detail string) {
	scanned := scanRep.Coverage.ScannedLanguageNames()
	unscanned := scanRep.Coverage.UnscannedSourceSummary()
	switch {
	case len(scanned) > 0:
		fmt.Printf("[PASS] HISS invariant scan verified for %s: %s.\n", strings.Join(scanned, ", "), detail)
	case unscanned != "":
		fmt.Printf("[UNSCANNED] HISS invariant scan read no source file: %s.\n", detail)
	default:
		fmt.Printf("[PASS] HISS invariant scan verified: %s.\n", detail)
	}
	if unscanned != "" {
		fmt.Printf("[UNSCANNED] No HISS rule examined %s; the invariants are unverified there, not passed.\n", unscanned)
	}
}

// auditScanOptions returns the scan options of the resolved policy: its function-length
// limit, which the audit enforces, its complexity limits, which it only measures, and the HISS
// exceptions the manifest declares and documents (config.EffectivePolicy.HISSScanOptions).
// Without a resolved policy the audit-compatibility ceiling applies. A declared exception left
// unhonoured is printed as a warning.
func auditScanOptions(opts *auditOptions) hiss.ScanOptions {
	scanOpts, warning := opts.effective.HISSScanOptions(opts.rootDir, hiss.ScanOptions{})
	if warning != "" {
		fmt.Printf("[WARN] %s\n", warning)
	}
	return scanOpts
}

// printLines prints report lines to standard output, one per line.
func printLines(lines []string) {
	for _, line := range lines {
		fmt.Println(line)
	}
}

// verifiedTargetList names the projections one verification read, and any agent_clients left
// out, so the audit line never claims a projection it did not check.
func verifiedTargetList(res *compiler.CompileResult) string {
	names := make([]string, 0, len(res.Files))
	for _, f := range res.Files {
		names = append(names, f.RelativePath)
	}
	list := "none"
	if len(names) > 0 {
		list = strings.Join(names, ", ")
	}
	if len(res.NotApplicable) > 0 {
		list += " (not applicable: " + strings.Join(res.NotApplicable, ", ") + ")"
	}
	return list
}

func auditAgentContextAndDevcontainer(ctx context.Context, manifest *config.Manifest, opts *auditOptions) error {
	if err := auditAgentContext(ctx, manifest, opts); err != nil {
		return err
	}
	return auditDevContainer(ctx, manifest, opts)
}

// auditAgentContext verifies the text register block, the vendor projections and the caveman lint
// of AGENTS.md, and that the agent evidence directory is ignored. A declined agent-harness step
// keeps adoption from writing the harness and covers none of these (ADR-0010 decisions 5 and
// 11): a failure says so, and the pass names the decline (adopt.AuditDecline, #600).
func auditAgentContext(ctx context.Context, manifest *config.Manifest, opts *auditOptions) error {
	harness, err := adopt.AuditDecline(manifest, "agent-harness")
	if err != nil {
		return fmt.Errorf("[FAIL] Agent context audit failed: %w", err)
	}
	root := opts.rootDir
	tr := compiler.NewTranspiler()
	if _, err := compiler.SyncRegisterBlock(ctx, root, opts.agentsPath, false); err != nil {
		return fmt.Errorf("[FAIL] Agent context text register: %w", harness.Narrow(err))
	}
	res, err := tr.VerifyCompiled(ctx, opts.agentsPath, root)
	if err != nil {
		return fmt.Errorf("[FAIL] Agent context targets out of sync: %w", harness.Narrow(err))
	}
	fmt.Printf("[PASS] Cross-agent context targets verified in sync: %s.\n", verifiedTargetList(res))
	if err := compiler.VerifyStableContext(ctx, os.Stdout, tr, opts.agentsPath); err != nil {
		return fmt.Errorf("[FAIL] Agent context cache stability: %w", harness.Narrow(err))
	}
	lint, err := compiler.LintContext(ctx, opts.agentsPath)
	if err != nil {
		return fmt.Errorf("[FAIL] Agent context: %w", harness.Narrow(err))
	}
	fmt.Printf("[PASS] Agent context %s.\n", lint.Summary())
	// Whatever facets the manifest enables: the block sends agent evidence to the directory its
	// register policy names (register.evidence.dir) in every repository.
	if err := compiler.CheckEvidenceIgnored(ctx, filepath.Dir(opts.agentsPath), manifest.EffectiveRegister().EvidenceDir()); err != nil {
		return fmt.Errorf("[FAIL] Agent context evidence directory: %w", err)
	}
	if harness.Declined {
		fmt.Println(harness.Line("Agent harness"))
	}
	return nil
}

// auditDevContainer verifies a committed .devcontainer/devcontainer.json against the one the
// declared profiles and facets synthesize from the pinned catalog; a repository without one
// passes. profile set runs it too (declarationGates). With dev-container in adoption.decline,
// adoption never writes it, so a file the repository keeps is its own and passes with the
// decline named (#600).
func auditDevContainer(ctx context.Context, manifest *config.Manifest, opts *auditOptions) error {
	devContainer, err := adopt.AuditDecline(manifest, "dev-container")
	if err != nil {
		return fmt.Errorf("[FAIL] DevContainer audit failed: %w", err)
	}
	if devContainer.Declined {
		fmt.Println(devContainer.Line("DevContainer configuration"))
		return nil
	}
	dcPath := filepath.Join(opts.rootDir, ".devcontainer", "devcontainer.json")
	if !util.FileExists(dcPath) {
		return nil
	}
	features, err := config.ResolveDevContainerFeatures(ctx, opts.effective)
	if err != nil {
		return fmt.Errorf("[FAIL] DevContainer catalog resolution failed: %w", err)
	}
	dc, err := devcontainer.SynthesizeWithFeatures(manifest, features, opts.rootDir)
	if err != nil {
		return fmt.Errorf("[FAIL] DevContainer synthesis failed: %w", err)
	}
	if err := devcontainer.Verify(ctx, dcPath, dc); err != nil {
		return fmt.Errorf("[FAIL] DevContainer out of sync with declared standards: %w", devContainerCheckoutRemedy(ctx, opts.rootDir, manifest, err))
	}
	fmt.Println("[PASS] DevContainer configuration verified in sync with declared standards.")
	return nil
}

// auditAgentProjections fails when any vendor or plugin copy of a persona under
// .agents/agents differs from its canonical source, so a loosened persona copy can no
// longer pass the audit unnoticed, and likewise any client copy of a register skill under
// .agents/skills (compiler.VerifyClientSkills, #235). Persona and skill directories agent_clients
// leaves out are not checked, as compile-context --verify does not check them.
func auditAgentProjections(ctx context.Context, rootDir string) error {
	verified, err := compiler.VerifyAgentProjections(ctx, rootDir)
	if err != nil {
		return fmt.Errorf("[FAIL] Agent persona projections out of sync: %w", err)
	}
	if verified > 0 {
		fmt.Printf("[PASS] Agent persona projections verified (%d copies identical to .agents/agents).\n", verified)
	}
	gaps, err := compiler.PersonaToolPermissionGaps(ctx, rootDir)
	if err != nil {
		return fmt.Errorf("[FAIL] Agent tool permission audit failed: %w", err)
	}
	for i := range gaps {
		fmt.Printf("[GAP] Agent tool permissions: %s.\n", gaps[i])
	}
	skills, err := compiler.VerifyClientSkills(ctx, rootDir)
	if err != nil {
		return fmt.Errorf("[FAIL] Register skill projections out of sync: %w", err)
	}
	if skills > 0 {
		fmt.Printf("[PASS] Register skill projections verified (%d client copies identical to %s).\n", skills, compiler.CanonicalSkillsRel)
	}
	return nil
}

// auditCavemanAgentSurfaces fails when a tracked nested AGENTS.md, a canonical persona or a
// skill breaks the caveman lint, or a persona or skill the AgentTextCeiling word budget
// (compiler.AuditAgentSources, the gate standards_audit runs too). They sit under
// config.SurfaceContext by its own doc comment, so this gate has no opt-out, the same as the
// AGENTS.md caveman gate in auditAgentContextAndDevcontainer (ADR-0010 decision 11, amended for
// personas and skills; Q-059; #311).
func auditCavemanAgentSurfaces(ctx context.Context, rootDir, agentsPath string) error {
	line, err := compiler.AuditAgentSources(ctx, rootDir, agentsPath)
	if err != nil {
		return err
	}
	fmt.Println(line)
	return nil
}

// auditCavemanConfiguredSources enforces the omission-resistant register.sources inventory
// through the same checker as `caveman check --configured-sources`. An omitted register or
// sources contract is zero verified work and fails closed; a contract that declares no text
// (config.RegisterSources.DeclaresNone) passes with its reason while no Paperclip harness, the
// text adoption binds, exists (#601).
func auditCavemanConfiguredSources(ctx context.Context, manifest *config.Manifest, rootDir string) error {
	if manifest == nil || manifest.Register == nil || manifest.Register.Sources == nil {
		return errors.New("[FAIL] Caveman non-Markdown source coverage: audit requires register.sources; declare the " +
			"repository's agent-facing text, or expected: 0 with a reason when it has none")
	}
	register := manifest.EffectiveRegister()
	inputs, result, err := configuredCavemanInputs(ctx, rootDir, register)
	if err != nil {
		return fmt.Errorf("[FAIL] Caveman non-Markdown source coverage: %w", err)
	}
	if register.Sources.DeclaresNone() {
		fmt.Printf("[PASS] Caveman non-Markdown source coverage: %s.\n", declaredNoSources(register.Sources))
		return nil
	}
	if report, failed := renderCavemanChecks(inputs, 0, 0, true); failed > 0 {
		return fmt.Errorf("[FAIL] Caveman non-Markdown source lint (%d of %d values):\n%s",
			failed, len(inputs), boundedSourceReport(report))
	}
	fmt.Printf("[PASS] Caveman non-Markdown source coverage verified (%d values, %s).\n",
		len(result.Sources), result.SHA256)
	return nil
}

// maxAuditSourceReportLines bounds the lint report one audit prints; a contract may hold
// thousands of values. `caveman check --configured-sources` prints every report.
const maxAuditSourceReportLines = 60

func boundedSourceReport(report string) string {
	lines := strings.SplitN(strings.TrimSpace(report), "\n", maxAuditSourceReportLines+1)
	if len(lines) <= maxAuditSourceReportLines {
		return strings.Join(lines, "\n")
	}
	omitted := strings.Count(lines[maxAuditSourceReportLines], "\n") + 1
	return strings.Join(lines[:maxAuditSourceReportLines], "\n") + fmt.Sprintf(
		"\n... %d more lines; run `praetorctl caveman check --configured-sources` for the full report", omitted)
}

// auditBranchProtectionAndSupplyChain checks the committed ruleset against policy, the
// effective policy the audit resolved and adopt rendered the ruleset from, and the SLSA level,
// cosign signing and SBOM policy declares against what the workflow files measure (#330).
func auditBranchProtectionAndSupplyChain(ctx context.Context, manifest *config.Manifest, rootDir string, policy *config.ResolvedPolicy) error {
	if err := auditBranchProtection(ctx, manifest, rootDir, policy); err != nil {
		return err
	}

	// The label taxonomy gate standards_audit runs too; it honours a labels decline (#600).
	labels, err := adopt.AuditLabelTaxonomy(manifest, rootDir)
	if err != nil {
		return err
	}
	fmt.Println(labels)

	// The supply-chain gate standards_audit runs too, with the manifest's HISS-11 exceptions.
	supplyChain, err := adopt.AuditSupplyChain(ctx, adopt.SupplyChainOptions{
		Root: rootDir, Policy: policy, Exceptions: manifest.Exceptions, Today: time.Now(),
	})
	if err != nil {
		return err
	}
	fmt.Println(supplyChain)
	return nil
}

// workflowAuditContext gives all ruleset checks the same per-audit workflow cache, and a read without a login the
// endpoint of the login.
func workflowAuditContext(ctx context.Context, offline bool) context.Context {
	if offline {
		return forge.WithWorkflowAudit(ctx, nil)
	}
	return forge.WithPublicEndpoint(forge.WithWorkflowAudit(ctx, workflowAccess().Reader), actionsForgeEndpoint)
}

// auditWorkflowTriggers prints the HISS-18 workflow trigger check the MCP standards_audit runs
// too (forge.AuditWorkflowTriggers, #817), with the manifest's HISS-18 exceptions. Its findings
// are [WARN] lines; only a check that cannot run fails the audit.
// Order: engine-hiss18-cross-repo-reusable-20261027.
func auditWorkflowTriggers(ctx context.Context, manifest *config.Manifest, rootDir string, offline bool) error {
	var reader forge.ReusableWorkflowReader
	notRead := "--offline"
	if !offline {
		driver, reason := workflowAccess().Reader(ctx)
		notRead = reason
		if driver != nil {
			reader = driver
		}
	}
	triggers, err := forge.AuditWorkflowTriggers(ctx, forge.WorkflowTriggerOptions{
		Root: rootDir, Exceptions: manifest.Exceptions, Today: time.Now(),
		Callees: reader, CalleesNotRead: notRead,
	})
	if err != nil {
		return err
	}
	fmt.Println(triggers)
	return nil
}

// auditTestTimeouts runs the test-timeout gate (forge.AuditTestTimeouts, #1381) with the manifest's
// test-timeout exceptions: a workflow timeout above the bound fails the audit.
func auditTestTimeouts(ctx context.Context, manifest *config.Manifest, rootDir string) error {
	out, err := forge.AuditTestTimeouts(ctx, forge.TestTimeoutOptions{
		Root: rootDir, Exceptions: manifest.Exceptions, Today: time.Now(),
		PinUpdateHint: func(ctx context.Context) string {
			return adopt.PinUpdateHint(ctx, rootDir, manifest, config.ExceptionRuleTestTimeout)
		},
	})
	if err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

// auditJobTimeouts runs the job-timeout gate (forge.AuditJobTimeouts): every job running steps
// declares timeout-minutes; findings warn and the gate passes.
func auditJobTimeouts(ctx context.Context, manifest *config.Manifest, rootDir string, offline bool) error {
	branch, branchErr := forge.RepositoryDefaultBranch(ctx, rootDir, manifest)
	live := openActionsForge(ctx, rootDir, manifest.Repository, offline)
	offlineReason := live.notMade
	if live.reader != nil && branchErr != nil && offlineReason == "" {
		offlineReason = fmt.Sprintf("could not determine repository default branch: %v", branchErr)
	}
	out, err := forge.AuditJobTimeouts(ctx, forge.JobTimeoutOptions{
		Root:          rootDir,
		Exceptions:    manifest.Exceptions,
		Today:         time.Now(),
		Reader:        live.reader,
		OfflineReason: offlineReason,
		Skipped:       live.skipped,
		Branch:        branch,
	})
	if err != nil {
		return err
	}
	if out != "" {
		fmt.Println(out)
	}
	return nil
}

// auditBranchProtection checks the committed branch protection ruleset against policy, the
// ruleset the declared profiles and facets select. profile set runs it too (declarationGates).
func auditBranchProtection(ctx context.Context, manifest *config.Manifest, rootDir string, policy *config.ResolvedPolicy) error {
	summary, err := adopt.AuditBranchProtectionWithPolicy(ctx, manifest, rootDir, policy)
	if err != nil {
		return err
	}
	fmt.Println(summary)
	return nil
}

// legacyRefCheck describes one file that must not mention a legacy identity.
type legacyRefCheck struct {
	rel     string
	needle  string
	message string
}

// run reads the file when present and fails on a legacy reference or on any read error.
func (c legacyRefCheck) run(rootDir string) error {
	found, err := repoFileContains(rootDir, c.rel, c.needle)
	if err != nil {
		return err
	}
	if found {
		return fmt.Errorf("[FAIL] %s", c.message)
	}
	return nil
}

func auditRepoIdentity(manifest *config.Manifest, rootDir string) error {
	owner, name := manifest.Repository.Owner, manifest.Repository.Name
	if owner == "" || name == "" {
		return fmt.Errorf("[FAIL] Manifest repository owner and name must not be empty")
	}

	checks := []legacyRefCheck{
		{rel: "go.mod", needle: legacyModulePath,
			message: fmt.Sprintf("go.mod contains obsolete module path '%s'. Expected 'github.com/%s/%s'", legacyModulePath, owner, name)},
		{rel: ".needs.yaml", needle: legacyModulePath,
			message: fmt.Sprintf(".needs.yaml contains obsolete repository reference '%s'", legacyModulePath)},
	}
	if name != "standards" {
		checks = append(checks, legacyRefCheck{rel: ".standards-baseline.json", needle: `"repository": "cordanaLLM/standards"`,
			message: ".standards-baseline.json contains obsolete repository 'cordanaLLM/standards'"})
	}
	for i := 0; i < len(checks) && i < maxLegacyChecks; i++ {
		if err := checks[i].run(rootDir); err != nil {
			return err
		}
	}

	fmt.Printf("[PASS] Repository identity verified (%s/%s, zero legacy references).\n", owner, name)
	return nil
}

// repoFileContains reports whether the file rel under rootDir contains needle. A
// missing file is not an error; an unreadable one is.
func repoFileContains(rootDir, rel, needle string) (bool, error) {
	path, err := util.ConfinePath(rootDir, rel)
	if err != nil {
		return false, fmt.Errorf("[FAIL] Resolve %s: %w", rel, err)
	}
	if !util.FileExists(path) {
		return false, nil
	}
	// #nosec G304 -- path is confined to the audited root by ConfinePath.
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("[FAIL] Repository identity audit cannot read %s: %w", rel, err)
	}
	return strings.Contains(string(data), needle), nil
}

// paperclipHarnessRel is the Paperclip harness adoption writes, audit validates, and a
// register.sources contract that declares no text requires absent.
const paperclipHarnessRel = ".paperclip/harness.json"

// auditPaperclipHarness validates .paperclip/harness.json. With paperclip in adoption.decline,
// adoption never writes it, so an absent harness passes with the decline named (#600); one the
// repository keeps is still validated, since register.sources binds its text, and stays its own.
// Otherwise the harness is compared with this release's synthesis (auditPaperclipSynthesis, #321).
func auditPaperclipHarness(ctx context.Context, manifest *config.Manifest, opts *auditOptions) error {
	rootDir := opts.rootDir
	decline, err := adopt.AuditDecline(manifest, "paperclip")
	if err != nil {
		return fmt.Errorf("[FAIL] Paperclip harness audit failed: %w", err)
	}
	harnessPath := filepath.Join(rootDir, filepath.FromSlash(paperclipHarnessRel))
	if !util.FileExists(harnessPath) && decline.Declined {
		fmt.Println(decline.Line("Paperclip agent runtime harness " + paperclipHarnessRel))
		return nil
	}
	if !util.FileExists(harnessPath) {
		return fmt.Errorf("[FAIL] Paperclip agent runtime harness %s is missing; run 'praetorctl adopt' to reconcile", paperclipHarnessRel)
	}
	h, err := paperclip.LoadHarnessContext(ctx, harnessPath)
	if err != nil {
		return fmt.Errorf("[FAIL] Paperclip harness validation failed: %w", err)
	}
	expectedPlatform := fmt.Sprintf("%s/%s", manifest.Repository.Owner, manifest.Repository.Name)
	if h.Platform != expectedPlatform {
		return fmt.Errorf("[FAIL] Paperclip harness platform mismatch: got %q, expected %q; "+
			"run '%s' to set platform (every other harness value kept); "+
			"with adoption.decline listing paperclip, adopt never writes the harness, so set platform by hand",
			h.Platform, expectedPlatform, adopt.ForceCommand(""))
	}
	verdict := "repository-owned under adoption.decline"
	if !decline.Declined {
		if verdict, err = auditPaperclipSynthesis(ctx, rootDir, opts.verification, h); err != nil {
			return err
		}
	}
	fmt.Printf("[PASS] Paperclip agent runtime harness verified (%s, %d rules; %s).\n", h.Platform, len(h.OperatingContract), verdict)
	return nil
}

func auditRunnerMatrix(ctx context.Context, manifest *config.Manifest, rootDir string) error {
	policy, err := config.LoadCascadingRunnerConfigContext(ctx, rootDir, manifest.Repository.Owner)
	if err != nil {
		return fmt.Errorf("[FAIL] Cascading runner config failed: %w", err)
	}

	targets := []struct {
		osName string
		arch   string
		isGPU  bool
	}{
		{"linux", "amd64", false},
		{"linux", "arm64", false},
		{"linux", "amd64", true},
		{"darwin", "arm64", false},
		{"darwin", "amd64", false},
	}

	for _, target := range targets {
		spec, err := runner.ResolveRunner(policy, target.osName, target.arch, target.isGPU)
		if err != nil {
			return fmt.Errorf("[FAIL] Runner matrix resolution failed for %s/%s (gpu=%v): %w", target.osName, target.arch, target.isGPU, err)
		}
		if spec.Type == "" || len(spec.RunsOn) == 0 {
			return fmt.Errorf("[FAIL] Empty runner spec for %s/%s", target.osName, target.arch)
		}
	}
	fmt.Println("[PASS] External runner matrix & ARC platform routing policies verified.")
	return nil
}

// auditPinnedFixturesEOL runs the HISS-21 pinned fixture gate (forge.AuditPinnedFixturesEOL):
// a pinned text fixture without an eol rule or -text in .gitattributes fails the audit.
func auditPinnedFixturesEOL(ctx context.Context, manifest *config.Manifest, rootDir string) error {
	out, err := forge.AuditPinnedFixturesEOL(ctx, forge.PinnedFixtureEOLOptions{
		Root: rootDir, Exceptions: manifest.Exceptions, Today: time.Now(),
	})
	if err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

func auditPreMigrationTracking(ctx context.Context, rootDir string) error {
	// The epic lives in the local working directory; the repository root is only the
	// legacy location. Checking just the root silently skipped the whole gate.
	epicPath := resolvePreMigrationEpic(ctx, rootDir)
	if epicPath != "" {
		// #nosec G304 -- epicPath is one of two fixed locations under the audited root.
		content, err := os.ReadFile(epicPath)
		if err != nil {
			return fmt.Errorf("[FAIL] Read %s failed: %w", epicPath, err)
		}
		requiredStages := []string{"[TASK 1/5]", "[TASK 2/5]", "[TASK 3/5]", "[TASK 4/5]", "[TASK 5/5]"}
		text := string(content)
		for _, stage := range requiredStages {
			if !strings.Contains(text, stage) {
				return fmt.Errorf("[FAIL] %s missing required stage %s", epicPath, stage)
			}
		}
		fmt.Printf("[PASS] Pre-migration epic (5-stage lifecycle) verified: %s\n", epicPath)
	}

	needsPath, err := util.ConfinePath(rootDir, ".needs.yaml")
	if err != nil {
		return fmt.Errorf("[FAIL] Resolve .needs.yaml: %w", err)
	}
	if util.FileExists(needsPath) {
		// #nosec G304 -- needsPath is confined to the audited root by ConfinePath.
		data, err := os.ReadFile(needsPath)
		if err != nil || len(data) == 0 {
			return fmt.Errorf("[FAIL] .needs.yaml is missing or empty")
		}
		fmt.Println("[PASS] Polyglot framework demand & needs analysis (.needs.yaml) verified.")
	}
	return nil
}

// resolvePreMigrationEpic returns the pre-migration epic path, preferring the working
// directory location over the legacy repository-root one. It returns "" when neither
// exists.
func resolvePreMigrationEpic(ctx context.Context, rootDir string) string {
	workingDir := filepath.Join(rootDir, state.WorkingDirName)
	if loc, err := state.ResolveWorkingDir(ctx, rootDir); err == nil {
		workingDir = loc.WorkingDir
	}
	candidates := []string{
		filepath.Join(workingDir, preMigrationEpicFile),
		filepath.Join(rootDir, preMigrationEpicFile),
	}
	for _, candidate := range candidates {
		if util.FileExists(candidate) {
			return candidate
		}
	}
	return ""
}

// auditGitHooks requires a hook runner configuration and an active pre-commit hook that runner
// wrote, in a Git checkout. With git-hooks in adoption.decline the repository owns its hooks, so
// neither is required. The configuration check is the one standards_audit runs too
// (adopt.AuditGitHookConfig, #600); the installed hook is checked by adopt.AuditInstalledGitHook
// (#175), except in CI, which installs no hooks.
func auditGitHooks(ctx context.Context, manifest *config.Manifest, rootDir string) error {
	gitDir := filepath.Join(rootDir, ".git")
	if !util.DirExists(gitDir) && !util.FileExists(gitDir) {
		return nil
	}

	hooks, err := adopt.AuditGitHookConfig(ctx, manifest, rootDir)
	if err != nil {
		return err
	}
	if hooks.Declined {
		fmt.Println(hooks.Line)
		return nil
	}

	if os.Getenv("CI") == "true" || os.Getenv("GITHUB_ACTIONS") == "true" {
		fmt.Printf("[PASS] CI environment detected: %s configuration %s verified (local hook installation skipped).\n", hooks.Runner, hooks.File)
		return nil
	}

	line, err := adopt.AuditInstalledGitHook(ctx, rootDir)
	if err != nil {
		return err
	}
	fmt.Println(line)
	return nil
}

// auditCheckpointBundle prints a warning for each checkpoint bundle file an earlier Praetor
// release left in the repository (adopt.AuditCheckpointBundle, #239). A stale copy is not a
// failure: a plain adopt run refreshes it.
func auditCheckpointBundle(ctx context.Context, rootDir, sourceRoot string) error {
	lines, err := adopt.AuditCheckpointBundleWithSource(ctx, rootDir, sourceRoot)
	if err != nil {
		return fmt.Errorf("[FAIL] Checkpoint bundle audit failed: %w", err)
	}
	printLines(lines)
	return nil
}

// debtDeltaReasonEnv carries the debt-delta reason for a commit made through the generated
// pre-commit hook. That hook runs bare "praetorctl audit", so a flag cannot reach it without
// editing a hook Praetor installs and verifies; an environment variable can, and the reason is
// still mandatory because the variable's value is the reason:
//
//	PRAETOR_TOUCHED_DEBT_DELTA_REASON="rename module path to cordanaLLM" git commit
const debtDeltaReasonEnv = "PRAETOR_TOUCHED_DEBT_DELTA_REASON"

// resolveDebtDeltaReason prefers an explicit flag over the environment, and treats a value that
// is only whitespace as no reason at all -- an empty justification is not a justification.
func resolveDebtDeltaReason(flagValue string) string {
	if reason := strings.TrimSpace(flagValue); reason != "" {
		return reason
	}
	return strings.TrimSpace(os.Getenv(debtDeltaReasonEnv))
}

// missingBaselineFailure explains a ratchet failure whose real cause is that no baseline exists.
//
// A missing baseline loads as zero recorded debt, so the ratchet reports every existing
// infraction as new. That is the correct verdict for a greenfield repository, which has no debt to
// record -- and it is why a repository with no infractions still passes here. For a repository
// that does carry debt, "N new unbaselined" blames code that predates the change, when the fix is
// to record a baseline. Saying so turns an unexplained wall of violations into one command (#138).
func missingBaselineFailure(path string, infractions int) error {
	return fmt.Errorf("[FAIL] no baseline exists at %s, so all %d existing infractions are being ratcheted as new debt; "+
		"this is not a regression in the change -- record the existing debt with 'praetorctl baseline --record' "+
		"(or adopt, which records a first baseline unless --record-baseline=false), then re-run the audit", path, infractions)
}

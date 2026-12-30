package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/gating"
	"github.com/cordanaLLM/praetor/internal/lockdown"
	"github.com/cordanaLLM/praetor/internal/util"
)

// gateQueryTimeout bounds the short git queries used by `gate verify`.
const gateQueryTimeout = 15 * time.Second

// gateUsage describes the gate command-line syntax (BUG-790).
const gateUsage = "usage: praetorctl gate <run|verify|deadline|keygen> [flags]"

func printGateUsage() {
	fmt.Println(gateUsage)
}

// gatedPipeline runs the gating pipeline. Tests substitute it to observe the deadline `gate run`
// hands the pipeline without running a real gate.
var gatedPipeline = gating.RunGatedPipeline

// runGate dispatches the gate subcommands: run, verify, deadline and keygen.
// An explicit subcommand is required (BUG-790).
func runGate(args []string) error {
	sub, rest := splitGateSubcommand(args)
	switch sub {
	case "run":
		return runGateRun(rest)
	case "verify":
		return runGateVerify(rest)
	case "deadline":
		return runGateDeadline(rest)
	case "keygen":
		return runGateKeygen(rest)
	case "":
		printGateUsage()
		return errors.New("gate requires an explicit subcommand (run, verify, deadline, keygen)")
	default:
		if isHelpToken(sub) {
			printGateUsage()
			return flag.ErrHelp
		}
		printGateUsage()
		return fmt.Errorf("unknown gate subcommand %q (expected run, verify, deadline or keygen)", sub)
	}
}

// splitGateSubcommand extracts a leading subcommand. Unlike earlier versions, it does not
// default to "run" when arguments are empty or start with a flag (BUG-790).
func splitGateSubcommand(args []string) (string, []string) {
	if len(args) == 0 {
		return "", nil
	}
	return args[0], args[1:]
}

// runGateRun runs the gated pipeline. It registers --admit-unsupported and --require-declared-verify as literals, the form the
// documentation reference check reads flag names from; they are gating.AdmitUnsupportedFlag and gating.RequireDeclaredVerifyFlag, which
// the TestGateRun_Positive tests of both dispatch, so literal and constant cannot drift apart.
func runGateRun(args []string) error {
	fs := flag.NewFlagSet("gate run", flag.ContinueOnError)
	path := fs.String("path", ".", "Path to repository to verify against gating pipeline")
	dryRun := fs.Bool("dry-run", false,
		"Run only the read-only stages (lockfiles, HISS scan, flavor conformance); skip module "+
			"prefetch, security scanners and race tests, which write the module cache or reach the "+
			"network; no receipt is minted")
	asJSON := fs.Bool("json", false, "Output pipeline results as JSON")
	var racePackages []string
	fs.Func("race-packages", "Pre-push Go race scope: comma-separated exact import paths, ./..., or none; omitted runs every module", func(raw string) error {
		var err error
		racePackages, err = util.ParseRacePackages(raw)
		return err
	})
	admitUnsupported := fs.Bool("admit-unsupported", false,
		"Admit, without a receipt, a repository whose root holds neither a go.mod nor a Cargo.lock: "+
			"every stage still runs, and the receipt stage names the languages the gate runs no "+
			"toolchain for instead of rejecting the run; the pre-push hook adoption renders passes it")
	requireDeclared := fs.Bool("require-declared-verify", false,
		"Refuse the run unless the repository's own make verify-all ran in it and passed; a run in which that "+
			"stage was skipped or not applicable, a dry run among them, is rejected with the reason")

	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	// parseInterspersed binds every flag wherever it stands, so any positional left over is a
	// stray token (a path missing its --path, or a token after --): refusing it keeps it from
	// being silently ignored.
	if fs.NArg() > 0 {
		return fmt.Errorf("gate run accepts no positional arguments, got %q", fs.Args())
	}

	// The run deadline follows the race stage's resolved bound, once per test suite the
	// repository holds. A fixed five minutes cut the stage short whatever
	// PRAETOR_TEST_STAGE_TIMEOUT asked for (#314).
	// The plan also carries where the toolchain stages run, so the pipeline builds exactly the
	// devcontainer image the deadline reserved time for, and a dry run asks no container runtime.
	plan := gating.PlanRun(*path, *dryRun)
	budget := plan.Budget
	ctx, cancel := plan.WithDeadline(rootContext())
	defer cancel()

	if !*asJSON {
		fmt.Printf("=== Praetor Anti-Direct-Merge Gating Pipeline ===\n")
		fmt.Printf("Target Repository: %s (dry-run: %v)\n", *path, *dryRun)
		fmt.Printf("Run Deadline: %s\n", budget)
	}

	rep, err := gatedPipeline(ctx, *path, gating.RunOptions{DryRun: *dryRun, AdmitUnsupported: *admitUnsupported,
		RequireDeclaredVerify: *requireDeclared, RacePackages: racePackages})
	if err != nil {
		return fmt.Errorf("gating pipeline execution failed: %w", err)
	}

	return emitGatingReport(rep, *asJSON)
}

// emitGatingReport prints the pipeline report, as JSON or as text, and turns a rejected run into
// the command's error.
func emitGatingReport(rep *gating.PipelineReport, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return fmt.Errorf("encode gating report: %w", err)
		}
	} else {
		printGatingReport(rep)
	}
	if rep.Status == gating.StatusRejected {
		return fmt.Errorf("repository rejected by gating pipeline")
	}
	return nil
}

// gateDeadlineReport is the machine-readable form of `gate deadline --json`. StageBound is the
// bound each of TestSuites test suites gets; OtherStagesAllowance includes the Cargo stages' bounds
// where a Cargo.lock is present.
type gateDeadlineReport struct {
	TimeoutSeconds       int64  `json:"timeout_seconds"`
	Timeout              string `json:"timeout"`
	StageBound           string `json:"stage_bound"`
	TestSuites           int    `json:"test_suites"`
	OtherStagesAllowance string `json:"other_stages_allowance"`
	// DevcontainerImageBuild is the image build bound the deadline reserves when the run would
	// build the repository's devcontainer; absent otherwise.
	DevcontainerImageBuild string `json:"devcontainer_image_build,omitempty"`
	Note                   string `json:"note,omitempty"`
}

// runGateDeadline prints the run deadline `gate run --path` applies to the same repository in this
// environment, resolved from PRAETOR_TEST_STAGE_TIMEOUT by the pipeline's own parser and sized to
// the test suites the repository holds. The pre-push hook bounds its gate subprocess by this value
// instead of a figure of its own, so the two cannot drift apart (#314).
func runGateDeadline(args []string) error {
	fs := flag.NewFlagSet("gate deadline", flag.ContinueOnError)
	path := fs.String("path", ".", "Path to the repository whose gate run deadline to resolve")
	asJSON := fs.Bool("json", false, "Output the resolved run deadline as JSON")

	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("gate deadline accepts no positional arguments, got %q", fs.Args())
	}

	budget := gating.EnvRunBudget(*path, false)
	if *asJSON {
		report := gateDeadlineReport{
			TimeoutSeconds:       budget.TimeoutSeconds(),
			Timeout:              budget.Timeout().String(),
			StageBound:           budget.StageBound.String(),
			TestSuites:           budget.TestSuites(),
			OtherStagesAllowance: budget.Allowance.String(),
			Note:                 budget.Note,
		}
		if budget.Devcontainer > 0 {
			report.DevcontainerImageBuild = budget.Devcontainer.String()
		}
		if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
			return fmt.Errorf("encode gate deadline: %w", err)
		}
		return nil
	}
	fmt.Printf("Run Deadline: %s\n", budget)
	if budget.Note != "" {
		fmt.Printf("Note: %s\n", budget.Note)
	}
	return nil
}

// runGateVerify verifies an Exit-0 receipt against a public key: either the key pinned in
// .standards.yaml, or, with --public-key, a supplied Ed25519 key that always wins over any
// pinned key. It requires the signed gate output to record worktree_clean true, so a receipt
// minted over a dirty tree never verifies, and the receipt's commit_sha to equal --path's
// HEAD. When a key is supplied explicitly, it additionally requires the receipt's repository
// to equal --path's resolved identity, since a supplied key has no manifest binding it to one
// repository. The public key embedded in the receipt is never a trust anchor on its own.
func runGateVerify(args []string) error {
	fs := flag.NewFlagSet("gate verify", flag.ContinueOnError)
	path := fs.String("path", ".", "Path to the repository the receipt belongs to")
	receiptPath := fs.String("receipt", "", "Path to the receipt (default <path>/"+gating.ReceiptFileName+")")
	manifestPath := fs.String("config", "", "Path to .standards.yaml carrying receipt.public_key")
	publicKeyHex := fs.String("public-key", "",
		"Hex-encoded Ed25519 public key to verify against, overriding the manifest-pinned key")

	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("gate verify accepts no positional arguments, got %q", fs.Args())
	}

	resolvedReceipt := *receiptPath
	if resolvedReceipt == "" {
		resolvedReceipt = filepath.Join(*path, gating.ReceiptFileName)
	}

	rf, err := lockdown.LoadReceiptFile(resolvedReceipt)
	if err != nil {
		return fmt.Errorf("[FAIL] %w", err)
	}

	supplied := strings.TrimSpace(*publicKeyHex)
	pinned, err := resolveVerifyKey(rootContext(), supplied, *path, *manifestPath)
	if err != nil {
		return fmt.Errorf("[FAIL] %w", err)
	}
	if err := verifyReceiptBindings(*path, resolvedReceipt, rf, pinned, supplied); err != nil {
		return err
	}

	printVerifiedReceipt(resolvedReceipt, rf, pinned, supplied)
	return nil
}

// verifyReceiptBindings checks the cryptographic signature and bindings of the receipt file.
func verifyReceiptBindings(repoPath, resolvedReceipt string, rf *lockdown.ReceiptFile, pinned []byte, supplied string) error {
	if err := lockdown.VerifyPinnedReceiptFile(rf, pinned); err != nil {
		return fmt.Errorf("[FAIL] receipt %s is not valid: %w", resolvedReceipt, err)
	}
	if err := verifyReceiptCommit(repoPath, rf.CommitSHA); err != nil {
		return err
	}
	if supplied != "" {
		if err := verifyReceiptRepository(repoPath, rf.Repository); err != nil {
			return err
		}
	}
	return nil
}

// printVerifiedReceipt prints the summary of a verified gate receipt.
func printVerifiedReceipt(resolvedReceipt string, rf *lockdown.ReceiptFile, pinned []byte, supplied string) {
	fmt.Printf("[PASS] Exit-0 receipt %s verified.\n", resolvedReceipt)
	fmt.Printf("       Command:    %s\n", rf.Command)
	fmt.Printf("       Repository: %s\n", rf.Repository)
	fmt.Printf("       Commit:     %s\n", rf.CommitSHA)
	fmt.Printf("       Execution:  %s\n", certifiedExecution(rf.GateOutput))
	if supplied != "" {
		fmt.Printf("       Signed by supplied key %s\n", hex.EncodeToString(pinned))
		return
	}
	fmt.Printf("       Signed by pinned key %s\n", hex.EncodeToString(pinned))
}

// certifiedExecution renders where a verified receipt says the toolchain stages ran: the fields of
// its execution header line; a note that a receipt minted before the gate recorded it has none; or,
// for signed output holding more than one such line, which the gate never writes, that it is
// ambiguous and how many it holds.
func certifiedExecution(gateOutput string) string {
	execution, err := lockdown.CertifiedExecution(gateOutput)
	switch {
	case errors.Is(err, lockdown.ErrExecutionUnrecorded):
		return "not recorded (minted before the gate recorded where its toolchain stages ran)"
	case err != nil:
		return "ambiguous (" + err.Error() + ")"
	}
	return strings.ReplaceAll(execution, "\t", " ")
}

// resolveVerifyKey returns the supplied hex-decoded Ed25519 public key when one is given. An
// explicit --public-key always wins over a manifest-pinned key: the operator asked to trust
// this specific key, not to cross-check it against .standards.yaml. With no supplied key it
// falls back to the existing manifest-pinned lookup, unchanged from before --public-key existed.
func resolveVerifyKey(ctx context.Context, supplied, path, manifestPath string) (ed25519.PublicKey, error) {
	if supplied != "" {
		return lockdown.ParsePinnedPublicKey(supplied)
	}
	resolvedManifest := manifestPath
	if resolvedManifest == "" {
		resolvedManifest = filepath.Join(path, ".standards.yaml")
	}
	return lockdown.PinnedPublicKey(ctx, resolvedManifest)
}

// verifyReceiptCommit binds a receipt to the commit currently checked out, through the same
// lockdown.VerifyReceiptCommit that paperclip verify uses, under the gate query timeout.
func verifyReceiptCommit(repoPath, receiptSHA string) error {
	ctx, cancel := commandContext(gateQueryTimeout)
	defer cancel()

	if err := lockdown.VerifyReceiptCommit(ctx, repoPath, receiptSHA); err != nil {
		return fmt.Errorf("[FAIL] %w", err)
	}
	return nil
}

// verifyReceiptRepository binds a --public-key verified receipt to the repository identity
// resolved from repoPath, so a receipt minted for one repository cannot be replayed against
// another. It fails closed rather than guessing from a directory name: a receipt trusted
// through a supplied key has no manifest to cross-check the repository against.
func verifyReceiptRepository(repoPath, receiptRepository string) error {
	ctx, cancel := commandContext(gateQueryTimeout)
	defer cancel()

	owner, repo, err := util.ResolveRepoIdentity(ctx, repoPath)
	if err != nil {
		return fmt.Errorf("[FAIL] cannot resolve repository identity for %s: %w", repoPath, err)
	}
	expected := owner + "/" + repo
	if receiptRepository != expected {
		return fmt.Errorf("[FAIL] receipt attests repository %s but %s resolves to %s",
			receiptRepository, repoPath, expected)
	}
	return nil
}

// runGateKeygen creates the long-lived Ed25519 receipt signing key and prints the public
// half to pin in .standards.yaml.
func runGateKeygen(args []string) error {
	fs := flag.NewFlagSet("gate keygen", flag.ContinueOnError)
	keyPath := fs.String("key", "", "Where to write the private key (default ~/.config/praetor/receipt.key)")

	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("gate keygen accepts no positional arguments, got %q", fs.Args())
	}

	resolved := *keyPath
	if resolved == "" {
		defaultPath, err := lockdown.DefaultSigningKeyPath()
		if err != nil {
			return err
		}
		resolved = defaultPath
	}

	pub, priv, err := lockdown.GenerateKeyPair()
	if err != nil {
		return err
	}
	if err := lockdown.SaveSigningKey(resolved, priv); err != nil {
		return err
	}

	fmt.Printf("[CREATED] Ed25519 receipt signing key: %s (mode 0600)\n", resolved)
	fmt.Printf("\nPin the public half in .standards.yaml so gates can verify receipts:\n\n")
	fmt.Printf("receipt:\n  public_key: \"%s\"\n\n", hex.EncodeToString(pub))
	fmt.Printf("Alternatively export the private key as %s=<hex seed> in CI.\n", lockdown.SigningKeyEnv)
	return nil
}

func printGatingReport(rep *gating.PipelineReport) {
	fmt.Printf("\nPipeline Result: %s (total: %v)\n", rep.Status, rep.TotalElapsed.Round(time.Millisecond))
	fmt.Printf("Scanned: %s @ %s (worktree clean: %v)\n", rep.Repository, rep.CommitSHA, rep.WorktreeClean)
	if rep.Execution != nil {
		fmt.Printf("Toolchain stages ran in: %s\n", rep.Execution)
	}
	if rep.DryRun && rep.WorktreeProblem != "" {
		fmt.Printf("Worktree: %s\n          (gate run without --dry-run refuses this tree)\n", rep.WorktreeProblem)
	}
	for idx, s := range rep.Stages {
		fmt.Printf("  %d. %-6s %-25s (%v)\n", idx+1, stageLabel(s.Status), s.Name, s.Duration.Round(time.Millisecond))
		if s.Message != "" {
			fmt.Printf("     Reason: %s\n", s.Message)
		}
	}
	printLines(rep.Complexity.Lines())
	if rep.ReceiptSignature != "" {
		fmt.Printf("\nExit-0 Receipt: %s (Ed25519 signature: %s...)\n",
			rep.ReceiptPath, rep.ReceiptSignature[:16])
		fmt.Printf("Verify it with: praetorctl gate verify --path=%s\n", rep.RepoDir)
		return
	}
	if rep.DryRun {
		fmt.Printf("\nDry run: no Exit-0 receipt was minted (prefetch, security scanners, and tests did not run).\n")
	}
	if rep.AdmittedUnverified {
		fmt.Printf("\nAdmitted without an Exit-0 receipt (--%s): the gate runs no toolchain for the "+
			"languages at the repository root, so they are unverified here; the receipt stage names them.\n",
			gating.AdmitUnsupportedFlag)
	}
}

// stageLabel renders a stage verdict as its report tag. A stage that did not run never
// prints [PASS]: that tag is reserved for checks that executed and held.
func stageLabel(status gating.StageStatus) string {
	switch status {
	case gating.StagePassed:
		return "[PASS]"
	case gating.StageSkipped:
		return "[SKIP]"
	case gating.StageNotApplicable:
		return "[N/A]"
	case gating.StageFailed:
		return "[FAIL]"
	default:
		// An unknown verdict is not evidence of a pass.
		return "[" + strings.ToUpper(string(status)) + "]"
	}
}

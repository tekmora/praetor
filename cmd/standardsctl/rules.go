package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/ruleregistry"
)

const (
	rulesAuditTimeout       = planTimeout
	maxReportRules          = 256
	maxReportProblems       = 256
	maxRuleForgeComparisons = 32
)

func runRules(args []string) error {
	if len(args) == 0 || isHelpToken(args[0]) {
		printRulesUsage()
		return nil
	}
	if args[0] != "audit" {
		return fmt.Errorf("unknown rules subcommand: %s", args[0])
	}
	return runRulesAudit(args[1:])
}

// printRulesUsage writes the CLI usage and notes the narrower enforced definition.
func printRulesUsage() {
	fmt.Println("Usage: standardsctl rules audit [--json] [--root <dir>] [--remote]")
	fmt.Println("\nSubcommands:")
	fmt.Println("  audit  Resolve declared rule pointers (status) and live forge read-back (enforced)")
	fmt.Println("\nNote: enforced is true only when live forge read-back matches with no pending forge pointer; local pointer resolution reports status=present, not enforced.")
}

func runRulesAudit(args []string) error {
	return runRulesAuditWithReader(args, nil)
}

type rulesAuditFlags struct {
	root       string
	jsonOutput bool
	remote     bool
	remoteOpts remoteSyncOptions
}

func runRulesAuditWithReader(args []string, injected protectionReader) error {
	flags, err := parseRulesAuditFlags(args)
	if err != nil {
		return err
	}
	ctx, cancel := commandContext(rulesAuditTimeout)
	defer cancel()
	opts := ruleregistry.AuditOptions{Forge: rulesForgeProvider(flags, injected)}
	report, auditErr := ruleregistry.AuditWithOptions(ctx, flags.root, opts)
	if report == nil {
		return auditErr
	}
	return errors.Join(auditErr, printRulesReport(report, flags.jsonOutput))
}

func parseRulesAuditFlags(args []string) (rulesAuditFlags, error) {
	fs := flag.NewFlagSet("rules audit", flag.ContinueOnError)
	root := fs.String("root", ".", "Repository root to inspect")
	jsonOutput := fs.Bool("json", false, "Write the report as JSON")
	remote := fs.Bool("remote", false, "Read live branch protection and compare forge evidence")
	remoteOpts := addRemoteFlags(fs)
	if _, err := parseInterspersed(fs, args); err != nil {
		return rulesAuditFlags{}, err
	}
	if fs.NArg() > 0 {
		return rulesAuditFlags{}, fmt.Errorf("rules audit accepts no positional arguments, got %q", fs.Args())
	}
	return rulesAuditFlags{root: *root, jsonOutput: *jsonOutput, remote: *remote, remoteOpts: remoteOpts()}, nil
}

func rulesForgeProvider(flags rulesAuditFlags, injected protectionReader) ruleregistry.ForgeProvider {
	return func(ctx context.Context) (map[ruleregistry.ForgeSetting]ruleregistry.ForgeState, error) {
		return resolveRulesForge(ctx, flags, injected)
	}
}

// resolveRulesForge states what the declaration asserts of the forge and, with --remote, what the forge enforces.
func resolveRulesForge(
	ctx context.Context,
	flags rulesAuditFlags,
	injected protectionReader,
) (map[ruleregistry.ForgeSetting]ruleregistry.ForgeState, error) {
	configPath := filepath.Join(flags.root, config.ManifestFileName)
	manifest, err := config.LoadManifest(configPath)
	if err != nil {
		return nil, fmt.Errorf("load forge assertions: %w", err)
	}
	policy, _, err := planEffectivePolicy(ctx, configPath, "", manifest)
	if err != nil {
		return nil, fmt.Errorf("resolve forge assertions: %w", err)
	}
	// With --remote, a called workflow is read with --token and --endpoint, as sync and plan read it.
	ctx = remoteWorkflowContext(ctx, flags.remote, flags.remoteOpts, flags.root, manifest.Repository)
	target, err := liveProtectionTarget(ctx, flags.root, manifest, policy.BranchProtection)
	if err != nil {
		return nil, fmt.Errorf("resolve forge assertion target: %w", err)
	}
	states, err := assertedForgeStates(target)
	if err != nil || !flags.remote {
		return states, err
	}
	reader, err := rulesProtectionReader(ctx, flags, manifest, injected)
	if err != nil {
		return states, err
	}
	_, findings, err := compareLiveProtection(ctx, reader, target)
	if err != nil {
		return states, err
	}
	return observedForgeStates(states, findings), nil
}

func rulesProtectionReader(
	ctx context.Context,
	flags rulesAuditFlags,
	manifest *config.Manifest,
	injected protectionReader,
) (protectionReader, error) {
	var token string
	if injected == nil {
		token = resolveSyncToken(flags.remoteOpts.token)
		if token == "" {
			return nil, ErrRemoteTokenMissing
		}
	}
	if err := verifyRemoteRepository(ctx, flags.root, manifest.Repository, flags.remoteOpts.host); err != nil {
		return nil, err
	}
	if injected != nil {
		return injected, nil
	}
	driver := forge.NewGitHubDriver(token, flags.remoteOpts.endpoint)
	driver.SetRepository(manifest.Repository.Owner, manifest.Repository.Name)
	return driver, nil
}

func assertedForgeStates(target protectionTarget) (map[ruleregistry.ForgeSetting]ruleregistry.ForgeState, error) {
	empty := &forge.LiveBranchProtection{Branch: target.branch}
	findings, err := forge.EvaluateBranchProtection(target.policy, target.contexts, empty)
	if err != nil {
		return nil, fmt.Errorf("evaluate committed forge assertions: %w", err)
	}
	states := map[ruleregistry.ForgeSetting]ruleregistry.ForgeState{}
	for i := 0; i < len(findings); i++ {
		setting, ok := ruleForgeSetting(findings[i].Property)
		if ok {
			states[setting] = ruleregistry.ForgeState{Asserted: findings[i].Declared,
				AssertedEnforced: findings[i].Verdict == forge.ProtectionDrift}
		}
	}
	return states, nil
}

func observedForgeStates(
	states map[ruleregistry.ForgeSetting]ruleregistry.ForgeState,
	findings []forge.ProtectionFinding,
) map[ruleregistry.ForgeSetting]ruleregistry.ForgeState {
	for i := 0; i < len(findings); i++ {
		setting, ok := ruleForgeSetting(findings[i].Property)
		if !ok {
			continue
		}
		state := states[setting]
		state.Observed = findings[i].Live
		state.Match = findings[i].Verdict != forge.ProtectionDrift
		state.ReadBack = true
		states[setting] = state
	}
	return states
}

func ruleForgeSetting(property string) (ruleregistry.ForgeSetting, bool) {
	switch property {
	case "Signed commits":
		return ruleregistry.ForgeRequiredSignatures, true
	case "Linear history":
		return ruleregistry.ForgeLinearHistory, true
	case "Approving reviews":
		return ruleregistry.ForgeRequiredReviews, true
	case "Required status checks":
		return ruleregistry.ForgeRequiredChecks, true
	default:
		return "", false
	}
}

// printRulesReport renders the rule registry audit report as JSON or human-readable text.
func printRulesReport(report *ruleregistry.Report, jsonOutput bool) error {
	if jsonOutput {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	var text bytes.Buffer
	text.WriteString("=== Rule enforcement audit ===\n")
	for i := 0; i < len(report.Rows) && i < maxReportRules; i++ {
		row := report.Rows[i]
		fmt.Fprintf(&text, "%s %s status=%s %s\n", row.ID, row.Class, row.Status, row.Evidence)
	}
	printForgeComparisons(&text, report)
	printInstructionOnly(&text, report)
	printRulesSummary(&text, report)
	_, err := text.WriteTo(os.Stdout)
	return err
}

// printForgeComparisons writes offline assertions and live read-back comparisons for forge pointers.
func printForgeComparisons(text *bytes.Buffer, report *ruleregistry.Report) {
	printed := map[string]bool{}
	for i := 0; i < len(report.Rows) && i < maxReportRules; i++ {
		for j := 0; j < len(report.Rows[i].Forge) && j < maxRuleForgeComparisons; j++ {
			comparison := report.Rows[i].Forge[j]
			heading := "asserted, not read back:\n"
			detail := ""
			if comparison.ReadBack {
				heading = "forge comparisons:\n"
				detail = fmt.Sprintf(", observed %s, match=%t", comparison.Observed, comparison.Match)
			}
			if !printed[heading] {
				text.WriteString(heading)
				printed[heading] = true
			}
			fmt.Fprintf(text, "  %s forge:%s asserted %s%s\n", report.Rows[i].ID, comparison.Setting, comparison.Asserted, detail)
		}
	}
}

// printInstructionOnly lists prose-only rules containing prohibition wording.
func printInstructionOnly(text *bytes.Buffer, report *ruleregistry.Report) {
	printed := false
	for i := 0; i < len(report.Rows) && i < maxReportRules; i++ {
		if !report.Rows[i].Candidate {
			continue
		}
		if !printed {
			text.WriteString("instruction-only prohibitions:\n")
			printed = true
		}
		fmt.Fprintf(text, "  %s\n", report.Rows[i].ID)
	}
}

// printRulesSummary writes class counts, status counts, enforced/unenforced totals, and invalid declarations.
func printRulesSummary(text *bytes.Buffer, report *ruleregistry.Report) {
	fmt.Fprintf(text, "classes: %s\n", formatRuleClassCounts(report.Counts()))
	fmt.Fprintf(text, "statuses: %s\n", formatRuleStatusCounts(report.StatusCounts()))
	unenforced := len(report.UnenforcedIDs())
	enforced := max(0, min(len(report.Rows), maxReportRules)-unenforced)
	fmt.Fprintf(text, "enforced: %d (live forge read-back matched with no pending forge setting; local pointer presence is status=present, not enforced)\n", enforced)
	fmt.Fprintf(text, "unenforced: %d\n", unenforced)
	for i := 0; i < len(report.Problems) && i < maxReportProblems; i++ {
		fmt.Fprintf(text, "invalid: %s\n", report.Problems[i])
	}
}

// formatRuleClassCounts formats rule counts in canonical class order.
func formatRuleClassCounts(counts map[ruleregistry.Class]int) string {
	classes := []ruleregistry.Class{
		ruleregistry.ClassCIGate, ruleregistry.ClassHook, ruleregistry.ClassReviewGate,
		ruleregistry.ClassGuidance, ruleregistry.ClassStaged,
	}
	parts := make([]string, 0, len(classes))
	for i := 0; i < len(classes) && i < 8; i++ {
		parts = append(parts, fmt.Sprintf("%s=%d", classes[i], counts[classes[i]]))
	}
	return strings.Join(parts, ", ")
}

// formatRuleStatusCounts formats rule counts in canonical status order.
func formatRuleStatusCounts(counts map[ruleregistry.Status]int) string {
	statuses := []ruleregistry.Status{
		ruleregistry.StatusPresent, ruleregistry.StatusForgeObserved, ruleregistry.StatusForgePending,
		ruleregistry.StatusUnresolved, ruleregistry.StatusGuidance,
	}
	parts := make([]string, 0, len(statuses))
	for i := 0; i < len(statuses) && i < 8; i++ {
		parts = append(parts, fmt.Sprintf("%s=%d", statuses[i], counts[statuses[i]]))
	}
	return strings.Join(parts, ", ")
}

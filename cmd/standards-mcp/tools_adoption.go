package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/adoptclients"
	"github.com/cordanaLLM/praetor/internal/devcontainer"
	"github.com/cordanaLLM/praetor/internal/dogfood"
	"github.com/cordanaLLM/praetor/internal/mcp"
)

const (
	adoptBudget   = 2 * time.Minute
	dogfoodBudget = 3 * time.Minute
	harvestBudget = 2 * time.Minute
	// maxDogfoodScanTargets bounds the local repositories one dogfood call evaluates.
	maxDogfoodScanTargets = 10
)

// adoptCollaborators counts the collaborators with write access standards_adopt asks the forge
// about (adopt.AdoptOptions.Collaborators, #1075); TestMain clears it so no test reaches the forge.
var adoptCollaborators adopt.CollaboratorCounter = adopt.GitHubWriteCollaborators

// adoptArgs holds the parsed standards_adopt arguments.
type adoptArgs struct {
	path       string
	profile    string
	facets     []string
	dryRun     bool
	force      bool
	recordBase bool
	sourceRoot string
}

// parseAdoptArgs validates the adoption arguments; the target path is confined to the
// server root unless -allow-outside-root is set.
func (s *Server) parseAdoptArgs(args map[string]any) (adoptArgs, error) {
	var a adoptArgs
	var err error
	if a.path, err = s.resolvePath(args, "path", s.rootDir); err != nil {
		return a, err
	}
	if a.sourceRoot, err = s.resolveOptionalPath(args, "source_root"); err != nil {
		return a, err
	}
	if a.dryRun, err = argBool(args, "dry_run", false); err != nil {
		return a, err
	}
	if a.force, err = argBool(args, "force", false); err != nil {
		return a, err
	}
	if a.recordBase, err = argBool(args, "record_baseline", true); err != nil {
		return a, err
	}
	a.profile, a.facets, err = adoptSelection(args)
	return a, err
}

// adoptSelection keeps the CLI's comma-separated facet contract and default
// selection while bounding untrusted tool input before any adoption writes.
func adoptSelection(args map[string]any) (string, []string, error) {
	profile, err := argString(args, "profile")
	if err != nil {
		return "", nil, err
	}
	raw, err := argString(args, "facets")
	if err != nil {
		return "", nil, err
	}
	if len(profile) > 128 || len(raw) > 8192 || strings.Count(raw, ",") >= 64 {
		return "", nil, fmt.Errorf("adoption selection exceeds 128 profile bytes, 8192 facet bytes or 64 facet entries")
	}
	var facets []string
	for _, value := range strings.Split(raw, ",") {
		if value = strings.TrimSpace(value); value != "" {
			facets = append(facets, value)
		}
	}
	return profile, facets, nil
}

// createAdoptTool builds the standards_adopt tool for agents.
func (s *Server) createAdoptTool() (mcp.Tool, error) {
	schema := mcp.ToolInputSchema{
		Type: "object",
		Properties: map[string]mcp.PropertySchema{
			"profile": {Type: "string", Description: "Primary repository profile, such as planning-artifacts; omitted or empty uses shared auto-detection"},
			"facets":  {Type: "string", Description: "Comma-separated facets, as in CLI --facets; omitted or empty uses shared defaults (at most 64 entries)"},
			"path": {
				Type:        "string",
				Description: "Path to repository to adopt (default: server root; other repositories require -allow-outside-root)",
			},
			"dry_run": {
				Type:        "boolean",
				Description: "Simulate adoption without writing files (default: false)",
			},
			"force": {
				Type:        "boolean",
				Description: "Refresh, not reset. Rebuild .standards.lock + pinned catalog from source_root (required, dry_run included); rewrite drifted files audit compares byte for byte (documentation gate, branch ruleset while policy requires one, DevContainer, edited Makefile or .gitattributes managed block); merge managed values into editor JSON; regenerate AGENTS.md harness, repository additions kept; reset Paperclip platform naming another repository to this repository. Replaced or merged file: line delta + backup under .workingdir/adopt-backups when git ignores backup path. Other files audit never verifies: kept; delete one, rerun adopt to regenerate (default: false)",
			},
			"source_root": {Type: "string", Description: "Praetor Git checkout or source bundle; go.mod source: Git checkout required (bootstrap inventory = git ls-files); required for missing lock and with force; purpose: real pinned lock; confinement: server root"},
			"record_baseline": {
				Type:        "boolean",
				Description: "Record existing infractions into .standards-baseline.json when absent. Existing baseline: kept, rescanned, ratchet verdict reported, never rewritten; re-record = CLI only (praetorctl adopt --rerecord-baseline or praetorctl baseline --record). false skips scan (default: true)",
			},
		},
	}

	// Adoption installs git hooks and, with force, replaces drifted audit-locked files with a
	// backup (adopt.ForceContract): destructive, and re-runnable (idempotent) once applied.
	tool, err := mcp.NewMutatingTool("standards_adopt", "Adopt any codebase into Praetor governance in 1 step", schema, s.runAdoptTool, true, true)
	// Keep the destructive hint while disclosing the optional pinned workflow read.
	tool.Annotations.OpenWorldHint = true
	return tool, err
}

// runAdoptTool adopts a repository using the running server's engine build identity.
func (s *Server) runAdoptTool(ctx context.Context, args map[string]any) (*mcp.ToolResult, error) {
	a, err := s.parseAdoptArgs(args)
	if err != nil {
		return mcpErrorResult(err.Error(), mcpTextUntrusted), nil
	}

	adoptCtx, cancel := context.WithTimeout(ctx, adoptBudget)
	defer cancel()

	report, err := adopt.Adopt(adoptCtx, adopt.AdoptOptions{
		Path:                 a.path,
		Profile:              a.profile,
		Facets:               a.facets,
		LockSourceRoot:       a.sourceRoot,
		Engine:               s.opts.Build,
		DryRun:               a.dryRun,
		Force:                a.force,
		RecordBaseline:       a.recordBase,
		DecisionMCPReconcile: adoptclients.ReconcileAsDecided,
		Collaborators:        adoptCollaborators,
	})
	if err != nil {
		var details mcpTextBuilder
		if report != nil {
			details.Append(formatAdoptMCPResult(report, a.dryRun))
		}
		details.Template("block: adoption failed: %v", devcontainer.NameSource(err, "source_root"))
		return mcpComposedErrorResult(details.Text()), nil
	}

	if len(report.Errors) != 0 {
		return mcpComposedErrorResult(formatAdoptMCPResult(report, a.dryRun)), nil
	}
	return mcpComposedTextResult(formatAdoptMCPResult(report, a.dryRun)), nil
}

func formatAdoptMCPResult(r *adopt.AdoptReport, dryRun bool) mcpGovernedText {
	var sb mcpTextBuilder
	// adopt.AdoptReport.Outcome decides the mode: errors win over a dry run, so a failed
	// plan reads INCOMPLETE rather than SIMULATED (BUG-871).
	outcomeReport := *r
	outcomeReport.DryRun = r.DryRun || dryRun
	sb.Template("adoption: Praetor repository; mode: %s.\nstate: %s; archetype: %s.\nfacets: %s.\n",
		adoptModes[outcomeReport.Outcome()], r.State, r.Archetype, strings.Join(r.Facets, ", "))
	for _, note := range r.FacetNotes {
		// The adopt package's default-facet notes, the same lines the CLI prints under Facets.
		sb.Template("facet note: %s\n", note)
	}
	formatAdoptDebt(&sb, r, dryRun)
	formatAdoptFiles(&sb, r, dryRun)
	for _, preview := range r.Previews {
		// The adopt package's shared preview text, the same one the CLI prints for a dry run.
		sb.External(preview.Text(), mcpTextShared)
	}
	sb.Template("Governance Pillars:\n")
	for _, pillar := range outcomeReport.Pillars() {
		// The adopt package's shared pillar line, the same one the CLI prints.
		sb.External("  "+pillar.Line()+"\n", mcpTextShared)
	}
	for _, failure := range r.Errors {
		sb.Template("[ERROR] %s\n", failure)
	}
	for _, warning := range r.Warnings {
		sb.Template("[WARN] %s\n", warning)
	}
	return sb.Text()
}

// adoptFileLabels names the file sections of a standards_adopt result, for a run that wrote
// (appliedAdoptFileLabels) or a dry run that only plans (plannedAdoptFileLabels).
type adoptFileLabels struct {
	created, reconciled, replaced string
}

var (
	appliedAdoptFileLabels = adoptFileLabels{created: "Created Files", reconciled: "Reconciled Files", replaced: "Replaced Files"}
	plannedAdoptFileLabels = adoptFileLabels{created: "Planned Files", reconciled: "Planned Reconciliations", replaced: "Planned Replacements"}
)

// formatAdoptFiles lists the created, reconciled and replaced files, as the CLI's adopt report
// does. A replaced file, whose adopter bytes a --force run overwrote, carries its replace entry
// (line delta, backup location or the reason there is none) and is left out of the reconciled
// files, so a caller never mistakes it for a file that was only verified.
func formatAdoptFiles(sb *mcpTextBuilder, r *adopt.AdoptReport, dryRun bool) {
	labels := appliedAdoptFileLabels
	if dryRun {
		labels = plannedAdoptFileLabels
	}
	sb.Template("%s: %d\n", labels.created, len(r.CreatedFiles))
	for _, f := range r.CreatedFiles {
		sb.Template("  + %s\n", f)
	}
	reconciled := r.ReconciledNotReplaced()
	sb.Template("%s: %d\n", labels.reconciled, len(reconciled))
	for _, f := range reconciled {
		sb.Template("  ~ %s\n", f)
	}
	replaced := r.Replaced()
	if len(replaced) == 0 {
		return
	}
	sb.Template("%s: %d\n", labels.replaced, len(replaced))
	for _, entry := range replaced {
		sb.Template("  ! %s: %s\n", entry.Path, entry.Details)
	}
}

var adoptModes = map[adopt.AdoptOutcome]string{
	adopt.OutcomeIncomplete: "INCOMPLETE",
	adopt.OutcomeSimulated:  "SIMULATED (DRY RUN)",
	adopt.OutcomeApplied:    "APPLIED",
}

func formatAdoptDebt(sb *mcpTextBuilder, r *adopt.AdoptReport, dryRun bool) {
	switch r.BaselineStatus {
	case "scanned":
		if dryRun {
			sb.Template("Legacy Debt Scanned (dry-run; not written): %d infractions in .standards-baseline.json\n", r.LegacyDebtCount)
		} else {
			sb.Template("Legacy Debt Baselined: %d infractions in .standards-baseline.json\n", r.LegacyDebtCount)
		}
	case "existing":
		sb.Template("Existing Legacy Debt Baseline: %d infractions in .standards-baseline.json\n", r.LegacyDebtCount)
	case "skipped":
		sb.Template("Legacy Debt Scan: skipped (baseline recording disabled)\n")
	default:
		status := r.BaselineStatus
		if status == "" {
			status = "not_run"
		}
		sb.Template("Legacy Debt Baseline: %s; no usable result\n", status)
	}
	for _, line := range r.BaselineLines() {
		sb.External("  "+line+"\n", mcpTextShared)
	}
}

// parseDogfoodOptions validates the dogfood arguments. Remote benchmark clones are an
// explicit server-level opt-in; a client argument alone cannot trigger network egress.
func (s *Server) parseDogfoodOptions(args map[string]any) (dogfood.DogfoodOptions, error) {
	var opts dogfood.DogfoodOptions
	var err error
	if opts.HostRepoPath, err = s.resolvePath(args, "host_path", s.rootDir); err != nil {
		return opts, err
	}
	if opts.TargetReposDir, err = s.resolveOptionalPath(args, "targets_dir"); err != nil {
		return opts, err
	}
	if opts.BenchmarkPopular, err = argBool(args, "benchmark_popular", false); err != nil {
		return opts, err
	}
	if opts.BenchmarkPopular && !s.opts.AllowRemoteBenchmarks {
		return opts, ErrRemoteBenchmarksDisabled
	}
	opts.SkipWorkstationSkills = true
	opts.DryRun = true
	opts.MaxScanTargets = maxDogfoodScanTargets
	return opts, nil
}

// createDogfoodTool builds the standards_dogfood tool for agents.
func (s *Server) createDogfoodTool() (mcp.Tool, error) {
	schema := mcp.ToolInputSchema{
		Type: "object",
		Properties: map[string]mcp.PropertySchema{
			"host_path": {
				Type:        "string",
				Description: "Path to host repository (default: server root)",
			},
			"targets_dir": {
				Type:        "string",
				Description: "Optional local target-repository directory; confinement: server root unless -allow-outside-root",
			},
			"public_loop":  {Type: "boolean", Description: "Run retained public clone plan/apply/recheck loop (requires server remote opt-in)"},
			"public_repos": {Type: "string", Description: "Comma-separated curated HTTPS URLs, optionally #<commit SHA>"},
			"artifact_dir": {Type: "string", Description: "Required retained evidence directory for public_loop, confined to server root"},
			"source_root":  {Type: "string", Description: "Praetor bundle with validated lock and local archetypes (default: host_path)"},
			"max_attempts": {Type: "integer", Description: "Public loop apply/recheck bound: 2 or 3 (default: 2)"},
			"dry_run":      {Type: "boolean", Description: "Public loop plans only by default; false applies inside fresh disposable clones"},
			"benchmark_popular": {
				Type:        "boolean",
				Description: "Benchmark curated popular public OSS repositories; clones required; server flag: -allow-remote-benchmarks",
			},
		},
	}

	handler := func(ctx context.Context, args map[string]any) (*mcp.ToolResult, error) {
		public, err := argBool(args, "public_loop", false)
		if err != nil {
			return mcpErrorResult(err.Error(), mcpTextUntrusted), nil
		}
		if public {
			return s.runPublicDogfood(ctx, args), nil
		}
		if err := rejectPublicOnlyArgs(args); err != nil {
			return mcpErrorResult(err.Error(), mcpTextUntrusted), nil
		}
		opts, err := s.parseDogfoodOptions(args)
		if err != nil {
			return mcpErrorResult(err.Error(), mcpTextUntrusted), nil
		}

		dfCtx, cancel := context.WithTimeout(ctx, dogfoodBudget)
		defer cancel()

		rep, err := dogfood.RunDogfood(dfCtx, opts)
		if err != nil {
			return mcp.ErrorResult(fmt.Sprintf("Dogfood run failed: %v", err)), nil
		}

		if !rep.OverallPassed {
			return mcpComposedErrorResult(formatDogfoodMCPResult(rep)), nil
		}
		return mcpComposedTextResult(formatDogfoodMCPResult(rep)), nil
	}

	// Dogfooding spawns Git for explicitly enabled clones and retains public-loop
	// evidence. MCP dogfooding never audits unrelated workstation skill roots.
	return mcp.NewOpenWorldTool("standards_dogfood", "Execute self-governance verification and retained public adoption loops", schema, handler, false, false)
}

// writeLines appends report lines to a tool result, one per line. internal/hiss renders each
// complexity line once for every scan entry point; bound by count and digest.
func writeLines(sb *mcpTextBuilder, lines []string) {
	for _, line := range lines {
		sb.External(line+"\n", mcpTextShared)
	}
}

func formatDogfoodMCPResult(rep *dogfood.DogfoodReport) mcpGovernedText {
	var sb mcpTextBuilder
	sb.Template("dogfood: Praetor universal.\nhost: %s.\ncontext_sync: %t; invariants_audit: %t.\n",
		rep.HostRepoPath, rep.ContextSyncPassed, rep.SelfAuditPassed)
	writeLines(&sb, rep.SelfAuditComplexity.Lines())
	if len(rep.TargetResults) > 0 {
		sb.Template("Local Targets Evaluated: %d\n", len(rep.TargetResults))
		for _, tr := range rep.TargetResults {
			sb.Template("  - %s: Archetype: %s | Debt: %d | Actions: %d\n", tr.RepoName, tr.Archetype, tr.DebtCount, tr.Actions)
		}
	}
	if len(rep.RemoteResults) > 0 {
		sb.Template("Remote Benchmarks Evaluated: %d\n", len(rep.RemoteResults))
		for _, rr := range rep.RemoteResults {
			sb.Template("  - %s: Grade: %s | Archetype: %s | Debt: %d | HISS: %d\n", rr.RepoURL, rr.ReadinessGrade, rr.Archetype, rr.DebtCount, rr.HISSInfractions)
			writeLines(&sb, rr.Complexity.Lines())
		}
	}
	sb.Template("Overall Status: %t\n", rep.OverallPassed)
	return sb.Text()
}

// resolveDevDir returns the workstation directory to harvest: the dev_dir argument,
// or ~/dev when absent. Both are subject to root confinement, so the default only works
// with -allow-outside-root (or when the server root is the dev directory itself).
func (s *Server) resolveDevDir(args map[string]any) (string, error) {
	devDir, err := s.resolveOptionalPath(args, "dev_dir")
	if err != nil {
		return "", err
	}
	if devDir != "" {
		return devDir, nil
	}
	home, hErr := os.UserHomeDir()
	if hErr != nil {
		return "", fmt.Errorf("dev_dir is required: cannot resolve the home directory: %w", hErr)
	}
	return s.confinePath(filepath.Join(home, "dev"))
}

// createHarvestWorkstationTool builds the standards_harvest_workstation tool.
func (s *Server) createHarvestWorkstationTool() (mcp.Tool, error) {
	schema := mcp.ToolInputSchema{
		Type: "object",
		Properties: map[string]mcp.PropertySchema{
			"json": {Type: "boolean", Description: "Return private workstation repository observations as JSON (default false)"},
			"dev_dir": {
				Type:        "string",
				Description: "Developer repositories root path; default: ~/dev; -allow-outside-root required outside server root",
			},
		},
	}

	// The harvest walks repositories outside the governed tree and runs git in each:
	// open-world, but it never writes.
	return mcp.NewOpenWorldTool("standards_harvest_workstation", "Audit workstation repositories and fleet adoption state", schema, s.runHarvestWorkstation, true, true)
}

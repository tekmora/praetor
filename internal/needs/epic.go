package needs

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/gating"
	"github.com/cordanaLLM/praetor/internal/milestone"
	"github.com/cordanaLLM/praetor/internal/topology"
	"github.com/cordanaLLM/praetor/internal/util"
)

// totalEpicTasks is the fixed number of child tasks a pre-migration epic decomposes into.
const totalEpicTasks = 5

// fleetEpicFileName is the path, relative to a repository root, that fleet regeneration
// writes each pre-migration epic to.
var fleetEpicFileName = filepath.Join(".workingdir", "PRE_MIGRATION_EPIC.md")

var (
	// ErrNilEpic is returned when an epic operation is given no epic.
	ErrNilEpic = errors.New("needs: epic cannot be nil")
	// ErrNilForge is returned when an epic is published without a forge driver.
	ErrNilForge = errors.New("needs: forge driver cannot be nil")
	// errRepoNotPrepared marks a discovered directory that carries no repository
	// marker, so fleet regeneration reports it as a skip rather than a failure.
	errRepoNotPrepared = errors.New("needs: directory is not a prepared repository")
)

// PreMigrationEpic captures the parent epic and child task issues for repo modernization.
type PreMigrationEpic struct {
	RepoName          string            `json:"repo_name"`
	TargetFramework   string            `json:"target_framework"`
	ReadinessScore    float64           `json:"readiness_score"`
	CoverageBasis     string            `json:"coverage_basis,omitempty"`
	FrameworkVersion  string            `json:"framework_version"`
	Status            string            `json:"status"`
	Blockers          []string          `json:"blockers"`
	ParentEpic        forge.IssueSpec   `json:"parent_epic"`
	ChildIssues       []forge.IssueSpec `json:"child_issues"`
	ChecklistMarkdown string            `json:"checklist_markdown"`
	// OmittedTasks lists the task slots the repository gives nothing to do, each with its
	// reason. The checklist names them; they are never published as issues.
	OmittedTasks []OmittedEpicTask `json:"omitted_tasks,omitempty"`
	// OutputPath is the file fleet regeneration wrote, or - under FleetEpicOptions.DryRun
	// - would have written. It is empty for a single-repository generation.
	OutputPath string `json:"output_path,omitempty"`
	// Milestone is the title of the repository's active milestone
	// (milestone.ActiveMilestone), which the parent and every task carry; empty when the
	// repository has none.
	Milestone string `json:"milestone,omitempty"`
}

// OmittedEpicTask names one of the epic's task slots that plans no issue, and why: the
// scanned repository gives the task nothing to do, such as a substitution task when no
// target framework is configured.
type OmittedEpicTask struct {
	Task   int    `json:"task"`
	Title  string `json:"title"`
	Reason string `json:"reason"`
}

// GeneratePreMigrationEpic analyzes a repository and synthesizes a pre-migration epic.
//
// A selected checkout supplies the same evidence as a needs report. Module-only
// selections remain unresolved identity declarations; invalid selected paths fail.
// Local filesystem paths never reach public epic fields. registry supplies the analyzers
// and framework targets; nil selects DefaultRegistry.
func GeneratePreMigrationEpic(ctx context.Context, repoPath string, framework FrameworkSource, registry *AnalyzerRegistry) (*PreMigrationEpic, error) {
	analysis, err := analyzeMigration(ctx, repoPath, framework, registry)
	if err != nil {
		return nil, fmt.Errorf("analyze pre-migration epic: %w", err)
	}
	return epicFromAnalysis(ctx, repoPath, analysis)
}

// epicFromAnalysis plans the migration of an analysed repository and builds its epic.
func epicFromAnalysis(ctx context.Context, repoPath string, analysis *migrationAnalysis) (*PreMigrationEpic, error) {
	migrationPlan, err := planMigrationFromAnalysis(ctx, repoPath, analysis)
	if err != nil {
		return nil, fmt.Errorf("plan pre-migration epic: %w", err)
	}
	// The hygiene task restates the function-length limit the repository's audit enforces.
	// An unresolvable policy falls back to the HISS ceiling, which is never looser than that
	// audit; its notice is not part of the epic.
	complexity, _, err := config.ResolveRepositoryComplexity(ctx, repoPath)
	if err != nil {
		return nil, fmt.Errorf("resolve pre-migration epic complexity: %w", err)
	}
	routing, err := resolveRunnerRouting(ctx, repoPath)
	if err != nil {
		return nil, fmt.Errorf("resolve pre-migration epic runner routing: %w", err)
	}
	// A failed source listing is recorded, not returned: the epic says what it could not
	// inventory, as it does for runner routing that does not load.
	unanalyzed, inventoryErr := unanalyzedLanguages(ctx, repoPath, analysis.report)
	if inventoryErr != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("inventory pre-migration epic source languages: %w", ctx.Err())
	}
	facts := &epicFacts{
		languages:       detectedLanguageSteps(analysis.report),
		unanalyzed:      unanalyzed,
		inventoryFailed: inventoryErr != nil,
		maxFuncLOC:      complexity.MaxFuncLOC,
		rootGoModule:    util.FileExists(filepath.Join(repoPath, "go.mod")),
		kubernetes:      (&flavor.InfraK8sFlavor{}).Detect(repoPath),
		runnerRouting:   routing,
	}
	epic, err := buildEpicStructure(analysis.report, migrationPlan, facts)
	if err != nil {
		return nil, err
	}
	if err := assignActiveMilestone(ctx, repoPath, epic); err != nil {
		return nil, fmt.Errorf("resolve pre-migration epic milestone: %w", err)
	}
	return epic, nil
}

// assignActiveMilestone files the epic and every task under the repository's active
// milestone (milestone.ActiveMilestone) when it has one (#837). An unreadable milestone
// store is an error, never an epic without a milestone.
func assignActiveMilestone(ctx context.Context, repoPath string, epic *PreMigrationEpic) error {
	active, found, err := milestone.ActiveMilestone(ctx, repoPath)
	if err != nil || !found {
		return err
	}
	epic.Milestone = active.Title
	epic.ParentEpic.Milestone = active.Title
	for i := range epic.ChildIssues {
		epic.ChildIssues[i].Milestone = active.Title
	}
	return nil
}

// buildEpicStructure lays out the epic of a scanned row. The row's name is the scan's
// (nameRepository): a manifest's or the origin remote's, else the directory's, which the
// checklist then names as a fallback.
func buildEpicStructure(repoNeeds *RepoNeeds, plan *MigrationPlan, facts *epicFacts) (*PreMigrationEpic, error) {
	repoName := strings.TrimPrefix(repoNeeds.Repository, "github.com/")

	tasks := createChildTasks(repoName, plan, facts)
	children, omitted := splitEpicTasks(tasks)
	checklistMD := renderEpicChecklistMarkdown(repoName, repoNeeds, plan, facts, tasks)

	parentEpic := forge.IssueSpec{
		Title:  fmt.Sprintf("[EPIC] Pre-Migration Hardening & Framework Adoption: %s", repoName),
		Body:   checklistMD,
		State:  "open",
		Labels: []string{"epic", "governance", "adoption"},
	}

	return &PreMigrationEpic{
		RepoName:          repoName,
		TargetFramework:   plan.Framework,
		ReadinessScore:    repoNeeds.Readiness.Score,
		CoverageBasis:     repoNeeds.Readiness.Basis,
		FrameworkVersion:  plan.FrameworkVersion,
		Status:            plan.Status,
		Blockers:          append([]string(nil), plan.Blockers...),
		ParentEpic:        parentEpic,
		ChildIssues:       children,
		OmittedTasks:      omitted,
		ChecklistMarkdown: checklistMD,
	}, nil
}

// taskAnchor names a sibling task inside the generated markdown.
//
// It is deliberately not a "<repo>#<n>" reference: before the tasks exist, no issue
// number is known, and a forge auto-links "<owner>/<repo>#1" to whatever issue #1 already
// is in that repository - so a published epic would point its checklist at four unrelated
// old issues. PublishPreMigrationEpic substitutes the real issue numbers once the child
// issues have been created.
func taskAnchor(n int) string {
	return fmt.Sprintf("Task %d/%d", n, totalEpicTasks)
}

// epicFacts are the repository facts the epic's tasks are scoped by. Every task and every
// language-specific step derives from them, so the epic prescribes no work the scanned
// repository gives no reason for: no race detector for a Rust workspace, no in-cluster DNS
// without Kubernetes manifests, no substitution task without a target framework.
type epicFacts struct {
	// languages are the step sets of the detected languages (detectedLanguageSteps).
	languages []languageSteps
	// unanalyzed counts, per util.SourceLanguage name, the source files in languages no
	// needs analyzer detected (unanalyzedLanguages). Tasks 1 and 4 name them as unverified.
	unanalyzed map[string]int
	// inventoryFailed reports that the source listing failed, so source in a language no
	// analyzer detected may be missing from unanalyzed. The error names local paths, so it
	// never reaches the epic.
	inventoryFailed bool
	// maxFuncLOC is the function-length limit the repository's resolved policy imposes.
	maxFuncLOC int
	// rootGoModule reports a go.mod at the repository root, the only module the gate's
	// prefetch, security and race-test stages check.
	rootGoModule bool
	// kubernetes reports Kubernetes manifests at the repository root as the infra-k8s
	// flavor detects them: a Helm chart, a Kustomization or a helmfile.
	kubernetes bool
	// runnerRouting is what the repository declares about runner routing.
	runnerRouting runnerRouting
}

// runnerRouting is what the runner routing `praetorctl audit` resolves says about one
// repository (config.LoadCascadingRunnerConfigContext).
type runnerRouting struct {
	// declared reports routing that differs from the built-in defaults.
	declared bool
	// loadErr is why the routing configuration does not load; nil when it loads. Its text
	// names local paths, so it never reaches the epic.
	loadErr error
}

// resolveRunnerRouting reads the runner routing the repository declares in its fleet tier
// (.config/fleet.yaml) and repository tier. The organisation tier is keyed by the forge
// owner, which the scan does not resolve, so routing declared only there is not seen. A
// configuration that does not load is recorded rather than returned: the epic turns it into
// repair work, as an unresolved complexity policy falls back to the ceiling. Only a
// cancelled or expired context is an error.
func resolveRunnerRouting(ctx context.Context, repoPath string) (runnerRouting, error) {
	policy, err := config.LoadCascadingRunnerConfigContext(ctx, repoPath, "")
	switch {
	case err == nil:
		return runnerRouting{declared: !reflect.DeepEqual(*policy, config.DefaultRunnerPolicy())}, nil
	case ctx.Err() != nil:
		return runnerRouting{}, fmt.Errorf("load runner routing: %w", ctx.Err())
	case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		return runnerRouting{}, fmt.Errorf("load runner routing: %w", err)
	default:
		return runnerRouting{loadErr: err}, nil
	}
}

// languageSteps phrases the hygiene work of one language: how its 3D tests run and which
// error-handling defects its audit removes.
type languageSteps struct {
	// ids are the languages a needs analyzer reports for it (RepoNeeds.Language, .Languages).
	ids  []string
	name string
	// tests is how the language's tests run, with its race checker where one applies.
	tests string
	// audit lists the error-handling defects HISS-07 removes in the language.
	audit string
	// cycles reports that the language's toolchain accepts circular dependencies between
	// modules. The Go compiler rejects import cycles and Cargo rejects cycles between crates.
	cycles bool
	// gated reports that the gate's prefetch, security and race-test stages check the
	// language when its module sits at the repository root.
	gated bool
}

// epicLanguageSteps covers every language the needs analyzers recognise, in the order task
// bodies list them.
var epicLanguageSteps = []languageSteps{
	{ids: []string{"go"}, name: "Go", tests: "`go test -race ./...`", gated: true,
		audit: "unhandled panics, discarded errors and `os.Exit` or `log.Fatal` outside `main`"},
	{ids: []string{"rust"}, name: "Rust", tests: "`cargo test --workspace`",
		audit: "`.unwrap()`, `.expect()` and `panic!` on fallible paths"},
	{ids: []string{"python"}, name: "Python", tests: "the project's test runner, such as `python3 -m pytest`", cycles: true,
		audit: "bare `except:` clauses, swallowed exceptions and `sys.exit` outside entry points"},
	{ids: []string{"typescript", "svelte"}, name: "TypeScript", tests: "the package's `test` script", cycles: true,
		audit: "unhandled promise rejections, empty `catch` blocks and `process.exit` outside entry points"},
	// The native analyzer's own id is left out: it reports c, cpp and cuda for a meson or CMake
	// build and zig for a Zig build (NativeLanguages), which is not C/C++ by itself.
	{ids: []string{"c", "cpp", "cuda"}, name: "C/C++", cycles: true,
		tests: "the build system's test target, such as `ctest` or `meson test`, under ThreadSanitizer",
		audit: "unchecked return codes and `abort()` or `exit()` in library code"},
}

// genericLanguageSteps phrases the hygiene work of a repository none of whose languages
// epicLanguageSteps covers. It names no language and claims no toolchain.
var genericLanguageSteps = languageSteps{
	tests: "the repository's test runner",
	audit: "unhandled panics, unwrapped errors and raw fatal exits",
}

// detectedLanguageIDs returns every language id the scan's analyzers reported
// (RepoNeeds.Language and .Languages).
func detectedLanguageIDs(repoNeeds *RepoNeeds) map[string]bool {
	detected := map[string]bool{repoNeeds.Language: true}
	for _, language := range repoNeeds.Languages {
		detected[language] = true
	}
	return detected
}

// sourceLanguageAnalyzer maps a util.SourceLanguage name to the language id the needs
// analyzer reading its project reports, where the two differ: the Node analyzer reads the
// package.json of JavaScript and Vue source and reports typescript.
var sourceLanguageAnalyzer = map[string]string{"javascript": "typescript", "vue": "typescript"}

// unanalyzedLanguages counts, per util.SourceLanguage name, the source files of the
// repository at repoPath in languages no needs analyzer detected: the inventory the dedupe
// scan reads (dedupe.SourceLanguageCounts), less every language the scan's analyzers
// reported. Shell scripts beside a Python package are counted; the package's Python is not.
func unanalyzedLanguages(ctx context.Context, repoPath string, repoNeeds *RepoNeeds) (map[string]int, error) {
	counts, err := dedupe.SourceLanguageCounts(ctx, repoPath)
	if err != nil {
		return nil, fmt.Errorf("inventory the source languages of %s: %w", repoPath, err)
	}
	detected := detectedLanguageIDs(repoNeeds)
	for language := range counts {
		id := language
		if analyzed, ok := sourceLanguageAnalyzer[language]; ok {
			id = analyzed
		}
		if detected[id] {
			delete(counts, language)
		}
	}
	return counts, nil
}

// unverifiedLine names the unanalyzed languages of facts with their file counts, prefixed to
// action, or returns "" when there are none.
func unverifiedLine(facts *epicFacts, action string) string {
	if len(facts.unanalyzed) == 0 {
		return ""
	}
	return "Unverified, no `needs` analyzer detects them: " + dedupe.LanguageFileCounts(facts.unanalyzed) + ". " + action
}

// detectedLanguageSteps returns the steps of every language the scan detected, in
// epicLanguageSteps order, or genericLanguageSteps alone when it covers none of them.
func detectedLanguageSteps(repoNeeds *RepoNeeds) []languageSteps {
	detected := detectedLanguageIDs(repoNeeds)
	var steps []languageSteps
	for _, entry := range epicLanguageSteps {
		if slices.ContainsFunc(entry.ids, func(id string) bool { return detected[id] }) {
			steps = append(steps, entry)
		}
	}
	if len(steps) == 0 {
		return []languageSteps{genericLanguageSteps}
	}
	return steps
}

// languageNames names the step sets keep selects, in order; the generic set has no name.
func languageNames(steps []languageSteps, keep func(languageSteps) bool) string {
	var names []string
	for _, step := range steps {
		if step.name != "" && keep(step) {
			names = append(names, step.name)
		}
	}
	return strings.Join(names, ", ")
}

// languageLine prefixes a step with the language it is phrased for. A step of the generic
// set names no language and starts the sentence itself.
func languageLine(name, step string) string {
	if name != "" {
		return name + ": " + step
	}
	if step == "" {
		return ""
	}
	return strings.ToUpper(step[:1]) + step[1:]
}

// scopeBody renders a task body's scope list.
func scopeBody(lines []string) string {
	return "## Scope\n- " + strings.Join(lines, "\n- ")
}

// epicTask is one of the epic's task slots: the issue it plans, or why it plans none.
type epicTask struct {
	slot int
	spec forge.IssueSpec
	// omitted is why the repository gives this task nothing to do; empty for a planned task.
	omitted string
}

// createChildTasks lays the epic out as its five task slots, each scoped by facts. A task
// the repository gives nothing to do keeps its slot as omitted, with its reason, so the
// checklist still names all five and each planned task depends on the planned task before it.
func createChildTasks(repoName string, plan *MigrationPlan, facts *epicFacts) []epicTask {
	tasks := []epicTask{
		hygieneTask(facts),
		decouplingTask(facts),
		substitutionTask(plan),
		verificationTask(facts),
		activationTask(facts),
	}
	previous := 0
	for i := range tasks {
		slot := i + 1
		tasks[i].slot = slot
		tasks[i].spec.Title = fmt.Sprintf("[TASK %d/%d] %s: %s", slot, totalEpicTasks, tasks[i].spec.Title, repoName)
		tasks[i].spec.State = "open"
		if tasks[i].omitted != "" {
			continue
		}
		if previous > 0 {
			tasks[i].spec.DependsOn = []string{taskAnchor(previous)}
		}
		previous = slot
	}
	return tasks
}

// splitEpicTasks separates the issues the epic plans from the slots it omits.
func splitEpicTasks(tasks []epicTask) ([]forge.IssueSpec, []OmittedEpicTask) {
	children := make([]forge.IssueSpec, 0, len(tasks))
	var omitted []OmittedEpicTask
	for _, task := range tasks {
		if task.omitted != "" {
			omitted = append(omitted, OmittedEpicTask{Task: task.slot, Title: task.spec.Title, Reason: task.omitted})
			continue
		}
		children = append(children, task.spec)
	}
	return children, omitted
}

// hygieneTask is task 1: the function-length limit the repository's policy imposes, and the
// error-handling audit and 3D tests phrased for each detected language.
func hygieneTask(facts *epicFacts) epicTask {
	lines := []string{fmt.Sprintf("Enforce NASA JPL Rule 4: refactor all functions to <= %d LOC.", facts.maxFuncLOC)}
	for _, lang := range facts.languages {
		lines = append(lines,
			languageLine(lang.name, "eliminate "+lang.audit+"."),
			languageLine(lang.name, "add 3D unit tests (positive, negative, boundary) and run them with "+lang.tests+"."))
	}
	if line := unverifiedLine(facts, "Choose an error-handling audit and a 3D test runner for them."); line != "" {
		lines = append(lines, line)
	}
	return epicTask{spec: forge.IssueSpec{
		Title: "Invariant & Complexity Hygiene", Body: scopeBody(lines), Labels: []string{"task", "hiss", "hygiene"},
	}}
}

// decouplingTask is task 2. Hardcoded endpoints and secrets are work in any repository;
// in-cluster DNS names only where Kubernetes manifests are detected, and circular module
// dependencies only in languages whose toolchain accepts them.
func decouplingTask(facts *epicFacts) epicTask {
	lines := []string{"Replace hardcoded localhost URLs and host names with configuration."}
	if facts.kubernetes {
		lines = append(lines, "Replace in-cluster DNS names (`<service>.<namespace>.svc.cluster.local`) with configured endpoints, so the code runs outside the cluster.")
	}
	lines = append(lines, "Move secrets and tokens out of the source into environment variables or a secret store.")
	if names := languageNames(facts.languages, func(s languageSteps) bool { return s.cycles }); names != "" {
		lines = append(lines, "Break circular dependencies between modules ("+names+").")
	}
	return epicTask{spec: forge.IssueSpec{
		Title: "Decoupling & Config Externalization", Body: scopeBody(lines), Labels: []string{"task", "architecture", "decoupling"},
	}}
}

// substitutionTask is task 3, omitted when there is nothing to substitute: no target
// framework is configured, or the scan proposes no substitution against the one that is.
func substitutionTask(plan *MigrationPlan) epicTask {
	task := epicTask{spec: forge.IssueSpec{
		Title: "Framework Dependency Substitution", Labels: []string{"task", "dependencies", "migration"},
	}}
	switch {
	case plan.Framework == "":
		task.omitted = nothingToRewrite
	case len(plan.Replacements) == 0 && len(plan.DroppedRequires) == 0:
		task.omitted = fmt.Sprintf("no substitution is proposed against `%s`: substitutions are proposed only for Go modules its contract replaces", plan.Framework)
	default:
		task.spec.Body = scopeBody([]string{
			fmt.Sprintf("Review %d proposed import substitutions and %d dropped module requirements targeting `%s`.",
				len(plan.Replacements), len(plan.DroppedRequires), plan.Framework),
			"Resolve a verified module version and validate API compatibility before application.",
			"Executable migration admission remains unavailable.",
			"Reconcile .needs.yaml capability declarations.",
		})
	}
	return task
}

// verificationTask is task 4. The gate's prefetch, security and race-test stages check only
// a Go module at the repository root, so every other detected language is named as tested
// and audited outside the gate.
func verificationTask(facts *epicFacts) epicTask {
	lines := []string{
		"Run diff-aware CI verification via `praetorctl ci filter`.",
		"Run `" + gating.RepoRunCommand + "` in isolated worktree.",
		"Confirm all 6 gate stages (lockfiles and prefetch, HISS ratchet, security scans, flavor conformance, race tests, receipt) report passed or not_applicable; skipped is not a pass.",
	}
	ungated := languageNames(facts.languages, func(s languageSteps) bool { return !s.gated || !facts.rootGoModule })
	if ungated != "" {
		lines = append(lines, "The gate's prefetch, security and race-test stages check only a Go module at the repository root: run the task 1 tests and audits for "+ungated+" outside the gate.")
	}
	if line := unverifiedLine(facts, "The gate checks none of them: run their tests and audits outside the gate."); line != "" {
		lines = append(lines, line)
	}
	lines = append(lines, "Sign Ed25519 Exit-0 receipt and submit fast-forward PR.")
	return epicTask{spec: forge.IssueSpec{
		Title: "Gated Verification & Ed25519 Receipt", Body: scopeBody(lines), Labels: []string{"task", "verification", "gating"},
	}}
}

// activationTask is task 5. Runner routing is work only where the repository declares
// routing, or where its routing configuration does not load.
func activationTask(facts *epicFacts) epicTask {
	lines := []string{
		"Reconcile branch protection rulesets, labels and repository metadata on the forge with `praetorctl sync --remote`; without `--remote`, `praetorctl sync` leaves the forge untouched.",
		"Pin the receipt signing key: set `receipt.public_key` in .standards.yaml to the public key `praetorctl gate keygen` prints, so `praetorctl gate verify` rejects receipts any other key signed.",
		"Synthesize Paperclip agent harness (`praetorctl paperclip harness`).",
	}
	switch {
	case facts.runnerRouting.loadErr != nil:
		lines = append(lines, "Repair the runner routing configuration: it does not load, and `praetorctl audit` names the file and the error.")
	case facts.runnerRouting.declared:
		lines = append(lines, "Check the declared runner routing: `praetorctl audit` resolves every platform target through it and refuses a Darwin target routed to a self-hosted Linux runner.")
	}
	return epicTask{spec: forge.IssueSpec{
		Title: "Full Praetor Activation & Governance Lockdown", Body: scopeBody(lines), Labels: []string{"task", "activation", "governance"},
	}}
}

func renderEpicChecklistMarkdown(repoName string, repoNeeds *RepoNeeds, plan *MigrationPlan, facts *epicFacts, tasks []epicTask) string {
	var sb strings.Builder
	writef(&sb, "# Pre-Migration Epic: %s\n\n", repoName)
	if note := repositoryFallbackNote(repoNeeds); note != "" {
		writef(&sb, "- **Repository Name**: %s\n", note)
	}
	if plan.Framework == "" {
		sb.WriteString("- **Target Framework**: not configured\n")
		writef(&sb, "- **Mapping Availability**: %s\n", MappingAvailability(repoNeeds.Readiness))
	} else {
		writef(&sb, "- **Target Framework**: `%s`\n", plan.Framework)
		writef(&sb, "- **Mapping Availability**: `%s`\n", MappingAvailability(repoNeeds.Readiness))
	}
	if names := languageNames(facts.languages, func(languageSteps) bool { return true }); names != "" {
		writef(&sb, "- **Detected Languages**: %s\n", names)
	}
	writeUnanalyzedLanguages(&sb, facts)
	writeMigrationEvidence(&sb, plan)
	writef(&sb, "- **Third-Party Dependencies**: `%d` total (%s)\n\n",
		repoNeeds.Readiness.TotalThirdPartyDeps, FormatDependencyCounts(repoNeeds.Readiness))

	writeEpicTaskChecklist(&sb, tasks)

	sb.WriteString("\n## Execution Directives\n")
	sb.WriteString("1. All changes must pass the repository verification gate with zero warnings.\n")
	sb.WriteString("2. Direct commits to `main` are prohibited; changes must traverse `praetorctl gate run`.\n")
	// Target intent, not an observed fact: nothing here reads the repository's workflows,
	// so the directive never claims the filter already runs.
	sb.WriteString("3. Diff-aware CI (HISS-18): CI should call `praetorctl ci filter` so docs-only and state-only changes skip the heavy test and security gates. This epic does not inspect the repository's workflows and does not claim the filter already runs.\n")
	sb.WriteString("4. Ed25519 Exit-0 receipts mandatory on all pull requests.\n")
	return sb.String()
}

// writeUnanalyzedLanguages names the source languages no needs analyzer detected, with
// their file counts, or says the source listing failed. A repository whose source every
// analyzer covers gets no line.
func writeUnanalyzedLanguages(sb *strings.Builder, facts *epicFacts) {
	switch {
	case facts.inventoryFailed:
		sb.WriteString("- **Unanalyzed Languages**: not inventoried: the source listing failed, so tasks 1 and 4 may leave out source in a language no `needs` analyzer detects\n")
	case len(facts.unanalyzed) > 0:
		writef(sb, "- **Unanalyzed Languages**: %s; no `needs` analyzer detects them, so tasks 1 and 4 name them as unverified\n",
			dedupe.LanguageFileCounts(facts.unanalyzed))
	}
}

// writeEpicTaskChecklist lists every task slot in order: a planned task as an open item with
// its prerequisite, an omitted one with the reason it has nothing to do.
func writeEpicTaskChecklist(sb *strings.Builder, tasks []epicTask) {
	sb.WriteString("## Pre-Migration Tasks\n\n")
	for _, task := range tasks {
		if task.omitted != "" {
			writef(sb, "- **Task %d**: %s\n  - *Omitted*: %s.\n", task.slot, task.spec.Title, task.omitted)
			continue
		}
		writef(sb, "- [ ] **Task %d**: %s\n", task.slot, task.spec.Title)
		if len(task.spec.DependsOn) > 0 {
			writef(sb, "  - *Prerequisites*: Depends-On: %s\n", strings.Join(task.spec.DependsOn, ", "))
		}
	}
}

// PublishPreMigrationEpic publishes the pre-migration parent epic and decomposed tasks
// to the target forge, creating only the issues that do not exist yet. An epic with no
// target framework is refused before the forge is contacted (ErrFrameworkNotConfigured).
//
// Every issue carries a marker line in its body that names its place in the epic
// (withEpicIdentities), and publishing finds it by that marker, so publishing again
// creates no second epic, also after a title changed. An issue an earlier release
// published has no marker: it is found by its title and gets the line once. An existing
// issue keeps its title and text, and only missing issues are created. A partial earlier
// publish therefore resumes, and each child chains onto the real number of the task
// before it whether that task was just created or already existed. Everything is checked
// against the inventory before the first write; a marker on two issues and an ambiguous
// title fail the publish with nothing created.
//
// Once every child exists, the parent's body names each of them in a task-list line,
// "- [ ] #N", ticked when the child is already closed (linkEpicChildren), so the planning
// sync and the forge can tick the box when the child closes (#837). That edit is the only
// change publishing makes to an existing issue, and a parent that already names every
// child is not edited. The one other change repairs what an earlier publish wrote: when an
// issue of the epic was deleted and is created again, the generated lines that name its
// old number get the new one (epic_gone.go). forge.IssueUpdated is the result for an existing parent that gained
// child lines and for an issue that got its marker.
//
// Publishing does not otherwise synchronize existing issues. Their labels, dependency
// references and state, and the rest of their body, are never converged onto the
// regenerated epic, so a task the operator closed or relabelled stays that way, and an
// epic republished after its readiness changed keeps the text it was first published with.
func PublishPreMigrationEpic(ctx context.Context, f forge.Forge, epic *PreMigrationEpic) (*forge.IssueUpsertResult, []*forge.IssueUpsertResult, error) {
	if f == nil {
		return nil, nil, ErrNilForge
	}
	if epic == nil {
		return nil, nil, ErrNilEpic
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	if epic.TargetFramework == "" {
		return nil, nil, fmt.Errorf("refusing to publish the pre-migration epic of %s: %w", epic.RepoName, ErrFrameworkNotConfigured)
	}

	epic = withEpicIdentities(epic)
	planned := append([]forge.IssueSpec{epic.ParentEpic}, epic.ChildIssues...)
	batch, err := forge.PrepareIssueBatch(ctx, f, planned)
	if err != nil {
		return nil, nil, fmt.Errorf("prepare epic issues: %w", err)
	}
	parentRes, err := batch.Ensure(ctx, epic.ParentEpic)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to publish parent epic issue: %w", err)
	}

	childResults, stale, err := ensureEpicChildren(ctx, f, batch, epic, parentRes)
	if err != nil {
		return parentRes, childResults, errors.Join(err, stale)
	}
	if err := linkEpicChildren(ctx, f, batch, epic, parentRes, childResults); err != nil {
		return parentRes, childResults, errors.Join(stale, fmt.Errorf("the task list of parent epic #%d: %w", parentRes.Number, err))
	}
	return parentRes, childResults, stale
}

// plainEpicKey is a repository name that an issue marker can hold as it is, with room for the place of the issue beside it.
var plainEpicKey = regexp.MustCompile(`^[a-z0-9._/-]{1,80}$`)

// epicKey returns the name of a repository in the form an issue marker holds. A name that is too long or has other signs is cut to what fits,
// with a digest of the whole name behind it. Letter case makes no difference, as on a forge.
func epicKey(repository string) string {
	name := strings.ToLower(repository)
	if plainEpicKey.MatchString(name) {
		return name
	}
	plain := strings.Map(func(sign rune) rune {
		if plainEpicKey.MatchString(string(sign)) {
			return sign
		}
		return '-'
	}, name)
	return fmt.Sprintf("%.60s-%.6x", plain, sha256.Sum256([]byte(name)))
}

// withEpicIdentities returns a copy of epic whose issues name the repository and their place in the epic: the parent, or the slot of a task. A
// slot keeps its number when another one is omitted. One forge repository can hold the epics of several repositories.
func withEpicIdentities(epic *PreMigrationEpic) *PreMigrationEpic {
	named := *epic
	prefix := "pre-migration-epic/" + epicKey(epic.RepoName)
	named.ParentEpic.Identity = prefix + "/parent"
	named.ChildIssues = append([]forge.IssueSpec(nil), epic.ChildIssues...)
	for i, slot := range epicTaskSlots(epic, len(named.ChildIssues)) {
		named.ChildIssues[i].Identity = fmt.Sprintf("%s/task-%d", prefix, slot)
	}
	return &named
}

// epicTaskSlots returns the task slot of each of count children: they fill the slots the epic does not omit, in order.
func epicTaskSlots(epic *PreMigrationEpic, count int) []int {
	omitted := make(map[int]bool, len(epic.OmittedTasks))
	for _, task := range epic.OmittedTasks {
		omitted[task.Task] = true
	}
	slots := make([]int, 0, count)
	slot := 0
	for range count {
		slot++
		for omitted[slot] && slot <= totalEpicTasks {
			slot++
		}
		slots = append(slots, slot)
	}
	return slots
}

// ensureEpicChildren publishes the epic's tasks in order, each chained onto the real number
// of the task before it (chainChildTask). On an error it returns the tasks published so far
// with the error, so the caller reports a partial publish as one. The first error is the one for lines
// a person has to correct (errStaleReference): it holds back no task.
func ensureEpicChildren(ctx context.Context, f forge.Forge, batch *forge.IssueBatch, epic *PreMigrationEpic,
	parentRes *forge.IssueUpsertResult) ([]*forge.IssueUpsertResult, error, error) {
	previous := 0
	var stale error
	address := batch.Address()
	if address == "" {
		address = strings.TrimSuffix(parentRes.URL, strconv.Itoa(parentRes.Number))
	}
	childResults := make([]*forge.IssueUpsertResult, 0, len(epic.ChildIssues))
	for i := range epic.ChildIssues {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return childResults, stale, ctxErr
		}
		spec := chainChildTask(epic, parentRes, epic.ChildIssues[i], childResults)
		res, cErr := batch.Ensure(ctx, spec)
		if cErr != nil {
			return childResults, stale, fmt.Errorf("failed to publish child task %d: %w", i+1, cErr)
		}
		childResults = append(childResults, res)
		left, err := repairReferences(ctx, f, batch, spec, res, taskPlace{repo: epic.RepoName, address: address, parent: parentRes, previous: previous})
		if left != nil {
			stale = errors.Join(stale, fmt.Errorf("the references of child task %d (#%d): %w", i+1, res.Number, left))
		}
		if err != nil {
			return childResults, stale, fmt.Errorf("the references of child task %d (#%d): %w", i+1, res.Number, err)
		}
		previous = res.Number
	}
	return childResults, stale, nil
}

// legacyTaskLine is a task slot of the checklist an epic is first published with:
// "- [ ] **Task <n>**: <title>".
var legacyTaskLine = regexp.MustCompile(`^- \[([ xX])\] \*\*Task (\d+)\*\*:`)

// epicChildLink is one published child: the task slot it fills, its issue number and
// whether the forge reports it closed.
type epicChildLink struct {
	slot, number int
	closed       bool
}

// linkEpicChildren writes a task-list line naming each published child into the parent's
// body: a slot line of the checklist the parent was first published with becomes the line
// naming the slot's issue, and a child the body names nowhere is appended under a
// "## Child Issues" heading. A parent that already names every child is left untouched.
// An existing parent that gained child lines is reported as forge.IssueUpdated.
func linkEpicChildren(ctx context.Context, f forge.Forge, batch *forge.IssueBatch, epic *PreMigrationEpic,
	parent *forge.IssueUpsertResult, children []*forge.IssueUpsertResult) error {
	current, found, err := batch.Existing(epic.ParentEpic)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("parent epic %q is not resolved in the issue batch", epic.ParentEpic.Title)
	}
	links := epicChildLinks(epic, children)
	place := taskPlace{repo: epic.RepoName}
	seen, named := issueLookups{}, func(body string) []int { return place.foreignChildren(body, links) }
	stale, err := staleOrFatal(seen.add(ctx, f, batch, named(current.Body)))
	if err != nil {
		return errors.Join(goneLeft(named(current.Body), seen), err)
	}
	_, changed, left := place.linkedParent(current.Body, links, seen)
	if !changed {
		return errors.Join(stale, left)
	}
	// The children were published since the inventory was read, and a person may have edited the parent meanwhile.
	body, late, err := seen.present(ctx, f, batch, parent.Number, current.Body, named)
	if err != nil {
		return errors.Join(goneLeft(named(body), seen), err)
	}
	return errors.Join(late, unreadBody(body), writeLinkedParent(ctx, f, parent, body, place, links, seen))
}

// writeLinkedParent writes the lines of the children into body, the present one of the parent, and fails for a line of a gone issue that is
// left in it.
func writeLinkedParent(ctx context.Context, f forge.Forge, parent *forge.IssueUpsertResult, body string, place taskPlace, links []epicChildLink,
	gone map[int]bool) error {
	linked, changed, left := place.linkedParent(body, links, gone)
	if !changed {
		return left
	}
	if err := f.EditIssueBody(ctx, parent.Number, linked); err != nil {
		return errors.Join(goneLeft(place.foreignChildren(body, links), gone), err)
	}
	if parent.Outcome == forge.IssueUnchanged {
		parent.Outcome = forge.IssueUpdated
	}
	return left
}

// linkedParent returns the parent's body with the line of every child (withChildTaskLines), whether that changed it, and the error for a line of
// a gone issue that is left in it. A body it cannot read is unchanged, with the error for that.
func (p taskPlace) linkedParent(body string, links []epicChildLink, gone map[int]bool) (string, bool, error) {
	linked, changed, err := withChildTaskLines(body, links, gone)
	if err != nil {
		return body, false, err
	}
	return linked, changed, goneLeft(p.childNumbers(linked), gone)
}

// epicChildLinks pairs each published child with its task slot (epicTaskSlots).
func epicChildLinks(epic *PreMigrationEpic, children []*forge.IssueUpsertResult) []epicChildLink {
	links := make([]epicChildLink, 0, len(children))
	for i, slot := range epicTaskSlots(epic, len(children)) {
		links = append(links, epicChildLink{slot: slot, number: children[i].Number, closed: strings.EqualFold(children[i].State, "closed")})
	}
	return links
}

// endOfList stands between the lines of the tasks and a body below them. A comment at the beginning of a line ends the list, so an indented line
// of the body does not become a part of the last task, which would move the limits of its code blocks and could hide its marker.
const endOfList = "\n<!-- -->\n\n"

// withChildTaskLines returns body with a task-list line naming every child in links, and
// whether that changed it. A child the body already names in a task item keeps its line
// and its box as they are. The missing lines go below the body, or above it where a code
// block it leaves open would swallow them and every later publish would add them again.
// The line of an issue in gone goes to the next child without one.
func withChildTaskLines(body string, links []epicChildLink, gone map[int]bool) (string, bool, error) {
	named, err := namedChildren(body)
	if err != nil {
		return "", false, err
	}
	linked := replaceSlotLines(replaceGoneLines(body, links, named, gone), links, named)
	whole := linked
	if section := missingChildren(links, named); section != "" {
		if whole != "" && !strings.HasSuffix(whole, "\n") {
			whole += "\n"
		}
		whole += "\n" + section
		if read, err := namedChildren(whole); err == nil && missingChildren(links, read) != "" {
			whole = section + endOfList + linked
		}
	}
	if _, err := namedChildren(whole); err != nil {
		return "", false, err
	}
	return whole, whole != body, nil
}

// namedChildren returns the numbers of the issues of this repository that the task items of body name.
func namedChildren(body string) (map[int]bool, error) {
	items, complete := forge.ParseTaskItems(body)
	if !complete {
		return nil, fmt.Errorf("the parent body exceeds the task-list bounds (%d lines, %d children)",
			forge.MaxLinesLimit, forge.MaxDependenciesLimit)
	}
	named := make(map[int]bool, len(items))
	for _, item := range items {
		if item.Ref.Owner == "" && item.Ref.Repo == "" {
			named[item.Ref.Number] = true
		}
	}
	return named, nil
}

// replaceSlotLines replaces each slot line of the first-published checklist whose child
// the body does not name yet with the line naming that child, keeping its tick, and notes
// it in named. A line in a code block is text and stays.
func replaceSlotLines(body string, links []epicChildLink, named map[int]bool) string {
	bySlot := make(map[int]epicChildLink, len(links))
	for _, link := range links {
		bySlot[link.slot] = link
	}
	lines := bodyLines(strings.Split(body, "\n"))
	eachTaskReaderLine(lines, func(i int) {
		m := legacyTaskLine.FindStringSubmatch(lines[i])
		if m == nil {
			return
		}
		slot, err := strconv.Atoi(m[2])
		link, ok := bySlot[slot]
		if err != nil || !ok || named[link.number] {
			return
		}
		lines.set(i, childTaskLine(link, m[1] != " "))
		named[link.number] = true
	})
	return strings.Join(lines, "\n")
}

// eachTaskReaderLine calls visit for each line outside a code block as forge.ParseTaskItems reads one, within the bound of lines it takes.
func eachTaskReaderLine(lines []string, visit func(i int)) {
	var fence util.MarkdownFence
	for i := 0; i < len(lines) && i < forge.MaxLinesLimit; i++ {
		if !fence.Inside(strings.Trim(lines[i], " \t\r")) {
			visit(i)
		}
	}
}

// missingChildren returns a "## Child Issues" section for the children of links that named lacks, or "".
func missingChildren(links []epicChildLink, named map[int]bool) string {
	var missing []string
	for _, link := range links {
		if !named[link.number] {
			missing = append(missing, childTaskLine(link, false))
		}
	}
	if len(missing) == 0 {
		return ""
	}
	return "## Child Issues\n\n" + strings.Join(missing, "\n") + "\n"
}

// childTaskLine is the task-list line naming one child, ticked when the child is closed or
// its slot line already was.
func childTaskLine(link epicChildLink, ticked bool) string {
	box := " "
	if ticked || link.closed {
		box = "x"
	}
	return fmt.Sprintf("- [%s] #%d", box, link.number)
}

// chainChildTask renders one child task for publishing, chaining it onto the task
// published before it by its real issue number rather than the pre-publish anchor. The
// parent's URL is cited only when known: an epic that already existed is resolved from
// the issue inventory, which carries its number but no URL.
func chainChildTask(epic *PreMigrationEpic, parent *forge.IssueUpsertResult,
	spec forge.IssueSpec, published []*forge.IssueUpsertResult) forge.IssueSpec {
	if len(published) > 0 {
		prev := published[len(published)-1]
		spec.DependsOn = []string{fmt.Sprintf("%s#%d", epic.RepoName, prev.Number)} // read back by taskPlace.previousOf
	}

	body := spec.Body
	if len(spec.DependsOn) > 0 {
		body = fmt.Sprintf("%s\n\nDepends-On: %s", body, strings.Join(spec.DependsOn, ", "))
	}
	spec.Body = fmt.Sprintf("%s\n\n---\n%s\n", body, epicBacklink(parent))
	return spec
}

// epicBacklink is the last line of a task, which names the epic it is part of.
func epicBacklink(parent *forge.IssueUpsertResult) string {
	if parent.URL == "" {
		return fmt.Sprintf("*Part of Epic #%d*", parent.Number)
	}
	return fmt.Sprintf("*Part of Epic #%d (%s)*", parent.Number, parent.URL)
}

// WriteEpicMarkdown exports the pre-migration epic to the specified file path.
//
// The epic enumerates a repository's dependency inventory and readiness, so the
// directory and the file are created owner-only rather than world-readable. The file is
// written through a pinned handle on its own directory (util.WriteFileConfined), the only
// root an operator-named path has: a link planted at outputPath is refused instead of
// written through, and the replace is atomic (BUG-826).
func WriteEpicMarkdown(ctx context.Context, epic *PreMigrationEpic, outputPath string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if epic == nil {
		return ErrNilEpic
	}
	if strings.TrimSpace(outputPath) == "" {
		return fmt.Errorf("needs: epic output path must not be empty")
	}

	if err := util.MkdirSecure(filepath.Dir(outputPath), util.SecureDirPerm); err != nil {
		return fmt.Errorf("failed to create directory for %s: %w", outputPath, err)
	}
	if err := util.WriteFileAt(outputPath, []byte(renderEpicDocument(epic)), util.SecureFilePerm); err != nil {
		return fmt.Errorf("failed to write %s: %w", outputPath, err)
	}
	return nil
}

// renderEpicDocument renders the checklist plus the decomposed sub-issue definitions.
func renderEpicDocument(epic *PreMigrationEpic) string {
	var sb strings.Builder
	sb.WriteString(epic.ChecklistMarkdown)
	sb.WriteString("\n\n---\n\n## Decomposed Sub-Issue Definitions\n\n")
	for i, child := range epic.ChildIssues {
		fmt.Fprintf(&sb, "### Issue %d: %s\n\n", i+1, child.Title)
		fmt.Fprintf(&sb, "**Labels**: `%s`\n", strings.Join(child.Labels, ", "))
		if len(child.DependsOn) > 0 {
			fmt.Fprintf(&sb, "**Depends-On**: `%s`\n", strings.Join(child.DependsOn, ", "))
		}
		fmt.Fprintf(&sb, "\n%s\n\n", child.Body)
	}
	return sb.String()
}

// FleetEpicOptions configures RegenerateFleetEpics.
type FleetEpicOptions struct {
	// Framework selects the framework every epic scores against (SelectFrameworkSource).
	Framework FrameworkSource
	// Registry supplies the analyzers and framework targets; nil selects DefaultRegistry.
	Registry *AnalyzerRegistry
	// DryRun generates every epic and records the file it would write in
	// PreMigrationEpic.OutputPath without touching any repository. Fleet regeneration
	// writes into every discovered repository, so - like `needs migrate` - the caller
	// has to ask for the mutation explicitly.
	DryRun bool
}

// FleetEpicSkip names a discovered directory fleet regeneration generated no epic for,
// and why. A skip is not a failure, but it is reported: a checkout the operator expected
// to be covered must not vanish from the run without a trace.
type FleetEpicSkip struct {
	RepoDir string `json:"repo_dir"`
	Reason  string `json:"reason"`
}

// notPreparedReason is the skip reason for a directory without a repository marker.
const notPreparedReason = "no repository marker: not a Git checkout with HEAD metadata, and no .standards.yaml or .needs.yaml"

// noAnalyzerReason is the skip reason for an undeclared checkout in which no analyzer
// recognises a project, such as a documentation-only repository.
const noAnalyzerReason = "no language analyzer recognises a project in this checkout, and it declares no needs"

// duplicateReasonPrefix starts the skip reason for a collapsed linked worktree, or for a
// submodule checked out in one.
const duplicateReasonPrefix = "linked-worktree checkout of "

// selfTargetReason is the skip reason for the selected framework's own checkout, or for a
// checkout declaring the framework's module (SelfTargetMigrationError): a framework is not
// migrated onto itself.
const selfTargetReason = "the selected framework's own module: a framework is not migrated onto itself"

// RegenerateFleetEpics discovers all prepared repositories in fleetRoot and regenerates
// their pre-migration epics.
//
// Discovery is the fleet aggregation's (discoverFleet), and every epic scores its
// repository through scanRepository, so an epic's readiness equals the repository's
// `needs aggregate` row. Per-repository failures are collected and returned joined: a run
// in which nothing could be generated or written reports an error instead of an empty
// success. A repository that declares needs (.standards.yaml or .needs.yaml) but in which
// no analyzer recognises a project is such a failure. Returned as skips, each with its
// reason, are: discovered directories that are not prepared repositories, undeclared
// checkouts no analyzer recognises, the selected framework's own module, and linked
// worktrees (and the submodules checked out in them) collapsed onto their repository.
func RegenerateFleetEpics(ctx context.Context, fleetRoot string, opts FleetEpicOptions) ([]*PreMigrationEpic, []FleetEpicSkip, error) {
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}

	layout, err := discoverFleet(ctx, fleetRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("failed discovering fleet repos: %w", err)
	}

	run := &fleetEpicRun{opts: opts}
	for _, dup := range layout.duplicates {
		run.skips = append(run.skips, FleetEpicSkip{RepoDir: dup.Dir, Reason: duplicateReasonPrefix + dup.Of})
	}
	for i := 0; i < len(layout.repos); i++ {
		if ctxErr := ctx.Err(); ctxErr != nil {
			run.failures = append(run.failures, ctxErr)
			return run.epics, run.skips, errors.Join(run.failures...)
		}
		run.regenerate(ctx, layout.repos[i])
	}

	return run.epics, run.skips, errors.Join(run.failures...)
}

// fleetEpicRun accumulates the outcome of one fleet epic regeneration.
type fleetEpicRun struct {
	opts     FleetEpicOptions
	epics    []*PreMigrationEpic
	skips    []FleetEpicSkip
	failures []error
}

// regenerate records one repository's epic, skip or failure.
func (r *fleetEpicRun) regenerate(ctx context.Context, repo *fleetRepo) {
	epic, err := regenerateRepoEpic(ctx, repo, r.opts)
	switch {
	case err == nil:
		r.epics = append(r.epics, epic)
	case errors.Is(err, errRepoNotPrepared):
		r.skips = append(r.skips, FleetEpicSkip{RepoDir: repo.root, Reason: notPreparedReason})
	case errors.Is(err, ErrNoAnalyzer) && !repo.declared:
		r.skips = append(r.skips, FleetEpicSkip{RepoDir: repo.root, Reason: noAnalyzerReason})
	case errors.Is(err, ErrSelfTargetMigration):
		r.skips = append(r.skips, FleetEpicSkip{RepoDir: repo.root, Reason: selfTargetReason})
	default:
		r.failures = append(r.failures, err)
	}
}

// regenerateRepoEpic regenerates one repository's epic, writing it unless opts.DryRun.
func regenerateRepoEpic(ctx context.Context, repo *fleetRepo, opts FleetEpicOptions) (*PreMigrationEpic, error) {
	repoDir := repo.root
	if !repoIsPrepared(repoDir) {
		return nil, errRepoNotPrepared
	}

	analysis, err := analyzeMigrationWith(ctx, repoDir, opts.Framework, opts.Registry, func(framework *FrameworkIndex) (*RepoNeeds, error) {
		return scanRepositoryWithFramework(ctx, repo, framework, opts.Registry)
	})
	if err != nil {
		return nil, fmt.Errorf("generate epic for %s: %w", repoDir, err)
	}
	epic, err := epicFromAnalysis(ctx, repoDir, analysis)
	if err != nil {
		return nil, fmt.Errorf("generate epic for %s: %w", repoDir, err)
	}
	epic.OutputPath = filepath.Join(repoDir, fleetEpicFileName)

	if opts.DryRun {
		return epic, nil
	}
	if wErr := WriteEpicMarkdown(ctx, epic, epic.OutputPath); wErr != nil {
		return nil, fmt.Errorf("write epic for %s: %w", repoDir, wErr)
	}
	return epic, nil
}

// repoIsPrepared reports whether a discovered directory carries a repository marker.
//
// The git marker is decided by the shared checkout detection, so a linked worktree or an
// initialized submodule - whose .git is a gitlink file rather than a directory - counts as
// prepared, while a stray .git directory holding no HEAD does not. The .standards.yaml and
// .needs.yaml manifests remain the non-git fallback for a directory that is not a checkout.
//
// An empty repoDir is rejected before any marker is looked up: every marker path is built
// with filepath.Join, which turns "" into a relative path, so an empty argument would probe
// the process working directory and report whatever that happens to contain.
func repoIsPrepared(repoDir string) bool {
	if repoDir == "" {
		return false
	}
	return topology.HasValidGitRepo(repoDir) ||
		util.FileExists(filepath.Join(repoDir, ".standards.yaml")) ||
		util.FileExists(filepath.Join(repoDir, ".needs.yaml"))
}

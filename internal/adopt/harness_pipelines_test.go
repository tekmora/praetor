package adopt

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/agentcontext"
	"github.com/cordanaLLM/praetor/internal/hisscatalog"
)

// lefthookRowClaim is the HISS-17 cell of a harness that credits praetor's lefthook.yml.
const lefthookRowClaim = "`praetorctl state sync .` in lefthook post-commit"

// rowFor returns the harness table row of one invariant.
func rowFor(t *testing.T, harness, id string) string {
	t.Helper()
	for _, row := range invariantRows(harness) {
		if strings.HasPrefix(row, "| **"+id+"** ") {
			return row
		}
	}
	t.Fatalf("harness has no %s row", id)
	return ""
}

func renderPipelineHarness(t *testing.T, pipelines hisscatalog.Pipeline, targets []agentcontext.VendorTarget) string {
	t.Helper()
	facts := adoptedFacts("acme", "widget", "framework", truthPlan)
	facts.pipelines, facts.targets, facts.hooks = pipelines, targets, hooksNone
	if pipelines&hisscatalog.PipelineLefthook != 0 {
		facts.hooks = hooksLefthook
	}
	harness, err := buildAgentHarness(facts)
	if err != nil {
		t.Fatal(err)
	}
	return harness
}

// TestHarnessTableFollowsGeneratedPipelines: a row credits only the pipelines the run
// generates. Positive: lefthook alone keeps the hook stages. Negative: without praetor's
// lefthook.yml the hook-only rules read unknown and rule 5 claims no hooks. Boundary: with no
// pipeline no row credits one (each reads the audit scanner or unknown, #1412) and the legend
// says so.
func TestHarnessTableFollowsGeneratedPipelines(t *testing.T) {
	hooksOnly := renderPipelineHarness(t, hisscatalog.PipelineLefthook, agentcontext.AllVendorTargets())
	if row := rowFor(t, hooksOnly, "HISS-16"); !strings.Contains(row, "`praetorctl compile-context --verify` in lefthook pre-commit | drift blocks commit |") ||
		strings.Contains(row, "verify-all") {
		t.Errorf("preserved verify-all still credited: %s", row)
	}
	if !strings.Contains(hooksOnly, "(praetor `lefthook.yml`)") {
		t.Error("legend does not name lefthook.yml alone")
	}

	makeOnly := renderPipelineHarness(t, hisscatalog.PipelineVerifyAll, agentcontext.AllVendorTargets())
	for _, id := range []string{"HISS-10", "HISS-17"} {
		if row := rowFor(t, makeOnly, id); !strings.HasSuffix(row, "| unknown | advisory |") {
			t.Errorf("%s credited to a lefthook.yml praetor did not write: %s", id, row)
		}
	}
	if !strings.Contains(makeOnly, "Adoption installed no hooks here") || strings.Contains(makeOnly, "Hooks = local gate adoption installs") {
		t.Error("rule 5 claims hooks adoption did not install")
	}

	none := renderPipelineHarness(t, 0, agentcontext.AllVendorTargets())
	for _, row := range invariantRows(none) {
		if !uncredited(row) {
			t.Errorf("row credited without any generated pipeline: %s", row)
		}
	}
	if !strings.Contains(none, "(none: no generated `make verify-all`, no praetor `lefthook.yml`)") {
		t.Error("legend does not say adoption generated no pipeline")
	}
}

// TestHarnessRule3FollowsAgentClients: rule 3 names the files compile-context writes under
// agent_clients. Positive: a subset names its files only. Boundary: an empty selection names
// none and still points updates at AGENTS.md.
func TestHarnessRule3FollowsAgentClients(t *testing.T) {
	selected, err := agentcontext.VendorTargets([]string{"claude"})
	if err != nil {
		t.Fatal(err)
	}
	harness := renderPipelineHarness(t, hisscatalog.AllPipelines, selected)
	if !strings.Contains(harness, "Never edit `CLAUDE.md` manually.") || strings.Contains(harness, "`.codex/rules.md`") {
		t.Errorf("rule 3 ignores agent_clients:\n%s", harness)
	}
	empty := renderPipelineHarness(t, hisscatalog.AllPipelines, nil)
	if !strings.Contains(empty, "`agent_clients` selects no compiled vendor file. All agent instruction updates -> `AGENTS.md`") {
		t.Error("rule 3 for an empty selection")
	}
}

// lefthookBinary is how a fixture's PATH provides lefthook.
type lefthookBinary uint8

const (
	// lefthookFails is newTestRepo's stub: on PATH, every call exits 1.
	lefthookFails lefthookBinary = iota
	// lefthookRuns answers `version` and installs a pre-commit hook, as real lefthook does.
	lefthookRuns
	// lefthookMissing leaves lefthook off PATH.
	lefthookMissing
)

// lefthookStubMarker is the line lefthookRuns writes into the hook it installs.
const lefthookStubMarker = "# lefthook stub"

// useLefthook replaces newTestRepo's failing lefthook stub on PATH with the given binary.
func useLefthook(t *testing.T, binary lefthookBinary) {
	t.Helper()
	stubDir := t.TempDir()
	switch binary {
	case lefthookRuns:
		writeStub(t, stubDir, "lefthook", "case \"$1\" in\nversion) echo 2.1.14 ;;\n"+
			"install) d=$(git rev-parse --git-path hooks) && '"+stubMkdir(t)+"' -p \"$d\" && printf '#!/bin/sh\\n"+lefthookStubMarker+"\\n' > \"$d/pre-commit\" ;;\n"+
			"*) exit 1 ;;\nesac\n")
	case lefthookFails:
		writeStub(t, stubDir, "lefthook", "exit 1\n")
	}
	hermeticPath(t, stubDir)
}

// installedHook names the pre-commit hook adoption left: "lefthook", "fallback" or "none".
func installedHook(t *testing.T, repo string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repo, ".git", "hooks", preCommitHook))
	switch {
	case err != nil:
		return "none"
	case strings.Contains(string(data), lefthookStubMarker):
		return "lefthook"
	case strings.Contains(string(data), fallbackPreCommitMarker):
		return "fallback"
	}
	return "other"
}

// hookPredictionCase is one git-hooks fixture: the lefthook.yml present before adoption, the
// options, the lefthook binary on PATH, and what adoption must leave.
type hookPredictionCase struct {
	name, lefthook string
	force, skip    bool
	binary         lefthookBinary
	owned, claimed bool
	hook           string
}

// TestGeneratedPipelinesPredictGitHooks replays the harness's hook prediction against what the
// git-hooks step then does: the table credits praetor's hook jobs exactly when adoption leaves
// praetor's rendering in lefthook.yml and lefthook installs it. Positive: lefthook runs. Negative:
// lefthook fails or is missing, and the fallback hook runs instead. Boundary: skipped activation
// installs nothing, and a foreign or unparsable configuration is never credited, --force
// included (#502), while --force rewrites a CRLF checkout of the current rendering and credits it.
func TestGeneratedPipelinesPredictGitHooks(t *testing.T) {
	prior := string(readPriorLefthookFixtures(t)["root-go.lefthook.yml"])
	foreign := "pre-commit:\n  commands:\n    lint:\n      run: echo lint\n"
	superset := buildLefthookYAML() + "prepare-commit-msg:\n  commands:\n    conventional:\n      run: ./scripts/check-msg {1}\n"
	cases := []hookPredictionCase{
		{name: "absent", binary: lefthookRuns, owned: true, claimed: true, hook: "lefthook"},
		{name: "foreign kept", lefthook: foreign, binary: lefthookRuns, hook: "none"},
		{name: "foreign forced", lefthook: foreign, force: true, binary: lefthookRuns, hook: "none"},
		{name: "unparsable forced", lefthook: "pre-commit: [unterminated\n", force: true, binary: lefthookRuns, hook: "none"},
		{name: "current forced", lefthook: buildLefthookYAML(), force: true, binary: lefthookRuns, owned: true, claimed: true, hook: "lefthook"},
		{name: "crlf current forced", lefthook: crlfText(buildLefthookYAML()), force: true, binary: lefthookRuns, owned: true, claimed: true, hook: "lefthook"},
		{name: "superset forced", lefthook: superset, force: true, binary: lefthookRuns, hook: "none"},
		{name: "canonical forced", lefthook: canonicalRootLefthook, force: true, binary: lefthookRuns, hook: "none"},
		{name: "prior migrated", lefthook: prior, binary: lefthookRuns, owned: true, claimed: true, hook: "lefthook"},
		{name: "lefthook fails", binary: lefthookFails, owned: true, hook: "fallback"},
		{name: "lefthook missing", binary: lefthookMissing, owned: true, hook: "fallback"},
		{name: "activation skipped", skip: true, binary: lefthookRuns, owned: true, hook: "none"},
	}
	for index, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { replayHookPrediction(t, tc, index == 0) })
	}
}

// replayHookPrediction executes an adoption test case and verifies lefthook configuration ownership and harness claims.
func replayHookPrediction(t *testing.T, tc hookPredictionCase, whole bool) {
	t.Helper()
	repo := newTestRepo(t, "pipelines")
	useLefthook(t, tc.binary)
	if tc.lefthook != "" {
		mustWrite(t, filepath.Join(repo, lefthookFile), tc.lefthook)
	}
	opts := AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo, Force: tc.force, SkipHookActivation: tc.skip}
	// The first fixture runs a whole adoption; every other one runs the agent-harness and
	// git-hooks steps on the prepared session (#1381).
	if _, err := adoptOrStep(t, opts, whole, chainAdoptSteps(reconcileAgentHarness, reconcileGitHooks)); err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	harness := mustRead(t, filepath.Join(repo, agentsFile))
	owned := isCurrentLefthookConfig([]byte(mustRead(t, filepath.Join(repo, lefthookFile))), lefthookShape{languages: lefthookJobLanguages})
	claimed := strings.Contains(harness, lefthookRowClaim)
	if owned != tc.owned || claimed != tc.claimed {
		t.Fatalf("praetor rendering after adopt = %v, harness credits lefthook = %v; want %v, %v", owned, claimed, tc.owned, tc.claimed)
	}
	if hook := installedHook(t, repo); hook != tc.hook {
		t.Fatalf("installed pre-commit hook = %s, want %s", hook, tc.hook)
	}
	if inactive := strings.Contains(harness, "`lefthook` did not run at adoption"); inactive != (tc.owned && !tc.claimed) {
		t.Fatalf("rule 5 inactive-hook claim = %v for owned %v, claimed %v", inactive, tc.owned, tc.claimed)
	}
}

// TestAdoptHarnessDropsDeclinedAndPreservedPipelines: a declined makefile or git-hooks step,
// and a preserved custom verify-all, take their claims out of the adopted harness.
func TestAdoptHarnessDropsDeclinedAndPreservedPipelines(t *testing.T) {
	declined := newTestRepo(t, "declined-pipelines")
	mustWrite(t, filepath.Join(declined, manifestFile), "version: 1\nadoption:\n  decline:\n    - makefile\n    - git-hooks\n")
	if _, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: declined, Profile: "framework"}); err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	harness := mustRead(t, filepath.Join(declined, agentsFile))
	for _, row := range invariantRows(harness) {
		if !uncredited(row) {
			t.Errorf("declined pipelines still credited: %s", row)
		}
	}
	if !strings.Contains(harness, "`makefile` declined in `.standards.yaml`") || !strings.Contains(harness, "Adoption installed no hooks here") {
		t.Errorf("declined steps not stated:\n%s", harness)
	}

	preserved := newTestRepo(t, "preserved-pipeline")
	useLefthook(t, lefthookRuns)
	mustWrite(t, filepath.Join(preserved, "go.mod"), "module example.com/preserved\n\ngo 1.27\n")
	mustWrite(t, filepath.Join(preserved, makefileName), ".PHONY: verify-all\nverify-all:\n\tgo vet ./...\n")
	rep, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: preserved, Profile: "framework"})
	if err != nil || rep.Verification.Status != verificationPreserved {
		t.Fatalf("fixture precondition: custom verify-all must be preserved: %v %+v", err, rep.Verification)
	}
	if row := rowFor(t, mustRead(t, filepath.Join(preserved, agentsFile)), "HISS-16"); strings.Contains(row, "verify-all") ||
		!strings.Contains(row, "in lefthook pre-commit") {
		t.Errorf("preserved verify-all still credited: %s", row)
	}
}

// uncredited reports whether a harness row names no generated pipeline: it reads unknown or the
// engine's own audit scanner, and no hook stage or verify-all target (#1412).
func uncredited(row string) bool {
	for _, pipeline := range []string{" in lefthook", " in verify-all", "make verify-all`"} {
		if strings.Contains(row, pipeline) {
			return false
		}
	}
	return strings.HasSuffix(row, "| unknown | advisory |") || strings.Contains(row, "| `praetorctl audit` ")
}

// TestWorkingTreeVerifyAllRecipeOwnership checks repository-owned gates when makefile adoption
// is declined: another target's placeholder cannot hide verify-all, its own placeholder disables
// it, and a file without verify-all records no verification gate.
func TestWorkingTreeVerifyAllRecipeOwnership(t *testing.T) {
	cases := []struct {
		name, makefile string
		want           hisscatalog.Pipeline
	}{
		{
			name:     "placeholder under another target",
			makefile: "verify-all:\n\t@echo repository gate\n\ntest:\n" + unavailableVerificationRecipe,
			want:     hisscatalog.PipelineVerifyAll,
		},
		{
			name:     "placeholder inside verify-all",
			makefile: "verify-all:\n" + unavailableVerificationRecipe,
		},
		{
			name:     "unresolved sibling",
			makefile: "$(UNKNOWN) verify-all: ; @true\n",
		},
		{
			name:     "fixed binding",
			makefile: "NAME := verify-all\n$(NAME): ; @true\n",
			want:     hisscatalog.PipelineVerifyAll,
		},
		{
			name:     "no verify-all target",
			makefile: "test:\n" + unavailableVerificationRecipe,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &adoptSession{
				repoPath:     t.TempDir(),
				verification: &VerificationPlan{Status: verificationUnavailable},
				declined:     []string{"makefile", "git-hooks"},
			}
			mustWrite(t, filepath.Join(s.repoPath, makefileName), tc.makefile)
			pipelines, hooks, err := s.generatedPipelines(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if pipelines != 0 || hooks != hooksNone {
				t.Fatalf("declined steps generated pipelines %v, hooks %v", pipelines, hooks)
			}
			got, err := s.workingTreeGates(t.Context(), pipelines, hooks)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("repository-owned pipelines = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAmbiguousVerificationKeepsDeclaredCommands checks the plan and the predicted Makefile step.
func TestAmbiguousVerificationKeepsDeclaredCommands(t *testing.T) {
	const file = "$(UNKNOWN) verify-all: ; @true\n"
	plan := &VerificationPlan{Status: verificationDeclared, Test: [][]string{{"go", "test"}}}
	preserveCustomVerification(plan, []byte(file))
	if plan.Status != verificationDeclared || len(plan.Test) != 1 || strings.Join(plan.Test[0], " ") != "go test" {
		t.Errorf("ambiguous Makefile replaced the declared test: %+v", plan)
	}
	if !strings.Contains(plan.notice(), "unresolved") {
		t.Errorf("plan did not report unresolved ownership: %s", plan.notice())
	}
	if !mayDefineVerificationTarget(file) {
		t.Error("an ambiguous rule allowed an append")
	}
	s := &adoptSession{repoPath: t.TempDir(), verification: plan, declined: []string{"git-hooks"}}
	generated, _, err := s.generatedPipelines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if generated&hisscatalog.PipelineVerifyAll != 0 {
		t.Errorf("credited a pipeline that adoption cannot append: %v", generated)
	}
}

// TestActivateGitHooks_RetiredHookWarning: lefthook install moves a hook of another writer aside, and that hook runs no more. The
// report names it once; a copy that an earlier run left is not named again.
func TestActivateGitHooks_RetiredHookWarning(t *testing.T) {
	mv, err := exec.LookPath("mv")
	if err != nil {
		t.Skip("no mv on PATH")
	}
	repo := newTestRepo(t, "retired-hook")
	stubDir := t.TempDir()
	writeStub(t, stubDir, "lefthook", "case \"$1\" in\nversion) echo 2.1.14 ;;\n"+
		"install) d=$(git rev-parse --git-path hooks)\n[ ! -f \"$d/commit-msg\" ] || '"+mv+"' \"$d/commit-msg\" \"$d/commit-msg.old\"\n"+
		"printf '#!/bin/sh\\n"+lefthookStubMarker+"\\n' > \"$d/pre-commit\" ;;\n*) exit 1 ;;\nesac\n")
	hermeticPath(t, stubDir)
	hooks := filepath.Join(repo, ".git", "hooks")
	mustWrite(t, filepath.Join(hooks, "commit-msg"), "#!/bin/sh\n# writes a change id\n")
	mustWrite(t, filepath.Join(hooks, "pre-push.old"), "#!/bin/sh\n")
	for run, want := range []int{1, 0} {
		rep, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo})
		if err != nil {
			t.Fatalf("Adopt: %v", err)
		}
		if installedHook(t, repo) != "lefthook" {
			t.Fatalf("run %d: the stub did not install", run)
		}
		warnings := strings.Join(rep.Warnings, "\n")
		if got := strings.Count(warnings, "moved your own commit-msg hook to "); got != want || strings.Contains(warnings, "your own pre-push") {
			t.Errorf("run %d: %d warnings, want %d\n%s", run, got, want, warnings)
		}
	}
}

// TestActivateGitHooks_FailedInstallIsNamed: lefthook refuses to install when a hook it moved aside before has come back. The report says
// so with lefthook's own words, and names a hook that the failed run had moved already.
func TestActivateGitHooks_FailedInstallIsNamed(t *testing.T) {
	mv, err := exec.LookPath("mv")
	if err != nil {
		t.Skip("no mv on PATH")
	}
	repo := newTestRepo(t, "failed-install")
	stubDir := t.TempDir()
	writeStub(t, stubDir, "lefthook", "case \"$1\" in\nversion) echo 2.1.14 ;;\n"+
		"install) d=$(git rev-parse --git-path hooks)\n'"+mv+"' \"$d/pre-push\" \"$d/pre-push.old\"\n"+
		"echo \"can't rename commit-msg to commit-msg.old - file already exists\" >&2; exit 1 ;;\n*) exit 1 ;;\nesac\n")
	hermeticPath(t, stubDir)
	hooks := filepath.Join(repo, ".git", "hooks")
	for _, name := range []string{"commit-msg", "commit-msg.old", "pre-push"} {
		mustWrite(t, filepath.Join(hooks, name), "#!/bin/sh\n# of another tool\n")
	}
	rep, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo})
	if err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	if errs := strings.Join(rep.Errors, "\n"); !strings.Contains(errs, "git hooks: lefthook install failed, so not every hook of lefthook.yml runs: ") ||
		!strings.Contains(errs, "can't rename commit-msg to commit-msg.old - file already exists") {
		t.Errorf("the failed install is not named: %v", rep.Errors)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "\n"), "moved your own pre-push hook to ") {
		t.Errorf("the hook the failed install moved is not named: %v", rep.Warnings)
	}
	if said := preCommitDetails(rep); installedHook(t, repo) != "fallback" || !strings.Contains(said, "(lefthook install failed)") {
		t.Errorf("the fallback hook after a failed install: %q", said)
	}
}

// preCommitDetails joins what the report says about the installed pre-commit hook.
func preCommitDetails(rep *AdoptReport) string {
	said := make([]string, 0, 1)
	for _, detail := range rep.ActionDetails {
		if detail.Path == ".git/hooks/pre-commit" {
			said = append(said, detail.Details)
		}
	}
	return strings.Join(said, "\n")
}

// TestActivateGitHooks_PartialInstall: lefthook writes its pre-commit hook and then fails. That hook is lefthook's, not a foreign one,
// and lefthook is not missing.
func TestActivateGitHooks_PartialInstall(t *testing.T) {
	repo := newTestRepo(t, "partial-install")
	stubDir := t.TempDir()
	writeStub(t, stubDir, "lefthook", "case \"$1\" in\nversion) echo 2.1.14 ;;\n"+
		"install) d=$(git rev-parse --git-path hooks) && '"+stubMkdir(t)+"' -p \"$d\"\nprintf '#!/bin/sh\\n# LEFTHOOK\\ncall_lefthook run \"pre-commit\" \"$@\"\\n' > \"$d/pre-commit\"\n"+
		"echo 'cannot write commit-msg' >&2; exit 1 ;;\n*) exit 1 ;;\nesac\n")
	hermeticPath(t, stubDir)
	rep, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo})
	if err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	said := preCommitDetails(rep)
	if !strings.Contains(said, "lefthook wrote it") || strings.Contains(said, "not written by praetor") || strings.Contains(said, "not available") {
		t.Errorf("the hook lefthook wrote: %q", said)
	}
	if !strings.Contains(strings.Join(rep.Errors, "\n"), "cannot write commit-msg") {
		t.Errorf("the failed install is not named: %v", rep.Errors)
	}
}

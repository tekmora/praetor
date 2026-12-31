package forge

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
)

// The caller and called workflow of plurano/shared-ci pull request 5 (#1212).
const (
	licenceCaller = "on:\n  pull_request:\njobs:\n  licence:\n    name: Licence\n    permissions:\n      contents: read\n" +
		"    uses: ./.github/workflows/licence.yml\n"
	licenceCalled = "on:\n  workflow_call:\njobs:\n  lint:\n    name: REUSE lint\n    runs-on: ubuntu-latest\n" +
		"    steps:\n      - run: reuse lint\n"
)

// reusableContexts selects the required contexts of files as the ruleset does, with every
// file available to a call.
func reusableContexts(t *testing.T, files map[string]string) ([]string, error) {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	list := make([]workflowFile, 0, len(names))
	for _, name := range names {
		list = append(list, workflowFile{Name: name, Data: []byte(files[name])})
	}
	return selectContexts(list, newCalledWorkflows(list), "", contextOptions{})
}

// Positive: the check of the hosted REUSE gate is required once where a job of the repository's own
// reports it too. Boundary: another name two jobs share stays twice, which the ruleset refuses.
func TestSelectContexts_HostedReuseCheckOnce(t *testing.T) {
	job := func(name string) string {
		return "name: w\non: [pull_request]\njobs:\n  one:\n    name: " + name + "\n    runs-on: ubuntu-26.04\n" +
			"    steps:\n      - run: 'true'\n"
	}
	contexts, err := reusableContexts(t, map[string]string{
		"a.yml": job(HostedReuseCheck), "b.yml": job("build"), "c.yml": job(HostedReuseCheck), "d.yml": job("build"),
	})
	if err != nil || !slices.Equal(contexts, []string{HostedReuseCheck, "build", "build"}) {
		t.Errorf("contexts = %q, %v", contexts, err)
	}
}

// Positive (#1212): a job that calls a local reusable workflow requires "<caller> / <called
// job>", never the caller's own name; a caller without a name reports under its id; a called
// workflow that also runs on pull requests keeps its own context beside the composed one.
func TestReusableCallContexts_LocalCall(t *testing.T) {
	got, err := reusableContexts(t, map[string]string{"licence-check.yml": licenceCaller, "licence.yml": licenceCalled})
	if err != nil {
		t.Fatalf("contexts: %v", err)
	}
	if !slices.Equal(got, []string{"Licence / REUSE lint"}) {
		t.Fatalf("contexts = %q, want [Licence / REUSE lint]", got)
	}

	unnamed := strings.Replace(licenceCaller, "    name: Licence\n", "", 1)
	both := strings.Replace(licenceCalled, "on:\n  workflow_call:\n", "on:\n  workflow_call:\n  pull_request:\n", 1)
	got, err = reusableContexts(t, map[string]string{"licence-check.yml": unnamed, "licence.yml": both})
	if err != nil {
		t.Fatalf("contexts: %v", err)
	}
	if !slices.Equal(got, []string{"licence / REUSE lint", "REUSE lint"}) {
		t.Fatalf("contexts = %q, want [licence / REUSE lint, REUSE lint]", got)
	}
}

// Negative (#1212): a call to a workflow of another repository is refused, naming the job and
// the reference; so are a local call to a file that is not there, one into a subdirectory and
// one to a workflow without a workflow_call trigger. None renders the caller's own name.
func TestReusableCallContexts_RefusesWhatItCannotRead(t *testing.T) {
	remote := strings.Replace(licenceCaller, "./.github/workflows/licence.yml", "plurano/shared-ci/.github/workflows/licence.yml@v1", 1)
	cases := map[string]struct {
		files map[string]string
		want  string
	}{
		"remote": {
			map[string]string{"licence-check.yml": remote},
			`job "licence" calls the reusable workflow plurano/shared-ci/.github/workflows/licence.yml@v1 of another repository`,
		},
		"missing": {
			map[string]string{"licence-check.yml": licenceCaller},
			`job "licence" calls ./.github/workflows/licence.yml, which is no workflow in .github/workflows/`,
		},
		"not reusable": {
			map[string]string{
				"licence-check.yml": licenceCaller,
				"licence.yml":       strings.Replace(licenceCalled, "workflow_call", "push", 1),
			},
			"declares no workflow_call trigger",
		},
		"subdirectory": {map[string]string{
			"licence-check.yml": strings.Replace(licenceCaller, "licence.yml", "sub/licence.yml", 1),
			"licence.yml":       licenceCalled,
		}, "which is no workflow in"},
	}
	for name, tc := range cases {
		got, err := reusableContexts(t, tc.files)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: contexts %q, err %v; want an error containing %q", name, got, err, tc.want)
		}
	}
}

// Boundary (#1212): a matrix job in the called workflow reports one composed context per leg,
// and a matrix caller one per caller leg; a called job whose condition skips it on some runs is
// no required check, as in a workflow a trigger starts; a caller whose condition does so is not
// expanded at all.
func TestReusableCallContexts_MatrixAndConditions(t *testing.T) {
	called := "on:\n  workflow_call:\njobs:\n  test:\n    name: Test (${{ matrix.os }})\n    strategy:\n      matrix:\n" +
		"        os: [linux, windows]\n    runs-on: ubuntu-latest\n    steps:\n      - run: make test\n" +
		"  optional:\n    if: inputs.extra\n    runs-on: ubuntu-latest\n    steps:\n      - run: make extra\n"
	caller := "on:\n  pull_request:\njobs:\n  ci:\n    name: CI\n    uses: ./.github/workflows/test.yml\n"
	got, err := reusableContexts(t, map[string]string{"ci.yml": caller, "test.yml": called})
	if err != nil {
		t.Fatalf("contexts: %v", err)
	}
	if !slices.Equal(got, []string{"CI / Test (linux)", "CI / Test (windows)"}) {
		t.Fatalf("contexts = %q", got)
	}

	matrixCaller := "on:\n  pull_request:\njobs:\n  ci:\n    name: CI ${{ matrix.go }}\n    strategy:\n      matrix:\n" +
		"        go: ['1.26', '1.27']\n    uses: ./.github/workflows/test.yml\n"
	got, err = reusableContexts(t, map[string]string{"ci.yml": matrixCaller, "test.yml": called})
	if err != nil {
		t.Fatalf("contexts: %v", err)
	}
	want := []string{"CI 1.26 / Test (linux)", "CI 1.26 / Test (windows)", "CI 1.27 / Test (linux)", "CI 1.27 / Test (windows)"}
	if !slices.Equal(got, want) {
		t.Fatalf("contexts = %q, want %q", got, want)
	}

	skipped := strings.Replace(caller, "    name: CI\n", "    name: CI\n    if: inputs.extra\n", 1)
	got, err = reusableContexts(t, map[string]string{"ci.yml": skipped, "test.yml": called})
	if err != nil || len(got) != 0 {
		t.Fatalf("a conditional caller: contexts %q, err %v; want none", got, err)
	}
}

// nestedChain is a chain of levels workflows: w1 is started by pull_request, each wN calls
// w(N+1), and the last one runs a job of its own.
func nestedChain(levels int) map[string]string {
	files := map[string]string{}
	for level := 1; level <= levels; level++ {
		trigger := "on:\n  workflow_call:\n"
		if level == 1 {
			trigger = "on:\n  pull_request:\n"
		}
		job := fmt.Sprintf("    uses: ./.github/workflows/w%d.yml\n", level+1)
		if level == levels {
			job = "    runs-on: ubuntu-latest\n    steps:\n      - run: make check\n"
		}
		files[fmt.Sprintf("w%d.yml", level)] = trigger + fmt.Sprintf("jobs:\n  j%d:\n    name: L%d\n", level, level) + job
	}
	return files
}

// Boundary (#1212): nested calls are followed through every level GitHub runs, ten, each level
// joining its job's name; one level more is refused, naming the call.
func TestReusableCallContexts_NestingBound(t *testing.T) {
	got, err := reusableContexts(t, nestedChain(maxReusableLevels))
	if err != nil {
		t.Fatalf("ten levels: %v", err)
	}
	if want := "L1 / L2 / L3 / L4 / L5 / L6 / L7 / L8 / L9 / L10"; !slices.Equal(got, []string{want}) {
		t.Fatalf("ten levels: contexts %q, want [%s]", got, want)
	}
	_, err = reusableContexts(t, nestedChain(maxReusableLevels+1))
	want := `job "j10" calls ./.github/workflows/w11.yml at level 11, deeper than the 10 levels GitHub runs`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("eleven levels: err %v, want %q", err, want)
	}
}

// Boundary (#1212): selecting only the calling workflow still reads the one it calls, and a
// planned removal of the called workflow is read like the tree.
func TestRequiredStatusContextsOf_ReadsUnselectedCalledWorkflow(t *testing.T) {
	root := triggerRepository(t, map[string]string{"licence-check.yml": licenceCaller, "licence.yml": licenceCalled})
	got, err := RequiredStatusContextsOf(t.Context(), root, []string{".github/workflows/licence-check.yml"})
	if err != nil || !slices.Equal(got, []string{"Licence / REUSE lint"}) {
		t.Fatalf("selected caller: contexts %q, err %v", got, err)
	}
	got, err = RequiredStatusContextsPlanned(t.Context(), root, map[string][]byte{".github/workflows/licence.yml": nil})
	if err == nil || !strings.Contains(err.Error(), "which is no workflow in") {
		t.Fatalf("planned removal of the called workflow: contexts %q, err %v", got, err)
	}
}

// Issue #1334: resolve called job name expressions from input defaults and literal with values.
func TestReusableCallContexts_JobNameExpression(t *testing.T) {
	horistesCalled := "on:\n  workflow_call:\n    inputs:\n      root:\n        default: .\n" +
		"jobs:\n  lint:\n    name: ${{ inputs.root == '.' && 'REUSE lint' || format('REUSE lint ({0})', inputs.root) }}\n" +
		"    runs-on: ubuntu-latest\n    steps:\n      - run: reuse lint\n"

	// 1. horistes shape: caller without with uses default "." -> "Licence / REUSE lint"
	got, err := reusableContexts(t, map[string]string{
		"caller.yml":  licenceCaller,
		"licence.yml": horistesCalled,
	})
	if err != nil {
		t.Fatalf("horistes default: %v", err)
	}
	if !slices.Equal(got, []string{"Licence / REUSE lint"}) {
		t.Fatalf("contexts = %q, want [Licence / REUSE lint]", got)
	}

	// 2. caller with root: sub overlays default -> "Licence / REUSE lint (sub)"
	callerWithSub := "on:\n  pull_request:\njobs:\n  licence:\n    name: Licence\n" +
		"    uses: ./.github/workflows/licence.yml\n    with:\n      root: sub\n"
	got, err = reusableContexts(t, map[string]string{
		"caller.yml":  callerWithSub,
		"licence.yml": horistesCalled,
	})
	if err != nil {
		t.Fatalf("caller with sub: %v", err)
	}
	if !slices.Equal(got, []string{"Licence / REUSE lint (sub)"}) {
		t.Fatalf("contexts = %q, want [Licence / REUSE lint (sub)]", got)
	}

	// 3. github.ref in the name -> refusal naming the aggregate route
	calledWithRef := "on:\n  workflow_call:\njobs:\n  lint:\n" +
		"    name: ${{ github.ref == 'refs/heads/main' && 'REUSE lint' || 'other' }}\n" +
		"    runs-on: ubuntu-latest\n    steps:\n      - run: reuse lint\n"
	_, err = reusableContexts(t, map[string]string{
		"caller.yml":  licenceCaller,
		"licence.yml": calledWithRef,
	})
	wantAggregate := "report the result through an aggregate job with a literal name"
	if err == nil || !strings.Contains(err.Error(), wantAggregate) {
		t.Fatalf("github.ref err = %v, want containing %q", err, wantAggregate)
	}

	// 4. caller with value holding an expression -> refusal
	callerWithExpr := "on:\n  pull_request:\njobs:\n  licence:\n    name: Licence\n" +
		"    uses: ./.github/workflows/licence.yml\n    with:\n      root: ${{ inputs.root }}\n"
	_, err = reusableContexts(t, map[string]string{
		"caller.yml":  callerWithExpr,
		"licence.yml": horistesCalled,
	})
	if err == nil || !strings.Contains(err.Error(), wantAggregate) {
		t.Fatalf("caller with expr: err = %v, want containing %q", err, wantAggregate)
	}

	// 5. plain literal names unchanged
	got, err = reusableContexts(t, map[string]string{
		"caller.yml":  licenceCaller,
		"licence.yml": licenceCalled,
	})
	if err != nil {
		t.Fatalf("plain literal: %v", err)
	}
	if !slices.Equal(got, []string{"Licence / REUSE lint"}) {
		t.Fatalf("contexts = %q, want [Licence / REUSE lint]", got)
	}
}

// Positive: the pinned external licence caller contributes its status context,
// including a root input, to planned workflows and the rendered ruleset.
func TestReusableCallContexts_PinnedExternalWorkflow(t *testing.T) {
	callerContent := "on:\n  pull_request:\njobs:\n  licence:\n    name: Licence\n" +
		"    uses: " + PluranoHoristesLicenceAction + "@" + PluranoHoristesLicenceWorkflowSHA + "  # " + PluranoHoristesPinBranch + "\n"

	// Positive: RequiredStatusContextsPlanned / RenderRulesetForRepository for a temp repo holding the plurano caller -> "Licence / REUSE lint".
	root := t.TempDir()
	writeWorkflowFixture(t, root, "reuse.yml", callerContent)

	contexts, err := RequiredStatusContextsPlanned(t.Context(), root, nil)
	if err != nil {
		t.Fatalf("RequiredStatusContextsPlanned: %v", err)
	}
	if !slices.Equal(contexts, []string{"Licence / REUSE lint"}) {
		t.Fatalf("contexts = %v, want [Licence / REUSE lint]", contexts)
	}

	policy := config.DefaultPolicy().BranchProtection
	_, rulesetContexts, err := RenderRulesetForRepository(t.Context(), root, policy, nil)
	if err != nil {
		t.Fatalf("RenderRulesetForRepository: %v", err)
	}
	if !slices.Equal(rulesetContexts, []string{"Licence / REUSE lint"}) {
		t.Fatalf("rulesetContexts = %v, want [Licence / REUSE lint]", rulesetContexts)
	}

	// Positive: a caller with a root input -> "Licence / REUSE lint (<root>)".
	for _, sub := range []string{"src", "pkg/core"} {
		callerWithRoot := "on:\n  pull_request:\njobs:\n  licence:\n    name: Licence\n" +
			"    uses: " + PluranoHoristesLicenceAction + "@" + PluranoHoristesLicenceWorkflowSHA + "\n" +
			"    with:\n      root: " + sub + "\n"
		got, err := reusableContexts(t, map[string]string{"reuse.yml": callerWithRoot})
		if err != nil {
			t.Fatalf("caller with root %q: %v", sub, err)
		}
		want := []string{"Licence / REUSE lint (" + sub + ")"}
		if !slices.Equal(got, want) {
			t.Fatalf("caller with root %q = %v, want %v", sub, got, want)
		}
	}
}

// Negative: unknown external workflows and a different horistes SHA are refused.
func TestReusableCallContexts_PinnedExternalWorkflowRejectsOtherSources(t *testing.T) {
	// An unknown external reusable workflow keeps its existing refusal.
	unknownCaller := "on:\n  pull_request:\njobs:\n  licence:\n    name: Licence\n" +
		"    uses: other/repo/.github/workflows/check.yml@v1\n"
	_, err := reusableContexts(t, map[string]string{"reuse.yml": unknownCaller})
	wantUnknown := `calls the reusable workflow other/repo/.github/workflows/check.yml@v1 of another repository`
	if err == nil || !strings.Contains(err.Error(), wantUnknown) {
		t.Fatalf("unknown external workflow err = %v, want containing %q", err, wantUnknown)
	}

	// Negative: the horistes path at another SHA -> refused naming the pin.
	otherSHA := "1111222233334444555566667777888899990000"
	otherSHACaller := "on:\n  pull_request:\njobs:\n  licence:\n    name: Licence\n" +
		"    uses: " + PluranoHoristesLicenceAction + "@" + otherSHA + "\n"
	_, err = reusableContexts(t, map[string]string{"reuse.yml": otherSHACaller})
	if err == nil || !strings.Contains(err.Error(), "only a commit the engine lists can be checked offline, such as its pin "+PluranoHoristesLicenceWorkflowSHA+" (forge.PluranoHoristesLicenceWorkflowSHA)") {
		t.Fatalf("horistes at another SHA: err = %v, want offline pin instruction", err)
	}
}

// Boundary: a caller passing root "." explicitly keeps the default status name.
func TestReusableCallContexts_PinnedExternalWorkflowExplicitRoot(t *testing.T) {
	callerExplicitDot := "on:\n  pull_request:\njobs:\n  licence:\n    name: Licence\n" +
		"    uses: " + PluranoHoristesLicenceAction + "@" + PluranoHoristesLicenceWorkflowSHA + "\n" +
		"    with:\n      root: .\n"
	got, err := reusableContexts(t, map[string]string{"reuse.yml": callerExplicitDot})
	if err != nil || !slices.Equal(got, []string{"Licence / REUSE lint"}) {
		t.Fatalf("caller with root . = %v, err %v", got, err)
	}
}

// Positive: the pinned external specification carries the upstream job id and input defaults.
func TestPinnedHoristesLicenceSpec(t *testing.T) {
	called := newCalledWorkflows(nil)
	spec, err := called.spec(reusableCall{job: "licence", uses: PluranoHoristesLicenceAction + "@" + PluranoHoristesLicenceWorkflowSHA})
	if err != nil {
		t.Fatalf("pinned specification: %v", err)
	}
	if len(spec.Jobs) != 1 || spec.Jobs["reuse"].Name !=
		"${{ inputs.root == '.' && 'REUSE lint' || format('REUSE lint ({0})', inputs.root) }}" {
		t.Fatalf("pinned jobs = %+v, want only reuse with upstream name", spec.Jobs)
	}
	defaults := workflowCallDefaults(spec.workflowSpec)
	if len(defaults) != 2 || defaults["runner"].text != "ubuntu-26.04" || defaults["root"].text != "." {
		t.Fatalf("pinned input defaults = %+v", defaults)
	}
}

// Negative and boundary: malformed pins and a path without @ retain the other-repository refusal.
func TestPinnedHoristesLicenceSpec_RefusesInvalidPin(t *testing.T) {
	for _, ref := range []string{
		PluranoHoristesLicenceAction + "@" + strings.ToUpper(PluranoHoristesLicenceWorkflowSHA),
		PluranoHoristesLicenceAction + "@" + PluranoHoristesLicenceWorkflowSHA[:39],
		PluranoHoristesLicenceAction,
	} {
		t.Run(ref, func(t *testing.T) {
			caller := "on:\n  pull_request:\njobs:\n  licence:\n    name: Licence\n    uses: " + ref + "\n"
			_, err := reusableContexts(t, map[string]string{"reuse.yml": caller})
			want := "calls the reusable workflow " + ref + " of another repository"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("invalid pin: err = %v, want containing %q", err, want)
			}
		})
	}
}

// Positive: the pinned external secret scan caller contributes its status context.
func TestReusableCallContexts_PinnedExternalSecretScan(t *testing.T) {
	callerContent := "on:\n  pull_request:\njobs:\n  secrets:\n    name: Secrets\n" +
		"    uses: " + PluranoHoristesSecretScanAction + "@" + PluranoHoristesSecretScanWorkflowSHA + "  # " + PluranoHoristesPinBranch + "\n" +
		"    with:\n      runner: ubuntu-26.04\n"

	root := t.TempDir()
	writeWorkflowFixture(t, root, "secrets.yml", callerContent)

	contexts, err := RequiredStatusContextsPlanned(t.Context(), root, nil)
	if err != nil {
		t.Fatalf("RequiredStatusContextsPlanned: %v", err)
	}
	if !slices.Equal(contexts, []string{"Secrets / Secret scan"}) {
		t.Fatalf("contexts = %v, want [Secrets / Secret scan]", contexts)
	}

	policy := config.DefaultPolicy().BranchProtection
	_, rulesetContexts, err := RenderRulesetForRepository(t.Context(), root, policy, nil)
	if err != nil {
		t.Fatalf("RenderRulesetForRepository: %v", err)
	}
	if !slices.Equal(rulesetContexts, []string{"Secrets / Secret scan"}) {
		t.Fatalf("rulesetContexts = %v, want [Secrets / Secret scan]", rulesetContexts)
	}

	got, err := reusableContexts(t, map[string]string{"secrets.yml": callerContent})
	if err != nil {
		t.Fatalf("reusableContexts: %v", err)
	}
	if !slices.Equal(got, []string{"Secrets / Secret scan"}) {
		t.Fatalf("contexts = %v, want [Secrets / Secret scan]", got)
	}
}

// Negative: secret scan caller at another SHA or unpinned ref is refused.
func TestReusableCallContexts_PinnedExternalSecretScanRejectsOtherSources(t *testing.T) {
	// Negative: secret scan at another SHA -> refused naming the secret scan pin constant.
	otherSHA := "1111222233334444555566667777888899990000"
	otherSHACaller := "on:\n  pull_request:\njobs:\n  secrets:\n    name: Secrets\n" +
		"    uses: " + PluranoHoristesSecretScanAction + "@" + otherSHA + "\n"
	_, err := reusableContexts(t, map[string]string{"secrets.yml": otherSHACaller})
	if err == nil || !strings.Contains(err.Error(), "only a commit the engine lists can be checked offline, such as its pin "+PluranoHoristesSecretScanWorkflowSHA+" (forge.PluranoHoristesSecretScanWorkflowSHA)") {
		t.Fatalf("secret scan at another SHA: err = %v, want offline pin instruction", err)
	}

	// Negative: unpinned ref (@main) -> refused as workflow of another repository.
	unpinnedCaller := "on:\n  pull_request:\njobs:\n  secrets:\n    name: Secrets\n" +
		"    uses: " + PluranoHoristesSecretScanAction + "@main\n"
	_, err = reusableContexts(t, map[string]string{"secrets.yml": unpinnedCaller})
	wantUnknown := "calls the reusable workflow " + PluranoHoristesSecretScanAction + "@main of another repository"
	if err == nil || !strings.Contains(err.Error(), wantUnknown) {
		t.Fatalf("unpinned ref: err = %v, want containing %q", err, wantUnknown)
	}
}

// Positive: the pinned external secret scan specification carries upstream job id and input defaults.
func TestPinnedHoristesSecretScanSpec(t *testing.T) {
	called := newCalledWorkflows(nil)
	spec, err := called.spec(reusableCall{job: "secrets", uses: PluranoHoristesSecretScanAction + "@" + PluranoHoristesSecretScanWorkflowSHA})
	if err != nil {
		t.Fatalf("pinned specification: %v", err)
	}
	if len(spec.Jobs) != 1 || spec.Jobs["scan"].Name != "Secret scan" {
		t.Fatalf("pinned jobs = %+v, want only scan with name 'Secret scan'", spec.Jobs)
	}
	defaults := workflowCallDefaults(spec.workflowSpec)
	if len(defaults) != 1 || defaults["runner"].text != "ubuntu-26.04" {
		t.Fatalf("pinned input defaults = %+v, want runner: ubuntu-26.04", defaults)
	}
}

// Negative and boundary: malformed pins and a path without @ retain the other-repository refusal.
func TestPinnedHoristesSecretScanSpec_RefusesInvalidPin(t *testing.T) {
	for _, ref := range []string{
		PluranoHoristesSecretScanAction + "@" + strings.ToUpper(PluranoHoristesSecretScanWorkflowSHA),
		PluranoHoristesSecretScanAction + "@" + PluranoHoristesSecretScanWorkflowSHA[:39],
		PluranoHoristesSecretScanAction,
	} {
		t.Run(ref, func(t *testing.T) {
			caller := "on:\n  pull_request:\njobs:\n  secrets:\n    name: Secrets\n    uses: " + ref + "\n"
			_, err := reusableContexts(t, map[string]string{"secrets.yml": caller})
			want := "calls the reusable workflow " + ref + " of another repository"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("invalid pin: err = %v, want containing %q", err, want)
			}
		})
	}
}

// Positive: the pinned external release please caller contributes its status context.
func TestReusableCallContexts_PinnedExternalReleasePlease(t *testing.T) {
	callerContent := "on:\n  pull_request:\njobs:\n  release:\n    name: Release\n" +
		"    uses: " + PluranoHoristesReleasePleaseAction + "@" + PluranoHoristesReleasePleaseWorkflowSHA + "  # " + PluranoHoristesPinBranch + "\n" +
		"    with:\n      runner: ubuntu-26.04\n      app_client_id: release-app\n" +
		"    secrets:\n      app_private_key: ${{ secrets.APP_PRIVATE_KEY }}\n"

	root := t.TempDir()
	writeWorkflowFixture(t, root, "release.yml", callerContent)

	contexts, err := RequiredStatusContextsPlanned(t.Context(), root, nil)
	if err != nil {
		t.Fatalf("RequiredStatusContextsPlanned: %v", err)
	}
	if !slices.Equal(contexts, []string{"Release / Release please"}) {
		t.Fatalf("contexts = %v, want [Release / Release please]", contexts)
	}

	policy := config.DefaultPolicy().BranchProtection
	_, rulesetContexts, err := RenderRulesetForRepository(t.Context(), root, policy, nil)
	if err != nil {
		t.Fatalf("RenderRulesetForRepository: %v", err)
	}
	if !slices.Equal(rulesetContexts, []string{"Release / Release please"}) {
		t.Fatalf("rulesetContexts = %v, want [Release / Release please]", rulesetContexts)
	}

	got, err := reusableContexts(t, map[string]string{"release.yml": callerContent})
	if err != nil {
		t.Fatalf("reusableContexts: %v", err)
	}
	if !slices.Equal(got, []string{"Release / Release please"}) {
		t.Fatalf("contexts = %v, want [Release / Release please]", got)
	}
}

// Negative: release please caller at another SHA or unpinned ref is refused.
func TestReusableCallContexts_PinnedExternalReleasePleaseRejectsOtherSources(t *testing.T) {
	// Negative: release please at another SHA -> refused naming the release please pin constant.
	otherSHA := "1111222233334444555566667777888899990000"
	otherSHACaller := "on:\n  pull_request:\njobs:\n  release:\n    name: Release\n" +
		"    uses: " + PluranoHoristesReleasePleaseAction + "@" + otherSHA + "\n"
	_, err := reusableContexts(t, map[string]string{"release.yml": otherSHACaller})
	if err == nil || !strings.Contains(err.Error(), "only a commit the engine lists can be checked offline, such as its pin "+PluranoHoristesReleasePleaseWorkflowSHA+" (forge.PluranoHoristesReleasePleaseWorkflowSHA)") {
		t.Fatalf("release please at another SHA: err = %v, want offline pin instruction", err)
	}

	// Negative: unpinned ref (@main) -> refused as workflow of another repository.
	unpinnedCaller := "on:\n  pull_request:\njobs:\n  release:\n    name: Release\n" +
		"    uses: " + PluranoHoristesReleasePleaseAction + "@main\n"
	_, err = reusableContexts(t, map[string]string{"release.yml": unpinnedCaller})
	wantUnknown := "calls the reusable workflow " + PluranoHoristesReleasePleaseAction + "@main of another repository"
	if err == nil || !strings.Contains(err.Error(), wantUnknown) {
		t.Fatalf("unpinned ref: err = %v, want containing %q", err, wantUnknown)
	}
}

// Positive: the pinned external release please specification carries upstream job id and input defaults.
func TestPinnedHoristesReleasePleaseSpec(t *testing.T) {
	called := newCalledWorkflows(nil)
	spec, err := called.spec(reusableCall{job: "release", uses: PluranoHoristesReleasePleaseAction + "@" + PluranoHoristesReleasePleaseWorkflowSHA})
	if err != nil {
		t.Fatalf("pinned specification: %v", err)
	}
	if len(spec.Jobs) != 1 || spec.Jobs["release-please"].Name != "Release please" {
		t.Fatalf("pinned jobs = %+v, want only release-please with name 'Release please'", spec.Jobs)
	}
	defaults := workflowCallDefaults(spec.workflowSpec)
	if len(defaults) != 3 ||
		defaults["runner"].text != "ubuntu-26.04" ||
		defaults["config_file"].text != "release-please-config.json" ||
		defaults["manifest_file"].text != ".release-please-manifest.json" {
		t.Fatalf("pinned input defaults = %+v, want runner, config_file, manifest_file defaults", defaults)
	}
}

// Negative and boundary: malformed pins and a path without @ retain the other-repository refusal.
func TestPinnedHoristesReleasePleaseSpec_RefusesInvalidPin(t *testing.T) {
	for _, ref := range []string{
		PluranoHoristesReleasePleaseAction + "@" + strings.ToUpper(PluranoHoristesReleasePleaseWorkflowSHA),
		PluranoHoristesReleasePleaseAction + "@" + PluranoHoristesReleasePleaseWorkflowSHA[:39],
		PluranoHoristesReleasePleaseAction,
	} {
		t.Run(ref, func(t *testing.T) {
			caller := "on:\n  pull_request:\njobs:\n  release:\n    name: Release\n    uses: " + ref + "\n"
			_, err := reusableContexts(t, map[string]string{"release.yml": caller})
			want := "calls the reusable workflow " + ref + " of another repository"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("invalid pin: err = %v, want containing %q", err, want)
			}
		})
	}
}

// Positive: the pinned external hook copy caller contributes its status context.
func TestReusableCallContexts_PinnedExternalHookCopy(t *testing.T) {
	callerContent := "on:\n  pull_request:\njobs:\n  hooks:\n    name: Hooks\n" +
		"    uses: " + PluranoHoristesHookCopyAction + "@" + PluranoHoristesHookCopyWorkflowSHA + "  # " + PluranoHoristesPinBranch + "\n" +
		"    with:\n      runner: ubuntu-26.04\n      hooks_path: .config/hooks\n"

	root := t.TempDir()
	writeWorkflowFixture(t, root, "hooks.yml", callerContent)

	contexts, err := RequiredStatusContextsPlanned(t.Context(), root, nil)
	if err != nil {
		t.Fatalf("RequiredStatusContextsPlanned: %v", err)
	}
	if !slices.Equal(contexts, []string{"Hooks / Hook copy"}) {
		t.Fatalf("contexts = %v, want [Hooks / Hook copy]", contexts)
	}

	policy := config.DefaultPolicy().BranchProtection
	_, rulesetContexts, err := RenderRulesetForRepository(t.Context(), root, policy, nil)
	if err != nil {
		t.Fatalf("RenderRulesetForRepository: %v", err)
	}
	if !slices.Equal(rulesetContexts, []string{"Hooks / Hook copy"}) {
		t.Fatalf("rulesetContexts = %v, want [Hooks / Hook copy]", rulesetContexts)
	}

	got, err := reusableContexts(t, map[string]string{"hooks.yml": callerContent})
	if err != nil {
		t.Fatalf("reusableContexts: %v", err)
	}
	if !slices.Equal(got, []string{"Hooks / Hook copy"}) {
		t.Fatalf("contexts = %v, want [Hooks / Hook copy]", got)
	}
}

// TestReviewedHookCopyCommits: each listed commit of the shared file is accepted without a token, and one with a changed digit is not.
func TestReviewedHookCopyCommits(t *testing.T) {
	for _, commit := range []string{"87c374082a3d1b97c74d5d0d69ec4d8fdc91e0dd", "c9632c6f9a06ccd560ffe4e1637649bcf19221db", "c3ff977859f38a48bc564a4f86200407a339ce67"} {
		caller := "on:\n  pull_request:\njobs:\n  hooks:\n    name: Hooks\n    uses: " + PluranoHoristesHookCopyAction + "@"
		if got, err := reusableContexts(t, map[string]string{"hooks.yml": caller + commit + "\n"}); err != nil || !slices.Equal(got, []string{"Hooks / Hook copy"}) {
			t.Errorf("%s: %v, %v", commit, got, err)
		}
		last := "0"
		if strings.HasSuffix(commit, last) {
			last = "1"
		}
		if _, err := reusableContexts(t, map[string]string{"hooks.yml": caller + commit[:39] + last + "\n"}); err == nil {
			t.Errorf("%s with another last digit was accepted", commit)
		}
	}
}

// Negative: hook copy caller at another SHA or unpinned ref is refused.
func TestReusableCallContexts_PinnedExternalHookCopyRejectsOtherSources(t *testing.T) {
	// Negative: hook copy at another SHA -> refused naming the hook copy pin constant.
	otherSHA := "1111222233334444555566667777888899990000"
	otherSHACaller := "on:\n  pull_request:\njobs:\n  hooks:\n    name: Hooks\n" +
		"    uses: " + PluranoHoristesHookCopyAction + "@" + otherSHA + "\n"
	_, err := reusableContexts(t, map[string]string{"hooks.yml": otherSHACaller})
	if err == nil || !strings.Contains(err.Error(), "only a commit the engine lists can be checked offline, such as its pin "+PluranoHoristesHookCopyWorkflowSHA+" (forge.PluranoHoristesHookCopyWorkflowSHA)") {
		t.Fatalf("hook copy at another SHA: err = %v, want offline pin instruction", err)
	}

	// Negative: unpinned ref (@main) -> refused as workflow of another repository.
	unpinnedCaller := "on:\n  pull_request:\njobs:\n  hooks:\n    name: Hooks\n" +
		"    uses: " + PluranoHoristesHookCopyAction + "@main\n"
	_, err = reusableContexts(t, map[string]string{"hooks.yml": unpinnedCaller})
	wantUnknown := "calls the reusable workflow " + PluranoHoristesHookCopyAction + "@main of another repository"
	if err == nil || !strings.Contains(err.Error(), wantUnknown) {
		t.Fatalf("unpinned ref: err = %v, want containing %q", err, wantUnknown)
	}
}

// Positive: the pinned external hook copy specification carries upstream job id and input defaults.
func TestPinnedHoristesHookCopySpec(t *testing.T) {
	called := newCalledWorkflows(nil)
	spec, err := called.spec(reusableCall{job: "hooks", uses: PluranoHoristesHookCopyAction + "@" + PluranoHoristesHookCopyWorkflowSHA})
	if err != nil {
		t.Fatalf("pinned specification: %v", err)
	}
	if len(spec.Jobs) != 1 || spec.Jobs["check"].Name != "Hook copy" {
		t.Fatalf("pinned jobs = %+v, want only check with name 'Hook copy'", spec.Jobs)
	}
	defaults := workflowCallDefaults(spec.workflowSpec)
	if len(defaults) != 2 ||
		defaults["runner"].text != "ubuntu-26.04" ||
		defaults["hooks_path"].text != ".config/hooks" {
		t.Fatalf("pinned input defaults = %+v, want runner and hooks_path defaults", defaults)
	}
}

// Negative and boundary: malformed pins and a path without @ retain the other-repository refusal.
func TestPinnedHoristesHookCopySpec_RefusesInvalidPin(t *testing.T) {
	for _, ref := range []string{
		PluranoHoristesHookCopyAction + "@" + strings.ToUpper(PluranoHoristesHookCopyWorkflowSHA),
		PluranoHoristesHookCopyAction + "@" + PluranoHoristesHookCopyWorkflowSHA[:39],
		PluranoHoristesHookCopyAction,
	} {
		t.Run(ref, func(t *testing.T) {
			caller := "on:\n  pull_request:\njobs:\n  hooks:\n    name: Hooks\n    uses: " + ref + "\n"
			_, err := reusableContexts(t, map[string]string{"hooks.yml": caller})
			want := "calls the reusable workflow " + ref + " of another repository"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("invalid pin: err = %v, want containing %q", err, want)
			}
		})
	}
}

// Unit tests for the allow-listed expression evaluator (#1334).
func TestEvaluateCalledJobName(t *testing.T) {
	inputs := map[string]exprValue{
		"root": {text: "."},
		"flag": {isBool: true, bval: true, text: "true"},
		"zero": {text: "0", isNum: true},
		"held": {text: "{1}"},
	}

	cases := []struct {
		name string
		expr string
		want string
		fail bool
	}{
		{"comparison equal", "${{ inputs.root == '.' && 'yes' || 'no' }}", "yes", false},
		{"comparison not equal", "${{ inputs.root != '.' && 'yes' || 'no' }}", "no", false},
		{"format single arg", "${{ format('lint ({0})', inputs.root) }}", "lint (.)", false},
		{"format multi arg", "${{ format('{0}/{1}', inputs.root, 'sub') }}", "./sub", false},
		{"parentheses", "${{ (inputs.root == '.' || inputs.root == 'other') && 'matched' }}", "matched", false},
		{"escaped single quote", "${{ 'It''s fine' }}", "It's fine", false},
		{"unallowed identifier", "${{ github.ref }}", "", true},
		{"unallowed syntax", "${{ 123 + 456 }}", "", true},
		{"unclosed string", "${{ 'unclosed }}", "", true},
		{"number zero is false", "${{ inputs.zero && 'set' || 'unset' }}", "unset", false},
		{"format brace escape", "${{ format('{{{0}}}', inputs.root) }}", "{.}", false},
		{"format value holding a placeholder", "${{ format('{0}-{1}', inputs.held, 'x') }}", "{1}-x", false},
		{"format placeholder without argument", "${{ format('{1}', inputs.root) }}", "", true},
		{"format lone brace", "${{ format('a}b', inputs.root) }}", "", true},
		{"input without default or caller value", "${{ inputs.missing || 'fallback' }}", "", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := evaluateCalledJobName(tc.expr, inputs)
			if tc.fail && err == nil {
				t.Fatalf("evaluate(%q) = %q, want error", tc.expr, got)
			}
			if !tc.fail && (err != nil || got != tc.want) {
				t.Fatalf("evaluate(%q) = %q, err = %v; want %q", tc.expr, got, err, tc.want)
			}
		})
	}
}

// Positive: the pinned external workflow check caller contributes its status context.
func TestReusableCallContexts_PinnedExternalWorkflowCheck(t *testing.T) {
	callerContent := "on:\n  pull_request:\njobs:\n  workflows:\n    name: Workflows\n" +
		"    uses: " + PluranoHoristesWorkflowCheckAction + "@" + PluranoHoristesWorkflowCheckWorkflowSHA + "  # " + PluranoHoristesPinBranch + "\n" +
		"    with:\n      runner: ubuntu-26.04\n"

	root := t.TempDir()
	writeWorkflowFixture(t, root, "workflows.yml", callerContent)

	contexts, err := RequiredStatusContextsPlanned(t.Context(), root, nil)
	if err != nil {
		t.Fatalf("RequiredStatusContextsPlanned: %v", err)
	}
	if !slices.Equal(contexts, []string{"Workflows / Workflow check"}) {
		t.Fatalf("contexts = %v, want [Workflows / Workflow check]", contexts)
	}

	policy := config.DefaultPolicy().BranchProtection
	_, rulesetContexts, err := RenderRulesetForRepository(t.Context(), root, policy, nil)
	if err != nil {
		t.Fatalf("RenderRulesetForRepository: %v", err)
	}
	if !slices.Equal(rulesetContexts, []string{"Workflows / Workflow check"}) {
		t.Fatalf("rulesetContexts = %v, want [Workflows / Workflow check]", rulesetContexts)
	}

	got, err := reusableContexts(t, map[string]string{"workflows.yml": callerContent})
	if err != nil {
		t.Fatalf("reusableContexts: %v", err)
	}
	if !slices.Equal(got, []string{"Workflows / Workflow check"}) {
		t.Fatalf("contexts = %v, want [Workflows / Workflow check]", got)
	}
}

// Negative: workflow check caller at another SHA or unpinned ref is refused.
func TestReusableCallContexts_PinnedExternalWorkflowCheckRejectsOtherSources(t *testing.T) {
	// Negative: workflow check at another SHA -> refused naming the workflow check pin constant.
	otherSHA := "1111222233334444555566667777888899990000"
	otherSHACaller := "on:\n  pull_request:\njobs:\n  workflows:\n    name: Workflows\n" +
		"    uses: " + PluranoHoristesWorkflowCheckAction + "@" + otherSHA + "\n"
	_, err := reusableContexts(t, map[string]string{"workflows.yml": otherSHACaller})
	if err == nil || !strings.Contains(err.Error(), "only a commit the engine lists can be checked offline, such as its pin "+PluranoHoristesWorkflowCheckWorkflowSHA+" (forge.PluranoHoristesWorkflowCheckWorkflowSHA)") {
		t.Fatalf("workflow check at another SHA: err = %v, want offline pin instruction", err)
	}

	// Negative: unpinned ref (@main) -> refused as workflow of another repository.
	unpinnedCaller := "on:\n  pull_request:\njobs:\n  workflows:\n    name: Workflows\n" +
		"    uses: " + PluranoHoristesWorkflowCheckAction + "@main\n"
	_, err = reusableContexts(t, map[string]string{"workflows.yml": unpinnedCaller})
	wantUnknown := "calls the reusable workflow " + PluranoHoristesWorkflowCheckAction + "@main of another repository"
	if err == nil || !strings.Contains(err.Error(), wantUnknown) {
		t.Fatalf("unpinned ref: err = %v, want containing %q", err, wantUnknown)
	}
}

// Positive: the pinned external workflow check specification carries upstream job id and input defaults.
func TestPinnedHoristesWorkflowCheckSpec(t *testing.T) {
	called := newCalledWorkflows(nil)
	spec, err := called.spec(reusableCall{job: "workflows", uses: PluranoHoristesWorkflowCheckAction + "@" + PluranoHoristesWorkflowCheckWorkflowSHA})
	if err != nil {
		t.Fatalf("pinned specification: %v", err)
	}
	if len(spec.Jobs) != 1 || spec.Jobs["check"].Name != "Workflow check" {
		t.Fatalf("pinned jobs = %+v, want only check with name 'Workflow check'", spec.Jobs)
	}
	defaults := workflowCallDefaults(spec.workflowSpec)
	if len(defaults) != 1 || defaults["runner"].text != "ubuntu-26.04" {
		t.Fatalf("pinned input defaults = %+v, want runner: ubuntu-26.04", defaults)
	}
}

// Negative and boundary: malformed pins and a path without @ retain the other-repository refusal.
func TestPinnedHoristesWorkflowCheckSpec_RefusesInvalidPin(t *testing.T) {
	for _, ref := range []string{
		PluranoHoristesWorkflowCheckAction + "@" + strings.ToUpper(PluranoHoristesWorkflowCheckWorkflowSHA),
		PluranoHoristesWorkflowCheckAction + "@" + PluranoHoristesWorkflowCheckWorkflowSHA[:39],
		PluranoHoristesWorkflowCheckAction,
	} {
		t.Run(ref, func(t *testing.T) {
			caller := "on:\n  pull_request:\njobs:\n  workflows:\n    name: Workflows\n    uses: " + ref + "\n"
			_, err := reusableContexts(t, map[string]string{"workflows.yml": caller})
			want := "calls the reusable workflow " + ref + " of another repository"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("invalid pin: err = %v, want containing %q", err, want)
			}
		})
	}
}

// TestReusableRefusalRepairs distinguishes unknown repositories from supported workflows with invalid pins.
func TestReusableRefusalRepairs(t *testing.T) {
	for _, tc := range []struct{ name, ref, want string }{
		{"adopter", "acme/shared-ci/.github/workflows/test.yml@" + rawForgeSHA, "unknown workflow"},
		{"tag", PluranoHoristesLicenceAction + "@v1", "full commit SHA"},
		{"no jobs", "./.github/workflows/empty.yml", "no jobs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := newCalledWorkflows([]workflowFile{{Name: "empty.yml", Data: []byte("on: workflow_call\n")}})
			_, err := called.spec(reusableCall{job: "test", uses: tc.ref})
			if err == nil || !strings.Contains(err.Error(), tc.ref) || !strings.Contains(err.Error(), tc.want) ||
				strings.Contains(err.Error(), "use a known Horistes workflow") {
				t.Fatalf("want %q and a relevant repair for %q, got %v", tc.want, tc.ref, err)
			}
		})
	}
}

// TestEmbeddedWorkflowRefusesNestedCall prevents a mirror from resolving siblings in the checkout.
func TestEmbeddedWorkflowRefusesNestedCall(t *testing.T) {
	const action = "acme/fixture/.github/workflows/outer.yml"
	knownPinnedExternalWorkflows[action] = pinnedReusableWorkflow{
		sha:  rawForgeSHA,
		yaml: "on: workflow_call\njobs:\n  nested: {uses: ./.github/workflows/licence.yml}\n",
	}
	reviewedWorkflowCommits[action] = []string{rawForgeSHA}
	t.Cleanup(func() {
		delete(knownPinnedExternalWorkflows, action)
		delete(reviewedWorkflowCommits, action)
	})
	_, err := reusableContexts(t, map[string]string{
		"ci.yml":      "on: pull_request\njobs:\n  lint:\n    uses: " + action + "@" + rawForgeSHA + "\n",
		"licence.yml": licenceCalled,
	})
	if err == nil || !strings.Contains(err.Error(), action) || !strings.Contains(err.Error(), "licence.yml") {
		t.Fatalf("want named mirror and nested call, got %v", err)
	}
}

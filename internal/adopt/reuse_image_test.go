// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/ghworkflow"
	"github.com/cordanaLLM/praetor/internal/supplychain"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

// reuseDockerStub logs every docker call and answers it from the environment: the first
// PULL_FAILS pulls fail, the git question is answered with GIT_ANSWER and GIT_STATUS, or by the git of
// this host in the working directory when REAL_GIT is set, and the lint exits LINT_STATUS.
const reuseDockerStub = `echo "$*" >> "$DOCKER_LOG"
case "$1" in
pull) [ "$(grep -c '^pull ' "$DOCKER_LOG")" -gt "${PULL_FAILS:-0}" ] ;;
run)
  case "$*" in
  *"--entrypoint git"*)
    [ -z "${REAL_GIT:-}" ] || exec git rev-parse --is-inside-work-tree
    echo "${GIT_ANSWER-true}"
    exit "${GIT_STATUS:-0}" ;;
  *) exit "${LINT_STATUS:-0}" ;;
  esac ;;
esac
`

// runGateScript runs script as the hosted runner runs a bash step, in dir, with a stub docker and
// a stub sleep ahead of PATH, and returns its status, its output and the docker calls.
func runGateScript(t *testing.T, dir, script string, env ...string) (int, string, []string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil || runtime.GOOS == "windows" {
		t.Skipf("the step runs under bash on a Linux runner; this host has no POSIX bash (%v)", err)
	}
	stubs := t.TempDir()
	writeStub(t, stubs, "docker", reuseDockerStub)
	writeStub(t, stubs, "sleep", "exit 0\n")
	file := filepath.Join(stubs, "step.sh")
	mustWrite(t, file, script)
	log := filepath.Join(stubs, "docker.log")
	ctx, err := util.WithCommandEnvironment(t.Context(), append([]string{
		"PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH"), "DOCKER_LOG=" + log, "GITHUB_WORKSPACE=" + dir}, env...))
	if err != nil {
		t.Fatalf("environment of the step: %v", err)
	}
	result, err := util.RunCommandBytes(ctx, dir, bash, util.MaxCommandOutputBytes,
		"--noprofile", "--norc", "-eo", "pipefail", file)
	output := string(result.Stdout) + string(result.Stderr)
	status := 0
	if err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("run the step: %v\n%s", err, output)
		}
		status = exit.ExitCode()
	}
	calls := []string{}
	if fileExists(log) {
		calls = strings.Split(strings.TrimSuffix(mustRead(t, log), "\n"), "\n")
	}
	return status, output, calls
}

func countCalls(calls []string, prefix string) int {
	count := 0
	for _, call := range calls {
		if strings.HasPrefix(call, prefix) {
			count++
		}
	}
	return count
}

const stubImage = "REUSE_IMAGE=docker.io/fsfe/reuse@sha256:stub"

// Positive: the step pulls once, asks git, then lints the checkout mounted read-only, with no
// network, no capability, no socket and no variable.
func TestReuseGateScript_LintsTheCheckoutInASandbox(t *testing.T) {
	dir := t.TempDir()
	status, output, calls := runGateScript(t, dir, reuseGateScript, stubImage)
	if status != 0 || len(calls) != 3 {
		t.Fatalf("status %d, calls %q\n%s", status, calls, output)
	}
	lint := calls[2]
	uid, err := util.RunCommand(t.Context(), dir, "id", "-u")
	gid, errGroup := util.RunCommand(t.Context(), dir, "id", "-g")
	if err != nil || errGroup != nil {
		t.Fatalf("id: %v %v", err, errGroup)
	}
	want := "run --rm --pull never --network none --cap-drop all --security-opt no-new-privileges --user " +
		uid + ":" + gid + " --volume " + dir + ":/data:ro docker.io/fsfe/reuse@sha256:stub lint"
	if lint != want {
		t.Errorf("the lint call hands the container more or less than the checkout:\n%s\nwant:\n%s", lint, want)
	}
}

// Negative: a failing lint fails the step, and a checkout git refuses fails it before the lint,
// which would otherwise read ignored files without saying so.
func TestReuseGateScript_FailsOnTheLintAndOnARefusedCheckout(t *testing.T) {
	dir := t.TempDir()
	if status, _, calls := runGateScript(t, dir, reuseGateScript, stubImage, "LINT_STATUS=1"); status != 1 || len(calls) != 3 {
		t.Errorf("a failing lint: status %d, calls %q", status, calls)
	}
	status, _, calls := runGateScript(t, dir, reuseGateScript, stubImage, "GIT_STATUS=128")
	if status != 128 || len(calls) != 2 {
		t.Errorf("a checkout git refuses: status %d, calls %q", status, calls)
	}
}

// Planted: the step read the exit status alone, and git ends with 0 and answers false in a bare repository, so the lint ran over its files.
// Negative: that answer, an empty one and two lines stop the step before the lint and name the answer. Positive: a work tree of the same git is
// linted.
func TestReuseGateScript_NeedsAWorkTree(t *testing.T) {
	bare, tree := t.TempDir(), t.TempDir()
	fixtureGit(t, bare, "init", "-q", "--bare")
	fixtureGit(t, tree, "init", "-q")
	for name, tc := range map[string]struct {
		dir, env, said string
		status, calls  int
	}{
		"a work tree":       {tree, "REAL_GIT=1", "", 0, 3},
		"a bare repository": {bare, "REAL_GIT=1", "git answered 'false' for the checkout", 1, 2},
		"no repository":     {t.TempDir(), "REAL_GIT=1", "", 128, 2},
		"no answer":         {tree, "GIT_ANSWER=", "git answered '' for the checkout", 1, 2},
		"more than true":    {tree, "GIT_ANSWER=true false", "git answered 'true false' for the checkout", 1, 2},
	} {
		status, output, calls := runGateScript(t, tc.dir, reuseGateScript, stubImage, tc.env)
		if status != tc.status || len(calls) != tc.calls || !strings.Contains(output, tc.said) {
			t.Errorf("%s: status %d, calls %q\n%s", name, status, calls, output)
		}
	}
}

// Negative: a registry that never answers fails the step after three pulls with a line saying the
// check did not run, and nothing is run. Boundary: a third pull that answers still lints.
func TestReuseGateScript_PullFailureIsRed(t *testing.T) {
	dir := t.TempDir()
	status, output, calls := runGateScript(t, dir, reuseGateScript, stubImage, "PULL_FAILS=3")
	if status != 1 || countCalls(calls, "pull ") != 3 || countCalls(calls, "run ") != 0 {
		t.Fatalf("status %d, calls %q\n%s", status, calls, output)
	}
	want := "::error title=REUSE image not pulled::docker pull failed 3 times for docker.io/fsfe/reuse@sha256:stub, " +
		"so the licence check did not run."
	if !strings.Contains(output, want) {
		t.Errorf("output lacks %q:\n%s", want, output)
	}
	status, output, calls = runGateScript(t, dir, reuseGateScript, stubImage, "PULL_FAILS=2")
	if status != 0 || countCalls(calls, "pull ") != 3 || countCalls(calls, "run ") != 2 {
		t.Errorf("third pull answers: status %d, calls %q\n%s", status, calls, output)
	}
}

// reuseLintStepOf returns the step named name of the job id in workflow.
func reuseLintStepOf(t *testing.T, workflow, id, name string) ghworkflow.Step {
	t.Helper()
	var spec ghworkflow.Spec
	if err := yaml.Unmarshal([]byte(workflow), &spec); err != nil {
		t.Fatalf("decode the workflow: %v", err)
	}
	for _, step := range spec.Jobs[id].Steps {
		if step.Name == name {
			return step
		}
	}
	t.Fatalf("job %s has no step %q", id, name)
	return ghworkflow.Step{}
}

// Positive: the hosted gate runs reuseGateScript over the one image the engine pins, by digest.
func TestReuseWorkflow_RunsThePinnedImageByDigest(t *testing.T) {
	rendering := mustReuseWorkflow(t, forge.FallbackDefaultBranch)
	step := reuseLintStepOf(t, rendering, "reuse", "reuse lint")
	if step.Run != reuseGateScript || step.Shell != "bash" || step.Uses != "" {
		t.Errorf("lint step: shell %q, uses %q, run:\n%s", step.Shell, step.Uses, step.Run)
	}
	env := map[string]string{}
	if err := step.Env.Decode(&env); err != nil || len(env) != 1 || env["REUSE_IMAGE"] != supplychain.ReuseImageRef() {
		t.Errorf("lint step env = %v (%v), want %s", env, err, supplychain.ReuseImageRef())
	}
}

// Positive: the rendering names the release once. Negative: it installs nothing. Boundary: the
// image line stays within yamllint's defaults by its own disable comment, every other by length.
func TestReuseWorkflow_NamesOneReleaseAndInstallsNothing(t *testing.T) {
	rendering := mustReuseWorkflow(t, forge.FallbackDefaultBranch)
	if got := strings.Count(rendering, supplychain.ReuseImageVersion); got != 1 {
		t.Errorf("the rendering names release %s %d times, want once", supplychain.ReuseImageVersion, got)
	}
	for _, installed := range []string{"pip install", "python3 -m venv", reuseRequirementsFile} {
		if strings.Contains(rendering, installed) {
			t.Errorf("the rendering still carries %q", installed)
		}
	}
	lines := strings.Split(rendering, "\n")
	for i, line := range lines {
		if len(line) > 80 && !strings.Contains(lines[max(i-1, 0)], "yamllint disable-line rule:line-length") {
			t.Errorf("line %d is %d columns without a disable comment: %s", i+1, len(line), line)
		}
	}
}

// Positive: praetor's Compliance workflow runs the emitted gate's script over the image its one
// constant names.
func TestComplianceRunsTheEmittedReuseGate(t *testing.T) {
	root := filepath.Join("..", "..")
	workflow := mustRead(t, filepath.Join(root, ".github", "workflows", "compliance.yml"))
	step := complianceReuseStep(t, workflow)
	if !strings.HasSuffix(step.Run, reuseGateScript) || step.Shell != "bash" {
		t.Fatalf("the Compliance step does not run the emitted script under bash:\n%s", step.Run)
	}
	absolute, err := filepath.Abs(root)
	if err != nil {
		t.Fatalf("resolve the checkout: %v", err)
	}
	status, output, calls := runGateScript(t, absolute, step.Run)
	if status != 0 || len(calls) != 3 || calls[0] != "pull --quiet "+supplychain.ReuseImageRef() {
		t.Fatalf("status %d, calls %q\n%s", status, calls, output)
	}
}

// complianceReuseStep is the REUSE step of the text of compliance.yml.
func complianceReuseStep(t *testing.T, workflow string) ghworkflow.Step {
	t.Helper()
	return reuseLintStepOf(t, strings.ReplaceAll(workflow, "\r\n", "\n"), "compliance", "REUSE Compliance Check")
}

// Negative: where neither the checkout nor the default branch holds the constant the step fails and
// pulls nothing. Boundary: a branch from before the constant takes the digest of the default branch.
func TestComplianceReuseStep_WithoutTheConstant(t *testing.T) {
	step := complianceReuseStep(t, mustRead(t, filepath.Join("..", "..", ".github", "workflows", "compliance.yml")))
	empty := t.TempDir()
	mustWrite(t, filepath.Join(empty, "internal", "supplychain", "reuse_lint.go"), "package supplychain\n")
	status, output, calls := runGateScript(t, empty, step.Run, "DEFAULT_BRANCH=main")
	if status == 0 || len(calls) != 0 || !strings.Contains(output, "no ReuseImageDigest") {
		t.Errorf("without the constant: status %d, calls %q\n%s", status, calls, output)
	}

	for pin, want := range map[string]string{
		"package supplychain\n": "planted",
		"package supplychain\n\nconst (\n\tReuseImageDigest = \"sha256:own\"\n)\n": "own",
	} {
		status, output, calls = runGateScript(t, branchBeside(t, pin), step.Run, "DEFAULT_BRANCH=main")
		if status != 0 || len(calls) != 3 || calls[0] != "pull --quiet docker.io/fsfe/reuse@sha256:"+want {
			t.Errorf("want the digest %s: status %d, calls %q\n%s", want, status, calls, output)
		}
		if told := strings.Contains(output, "::notice title=REUSE image of main::"); told != (want == "planted") {
			t.Errorf("digest %s: said that the image of main is used = %v\n%s", want, told, output)
		}
	}
	env := map[string]string{}
	if err := step.Env.Decode(&env); err != nil || env["DEFAULT_BRANCH"] != "${{ github.event.repository.default_branch }}" {
		t.Errorf("the step does not learn the default branch: %v, %v", env, err)
	}
}

// branchBeside is a checkout with own as its reuse_lint.go, while main on the remote holds the digest "planted".
func branchBeside(t *testing.T, own string) string {
	t.Helper()
	dir := t.TempDir()
	pin := filepath.Join(dir, "internal", "supplychain", "reuse_lint.go")
	git := func(args ...string) { fixtureGit(t, dir, args...) }
	git("init", "-q", "-b", "main")
	mustWrite(t, pin, "package supplychain\n\nconst (\n\tReuseImageDigest = \"sha256:planted\"\n)\n")
	git("add", ".")
	git("commit", "-q", "-m", "chore: pin")
	git("update-ref", "refs/remotes/origin/main", "HEAD")
	mustWrite(t, pin, own)
	return dir
}

// Renovate moves the image pin alone. The gate it then renders has to be recorded beside the
// outgoing ones, which is what lets an adopter holding one refresh. Each image gate is a file of
// its own, named by its digest, so the new one does not overwrite the last.
func TestReuseImageGate_IsRecordedUnderItsDigest(t *testing.T) {
	digest := strings.TrimPrefix(supplychain.ReuseImageDigest, "sha256:")[:12]
	path := filepath.Join("testdata", "reuse-workflow", "reuse-image-"+digest+".yml")
	rendering := mustReuseWorkflow(t, forge.FallbackDefaultBranch)
	if !fileExists(path) || strings.ReplaceAll(mustRead(t, path), "\r\n", "\n") != rendering ||
		!isPriorRendering([]byte(rendering), priorReuseWorkflowDigests) {
		t.Fatalf("the REUSE image pin moved. Keep every earlier gate file and digest, and record the new one: "+
			"(1) write the rendering to %s; (2) add its digest to priorReuseWorkflowDigests; (3) run "+
			"%s=1 go test ./internal/adopt -run TestEmittedHookFixturesMatchTheRendering "+
			"(docs/guides/licensing-gates.md, The pinned image)", path, updateEmittedFixturesEnv)
	}
}

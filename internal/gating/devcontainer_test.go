// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/devcontainer"
	"github.com/cordanaLLM/praetor/internal/lockdown"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

var fakeImageID = "sha256:" + strings.Repeat("7", 64)

type goToolchainPaths struct {
	cache, moduleCache, path string
}

var cachedGoToolchainPaths = sync.OnceValues(func() (goToolchainPaths, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := util.RunCommand(ctx, "", "go", "env", "GOCACHE", "GOMODCACHE", "GOPATH")
	if err != nil {
		return goToolchainPaths{}, fmt.Errorf("read Go cache paths: %w", err)
	}
	values := strings.Split(strings.TrimSpace(out), "\n")
	if len(values) != 3 || values[0] == "" || values[1] == "" || values[2] == "" {
		return goToolchainPaths{}, fmt.Errorf("read Go cache paths: expected three non-empty values, got %q", out)
	}
	return goToolchainPaths{cache: values[0], moduleCache: values[1], path: values[2]}, nil
})

// TestMain first serves go test-exec when the race command of the real planted case invokes this
// binary as its wrapper (serveTestExec), then resolves the Go toolchain paths, runs the suite and
// removes the pinned gosec the ratchet tests build.
func TestMain(m *testing.M) {
	if code, served := serveTestExec(os.Args); served {
		os.Exit(code)
	}
	// A test run inside an admitted push inherits its lease marker; the stage fixtures must not take that step's limits.
	if err := os.Unsetenv(admission.LocalLeaseEnv); err != nil {
		fmt.Fprintf(os.Stderr, "gating test setup: %v\n", err)
		os.Exit(1)
	}
	if _, err := cachedGoToolchainPaths(); err != nil {
		fmt.Fprintf(os.Stderr, "gating test setup: %v\n", err)
		os.Exit(1)
	}
	code := m.Run()
	// The pinned gosec the ratchet tests build is about 70 MB per run.
	if err := testsupport.CleanupPinnedGosec(); err != nil {
		fmt.Fprintf(os.Stderr, "gating test cleanup: %v\n", err)
	}
	os.Exit(code)
}

// containerCall is one command a fake runtime ran inside a container.
type containerCall struct {
	name, workdir string
	args          []string
	runArgs       []string
}

// fakeRuntime stands in for docker: it builds, inspects, runs and removes containers without a
// runtime, and answers the commands run inside them the way the image under test would.
type fakeRuntime struct {
	calls     []containerCall
	host      []recordedCommand
	removed   []string
	built     [][]string       // the build command lines
	released  []string         // the image tags removed
	has       map[string]bool  // commands on the image's PATH
	failTest  error            // what go test fails with inside the container
	failEnv   error            // what go env fails with inside the container
	failWhich map[string]error // what the PATH probe for a command fails with inside the container
	failRun   map[string]error
	// startDelay is how long a container takes to start, or until the run's context ends.
	startDelay time.Duration
	// runDeadlines are the context deadlines the container runs were started under, zero when none.
	runDeadlines []time.Time
}

func newFakeRuntime(onImagePath ...string) *fakeRuntime {
	has := map[string]bool{}
	for _, name := range onImagePath {
		has[name] = true
	}
	return &fakeRuntime{has: has, failRun: map[string]error{}, failWhich: map[string]error{}}
}

func (f *fakeRuntime) run(ctx context.Context, dir, name string, args ...string) (string, error) {
	if filepath.Base(name) != "docker" || len(args) == 0 {
		f.host = append(f.host, recordedCommand{dir: dir, name: name, args: args})
		return "", installCLI(dir, args)
	}
	if err := f.failRun[args[0]]; err != nil {
		return "", err
	}
	switch args[0] {
	case "build":
		f.built = append(f.built, args)
		return "", nil
	case "image":
		if args[1] == "rm" {
			f.released = append(f.released, args[len(args)-1])
			return "", f.failRun["image rm"]
		}
		return fakeImageID + "\n", nil
	case "rm":
		f.removed = append(f.removed, args[len(args)-1])
		return "", nil
	case "run":
		return f.startContainer(ctx, args)
	}
	return "", nil
}

// installCLI stands in for the pinned Node's `npm ci`: it installs the pinned devcontainer CLI into
// dir, as the locked install would. Any other host command does nothing.
func installCLI(dir string, args []string) error {
	if len(args) < 2 || args[1] != "ci" {
		return nil
	}
	pins, err := devcontainer.LoadCLIPins()
	if err != nil {
		return err
	}
	pkg := filepath.Join(dir, "node_modules", "@devcontainers", "cli")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(pkg, "package.json"), []byte(`{"version": "`+pins.CLIVersion+`"}`), 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(pkg, "devcontainer.js"), []byte("cli"), 0o600)
}

// startContainer records the deadline a `docker run` line was started under and waits startDelay
// for the container to start, failing as a killed runtime CLI does when ctx ends first.
func (f *fakeRuntime) startContainer(ctx context.Context, args []string) (string, error) {
	deadline, _ := ctx.Deadline()
	f.runDeadlines = append(f.runDeadlines, deadline)
	if f.startDelay > 0 {
		select {
		case <-time.After(f.startDelay):
		case <-ctx.Done():
			return "", fmt.Errorf("signal: killed: %w", ctx.Err())
		}
	}
	return f.inContainer(args)
}

// inContainer answers the command a `docker run` line carries after its --workdir and image.
func (f *fakeRuntime) inContainer(args []string) (string, error) {
	at := slices.Index(args, "--workdir")
	if at < 0 || at+3 > len(args) || args[at+2] != fakeImageID {
		return "", errors.New("run line names no workdir and image: " + strings.Join(args, " "))
	}
	call := containerCall{workdir: args[at+1], name: args[at+3], args: args[at+4:], runArgs: args[:at]}
	f.calls = append(f.calls, call)
	switch {
	case call.name == "sh":
		if err := f.failWhich[call.args[len(call.args)-1]]; err != nil {
			return "", err
		}
		if f.has[call.args[len(call.args)-1]] {
			return "/usr/bin/" + call.args[len(call.args)-1] + "\n", nil
		}
		return "", nil
	case call.name == "go" && len(call.args) == 2 && call.args[0] == "env":
		return map[string]string{"CGO_ENABLED": "1\n", "CC": "gcc\n"}[call.args[1]], f.failEnv
	case call.name == "go" && len(call.args) == 5 && call.args[0] == "list" && call.args[1] == "-find" &&
		call.args[2] == "-f" && call.args[3] == "{{.ImportPath}}" && call.args[4] == "./...":
		return "example.test/pkg\n", nil
	case call.name == "go" && call.args[0] == "test":
		return "FAIL example.test", f.failTest
	}
	return "", nil
}

// inside returns the commands run in containers whose name is name.
func (f *fakeRuntime) inside(name string) []containerCall {
	var out []containerCall
	for _, call := range f.calls {
		if call.name == name {
			out = append(out, call)
		}
	}
	return out
}

// devcontainerRepo returns a Go repository with a Dockerfile devcontainer and lockfiles, and its
// resolved path.
func devcontainerRepo(t *testing.T) (string, string) {
	t.Helper()
	repo := newHermeticGitRepo(t)
	commitFile(t, repo, "go.mod", "module gating.test\n\ngo 1.27\n")
	writeLockfiles(t, repo)
	if err := os.MkdirAll(filepath.Join(repo, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repo, ".devcontainer", "devcontainer.json"),
		`{"name": "fixture", "build": {"dockerfile": "Dockerfile"}}`)
	writeFile(t, filepath.Join(repo, ".devcontainer", "Dockerfile"), "FROM scratch\n")
	resolved, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}
	return repo, resolved
}

// isolateUserCache points the user cache directory (os.UserCacheDir) at a temporary directory on
// every platform and returns the resolved devcontainer HOME the gate places below it.
func isolateUserCache(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	switch hostMachine().GOOS {
	case "windows":
		t.Setenv("LocalAppData", dir)
		preserveGoToolchainPaths(t)
	case "darwin", "ios":
		isolateGoHome(t, dir)
	default:
		t.Setenv("XDG_CACHE_HOME", dir)
		preserveGoToolchainPaths(t)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(cache, filepath.FromSlash(devcontainerHomeRel))
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func isolateGoHome(t *testing.T, home string) {
	t.Helper()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	preserveGoToolchainPaths(t)
	if _, err := util.RunCommand(t.Context(), "", "go", "telemetry", "off"); err != nil {
		t.Fatalf("disable Go telemetry in %s: %v", home, err)
	}
}

func preserveGoToolchainPaths(t *testing.T) {
	t.Helper()
	paths, err := cachedGoToolchainPaths()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOCACHE", paths.cache)
	t.Setenv("GOMODCACHE", paths.moduleCache)
	t.Setenv("GOPATH", paths.path)
}

// devcontainerConfig is a stage configuration for repo on a Linux host with docker on PATH,
// starting every command through runtime, with the user cache directory isolated.
func devcontainerConfig(t *testing.T, repo string, runtime *fakeRuntime) *stageConfig {
	t.Helper()
	isolateUserCache(t)
	t.Setenv(DevcontainerEnv, "")
	t.Setenv("CGO_ENABLED", "")
	cfg, _ := newTestConfig(t, repo, false)
	cfg.goos, cfg.goarch = "linux", "amd64"
	cfg.fetch = func(context.Context, string, io.Writer) error { return errors.New("the fixture fetches nothing") }
	cfg.run = runtime.run
	cfg.lookPath = func(name string) (string, error) {
		if name == "docker" {
			return "/usr/bin/docker", nil
		}
		return "", errors.New(name + " not found")
	}
	return cfg
}

// Positive: with a devcontainer this host can build, the Go prefetch and race stages run inside
// the built image by its ID, the race stage in the stage worktree mounted at its own path with
// HOME in the user cache directory, and the signed stage output names the image.
func TestGoStagesRunInTheDevcontainer(t *testing.T) {
	t.Setenv("GOMAXPROCS", "2")
	t.Setenv(TestStageTimeoutEnv, "") // the expected command line carries the default bound
	t.Setenv("CI", "")
	t.Setenv("GITHUB_ACTIONS", "")
	repo, resolved := devcontainerRepo(t)
	runtime := newFakeRuntime("go", "gcc")
	cfg := devcontainerConfig(t, repo, runtime)
	home := isolateUserCache(t)
	executable, wantTest := wantDevcontainerGoTestArgs(t, cfg.goos)

	if err := resolveExecution(t.Context(), cfg); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	exec := cfg.rep.Execution
	if exec == nil || exec.Environment != executionDevcontainer || exec.ImageID != fakeImageID || exec.Builder != "docker build" {
		t.Fatalf("execution = %+v, want the devcontainer image %s", exec, fakeImageID)
	}
	if _, err := runPrefetchStage(t.Context(), cfg); err != nil {
		t.Fatalf("prefetch: %v", err)
	}
	if _, err := runTestStage(t.Context(), cfg); err != nil {
		t.Fatalf("race stage: %v", err)
	}
	var sawVerify, sawTest bool
	for _, call := range runtime.inside("go") {
		if i := slices.Index(call.runArgs, "GOMAXPROCS=2"); i < 1 || call.runArgs[i-1] != "--env" {
			t.Errorf("go %q lost the host CPU budget in the runtime arguments", call.args)
		}
		switch strings.Join(call.args, " ") {
		case "mod verify":
			sawVerify = call.workdir == resolved
		case wantTest:
			sawTest = strings.HasPrefix(call.workdir, filepath.Join(resolved, ".standards", "worktrees")+string(filepath.Separator))
			if !slices.Contains(call.runArgs, "type=bind,src="+resolved+",dst="+resolved) {
				t.Errorf("the checkout must be mounted at its own path: %q", call.runArgs)
			}
			if slices.Contains(call.runArgs, "type=bind,src="+executable+",dst="+executable) {
				t.Errorf("no -exec wrapper runs in the container, so the engine executable is not mounted: %q", call.runArgs)
			}
			if !slices.Contains(call.runArgs, "HOME="+home) || !slices.Contains(call.runArgs, "type=bind,src="+home+",dst="+home) {
				t.Errorf("HOME must persist, mounted, in the user cache directory %s: %q", home, call.runArgs)
			}
		}
	}
	if !sawVerify || !sawTest {
		t.Errorf("go mod verify in the checkout (%v) and go test in the worktree (%v) must run in the container: %+v",
			sawVerify, sawTest, runtime.calls)
	}
	for _, host := range runtime.host {
		if host.name == "go" {
			t.Errorf("no go command may run on the host once the devcontainer is entered: %+v", host)
		}
	}
	line := lockdown.ExecutionLine(executionDevcontainer, "runtime=docker", "image="+fakeImageID, "builder=docker build",
		"stages="+stagePrefetch+", "+stageTests+" (go)")
	if output := string(cfg.rep.StageOutput()); !strings.Contains(output, "\n"+line+"\n") {
		t.Errorf("stage output must carry %q:\n%s", line, output)
	}
}

// wantDevcontainerGoTestArgs returns this test binary's path and the go test arguments the race stage
// runs in a devcontainer: no -exec wrapper, since the container's own network namespace isolates the
// test binaries (ContainerTestIsolation).
func wantDevcontainerGoTestArgs(t *testing.T, _ string) (string, string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("executable: %v", err)
	}
	return executable, "test -race -timeout " + TestStageTimeout.String() + " ./..."
}

// Negative: without a plan the stages run on the host, nothing reaches a runtime, and the recorded
// reason names why.
func TestExecutionRunsOnTheHostWithAReason(t *testing.T) {
	repo, _ := devcontainerRepo(t)
	cases := []struct {
		name, env, goos string
		dryRun          bool
		prepare         func(t *testing.T)
		want            string
	}{
		{name: "opted out", env: "off", goos: "linux", want: DevcontainerEnv + "=off"},
		{name: "unknown value", env: "of", goos: "linux", want: `"of" is neither auto nor off`},
		{name: "dry run", goos: "linux", dryRun: true, want: "dry run"},
		{name: "windows", goos: "windows", want: "Windows checkout"},
		{name: "no user cache directory", goos: "linux", want: "no user cache directory", prepare: func(t *testing.T) {
			for _, key := range []string{"XDG_CACHE_HOME", "HOME", "LocalAppData", "home"} {
				t.Setenv(key, "")
			}
			if _, err := os.UserCacheDir(); err == nil {
				t.Skip("this platform names a user cache directory without the environment")
			}
		}},
		{name: "no go.mod", goos: "linux", want: "no go.mod", prepare: func(t *testing.T) {
			if err := os.Remove(filepath.Join(repo, "go.mod")); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { seedGoModule(t, repo) })
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runtime := newFakeRuntime("go")
			cfg := devcontainerConfig(t, repo, runtime)
			t.Setenv(DevcontainerEnv, tc.env)
			cfg.goos, cfg.dryRun = tc.goos, tc.dryRun
			if tc.prepare != nil {
				tc.prepare(t)
			}
			if err := resolveExecution(t.Context(), cfg); err != nil {
				t.Fatalf("resolve: %v", err)
			}
			exec := cfg.rep.Execution
			if exec == nil || exec.Environment != executionHost || !strings.Contains(exec.Reason, tc.want) {
				t.Fatalf("execution = %+v, want the host because %q", exec, tc.want)
			}
			if len(runtime.calls) != 0 || cfg.container != nil {
				t.Errorf("a host run must reach no runtime: %+v", runtime.calls)
			}
			if !strings.Contains(string(cfg.rep.StageOutput()), "execution\thost\treason=") {
				t.Errorf("the host and its reason must be signed:\n%s", cfg.rep.StageOutput())
			}
		})
	}
}

// Boundary: an image that builds but has no go runs the stages on the host and says so, while one
// whose race toolchain lacks the compiler runs them in the image and skips the race tests there,
// naming the devcontainer; the host's CGO_ENABLED does not reach the container.
func TestDevcontainerToolchainBoundaries(t *testing.T) {
	repo, _ := devcontainerRepo(t)
	noGo := devcontainerConfig(t, repo, newFakeRuntime())
	if err := resolveExecution(t.Context(), noGo); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if exec := noGo.rep.Execution; exec.Environment != executionHost || !strings.Contains(exec.Reason, "has no go on its PATH") {
		t.Errorf("an image without go must run on the host and say so: %+v", exec)
	}

	noCC := devcontainerConfig(t, repo, newFakeRuntime("go"))
	if err := resolveExecution(t.Context(), noCC); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	t.Setenv("CGO_ENABLED", "0")
	available, reason, err := raceDetectorAvailable(t.Context(), noCC)
	if available || err != nil || reason != `the C compiler "gcc" named by go env is not on PATH in the devcontainer` {
		t.Errorf("race detector in an image without gcc = %v %q %v", available, reason, err)
	}
}

// Negative: in the devcontainer a race probe the container does not answer fails the race stage
// instead of skipping it, so the receipt cannot certify a run whose container broke; the host
// keeps reporting such a probe as the skip reason it always was.
func TestDevcontainerRaceProbeFailureFailsTheStage(t *testing.T) {
	repo, _ := devcontainerRepo(t)
	for name, broken := range map[string]func(*fakeRuntime){
		"go env":         func(f *fakeRuntime) { f.failEnv = errors.New("OCI runtime exec failed") },
		"compiler probe": func(f *fakeRuntime) { f.failWhich["gcc"] = errors.New("OCI runtime exec failed") },
	} {
		t.Run(name, func(t *testing.T) {
			runtime := newFakeRuntime("go", "gcc")
			cfg := devcontainerConfig(t, repo, runtime)
			if err := resolveExecution(t.Context(), cfg); err != nil {
				t.Fatalf("resolve: %v", err)
			}
			broken(runtime)
			_, err := runTestStage(t.Context(), cfg)
			if err == nil || errors.As(err, new(*stageSkip)) || !strings.Contains(err.Error(), "in the devcontainer: OCI runtime exec failed") {
				t.Fatalf("a race probe the container did not answer must fail the stage, got %v", err)
			}
		})
	}
	host := &stageConfig{run: func(context.Context, string, string, ...string) (string, error) { return "", errors.New("go missing") }}
	if available, reason, err := raceDetectorAvailable(t.Context(), host); available || err != nil || !strings.Contains(reason, "go missing") {
		t.Errorf("on the host an unreadable go env stays a skip reason: %v %q %v", available, reason, err)
	}
}

// Negative: a planned devcontainer that cannot be built rejects the run through a failed
// Devcontainer Image stage naming the opt-out; nothing falls back to the host.
func TestDevcontainerBuildFailureRejectsTheRun(t *testing.T) {
	repo, _ := devcontainerRepo(t)
	runtime := newFakeRuntime("go")
	runtime.failRun["build"] = errors.New("pull access denied")
	cfg := devcontainerConfig(t, repo, runtime)

	rep := runPipeline(t.Context(), cfg, time.Now())
	if rep.Status != StatusRejected || len(rep.Stages) != 1 {
		t.Fatalf("a failed build must reject the run before any stage: %+v", rep)
	}
	stage := rep.Stages[0]
	if stage.Name != DevcontainerStage || stage.Status != StageFailed ||
		!strings.Contains(stage.Message, "pull access denied") || !strings.Contains(stage.Message, DevcontainerEnv+"=off") {
		t.Errorf("stage = %+v, want a failed %s naming the cause and the opt-out", stage, DevcontainerStage)
	}
}

// A container whose command failed is removed by the name it ran under, since a killed runtime
// CLI leaves its container running; a directory outside every mount is refused before any run.
func TestDevcontainerRunnerRemovesFailedContainers(t *testing.T) {
	repo, resolved := devcontainerRepo(t)
	runtime := newFakeRuntime("go", "gcc")
	runtime.failTest = errors.New("exit status 1")
	cfg := devcontainerConfig(t, repo, runtime)
	if err := resolveExecution(t.Context(), cfg); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if _, err := runTestStage(t.Context(), cfg); err == nil || !strings.Contains(err.Error(), "tests failed") {
		t.Fatalf("a failing suite in the container must fail the stage, got %v", err)
	}
	tests := runtime.inside("go")
	last := tests[len(tests)-1]
	name := last.runArgs[slices.Index(last.runArgs, "--name")+1]
	if !slices.Contains(runtime.removed, name) {
		t.Errorf("container %s ran the failing suite but was not removed: %q", name, runtime.removed)
	}

	outside := t.TempDir()
	if _, err := cfg.goToolchain().run(t.Context(), outside, "go", "version"); err == nil ||
		!strings.Contains(err.Error(), "outside the directories the devcontainer mounts") {
		t.Errorf("a directory outside %s must be refused, got %v", resolved, err)
	}
}

// The run deadline reserves the image build exactly when the run would build one: a Go repository
// with a devcontainer and docker on PATH gets the bound, and opting out removes it.
func TestEnvRunBudgetReservesTheImageBuild(t *testing.T) {
	repo, _ := devcontainerRepo(t)
	bin := t.TempDir()
	testsupport.BuildExecutable(t, bin, "docker", "package main\n\nfunc main() {}\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv(DevcontainerEnv, "")
	want := devcontainer.ImageBuildTimeout
	if hostMachine().GOOS == "windows" {
		want = 0 // a Windows host runs the stages on the host and builds nothing
	}
	budget := EnvRunBudget(repo, false)
	if budget.Devcontainer != want || budget.Timeout() != budget.StageBound+budget.Allowance+want {
		t.Errorf("budget = %+v, want %s reserved for the image build", budget, want)
	}
	if want > 0 && !strings.Contains(budget.String(), "to build the devcontainer image") {
		t.Errorf("the deadline must say it includes the image build: %s", budget)
	}
	t.Setenv(DevcontainerEnv, "off")
	off, err := stageBudget(t.Context(), repo)
	if err != nil {
		t.Fatalf("resolve opted-out budget: %v", err)
	}
	if got := EnvRunBudget(repo, false); got.Devcontainer != 0 || got != off {
		t.Errorf("an opted-out run must reserve nothing: %+v", off)
	}
}

// The report form names where the stages ran.
func TestExecutionString(t *testing.T) {
	dc := &Execution{Environment: executionDevcontainer, Runtime: "podman", ImageID: fakeImageID,
		Builder: "devcontainer build", Stages: devcontainerStages}
	if got := dc.String(); !strings.HasPrefix(got, "devcontainer "+fakeImageID+" (podman, devcontainer build)") {
		t.Errorf("devcontainer execution renders as %q", got)
	}
	if got := hostExecution("no go.mod").String(); got != "host: no go.mod" {
		t.Errorf("host execution renders as %q", got)
	}
}

// The pre-push hook gates a fresh clone in a temporary directory. Two clones of one origin, at
// different paths, share the stable image tag and the container HOME, so neither piles up nor
// starts cold per push, while each run reads its image through a per-run tag of its own; a
// repository without an origin shares the local tag, and another origin gets another tag.
func TestImageTagAndHomeOutliveTheCheckout(t *testing.T) {
	first, _ := devcontainerRepo(t)
	second, _ := devcontainerRepo(t)
	other, _ := devcontainerRepo(t)
	noOrigin, _ := devcontainerRepo(t)
	for repo, url := range map[string]string{first: "https://forge.example/acme/app.git", second: "git@forge.example:acme/app.git",
		other: "https://forge.example/acme/other.git"} {
		treeGit(t, repo, "remote", "add", "origin", url)
	}
	a, b := imageRefs(t.Context(), first), imageRefs(t.Context(), second)
	if a.Stable != b.Stable || !strings.HasPrefix(a.Stable, "praetor-gate-") || !strings.HasSuffix(a.Stable, ":latest") {
		t.Errorf("two clones of one origin must share one stable tag: %q, %q", a.Stable, b.Stable)
	}
	if a.Run == b.Run || !strings.HasPrefix(a.Run, strings.TrimSuffix(a.Stable, ":latest")+":run-") {
		t.Errorf("each run needs a per-run tag of its own beside the stable one: %q, %q", a.Run, b.Run)
	}
	if o := imageRefs(t.Context(), other); o.Stable == a.Stable {
		t.Errorf("another origin must get another stable tag: %q", o.Stable)
	}
	local, again := imageRefs(t.Context(), noOrigin), imageRefs(t.Context(), t.TempDir())
	if local.Stable != again.Stable || local.Stable == a.Stable {
		t.Errorf("repositories without an origin share one local tag: %q, %q", local.Stable, again.Stable)
	}

	home := isolateUserCache(t)
	for _, repo := range []string{first, second} {
		resolved, err := filepath.EvalSymlinks(repo)
		if err != nil {
			t.Fatal(err)
		}
		dc, err := newDevcontainerExec(t.Context(), resolved, devcontainer.Image{})
		if err != nil {
			t.Fatalf("enter %s: %v", repo, err)
		}
		if !slices.Contains(dc.env, "HOME="+home) || !slices.Contains(dc.mounts, home) || util.WithinRoot(resolved, home) {
			t.Errorf("HOME must be the user-cache directory %s, mounted, outside the checkout: %q %q", home, dc.env, dc.mounts)
		}
	}
}

func TestUniqueTestOriginSeparatesStableTags(t *testing.T) {
	var repos [2]string
	for i := range repos {
		repo := newHermeticGitRepo(t)
		repos[i] = filepath.Join(t.TempDir(), "003")
		if err := os.Rename(repo, repos[i]); err != nil {
			t.Fatal(err)
		}
		resolved, err := filepath.EvalSymlinks(repos[i])
		if err != nil {
			t.Fatal(err)
		}
		repos[i] = resolved
		if filepath.Base(resolved) != "003" {
			t.Fatalf("fixture must resolve to basename 003: %s", resolved)
		}
		treeGit(t, resolved, "remote", "add", "origin", "https://forge.example/praetor-test/"+filepath.Base(resolved)+".git")
	}
	old := imageRefs(t.Context(), repos[0]).Stable
	if other := imageRefs(t.Context(), repos[1]).Stable; old != other || old != "praetor-gate-777272822bb8:latest" {
		t.Fatalf("basename origins must reproduce the measured collision: %q, %q", old, other)
	}
	first, second := uniqueTestOrigin(t), uniqueTestOrigin(t)
	treeGit(t, repos[0], "remote", "set-url", "origin", first)
	treeGit(t, repos[1], "remote", "set-url", "origin", second)
	a, b := imageRefs(t.Context(), repos[0]).Stable, imageRefs(t.Context(), repos[1]).Stable
	if a == b || a == old || b == old {
		t.Errorf("unique origins must separate stable tags from each other and the basename collision: %q, %q", a, b)
	}
}

func TestUniqueTestOriginFormat(t *testing.T) {
	format := regexp.MustCompile(`^https://forge\.example/praetor-test/[A-Za-z0-9-]+-[A-Z2-7]{26,}\.git$`)
	for _, tc := range []struct{ name string }{{"positive"}, {"negative/..?#%é"}, {""}} {
		t.Run(tc.name, func(t *testing.T) {
			origin := uniqueTestOrigin(t)
			if origin == uniqueTestOrigin(t) {
				t.Errorf("two calls must get different origins: %q", origin)
			}
			if !format.MatchString(origin) {
				t.Errorf("origin must have a safe test name and a random base32 suffix: %q", origin)
			}
		})
	}
}

// Positive and negative: a run that entered the devcontainer removes its per-run tag once the
// stages are done, whatever they concluded; a removal that fails is reported as the execution's
// cleanup note, outside the signed line, and does not change the verdict.
func TestPipelineReleasesTheRunTag(t *testing.T) {
	repo, _ := devcontainerRepo(t)
	runtime := newFakeRuntime("go", "gcc")
	cfg := devcontainerConfig(t, repo, runtime)
	rep := runPipeline(t.Context(), cfg, time.Now())
	if len(runtime.built) != 1 || len(runtime.released) != 1 {
		t.Fatalf("one build and one release, got builds %q and releases %q", runtime.built, runtime.released)
	}
	build := runtime.built[0]
	runTag := build[slices.Index(build, "--tag")+3]
	if runtime.released[0] != runTag || !strings.Contains(runTag, ":run-") {
		t.Errorf("the release must remove the per-run tag %s, removed %q", runTag, runtime.released)
	}
	if rep.Execution == nil || rep.Execution.Cleanup != "" {
		t.Errorf("a clean release leaves no cleanup note: %+v", rep.Execution)
	}

	failing := newFakeRuntime("go", "gcc")
	failing.failRun["image rm"] = errors.New("daemon went away")
	cfg = devcontainerConfig(t, repo, failing)
	failed := runPipeline(t.Context(), cfg, time.Now())
	if failed.Status != rep.Status || !strings.Contains(failed.Execution.Cleanup, "daemon went away") {
		t.Errorf("a failed release is a cleanup note, not a verdict: status %s vs %s, %+v", failed.Status, rep.Status, failed.Execution)
	}
	if strings.Contains(string(failed.StageOutput()), "daemon went away") {
		t.Errorf("the cleanup note must stay out of the signed output:\n%s", failed.StageOutput())
	}
	if !strings.Contains(failed.Execution.String(), "; cleanup: ") {
		t.Errorf("the report must print the cleanup note: %s", failed.Execution)
	}
}

// Boundary: an image that was built but not entered, one without go or one whose go probe could
// not run, has its per-run tag removed at once, since no later stage will.
func TestUnenteredImageReleasesItsRunTag(t *testing.T) {
	repo, _ := devcontainerRepo(t)
	runtime := newFakeRuntime()
	cfg := devcontainerConfig(t, repo, runtime)
	if err := resolveExecution(t.Context(), cfg); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if cfg.container != nil || len(runtime.released) != 1 || !strings.Contains(runtime.released[0], ":run-") {
		t.Errorf("an image without go must release its run tag at once: container %v, released %q", cfg.container, runtime.released)
	}

	broken := newFakeRuntime("go")
	broken.failRun["run"] = errors.New("OCI runtime create failed")
	broken.failRun["image rm"] = errors.New("image is in use")
	cfg = devcontainerConfig(t, repo, broken)
	err := resolveExecution(t.Context(), cfg)
	if err == nil || !strings.Contains(err.Error(), "OCI runtime create failed") || !strings.Contains(err.Error(), "image is in use") ||
		len(broken.released) != 1 {
		t.Errorf("a failed go probe must reject the run and release the tag, joining a failed release: %v, released %q",
			err, broken.released)
	}
}

// Negative: docker on PATH whose daemon does not answer is no runtime. Nothing is built, the
// stages run on the host with the probe's answer as the reason, and the run deadline reserves no
// image build.
func TestUnansweringRuntimeRunsOnTheHost(t *testing.T) {
	repo, _ := devcontainerRepo(t)
	runtime := newFakeRuntime("go")
	runtime.failRun["info"] = errors.New("exit status 1: failed to connect to the docker API")
	cfg := devcontainerConfig(t, repo, runtime)
	if err := resolveExecution(t.Context(), cfg); err != nil {
		t.Fatalf("a runtime that does not answer must not reject the run: %v", err)
	}
	exec := cfg.rep.Execution
	if exec.Environment != executionHost || !strings.Contains(exec.Reason, "docker is on PATH but `docker info` failed") ||
		len(runtime.built) != 0 {
		t.Errorf("execution = %+v, builds %q; want the host and the probe's answer", exec, runtime.built)
	}

	bin := t.TempDir()
	testsupport.BuildExecutable(t, bin, "docker", "package main\n\nimport \"os\"\n\nfunc main() { os.Exit(1) }\n")
	testsupport.BuildExecutable(t, bin, "podman", "package main\n\nimport \"os\"\n\nfunc main() { os.Exit(1) }\n")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if budget := EnvRunBudget(repo, false); budget.Devcontainer != 0 {
		t.Errorf("a runtime that does not answer builds nothing, so reserves nothing: %+v", budget)
	}
}

// featuresRepo turns a devcontainer fixture into one that declares a feature, so only the pinned
// devcontainer CLI can build it, and returns the tool cache the gate keeps that CLI in.
func featuresRepo(t *testing.T, repo string) string {
	t.Helper()
	writeFile(t, filepath.Join(repo, ".devcontainer", "devcontainer.json"),
		`{"name": "fixture", "build": {"dockerfile": "Dockerfile"}, "features": {"ghcr.io/devcontainers/features/go:1": {}}}`)
	treeGit(t, repo, "add", "-A")
	treeGit(t, repo, "commit", "-q", "-m", "declare a feature")
	tools, err := praetorCacheDir(devcontainerToolsRel)
	if err != nil {
		t.Fatal(err)
	}
	return tools
}

// Positive: a devcontainer that declares features, as Praetor's own does (#652), is built by the
// pinned devcontainer CLI, installed from the pinned lock by the pinned Node, with docker as its
// runtime and no lockfile written into the checkout; the receipt names the CLI and Node versions.
func TestFeaturesBuildThroughThePinnedCLI(t *testing.T) {
	repo, resolved := devcontainerRepo(t)
	runtime := newFakeRuntime("go", "gcc")
	cfg := devcontainerConfig(t, repo, runtime)
	tools := featuresRepo(t, repo)
	pins, err := devcontainer.LoadCLIPins()
	if err != nil {
		t.Fatal(err)
	}
	node := filepath.Join(tools, "node-v"+pins.Node.Version+"-linux-x64", "bin", "node")
	if err := os.MkdirAll(filepath.Dir(node), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, node, "an earlier run published the pinned Node")

	if err := resolveExecution(t.Context(), cfg); err != nil {
		t.Fatalf("resolve: %v (%+v)", err, cfg.rep.Stages)
	}
	want := "devcontainer build (@devcontainers/cli " + pins.CLIVersion + ", Node " + pins.Node.Version + ")"
	if exec := cfg.rep.Execution; exec == nil || exec.Environment != executionDevcontainer || exec.Builder != want {
		t.Fatalf("execution = %+v, want the devcontainer built by %s", exec, want)
	}
	var install, build []string
	for _, command := range runtime.host {
		if command.name != node || len(command.args) < 2 {
			continue
		}
		switch command.args[1] {
		case "ci":
			install = command.args
		case "build":
			build = command.args
		}
	}
	if !slices.Equal(install[1:], []string{"ci", "--ignore-scripts", "--no-audit", "--no-fund"}) {
		t.Errorf("the CLI must be installed with the locked npm ci, got %q", install)
	}
	if !slices.Contains(build, "--no-lockfile") || build[slices.Index(build, "--docker-path")+1] != "/usr/bin/docker" ||
		build[slices.Index(build, "--workspace-folder")+1] != resolved {
		t.Errorf("the CLI must build the checkout with docker and write no lockfile, got %q", build)
	}
	if status, err := util.RunGit(t.Context(), repo, "status", "--porcelain"); err != nil || status != "" {
		t.Errorf("the build must leave the checkout clean, got %q %v", status, err)
	}
}

// Negative: a pinned Node download whose checksum is not the pinned one fails closed. The run is
// rejected through a failed Devcontainer Image stage naming the mismatch and the opt-out, and the
// stages never fall back to the host.
func TestPinnedCLIChecksumFailureRejectsTheRun(t *testing.T) {
	repo, _ := devcontainerRepo(t)
	runtime := newFakeRuntime("go", "gcc")
	cfg := devcontainerConfig(t, repo, runtime)
	featuresRepo(t, repo)
	cfg.fetch = func(_ context.Context, _ string, w io.Writer) error {
		_, err := w.Write([]byte("not the pinned release"))
		return err
	}
	rep := runPipeline(t.Context(), cfg, time.Now())
	if rep.Status != StatusRejected || len(rep.Stages) != 1 || rep.Execution != nil {
		t.Fatalf("a checksum mismatch must reject the run before any stage and record no host run: %+v", rep)
	}
	stage := rep.Stages[0]
	for _, want := range []string{"checksum mismatch", "the pinned value is", DevcontainerEnv + "=off"} {
		if stage.Name != DevcontainerStage || stage.Status != StageFailed || !strings.Contains(stage.Message, want) {
			t.Errorf("stage = %+v, want a failed %s naming %q", stage, DevcontainerStage, want)
		}
	}
	if len(runtime.built) != 0 || len(runtime.calls) != 0 {
		t.Errorf("nothing may be built or run after the refused download: builds %q, calls %+v", runtime.built, runtime.calls)
	}
}

// Boundary: where no Node is pinned for the host platform, a devcontainer with features cannot be
// built as declared, so the stages run on the host and the reason names the features and the
// platform; no download is attempted.
func TestFeaturesOnAnUnpinnedPlatformRunOnTheHost(t *testing.T) {
	repo, _ := devcontainerRepo(t)
	runtime := newFakeRuntime("go")
	cfg := devcontainerConfig(t, repo, runtime)
	featuresRepo(t, repo)
	cfg.goarch = "riscv64"
	fetched := false
	cfg.fetch = func(context.Context, string, io.Writer) error { fetched = true; return nil }
	if err := resolveExecution(t.Context(), cfg); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	exec := cfg.rep.Execution
	if exec.Environment != executionHost || !strings.Contains(exec.Reason, "ghcr.io/devcontainers/features/go:1") ||
		!strings.Contains(exec.Reason, "not linux/riscv64") || fetched {
		t.Errorf("execution = %+v (fetched %v), want the host with the features and the platform named", exec, fetched)
	}
}

// Positive, negative and boundary: the container gets the host's module and proxy settings, in
// both proxy spellings, with the host's GOFLAGS joined to the gate's; nothing outside the
// allowlist, credentials included, crosses; a variable set empty still crosses, and an unset
// GOFLAGS leaves the gate's flag alone.
func TestContainerEnvForwardsModuleAndProxySettings(t *testing.T) {
	host := map[string]string{
		"GOPROXY": "https://proxy.corp.example", "GOPRIVATE": "git.corp.example/*", "GONOSUMDB": "git.corp.example",
		"GOTOOLCHAIN": "local", "GOFLAGS": "-tags=integration", "HTTPS_PROXY": "http://proxy:3128",
		"https_proxy": "http://proxy:3128", "NO_PROXY": "", "GITHUB_TOKEN": "secret", "SSH_AUTH_SOCK": "/run/agent",
		"HOME": "/home/host", "NETRC": "/home/host/.netrc",
	}
	lookup := func(name string) (string, bool) {
		value, ok := host[name]
		return value, ok
	}
	env := containerEnv("/cache/praetor/devcontainer-home", lookup)
	for _, want := range []string{
		"HOME=/cache/praetor/devcontainer-home", "GOFLAGS=-tags=integration -modcacherw", "GOPROXY=https://proxy.corp.example",
		"GOPRIVATE=git.corp.example/*", "GONOSUMDB=git.corp.example", "GOTOOLCHAIN=local", "HTTPS_PROXY=http://proxy:3128",
		"https_proxy=http://proxy:3128", "NO_PROXY=", DevcontainerEnv + "=off",
	} {
		if !slices.Contains(env, want) {
			t.Errorf("container env %q lacks %q", env, want)
		}
	}
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		if slices.Contains([]string{"GITHUB_TOKEN", "SSH_AUTH_SOCK", "NETRC"}, name) || entry == "HOME=/home/host" {
			t.Errorf("%q must not cross into the container", entry)
		}
	}
	if bare := containerEnv("/h", func(string) (string, bool) { return "", false }); !slices.Contains(bare, "GOFLAGS=-modcacherw") ||
		len(bare) != 4 {
		t.Errorf("a host setting nothing gets the gate's four variables alone, got %q", bare)
	}

	repo, _ := devcontainerRepo(t)
	runtime := newFakeRuntime("go", "gcc")
	cfg := devcontainerConfig(t, repo, runtime)
	t.Setenv("GOPROXY", "https://proxy.corp.example")
	if err := resolveExecution(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := runPrefetchStage(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	for _, call := range runtime.inside("go") {
		if !slices.Contains(call.runArgs, "GOPROXY=https://proxy.corp.example") {
			t.Errorf("go %q ran without the host's GOPROXY: %q", call.args, call.runArgs)
		}
	}
}

// TestContainerCPUBudget preserves only explicit limits accepted by the Go runtime.
func TestContainerCPUBudget(t *testing.T) {
	bare := containerEnv("/h", func(string) (string, bool) { return "", false })
	for _, value := range []string{"1", "2", "2147483647", "", "0", "-1", "1.5", "2147483648"} {
		env := containerEnv("/h", func(name string) (string, bool) {
			if name == "GOMAXPROCS" {
				return value, true
			}
			return "", false
		})
		want := bare
		if value == "1" || value == "2" || value == "2147483647" {
			want = append(slices.Clone(bare), "GOMAXPROCS="+value)
		}
		if !slices.Equal(env, want) {
			t.Errorf("GOMAXPROCS=%q: got %q, want %q", value, env, want)
		}
	}
}

// dockerStandIn is a docker that answers every command and, when DOCKER_STAND_IN_RECORD names a
// directory, records that it was asked.
const dockerStandIn = `package main

import (
	"os"
	"path/filepath"
)

func main() {
	if dir := os.Getenv("DOCKER_STAND_IN_RECORD"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, "asked"), []byte("docker"), 0o600); err != nil {
			os.Exit(2)
		}
	}
}
`

// A dry run builds nothing, so its plan reserves no image build and asks no container runtime;
// the same repository planned for a real run asks docker and reserves the build.
func TestPlanRunDryRunAsksNoRuntime(t *testing.T) {
	if hostMachine().GOOS == "windows" {
		t.Skip("a Windows host runs the toolchain stages on the host and asks no runtime for any run")
	}
	repo, _ := devcontainerRepo(t)
	isolateUserCache(t)
	bin, record := t.TempDir(), t.TempDir()
	testsupport.BuildExecutable(t, bin, "docker", dockerStandIn)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DOCKER_STAND_IN_RECORD", record)
	t.Setenv(DevcontainerEnv, "")
	asked := filepath.Join(record, "asked")
	if dry := PlanRun(repo, true); dry.Budget.Devcontainer != 0 || util.FileExists(asked) ||
		!strings.Contains(dry.execution.reason, "dry run") || strings.Contains(dry.Budget.String(), "devcontainer") {
		t.Errorf("a dry run must reserve nothing and ask no runtime: %+v, asked %v", dry.Budget, util.FileExists(asked))
	}
	if real := PlanRun(repo, false); real.Budget.Devcontainer != devcontainer.ImageBuildTimeout || !util.FileExists(asked) {
		t.Errorf("a real run must ask docker and reserve the build: %+v, asked %v", real.Budget, util.FileExists(asked))
	}
}

// The pipeline started under a RunPlan's deadline builds the image that plan reserved time for,
// even when the runtime could no longer be found by then; a plan made for another kind of run
// (a dry run) is not reused, and the run plans afresh.
func TestPipelineReusesTheRunPlan(t *testing.T) {
	if hostMachine().GOOS == "windows" {
		t.Skip("a Windows host plans no devcontainer, so there is no plan to carry")
	}
	repo, _ := devcontainerRepo(t)
	fake := newFakeRuntime("go", "gcc")
	cfg := devcontainerConfig(t, repo, fake)
	bin := t.TempDir()
	testsupport.BuildExecutable(t, bin, "docker", dockerStandIn)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	plan := PlanRun(repo, false)
	if plan.Budget.Devcontainer == 0 {
		t.Fatalf("the fixture must plan a build: %+v", plan.Budget)
	}
	cfg.lookPath = func(name string) (string, error) { return "", errors.New(name + " is gone") }
	ctx, cancel := plan.WithDeadline(t.Context())
	defer cancel()
	if err := resolveExecution(ctx, cfg); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if exec := cfg.rep.Execution; exec.Environment != executionDevcontainer || len(fake.built) != 1 {
		t.Errorf("the run must build the planned image: %+v, builds %q", exec, fake.built)
	}

	other := devcontainerConfig(t, repo, newFakeRuntime("go"))
	other.lookPath = cfg.lookPath
	dryCtx, dryCancel := PlanRun(repo, true).WithDeadline(t.Context())
	defer dryCancel()
	if err := resolveExecution(dryCtx, other); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if exec := other.rep.Execution; exec.Environment != executionHost || !strings.Contains(exec.Reason, "neither docker nor podman") {
		t.Errorf("a dry run's plan must not be reused for a real run: %+v", exec)
	}
}

func TestPlanRunDoesNotWriteGoStateToMovedHome(t *testing.T) {
	if hostMachine().GOOS != "linux" {
		t.Skip("the regression fixture exercises Linux HOME and XDG_CONFIG_HOME defaults")
	}
	home := t.TempDir()
	isolateGoHome(t, home)
	repo := newHermeticGitRepo(t)
	commitFile(t, repo, "go.mod", "module gating.test\n\ngo 1.27\n")
	commitFile(t, repo, "root.go", "package gating\n")

	plan := PlanRun(repo, true)
	if plan.Budget.Suites != 1 {
		t.Fatalf("fixture must exercise one Go package suite: %+v", plan.Budget)
	}

	var leaked []string
	err := filepath.WalkDir(home, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			rel, err := filepath.Rel(home, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "go/telemetry/local") || strings.HasPrefix(rel, "go/telemetry/upload") ||
				rel == "go/pkg/mod" || rel == ".cache/go-build" ||
				strings.HasSuffix(rel, "/go-build") || strings.HasSuffix(rel, "/pkg/mod") {
				leaked = append(leaked, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk isolated HOME: %v", err)
	}
	if len(leaked) != 0 {
		t.Fatalf("PlanRun left Go state in isolated HOME %q: %v", home, leaked)
	}
}

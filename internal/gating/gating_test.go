package gating

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/govuln"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/lockdown"
	"github.com/cordanaLLM/praetor/internal/sentinel"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// recordedCommand captures one invocation made through the injected command runner.
type recordedCommand struct {
	dir  string
	name string
	args []string
}

// fakeRunner returns a command runner that records invocations and replays outcomes.
func fakeRunner(recorded *[]recordedCommand, out string, err error) commandRunner {
	return func(_ context.Context, dir, name string, args ...string) (string, error) {
		*recorded = append(*recorded, recordedCommand{dir: dir, name: name, args: args})
		// The race stage asks the toolchain whether the detector can build before it
		// runs anything. These cases are about the stage, not about the host they run
		// on, so the probe is answered as a capable toolchain would answer it; the
		// probe's own behaviour is covered in race_availability_test.go. Without this
		// the stage would skip and every assertion below would pass vacuously.
		if name == "go" && len(args) == 2 && args[0] == "env" {
			switch args[1] {
			case "CGO_ENABLED":
				return "1\n", nil
			case "CC":
				return "gcc\n", nil
			case "GOVERSION":
				return testGoRelease, nil
			}
		}
		// Package-aware stages list before running their tool. Unless the case fails every
		// command, answer the package probe with one package so these tests exercise the
		// stage command rather than the empty-module skip; empty-list behavior is tested below.
		if name == "go" && len(args) == 5 && args[0] == "list" && args[1] == "-find" &&
			args[2] == "-f" && args[3] == "{{.ImportPath}}" && args[4] == "./..." && err == nil {
			return "example.test/pkg\n", nil
		}
		// The security stage parses govulncheck's JSON stream (internal/govuln), and output
		// without its configuration is no verdict. Unless the case fails every command,
		// govulncheck answers as a clean symbol scan does; the gate's own verdicts are
		// covered in internal/govuln and security_vex_test.go.
		if name == govuln.DefaultScanner && err == nil {
			return cleanGovulnStream, nil
		}
		return out, err
	}
}

// testGoRelease is the toolchain version the fake runners report to the vulnerability gate.
const testGoRelease = "go1.27.1"

// answerGoVersion answers the vulnerability gate's `go env GOVERSION` with testGoRelease, the
// version cleanGovulnStream reports, and hands every other command to run.
func answerGoVersion(run commandRunner) commandRunner {
	return func(ctx context.Context, dir, name string, args ...string) (string, error) {
		if name == "go" && slices.Equal(args, []string{"env", "GOVERSION"}) {
			return testGoRelease, nil
		}
		return run(ctx, dir, name, args...)
	}
}

// cleanGovulnStream is the stream govulncheck v1.8.0 prints for a symbol scan that finds nothing:
// its configuration alone.
const cleanGovulnStream = `{"config": {"protocol_version": "v1.0.0", "scanner_name": "govulncheck", ` +
	`"scanner_version": "v1.8.0", "go_version": "go1.27.1", "scan_level": "symbol", "scan_mode": "source"}}`

// testInvocations returns only the race-detector runs, filtering out the toolchain
// capability probe the stage performs first. The probe is part of the stage, not a
// test run, and counting it would make these cases assert the wrong thing.
func testInvocations(recorded []recordedCommand) []recordedCommand {
	runs := make([]recordedCommand, 0, len(recorded))
	for i := 0; i < len(recorded); i++ {
		if len(recorded[i].args) > 0 && recorded[i].args[0] == "test" {
			runs = append(runs, recorded[i])
		}
	}
	return runs
}

// newTestConfig builds a stage configuration whose seams never touch the real toolchain.
func newTestConfig(t *testing.T, repoDir string, dryRun bool) (*stageConfig, *[]recordedCommand) {
	t.Helper()
	recorded := &[]recordedCommand{}
	rep := &PipelineReport{Stages: make([]StageResult, 0, maxStages)}
	return &stageConfig{
		// Most stage fixtures model a platform without namespaces; Linux isolation
		// cases opt in explicitly and inspect -exec through the injected runner.
		goos:       "darwin",
		repoDir:    repoDir,
		dryRun:     dryRun,
		run:        fakeRunner(recorded, "", nil),
		lookPath:   func(name string) (string, error) { return "/usr/bin/" + name, nil },
		rep:        rep,
		boundStage: withStageBound,
		// A test run that praetorctl admit started is no admitted gate run.
		admittedLimits: func(context.Context) (*admission.ScopeLimits, error) { return nil, nil },
		inspectTree:    cleanTree(rep),
		// Stage fixtures do not all need a Git checkout. Tests that exercise discovery
		// explicitly replace this seam with apiassets.TrackedModuleFiles.
		moduleDiscovery: func(context.Context, string) ([]string, error) {
			if util.FileExists(filepath.Join(repoDir, "go.mod")) {
				return []string{"go.mod"}, nil
			}
			return nil, nil
		},
		scopesAvailable: func(context.Context) (bool, string) { return false, "test harness does not start user scopes" },
		hostReader: func(context.Context) (sentinel.HostStats, error) {
			return sentinel.HostStats{RAMTotalBytes: 64 * (1 << 30), RAMFreeBytes: 32 * (1 << 30), SwapMeasured: true, SwapFreeBytes: 32 * (1 << 30)}, nil
		},
	}, recorded
}

// cleanTree answers every tree inspection as a clean tree at rep's recorded commit, so a stage
// fixture need not be a repository. The real inspection is covered in tree_test.go.
func cleanTree(rep *PipelineReport) func(context.Context, string) treeState {
	return func(context.Context, string) treeState { return treeState{commit: rep.CommitSHA} }
}

// newGoModuleDir writes a minimal dependency-free Go module. Its go.mod names no go version on
// purpose: a go directive newer than the host's toolchain makes the go command fetch that
// toolchain, or fail under GOTOOLCHAIN=local, so the one case that runs the real go command
// on this fixture would depend on the machine it runs on (#306).
func newGoModuleDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.test\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	return dir
}

// newHermeticGitRepo creates an isolated git repository with a single commit, using a
// sandboxed git configuration so no developer configuration is read or written.
func newHermeticGitRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git not available: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("fixture\n"), 0o600); err != nil {
		t.Fatalf("seed file: %v", err)
	}
	env := testsupport.HermeticGitEnv(t)
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"},
		{"add", "README.md"},
		{"commit", "-q", "-m", "fixture"},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		cmdCtx, envErr := util.WithCommandEnvironment(ctx, env)
		if envErr != nil {
			cancel()
			t.Fatal(envErr)
		}
		out, err := util.RunGit(cmdCtx, dir, args...)
		cancel()
		if err != nil {
			t.Skipf("git %v failed in sandbox: %v (%s)", args, err, out)
		}
	}
	return dir
}

// goModRunner returns a command runner that records every invocation and fails the `go mod`
// subcommand named failing with failure, printing diagnostic as that command's output. An empty
// failing fails nothing.
func goModRunner(recorded *[]recordedCommand, failing, diagnostic string, failure error) commandRunner {
	return func(_ context.Context, dir, name string, args ...string) (string, error) {
		*recorded = append(*recorded, recordedCommand{dir: dir, name: name, args: args})
		if failing != "" && len(args) == 2 && args[1] == failing {
			return diagnostic, failure
		}
		return "", nil
	}
}

// The prefetch runs through the injected runner, as every other stage does, so what it asks
// of the toolchain is asserted here and no go command runs: the outcome cannot depend on the
// go on PATH, on the toolchain a go.mod names or on a network fetch (#306).
func TestPrefetchDependencies_3D(t *testing.T) {
	goDir := newGoModuleDir(t)

	// Positive: verify, then download, both in the repository and both under a deadline no
	// later than the prefetch bound, although the caller's context carries none (HISS-02).
	var recorded []recordedCommand
	record := goModRunner(&recorded, "", "", nil)
	unbounded := 0
	bounded := func(ctx context.Context, dir, name string, args ...string) (string, error) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > DefaultPrefetchTimeout {
			unbounded++
		}
		return record(ctx, dir, name, args...)
	}
	rep, err := prefetchDependencies(context.Background(), goDir, bounded)
	if err != nil {
		t.Fatalf("prefetch of a dependency-free module failed: %v", err)
	}
	if !rep.VerifiedDependencies || rep.Skipped {
		t.Errorf("expected VerifiedDependencies=true and Skipped=false, got %+v", rep)
	}
	want := []recordedCommand{
		{dir: goDir, name: "go", args: []string{"mod", "verify"}},
		{dir: goDir, name: "go", args: []string{"mod", "download"}},
	}
	if !reflect.DeepEqual(recorded, want) {
		t.Errorf("prefetch ran %+v, want %+v", recorded, want)
	}
	if unbounded != 0 {
		t.Errorf("%d of %d commands ran without the %s prefetch bound", unbounded, len(recorded), DefaultPrefetchTimeout)
	}

	// Negative: a failing command fails the prefetch with its own reason, output and error
	// identity, and a failed verification downloads nothing.
	exit := errors.New("exit status 1")
	for _, tc := range []struct {
		failing string
		ran     int
		want    string
	}{
		{failing: "verify", ran: 1, want: "dependency verification failed: checksum mismatch (exit status 1)"},
		{failing: "download", ran: 2, want: "dependency download failed: checksum mismatch (exit status 1)"},
	} {
		var ran []recordedCommand
		rep, err := prefetchDependencies(context.Background(), goDir, goModRunner(&ran, tc.failing, "checksum mismatch", exit))
		if rep != nil || !errors.Is(err, exit) || err.Error() != tc.want {
			t.Errorf("go mod %s failing: got report %+v and error %v, want error %q", tc.failing, rep, err, tc.want)
		}
		if len(ran) != tc.ran {
			t.Errorf("go mod %s failing: %d commands ran, want %d: %+v", tc.failing, len(ran), tc.ran, ran)
		}
	}
}

// A prefetch that is refused, or has no module to fetch, starts no command at all.
func TestPrefetchDependencies_Boundary_RunsNothing(t *testing.T) {
	goDir := newGoModuleDir(t)
	var recorded []recordedCommand
	run := goModRunner(&recorded, "", "", nil)

	// Negative: a cancelled context is refused, and the refusal carries the cancellation.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if rep, err := prefetchDependencies(cancelled, goDir, run); rep != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled context: got report %+v and error %v, want context.Canceled", rep, err)
	}

	// Boundary: a nil context is refused instead of dereferenced.
	rep, err := prefetchDependencies(nil, goDir, run) //nolint:staticcheck // exercising the documented nil-context contract
	if rep != nil || err == nil || !strings.Contains(err.Error(), "context cannot be nil") {
		t.Errorf("nil context: got report %+v and error %v", rep, err)
	}

	// Boundary: the exported entry point discovers module presence instead of inspecting an
	// untracked root go.mod itself.
	rep, err = PrefetchDependencies(context.Background(), t.TempDir())
	if err != nil || rep == nil || !rep.Skipped || rep.VerifiedDependencies {
		t.Errorf("untracked directory: got report %+v and error %v, want a skipped report", rep, err)
	}

	if len(recorded) != 0 {
		t.Errorf("a refused or skipped prefetch ran %+v", recorded)
	}
}

// The exported entry point binds the real command runner, so one case runs the go command
// itself. It is hermetic by construction rather than by luck (#306): the fixture names no go
// version and requires nothing, and testsupport.OfflineGoEnv turns the proxy, the checksum
// database, the toolchain switch and the host's own go settings off. The negative half proves
// that isolation is in force: a go.mod asking for a toolchain no machine has is refused by
// the installed one, not fetched.
func TestPrefetchDependencies_RealToolchain(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go is not on PATH; this case exists to run the real go command: %v", err)
	}
	// The offline environment is the host's filtered one plus its own settings, and a command
	// environment is bounded (util.WithCommandEnvironment). A host that exports more variables
	// than the bound cannot run this case; say so rather than fail on the host's shell.
	ctx, err := util.WithCommandEnvironment(t.Context(), testsupport.OfflineGoEnv(t))
	if err != nil {
		t.Skipf("the host environment does not fit a bounded command environment: %v", err)
	}

	// Positive: go mod verify and go mod download succeed, and leave the manifest alone.
	goDir := newHermeticGitRepo(t)
	commitFile(t, goDir, "go.mod", "module example.test\n")
	rep, err := PrefetchDependencies(ctx, goDir)
	if err != nil {
		t.Fatalf("prefetch of a dependency-free module failed: %v", err)
	}
	if !rep.VerifiedDependencies || rep.Skipped {
		t.Errorf("expected VerifiedDependencies=true and Skipped=false, got %+v", rep)
	}
	if manifest, err := os.ReadFile(filepath.Join(goDir, "go.mod")); err != nil || string(manifest) != "module example.test\n" {
		t.Errorf("prefetch rewrote go.mod: %q (err %v)", manifest, err)
	}

	// Negative: the go command's refusal reaches the caller as a verification failure that
	// carries the command's own reason.
	newer := newHermeticGitRepo(t)
	commitFile(t, newer, "go.mod", "module example.test\n\ngo 1.999\n")
	rep, err = PrefetchDependencies(ctx, newer)
	if rep != nil || err == nil || !strings.Contains(err.Error(), "dependency verification failed") ||
		!strings.Contains(err.Error(), "GOTOOLCHAIN=local") {
		t.Errorf("a go directive the installed toolchain cannot satisfy: got report %+v and error %v", rep, err)
	}
}

func TestPrefetchDependencies_Boundary_NonGoRepository(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// A Rust or Python repository adopted by praetor has no go.mod. The stage must skip,
	// not reject the repository.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname=\"x\"\n"), 0o600); err != nil {
		t.Fatalf("seed Cargo.toml: %v", err)
	}

	rep, err := PrefetchDependencies(ctx, dir)
	if err != nil {
		t.Fatalf("expected a non-Go repository to be skipped, got: %v", err)
	}
	if !rep.Skipped || rep.VerifiedDependencies {
		t.Errorf("expected Skipped=true and VerifiedDependencies=false, got %+v", rep)
	}
}

func TestVerifyLockfiles_3D(t *testing.T) {
	// Positive: both files present and non-empty.
	ok := t.TempDir()
	writeFile(t, filepath.Join(ok, ".standards.yaml"), "version: 1\n")
	writeFile(t, filepath.Join(ok, ".standards.lock"), "version: 1\n")
	if err := VerifyLockfiles(ok); err != nil {
		t.Fatalf("expected lockfiles to verify, got: %v", err)
	}

	// Negative: nothing at all, then manifest only.
	tmpDir := t.TempDir()
	if err := VerifyLockfiles(tmpDir); err == nil {
		t.Errorf("expected error for missing lockfiles in empty dir, got nil")
	}
	writeFile(t, filepath.Join(tmpDir, ".standards.yaml"), "version: 1\n")
	if err := VerifyLockfiles(tmpDir); err == nil {
		t.Errorf("expected error when .standards.lock is missing, got nil")
	}

	// Boundary: zero-byte files exist but carry no content.
	empty := t.TempDir()
	writeFile(t, filepath.Join(empty, ".standards.yaml"), "")
	writeFile(t, filepath.Join(empty, ".standards.lock"), "")
	err := VerifyLockfiles(empty)
	if !errors.Is(err, ErrLockfileEmpty) {
		t.Errorf("expected ErrLockfileEmpty for a zero-byte manifest, got %v", err)
	}

	// Boundary: a repository path containing glob metacharacters must be stat'ed
	// literally, never matched as a pattern.
	globRoot := filepath.Join(t.TempDir(), "proj[v2]")
	if err := os.MkdirAll(globRoot, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	writeFile(t, filepath.Join(globRoot, ".standards.yaml"), "version: 1\n")
	writeFile(t, filepath.Join(globRoot, ".standards.lock"), "version: 1\n")
	if err := VerifyLockfiles(globRoot); err != nil {
		t.Errorf("expected a path with glob metacharacters to verify, got: %v", err)
	}

	// Boundary: a directory in place of the manifest is not a valid manifest.
	dirAsFile := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dirAsFile, ".standards.yaml"), 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := VerifyLockfiles(dirAsFile); err == nil {
		t.Error("expected an error when the manifest path is a directory")
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("create the directory of %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// wantSkip asserts that a stage reported a skip with the given verdict and returns its reason.
func wantSkip(t *testing.T, err error, want StageStatus) string {
	t.Helper()
	skip, ok := errors.AsType[*stageSkip](err)
	if !ok {
		t.Fatalf("expected a %s verdict, got error %v", want, err)
	}
	if skip.status != want {
		t.Fatalf("expected a %s verdict, got %s (%s)", want, skip.status, skip.reason)
	}
	return skip.reason
}

func TestExecuteStage_3D(t *testing.T) {
	cfg, _ := newTestConfig(t, t.TempDir(), false)
	ctx := context.Background()

	// Positive: a passing stage records its message.
	pass := stage{"Pass", func(context.Context, *stageConfig) (string, error) { return "0 infractions", nil }}
	if err := executeStage(ctx, pass, cfg); err != nil {
		t.Fatalf("passing stage returned %v", err)
	}
	if got := cfg.rep.Stages[0]; got.Status != StagePassed || got.Message != "0 infractions" {
		t.Errorf("unexpected stage result: %+v", got)
	}

	// Negative: a failing stage records the error and propagates it.
	boom := errors.New("boom")
	fail := stage{"Fail", func(context.Context, *stageConfig) (string, error) { return "", boom }}
	if err := executeStage(ctx, fail, cfg); !errors.Is(err, boom) {
		t.Fatalf("expected the stage error to propagate, got %v", err)
	}
	if got := cfg.rep.Stages[1]; got.Status != StageFailed || !got.Failed() || got.Message != "boom" {
		t.Errorf("unexpected failing stage result: %+v", got)
	}

	// Boundary: an empty message on success leaves Message empty.
	quiet := stage{"Quiet", func(context.Context, *stageConfig) (string, error) { return "", nil }}
	if err := executeStage(ctx, quiet, cfg); err != nil {
		t.Fatalf("quiet stage returned %v", err)
	}
	if got := cfg.rep.Stages[2]; got.Status != StagePassed || got.Message != "" {
		t.Errorf("unexpected quiet stage result: %+v", got)
	}
}

// A stage that ran nothing is recorded as skipped or not applicable, never as passed, and it
// does not stop the pipeline. Before StageStatus both of these recorded Passed=true.
func TestExecuteStage_SkipVerdicts(t *testing.T) {
	cfg, _ := newTestConfig(t, t.TempDir(), false)
	ctx := context.Background()

	cases := []struct {
		fn     func(context.Context, *stageConfig) (string, error)
		status StageStatus
		reason string
	}{
		{func(context.Context, *stageConfig) (string, error) { return "", skipped("dry run: nothing ran") }, StageSkipped, "dry run: nothing ran"},
		{func(context.Context, *stageConfig) (string, error) { return "", notApplicable("no go.mod") }, StageNotApplicable, "no go.mod"},
	}
	for i, tc := range cases {
		if err := executeStage(ctx, stage{"Skip", tc.fn}, cfg); err != nil {
			t.Fatalf("case %d: a skip must not stop the pipeline, got %v", i, err)
		}
		got := cfg.rep.Stages[i]
		if got.Status != tc.status || got.Message != tc.reason || got.Failed() {
			t.Errorf("case %d: got %+v, want status %s and reason %q", i, got, tc.status, tc.reason)
		}
	}

	// Boundary: the verdict reaches the JSON report as a status string, and no passed field
	// survives to be read as a pass.
	raw, err := json.Marshal(cfg.rep.Stages[0])
	if err != nil {
		t.Fatalf("marshal stage: %v", err)
	}
	if !strings.Contains(string(raw), `"status":"skipped"`) || strings.Contains(string(raw), `"passed"`) {
		t.Errorf("stage JSON must carry the status and no passed bool: %s", raw)
	}
}

type scannerRestoreCase struct{ binary, pkg, fallback string }

// TestRequireScannerRestore_3D tests requireScanner returns pinned or fallback restore guides.
func TestRequireScannerRestore_3D(t *testing.T) {
	for _, pinned := range []bool{true, false} {
		for _, scanner := range []scannerRestoreCase{
			{"govulncheck", "golang.org/x/vuln/cmd/govulncheck", flavor.GovulnInstallGuide},
			{"gosec", "github.com/securego/gosec/v2/cmd/gosec", flavor.GosecInstallGuide},
		} {
			t.Run(fmt.Sprintf("%s/pinned=%v", scanner.binary, pinned), func(t *testing.T) {
				assertScannerRestore(t, pinned, scanner)
			})
		}
	}
}

// assertScannerRestore asserts missing scanner errors carry the expected restore command.
func assertScannerRestore(t *testing.T, pinned bool, scanner scannerRestoreCase) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "repo with spaces")
	if pinned {
		module := strings.TrimSuffix(scanner.pkg, "/cmd/"+scanner.binary)
		version := "v1.0.0"
		if strings.HasSuffix(module, "/v2") {
			version = "v2.0.0" // the go command refuses a version that does not fit the path
		}
		writeFile(t, filepath.Join(root, "tools/go/go.mod"), "module fixture\nrequire "+module+" "+version+"\n")
	}
	cfg, _ := newTestConfig(t, root, false)
	cfg.run = util.RunCommand // the go command reads the tools module
	cfg.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	_, err := requireScanner(t.Context(), cfg, scanner.binary, scanner.fallback)
	if !errors.Is(err, ErrMissingScanner) {
		t.Fatalf("missing scanner must fail closed: %v", err)
	}
	want := scanner.fallback
	if pinned {
		want = flavor.ScannerInstallGuide(root, scanner.binary, scanner.fallback)
		if strings.Contains(err.Error(), "@latest") {
			t.Errorf("pinned restore floats: %v", err)
		}
	}
	if !strings.Contains(err.Error(), scanner.binary+" not found on PATH ("+want+")") {
		t.Errorf("missing restore %q: %v", want, err)
	}
	cfg.lookPath = func(string) (string, error) { return "/stub/" + scanner.binary, nil }
	if _, err := requireScanner(t.Context(), cfg, scanner.binary, scanner.fallback); err != nil {
		t.Errorf("present scanner refused: %v", err)
	}
}

// The security stage runs both scanners with the pinned configuration, fails when one is missing, reports a finding or lacks
// that configuration, and does not apply without a Go module. A dry run starts neither.
func TestRunSecurityStage_3D(t *testing.T) {
	ctx := context.Background()

	// Positive: both scanners present, gosec invoked with the pinned configuration and
	// generated files excluded because they are not reviewable source.
	goDir := newGoModuleDir(t)
	writeFile(t, filepath.Join(goDir, GosecConfigFile), "{\"global\":{}}\n")
	cfg, recorded := newTestConfig(t, goDir, false)
	cfg.run = answerGoVersion(func(ctx context.Context, dir, name string, args ...string) (string, error) {
		*recorded = append(*recorded, recordedCommand{dir: dir, name: name, args: args})
		switch name {
		case "go":
			return goDir + "\n", nil
		case govuln.DefaultScanner:
			return cleanGovulnStream, nil
		}
		return "", nil
	})
	if _, err := runSecurityStage(ctx, cfg); err != nil {
		t.Fatalf("security stage failed: %v", err)
	}
	if len(*recorded) != 3 {
		t.Fatalf("expected package listing, govulncheck and gosec to run, recorded %+v", *recorded)
	}
	gosecArgs := strings.Join((*recorded)[2].args, " ")
	if (*recorded)[2].name != "gosec" || gosecArgs != "-fmt=json -conf "+GosecConfigFile+" ." {
		t.Errorf("unexpected gosec invocation: %s %s", (*recorded)[2].name, gosecArgs)
	}
	if strings.Contains(gosecArgs, "-exclude=") {
		t.Errorf("gosec must not exclude security rules, got: %s", gosecArgs)
	}

	// Negative: a missing scanner fails the stage instead of passing with nothing run.
	missing, _ := newTestConfig(t, goDir, false)
	missing.lookPath = func(string) (string, error) { return "", errors.New("not found") }
	if _, err := runSecurityStage(ctx, missing); !errors.Is(err, ErrMissingScanner) {
		t.Errorf("expected ErrMissingScanner, got %v", err)
	}

	// Negative: a scanner that reports findings fails the stage.
	failing, _ := newTestConfig(t, goDir, false)
	failRecorded := &[]recordedCommand{}
	failing.run = fakeRunner(failRecorded, "G304 findings", errors.New("exit status 1"))
	if _, err := runSecurityStage(ctx, failing); err == nil {
		t.Error("expected the stage to fail when a scanner reports findings")
	}

	// Negative: the pinned gosec configuration is mandatory and names the remedy.
	noConf := newGoModuleDir(t)
	noConfCfg, _ := newTestConfig(t, noConf, false)
	const wantMissingGosec = ".gosec.json is missing: the security gate refuses to run gosec without its pinned configuration; run praetorctl adopt to write it"
	if _, err := runSecurityStage(ctx, noConfCfg); err == nil || err.Error() != wantMissingGosec {
		t.Errorf("expected missing-%s error naming praetorctl adopt: got %v, want %q", GosecConfigFile, err, wantMissingGosec)
	}

	// Boundary: a repository without go.mod reports the Go scanners not applicable.
	nonGo, nonGoRecorded := newTestConfig(t, t.TempDir(), false)
	_, err := runSecurityStage(ctx, nonGo)
	if reason := wantSkip(t, err, StageNotApplicable); !strings.Contains(reason, "no go.mod") || len(*nonGoRecorded) != 0 {
		t.Errorf("expected a no-go.mod reason and no commands, got %q / %+v", reason, *nonGoRecorded)
	}

	// Boundary: a dry run lists no packages and starts neither scanner, even where both are
	// installed and the configuration is present.
	dry, dryRecorded := newTestConfig(t, goDir, true)
	_, err = runSecurityStage(ctx, dry)
	if reason := wantSkip(t, err, StageSkipped); !strings.Contains(reason, "dry run") || len(*dryRecorded) != 0 {
		t.Errorf("a dry run must run no scanner, got %q / %+v", reason, *dryRecorded)
	}
}

// writeLockfiles gives dir the non-empty manifest and lockfile the prefetch stage requires.
func writeLockfiles(t *testing.T, dir string) {
	t.Helper()
	writeFile(t, filepath.Join(dir, ".standards.yaml"), "version: 1\n")
	writeFile(t, filepath.Join(dir, ".standards.lock"), "version: 1\n")
}

// The prefetch stage runs go mod verify and go mod download through the stage runner, and a
// dry run runs neither: download writes the module cache and can reach the network.
func TestRunPrefetchStage_3D(t *testing.T) {
	ctx := context.Background()
	goDir := newGoModuleDir(t)
	writeLockfiles(t, goDir)

	// Positive: a real run verifies and downloads, in that order, in the repository.
	cfg, recorded := newTestConfig(t, goDir, false)
	if _, err := runPrefetchStage(ctx, cfg); err != nil {
		t.Fatalf("prefetch stage failed: %v", err)
	}
	var got []string
	for _, c := range *recorded {
		got = append(got, c.name+" "+strings.Join(c.args, " "))
	}
	if strings.Join(got, "; ") != "go mod verify; go mod download" {
		t.Errorf("unexpected prefetch commands: %v", got)
	}

	// Negative: a dry run verifies the lockfiles and runs no go command.
	dry, dryRecorded := newTestConfig(t, goDir, true)
	_, err := runPrefetchStage(ctx, dry)
	if reason := wantSkip(t, err, StageSkipped); !strings.Contains(reason, "lockfiles verified") || len(*dryRecorded) != 0 {
		t.Errorf("a dry run must run no go command, got %q / %+v", reason, *dryRecorded)
	}

	// Negative: a dry run still fails on a missing lockfile; the read-only check still runs.
	noLock, _ := newTestConfig(t, newGoModuleDir(t), true)
	if _, err := runPrefetchStage(ctx, noLock); err == nil || errors.As(err, new(*stageSkip)) {
		t.Errorf("a dry run must still reject missing lockfiles, got %v", err)
	}

	// Boundary: without a go.mod the stage is not applicable, dry run or not.
	nonGoDir := t.TempDir()
	writeLockfiles(t, nonGoDir)
	for _, dryRun := range []bool{false, true} {
		nonGo, nonGoRecorded := newTestConfig(t, nonGoDir, dryRun)
		_, err := runPrefetchStage(ctx, nonGo)
		if reason := wantSkip(t, err, StageNotApplicable); !strings.Contains(reason, "no go.mod") || len(*nonGoRecorded) != 0 {
			t.Errorf("dry run %v: got %q / %+v", dryRun, reason, *nonGoRecorded)
		}
	}
}

// A whole dry run changes nothing: it records the mutating and network stages as skipped,
// runs the read-only ones for real, and invokes no command at all.
func TestExecuteStages_DryRunInvokesNoCommand(t *testing.T) {
	repo := goLibraryRepo(t, nil)
	cfg, recorded := newTestConfig(t, repo, true)

	if err := executeStages(context.Background(), cfg); err != nil {
		t.Fatalf("dry run rejected a conforming repository: %v (%+v)", err, cfg.rep.Stages)
	}
	if len(*recorded) != 0 {
		t.Fatalf("a dry run invoked commands: %+v", *recorded)
	}
	want := map[string]StageStatus{
		"Prefetch & Lockfiles":   StageSkipped,
		"HISS Invariant Scan":    StagePassed,
		"Security & SCA Scan":    StageSkipped,
		"Flavor Conformance":     StagePassed,
		"Race-Detector Tests":    StageSkipped,
		"Declared Verification":  StageNotApplicable,
		"Ed25519 Exit-0 Receipt": StageSkipped,
	}
	if len(cfg.rep.Stages) != len(want) {
		t.Fatalf("expected %d stages, got %+v", len(want), cfg.rep.Stages)
	}
	for _, s := range cfg.rep.Stages {
		if s.Status != want[s.Name] {
			t.Errorf("stage %s: status %s, want %s", s.Name, s.Status, want[s.Name])
		}
	}
	if _, err := os.Stat(filepath.Join(repo, ReceiptFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a dry run wrote a receipt: %v", err)
	}
}

func TestRunHissStage_3D(t *testing.T) {
	ctx := context.Background()

	// A fixture with one legacy infraction the scanner reports.
	repoDir := t.TempDir()
	writeFile(t, filepath.Join(repoDir, "legacy.go"),
		"package legacy\n\nfunc boom() {\n\tpanic(\"legacy debt\")\n}\n")

	scan, err := hiss.Scan(ctx, repoDir, hiss.ScanOptions{Cap: 1000, MaxFuncLOC: 60})
	if err != nil {
		t.Fatalf("hiss scan: %v", err)
	}
	if scan.TotalInfractions == 0 {
		t.Skip("fixture produced no infractions; scanner rules changed")
	}

	// Negative: no baseline recorded, so the legacy debt is a new violation, and the rejection
	// names it as [rule] file:line rather than only counting it. The stage traces no finding to
	// a code change, so it says the baseline does not record it rather than that the push
	// introduced it (#599).
	cfg, _ := newTestConfig(t, repoDir, false)
	_, err = runHissStage(ctx, cfg)
	if err == nil {
		t.Fatal("expected unbaselined infractions to fail the stage")
	}
	first := scan.Violations[0]
	named := fmt.Sprintf("[%s] %s:%d", first.RuleID, first.FilePath, first.LineNumber)
	if !strings.Contains(err.Error(), named) || !strings.Contains(err.Error(), "(not in the baseline)") {
		t.Errorf("the rejection must name %q, got %q", named, err)
	}

	// Positive: with the debt recorded in .standards-baseline.json the ratchet passes,
	// which is what lets an adopted brownfield repository push at all.
	base := &baseline.Baseline{Version: 1, Infractions: hiss.ConvertToBaseline(scan.Violations)}
	if err := baseline.SaveBaseline(filepath.Join(repoDir, ".standards-baseline.json"), base); err != nil {
		t.Fatalf("save baseline: %v", err)
	}
	msg, err := runHissStage(ctx, cfg)
	if err != nil {
		t.Fatalf("expected baselined debt to pass the ratchet, got %v", err)
	}
	if !strings.Contains(msg, "recorded in .standards-baseline.json") {
		t.Errorf("expected a ratchet summary message, got %q", msg)
	}

	// Boundary: a clean repository with an empty baseline passes.
	clean, _ := newTestConfig(t, t.TempDir(), false)
	if _, err := runHissStage(ctx, clean); err != nil {
		t.Errorf("expected a clean tree to pass, got %v", err)
	}
}

func TestRunTestStage_3D(t *testing.T) {
	ctx := context.Background()

	// Boundary: a dry run executes nothing and says so.
	dry, dryRecorded := newTestConfig(t, t.TempDir(), true)
	_, err := dry.runTestStageForTest(ctx)
	if reason := wantSkip(t, err, StageNotApplicable); !strings.Contains(reason, "no go.mod") || len(*dryRecorded) != 0 {
		t.Errorf("dry run executed work: %q / %+v", reason, *dryRecorded)
	}

	// Negative: a directory that is not a git repository cannot yield an isolated
	// worktree, and the stage must fail rather than test the live tree. It carries a
	// go.mod so the stage reaches worktree creation instead of skipping as non-Go.
	notGitDir := t.TempDir()
	seedGoModule(t, notGitDir)
	notGit, notGitRecorded := newTestConfig(t, notGitDir, false)
	if _, err := notGit.runTestStageForTest(ctx); err == nil {
		t.Error("expected worktree creation failure to fail the stage")
	}
	if runs := testInvocations(*notGitRecorded); len(runs) != 0 {
		t.Errorf("no test command may run without an isolated worktree, got %+v", runs)
	}

	// Positive: the race detector runs inside the worktree, not in the repository.
	repoDir := newHermeticGitRepo(t)
	seedGoModule(t, repoDir)
	cfg, recorded := newTestConfig(t, repoDir, false)
	if _, err := runTestStage(ctx, cfg); err != nil {
		t.Fatalf("test stage failed: %v", err)
	}
	runs := testInvocations(*recorded)
	if len(runs) != 1 {
		t.Fatalf("expected exactly one test invocation, got %+v", runs)
	}
	invocation := runs[0]
	wantArgs := "test -race -timeout " + EnvRunBudget(repoDir, false).StageBound.String() + " ./..."
	if invocation.name != "go" || strings.Join(invocation.args, " ") != wantArgs {
		t.Errorf("expected 'go %s', got %s %v", wantArgs, invocation.name, invocation.args)
	}
	if invocation.dir == repoDir || !strings.Contains(invocation.dir, "worktrees") {
		t.Errorf("tests must run in the isolated worktree, ran in %s", invocation.dir)
	}

	// Negative: a failing test run fails the stage and names the worktree.
	failDir := newHermeticGitRepo(t)
	seedGoModule(t, failDir)
	failing, _ := newTestConfig(t, failDir, false)
	failRecorded := &[]recordedCommand{}
	failing.run = fakeRunner(failRecorded, "FAIL example.test", errors.New("exit status 1"))
	if _, err := runTestStage(ctx, failing); err == nil {
		t.Error("expected a failing test run to fail the stage")
	}
}

// runTestStageForTest is a readability shim so the table above reads as stage calls.
func (c *stageConfig) runTestStageForTest(ctx context.Context) (string, error) {
	return runTestStage(ctx, c)
}

func TestRunReceiptStage_Boundary_DryRunMintsNothing(t *testing.T) {
	repoDir := t.TempDir()
	cfg, _ := newTestConfig(t, repoDir, true)
	cfg.rep.DryRun = true

	_, err := runReceiptStage(context.Background(), cfg)
	if reason := wantSkip(t, err, StageSkipped); !strings.Contains(reason, "no Exit-0 receipt") {
		t.Errorf("expected an explicit dry-run note, got %q", reason)
	}
	if cfg.rep.ReceiptSignature != "" || cfg.rep.ReceiptPath != "" {
		t.Errorf("dry run produced receipt metadata: %+v", cfg.rep)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ReceiptFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dry run wrote a receipt file: %v", err)
	}
}

func TestRunReceiptStage_Positive_SignsRealStageOutput(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// APPDATA and LOCALAPPDATA are set alongside the POSIX pair because
	// os.UserConfigDir reads APPDATA on Windows. Without them this sandbox held on
	// POSIX only, and a keygen case wrote to the real per-user key file -- silently
	// destroying a developer's signing key on every test run (HISS-21).
	t.Setenv("APPDATA", home)
	t.Setenv("LOCALAPPDATA", home)

	pub, priv, err := lockdown.GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	t.Setenv(lockdown.SigningKeyEnv, hex.EncodeToString(priv.Seed()))

	repoDir := t.TempDir()
	cfg, _ := newTestConfig(t, repoDir, false)
	cfg.rep.Repository = "acme/widget"
	cfg.rep.CommitSHA = "0123456789abcdef0123456789abcdef01234567"
	cfg.rep.WorktreeClean = true
	cfg.rep.Stages = append(cfg.rep.Stages,
		StageResult{Name: "Prefetch & Lockfiles", Status: StagePassed},
		StageResult{Name: "HISS Invariant Scan", Status: StagePassed, Message: "0 infractions within the 0 baselined limit"},
	)
	// The Go prefetch recorded above ran, which is what lets the receipt stage sign at all.
	cfg.verified = []string{languageGo}

	msg, err := runReceiptStage(context.Background(), cfg)
	if err != nil {
		t.Fatalf("receipt stage failed: %v", err)
	}
	if !strings.Contains(msg, ReceiptFileName) {
		t.Errorf("expected the receipt path in the stage message, got %q", msg)
	}

	rf, err := lockdown.LoadReceiptFile(filepath.Join(repoDir, ReceiptFileName))
	if err != nil {
		t.Fatalf("LoadReceiptFile: %v", err)
	}
	// The receipt must verify against the pinned key and the real concatenated output,
	// which is what makes it evidence rather than decoration, and it must pass the gate
	// output version check `gate verify` and `forge validate-pr` apply.
	if err := lockdown.VerifyPinnedReceiptFile(rf, pub); err != nil {
		t.Fatalf("written receipt does not verify: %v", err)
	}
	if rf.GateOutput != string(cfg.rep.StageOutput()) {
		t.Errorf("receipt gate output does not match the report:\n%q", rf.GateOutput)
	}
	if !strings.Contains(rf.GateOutput, "HISS Invariant Scan") {
		t.Errorf("stage results are missing from the signed output:\n%s", rf.GateOutput)
	}
	if rf.Repository != "acme/widget" || rf.CommitSHA != cfg.rep.CommitSHA {
		t.Errorf("receipt identity = %s@%s, want acme/widget@%s", rf.Repository, rf.CommitSHA, cfg.rep.CommitSHA)
	}

	// Any later edit to the recorded stage results invalidates the signature, including
	// relabelling a stage that passed as one that was skipped.
	cfg.rep.Stages[0].Status = StageSkipped
	if err := lockdown.VerifyPinnedReceipt(&rf.ExecutionReceipt, pub, cfg.rep.StageOutput()); err == nil {
		t.Error("expected a mutated stage list to invalidate the receipt")
	}
}

func TestRunReceiptStage_Negative_NoSigningKey(t *testing.T) {
	// Sandbox the key lookup so the developer's own key is never used. XDG_CONFIG_HOME
	// and HOME cover POSIX only: os.UserConfigDir reads APPDATA on Windows, so without
	// it this case reached the real per-user key and passed for the wrong reason --
	// the key was refused by the mode check rather than absent. Once that check stopped
	// refusing every Windows key, the omission surfaced as a failure here (HISS-21).
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", home)
	t.Setenv("LOCALAPPDATA", home)
	t.Setenv("PRAETOR_RECEIPT_KEY", "")

	repoDir := t.TempDir()
	cfg, _ := newTestConfig(t, repoDir, false)
	// A clean tree and a language that was verified, so the refusal below is the missing key's
	// and neither the tree's nor the empty verification's.
	cfg.rep.WorktreeClean = true
	cfg.verified = []string{languageGo}
	_, err := runReceiptStage(context.Background(), cfg)
	if err == nil || errors.Is(err, ErrUncleanTree) || errors.Is(err, ErrNothingVerified) {
		t.Fatalf("expected the receipt stage to fail closed on the missing signing key, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, ReceiptFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a keyless run wrote a receipt: %v", err)
	}
}

func TestStageOutput_3D(t *testing.T) {
	rep := &PipelineReport{
		Repository:    "acme/widget",
		CommitSHA:     "deadbeef",
		WorktreeClean: true,
		Stages: []StageResult{
			{Name: "Prefetch & Lockfiles", Status: StagePassed},
			{Name: "HISS Invariant Scan", Status: StagePassed, Message: "0 infractions\nwithin limit"},
		},
	}

	// Positive: the rendering is pinned byte for byte. This is the payload the receipt signs
	// and gate verify re-reads, so the order of the header lines, the order of the stages,
	// the separators and the final newline are all part of the contract. Comparing two calls
	// with each other, as this case used to, holds for any rendering at all (#345).
	const golden = "praetor-gate-output/v2\n" +
		"repository\tacme/widget\n" +
		"commit_sha\tdeadbeef\n" +
		"worktree_clean\ttrue\n" +
		"dry_run\tfalse\n" +
		"stage\tPrefetch & Lockfiles\tpassed\t\n" +
		"stage\tHISS Invariant Scan\tpassed\t0 infractions within limit\n"
	first := string(rep.StageOutput())
	if first != golden {
		t.Errorf("stage output changed:\n got %q\nwant %q", first, golden)
	}
	// Where the toolchain stages ran is a header line: it sits after dry_run and before the
	// first stage, which is where a reader of the header stops.
	withExecution := *rep
	withExecution.Execution = hostExecution("no devcontainer")
	executionGolden := strings.Replace(golden, "dry_run\tfalse\n", "dry_run\tfalse\nexecution\thost\treason=no devcontainer\n", 1)
	if got := string(withExecution.StageOutput()); got != executionGolden {
		t.Errorf("the execution line must be the last header line and the only addition:\n got %q\nwant %q", got, executionGolden)
	}
	for _, want := range []string{"repository\tacme/widget", "commit_sha\tdeadbeef", "worktree_clean\ttrue", "dry_run\tfalse"} {
		if !strings.Contains(first, want) {
			t.Errorf("stage output missing %q:\n%s", want, first)
		}
	}
	// Multi-line stage messages are flattened so the signed payload stays line-oriented.
	if strings.Contains(first, "0 infractions\nwithin limit") {
		t.Errorf("stage messages must be flattened:\n%s", first)
	}

	if !strings.Contains(first, "stage\tPrefetch & Lockfiles\tpassed\t") {
		t.Errorf("stage lines must carry the verdict:\n%s", first)
	}

	// Negative: a stage that did not run changes the signed payload and says so. With a
	// passed bool, a skipped stage and a passed one rendered the same line.
	rep.Stages[0].Status = StageSkipped
	skippedOutput := string(rep.StageOutput())
	if skippedOutput == first || !strings.Contains(skippedOutput, "stage\tPrefetch & Lockfiles\tskipped\t") {
		t.Errorf("a skipped stage must be signed as skipped:\n%s", skippedOutput)
	}
	rep.Stages[0].Status = StageNotApplicable
	if string(rep.StageOutput()) == skippedOutput {
		t.Error("not applicable and skipped must sign differently")
	}

	// Boundary: an empty report still renders a complete header, under the v2 version.
	empty := (&PipelineReport{}).StageOutput()
	if !strings.HasPrefix(string(empty), lockdown.GateOutputVersion+"\n") || lockdown.GateOutputVersion != "praetor-gate-output/v2" {
		t.Errorf("unexpected empty-report output: %q", string(empty))
	}
}

func TestRunGatedPipeline_Negative_And_Boundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Negative: a directory without lockfiles is rejected at the first stage and no
	// later stage is attempted.
	tmpDir := t.TempDir()
	negRep, err := RunGatedPipeline(ctx, tmpDir, RunOptions{DryRun: true})
	if err != nil {
		t.Fatalf("expected pipeline to return a report, not err: %v", err)
	}
	if negRep.Status != StatusRejected {
		t.Errorf("expected StatusRejected for empty dir, got %s", negRep.Status)
	}
	if len(negRep.Stages) != 1 || !negRep.Stages[0].Failed() {
		t.Errorf("expected rejection at stage 1, got %+v", negRep.Stages)
	}
	if negRep.ReceiptSignature != "" {
		t.Error("a rejected pipeline must not carry a receipt signature")
	}
	if negRep.Repository == "." || negRep.Repository == ".." {
		t.Errorf("repository identity must not be a bare path element, got %q", negRep.Repository)
	}

	// Boundary: Nil Context
	if _, nilErr := RunGatedPipeline(nil, tmpDir, RunOptions{DryRun: true}); nilErr == nil { //nolint:staticcheck // exercising the documented nil-context contract
		t.Error("expected error for nil context, got nil")
	}

	// Boundary: an already cancelled context is refused before any stage runs.
	cancelled, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, cancelErr := RunGatedPipeline(cancelled, tmpDir, RunOptions{DryRun: true}); cancelErr == nil {
		t.Error("expected error for a cancelled context, got nil")
	}
}

// A pnpm/TypeScript repository adopted by praetor has no go.mod. The race-detector
// stage must skip it, exactly as the prefetch and security stages do, rather than
// failing the whole pipeline with "directory prefix . does not contain main module".
func TestRunTestStage_Boundary_NonGoRepository(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{\"name\":\"x\"}\n"), 0o600); err != nil {
		t.Fatalf("seed package.json: %v", err)
	}

	ran := false
	cfg := &stageConfig{
		repoDir:         dir,
		moduleDiscovery: func(context.Context, string) ([]string, error) { return nil, nil },
		run: func(context.Context, string, string, ...string) (string, error) {
			ran = true
			return "", nil
		},
	}

	_, err := runTestStage(ctx, cfg)
	if reason := wantSkip(t, err, StageNotApplicable); reason != "no go.mod: Go race-detector tests skipped" {
		t.Errorf("unexpected skip message: %q", reason)
	}
	if ran {
		t.Error("go test was executed in a repository with no go.mod")
	}
}

// seedGoModule writes a minimal go.mod so a fixture is recognised as a Go repository.
// The prefetch, security and test stages all skip where there is none, so a fixture
// exercising the Go path has to declare a module.
func seedGoModule(t *testing.T, dir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module gating.test\n\ngo 1.27\n"), 0o600); err != nil {
		t.Fatalf("seed go.mod: %v", err)
	}
}

func TestExecuteStage_SkipUnderExpiredCtx(t *testing.T) {
	cfg, _ := newTestConfig(t, t.TempDir(), false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	fn := func(context.Context, *stageConfig) (string, error) {
		return "", skipped("dry run: nothing ran")
	}

	if err := executeStage(ctx, stage{"Skip", fn}, cfg); err == nil || !strings.Contains(err.Error(), "fired first") {
		t.Fatalf("a skip under expired ctx must fail the stage as a cut, got %v", err)
	}
	got := cfg.rep.Stages[0]
	if got.Status != StageFailed || !strings.Contains(got.Message, "fired first") {
		t.Errorf("got %+v, want status %s and cut message", got, StageFailed)
	}
}

func TestRunReceiptStage_CancelledContext(t *testing.T) {
	cfg, _ := newTestConfig(t, t.TempDir(), false)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := runReceiptStage(ctx, cfg)
	if err == nil || !strings.Contains(err.Error(), "context cancelled before receipt could be minted") {
		t.Errorf("expected cancellation error, got %v", err)
	}
}

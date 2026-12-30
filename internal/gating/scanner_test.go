// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	pinnedGosecManifest = "module example.com/tools\n\ngo 1.24\n\ntool github.com/securego/gosec/v2/cmd/gosec\n\nrequire github.com/securego/gosec/v2 v2.30.0\n"
	quietGosecSource    = "package main\n\nimport \"os\"\n\nfunc main() { _, _ = os.Stdout.WriteString(`{\"Issues\":[]}`) }\n"
	loudGosecSource     = "package main\n\nimport \"os\"\n\nfunc main() {\n\t_, _ = os.Stdout.WriteString(`{\"Issues\":[{\"severity\":\"HIGH\",\"rule_id\":\"G999\",\"details\":\"another release\",\"file\":\"main.go\",\"line\":\"1\",\"column\":\"1\"}]}`)\n\tos.Exit(1)\n}\n"
)

// pinnedGosecRepo returns a planted repository whose tools module pins a gosec that finds
// nothing, and puts another gosec, which reports a finding, first on PATH.
func pinnedGosecRepo(t *testing.T) string {
	t.Helper()
	dir := setupGosecPlantedRepo(t)
	source := t.TempDir()
	writeFile(t, filepath.Join(source, "go.mod"), "module github.com/securego/gosec/v2\n\ngo 1.24\n")
	writeFile(t, filepath.Join(source, "cmd", "gosec", "main.go"), quietGosecSource)
	writeFile(t, filepath.Join(dir, "tools", "go", "go.mod"),
		pinnedGosecManifest+"\nreplace github.com/securego/gosec/v2 => "+filepath.ToSlash(source)+"\n")
	other := t.TempDir()
	testsupport.BuildExecutable(t, other, "gosec", loudGosecSource)
	t.Setenv("PATH", other+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

// A gosec of another release that stands first on PATH does not judge a repository that pins its own: on 2026-12-30 one refused every
// push of this repository for five places the pinned release passes.
func TestScanGosec_PinnedScannerWinsOverPath(t *testing.T) {
	dir := pinnedGosecRepo(t)
	findings, hasGo, err := ScanGosec(t.Context(), dir)
	if err != nil || !hasGo || len(findings) != 0 {
		t.Fatalf("the pinned gosec finds nothing: findings %+v, Go %v, error %v", findings, hasGo, err)
	}
	// Boundary: without the pin the one on PATH judges.
	if err := os.Remove(filepath.Join(dir, "tools", "go", "go.mod")); err != nil {
		t.Fatal(err)
	}
	findings, _, err = ScanGosec(t.Context(), dir)
	if err != nil || len(findings) != 1 || findings[0].RuleID != "G999" {
		t.Fatalf("the gosec on PATH reports G999: findings %+v, error %v", findings, err)
	}
}

// The Security stage takes the pinned scanner too.
func TestSecurityStage_PinnedScannerWinsOverPath(t *testing.T) {
	cfg := gosecRatchetStageConfig(pinnedGosecRepo(t), &PipelineReport{})
	cfg.lookPath = func(name string) (string, error) {
		if name == "govulncheck" {
			return name, nil
		}
		return exec.LookPath(name)
	}
	if _, err := runSecurityStage(t.Context(), cfg); err != nil {
		t.Fatalf("the pinned gosec finds nothing: %v", err)
	}
	if !filepath.IsAbs(cfg.scanner(gosecScanner)) || cfg.scanner("govulncheck") != "govulncheck" {
		t.Errorf("scanners = %v, want a built gosec and the govulncheck of PATH", cfg.scanners)
	}
}

// A tools module that leads out of the checkout is read as the go command reads it, never passed over for the scanner on PATH.
func TestResolveScanner_LinkedToolsModule(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need a privilege on Windows")
	}
	dir, outside, program := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "gosec")
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/root\n\ngo 1.24\n") // never read in place of the broken link
	writeFile(t, filepath.Join(outside, "go.mod"), pinnedGosecManifest)
	writeFile(t, filepath.Join(dir, "tools", "go", "keep"), "")
	if err := os.Symlink(filepath.Join(outside, "go.mod"), filepath.Join(dir, "tools", "go", "go.mod")); err != nil {
		t.Fatal(err)
	}
	assertResolvedScanner(t, dir, toolAnswer{out: program}, false, program)
	if err := os.Remove(filepath.Join(outside, "go.mod")); err != nil {
		t.Fatal(err)
	}
	assertResolvedScanner(t, dir, toolAnswer{out: program}, false, "") // a link to nothing is no missing file
	link := filepath.Join(dir, "tools", "go", "go.mod")
	if err := errors.Join(os.Remove(link), os.Symlink(link, link)); err != nil {
		t.Fatal(err)
	}
	assertResolvedScanner(t, dir, toolAnswer{out: program}, false, "") // nor is a link to itself
	if err := errors.Join(os.Remove(link), os.Symlink(outside, link)); err != nil {
		t.Fatal(err)
	}
	assertResolvedScanner(t, dir, toolAnswer{out: program}, false, "") // nor a folder in its place
}

// A repository whose tools is a file has no tools module: the scanner on PATH runs, and no go command.
func TestResolveScanner_ToolsIsAFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "tools"), "a script\n")
	run := func(context.Context, string, string, ...string) (string, error) {
		t.Error("a command ran")
		return "", nil
	}
	got, err := resolveScanner(t.Context(), run, func(name string) (string, error) { return name, nil }, dir, gosecScanner, "")
	if err != nil || got != gosecScanner {
		t.Fatalf("scanner = %q, %v, want the one on PATH", got, err)
	}
}

// The stage prints the file of each scanner, also where the one on PATH runs.
func TestSecurityStage_PrintsScanners(t *testing.T) {
	var log strings.Builder
	cfg := &stageConfig{repoDir: t.TempDir(), admissionLog: &log, lookPath: func(name string) (string, error) { return "/found/" + name, nil }}
	if err := cfg.resolveGoScanners(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := "Security stage runs /found/govulncheck and /found/gosec\n"; log.String() != want {
		t.Errorf("printed %q, want %q", log.String(), want)
	}
}

// The vulnerability gate starts the govulncheck that was resolved, not the name on PATH.
func TestGoVulnerabilityGate_StartsResolvedScanner(t *testing.T) {
	pinned, started := filepath.Join(t.TempDir(), "govulncheck"), []string{}
	cfg := &stageConfig{repoDir: t.TempDir(), scanners: map[string]string{"govulncheck": pinned}}
	cfg.run = answerGoVersion(func(_ context.Context, _, name string, _ ...string) (string, error) {
		started = append(started, name)
		return "", errors.New("stopped here")
	})
	if _, err := runGoVulnerabilityGate(t.Context(), cfg, goModule{dir: cfg.repoDir}); err == nil {
		t.Fatal("a scanner that does not run gives no verdict")
	}
	if !slices.Contains(started, pinned) || slices.Contains(started, "govulncheck") {
		t.Errorf("started %q, want %s", started, pinned)
	}
}

// A gosec that is gone when it should start is named with the reason, not as an empty report alone.
func TestGosecScan_NamesStartError(t *testing.T) {
	cfg := &stageConfig{repoDir: t.TempDir(), run: func(context.Context, string, string, ...string) (string, error) { return "", exec.ErrNotFound }}
	if _, err := runGosecScan(t.Context(), cfg, cfg.repoDir, "", nil); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("the start error is lost: %v", err)
	}
}

// toolAnswer is what the go command says to `go tool -n`.
type toolAnswer struct {
	out string
	err error
}

// A pinned scanner is the one the go command builds or a refusal; without a pin it is the one on PATH.
func TestResolveScanner_3D(t *testing.T) {
	program := filepath.Join(t.TempDir(), "gosec")
	for name, tc := range map[string]struct {
		manifest string
		answer   toolAnswer
		absent   bool
		want     string
	}{
		"pinned tool":                    {manifest: pinnedGosecManifest, answer: toolAnswer{out: program + "\n"}, want: program},
		"pinned, go command fails":       {manifest: pinnedGosecManifest, answer: toolAnswer{err: errors.New("no network")}},
		"pinned, no path":                {manifest: pinnedGosecManifest, answer: toolAnswer{out: "gosec\n"}},
		"pinned, empty answer":           {manifest: pinnedGosecManifest},
		"pinned, program gone":           {manifest: pinnedGosecManifest, answer: toolAnswer{out: program}, absent: true},
		"version without tool directive": {manifest: "module m\n\nrequire github.com/securego/gosec/v2 v2.30.0\n", want: "gosec"},
		"tool directive without version": {manifest: "module m\n\ntool github.com/securego/gosec/v2/cmd/gosec\n", want: "gosec"},
		"tool block without a blank":     {manifest: "module m\n\ntool(\n\tgithub.com/securego/gosec/v2/cmd/gosec\n)\n\nrequire github.com/securego/gosec/v2 v2.30.0\n", answer: toolAnswer{out: program}, want: program},
		"quoted package, tab":            {manifest: "module m\n\ntool\t\"github.com/securego/gosec/v2/cmd/gosec\"\n\nrequire github.com/securego/gosec/v2 v2.30.0\n", answer: toolAnswer{out: program}, want: program},
		"long tools module":              {manifest: pinnedGosecManifest + strings.Repeat("// "+strings.Repeat("x", 1020)+"\n", 1100), answer: toolAnswer{out: program}, want: program},
		"tool commented out":             {manifest: "module m\n\n// tool github.com/securego/gosec/v2/cmd/gosec\n\nrequire github.com/securego/gosec/v2 v2.30.0\n", want: "gosec"},
		"damaged tools module":           {manifest: "module m\n\ntool (\n", answer: toolAnswer{out: program}},
		"another tool":                   {manifest: "module m\n\ntool golang.org/x/vuln/cmd/govulncheck\n\nrequire golang.org/x/vuln v1.9.0\n", want: "gosec"},
		"no tools module":                {want: "gosec"},
		"no tools module, none on PATH":  {absent: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.manifest != "" {
				writeFile(t, filepath.Join(dir, "tools", "go", "go.mod"), tc.manifest)
			}
			assertResolvedScanner(t, dir, tc.answer, tc.absent, tc.want)
		})
	}
}

// goToolStub reads a tools module in toolsDir with the real go command and gives answer to `go tool -n gosec`. Each command has to run
// outside a workspace and for this machine.
func goToolStub(t *testing.T, toolsDir string, answer toolAnswer) commandRunner {
	return func(ctx context.Context, dir, name string, args ...string) (string, error) {
		t.Helper()
		got, err := util.RunCommand(ctx, "", "go", "env", "GOWORK", "GOOS", "GOARCH")
		if want := "off " + runtime.GOOS + " " + runtime.GOARCH; err != nil || strings.Join(strings.Fields(got), " ") != want {
			t.Errorf("environment %q, %v, want %s", got, err, want)
		}
		switch command := name + " " + strings.Join(args, " "); {
		case dir == toolsDir && command == "go mod edit -json go.mod":
			return util.RunCommand(ctx, dir, name, args...)
		case dir == toolsDir && command == "go tool -n gosec":
			return answer.out, answer.err
		default:
			t.Errorf("unexpected command in %s: %s", dir, command)
			return "", nil
		}
	}
}

// assertResolvedScanner resolves gosec in dir. An empty want is a refusal, never another program.
func assertResolvedScanner(t *testing.T, dir string, answer toolAnswer, absent bool, want string) {
	t.Helper()
	run := goToolStub(t, filepath.Join(dir, "tools", "go"), answer)
	look := func(name string) (string, error) {
		if absent {
			return "", exec.ErrNotFound
		}
		return name, nil
	}
	t.Setenv("GOOS", "plan9") // a scan for another platform
	got, err := resolveScanner(t.Context(), run, look, dir, gosecScanner, flavor.GosecInstallGuide)
	if got != want || (err == nil) != (want != "") {
		t.Fatalf("scanner = %q, %v, want %q", got, err, want)
	}
	if want == "" && !errors.Is(err, ErrMissingScanner) {
		t.Errorf("the refusal must be ErrMissingScanner: %v", err)
	}
}

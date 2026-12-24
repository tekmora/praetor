// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/toolpins"
	"go.yaml.in/yaml/v3"
)

// scannerlessPath is a PATH folder holding the tools the generated pre-push security job needs
// and no govulncheck: praetorctl, served by this test binary, and links to sh's and git's
// companions.
func scannerlessPath(t *testing.T) string {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	stub := writeFixtureFile(t, dir, "praetorctl", "#!/bin/sh\n"+
		adoptProcessArgs+"=\"$(printf '%s\\n' \"$@\")\" exec '"+binary+"' '"+adoptProcessRun+"'\n")
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
	if err := os.Chmod(stub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"sh", "git", "go", "sed", "tr", "cut", "head"} {
		found, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s is required: %v", tool, err)
		}
		if err := os.Symlink(found, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// generatedSecurityJob is the run line of the pre-push security job of root's lefthook.yml.
func generatedSecurityJob(t *testing.T, root string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "lefthook.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]struct {
		Commands map[string]struct {
			Run string `yaml:"run"`
		} `yaml:"commands"`
	}
	if err := yaml.Unmarshal(data, &config); err != nil {
		// A top-level key that is no hook (none is generated today) would fail here.
		t.Fatalf("parse lefthook.yml: %v", err)
	}
	run := config["pre-push"].Commands["security"].Run
	if run == "" {
		t.Fatalf("lefthook.yml has no pre-push security job:\n%s", data)
	}
	return run
}

// Positive and Negative (#2251): in an adopted repository without a Go module the generated
// pre-push security job passes without govulncheck and says the scan does not apply; the same
// repository with a go.mod is refused, the message naming the tool and an install command that
// works outside the engine's checkout.
func TestAdoptedSecurityJob_PositiveNegative_ScannerOnlyForAGoModule(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stubs required")
	}
	root, _ := adoptedRepository(t, map[string]string{"README.md": "# Demo\n", "app.py": "print('x')\n"})
	job := generatedSecurityJob(t, root)
	t.Setenv("PATH", scannerlessPath(t))
	t.Setenv("GOFLAGS", "-p=1")

	code, out := runProcess(t, root, "sh", "-c", job)
	if code != 0 || !strings.Contains(out, "no tracked Go modules, skipping") {
		t.Fatalf("without go.mod: exit %d, want 0 and the not-applicable report\n%s", code, out)
	}

	writeFixtureFile(t, root, "go.mod", "module example.com/demo\n\ngo 1.24\n")
	writeFixtureFile(t, root, "main.go", "package main\n\nfunc main() {}\n")
	if out, err := runFixtureGit(t, root, testsupport.HermeticGitEnv(t), "add", "go.mod", "main.go"); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}
	code, out = runProcess(t, root, "sh", "-c", job)
	hint := "\ngo install golang.org/x/vuln/cmd/govulncheck@" + toolpins.GovulnVersion + "\n"
	if code == 0 || !strings.Contains(out, "govulncheck is not installed") || !strings.Contains(out, hint) {
		t.Fatalf("with go.mod: exit %d, want a refusal naming govulncheck and %q\n%s", code, hint, out)
	}
}

// Positive, Negative and Boundary (#2251): only a missing default scanner is answered with the
// install command, which stands on a line of its own; another scanner command and another failure
// get no advice.
func TestInstallAdvice_PositiveNegativeBoundary(t *testing.T) {
	missing := fmt.Errorf("scan: %w", exec.ErrNotFound)
	want := "govuln: govulncheck is not installed. Install it, in the directory of this run, with:\n" + flavor.GovulnInstallGuide + "\n"
	for _, scanner := range [][]string{nil, {"govulncheck"}} {
		if got := installAdvice(t.TempDir(), scanner, missing); got != want {
			t.Errorf("scanner %q: %q, want %q", scanner, got, want)
		}
	}
	if got := installAdvice(t.TempDir(), []string{"go", "tool", "-modfile=tools/go/go.mod", "govulncheck"}, missing); got != "" {
		t.Errorf("a pinned scanner command: %q", got)
	}
	if got := installAdvice(t.TempDir(), nil, errors.New("no network")); got != "" {
		t.Errorf("another failure: %q", got)
	}
}

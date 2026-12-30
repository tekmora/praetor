// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// TestPinnedShfmtIsTheToolModuleVersion puts another program called shfmt first on PATH: the
// returned one still reports the version tools/go/go.mod pins.
func TestPinnedShfmtIsTheToolModuleVersion(t *testing.T) {
	root, err := findRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(root, "tools", "go", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	pin := regexp.MustCompile(`(?m)^\s*(?:require )?mvdan\.cc/sh/v3 (v\S+)`).FindSubmatch(manifest)
	if pin == nil {
		t.Fatal("tools/go/go.mod pins no mvdan.cc/sh/v3")
	}
	dir := t.TempDir()
	BuildExecutable(t, dir, "shfmt", "package main\n\nfunc main() { println(\"v0.0.0\") }\n")
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	got, err := util.RunCommand(DeadlineContext(t), "", PinnedShfmt(t), "--version")
	if err != nil || strings.TrimSpace(got) != string(pin[1]) {
		t.Errorf("shfmt --version: %q, %v; want %s", got, err, pin[1])
	}
}

// TestBuildPinnedToolRefusesACommandTheToolModuleDoesNotPin: no program is returned for a
// package the tool module does not hold, and the error names the tool.
func TestBuildPinnedToolRefusesACommandTheToolModuleDoesNotPin(t *testing.T) {
	got, err := buildPinnedTool(DeadlineContext(t), t.TempDir(), "absent", "example.invalid/absent/cmd/absent")
	if err == nil || got != "" || !strings.Contains(err.Error(), "absent") {
		t.Errorf("got %q, %v; want an error naming the tool", got, err)
	}
}

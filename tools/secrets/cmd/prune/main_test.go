// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/secretscan"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/tools/secrets"
)

// TestPruneAllowance checks that pruning reports the reason and preserves every other baseline entry.
func TestPruneAllowance(t *testing.T) {
	t.Chdir(filepath.Join("..", ".."))
	dir := secrets.BuildCleanRepo(t)
	path := filepath.Join(dir, secretscan.BaselineFile)
	kept := baseline.Infraction{RuleID: "HISS-04", FilePath: "main.go", Fingerprint: "kept"}
	base := &baseline.Baseline{Version: 1, Infractions: []baseline.Infraction{
		kept, {RuleID: secretscan.BaselineRuleID, FilePath: "old.py", Fingerprint: "reviewed"},
		{RuleID: secretscan.BaselineRuleID, FilePath: "other.py", Fingerprint: "other"},
	}}
	if err := baseline.SaveBaseline(path, base); err != nil {
		t.Fatal(err)
	}
	checkInvalidPruneFlags(t, dir)
	args := []string{"--path=" + dir, "--prune=reviewed", "--reason=squashed branch"}
	t.Run("missing scanner", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		checkMissingScanner(t, path, args)
	})

	bin := t.TempDir()
	testsupport.BuildFakeGitleaks(t, bin)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	var out bytes.Buffer
	err := run(args, &out)
	if err != nil || !strings.Contains(out.String(), "reviewed") || !strings.Contains(out.String(), "squashed branch") {
		t.Fatalf("missing audit output: %v %q", err, out.String())
	}
	got, err := baseline.LoadBaseline(path)
	if err != nil || len(got.Infractions) != 2 || got.Infractions[0] != kept || got.Infractions[1] != base.Infractions[2] {
		t.Fatalf("unexpected debt after prune: %+v %v", got, err)
	}
}

// checkMissingScanner verifies that a failed scanner lookup leaves the baseline and audit output untouched.
func checkMissingScanner(t *testing.T, path string, args []string) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = run(args, &out)
	lookup, ok := errors.AsType[*exec.Error](err)
	if !ok || lookup.Name != secretscan.DefaultScanner || !errors.Is(err, exec.ErrNotFound) {
		t.Errorf("expected %q lookup failure, got %v", secretscan.DefaultScanner, err)
	}
	if out.Len() != 0 {
		t.Errorf("unexpected audit output on refusal: %q", out.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("baseline changed on refusal: %v", err)
	}
}

// checkInvalidPruneFlags checks that incomplete or ambiguous requests fail without reporting a removal.
func checkInvalidPruneFlags(t *testing.T, dir string) {
	t.Helper()
	var out bytes.Buffer
	for _, args := range [][]string{
		{"--reason=ignored"}, {"--prune=reviewed"}, {"--prune=reviewed", "--reason=  "},
		{"--prune=reviewed", "--reason=x", "extra"}, {"--prune=reviewed", "--prune=other", "--reason=x"},
	} {
		if err := run(append([]string{"--path=" + dir}, args...), &out); err == nil || out.Len() != 0 {
			t.Fatalf("accepted %q: %v %q", args, err, out.String())
		}
	}
}

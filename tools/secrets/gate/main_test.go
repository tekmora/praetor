//go:build secretsgate

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/tools/secrets"
)

// TestReportGateResultWriteFailure checks that a lost report cannot produce a complete verdict.
func TestReportGateResultWriteFailure(t *testing.T) {
	reader, broken := io.Pipe()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	blocked := Result{Blocking: []Finding{{File: "sample.go"}}}
	for _, tc := range []struct {
		result Result
		writer io.Writer
		want   int
	}{
		{Result{}, io.Discard, exitPass},
		{blocked, io.Discard, exitFinding},
		{Result{}, broken, exitIncomplete},
		{blocked, broken, exitIncomplete},
	} {
		if got := reportGateResult(tc.result, tc.writer, tc.writer); got != tc.want {
			t.Errorf("failed=%t writer=%T: exit %d, want %d", tc.result.Failed(), tc.writer, got, tc.want)
		}
	}
}

// TestGateWalkDiagnostic requires Git's own cause even when no scanner is installed.
func TestGateWalkDiagnostic(t *testing.T) {
	t.Chdir(filepath.Join("..", "..", ".."))
	dir, commit := secrets.BuildDetachedHeadLeakRepo(t)
	path := filepath.Join(dir, ".git", "objects", commit[:2], commit[2:])
	if err := os.Rename(path, path+".missing"); err != nil {
		t.Fatal(err)
	}
	var diagnostic bytes.Buffer
	status := runGate([]string{"-path", dir}, io.Discard, &diagnostic)
	if status != exitIncomplete || !strings.Contains(diagnostic.String(), "git rev-list") || !strings.Contains(diagnostic.String(), "fatal:") {
		t.Fatalf("exit %d, want Git's missing-object diagnostic: %s", status, diagnostic.String())
	}
}

// TestGateCanary requires a witnessed control and refuses a blind scanner.
func TestGateCanary(t *testing.T) {
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	t.Chdir(filepath.Join("..", "..", ".."))
	dir := secrets.BuildCleanRepo(t)
	for _, blind := range []bool{false, true} {
		bin := t.TempDir()
		if blind {
			testsupport.BuildFakeGitleaks(t, bin)
		} else {
			secrets.BuildHistoryScanner(t, bin, "[]")
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		var diagnostic bytes.Buffer
		status := runGate([]string{"-path", dir}, io.Discard, &diagnostic)
		if blind && (status != exitIncomplete || !strings.Contains(diagnostic.String(), "canary")) || !blind && status != exitPass {
			t.Fatalf("blind=%t: exit %d: %s", blind, status, diagnostic.String())
		}
	}
}

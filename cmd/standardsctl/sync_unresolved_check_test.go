// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// Positive and Boundary (#2250): sync names a job only a run can name once, also when it reads
// the workflows a second time for the forge, and writes neither ruleset with its name. Negative:
// a workflow the file shows in full is named by neither run.
func TestSync_UnresolvableJobNameIsWarnedOnce(t *testing.T) {
	f := newSyncValidationFixture(t)
	writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", "on: pull_request\njobs:\n  wheels:\n"+
		"    name: Build ${{ github.ref }}\n  gate:\n    name: CI success\n")
	if err := os.Remove(filepath.Join(f.dir, forge.RepositoryRulesetPath)); err != nil {
		t.Fatal(err)
	}
	env := initGitFixture(t, f.dir)
	if out, err := runFixtureGit(t, f.dir, env, "remote", "add", "origin", "https://github.com/acme/widgets.git"); err != nil {
		t.Fatalf("remote add: %v (%s)", err, out)
	}
	const named = `[WARN] .github/workflows/ci.yml: job "wheels" is not a required status check`
	stub := &forgeStub{}
	srv := httptest.NewServer(stub.handler())
	t.Cleanup(srv.Close)
	for label, args := range map[string][]string{
		"local":  {"--config=" + f.manifestPath},
		"remote": {"--config=" + f.manifestPath, "--remote", "--token=ghp_x", "--endpoint=" + srv.URL},
	} {
		out, err := runSyncCmd(t, args...)
		if err != nil || strings.Count(out, named) != 1 {
			t.Fatalf("%s sync: %v, warnings %d, want 1:\n%s", label, err, strings.Count(out, named), out)
		}
	}
	if remote := stub.storedRuleset(t, 1); strings.Contains(remote, "Build ") || !strings.Contains(remote, "CI success") {
		t.Errorf("GitHub ruleset: %s", remote)
	}

	writeFixtureFile(t, f.dir, ".github/workflows/ci.yml", "on: pull_request\njobs:\n  gate:\n    name: CI success\n")
	out, err := runSyncCmd(t, "--config="+f.manifestPath)
	if err != nil || strings.Contains(out, "is not a required status check") {
		t.Errorf("a workflow the file shows: %v\n%s", err, out)
	}
}

// Boundary: in an operational fork the repository GitHub runs differs from the one the local
// ruleset is judged in, so a job only the fork requires is named by the forge selection alone.
func TestSync_Remote_WarnsForAJobOnlyTheForgeRepositoryRequires(t *testing.T) {
	f := guardedRemoteFixture(t, "upstream/widgets")
	writeFixtureFile(t, f.dir, ".github/workflows/fork.yml", "on: pull_request\njobs:\n  wheels:\n"+
		"    name: Build ${{ github.ref }}\n"+
		"    if: github.repository == (vars.PRAETOR_CANONICAL_REPOSITORY || 'acme/widgets')\n")
	out, _, _ := runGuardedRemoteSync(t, f, &forgeStub{})
	if count := strings.Count(out, `[WARN] .github/workflows/fork.yml: job "wheels" is not a required status check`); count != 1 {
		t.Errorf("warnings for the fork's job = %d, want 1:\n%s", count, out)
	}
}

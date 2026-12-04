// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The CLI audit runs the job-timeout gate: a workflow that sets no timeout-minutes emits a warning
// and passes the audit (warn-only rollout).
func TestAuditJobTimeouts_CLI_WarnOnlyPasses(t *testing.T) {
	f := newAuditFixture(t)
	writeFixtureFile(t, f.dir, ".github/workflows/job_missing.yml",
		"on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo 1\n")
	out, err := f.audit(t)
	if err != nil {
		t.Fatalf("audit failed: %v\nOutput: %s", err, out)
	}
	if !strings.Contains(out, "[WARN] job-timeout: .github/workflows/job_missing.yml:3 job build: declares no timeout-minutes") {
		t.Fatalf("audit output missing warning:\n%s", out)
	}
	if !strings.Contains(out, "[PASS] job-timeout") {
		t.Fatalf("audit output missing gate pass:\n%s", out)
	}
}

// TestAuditJobTimeouts_ForgeBudget exercises the remaining audit gates after a stalled jobs read.
func TestAuditJobTimeouts_ForgeBudget(t *testing.T) {
	const wholeAudit = 6 * time.Second
	f := newAuditFixture(t)
	f.addGitHubOrigin(t)
	writeFixtureFile(t, f.dir, ".github/workflows/slow.yml",
		"on: push\njobs:\n  build:\n    timeout-minutes: 121\n    steps:\n      - run: echo 1\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/acme/widgets/actions/runs/1/jobs" {
			ctx, cancel := context.WithTimeout(r.Context(), 2*wholeAudit)
			defer cancel()
			<-ctx.Done()
			return
		}
		if r.URL.Path != "/repos/acme/widgets/actions/workflows/slow.yml/runs" {
			http.NotFound(w, r)
			return
		}
		if _, err := fmt.Fprint(w, `{"workflow_runs":[{"id":1,"conclusion":"success","event":"push"}]}`); err != nil {
			t.Errorf("write forge response: %v", err)
		}
	}))
	defer server.Close()
	pointLiveChecksAt(t, server.URL)

	opts, err := parseAuditOptions([]string{"--config=" + f.manifestPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), wholeAudit)
	defer cancel()
	opts.effective, err = auditManifestAndLockfile(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error { return runAuditGates(ctx, opts.effective.Manifest, opts) })
	if err != nil {
		t.Fatalf("later audit gate failed: %v\n%s", err, out)
	}
	mustContain(t, out,
		"forge read budget expired (jobs using static path: 1): slow.yml/build",
		"job build: timeout-minutes 121 is above 120m bound",
		"[SKIP] Build warnings (HISS-10) not checked: no run: step",
		"Workflow runs on main read from the forge")
}

// TestAuditJobTimeouts_ExpiredParentStopsLaterGate ensures a cancelled audit starts no more gates.
func TestAuditJobTimeouts_ExpiredParentStopsLaterGate(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := runAuditGateSequence(ctx, []func() error{
		func() error { cancel(); return nil },
		func() error { t.Error("later gate started on a cancelled context"); return nil },
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("audit error = %v, want context.Canceled", err)
	}
}

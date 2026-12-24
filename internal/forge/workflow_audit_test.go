// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestWorkflowAuditMemo checks actual mirror bytes at another SHA, caller inputs,
// independent commits and reuse across ruleset, queue and trigger discovery.
func TestWorkflowAuditMemo(t *testing.T) {
	const second = "1111222233334444555566667777888899990000"
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveWorkflowRevision(t, w, r, second, &reads) }))
	defer server.Close()
	const call = "\n    uses: " + PluranoHoristesLicenceAction + "@"
	root := triggerRepository(t, map[string]string{"ci.yml": "on: pull_request\njobs:\n  a:" + call + rawForgeSHA + "\n  b:" + call + rawForgeSHA + "\n    with: {root: src}\n  c:" + call + second + "\n"})
	for run := 1; run <= 2; run++ {
		ctx := WithWorkflowAudit(t.Context(), func(context.Context) (*GitHubDriver, string) { return NewGitHubDriver("fixture", server.URL), "" })
		got, err := RequiredStatusContexts(ctx, root)
		if err != nil || !slices.Equal(got, []string{"a / REUSE lint", "b / REUSE lint (src)", "c / Changed"}) {
			t.Fatalf("contexts %q: %v", got, err)
		}
		if _, err := MergeQueueFindings(ctx, root, nil); err != nil {
			t.Fatal(err)
		}
		if out, err := AuditWorkflowTriggers(ctx, WorkflowTriggerOptions{Root: root, Today: triggersToday}); err != nil || strings.Contains(out, "not read") {
			t.Fatalf("triggers %q: %v", out, err)
		}
		if int(reads.Load()) != run*2 {
			t.Fatalf("run %d: %d reads", run, reads.Load())
		}
	}
}

// TestWorkflowAuditRefusesComparisonFailure requires a usable response before any contents read.
func TestWorkflowAuditRefusesComparisonFailure(t *testing.T) {
	for _, tc := range []struct{ name, reply, want string }{
		{"bad branch", `{"default_branch":"../main"}`, "invalid default branch"},
		{"bad JSON", "[", "parse comparison"},
		{"missing status", "{}", "compare status"},
		{"failed compare", "", "HTTP 503"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				serveComparisonFailure(t, w, r, tc.reply, tc.name == "bad branch")
			}))
			defer server.Close()
			ctx := WithWorkflowAudit(t.Context(), func(context.Context) (*GitHubDriver, string) { return NewGitHubDriver("fixture", server.URL), "" })
			called := auditCalledWorkflows(ctx, nil)
			_, err := called.spec(reusableCall{job: "lint", uses: PluranoHoristesLicenceAction + "@" + rawForgeSHA})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

// serveWorkflowRevision serves the mirror and a renamed job on a non-main default branch.
func serveWorkflowRevision(t *testing.T, w http.ResponseWriter, r *http.Request, second string, reads *atomic.Int32) {
	const base = "/repos/plurano/horistes"
	var body string
	switch r.URL.Path {
	case base:
		body = `{"default_branch":"trunk"}`
	case base + "/compare/trunk..." + rawForgeSHA, base + "/compare/trunk..." + second:
		body = `{"status":"behind"}`
	case base + "/contents/.github/workflows/licence.yml":
		reads.Add(1)
		body = horistesLicenceWorkflowYAML
		if r.URL.Query().Get("ref") == second {
			body = strings.ReplaceAll(body, "REUSE lint", "Changed")
		}
	default:
		t.Errorf("unexpected request %q", r.URL.Path)
	}
	if _, err := w.Write([]byte(body)); err != nil {
		t.Errorf("reply: %v", err)
	}
}

// serveComparisonFailure refuses a content request after an invalid metadata or compare response.
func serveComparisonFailure(t *testing.T, w http.ResponseWriter, r *http.Request, reply string, badBranch bool) {
	body := reply
	switch r.URL.Path {
	case "/repos/plurano/horistes":
		if !badBranch {
			body = `{"default_branch":"main"}`
		}
	case "/repos/plurano/horistes/compare/main..." + rawForgeSHA:
		if body == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	default:
		t.Errorf("unexpected request %q", r.URL.Path)
	}
	if _, err := w.Write([]byte(body)); err != nil {
		t.Errorf("reply: %v", err)
	}
}

// TestNestedWorkflowOrigin distinguishes the pinned repository from a same-named checkout file.
func TestNestedWorkflowOrigin(t *testing.T) {
	var reads, compares atomic.Int32
	server := httptest.NewServer(nestedWorkflowHandler(t, &reads, &compares))
	defer server.Close()
	ctx := WithWorkflowAudit(t.Context(), func(context.Context) (*GitHubDriver, string) { return NewGitHubDriver("fixture", server.URL), "" })
	root := triggerRepository(t, map[string]string{
		"ci.yml":    "on: pull_request\njobs:\n  licence:\n    name: Licence\n    uses: " + PluranoHoristesLicenceAction + "@" + rawForgeSHA + "\n",
		"inner.yml": "on: workflow_call\njobs:\n  lint: {name: Caller file}\n",
	})
	for range 2 {
		got, err := RequiredStatusContexts(ctx, root)
		if err != nil || !slices.Equal(got, []string{"Licence / Nested / Foreign file"}) || reads.Load() != 1 {
			t.Fatalf("contexts %q, reads %d: %v", got, reads.Load(), err)
		}
	}
}

// TestWorkflowAuditFailureDeadline covers the full lookup budget and memoized refusals.
func TestWorkflowAuditFailureDeadline(t *testing.T) {
	opens := 0
	earliest := time.Now().Add(20 * time.Second)
	ctx := WithWorkflowAudit(t.Context(), func(ctx context.Context) (*GitHubDriver, string) {
		opens++
		deadline, ok := ctx.Deadline()
		if !ok || deadline.Before(earliest) || deadline.After(time.Now().Add(20*time.Second)) {
			t.Errorf("want a 20s lookup deadline, got %v", deadline)
		}
		return nil, "access denied"
	})
	for range 2 {
		_, err := auditCalledWorkflows(ctx, nil).spec(reusableCall{job: "lint", uses: PluranoHoristesLicenceAction + "@" + rawForgeSHA})
		if err == nil || !strings.Contains(err.Error(), "access denied") || opens != 1 {
			t.Fatalf("opens %d, error %v", opens, err)
		}
	}
}

// nestedWorkflowHandler serves both files from one repository after independent ancestry checks.
func nestedWorkflowHandler(t *testing.T, reads, compares *atomic.Int32) http.HandlerFunc {
	const base = "/repos/plurano/horistes"
	return func(w http.ResponseWriter, r *http.Request) {
		var reply string
		switch r.URL.Path {
		case base:
			reply = `{"default_branch":"main"}`
		case base + "/compare/main..." + rawForgeSHA:
			compares.Add(1)
			reply = `{"status":"behind"}`
		case base + "/contents/.github/workflows/licence.yml":
			reply = "on: workflow_call\njobs:\n  nested: {name: Nested, uses: ./.github/workflows/inner.yml}\n"
		case base + "/contents/.github/workflows/inner.yml":
			reads.Add(1)
			if r.URL.Query().Get("ref") != rawForgeSHA || compares.Load() != 2 {
				t.Errorf("unverified nested read %q after %d comparisons", r.URL.RawQuery, compares.Load())
			}
			reply = "on: workflow_call\njobs:\n  lint: {name: Foreign file}\n"
		default:
			t.Errorf("unexpected request %q", r.URL.Path)
		}
		if _, err := w.Write([]byte(reply)); err != nil {
			t.Errorf("reply: %v", err)
		}
	}
}

// TestConcurrencyReadsTheCalledWorkflow: a run group that can cancel a required check of a called workflow is reported when that workflow can be
// read, at any commit.
func TestConcurrencyReadsTheCalledWorkflow(t *testing.T) {
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveWorkflowRevision(t, w, r, "", &reads) }))
	defer server.Close()
	root := triggerRepository(t, map[string]string{"ci.yml": "on: [pull_request, pull_request_review]\nconcurrency: {group: ci, cancel-in-progress: true}\n" +
		"jobs:\n  a:\n    uses: " + PluranoHoristesLicenceAction + "@" + rawForgeSHA + "\n"})
	ctx := WithWorkflowAudit(t.Context(), func(context.Context) (*GitHubDriver, string) { return NewGitHubDriver("fixture", server.URL), "" })
	out, err := AuditWorkflowTriggers(ctx, WorkflowTriggerOptions{Root: root, Today: triggersToday})
	if err != nil || !strings.Contains(out, "can cancel") || strings.Contains(out, "cannot determine required checks") {
		t.Fatalf("read: %v\n%s", err, out)
	}
	out, err = AuditWorkflowTriggers(WithOfflineWorkflowAudit(t.Context(), "--offline"), WorkflowTriggerOptions{Root: root, Today: triggersToday})
	if err != nil || !strings.Contains(out, "cannot determine required checks") {
		t.Fatalf("offline: %v\n%s", err, out)
	}
}

// TestProcessReader: the opener of the process serves a call without an audit around it and stands back behind one.
func TestProcessReader(t *testing.T) {
	t.Cleanup(func() { UseWorkflowReader(nil) })
	ask := func(ctx context.Context) error {
		_, err := auditCalledWorkflows(ctx, nil).spec(reusableCall{job: "lint", uses: PluranoHoristesLicenceAction + "@" + rawForgeSHA})
		return err
	}
	UseWorkflowReader(func(context.Context) (*GitHubDriver, string) { return nil, "asked the process" })
	inner := WithWorkflowAudit(t.Context(), func(context.Context) (*GitHubDriver, string) { return nil, "asked the audit" })
	for _, tc := range []struct {
		name, want string
		ctx        context.Context
		offline    bool
	}{
		{"no audit", "asked the process", t.Context(), false},
		{"an audit", "asked the audit", inner, false},
		{"an offline audit", "rerun without --offline", WithOfflineWorkflowAudit(t.Context(), "--offline"), true},
	} {
		err := ask(tc.ctx)
		if _, offline := errors.AsType[*WorkflowOfflineError](err); err == nil || !strings.Contains(err.Error(), tc.want) || offline != tc.offline {
			t.Errorf("%s: %v, offline %t", tc.name, err, offline)
		}
	}
	UseWorkflowReader(nil)
	if err := ask(t.Context()); err == nil || !strings.Contains(err.Error(), "no reusable workflow reader configured") {
		t.Errorf("without an opener: %v", err)
	}
}

// TestWorkflowAccess tests login refusal parity without consulting a real login.
func TestWorkflowAccess(t *testing.T) {
	for _, tc := range []struct {
		name, token, refusal, want string
		skip                       bool
	}{
		{"allowed", "fixture", "", "", false},
		{"missing", "", "", "no forge token", false},
		{"refused", "", "unavailable", "gh refused the token read: unavailable", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			access := WorkflowAccess{ResolveToken: func(context.Context) (string, string) { return tc.token, tc.refusal }}
			driver, reason, skipped := access.Open(t.Context())
			reader, why := access.Reader(t.Context())
			if (driver == nil) != (tc.want != "") || (reader == nil) != (driver == nil) || skipped != tc.skip ||
				reason != why || !strings.Contains(reason, tc.want) {
				t.Fatalf("driver present %t, reader present %t, refused %q / %q, skipped %t", driver != nil, reader != nil, reason, why, skipped)
			}
		})
	}
}

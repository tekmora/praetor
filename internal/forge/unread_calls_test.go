// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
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

	"github.com/cordanaLLM/praetor/internal/config"
)

// unreadUses is a call of a shared workflow at another commit than the engine pin, which no offline audit can expand.
const unreadUses = "    uses: " + PluranoHoristesLicenceAction + "@" + rawForgeSHA + "\n"

// unreadCallWorkflow is a pull request workflow whose job named name calls that workflow.
func unreadCallWorkflow(name string) string {
	return "on: pull_request\njobs:\n  licence:\n    name: " + name + "\n" + unreadUses
}

// compareOffline runs one offline comparison of the ruleset that lists checks with the workflows of root.
func compareOffline(t *testing.T, root string, checks []string, opts ...ContextOption) (*UnreadCalls, error) {
	t.Helper()
	return compareUnread(WithOfflineWorkflowAudit(t.Context(), "--offline"), t, root, checks, opts...)
}

// compareUnread compares the ruleset that lists checks with the workflows of root under the audit of ctx, calls it does not read included.
func compareUnread(ctx context.Context, t *testing.T, root string, checks []string, opts ...ContextOption) (*UnreadCalls, error) {
	t.Helper()
	policy := config.DefaultPolicy().BranchProtection
	data, err := RenderRepositoryRuleset("main", policy, checks)
	if err != nil {
		t.Fatal(err)
	}
	unread := NewUnreadCalls(data)
	contexts, err := RequiredStatusContexts(ctx, root, append(opts, WithUnreadCalls(unread))...)
	if err != nil {
		return unread, err
	}
	return unread, unread.Validate(data, "main", policy, contexts)
}

// TestUnreadCallsComparison: only the checks under the job of a call not read come from the ruleset; every caller needs one, and every
// other check is compared.
func TestUnreadCallsComparison(t *testing.T) {
	plain := map[string]string{"ci.yml": unreadCallWorkflow("Licence"), "test.yml": prWorkflow("Test")}
	matrix := map[string]string{"ci.yml": "on: pull_request\njobs:\n  licence:\n    name: Licence (${{ matrix.os }})\n" +
		"    strategy: {matrix: {os: [a, b]}}\n" + unreadUses}
	nested := map[string]string{
		"ci.yml":    "on: pull_request\njobs:\n  outer:\n    name: Outer\n    uses: ./.github/workflows/inner.yml\n",
		"inner.yml": "on: workflow_call\njobs:\n  inner:\n    name: Inner\n" + unreadUses,
	}
	twice := map[string]string{"ci.yml": unreadCallWorkflow("Licence"), "scan.yml": unreadCallWorkflow("Licence")}
	for _, tc := range []struct {
		name          string
		files         map[string]string
		checks        []string
		declared      []string
		refusal, gaps string
	}{
		{"any name under the caller", plain, []string{"Licence / x", "Test"}, nil, "", `["Licence / x"]`},
		{"order of the file", plain, []string{"Test", "Licence / y", "Licence / x"}, nil, "", `["Licence / y" "Licence / x"]`},
		{"no check of the call", plain, []string{"Test"}, nil, `under the name of ["Licence"]`, ""},
		{"local check missing", plain, []string{"Licence / x"}, nil, "differs from declared", ""},
		{"check of no job", plain, []string{"Licence / x", "Test", "Other / x"}, nil, "differs from declared", ""},
		{"declared check missing", plain, []string{"Licence / x", "Test"}, []string{"App check"}, "differs from declared", ""},
		{"declared check listed", plain, []string{"App check", "Licence / x", "Test"}, []string{"App check"}, "", `["Licence / x"]`},
		{"declared and called", plain, []string{"Licence / x", "Test"}, []string{"Licence / x"}, "", `["Licence / x"]`},
		{"every matrix leg", matrix, []string{"Licence (a) / x", "Licence (b) / x"}, nil, "", `["Licence (a) / x" "Licence (b) / x"]`},
		{"one matrix leg missing", matrix, []string{"Licence (a) / x"}, nil, `under the name of ["Licence (b)"]`, ""},
		{"nested call", nested, []string{"Outer / Inner / x"}, nil, "", `["Outer / Inner / x"]`},
		{"nested call, outer name only", nested, []string{"Outer / x"}, nil, "differs from declared", ""},
		{"nested call, no check", nested, nil, nil, `under the name of ["Outer / Inner"]`, ""},
		{"two calls under one name", twice, []string{"Licence / a", "Licence / b"}, nil, "", `["Licence / a" "Licence / b"]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unread, err := compareOffline(t, triggerRepository(t, tc.files), tc.checks, WithDeclaredStatusContexts(tc.declared))
			if tc.refusal != "" {
				if !errors.Is(err, ErrRulesetDrift) || !strings.Contains(err.Error(), tc.refusal) {
					t.Fatalf("want %q, got %v", tc.refusal, err)
				}
				return
			}
			gap := unread.NotCompared()
			if err != nil || !strings.Contains(gap, "not compared with the policy: "+tc.gaps+" (") || !strings.Contains(gap, "rerun without --offline") {
				t.Fatalf("%v\n%s", err, gap)
			}
		})
	}
}

// TestUnreadCallsBoundary: without a collector a call refused offline stays refused, and a document that cannot be read requires nothing
// and passes nothing.
func TestUnreadCallsBoundary(t *testing.T) {
	root := triggerRepository(t, map[string]string{"ci.yml": unreadCallWorkflow("Licence")})
	offline := WithOfflineWorkflowAudit(t.Context(), "--offline")
	_, err := RequiredStatusContexts(offline, root, WithUnreadCalls(nil))
	if _, isOffline := errors.AsType[*WorkflowOfflineError](err); !isOffline {
		t.Fatalf("without a collector: %v", err)
	}
	var none *UnreadCalls
	if err := none.Validate([]byte("{}"), "main", config.DefaultPolicy().BranchProtection, nil); !errors.Is(err, ErrRulesetDrift) || none.NotCompared() != "" {
		t.Fatalf("nil collector: %v", err)
	}
	for _, document := range []string{"", "{}", "no json"} {
		unread := NewUnreadCalls([]byte(document))
		contexts, err := RequiredStatusContexts(offline, root, WithUnreadCalls(unread))
		if err != nil || len(contexts) != 0 {
			t.Fatalf("%q: %q %v", document, contexts, err)
		}
		if err := unread.Validate([]byte(document), "main", config.DefaultPolicy().BranchProtection, contexts); err == nil {
			t.Errorf("%q passed", document)
		}
	}
}

// TestUnreadCallsTakeOnlyOfflineRefusals: an online refusal and an unknown workflow are never taken from the file.
func TestUnreadCallsTakeOnlyOfflineRefusals(t *testing.T) {
	root := triggerRepository(t, map[string]string{"ci.yml": unreadCallWorkflow("Licence")})
	unread := NewUnreadCalls(nil)
	online := WithWorkflowAudit(t.Context(), func(context.Context) (*GitHubDriver, string) { return nil, "rate limit" })
	if _, err := RequiredStatusContexts(online, root, WithUnreadCalls(unread)); err == nil || !strings.Contains(err.Error(), "rate limit") || unread.NotCompared() != "" {
		t.Fatalf("an online refusal was taken from the file: %v", err)
	}
	unknown := triggerRepository(t, map[string]string{"ci.yml": strings.Replace(unreadCallWorkflow("Licence"), "licence.yml", "unknown.yml", 1)})
	if _, err := RequiredStatusContexts(WithOfflineWorkflowAudit(t.Context(), "--offline"), unknown, WithUnreadCalls(unread)); err == nil || !strings.Contains(err.Error(), "unknown workflow") {
		t.Fatalf("an unknown workflow was taken from the file: %v", err)
	}
}

// TestUnreadCallsKeepRepeatedChecks: two jobs that report one name are refused offline as they are online.
func TestUnreadCallsKeepRepeatedChecks(t *testing.T) {
	root := triggerRepository(t, map[string]string{"ci.yml": unreadCallWorkflow("Licence"), "a.yml": prWorkflow("Test"), "b.yml": prWorkflow("Test")})
	if _, err := compareOffline(t, root, []string{"Test", "Licence / x"}); err == nil || !strings.Contains(err.Error(), "trimmed and unique") {
		t.Fatalf("a repeated check passed: %v", err)
	}
}

// TestUnreadCallsBehindAMergeQueue: a workflow the queue leaves out renders none of its checks, and its call costs nothing while the ruleset
// requires none of them; a call at a commit nobody reviewed is named all the same.
func TestUnreadCallsBehindAMergeQueue(t *testing.T) {
	root := triggerRepository(t, map[string]string{"ci.yml": unreadCallWorkflow("Licence"),
		"gate.yml": "on: [pull_request, merge_group]\njobs:\n  gate:\n    name: Gate\n    runs-on: x\n    steps: [{run: make}]\n"})
	unread, err := compareOffline(t, root, []string{"Gate"}, ForMergeQueue(true))
	if err != nil || unread.NotCompared() != "" {
		t.Fatalf("a call outside the queue counted as uncompared: %v, %q", err, unread.NotCompared())
	}
	queued := NewUnreadCalls([]byte(`{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Gate"}]}}]}`))
	if _, err := MergeQueueFindings(WithOfflineWorkflowAudit(t.Context(), "--offline"), root, nil, WithUnreadCalls(queued)); err != nil ||
		queued.NotCompared() != "" || !strings.HasPrefix(queued.NotVerified(), commitNotVerified) {
		t.Fatalf("a call at a commit nobody reviewed is not named: %v, %q, %q", err, queued.NotCompared(), queued.NotVerified())
	}
}

// TestQueueFindingsLeaveOutCallsNotRead: offline, a call not read is no queue finding, whoever else reports the check, and the audit names it as
// not checked. What the engine did read stays a finding, also beside such a call in one file and under one job name, unless a queued
// workflow reports the same check.
func TestQueueFindingsLeaveOutCallsNotRead(t *testing.T) {
	const local = "    name: Licence\n    uses: ./.github/workflows/called.yml\n"
	called := "on: workflow_call\njobs:\n  x:\n    runs-on: x\n    steps: [{run: make}]\n"
	for _, c := range []struct {
		name     string
		files    map[string]string
		findings []string
		unasked  bool
	}{
		{"call alone", map[string]string{"ci.yml": unreadCallWorkflow("Licence")}, nil, true},
		{"call that no required check names", map[string]string{"ci.yml": unreadCallWorkflow("Other")}, nil, false},
		{"queued job of the same name", map[string]string{"ci.yml": unreadCallWorkflow("Licence"), "called.yml": called,
			"queued.yml": "on: [pull_request, merge_group]\njobs:\n  local:\n" + local}, nil, true},
		{"read job of the same name in the file", map[string]string{"ci.yml": unreadCallWorkflow("Licence") + "  local:\n" + local, "called.yml": called},
			[]string{"Licence / x"}, true},
		{"read job a queued one reports too", map[string]string{"ci.yml": unreadCallWorkflow("Licence") + "  local:\n" + local, "called.yml": called,
			"queued.yml": "on: [pull_request, merge_group]\njobs:\n  local:\n" + local}, nil, true},
		{"read job in another file", map[string]string{"ci.yml": unreadCallWorkflow("Licence"), "called.yml": called, "late.yml": "on: pull_request\njobs:\n  local:\n" + local}, []string{"Licence / x"}, true},
	} {
		unread := NewUnreadCalls([]byte(`{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Licence / x"}]}}]}`))
		findings, err := MergeQueueFindings(WithOfflineWorkflowAudit(t.Context(), "--offline"), triggerRepository(t, c.files), nil, WithUnreadCalls(unread))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var found []string
		for _, finding := range findings {
			found = append(found, finding.Contexts...)
		}
		if said := unread.NotCompared(); !slices.Equal(found, c.findings) || strings.Contains(said, `a merge group reports ["Licence / x"]`) != c.unasked || (said == "") == c.unasked {
			t.Errorf("%s: findings %q, want %q; said %q", c.name, found, c.findings, said)
		}
	}
}

// TestQueueGapNamesEveryCall: the line about the queue names each check and each call that was not read, not the last one alone.
func TestQueueGapNamesEveryCall(t *testing.T) {
	secrets := strings.Replace(unreadCallWorkflow("Secrets"), "licence.yml", "secret-scan.yml", 1)
	unread := NewUnreadCalls([]byte(`{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Licence / x"},{"context":"Secrets / y"}]}}]}`))
	root := triggerRepository(t, map[string]string{"a.yml": unreadCallWorkflow("Licence"), "b.yml": secrets})
	if findings, err := MergeQueueFindings(WithOfflineWorkflowAudit(t.Context(), "--offline"), root, nil, WithUnreadCalls(unread)); err != nil || len(findings) != 0 {
		t.Fatalf("findings %+v: %v", findings, err)
	}
	for _, part := range []string{`["Licence / x" "Secrets / y"]`, PluranoHoristesLicenceAction + "@" + rawForgeSHA, PluranoHoristesSecretScanAction + "@" + rawForgeSHA} {
		if said := unread.NotCompared(); !strings.Contains(said, part) {
			t.Errorf("%q lacks %q", said, part)
		}
	}
}

// TestContextRenameDiscoveryFollowsTheAudit: both discoveries of the rename file read a called workflow through the audit around them,
// and an offline audit stops them before the reader of the process is asked.
func TestContextRenameDiscoveryFollowsTheAudit(t *testing.T) {
	t.Cleanup(func() { UseWorkflowReader(nil) })
	UseWorkflowReader(func(context.Context) (*GitHubDriver, string) {
		t.Error("the reader of the process was asked")
		return nil, "asked the process"
	})
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveWorkflowRevision(t, w, r, "", &reads) }))
	defer server.Close()
	root, base := committedWorkflowRepo(t, map[string]string{".github/workflows/ci.yml": unreadCallWorkflow("Licence")})
	writeWorkflowFixture(t, root, "ci.yml", unreadCallWorkflow("Gate"))
	report := &WorkflowRunReport{Findings: []WorkflowRunFinding{{Workflow: "ci.yml", Health: WorkflowNeverRun}}}
	discover := func(ctx context.Context) ([]StatusContextRename, []string, error) {
		renames, renameErr := RequiredStatusContextRenames(ctx, root, base, "acme/widgets")
		unreported, unreportedErr := UnreportedStatusContexts(ctx, root, "", "acme/widgets", report)
		return renames, unreported, errors.Join(renameErr, unreportedErr)
	}
	renames, unreported, err := discover(WithWorkflowAudit(t.Context(), func(context.Context) (*GitHubDriver, string) {
		return NewGitHubDriver("fixture", server.URL), ""
	}))
	want := []StatusContextRename{{Old: "Licence / REUSE lint", New: "Gate / REUSE lint"}}
	if err != nil || !slices.Equal(renames, want) || !slices.Equal(unreported, []string{"Gate / REUSE lint"}) {
		t.Fatalf("renames %+v, unreported %q: %v", renames, unreported, err)
	}
	before := reads.Load()
	_, _, err = discover(WithOfflineWorkflowAudit(t.Context(), "--offline"))
	if err == nil || strings.Count(err.Error(), "rerun without --offline") != 2 || reads.Load() != before {
		t.Fatalf("offline, reads %d after %d: %v", reads.Load(), before, err)
	}
}

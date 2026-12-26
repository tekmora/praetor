// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// formerLicenceSHA is the former pin of the shared licence gate: a reviewed commit the engine holds no mirror of.
const formerLicenceSHA = "5a2700ef8898bc377f0f9d13d5c95abf54f0fa4c"

// atFormerCommit returns files with their calls of an unreviewed commit moved to the former pin.
func atFormerCommit(files map[string]string) map[string]string {
	moved := make(map[string]string, len(files))
	for name, text := range files {
		moved[name] = strings.ReplaceAll(text, rawForgeSHA, formerLicenceSHA)
	}
	return moved
}

// auditWithLogin is an audit whose forge login answers with refusal and no token.
func auditWithLogin(t *testing.T, refusal string) context.Context {
	t.Helper()
	access := WorkflowAccess{ResolveToken: func(context.Context) (string, string) { return "", refusal }}
	return WithWorkflowAudit(t.Context(), access.Reader)
}

// TestReviewedWorkflowCommit: each list holds the pin and former pins of one workflow as full commits, and no other commit is reviewed, one listed
// for another workflow included.
func TestReviewedWorkflowCommit(t *testing.T) {
	for action, commits := range reviewedWorkflowCommits {
		if slices.ContainsFunc(commits, func(sha string) bool { return !IsFullCommitSHA(sha) }) {
			t.Errorf("%s: %q", action, commits)
		}
	}
	for _, tc := range []struct {
		action, sha string
		want        bool
	}{
		{PluranoHoristesLicenceAction, PluranoHoristesLicenceWorkflowSHA, true},
		{PluranoHoristesLicenceAction, formerLicenceSHA, true},
		{PluranoHoristesLicenceAction, rawForgeSHA, false},
		{PluranoHoristesLicenceAction, PluranoHoristesSecretScanWorkflowSHA, false},
		{PluranoHoristesSecretScanAction, formerLicenceSHA, false},
		{"plurano/horistes/.github/workflows/unknown.yml", formerLicenceSHA, false},
	} {
		if got := reviewedWorkflowCommit(util.PinnedAction{Action: tc.action, SHA: tc.sha}); got != tc.want {
			t.Errorf("%s@%s: reviewed %t", tc.action, tc.sha, got)
		}
	}
}

// TestUnreadCallsWithoutToken: without a forge token the checks of a call at a reviewed commit come from the file, as offline, where the file names
// one under every calling job. A call at any other commit is refused, listed or not.
func TestUnreadCallsWithoutToken(t *testing.T) {
	plain := map[string]string{"ci.yml": unreadCallWorkflow("Licence"), "test.yml": prWorkflow("Test")}
	matrix := map[string]string{"ci.yml": "on: pull_request\njobs:\n  licence:\n    name: Licence (${{ matrix.os }})\n" +
		"    strategy: {matrix: {os: [a, b]}}\n" + unreadUses}
	listed := []string{"Licence / x", "Test"}
	for _, tc := range []struct {
		name           string
		files          map[string]string
		checks         []string
		login          string
		refusal, taken string
	}{
		{"reviewed, check of the call listed", atFormerCommit(plain), listed, "", "", `["Licence / x"]`},
		{"reviewed, every matrix leg", atFormerCommit(matrix), []string{"Licence (a) / x", "Licence (b) / x"}, "", "", `["Licence (a) / x" "Licence (b) / x"]`},
		{"reviewed, no check of the call", atFormerCommit(plain), []string{"Test"}, "", "no forge token", ""},
		{"reviewed, one matrix leg missing", atFormerCommit(matrix), []string{"Licence (a) / x"}, "", "no forge token", ""},
		{"not reviewed, check of the call listed", plain, listed, "", "; " + commitNotVerified, ""},
		{"not reviewed, no check of the call", plain, []string{"Test"}, "", "; " + commitNotVerified, ""},
		{"token read refused", atFormerCommit(plain), listed, "locked", "gh refused the token read: locked", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unread, err := compareUnread(auditWithLogin(t, tc.login), t, triggerRepository(t, tc.files), tc.checks)
			if tc.refusal != "" {
				if err == nil || errors.Is(err, ErrRulesetDrift) || !strings.Contains(err.Error(), tc.refusal) || unread.NotCompared() != "" {
					t.Fatalf("want the refusal %q, got %v", tc.refusal, err)
				}
				return
			}
			gap := unread.NotCompared()
			if err != nil || !strings.Contains(gap, "not compared with the policy: "+tc.taken+" (") || !strings.Contains(gap, "no forge token") {
				t.Fatalf("%v\n%s", err, gap)
			}
			if named := unread.NotVerified(); named != "" {
				t.Errorf("a reviewed commit is named unverified: %s", named)
			}
		})
	}
}

// TestUnreadCallsWithoutTokenBoundary: a ruleset that cannot be read takes nothing, and a writer collects nothing and refuses.
func TestUnreadCallsWithoutTokenBoundary(t *testing.T) {
	root := triggerRepository(t, atFormerCommit(map[string]string{"ci.yml": unreadCallWorkflow("Licence")}))
	ctx := auditWithLogin(t, "")
	for name, opts := range map[string][]ContextOption{"no ruleset": {WithUnreadCalls(NewUnreadCalls(nil))}, "a writer": nil} {
		if contexts, err := RequiredStatusContexts(ctx, root, opts...); err == nil || !strings.Contains(err.Error(), "no forge token") {
			t.Errorf("%s: %q %v", name, contexts, err)
		}
	}
}

// TestUnreadCallsWithoutTokenBehindAMergeQueue: in a workflow a merge queue leaves out, a call the ruleset lists no check of is refused without a
// token as anywhere else, at a reviewed commit too; a listed check of a reviewed commit is named as not checked.
func TestUnreadCallsWithoutTokenBehindAMergeQueue(t *testing.T) {
	const listed = `{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Licence / x"}]}}]}`
	plain := map[string]string{"ci.yml": unreadCallWorkflow("Licence")}
	for _, tc := range []struct {
		name, ruleset, refusal string
		files                  map[string]string
	}{
		{"reviewed, listed", listed, "", atFormerCommit(plain)},
		{"reviewed, not listed", `{"rules":[]}`, "no forge token", atFormerCommit(plain)},
		{"not reviewed, listed", listed, commitNotVerified, plain},
		{"not reviewed, not listed", `{"rules":[]}`, commitNotVerified, plain},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unread := NewUnreadCalls([]byte(tc.ruleset))
			findings, err := MergeQueueFindings(auditWithLogin(t, ""), triggerRepository(t, tc.files), nil, WithUnreadCalls(unread))
			if tc.refusal != "" {
				if err == nil || !strings.Contains(err.Error(), tc.refusal) {
					t.Fatalf("want %q, got %v %v", tc.refusal, findings, err)
				}
				return
			}
			if err != nil || len(findings) != 0 || !strings.Contains(unread.NotCompared(), "not checked whether a merge group reports") {
				t.Fatalf("%v %v %q", findings, err, unread.NotCompared())
			}
		})
	}
}

// TestUnreadCallsNameCommitsNotReviewed: offline, a call at a commit nobody reviewed passes and is named in a line of its own, also behind a merge
// queue; a reviewed one is not.
func TestUnreadCallsNameCommitsNotReviewed(t *testing.T) {
	plain := map[string]string{"ci.yml": unreadCallWorkflow("Licence")}
	want := commitNotVerified + `: job "licence" calls ` + PluranoHoristesLicenceAction + "@" + rawForgeSHA
	for name, tc := range map[string]struct {
		files map[string]string
		want  string
	}{"not reviewed": {plain, want}, "reviewed": {atFormerCommit(plain), ""}} {
		root := triggerRepository(t, tc.files)
		unread, err := compareOffline(t, root, []string{"Licence / x"})
		if err != nil || unread.NotVerified() != tc.want {
			t.Errorf("%s: %v, %q", name, err, unread.NotVerified())
		}
		queued := NewUnreadCalls([]byte(`{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Licence / x"}]}}]}`))
		if _, err := MergeQueueFindings(WithOfflineWorkflowAudit(t.Context(), "--offline"), root, nil, WithUnreadCalls(queued)); err != nil || queued.NotVerified() != tc.want {
			t.Errorf("%s behind a queue: %v, %q", name, err, queued.NotVerified())
		}
	}
	var none *UnreadCalls
	if none.NotVerified() != "" {
		t.Error("no collector names a call")
	}
}

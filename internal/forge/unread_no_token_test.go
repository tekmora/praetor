// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// formerLicenceSHA is the former pin of the shared licence gate: a reviewed commit, which the embedded definition serves.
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

// laterHookCopySHA is a commit of plurano/horistes whose hook-copy.yml is the same blob as at the pin (read 2026-12-29).
const laterHookCopySHA = "c3ff977859f38a48bc564a4f86200407a339ce67"

// TestReviewedWorkflowCommit: the pin and former pins of a workflow are reviewed, and no other commit is, one listed for another workflow included.
func TestReviewedWorkflowCommit(t *testing.T) {
	for _, tc := range []struct {
		action, sha string
		want        bool
	}{
		{PluranoHoristesLicenceAction, PluranoHoristesLicenceWorkflowSHA, true},
		{PluranoHoristesLicenceAction, formerLicenceSHA, true},
		{PluranoHoristesLicenceAction, PluranoHoristesHookCopyWorkflowSHA, true}, // that commit left this workflow alone
		{PluranoHoristesLicenceAction, rawForgeSHA, false},
		{PluranoHoristesLicenceAction, PluranoHoristesSecretScanWorkflowSHA, false},
		{PluranoHoristesSecretScanAction, formerLicenceSHA, false},
		{"plurano/horistes/.github/workflows/unknown.yml", formerLicenceSHA, false},
		{PluranoHoristesHookCopyAction, PluranoHoristesHookCopyWorkflowSHA, true},
		{PluranoHoristesHookCopyAction, laterHookCopySHA, true},
		{PluranoHoristesHookCopyAction, rawForgeSHA, false},
		{PluranoHoristesReleasePleaseAction, laterHookCopySHA, false}, // that commit changed this workflow
	} {
		if got := reviewedWorkflowCommit(util.PinnedAction{Action: tc.action, SHA: tc.sha}); got != tc.want {
			t.Errorf("%s@%s: reviewed %t", tc.action, tc.sha, got)
		}
	}
}

// TestReviewedWorkflowCommitsReadNothing: every listed commit is a full commit id that the embedded definition serves, without a forge read. That the
// file at the commit matches the definition is what the reviewer read before listing it; no test reads it.
func TestReviewedWorkflowCommitsReadNothing(t *testing.T) {
	offline := auditCalledWorkflows(WithOfflineWorkflowAudit(t.Context(), "--offline"), nil)
	for action, commits := range reviewedWorkflowCommits {
		for _, sha := range commits {
			if _, err := offline.spec(reusableCall{job: "lint", uses: action + "@" + sha}); err != nil || !IsFullCommitSHA(sha) {
				t.Errorf("%s@%s: %v", action, sha, err)
			}
		}
	}
}

// TestUnreadCallsWithoutToken: without a forge token a reviewed commit is compared like the pin, and a call at any other commit is refused as not
// verified, whether the ruleset lists its check or not.
func TestUnreadCallsWithoutToken(t *testing.T) {
	plain := map[string]string{"ci.yml": unreadCallWorkflow("Licence"), "test.yml": prWorkflow("Test")}
	own, other := []string{"Licence / REUSE lint", "Test"}, []string{"Licence / x", "Test"}
	for _, tc := range []struct {
		name    string
		files   map[string]string
		checks  []string
		login   string
		refusal string
	}{
		{"reviewed, its check listed", atFormerCommit(plain), own, "", ""},
		{"reviewed, another check under the job", atFormerCommit(plain), other, "", "differs from declared"},
		{"reviewed, token read refused", atFormerCommit(plain), own, "locked", ""},
		{"not reviewed, a check under the job", plain, other, "", "; " + commitNotVerified},
		{"not reviewed, no check of the call", plain, []string{"Test"}, "", "; " + commitNotVerified},
		{"not reviewed, token read refused", plain, other, "locked", "gh refused the token read: locked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unread, err := compareUnread(auditWithLogin(t, tc.login), t, triggerRepository(t, tc.files), tc.checks)
			if (err == nil) != (tc.refusal == "") || (err != nil && !strings.Contains(err.Error(), tc.refusal)) {
				t.Fatalf("want the refusal %q, got %v", tc.refusal, err)
			}
			if unread.NotCompared()+unread.NotVerified() != "" {
				t.Errorf("a call is reported as taken from the file: %q %q", unread.NotCompared(), unread.NotVerified())
			}
		})
	}
}

// TestUnreadCallsWithoutTokenBoundary: a command that writes a ruleset renders the checks of a reviewed commit and refuses any other, and a ruleset
// that cannot be read takes nothing.
func TestUnreadCallsWithoutTokenBoundary(t *testing.T) {
	ctx := auditWithLogin(t, "")
	plain := map[string]string{"ci.yml": unreadCallWorkflow("Licence")}
	written, err := RequiredStatusContexts(ctx, triggerRepository(t, atFormerCommit(plain)))
	if err != nil || !slices.Equal(written, []string{"Licence / REUSE lint"}) {
		t.Errorf("a writer at a reviewed commit: %q %v", written, err)
	}
	root := triggerRepository(t, plain)
	for name, opts := range map[string][]ContextOption{"no ruleset": {WithUnreadCalls(NewUnreadCalls(nil))}, "a writer": nil} {
		if contexts, err := RequiredStatusContexts(ctx, root, opts...); err == nil || !strings.Contains(err.Error(), commitNotVerified) {
			t.Errorf("%s: %q %v", name, contexts, err)
		}
	}
}

// TestUnreadCallsWithoutTokenBehindAMergeQueue: without a token the queue check reads a reviewed commit from its definition, so a workflow the queue
// leaves out is a finding whatever the ruleset lists, and refuses a call at any other commit.
func TestUnreadCallsWithoutTokenBehindAMergeQueue(t *testing.T) {
	root := triggerRepository(t, atFormerCommit(map[string]string{"ci.yml": unreadCallWorkflow("Licence")}))
	findings, err := MergeQueueFindings(auditWithLogin(t, ""), root, nil, WithUnreadCalls(NewUnreadCalls([]byte(`{"rules":[]}`))))
	if err != nil || len(findings) != 1 || !slices.Equal(findings[0].Contexts, []string{"Licence / REUSE lint"}) {
		t.Errorf("reviewed: %v %v", findings, err)
	}
	other := triggerRepository(t, map[string]string{"ci.yml": unreadCallWorkflow("Licence")})
	listed := NewUnreadCalls([]byte(`{"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"Licence / x"}]}}]}`))
	if findings, err := MergeQueueFindings(auditWithLogin(t, ""), other, nil, WithUnreadCalls(listed)); err == nil || !strings.Contains(err.Error(), commitNotVerified) {
		t.Errorf("not reviewed: %v %v", findings, err)
	}
}

// TestUnreadCallsNameCommitsNotReviewed: offline, a call at a commit nobody reviewed passes and is named in a line of its own, also behind a merge
// queue; a reviewed one is compared and gets no line.
func TestUnreadCallsNameCommitsNotReviewed(t *testing.T) {
	plain := map[string]string{"ci.yml": unreadCallWorkflow("Licence")}
	named := commitNotVerified + `: job "licence" calls ` + PluranoHoristesLicenceAction + "@" + rawForgeSHA
	for name, tc := range map[string]struct {
		files       map[string]string
		check, want string
	}{"not reviewed": {plain, "Licence / x", named}, "reviewed": {atFormerCommit(plain), "Licence / REUSE lint", ""}} {
		root := triggerRepository(t, tc.files)
		unread, err := compareOffline(t, root, []string{tc.check})
		if err != nil || unread.NotVerified() != tc.want {
			t.Errorf("%s: %v, %q", name, err, unread.NotVerified())
		}
		queued := NewUnreadCalls([]byte(`{"rules":[]}`))
		if _, err := MergeQueueFindings(WithOfflineWorkflowAudit(t.Context(), "--offline"), root, nil, WithUnreadCalls(queued)); err != nil || queued.NotVerified() != tc.want {
			t.Errorf("%s behind a queue: %v, %q", name, err, queued.NotVerified())
		}
	}
	var none *UnreadCalls
	if none.NotVerified() != "" {
		t.Error("no collector names a call")
	}
}

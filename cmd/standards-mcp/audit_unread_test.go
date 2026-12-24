// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// standards_audit gives the CLI audit's verdict on a shell unit no rule ran over: it fails a new script before and after it is
// added, passes under a live shell-unread entry and fails an entry that no unit uses.
func TestServerAuditRefusesTouchedUnreadShell(t *testing.T) {
	srv, root := newFixtureServer(t)
	git := func(args ...string) {
		t.Helper()
		if out, err := util.RunGit(t.Context(), root, args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("add", "-A")
	git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--no-gpg-sign", "-m", "fixture")
	writeFixtureFile(t, root, "run.sh", "#!/bin/sh\nset -eu\ncat <<EOF<(x)\nEOF<(x)\n")
	expectError(t, "untracked unread script", callTool(t, srv, "standards_audit", nil), "[FAIL] Unread shell: touched run.sh:3: ")
	git("add", "run.sh")
	expectError(t, "added unread script", callTool(t, srv, "standards_audit", nil), "[FAIL] Unread shell: touched run.sh:3: ")

	manifest := "version: 1\nrepository:\n  owner: \"fixture\"\n  name: \"repo\"\n  forge: \"github\"\nprofiles:\n  - \"framework\"\n" +
		"facets: []\n"
	today := time.Now()
	entry := "exceptions:\n  - rule: shell-unread\n    path: run.sh\n    category: C\n    reason: \"not followed yet\"\n" +
		"    entered: \"" + today.Format(time.DateOnly) + "\"\n    expires: \"" + today.AddDate(0, 0, 3).Format(time.DateOnly) + "\"\n"
	writeFixtureFile(t, root, ".standards.yaml", manifest+entry)
	result := callTool(t, srv, "standards_audit", nil)
	expectText(t, "excepted unread script", result, "[UNSCANNED] touched run.sh:3: ")
	if !strings.Contains(result.Content[0].Text, "not followed yet") {
		t.Errorf("notice lacks the reason: %s", result.Content[0].Text)
	}
	writeFixtureFile(t, root, "run.sh", "#!/bin/sh\nset -eu\n:\n")
	expectError(t, "stale entry", callTool(t, srv, "standards_audit", nil),
		"the exceptions entry (rule shell-unread, run.sh) excuses nothing")
}

// A new script staged while standards_audit reads the change set is named by neither read of the index, and still fails.
func TestServerAuditRefusesUnreadShellStagedDuringRead(t *testing.T) {
	srv, root := newFixtureServer(t)
	git := func(args ...string) {
		t.Helper()
		if out, err := util.RunGit(t.Context(), root, args...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("add", "-A")
	git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--no-gpg-sign", "-m", "fixture")
	writeFixtureFile(t, root, "run.sh", "#!/bin/sh\nset -eu\ncat <<EOF<(x)\nEOF<(x)\n")
	testsupport.StageAfterDiff(t, root, "run.sh")
	expectError(t, "unread script staged during the read", callTool(t, srv, "standards_audit", nil),
		"[FAIL] Unread shell: touched run.sh:3: ")
	if left, err := util.GitUntrackedPaths(t.Context(), root, []string{"run.sh"}); err != nil || len(left) != 0 {
		t.Errorf("the script was not staged during the audit: %q %v", left, err)
	}
}

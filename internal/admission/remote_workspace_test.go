// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// workspaceProbeEnv names the folder of which the test binary says whether it is the workspace of a remote step, instead of
// running tests (TestMain): that is the step of these tests, and it asks what an audit asks.
const workspaceProbeEnv = "PRAETOR_TEST_WORKSPACE_FOLDER"

// workspaceAnswer is config.RemoteWorkspace of folder as a word.
func workspaceAnswer(ctx context.Context, folder string) string {
	switch inside, reason, err := config.RemoteWorkspace(ctx, folder); {
	case err != nil:
		return "error: " + err.Error()
	case inside:
		return "workspace"
	default:
		return "checkout" + reason
	}
}

// TestRunRemote_WorkspaceNamesItself asks in the workspace of a step and in the checkout it was made of. Only the first is the
// workspace of a remote step, whether HEAD of the checkout is on a branch or not, and the checkout gets no setting.
func TestRunRemote_WorkspaceNamesItself(t *testing.T) {
	for _, tc := range []struct {
		name, origin string
		commands     [][]string
	}{
		{"origin on GitHub", githubOrigin, nil},
		{"no origin", "", nil},
		{"HEAD on no branch", unknownOrigin, [][]string{{"checkout", "-q", "--detach"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkout := forgeCheckout(t, "", tc.origin, tc.commands...)
			run := runForge(t, checkout, "", ".", "env", workspaceProbeEnv+"=.", os.Args[0])
			if run.err != nil || run.code != 0 || run.said != "workspace\n" {
				t.Fatalf("in the workspace: %q, status %d, %v\n%s", run.said, run.code, run.err, run.all)
			}
			if here := workspaceAnswer(t.Context(), checkout); here != "checkout" {
				t.Errorf("in the checkout: %q", here)
			}
			if settings := testsupport.RunFixtureGit(t, checkout, []string{"config", "--local", "--list"}); strings.Contains(strings.ToLower(settings), "praetor.") {
				t.Errorf("the checkout got a setting:\n%s", settings)
			}
		})
	}
}

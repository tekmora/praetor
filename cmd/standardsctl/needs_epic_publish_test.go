package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/needs"
)

func TestDescribeEpicIssue_NamesTheOutcome(t *testing.T) {
	created := &forge.IssueUpsertResult{
		IssueResponse: forge.IssueResponse{Number: 4, URL: "https://forge.test/issues/4"},
		Outcome:       forge.IssueCreated,
	}
	if got, want := describeEpicIssue("o/r", created), "o/r#4 created https://forge.test/issues/4"; got != want {
		t.Errorf("created issue: got %q, want %q", got, want)
	}

	// An issue resolved from the inventory carries no URL and must not claim creation.
	reused := &forge.IssueUpsertResult{IssueResponse: forge.IssueResponse{Number: 9}, Outcome: forge.IssueUnchanged}
	if got, want := describeEpicIssue("o/r", reused), "o/r#9 already published (unchanged)"; got != want {
		t.Errorf("reused issue: got %q, want %q", got, want)
	}
}

// Beside an error, every issue the publish made or found is still named, with the number of planned tasks. Without a parent nothing is.
func TestPrintPublishedEpic_NamesWhatExistsBesideAnError(t *testing.T) {
	issue := func(number int, outcome forge.IssueUpsertOutcome) *forge.IssueUpsertResult {
		return &forge.IssueUpsertResult{IssueResponse: forge.IssueResponse{Number: number}, Outcome: outcome}
	}
	children := []*forge.IssueUpsertResult{issue(5, forge.IssueUnchanged)}
	for name, tc := range map[string]struct {
		parent *forge.IssueUpsertResult
		err    error
		want   string
	}{
		"passed":     {issue(4, forge.IssueUnchanged), nil, "[PASS] Parent Epic: o/r#4 already published (unchanged)\n       Task 1/3: o/r#5 already published (unchanged)\n"},
		"with error": {issue(4, forge.IssueUnchanged), errors.New("stale"), "[WARN] Parent Epic: o/r#4 already published (unchanged)\n       Task 1/3: o/r#5 already published (unchanged)\n"},
		"no parent":  {nil, errors.New("refused"), ""},
	} {
		got, err := captureStdout(t, func() error {
			printPublishedEpic("o/r", tc.parent, children, 3, tc.err)
			return nil
		})
		if err != nil || got != tc.want {
			t.Errorf("%s: %v\n%q, want\n%q", name, err, got, tc.want)
		}
	}
}

// Planted: the forge takes the parent and refuses the first task. The command fails and still names the parent it made.
func TestPublishEpicToForge_NamesTheParentBesideAFailure(t *testing.T) {
	made := 0
	answer := func(w http.ResponseWriter, status int, body string) {
		w.WriteHeader(status)
		if _, err := io.WriteString(w, body); err != nil {
			t.Error(err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && made == 0:
			made++
			answer(w, http.StatusCreated, `{"number":41,"state":"open","url":"https://forge.test/repos/o/r/issues/41"}`)
		case r.Method == http.MethodPost:
			answer(w, http.StatusForbidden, "{}")
		default:
			answer(w, http.StatusOK, "[]")
		}
	}))
	defer server.Close()
	epic := &needs.PreMigrationEpic{RepoName: "o/r", TargetFramework: "example.org/framework", ParentEpic: forge.IssueSpec{Title: "Epic", Body: "Text"},
		ChildIssues: []forge.IssueSpec{{Title: "Task", Body: "Text"}}}
	flags := epicFlags{owner: "o", repo: "r", token: "planted", endpoint: server.URL, assumeYes: true}
	out, err := captureStdout(t, func() error { return publishEpicToForge(t.Context(), flags, epic, "") })
	if err == nil || !strings.Contains(out, "[WARN] Parent Epic: o/r#41 created") {
		t.Errorf("%v\n%s", err, out)
	}
}

func TestRunFleetNeedsEpic_PrintsSkippedDirectories(t *testing.T) {
	root := t.TempDir()
	bare := filepath.Join(root, "org", "not-a-repo")
	if err := os.MkdirAll(bare, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bare, "go.mod"), []byte("module example.org/bare\ngo 1.27\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := captureStdout(t, func() error {
		return runFleetNeedsEpic(context.Background(), root, needs.FleetEpicOptions{DryRun: true})
	})
	if err != nil {
		t.Fatalf("fleet run failed: %v", err)
	}
	if !strings.Contains(out, "[SKIP] 1 discovered directories") || !strings.Contains(out, bare+": no repository marker") {
		t.Fatalf("skipped directory missing from the report:\n%s", out)
	}

	quiet, err := captureStdout(t, func() error {
		printFleetEpicSkips(nil)
		return nil
	})
	if err != nil || quiet != "" {
		t.Fatalf("no skips must print nothing, got %q (err %v)", quiet, err)
	}
}

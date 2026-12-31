package forge

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/lockdown"
)

// ============================================================================
// 1. POSITIVE TESTS (3D Dimension 1)
// ============================================================================

func TestNewForge_Providers_Positive(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		provider string
		wantName string
	}{
		{"github", "github"},
		{"gitlab", "gitlab"},
		{"gitea", "gitea"},
		{"forgejo", "gitea"},
	}

	for _, tc := range cases {
		f, err := NewForge(tc.provider, "forge-token", "")
		if err != nil {
			t.Fatalf("failed to create forge driver for %s: %v", tc.provider, err)
		}
		if f.Name() != tc.wantName {
			t.Fatalf("provider %s produced driver %q, want %q", tc.provider, f.Name(), tc.wantName)
		}
		if err := f.Authenticate(ctx); err != nil {
			t.Fatalf("expected authentication to pass for %s: %v", tc.provider, err)
		}
	}

	if _, ok := mustForge(t, "github").(*GitHubDriver); !ok {
		t.Fatal("provider github must produce a *GitHubDriver")
	}
	if _, ok := mustForge(t, "gitlab").(*GitLabDriver); !ok {
		t.Fatal("provider gitlab must produce a *GitLabDriver")
	}
	if _, ok := mustForge(t, "gitea").(*GiteaDriver); !ok {
		t.Fatal("provider gitea must produce a *GiteaDriver")
	}
}

func mustForge(t *testing.T, provider string) Forge {
	t.Helper()
	f, err := NewForge(provider, "forge-token", "")
	if err != nil {
		t.Fatalf("failed to create forge driver for %s: %v", provider, err)
	}
	return f
}

// failure is the error of a call that returns a value too.
func failure(_ any, err error) error { return err }

// The GitLab and Gitea drivers have no client: every enforcement method must fail loudly
// instead of reporting governance that was never applied.
func TestStubDrivers_Negative_EveryEnforcementMethodIsUnsupported(t *testing.T) {
	ctx := context.Background()
	policy := &config.BranchProtectionPolicy{}

	for _, provider := range []string{"gitlab", "gitea", "forgejo"} {
		f := mustForge(t, provider)
		checks := map[string]error{
			"ReconcileProtection": f.ReconcileProtection(ctx, "main", policy),
			"ReconcileLabels":     f.ReconcileLabels(ctx, []Label{{Name: "governance"}}),
			"PostStatusCheck":     f.PostStatusCheck(ctx, "abc", CheckRun{Name: "verify"}),
			"UpdateIssue":         f.UpdateIssue(ctx, 1, []string{"x"}, "open"),
			"EditIssueBody":       f.EditIssueBody(ctx, 1, "- [ ] #2"),
			"GetIssue":            failure(f.GetIssue(ctx, 1)),
		}
		if _, err := f.CreatePullRequest(ctx, PRRequest{Title: "t", Head: "h", Base: "b"}); true {
			checks["CreatePullRequest"] = err
		}
		if _, err := f.CreateIssue(ctx, IssueSpec{Title: "t"}); true {
			checks["CreateIssue"] = err
		}
		if _, err := f.ListIssues(ctx, "all"); true {
			checks["ListIssues"] = err
		}
		if _, err := f.WorkflowPermissions(ctx); true {
			checks["WorkflowPermissions"] = err
		}
		if _, err := f.WorkflowRunHistory(ctx, "ci.yml", "main"); true {
			checks["WorkflowRunHistory"] = err
		}
		if _, err := f.ListMergedPullRequests(ctx, MergedPullRequestQuery{Limit: 10}); true {
			checks["ListMergedPullRequests"] = err
		}
		for method, err := range checks {
			if !errors.Is(err, ErrNotImplemented) || !errors.Is(err, errors.ErrUnsupported) {
				t.Fatalf("%s.%s returned %v, want ErrNotImplemented", provider, method, err)
			}
		}
	}
}

func TestStubDrivers_Negative_EmptyToken(t *testing.T) {
	ctx := context.Background()
	if err := NewGitLabDriver("", "").Authenticate(ctx); err == nil {
		t.Fatal("expected an authentication error for an empty GitLab token")
	}
	if err := NewGiteaDriver("", "").Authenticate(ctx); err == nil {
		t.Fatal("expected an authentication error for an empty Gitea token")
	}
	if err := NewGiteaDriver("t", "").Authenticate(nil); err == nil { //nolint:staticcheck // nil context is the boundary under test
		t.Fatal("expected an error for a nil context")
	}
}

func TestIssueDependencyParsing_Positive(t *testing.T) {
	body := `
Resolves core architecture.
Depends-On: cordanaLLM/praetor#42
Some other context.
Depends-On: widgets#232
Depends-On: #15
`
	refs := ParseIssueDependencies(body)
	if len(refs) != 3 {
		t.Fatalf("expected 3 dependency refs, got %d", len(refs))
	}
	if refs[0].Owner != "cordanaLLM" || refs[0].Repo != "praetor" || refs[0].Number != 42 {
		t.Errorf("ref 0 mismatch: %+v", refs[0])
	}
	if refs[1].Owner != "" || refs[1].Repo != "widgets" || refs[1].Number != 232 {
		t.Errorf("ref 1 mismatch: %+v", refs[1])
	}
	if refs[2].Number != 15 || refs[2].Owner != "" || refs[2].Repo != "" {
		t.Errorf("ref 2 mismatch: %+v", refs[2])
	}
}

// recordingForge is a hermetic Forge that records exactly what SyncIssues asked it to do.
type recordingForge struct {
	existing  []IssueSpec
	created   []IssueSpec
	updated   []updateCall
	listErr   error
	createErr error
	updateErr error
}

type updateCall struct {
	Number int
	Labels []string
	State  string
}

func (r *recordingForge) Name() string                           { return "recording" }
func (r *recordingForge) Authenticate(ctx context.Context) error { return ctx.Err() }
func (r *recordingForge) ReconcileProtection(ctx context.Context, branch string, policy *config.BranchProtectionPolicy) error {
	return nil
}
func (r *recordingForge) ReconcileLabels(ctx context.Context, labels []Label) error { return nil }
func (r *recordingForge) PostStatusCheck(ctx context.Context, commitSHA string, check CheckRun) error {
	return nil
}
func (r *recordingForge) CreatePullRequest(ctx context.Context, req PRRequest) (*PRResponse, error) {
	return &PRResponse{Number: 1}, nil
}

func (r *recordingForge) CreateIssue(ctx context.Context, spec IssueSpec) (*IssueResponse, error) {
	if r.createErr != nil {
		return nil, r.createErr
	}
	r.created = append(r.created, spec)
	return &IssueResponse{Number: len(r.created), State: "open"}, nil
}

func (r *recordingForge) ListIssues(ctx context.Context, state string) ([]IssueSpec, error) {
	if r.listErr != nil {
		return nil, r.listErr
	}
	return r.existing, nil
}

func (r *recordingForge) WorkflowPermissions(context.Context) (LiveWorkflowPermissions, error) {
	return LiveWorkflowPermissions{}, ErrNotImplemented
}

func (r *recordingForge) WorkflowRunHistory(context.Context, string, string) (WorkflowRunHistory, error) {
	return WorkflowRunHistory{}, ErrNotImplemented
}

func (r *recordingForge) WorkflowRunJobs(context.Context, int64) ([]WorkflowJobRecord, error) {
	return nil, ErrNotImplemented
}

func (r *recordingForge) GetIssue(context.Context, int) (IssueSpec, error) {
	return IssueSpec{}, ErrNotImplemented
}

func (r *recordingForge) EditIssueBody(context.Context, int, string) error {
	return ErrNotImplemented
}

func (r *recordingForge) ListMergedPullRequests(context.Context, MergedPullRequestQuery) (MergedPullRequestList, error) {
	return MergedPullRequestList{}, ErrNotImplemented
}

func (r *recordingForge) UpdateIssue(ctx context.Context, number int, labels []string, state string) error {
	if r.updateErr != nil {
		return r.updateErr
	}
	r.updated = append(r.updated, updateCall{Number: number, Labels: labels, State: state})
	return nil
}

func TestSyncIssues_Positive_CreatesAndUpserts(t *testing.T) {
	ctx := context.Background()
	fake := &recordingForge{
		existing: []IssueSpec{{ID: 7, Title: "Refactor ADR Pipeline", State: "open"}},
	}

	issues := []IssueSpec{
		{
			Title:     "Implement Pillar VII Multi-Forge Federation",
			Body:      "Depends-On: cordanaLLM/praetor#100",
			State:     "open",
			Assignees: []string{"alice"},
		},
		{
			Title:  "Refactor ADR Pipeline",
			State:  "closed",
			Labels: []string{"governance"},
		},
	}

	rep, err := SyncIssues(ctx, fake, issues)
	if err != nil {
		t.Fatalf("unexpected error syncing issues: %v", err)
	}
	if rep.Created != 1 || rep.Updated != 1 {
		t.Fatalf("unexpected report %+v", rep)
	}
	if len(fake.created) != 1 || fake.created[0].Title != issues[0].Title {
		t.Fatalf("unexpected created specs: %+v", fake.created)
	}
	if len(fake.created[0].Assignees) != 1 || fake.created[0].Assignees[0] != "alice" {
		t.Fatalf("assignees were lost on the way to the driver: %+v", fake.created[0])
	}
	if len(fake.updated) != 1 || fake.updated[0].Number != 7 || fake.updated[0].State != "closed" {
		t.Fatalf("unexpected update calls: %+v", fake.updated)
	}

	// Re-running the same batch must not duplicate anything.
	fake2 := &recordingForge{existing: issues}
	rep2, err := SyncIssues(ctx, fake2, issues)
	if err != nil {
		t.Fatalf("unexpected error on the second sync: %v", err)
	}
	if rep2.Created != 0 || len(fake2.created) != 0 {
		t.Fatalf("a repeated sync created duplicates: %+v", rep2)
	}
}

func TestSyncIssues_Negative_PropagatesDriverFailures(t *testing.T) {
	ctx := context.Background()
	sentinel := errors.New("forge exploded")

	if _, err := SyncIssues(ctx, &recordingForge{listErr: sentinel}, []IssueSpec{{Title: "a"}}); !errors.Is(err, sentinel) {
		t.Fatalf("expected the listing error to propagate, got %v", err)
	}
	if _, err := SyncIssues(ctx, &recordingForge{createErr: sentinel}, []IssueSpec{{Title: "a"}}); !errors.Is(err, sentinel) {
		t.Fatalf("expected the create error to propagate, got %v", err)
	}
	fake := &recordingForge{existing: []IssueSpec{{ID: 3, Title: "a"}}, updateErr: sentinel}
	if _, err := SyncIssues(ctx, fake, []IssueSpec{{Title: "a", State: "closed"}}); !errors.Is(err, sentinel) {
		t.Fatalf("expected the update error to propagate, got %v", err)
	}
}

func TestSyncIssues_Boundary_BatchLimitAndValidationBeforeWrites(t *testing.T) {
	ctx := context.Background()

	over := make([]IssueSpec, MaxIssuesLimit+1)
	for i := range over {
		over[i] = IssueSpec{Title: "t"}
	}
	if _, err := SyncIssues(ctx, &recordingForge{}, over); err == nil {
		t.Fatalf("expected an error above the %d issue batch limit", MaxIssuesLimit)
	}

	// A malformed spec late in the batch must abort before anything is written.
	fake := &recordingForge{}
	if _, err := SyncIssues(ctx, fake, []IssueSpec{{Title: "ok"}, {Title: "  "}}); err == nil {
		t.Fatal("expected an error for a blank title")
	}
	if len(fake.created) != 0 {
		t.Fatalf("the batch was partially written before validation: %+v", fake.created)
	}
}

const prChecklistBoxes = `
## Summary
Implemented Phase 3 Pillar VII.

## Checklist
- [x] **HISS-16 (Context Integrity)**: Checked and verified via compile-context.
- [X] **3D Test Discipline (HISS-15)**: Positive, Negative, and Boundary tests pass.
`

// signedReceiptBlock renders a genuine Ed25519 Exit-0 receipt as the fenced block a PR body
// is expected to carry, certifying a current-version gate output of a clean scanned tree whose
// body is output.
func signedReceiptBlock(t *testing.T, priv ed25519.PrivateKey, commitSHA, output string) string {
	t.Helper()
	return signedGateOutputBlock(t, priv, commitSHA,
		lockdown.GateOutputVersion+"\n"+lockdown.WorktreeCleanLine(true)+"\n"+output)
}

// signedGateOutputBlock signs gateOutput exactly as given, header included.
func signedGateOutputBlock(t *testing.T, priv ed25519.PrivateKey, commitSHA, gateOutput string) string {
	t.Helper()
	receipt, err := lockdown.CreateReceipt("praetorctl gate run", 0, []byte(gateOutput), commitSHA, "acme/widgets", priv)
	if err != nil {
		t.Fatalf("failed creating receipt: %v", err)
	}
	data, err := json.MarshalIndent(lockdown.ReceiptFile{ExecutionReceipt: *receipt, GateOutput: gateOutput}, "", "  ")
	if err != nil {
		t.Fatalf("failed encoding receipt: %v", err)
	}
	return "\n```receipt\n" + string(data) + "\n```\n"
}

// gateOutput renders output shaped like the gate's own: a header recording whether the scanned
// working tree was clean, then one stage line carrying note.
func gateOutput(clean bool, note string) string {
	return lockdown.GateOutputVersion + "\n" + lockdown.WorktreeCleanLine(clean) +
		"\ndry_run\tfalse\nstage\tHISS Invariant Scan\tpassed\t" + note + "\n"
}

// A genuinely signed receipt for the right commit still fails when its gate output records
// that the scanned working tree was not clean, or does not record it at all (BUG-787).
func TestValidatePRChecklist_Negative_ReceiptOverAnUncleanTree(t *testing.T) {
	pub, priv, err := lockdown.GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed generating keypair: %v", err)
	}
	head := "0f1e2d3c4b5a69788796a5b4c3d2e1f009182736"
	cases := map[string]string{
		"worktree_clean false": gateOutput(false, "all gates passed"),
		"no worktree_clean":    lockdown.GateOutputVersion + "\nstage\tHISS Invariant Scan\tpassed\t\n",
	}
	for name, output := range cases {
		body := prChecklistBoxes + signedGateOutputBlock(t, priv, head, output)
		for policyName, policy := range map[string]ReceiptPolicy{
			"pinned":   {PinnedKey: pub, HeadSHA: head},
			"unpinned": {HeadSHA: head},
		} {
			res, err := ValidatePRChecklistWithPolicy(body, policy)
			if err != nil {
				t.Fatalf("%s/%s: unexpected error: %v", name, policyName, err)
			}
			if res.Valid || res.HasReceipt || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "worktree") {
				t.Fatalf("%s/%s: a receipt over an unclean tree was not refused on its worktree record: %+v",
					name, policyName, res)
			}
		}
	}
}

func TestValidatePRChecklist_Positive(t *testing.T) {
	pub, priv, err := lockdown.GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed generating keypair: %v", err)
	}
	head := "0f1e2d3c4b5a69788796a5b4c3d2e1f009182736"
	prBody := prChecklistBoxes + signedGateOutputBlock(t, priv, head, gateOutput(true, "all gates passed"))

	res, err := ValidatePRChecklistWithPolicy(prBody, ReceiptPolicy{PinnedKey: pub, HeadSHA: head})
	if err != nil {
		t.Fatalf("unexpected error validating checklist: %v", err)
	}
	if !res.Valid {
		t.Fatalf("expected PR checklist to be valid, got errors: %v", res.Errors)
	}
	if !res.HasHISS16Check || !res.Has3DTestsCheck || !res.HasReceipt {
		t.Fatalf("expected all checks true, got: %+v", res)
	}
	if !strings.Contains(res.ReceiptProof, head) {
		t.Fatalf("receipt proof does not name the certified commit: %q", res.ReceiptProof)
	}
}

// A fenced code block or the literal words "Exit-0 Receipt" must never satisfy a gate that
// claims to verify an Ed25519 signature.
func TestValidatePRChecklist_Negative_UnsignedReceiptSubstitutes(t *testing.T) {
	cases := map[string]string{
		"plain fenced block": prChecklistBoxes + "\n```text\nAll gates passed. Exit-0 Receipt\n```\n",
		"literal phrase":     prChecklistBoxes + "\nEd25519 Exit-0 Receipt: Receipt Signature present.\n",
		"malformed json":     prChecklistBoxes + "\n```receipt\n{not json\n```\n",
		"empty receipt":      prChecklistBoxes + "\n```receipt\n{}\n```\n",
	}
	for name, body := range cases {
		res, err := ValidatePRChecklist(body)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if res.Valid || res.HasReceipt {
			t.Fatalf("%s: an unsigned receipt was accepted: %+v", name, res)
		}
	}
}

func TestValidatePRChecklist_Negative_WrongKeyCommitOrPayload(t *testing.T) {
	_, priv, err := lockdown.GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed generating keypair: %v", err)
	}
	otherPub, _, err := lockdown.GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed generating keypair: %v", err)
	}
	head := "0f1e2d3c4b5a69788796a5b4c3d2e1f009182736"
	body := prChecklistBoxes + signedReceiptBlock(t, priv, head, "all gates passed")

	res, err := ValidatePRChecklistWithPolicy(body, ReceiptPolicy{PinnedKey: otherPub})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.HasReceipt {
		t.Fatal("a receipt signed by an unpinned key was accepted")
	}

	res, err = ValidatePRChecklistWithPolicy(body, ReceiptPolicy{HeadSHA: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.HasReceipt {
		t.Fatal("a receipt certifying a different commit was accepted")
	}

	tampered := strings.Replace(body, "all gates passed", "all gates failed", 1)
	res, err = ValidatePRChecklist(tampered)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.HasReceipt {
		t.Fatal("a receipt whose certified output was altered was accepted")
	}
}

// Negative: a receipt genuinely signed by the pinned key over praetor-gate-output/v1 is
// refused. Its stage lines recorded skipped stages as `true`, so admitting it would let a pull
// request certify security scans that never ran.
func TestValidatePRChecklist_Negative_V1GateOutput(t *testing.T) {
	pub, priv, err := lockdown.GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed generating keypair: %v", err)
	}
	head := "0f1e2d3c4b5a69788796a5b4c3d2e1f009182736"
	v1 := "praetor-gate-output/v1\nstage\tSecurity & SCA Scan\ttrue\tdry run\n"
	body := prChecklistBoxes + signedGateOutputBlock(t, priv, head, v1)

	res, err := ValidatePRChecklistWithPolicy(body, ReceiptPolicy{PinnedKey: pub, HeadSHA: head})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.HasReceipt || res.Valid {
		t.Fatalf("a v1 receipt was accepted: %+v", res)
	}
	if joined := strings.Join(res.Errors, "\n"); !strings.Contains(joined, "unsupported gate output version") {
		t.Fatalf("the rejection must name the gate output version, got %v", res.Errors)
	}
}

func TestValidatePRChecklist_Boundary_FenceLabelAndLineLimit(t *testing.T) {
	_, priv, err := lockdown.GenerateKeyPair()
	if err != nil {
		t.Fatalf("failed generating keypair: %v", err)
	}
	block := signedReceiptBlock(t, priv, "abc", "out")

	// The same receipt in an unlabelled fence is not a receipt.
	unlabelled := prChecklistBoxes + strings.Replace(block, "```receipt", "```", 1)
	res, err := ValidatePRChecklist(unlabelled)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.HasReceipt {
		t.Fatal("an unlabelled fenced block was accepted as a receipt")
	}

	// A json-labelled receipt fence is accepted.
	labelled := prChecklistBoxes + strings.Replace(block, "```receipt", "```json receipt", 1)
	res, err = ValidatePRChecklist(labelled)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.HasReceipt || !res.Valid {
		t.Fatalf("expected the labelled receipt to be accepted: %+v", res)
	}

	// Beyond MaxPRLinesLimit the body is truncated, so the receipt is out of scope.
	padded := prChecklistBoxes + strings.Repeat("filler\n", MaxPRLinesLimit+10) + block
	res, err = ValidatePRChecklist(padded)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.HasReceipt {
		t.Fatal("content beyond the scalar line bound must not be scanned")
	}
}

func TestAssignReviewers_Positive(t *testing.T) {
	codeowners := `
# CODEOWNERS
*                   @cordanaLLM/core-leads
internal/forge/*    @cordanaLLM/multi-forge-team
docs/                @cordanaLLM/docs-team
`
	touched := []string{"internal/forge/issues.go", "docs/wiki/Home.md"}
	assignment, err := AssignReviewers(touched, codeowners, []string{"acme-review[bot]"})
	if err != nil {
		t.Fatalf("unexpected error assigning reviewers: %v", err)
	}

	foundForge := false
	foundDocs := false
	for _, h := range assignment.HumanReviewers {
		if h == "@cordanaLLM/multi-forge-team" {
			foundForge = true
		}
		if h == "@cordanaLLM/docs-team" {
			foundDocs = true
		}
	}

	if !foundForge || !foundDocs {
		t.Errorf("expected multi-forge and docs teams assigned, got: %v", assignment.HumanReviewers)
	}
	// Last match wins, exactly as on GitHub: the catch-all rule must not survive.
	for _, h := range assignment.HumanReviewers {
		if h == "@cordanaLLM/core-leads" {
			t.Errorf("the catch-all rule must be overridden by the later matching rule: %v", assignment.HumanReviewers)
		}
	}

	if len(assignment.BotReviewers) != 1 || assignment.BotReviewers[0] != "acme-review[bot]" {
		t.Errorf("expected the configured bot reviewer acme-review[bot], got: %v", assignment.BotReviewers)
	}
	many, err := AssignReviewers(touched, codeowners, []string{"acme-review[bot]", " acme-lint[bot] "})
	if err != nil || strings.Join(many.BotReviewers, ",") != "acme-review[bot],acme-lint[bot]" {
		t.Errorf("two configured bots = (%v, %v), want both in order, trimmed", many, err)
	}
}

// Negative (ADR-0014 §4): with no forge.review_bot no bot is requested, and a bot list the
// caller cannot mean (an empty name, more than MaxBotReviewers) is refused, not trimmed.
func TestAssignReviewers_Negative_NoBuiltInBot(t *testing.T) {
	for name, bots := range map[string][]string{"nil": nil, "empty": {}} {
		assignment, err := AssignReviewers([]string{"a.go"}, "* @acme/core\n", bots)
		if err != nil || assignment.BotReviewers == nil || len(assignment.BotReviewers) != 0 {
			t.Errorf("%s bots = (%+v, %v), want no bot reviewer", name, assignment, err)
		}
	}
	if assignment, err := AssignReviewers([]string{"a.go"}, "* @acme/core\n", []string{"acme-review[bot]", "  "}); err == nil {
		t.Errorf("a blank bot name: assignment = %+v, want an error", assignment)
	}
}

func TestAssignReviewers_Boundary_BotLimit(t *testing.T) {
	bots := make([]string, MaxBotReviewers+1)
	for i := range bots {
		bots[i] = fmt.Sprintf("acme-%d[bot]", i)
	}
	assignment, err := AssignReviewers(nil, "", bots[:MaxBotReviewers])
	if err != nil || len(assignment.BotReviewers) != MaxBotReviewers {
		t.Fatalf("%d bots = (%v, %v), want all accepted", MaxBotReviewers, assignment, err)
	}
	if assignment, err := AssignReviewers(nil, "", bots); err == nil {
		t.Fatalf("%d bots = %+v, want the limit refused rather than truncated", len(bots), assignment)
	}
}

// CODEOWNERS patterns follow gitignore semantics; a prefix test without a separator
// boundary hands ownership of unrelated directories to the wrong team.
func TestMatchPattern_3D(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		// Positive
		{"*", "any/where.go", true},
		{"*.go", "internal/forge/pr.go", true},
		{"docs/", "docs/wiki/Home.md", true},
		{"docs/*", "docs/index.md", true},
		{"internal/**", "internal/forge/deep/x.go", true},
		{"/cmd/standardsctl/main.go", "cmd/standardsctl/main.go", true},
		{"internal/forge/*", "internal/forge/pr.go", true},
		// Negative: the separator boundary must hold
		{"docs/*", "docs-old/README.md", false},
		{"internal/forge/*", "internal/forgery/x.go", false},
		{"docs/", "docs-old/README.md", false},
		{"docs/*", "docs/wiki/Home.md", false},
		{"*.go", "internal/forge/pr.md", false},
		// Boundary
		{"", "a.go", false},
		{"*.go", "", false},
		{"**", "a/b/c.go", true},
	}
	for _, tc := range cases {
		if got := matchPattern(tc.pattern, tc.path); got != tc.want {
			t.Errorf("matchPattern(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func TestAssignReviewers_Boundary_PathLimit(t *testing.T) {
	codeowners := "internal/base/* @team-base\ninternal/limit/* @team-limit\ninternal/beyond/* @team-beyond\n"

	// 1. Exactly at limit (MaxPathsLimit paths): the path at the boundary index
	// MaxPathsLimit-1 must be evaluated and contribute its reviewer.
	pathsAtLimit := make([]string, MaxPathsLimit)
	for i := 0; i < MaxPathsLimit-1; i++ {
		pathsAtLimit[i] = "internal/base/file.go"
	}
	pathsAtLimit[MaxPathsLimit-1] = "internal/limit/boundary.go"

	atLimit, err := AssignReviewers(pathsAtLimit, codeowners, nil)
	if err != nil {
		t.Fatalf("unexpected error at limit: %v", err)
	}
	wantAtLimit := []string{"@team-base", "@team-limit"}
	if !slices.Equal(atLimit.HumanReviewers, wantAtLimit) {
		t.Fatalf("expected reviewers %v at limit, got %v", wantAtLimit, atLimit.HumanReviewers)
	}

	// 2. Beyond limit (MaxPathsLimit+10 paths): paths at and past MaxPathsLimit
	// must be ignored and not change the reviewer assignment.
	pathsBeyond := make([]string, MaxPathsLimit+10)
	for i := 0; i < MaxPathsLimit; i++ {
		pathsBeyond[i] = "internal/base/file.go"
	}
	for i := MaxPathsLimit; i < len(pathsBeyond); i++ {
		pathsBeyond[i] = "internal/beyond/ignored.go"
	}

	beyond, err := AssignReviewers(pathsBeyond, codeowners, nil)
	if err != nil {
		t.Fatalf("unexpected error beyond limit: %v", err)
	}
	wantBeyond := []string{"@team-base"}
	if !slices.Equal(beyond.HumanReviewers, wantBeyond) {
		t.Fatalf("expected reviewers %v beyond limit, got %v", wantBeyond, beyond.HumanReviewers)
	}
}

func TestAnalyzeCommit_Positive_NonBreakingAndBreaking(t *testing.T) {
	// 1. Non-breaking commit
	nonBreaking := "feat(forge): add multi-forge issue syncing"
	res1, err1 := AnalyzeCommit(nonBreaking)
	if err1 != nil || !res1.Valid || res1.IsBreaking {
		t.Fatalf("expected valid non-breaking commit, got: %+v, err: %v", res1, err1)
	}

	// 2. Breaking commit with valid Migration footer
	breaking := `feat(api)!: remove deprecated legacy issue endpoint

Migration:
All callers must upgrade to POST /v2/issues before December 2026.`

	res2, err2 := AnalyzeCommit(breaking)
	if err2 != nil || !res2.Valid || !res2.IsBreaking || !res2.HasMigrationFooter {
		t.Fatalf("expected valid breaking commit with migration footer, got: %+v, err: %v", res2, err2)
	}
	if !strings.Contains(res2.MigrationText, "POST /v2/issues") {
		t.Errorf("migration instructions not parsed properly: %s", res2.MigrationText)
	}
}

func TestTranscribeDiscussionToADR_Positive(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	disc := Discussion{
		ID:                   42,
		Title:                "Multi-Forge Git Collaboration Federation",
		Category:             "RFC",
		Author:               "acme-architect",
		Status:               "approved",
		ContextText:          "Modern fleets span GitHub, GitLab, and Gitea.",
		DecisionText:         "Adopt declarative Forge interface across all providers.",
		PositiveConsequences: []string{"Decoupled vendor neutrality"},
		NegativeConsequences: []string{"Multiple API clients to maintain"},
		CreatedAt:            time.Now(),
	}

	adr, err := TranscribeDiscussionToADR(ctx, disc, tempDir, tempDir)
	if err != nil {
		t.Fatalf("unexpected error transcribing discussion: %v", err)
	}
	if adr.Number != 1 {
		t.Fatalf("expected ADR number 1, got %d", adr.Number)
	}
	if adr.Slug != "multi-forge-git-collaboration-federation" {
		t.Fatalf("unexpected slug: %s", adr.Slug)
	}
	if adr.Existing {
		t.Fatalf("expected newly created ADR to have Existing=false")
	}
	initialData, err := os.ReadFile(adr.FilePath)
	if err != nil {
		t.Fatalf("expected ADR file to exist at %s: %v", adr.FilePath, err)
	}
	if !strings.Contains(string(initialData), "Discussion: #42") {
		t.Fatalf("expected ADR file to carry discussion marker, got:\n%s", string(initialData))
	}

	// Positive (second transcription for the same discussion writes nothing and reports the existing record)
	adr2, err := TranscribeDiscussionToADR(ctx, disc, tempDir, tempDir)
	if err != nil {
		t.Fatalf("unexpected error on idempotent second transcription: %v", err)
	}
	if !adr2.Existing {
		t.Fatalf("expected second transcription to report Existing=true")
	}
	if adr2.Number != adr.Number || adr2.FilePath != adr.FilePath || adr2.Content != adr.Content {
		t.Fatalf("expected reported ADR to match existing record, got adr2=%+v, want adr1=%+v", adr2, adr)
	}

	entries, err := os.ReadDir(tempDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected exactly 1 ADR file in directory, got %d: %v", len(entries), entries)
	}
}

func TestGenerateWiki_Positive(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	manifest, err := GenerateWiki(ctx, wikiRepoRoot(t, "my-repo", canonicalAgentsMD(t)), tempDir, "")
	if err != nil {
		t.Fatalf("unexpected error generating wiki: %v", err)
	}
	if len(manifest.Pages) != 6 {
		t.Fatalf("expected 6 wiki pages, got %d", len(manifest.Pages))
	}

	// Every page but the moved stub draws its diagram as an interactive figure, and no page
	// carries a Mermaid fence: the root site no longer renders Mermaid, so a Mermaid fence in
	// docs/wiki fails the figure checks in tools/figures/checks.mjs (ADR-0015, section 9).
	expectedFigures := map[string]string{
		"Home.md":                 "governance-lifecycle",
		"HISS-Invariants.md":      "verification-ladder",
		"HISS-16-Invariants.md":   "",
		"HISS-Matrix.md":          "verification-ladder",
		"Architecture-Lattice.md": "lattice-join",
		"API-Reference.md":        "forge-federation",
	}

	for ef, slug := range expectedFigures {
		data, err := os.ReadFile(filepath.Join(tempDir, ef))
		if err != nil {
			t.Errorf("missing expected wiki page %s: %v", ef, err)
			continue
		}
		page := string(data)
		if got := strings.Count(page, "```figure\n"); (slug == "" && got != 0) || (slug != "" && got != 1) {
			t.Errorf("wiki page %s holds %d figure fences, want exactly the %q figure", ef, got, slug)
		}
		if slug != "" && !strings.Contains(page, "```figure\n"+slug+"\n```\n") {
			t.Errorf("wiki page %s lacks the figure fence for %q", ef, slug)
		}
		if strings.Contains(page, "```mermaid") {
			t.Errorf("wiki page %s still carries a Mermaid fence", ef)
		}
	}
}

// TestGenerateWiki_Boundary_EveryFigureHasCommittedOutputs holds each figure the generator
// names to a committed spec and build output, so a generated page can never name a figure
// the site hook and the wiki sync would refuse to render. The fence parser is exercised on
// the smallest shapes too: a page without a fence names nothing, and an unclosed fence
// is not a figure.
func TestGenerateWiki_Boundary_EveryFigureHasCommittedOutputs(t *testing.T) {
	manifest, err := GenerateWiki(t.Context(), wikiRepoRoot(t, "my-repo", canonicalAgentsMD(t)), t.TempDir(), "")
	if err != nil {
		t.Fatalf("GenerateWiki: %v", err)
	}
	named := 0
	for _, page := range manifest.Pages {
		for _, slug := range figureSlugs(page.Content) {
			named++
			for _, rel := range []string{"docs/figures/" + slug + ".ts", "docs/assets/figures/" + slug + ".json"} {
				if _, err := os.Stat(filepath.Join("..", "..", filepath.FromSlash(rel))); err != nil {
					t.Errorf("%s names figure %q, but %s is missing: %v", page.Name, slug, rel, err)
				}
			}
		}
	}
	if named != 5 {
		t.Errorf("generated pages name %d figures, want 5", named)
	}
	if got := figureSlugs("# Plain\n"); len(got) != 0 {
		t.Errorf("figureSlugs(plain page) = %v, want none", got)
	}
	if got := figureSlugs("```figure\nopen-ended\n"); len(got) != 0 {
		t.Errorf("figureSlugs(unclosed fence) = %v, want none", got)
	}
}

// figureSlugs returns the slug of every closed ```figure fence in content, in page order.
func figureSlugs(content string) []string {
	var slugs []string
	for _, m := range figureFencePattern.FindAllStringSubmatch(content, -1) {
		slugs = append(slugs, m[1])
	}
	return slugs
}

// figureFencePattern matches one closed figure fence holding a single kebab-case slug.
var figureFencePattern = regexp.MustCompile("(?m)^```figure\\n([a-z0-9-]+)\\n```$")

// stubEnforcementClaim matches a GitLab, Gitea or Forgejo name followed, within three words of
// the same clause, by an enforcement verb: the shape of a sentence that credits a stub driver
// with governance it never applies.
var stubEnforcementClaim = regexp.MustCompile(`(?i)\b(gitlab|gitea|forgejo)\b(?:[^\w.;]+\w+){0,3}?[^\w.;]+(enforc|reconcil|synchroni[sz]|protect)`)

// ============================================================================
// 2. NEGATIVE TESTS (3D Dimension 2)
// ============================================================================

func TestNewForge_Negative_InvalidProvider(t *testing.T) {
	_, err := NewForge("bitbucket", "token", "")
	if err == nil {
		t.Fatalf("expected error for unsupported forge provider, got nil")
	}
}

func TestSyncIssues_Negative_NilForgeAndUnauthenticated(t *testing.T) {
	ctx := context.Background()
	_, err := SyncIssues(ctx, nil, []IssueSpec{{Title: "Test"}})
	if err == nil {
		t.Fatalf("expected error for nil forge, got nil")
	}

	unauth := NewGitHubDriver("", "")
	_, errUnauth := SyncIssues(ctx, unauth, []IssueSpec{{Title: "Test"}})
	if errUnauth == nil {
		t.Fatalf("expected error for unauthenticated forge, got nil")
	}
}

func TestSyncIssues_Negative_EmptyTitleAndCancelledContext(t *testing.T) {
	ctx := context.Background()
	gh := NewGitHubDriver("token", "")

	_, err := SyncIssues(ctx, gh, []IssueSpec{{Title: ""}})
	if err == nil {
		t.Fatalf("expected error for issue with empty title")
	}

	cancCtx, cancel := context.WithCancel(ctx)
	cancel()
	_, errCanc := SyncIssues(cancCtx, gh, []IssueSpec{{Title: "Valid"}})
	if errCanc == nil {
		t.Fatalf("expected error for cancelled context")
	}
}

func TestValidatePRChecklist_Negative_MissingInvariants(t *testing.T) {
	// Missing 3D test check and receipt
	partialBody := `
## Summary
Incomplete PR.

## Checklist
- [x] **HISS-16 (Context Integrity)**: Checked.
- [ ] **3D Test Discipline (HISS-15)**: Not done yet.
`
	res, err := ValidatePRChecklist(partialBody)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected checklist validation to fail on missing 3D tests and receipt")
	}
	if len(res.Errors) < 2 {
		t.Fatalf("expected at least 2 errors, got: %v", res.Errors)
	}
}

func TestAnalyzeCommit_Negative_BreakingWithoutMigration(t *testing.T) {
	breakingNoMigration := "feat(protocol)!: breaking protocol payload change without footer"
	res, err := AnalyzeCommit(breakingNoMigration)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Valid {
		t.Fatalf("expected breaking commit without migration footer to be invalid")
	}
	if len(res.Errors) == 0 || !strings.Contains(res.Errors[0], "HISS-14 violation") {
		t.Fatalf("expected HISS-14 violation error, got: %v", res.Errors)
	}
}

func TestTranscribeDiscussionToADR_Negative_UnapprovedAndEmpty(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	unapproved := Discussion{
		ID:           1,
		Title:        "Proposal",
		Status:       "open",
		ContextText:  "Some context",
		DecisionText: "Some decision",
	}
	_, err := TranscribeDiscussionToADR(ctx, unapproved, tempDir, tempDir)
	if err == nil {
		t.Fatalf("expected error transcribing unapproved discussion")
	}

	emptyTitle := Discussion{
		ID:           2,
		Title:        "",
		Status:       "approved",
		ContextText:  "Some context",
		DecisionText: "Some decision",
	}
	_, errTitle := TranscribeDiscussionToADR(ctx, emptyTitle, tempDir, tempDir)
	if errTitle == nil {
		t.Fatalf("expected error on empty discussion title")
	}

	negativeID := Discussion{
		ID:           -1,
		Title:        "Negative ID",
		Status:       "approved",
		ContextText:  "Some context",
		DecisionText: "Some decision",
	}
	if _, errNeg := TranscribeDiscussionToADR(ctx, negativeID, tempDir, tempDir); errNeg == nil {
		t.Fatalf("expected error on negative discussion ID")
	}
}

func TestTranscribeDiscussionToADR_Negative_ChangedDiscussionRefused(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	original := Discussion{
		ID:           55,
		Title:        "Initial Decision",
		Status:       "approved",
		ContextText:  "Original context",
		DecisionText: "Original decision",
	}
	adr, err := TranscribeDiscussionToADR(ctx, original, tempDir, tempDir)
	if err != nil {
		t.Fatalf("transcribe initial discussion: %v", err)
	}

	origContent, err := os.ReadFile(adr.FilePath)
	if err != nil {
		t.Fatalf("read original ADR: %v", err)
	}

	// Negative: a changed discussion with an existing record is refused, file unchanged.
	changed := original
	changed.DecisionText = "Modified decision after acceptance"
	_, err = TranscribeDiscussionToADR(ctx, changed, tempDir, tempDir)
	if err == nil {
		t.Fatalf("expected refusal when transcribing changed discussion")
	}
	if !strings.Contains(err.Error(), "already transcribed in") || !strings.Contains(err.Error(), "an accepted record is immutable") {
		t.Fatalf("expected immutable refusal naming file, got: %v", err)
	}
	if !strings.Contains(err.Error(), adr.FilePath) {
		t.Fatalf("expected error to name existing file %s, got: %v", adr.FilePath, err)
	}

	currentContent, err := os.ReadFile(adr.FilePath)
	if err != nil {
		t.Fatalf("read ADR after refusal: %v", err)
	}
	if string(currentContent) != string(origContent) {
		t.Fatalf("expected ADR file to remain unchanged on disk, got %s, want %s", string(currentContent), string(origContent))
	}
}

func TestGenerateWiki_Negative_EmptyOutputDirAndCancelledContext(t *testing.T) {
	ctx := context.Background()
	_, err := GenerateWiki(ctx, "repo", "", "")
	if err == nil {
		t.Fatalf("expected error on empty output directory")
	}

	cancCtx, cancel := context.WithCancel(ctx)
	cancel()
	_, errCanc := GenerateWiki(cancCtx, "repo", t.TempDir(), "")
	if errCanc == nil {
		t.Fatalf("expected error on cancelled context")
	}
}

// The API reference must not credit the GitLab or Gitea driver with enforcement: both are
// reached only through forge.NewForge, which only tests call, and fail every enforcement
// method with ErrNotImplemented.
func TestGenerateAPIReferenceWiki_Negative_NoStubEnforcementClaim(t *testing.T) {
	content := generateAPIReferenceWiki().Content
	for _, want := range []string{"ErrNotImplemented", "no production caller", "`forge.NewGitHubDriver`"} {
		if !strings.Contains(content, want) {
			t.Errorf("API reference must state %q", want)
		}
	}
	if m := stubEnforcementClaim.FindString(content); m != "" {
		t.Errorf("API reference credits a stub driver with enforcement: %q", m)
	}
}

func TestStubEnforcementClaim_Negative_CatchesDriverSentences(t *testing.T) {
	for _, claim := range []string{
		"The GitLab driver reconciles branch protections.",
		"The GitLab and Gitea drivers enforce protections.",
		"Gitea synchronizes labels and issues.",
		"forgejo protects main",
	} {
		if !stubEnforcementClaim.MatchString(claim) {
			t.Errorf("claim %q was not caught", claim)
		}
	}
}

// ============================================================================
// 3. BOUNDARY TESTS (3D Dimension 3)
// ============================================================================

// Three words between the driver name and the verb is the widest claim caught; a fourth word,
// or a clause boundary, ends the window, so a later sentence that names ErrNotImplemented
// for every enforcement method is not read as a claim.
func TestStubEnforcementClaim_Boundary_WindowAndClause(t *testing.T) {
	cases := map[string]bool{
		"GitLab one two three enforces":      true,
		"GitLab one two three four enforces": false,
		"the GitLab and Gitea drivers are reached only from tests. They check that a token is set and return ErrNotImplemented from every enforcement method.": false,
		"Gitea drivers; reconcile nothing": false,
		"":                                 false,
	}
	for text, want := range cases {
		if got := stubEnforcementClaim.MatchString(text); got != want {
			t.Errorf("stubEnforcementClaim(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestIssueDependencyParsing_Boundary_EmptyAndNoMatch(t *testing.T) {
	refs1 := ParseIssueDependencies("")
	if len(refs1) != 0 {
		t.Fatalf("expected 0 refs for empty body, got %d", len(refs1))
	}

	refs2 := ParseIssueDependencies("Regular body text without any depends-on markers.")
	if len(refs2) != 0 {
		t.Fatalf("expected 0 refs for plain text, got %d", len(refs2))
	}
}

func TestValidatePRChecklist_Boundary_EmptyBody(t *testing.T) {
	_, err := ValidatePRChecklist("")
	if err == nil {
		t.Fatalf("expected error for empty PR body")
	}
}

// Conventional Commits 1.0.0 declares BREAKING-CHANGE synonymous with BREAKING CHANGE.
func TestAnalyzeCommit_Negative_BothBreakingFooterSpellings(t *testing.T) {
	for _, token := range []string{"BREAKING CHANGE:", "BREAKING-CHANGE:"} {
		msg := "feat(api): drop v1 endpoint\n\n" + token + " v1 removed"
		res, err := AnalyzeCommit(msg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !res.IsBreaking {
			t.Fatalf("footer %q was not recognised as breaking", token)
		}
		if res.Valid {
			t.Fatalf("footer %q without a Migration: footer must be invalid", token)
		}
	}

	withMigration := "feat(api): drop v1 endpoint\n\nBREAKING-CHANGE: v1 removed\nMigration: call /v2/issues instead"
	res, err := AnalyzeCommit(withMigration)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsBreaking || !res.HasMigrationFooter || !res.Valid {
		t.Fatalf("expected a valid breaking commit, got %+v", res)
	}
}

func TestAnalyzeCommit_Boundary_EmptyMessage(t *testing.T) {
	_, err := AnalyzeCommit("")
	if err == nil {
		t.Fatalf("expected error for empty commit message")
	}
}

func TestTranscribeDiscussionToADR_Boundary_IncrementalNumbering(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	// Seed directory with 0001-first.md and 0002-second.md without markers (written by older version).
	if err := os.WriteFile(filepath.Join(tempDir, "0001-first.md"), []byte("# ADR-0001: First\n\n## Status\nAccepted\n\n## Context\nLegacy context without marker.\n"), 0644); err != nil {
		t.Fatalf("failed to seed 0001: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tempDir, "0002-second.md"), []byte("# ADR-0002: Second\n\n## Status\nAccepted\n\n## Context\nLegacy context without marker.\n"), 0644); err != nil {
		t.Fatalf("failed to seed 0002: %v", err)
	}

	// Boundary: a record without a marker written by an older version is not taken for any discussion.
	// Transcribing discussion #1 does not take 0001-first.md; it allocates the next available sequence number.
	disc1 := Discussion{
		ID:           1,
		Title:        "First Modern Choice",
		Status:       "Accepted",
		ContextText:  "Valid context",
		DecisionText: "Valid decision",
	}
	adr1, err := TranscribeDiscussionToADR(ctx, disc1, tempDir, tempDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if adr1.Number != 3 {
		t.Fatalf("expected next ADR number 3, got %d", adr1.Number)
	}
	if !strings.HasSuffix(adr1.FilePath, "0003-first-modern-choice.md") {
		t.Fatalf("unexpected file path: %s", adr1.FilePath)
	}

	// Boundary: two different discussions get two records with consecutive numbers.
	disc2 := Discussion{
		ID:           2,
		Title:        "Second Modern Choice",
		Status:       "Accepted",
		ContextText:  "Valid context 2",
		DecisionText: "Valid decision 2",
	}
	adr2, err := TranscribeDiscussionToADR(ctx, disc2, tempDir, tempDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if adr2.Number != 4 {
		t.Fatalf("expected consecutive ADR number 4, got %d", adr2.Number)
	}
	if !strings.HasSuffix(adr2.FilePath, "0004-second-modern-choice.md") {
		t.Fatalf("unexpected file path: %s", adr2.FilePath)
	}
}

func TestTranscribeDiscussionToADR_Boundary_NonLatinTitleAndOverwrite(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	// Boundary: non-Latin title falls back to discussion-<id> slug while retaining original title in markdown.
	first := Discussion{
		ID: 11, Title: "設計方針", Status: "approved",
		ContextText: "context", DecisionText: "decision",
	}
	adr1, err := TranscribeDiscussionToADR(ctx, first, tempDir, tempDir)
	if err != nil || adr1.Slug != "discussion-11" {
		t.Fatalf("unexpected error or slug: %v, %+v", err, adr1)
	}

	second := first
	second.ID = 12
	second.Title = "アーキテクチャ"
	adr2, err := TranscribeDiscussionToADR(ctx, second, tempDir, tempDir)
	if err != nil || adr2.Number != 2 || adr2.FilePath == adr1.FilePath {
		t.Fatalf("unexpected second adr: %+v, err=%v", adr2, err)
	}

	data, err := os.ReadFile(adr1.FilePath)
	if err != nil || !strings.Contains(string(data), "設計方針") || !strings.Contains(string(data), "Discussion: #11") {
		t.Fatalf("first ADR missing or overwritten: %v, %s", err, string(data))
	}

	// 1. Reusing an existing discussion ID reports the existing record without advancing sequence or overwriting.
	third := first
	third.ID = 11
	adr3, err := TranscribeDiscussionToADR(ctx, third, tempDir, tempDir)
	if err != nil || adr3.Number != 1 || adr3.FilePath != adr1.FilePath || !adr3.Existing {
		t.Fatalf("expected existing ADR #1 reported without advance, got adr=%+v, err=%v", adr3, err)
	}

	// 2. An existing record is immutable: an actual path collision on disk is an error, never a silent rewrite.
	collisionPath := filepath.Join(tempDir, "0003-discussion-13.md")
	if err := os.Mkdir(collisionPath, 0o750); err != nil {
		t.Fatalf("failed to create existing collision path: %v", err)
	}
	fourth := first
	fourth.ID = 13
	_, err = TranscribeDiscussionToADR(ctx, fourth, tempDir, tempDir)
	if err == nil {
		t.Fatalf("expected collision error for %s, got nil", collisionPath)
	}
	if !strings.Contains(err.Error(), "already exists: an accepted record is immutable") || !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected collision immutability error matching os.ErrExist, got: %v", err)
	}
}

// TestTranscribeDiscussionToADR_Boundary_ConcurrentExclusiveCreate pins the contract for
// concurrent calls on one discussion: exactly one writes the record and every other returns
// it as existing, with no error. Workers start together on each round so that some scan the
// directory before the winner links its record and collide on the exclusive create; a
// collision that is refused instead of rescanned fails the round.
func TestTranscribeDiscussionToADR_Boundary_ConcurrentExclusiveCreate(t *testing.T) {
	const (
		workers = 8
		rounds  = 20
	)
	disc := Discussion{
		ID:           99,
		Title:        "Concurrent Decision",
		Status:       "approved",
		ContextText:  "Testing concurrent writers",
		DecisionText: "Only one writer creates the record",
	}
	for round := 0; round < rounds; round++ {
		created, existing, errs := transcribeConcurrently(t, disc, workers)
		if len(errs) != 0 || created != 1 || existing != workers-1 {
			t.Fatalf("round %d: created=%d existing=%d errors=%v; want created=1 existing=%d and no error",
				round, created, existing, errs, workers-1)
		}
	}
}

// transcribeConcurrently runs workers calls of TranscribeDiscussionToADR for disc into one
// fresh directory, released together, and counts the records created, the records returned
// as existing and the errors. It also requires the directory to hold exactly one entry.
func transcribeConcurrently(t *testing.T, disc Discussion, workers int) (created, existing int, errs []error) {
	t.Helper()
	tempDir := t.TempDir()
	type outcome struct {
		adr *ADR
		err error
	}
	start := make(chan struct{})
	results := make(chan outcome, workers)
	for i := 0; i < workers; i++ {
		go func() {
			<-start
			adr, err := TranscribeDiscussionToADR(context.Background(), disc, tempDir, tempDir)
			results <- outcome{adr: adr, err: err}
		}()
	}
	close(start)
	for i := 0; i < workers; i++ {
		res := <-results
		switch {
		case res.err != nil:
			errs = append(errs, res.err)
		case res.adr.Existing:
			existing++
		default:
			created++
		}
	}
	entries, err := os.ReadDir(tempDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected exactly 1 entry in %s, got %v (err %v)", tempDir, entries, err)
	}
	return created, existing, errs
}

func TestTranscribeDiscussionToADR_Boundary_SymlinkToDirEntry(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	targetDir := filepath.Join(tempDir, "target-sub-dir")
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		t.Fatalf("mkdir targetDir: %v", err)
	}

	linkPath := filepath.Join(tempDir, "0001-directory-link.md")
	if err := os.Symlink(targetDir, linkPath); err != nil {
		t.Skipf("symlinks unsupported on this platform: %v", err)
	}

	disc := Discussion{
		ID:           102,
		Title:        "Decision After Symlinked Dir",
		Status:       "approved",
		ContextText:  "Testing symlink to directory entry handling",
		DecisionText: "TranscribeDiscussionToADR skips reading symlinked directory and counts it toward sequence",
	}

	adr, err := TranscribeDiscussionToADR(ctx, disc, tempDir, tempDir)
	if err != nil {
		t.Fatalf("unexpected error with symlinked directory entry: %v", err)
	}
	if adr.Number != 2 {
		t.Fatalf("expected next ADR number 2, got %d", adr.Number)
	}
	if !strings.HasSuffix(adr.FilePath, "0002-decision-after-symlinked-dir.md") {
		t.Fatalf("unexpected file path: %s", adr.FilePath)
	}
}

func TestTranscribeDiscussionToADR_Boundary_OversizeEntry(t *testing.T) {
	ctx := context.Background()
	tempDir := t.TempDir()

	oversizePath := filepath.Join(tempDir, "0001-oversize.md")
	file, err := os.Create(oversizePath)
	if err != nil {
		t.Fatalf("create oversize file: %v", err)
	}
	if err := file.Truncate(maxADRFileBytes + 16); err != nil {
		if closeErr := file.Close(); closeErr != nil {
			t.Fatalf("close oversize file: %v (truncate err: %v)", closeErr, err)
		}
		t.Fatalf("truncate oversize file: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close oversize file: %v", err)
	}

	disc := Discussion{
		ID:           103,
		Title:        "Decision After Oversize File",
		Status:       "approved",
		ContextText:  "Testing oversize entry handling",
		DecisionText: "TranscribeDiscussionToADR skips oversize entry and counts it toward sequence",
	}

	adr, err := TranscribeDiscussionToADR(ctx, disc, tempDir, tempDir)
	if err != nil {
		t.Fatalf("unexpected error with oversize entry: %v", err)
	}
	if adr.Number != 2 {
		t.Fatalf("expected next ADR number 2, got %d", adr.Number)
	}
	if !strings.HasSuffix(adr.FilePath, "0002-decision-after-oversize-file.md") {
		t.Fatalf("unexpected file path: %s", adr.FilePath)
	}
}

func TestTranscribeDiscussionToADR_Negative_CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tempDir := t.TempDir()

	disc := Discussion{
		ID:           104,
		Title:        "Cancelled",
		Status:       "approved",
		ContextText:  "Context",
		DecisionText: "Decision",
	}

	_, err := TranscribeDiscussionToADR(ctx, disc, tempDir, tempDir)
	if err == nil || !strings.Contains(err.Error(), "context cancelled") {
		t.Fatalf("expected context cancelled error, got %v", err)
	}
}

func TestGenerateWiki_Boundary_RepoNameFromRelativeRoot(t *testing.T) {
	ctx := context.Background()

	agents := canonicalAgentsMD(t)
	root := wikiRepoRoot(t, "my-repo", agents)
	manifest, err := GenerateWiki(ctx, root, t.TempDir(), "")
	if err != nil {
		t.Fatalf("unexpected error generating wiki: %v", err)
	}
	if !strings.Contains(manifest.Pages[0].Content, "acme/my-repo Wiki Portal") {
		t.Errorf("home page does not name the repository: %s", manifest.Pages[0].Content[:80])
	}

	// "." is what the CLI passes; it must resolve to the working directory's own identity,
	// not to a hard-coded placeholder or to the directory names around it.
	relRoot := wikiRepoRoot(t, "relative-repo", agents)
	t.Chdir(relRoot)
	relManifest, err := GenerateWiki(ctx, ".", t.TempDir(), "")
	if err != nil {
		t.Fatalf("unexpected error generating wiki from '.': %v", err)
	}
	want := "acme/relative-repo Wiki Portal"
	if !strings.Contains(relManifest.Pages[0].Content, want) {
		t.Errorf("expected home page to contain %q, got %q", want, relManifest.Pages[0].Content[:80])
	}
}

func TestAssignReviewers_Boundary_EmptyCodeowners(t *testing.T) {
	assignment, err := AssignReviewers([]string{"cmd/standardsctl/main.go"}, "", []string{"acme-review[bot]"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(assignment.HumanReviewers) != 0 {
		t.Fatalf("expected 0 human reviewers for empty codeowners, got %d", len(assignment.HumanReviewers))
	}
	if len(assignment.BotReviewers) != 1 || assignment.BotReviewers[0] != "acme-review[bot]" {
		t.Fatalf("expected the configured bot reviewer to still be assigned")
	}
}

package forge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// recordedRulesetRequest captures one API call made by the driver.
type recordedRulesetRequest struct {
	Method        string
	Path          string
	Authorization string
	Body          map[string]any
}

// rulesetServer fakes the GitHub rulesets API on the loopback interface: GET on the
// collection lists the configured rulesets, GET on one ruleset returns the document last
// written to it (or its listing entry), a POST stores a new ruleset as id 99 and a PUT
// replaces one. A non-zero writeStatus answers every write with that status instead.
type rulesetServer struct {
	mu          sync.Mutex
	existing    []map[string]any
	stored      map[int]map[string]any
	requests    []recordedRulesetRequest
	writeStatus int
	srv         *httptest.Server
}

// createdRulesetID is the id rulesetServer assigns to a created ruleset.
const createdRulesetID = 99

func newRulesetServer(t *testing.T, existing []map[string]any, writeStatus int) *rulesetServer {
	t.Helper()
	rs := &rulesetServer{existing: existing, writeStatus: writeStatus}
	rs.srv = httptest.NewServer(http.HandlerFunc(rs.handle))
	t.Cleanup(rs.srv.Close)
	return rs
}

func (rs *rulesetServer) handle(w http.ResponseWriter, r *http.Request) {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	var body map[string]any
	data, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(data) > 0 {
		if jerr := json.Unmarshal(data, &body); jerr != nil {
			http.Error(w, jerr.Error(), http.StatusBadRequest)
			return
		}
	}
	rs.requests = append(rs.requests, recordedRulesetRequest{
		Method: r.Method, Path: r.URL.RequestURI(), Authorization: r.Header.Get("Authorization"), Body: body,
	})
	rs.serve(w, r.Method, r.URL.Path, body)
}

// serve answers one rulesets API call; callers hold rs.mu or own rs exclusively.
func (rs *rulesetServer) serve(w http.ResponseWriter, method, path string, body map[string]any) {
	if rs.stored == nil {
		rs.stored = map[int]map[string]any{}
	}
	id := 0
	if _, after, found := strings.Cut(path, "/rulesets/"); found {
		if _, err := fmt.Sscanf(after, "%d", &id); err != nil {
			writeRulesetJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
	}
	if method == http.MethodGet {
		rs.serveRead(w, id)
		return
	}
	status := rs.writeStatus
	if status == 0 {
		status = http.StatusOK
		if method == http.MethodPost {
			status, id = http.StatusCreated, createdRulesetID
		}
	}
	if status >= http.StatusMultipleChoices {
		writeRulesetJSON(w, status, map[string]any{"message": "rejected"})
		return
	}
	doc := maps.Clone(body)
	if doc == nil {
		doc = map[string]any{}
	}
	doc["id"] = id
	rs.stored[id] = doc
	writeRulesetJSON(w, status, doc)
}

func (rs *rulesetServer) serveRead(w http.ResponseWriter, id int) {
	if id == 0 {
		writeRulesetJSON(w, http.StatusOK, rs.existing)
		return
	}
	if doc, found := rs.stored[id]; found {
		writeRulesetJSON(w, http.StatusOK, doc)
		return
	}
	for _, entry := range rs.existing {
		if fmt.Sprint(entry["id"]) == fmt.Sprint(id) {
			writeRulesetJSON(w, http.StatusOK, entry)
			return
		}
	}
	writeRulesetJSON(w, http.StatusNotFound, map[string]any{"message": "Not Found"})
}

func writeRulesetJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		return
	}
}

func (rs *rulesetServer) recorded() []recordedRulesetRequest {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return append([]recordedRulesetRequest{}, rs.requests...)
}

// rulesetRuleTypes extracts the rule type names from a recorded ruleset payload.
func rulesetRuleTypes(body map[string]any) []string {
	rules, ok := body["rules"].([]any)
	if !ok {
		return nil
	}
	types := make([]string, 0, len(rules))
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if typ, ok := rule["type"].(string); ok {
			types = append(types, typ)
		}
	}
	return types
}

func TestReconcileProtection_Positive_CreateThenUpdate(t *testing.T) {
	ctx := context.Background()
	policy := &config.BranchProtectionPolicy{EnforceLinearHistory: true, RequireSignedCommits: false, RequiredApprovingReviewers: 2, DismissStaleReviews: true}

	// No ruleset yet: the driver lists, then creates.
	rs := newRulesetServer(t, nil, 0)
	gh := NewGitHubDriver("ghp_real", rs.srv.URL)
	gh.SetRepository("acme", "widgets")
	if err := gh.ReconcileProtection(ctx, "main", policy); err != nil {
		t.Fatalf("create: %v", err)
	}
	reqs := rs.recorded()
	if len(reqs) != 3 || reqs[2].Method != http.MethodGet || reqs[2].Path != "/repos/acme/widgets/rulesets/99" {
		t.Fatalf("expected GET + POST + readback GET, got %+v", reqs)
	}
	if reqs[0].Method != http.MethodGet || reqs[0].Path != "/repos/acme/widgets/rulesets?per_page=100&page=1" {
		t.Fatalf("unexpected listing request: %+v", reqs[0])
	}
	if reqs[1].Method != http.MethodPost || reqs[1].Path != "/repos/acme/widgets/rulesets" {
		t.Fatalf("unexpected create request: %+v", reqs[1])
	}
	if reqs[1].Body["name"] != "main-branch-protection" {
		t.Fatalf("unexpected ruleset name: %v", reqs[1].Body["name"])
	}
	types := rulesetRuleTypes(reqs[1].Body)
	if !containsString(types, "required_linear_history") || containsString(types, "required_signatures") {
		t.Fatalf("rules must follow the policy (linear=true, signed=false), got %v", types)
	}

	// An existing ruleset of the same name is updated in place, never duplicated.
	rs2 := newRulesetServer(t, []map[string]any{{"id": 7, "name": "main-branch-protection"}, {"id": 8, "name": "other"}}, 0)
	gh2 := NewGitHubDriver("ghp_real", rs2.srv.URL)
	gh2.SetRepository("acme", "widgets")
	signed := *policy
	signed.RequireSignedCommits = true
	if err := gh2.ReconcileProtection(ctx, "main", &signed); err != nil {
		t.Fatalf("update: %v", err)
	}
	reqs2 := rs2.recorded()
	if len(reqs2) != 4 || reqs2[1].Path != "/repos/acme/widgets/rulesets/7" || reqs2[2].Method != http.MethodPut ||
		reqs2[2].Path != "/repos/acme/widgets/rulesets/7" || reqs2[3].Method != http.MethodGet {
		t.Fatalf("expected list, live GET, PUT to ruleset 7 and readback, got %+v", reqs2)
	}
	if !containsString(rulesetRuleTypes(reqs2[2].Body), "required_signatures") {
		t.Fatalf("signed policy must emit required_signatures, got %v", rulesetRuleTypes(reqs2[2].Body))
	}
}

func TestReconcileProtection_Negative(t *testing.T) {
	ctx := context.Background()
	policy := &config.BranchProtectionPolicy{EnforceLinearHistory: true}

	// An API rejection surfaces as an error carrying the status.
	rs := newRulesetServer(t, nil, http.StatusForbidden)
	gh := NewGitHubDriver("ghp_real", rs.srv.URL)
	gh.SetRepository("acme", "widgets")
	err := gh.ReconcileProtection(ctx, "main", policy)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected a 403 error, got %v", err)
	}

	// An unset repository is never guessed: no request leaves the process.
	t.Setenv("GITHUB_REPOSITORY", "")
	rs2 := newRulesetServer(t, nil, 0)
	gh2 := NewGitHubDriver("ghp_real", rs2.srv.URL)
	if err := gh2.ReconcileProtection(ctx, "main", policy); !errors.Is(err, ErrRepositoryUnresolved) {
		t.Fatalf("expected ErrRepositoryUnresolved, got %v", err)
	}
	if _, err := gh2.ListIssues(ctx, "all"); !errors.Is(err, ErrRepositoryUnresolved) {
		t.Fatalf("ListIssues: expected ErrRepositoryUnresolved, got %v", err)
	}
	if err := gh2.ReconcileLabels(ctx, []Label{{Name: "x"}}); !errors.Is(err, ErrRepositoryUnresolved) {
		t.Fatalf("ReconcileLabels: expected ErrRepositoryUnresolved, got %v", err)
	}
	if n := len(rs2.recorded()); n != 0 {
		t.Fatalf("expected no requests for an unset repository, got %d", n)
	}

	// An empty token cannot authenticate.
	if err := NewGitHubDriver("", rs2.srv.URL).ReconcileProtection(ctx, "main", policy); err == nil {
		t.Fatal("expected an authentication error for an empty token")
	}

	// A malformed listing is an error rather than a silent create.
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, werr := w.Write([]byte("not json")); werr != nil {
			return
		}
	}))
	t.Cleanup(broken.Close)
	gh3 := NewGitHubDriver("ghp_real", broken.URL)
	gh3.SetRepository("acme", "widgets")
	if err := gh3.ReconcileProtection(ctx, "main", policy); err == nil || !strings.Contains(err.Error(), "parsing repository rulesets") {
		t.Fatalf("expected a parse error, got %v", err)
	}
}

func TestReconcileProtection_Boundary(t *testing.T) {
	ctx := context.Background()
	policy := &config.BranchProtectionPolicy{}
	rs := newRulesetServer(t, nil, 0)

	// Input validation happens before any request.
	live := NewGitHubDriver("ghp_real", rs.srv.URL)
	live.SetRepository("acme", "widgets")
	if err := live.ReconcileProtection(ctx, "", policy); err == nil {
		t.Fatal("expected an error for an empty branch")
	}
	if err := live.ReconcileProtection(ctx, "main", nil); err == nil {
		t.Fatal("expected an error for a nil policy")
	}
	if n := len(rs.recorded()); n != 0 {
		t.Fatalf("expected no requests before validation passes, got %d", n)
	}

	// GITHUB_REPOSITORY is the only fallback, and a minimal policy emits neither
	// optional rule.
	t.Setenv("GITHUB_REPOSITORY", "env-org/env-repo")
	envDriver := NewGitHubDriver("ghp_real", rs.srv.URL)
	if err := envDriver.ReconcileProtection(ctx, "release", policy); err != nil {
		t.Fatalf("env fallback: %v", err)
	}
	reqs := rs.recorded()
	if len(reqs) != 3 || reqs[1].Path != "/repos/env-org/env-repo/rulesets" {
		t.Fatalf("expected a create on env-org/env-repo, got %+v", reqs)
	}
	types := rulesetRuleTypes(reqs[1].Body)
	if containsString(types, "required_linear_history") || containsString(types, "required_signatures") {
		t.Fatalf("minimal policy must emit neither optional rule, got %v", types)
	}
}

func TestReconcileProtectionTokensDoNotBypassRequests(t *testing.T) {
	for _, token := range []string{"test-token", "ordinary-token"} {
		t.Run(token, func(t *testing.T) {
			rs := newRulesetServer(t, nil, 0)
			gh := NewGitHubDriver(token, rs.srv.URL)
			gh.SetRepository("acme", "widgets")
			if err := gh.ReconcileProtection(context.Background(), "main", &config.BranchProtectionPolicy{}); err != nil {
				t.Fatalf("reconcile: %v", err)
			}
			reqs := rs.recorded()
			if len(reqs) != 3 || reqs[0].Method != http.MethodGet || reqs[1].Method != http.MethodPost || reqs[2].Method != http.MethodGet {
				t.Fatalf("every token must perform the real GET, POST and readback GET, got %+v", reqs)
			}
			for _, req := range reqs {
				if req.Authorization != "Bearer "+token {
					t.Fatalf("unexpected authentication header: %q", req.Authorization)
				}
			}
		})
	}
}

func TestReconcileProtectionRejectsRulesetsAboveBound(t *testing.T) {
	existing := make([]map[string]any, issuesPerPage+1)
	for i := range existing {
		existing[i] = map[string]any{"id": i + 1, "name": "other"}
	}
	// The desired ruleset lies beyond the bound: silently truncating the response
	// would incorrectly create another ruleset instead of reporting incomplete data.
	existing[issuesPerPage]["name"] = "main-branch-protection"
	rs := newRulesetServer(t, existing, 0)
	gh := NewGitHubDriver("ordinary-token", rs.srv.URL)
	gh.SetRepository("acme", "widgets")
	err := gh.ReconcileProtection(context.Background(), "main", &config.BranchProtectionPolicy{})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected an explicit listing-bound error, got %v", err)
	}
	if reqs := rs.recorded(); len(reqs) != 1 || reqs[0].Method != http.MethodGet {
		t.Fatalf("oversize listing must fail before any mutation, got %+v", reqs)
	}
}

func TestGitHubDriverUsesDedicatedBoundedClient(t *testing.T) {
	gh := NewGitHubDriver("ordinary-token", "http://127.0.0.1")
	if gh.HTTPClient == nil || gh.HTTPClient.Timeout != defaultHTTPTimeout {
		t.Fatalf("driver must own a client with its bounded timeout, got %+v", gh.HTTPClient)
	}
}

// TestListPullRequestsByHead_GitHub_Positive tests GitHub head pull request listing.
func TestListPullRequestsByHead_GitHub_Positive(t *testing.T) {
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/acme/widgets/pulls" || r.URL.Query().Get("state") != "open" || r.URL.Query().Get("head") != "acme:topic" {
			t.Errorf("unexpected github request: %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		w.WriteHeader(http.StatusOK)
		if _, err := io.WriteString(w, `[{"number":42,"state":"closed","merged_at":"2026-10-31T10:00:00Z","head":{"ref":"topic"}},{"number":43,"state":"open","merged_at":null,"head":{"ref":"topic"}},{"number":44,"state":"closed","merged_at":null,"head":{"ref":"other"}}]`); err != nil {
			t.Errorf("write github response: %v", err)
		}
	}))
	defer ghSrv.Close()

	gh := NewGitHubDriver("tok", ghSrv.URL)
	gh.SetRepository("acme", "widgets")
	gotGH, err := gh.ListPullRequestsByHead(context.Background(), "topic")
	if err != nil || len(gotGH) != 2 || gotGH[0].Number != 42 || gotGH[0].State != PullRequestStateMerged || gotGH[1].State != PullRequestStateOpen {
		t.Fatalf("GitHub ListPullRequestsByHead = %+v, %v", gotGH, err)
	}
}

// TestListPullRequestsByHead_DraftDoesNotHideReady verifies that a ready match on a later page wins over an earlier draft.
func TestListPullRequestsByHead_DraftDoesNotHideReady(t *testing.T) {
	first := fullDraftHeadPage(t)
	assertDraftSearch(t, first, `[]`, 1, true)
	assertDraftSearch(t, first, `[{"number":21,"state":"open","draft":false,"head":{"ref":"topic"}}]`, 21, false)
}

// fullDraftHeadPage returns a full JSON page of open pull requests with one matching draft head.
func fullDraftHeadPage(t *testing.T) []byte {
	t.Helper()
	first := make([]ghPullRaw, HeadPullRequestsPerPage)
	for i := 0; i < len(first) && i < HeadPullRequestsPerPage; i++ {
		first[i].Number, first[i].State = i+1, "open"
		first[i].Head.Ref = "other"
	}
	first[0].Head.Ref, first[0].Draft = "topic", true
	fullPage, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	return fullPage
}

// assertDraftSearch checks that paginated head lookup returns the expected pull request and draft status.
func assertDraftSearch(t *testing.T, first []byte, second string, number int, draft bool) {
	t.Helper()
	heads, err := collectHeadPullRequests("acme", "widgets", "topic", func(state string, page int) ([]byte, error) {
		if state != "open" || page < 1 || page > 2 {
			t.Fatalf("unexpected %s page %d", state, page)
		}
		if page == 1 {
			return first, nil
		}
		return []byte(second), nil
	})
	if err != nil || len(heads) != 1 || heads[0].Number != number || heads[0].Draft != draft {
		t.Fatalf("heads = %+v, %v; want #%d draft=%t", heads, err, number, draft)
	}
}

// TestListPullRequestsByHead_Forgejo_Positive tests Forgejo head pull request listing.
func TestListPullRequestsByHead_Forgejo_Positive(t *testing.T) {
	fjSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/repos/acme/widgets/pulls" || r.URL.Query().Get("head") != "topic" {
			t.Errorf("unexpected forgejo request: %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "token fj-tok" {
			t.Errorf("unexpected forgejo auth header: %q", r.Header.Get("Authorization"))
		}
		if r.URL.Query().Get("state") == "open" {
			writeRulesetJSON(w, http.StatusOK, []map[string]any{})
			return
		}
		w.WriteHeader(http.StatusOK)
		if _, err := io.WriteString(w, `[{"number":19,"state":"closed","merged":true,"head":{"ref":"topic"}},{"number":20,"state":"closed","merged":false,"head":{"ref":"topic"}}]`); err != nil {
			t.Errorf("write forgejo response: %v", err)
		}
	}))
	defer fjSrv.Close()

	fj := NewGiteaDriver("fj-tok", fjSrv.URL)
	fj.SetRepository("acme", "widgets")
	gotFJ, err := fj.ListPullRequestsByHead(context.Background(), "topic")
	if err != nil || len(gotFJ) != 2 || gotFJ[0].State != PullRequestStateMerged || gotFJ[1].State != PullRequestStateClosed {
		t.Fatalf("Forgejo ListPullRequestsByHead = %+v, %v", gotFJ, err)
	}
}

func TestListPullRequestsByHead_Negative(t *testing.T) {
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		if _, err := io.WriteString(w, "forge down"); err != nil {
			t.Errorf("write error response: %v", err)
		}
	}))
	defer errSrv.Close()

	gh := NewGitHubDriver("tok", errSrv.URL)
	gh.SetRepository("acme", "widgets")
	if _, err := gh.ListPullRequestsByHead(context.Background(), "topic"); err == nil {
		t.Fatal("GitHub 500 should fail")
	}
	if _, err := gh.ListPullRequestsByHead(context.Background(), ""); err == nil {
		t.Fatal("empty branch should fail")
	}
	fj := NewGiteaDriver("tok", errSrv.URL)
	fj.SetRepository("acme", "widgets")
	if _, err := fj.ListPullRequestsByHead(context.Background(), "topic"); err == nil {
		t.Fatal("Forgejo 500 should fail")
	}
	if _, err := ParseHeadPullRequests([]byte(`null`), "topic"); err == nil {
		t.Fatal("null JSON listing should fail")
	}
	if _, err := ParseHeadPullRequests([]byte(`[{"number":0,"state":"open","head":{"ref":"topic"}}]`), "topic"); err == nil {
		t.Fatal("invalid PR number 0 should fail")
	}
	if _, err := ReadPullRequestsByHead(context.Background(), config.ForgeGitLab, util.GitRemote{Host: "gitlab.com", Owner: "acme", Repo: "widgets"}, "topic"); err == nil {
		t.Fatal("unsupported forge should fail")
	}
}

func TestListPullRequestsByHead_Boundary(t *testing.T) {
	if got := ForgejoAPIBase(""); got != "https://codeberg.org/api/v1" {
		t.Fatalf("empty ForgejoAPIBase = %q", got)
	}
	if got := ForgejoAPIBase("https://codeberg.org/api/v1/"); got != "https://codeberg.org/api/v1" {
		t.Fatalf("already-suffixed ForgejoAPIBase = %q", got)
	}
	items := make([]map[string]any, HeadPullRequestsPerPage+1)
	for i := range items {
		items[i] = map[string]any{"number": i + 1, "state": "open", "head": map[string]any{"ref": "topic"}}
	}
	raw, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHeadPullRequests(raw, "topic"); err == nil {
		t.Fatal("page exceeding HeadPullRequestsPerPage should fail")
	}
	exact, err := json.Marshal(items[:HeadPullRequestsPerPage])
	if err != nil {
		t.Fatal(err)
	}
	heads, err := ParseHeadPullRequests(exact, "topic")
	if err != nil || len(heads) != HeadPullRequestsPerPage {
		t.Fatalf("exact page bound = %d, %v", len(heads), err)
	}
}

// redirectTransport redirects all HTTP requests to targetURL while preserving request path, query, headers.
type redirectTransport struct {
	targetURL *url.URL
	base      http.RoundTripper
}

func (rt *redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Scheme = rt.targetURL.Scheme
	clone.URL.Host = rt.targetURL.Host
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}

// forgejoAuthProbe returns a context whose HTTP client sends every request to a stub server and
// a reader of the Authorization header the stub saw last.
func forgejoAuthProbe(t *testing.T) (context.Context, func() string) {
	t.Helper()
	var (
		mu       sync.Mutex
		lastAuth string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		if _, err := io.WriteString(w, `[]`); err != nil {
			t.Errorf("stub forge write: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	srvURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &redirectTransport{targetURL: srvURL, base: srv.Client().Transport}}
	read := func() string {
		mu.Lock()
		defer mu.Unlock()
		return lastAuth
	}
	return WithHTTPClient(context.Background(), client), read
}

// Planted negative and positive (Finding 2, CWE-522): only the declared Forgejo host receives
// FORGEJO_TOKEN; an undeclared host matching the pattern, codeberg.org included, receives none.
func TestReadPullRequestsByHead_Forgejo_TokenOnlyToDeclaredOrAllowlistedHost(t *testing.T) {
	t.Setenv("FORGEJO_TOKEN", "secret-forgejo-token")
	ctx, lastAuth := forgejoAuthProbe(t)
	cases := []struct {
		name, host string
		declared   []string
		want       string
	}{
		{name: "undeclared host matching the pattern", host: "forgejo.attacker.com", want: ""},
		{name: "declared host", host: "forgejo.example.org", declared: []string{"forgejo.example.org"}, want: "token secret-forgejo-token"},
		{name: "http endpoint on declared host", host: "http://forgejo.example.org", declared: []string{"forgejo.example.org"}, want: ""},
		{name: "undeclared codeberg.org", host: "codeberg.org", want: ""},
	}
	for _, tc := range cases {
		remote := util.GitRemote{Host: tc.host, Owner: "acme", Repo: "widgets"}
		if _, err := ReadPullRequestsByHead(ctx, config.ForgeForgejo, remote, "topic", tc.declared...); err != nil {
			t.Fatalf("%s: lookup: %v", tc.name, err)
		}
		if got := lastAuth(); got != tc.want {
			t.Fatalf("%s: auth header %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Planted negative, positive and boundary (CWE-522): ReadPullRequestsByHead sends the ambient
// GitHub token only to github.com (or api.github.com) over HTTPS; a non-GitHub host declared as
// GitHub or an http:// endpoint receives no token.
func TestReadPullRequestsByHead_GitHub_TokenOnlyToGitHubHTTPS(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "secret-github-token")
	ctx, lastAuth := forgejoAuthProbe(t)
	cases := []struct {
		name, host string
		declared   []string
		want       string
	}{
		{name: "github.com", host: "github.com", want: "Bearer secret-github-token"},
		{name: "api.github.com", host: "api.github.com", want: "Bearer secret-github-token"},
		{name: "https github.com", host: "https://github.com", want: "Bearer secret-github-token"},
		{name: "non-GitHub host declared as GitHub", host: "ghe.attacker.com", declared: []string{"ghe.attacker.com"}, want: ""},
		{name: "lookalike host", host: "github.com.attacker.com", want: ""},
		{name: "http github.com endpoint", host: "http://github.com", want: ""},
		{name: "http api.github.com endpoint", host: "http://api.github.com", want: ""},
	}
	for _, tc := range cases {
		remote := util.GitRemote{Host: tc.host, Owner: "acme", Repo: "widgets"}
		if _, err := ReadPullRequestsByHead(ctx, config.ForgeGitHub, remote, "topic", tc.declared...); err != nil {
			t.Fatalf("%s: lookup: %v", tc.name, err)
		}
		if got := lastAuth(); got != tc.want {
			t.Fatalf("%s: auth header %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestListPullRequestsByHead_Planted_ServerIgnoresHeadAndForkFiltered verifies each
// page is filtered to the pushed repository and branch when the forge ignores head.
func TestListPullRequestsByHead_Planted_ServerIgnoresHeadAndForkFiltered(t *testing.T) {
	mergedPR := func(num int, ref, label, fullName, owner string) map[string]any {
		return map[string]any{
			"number": num, "state": "closed", "merged": true, "merged_at": "2026-10-31T10:00:00Z",
			"head": map[string]any{
				"ref": ref, "label": label,
				"repo": map[string]any{"full_name": fullName, "name": "widgets", "owner": map[string]any{"login": owner}},
			},
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") == "closed" {
			writeRulesetJSON(w, http.StatusOK, []map[string]any{mergedPR(91, "topic", "acme:topic", "acme/widgets", "acme")})
			return
		}
		if r.URL.Query().Get("page") != "1" {
			writeRulesetJSON(w, http.StatusOK, []map[string]any{})
			return
		}
		page1 := []map[string]any{
			mergedPR(10, "other-branch", "acme:other-branch", "acme/widgets", "acme"),
			mergedPR(11, "topic", "fork-owner:topic", "fork-owner/widgets", "fork-owner"),
			mergedPR(12, "clean-branch", "fork-owner:clean-branch", "fork-owner/widgets", "fork-owner"),
		}
		for len(page1) < HeadPullRequestsPerPage {
			page1 = append(page1, mergedPR(100+len(page1), "unrelated", "acme:unrelated", "acme/widgets", "acme"))
		}
		writeRulesetJSON(w, http.StatusOK, page1)
	}))
	defer srv.Close()

	fj := NewGiteaDriver("tok", srv.URL)
	fj.SetRepository("acme", "widgets")
	gh := NewGitHubDriver("tok", srv.URL)
	gh.SetRepository("acme", "widgets")

	for _, tc := range []struct {
		name string
		list func(ctx context.Context, branch string) ([]PullRequestHead, error)
	}{
		{"forgejo", fj.ListPullRequestsByHead},
		{"github", gh.ListPullRequestsByHead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := tc.list(context.Background(), "clean-branch"); err != nil || len(got) != 0 {
				t.Fatalf("expected fork/other-branch PRs filtered for clean-branch, got %+v, err=%v", got, err)
			}
			got, err := tc.list(context.Background(), "topic")
			if err != nil || len(got) != 1 || got[0].Number != 91 || got[0].State != PullRequestStateMerged {
				t.Fatalf("expected first-page same-repo PR #91 for topic, got %+v, err=%v", got, err)
			}
		})
	}
}

// TestListPullRequestsByHead_Planted_FullUnrelatedPage verifies a full closed page ends
// the lookup after open results end, without fabricating a terminal head match.
func TestListPullRequestsByHead_Planted_FullUnrelatedPage(t *testing.T) {
	fullPage := make([]map[string]any, HeadPullRequestsPerPage)
	for i := range fullPage {
		fullPage[i] = map[string]any{
			"number": i + 1, "state": "closed", "merged": true, "merged_at": "2026-10-31T10:00:00Z",
			"head": map[string]any{"ref": "other-branch"},
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") == "open" {
			writeRulesetJSON(w, http.StatusOK, []map[string]any{})
			return
		}
		writeRulesetJSON(w, http.StatusOK, fullPage)
	}))
	defer srv.Close()

	gh := NewGitHubDriver("tok", srv.URL)
	gh.SetRepository("acme", "widgets")
	if _, err := gh.ListPullRequestsByHead(context.Background(), "topic"); err != nil {
		t.Fatalf("GitHub full unrelated page should not fail, got %v", err)
	}

	fj := NewGiteaDriver("tok", srv.URL)
	fj.SetRepository("acme", "widgets")
	if _, err := fj.ListPullRequestsByHead(context.Background(), "topic"); err != nil {
		t.Fatalf("Forgejo full unrelated page should not fail, got %v", err)
	}
}

// TestReadPullRequestsByHead_HeadPull_TokenLookupOutsideRequestDeadline verifies that a slow
// token lookup bounded by tokenLookupTimeout does not consume the request deadline allocated
// for forge API requests.
func TestReadPullRequestsByHead_HeadPull_TokenLookupOutsideRequestDeadline(t *testing.T) {
	origTimeout := headPullRequestPageTimeout
	origResolve := resolveGitHubToken
	t.Cleanup(func() {
		headPullRequestPageTimeout = origTimeout
		resolveGitHubToken = origResolve
	})

	headPullRequestPageTimeout = 500 * time.Millisecond
	resolveGitHubToken = func(ctx context.Context, host string) string {
		select {
		case <-ctx.Done():
			return ""
		case <-time.After(700 * time.Millisecond):
			return "planted-test-token"
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeRulesetJSON(w, http.StatusOK, []map[string]any{
			{
				"number": 42,
				"state":  "open",
				"head": map[string]any{
					"ref":   "topic",
					"label": "acme:topic",
					"repo": map[string]any{
						"full_name": "acme/widgets",
						"name":      "widgets",
						"owner":     map[string]any{"login": "acme"},
					},
				},
			},
		})
	}))
	defer srv.Close()

	ctx := WithHTTPClient(context.Background(), srv.Client())
	remote := util.GitRemote{
		Host:  srv.URL,
		Owner: "acme",
		Repo:  "widgets",
	}

	prs, err := ReadPullRequestsByHead(ctx, config.ForgeGitHub, remote, "topic")
	if err != nil {
		t.Fatalf("expected ReadPullRequestsByHead to succeed, got: %v", err)
	}
	if len(prs) != 1 || prs[0].Number != 42 || prs[0].State != PullRequestStateOpen {
		t.Fatalf("expected 1 matching open PR #42, got %+v", prs)
	}
}

// perPageDeadlineFixtures returns a full page of unrelated open PRs and one closed matching PR.
func perPageDeadlineFixtures() (openUnrelated []map[string]any, closedMatching []map[string]any) {
	openUnrelated = make([]map[string]any, HeadPullRequestsPerPage)
	for i := range openUnrelated {
		openUnrelated[i] = map[string]any{
			"number": 100 + i,
			"state":  "open",
			"head": map[string]any{
				"ref":   "other-branch",
				"label": "acme:other-branch",
				"repo": map[string]any{
					"full_name": "acme/widgets",
					"name":      "widgets",
					"owner":     map[string]any{"login": "acme"},
				},
			},
		}
	}
	closedMatching = []map[string]any{
		{
			"number":    42,
			"state":     "closed",
			"merged":    true,
			"merged_at": "2026-11-06T10:00:00Z",
			"head": map[string]any{
				"ref":   "topic",
				"label": "acme:topic",
				"repo": map[string]any{
					"full_name": "acme/widgets",
					"name":      "widgets",
					"owner":     map[string]any{"login": "acme"},
				},
			},
		},
	}
	return openUnrelated, closedMatching
}

// perPageDeadlineHandler returns an HTTP handler that sleeps pageDelay per request and serves the fixture pages.
func perPageDeadlineHandler(pageDelay time.Duration, openUnrelated, closedMatching []map[string]any) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(pageDelay)
		state := r.URL.Query().Get("state")
		page := r.URL.Query().Get("page")
		switch {
		case state == "open" && (page == "1" || page == ""):
			writeRulesetJSON(w, http.StatusOK, openUnrelated)
		case state == "open" && page == "2":
			writeRulesetJSON(w, http.StatusOK, []map[string]any{})
		case state == "closed":
			writeRulesetJSON(w, http.StatusOK, closedMatching)
		default:
			writeRulesetJSON(w, http.StatusOK, []map[string]any{})
		}
	})
}

// TestListPullRequestsByHead_HeadPull_PerPageDeadline verifies each page fetch receives its
// own deadline so a multi-page walk does not exceed a shared parent deadline.
func TestListPullRequestsByHead_HeadPull_PerPageDeadline(t *testing.T) {
	origTimeout := headPullRequestPageTimeout
	t.Cleanup(func() { headPullRequestPageTimeout = origTimeout })

	pageTimeout := 500 * time.Millisecond
	headPullRequestPageTimeout = pageTimeout
	pageDelay := 200 * time.Millisecond // 40% of pageTimeout; three pages need 600 ms, past one shared 500 ms deadline

	openUnrelated, closedMatching := perPageDeadlineFixtures()
	srv := httptest.NewServer(perPageDeadlineHandler(pageDelay, openUnrelated, closedMatching))
	defer srv.Close()

	gh := NewGitHubDriver("tok", srv.URL)
	gh.HTTPClient = srv.Client()
	gh.SetRepository("acme", "widgets")

	fj := NewGiteaDriver("tok", srv.URL)
	fj.HTTPClient = srv.Client()
	fj.SetRepository("acme", "widgets")

	for _, tc := range []struct {
		name string
		list func(ctx context.Context, branch string) ([]PullRequestHead, error)
	}{
		{"github", gh.ListPullRequestsByHead},
		{"forgejo", fj.ListPullRequestsByHead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prs, err := tc.list(context.Background(), "topic")
			if err != nil {
				t.Fatalf("%s: expected ListPullRequestsByHead to succeed, got %v", tc.name, err)
			}
			if len(prs) != 1 || prs[0].Number != 42 || prs[0].State != PullRequestStateMerged {
				t.Fatalf("%s: expected 1 matching PR #42, got %+v", tc.name, prs)
			}
		})
	}
}

// TestListPullRequestsByHead_HeadPull_PageTimeoutExceededNegative verifies that a page fetch
// slower than the page timeout fails with a deadline exceeded error naming the target head.
func TestListPullRequestsByHead_HeadPull_PageTimeoutExceededNegative(t *testing.T) {
	origTimeout := headPullRequestPageTimeout
	t.Cleanup(func() { headPullRequestPageTimeout = origTimeout })

	pageTimeout := 300 * time.Millisecond
	headPullRequestPageTimeout = pageTimeout

	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(700 * time.Millisecond)
		writeRulesetJSON(w, http.StatusOK, []map[string]any{})
	}))
	defer slowSrv.Close()

	gh := NewGitHubDriver("tok", slowSrv.URL)
	gh.HTTPClient = slowSrv.Client()
	gh.SetRepository("acme", "widgets")

	fj := NewGiteaDriver("tok", slowSrv.URL)
	fj.HTTPClient = slowSrv.Client()
	fj.SetRepository("acme", "widgets")

	for _, tc := range []struct {
		name string
		list func(ctx context.Context, branch string) ([]PullRequestHead, error)
	}{
		{"github", gh.ListPullRequestsByHead},
		{"forgejo", fj.ListPullRequestsByHead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.list(context.Background(), "topic-branch")
			if err == nil {
				t.Fatalf("%s: expected deadline error for slow page, got nil", tc.name)
			}
			if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "context deadline exceeded") {
				t.Fatalf("%s: expected context deadline exceeded error, got: %v", tc.name, err)
			}
			if !strings.Contains(err.Error(), "topic-branch") {
				t.Fatalf("%s: expected error to name the head branch %q, got: %v", tc.name, "topic-branch", err)
			}
		})
	}
}

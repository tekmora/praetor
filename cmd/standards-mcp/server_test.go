package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/compiler"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/hisscatalog"
	"github.com/cordanaLLM/praetor/internal/mcp"
	"github.com/cordanaLLM/praetor/internal/readmepresentation"
	"github.com/cordanaLLM/praetor/internal/util"
)

// ---- fixture ---------------------------------------------------------------------------

const fixtureAgentsMD = `# Fixture Repository

## Core Directives & Invariants

| Invariant | Scope | Enforcement Mechanism | Failure Action |
| :--- | :--- | :--- | :--- |
| **HISS-01** | Control Flow | Recursion strictly prohibited. | Build failure |
| **HISS-15** | 3D Testing | Positive, negative, and boundary tests mandatory. | CI coverage gate |

## Operational Rules

1. Act on verified state.
`

const fixtureMainGo = `package main

import "fmt"

// Greet returns a greeting for name.
func Greet(name string) string {
	if name == "" {
		return "hello"
	}
	return fmt.Sprintf("hello %s", name)
}

func main() {
	fmt.Println(Greet("praetor"))
}
`

// fixtureComplexGo has cyclomatic complexity 13 (> 10) and cognitive complexity 12.
const fixtureComplexGo = `package main

// Classify is a deliberately branchy fixture for the HISS-04 inspector.
func Classify(a, b, c, d int) string {
	if a > 0 && b > 0 && c > 0 {
		return "all"
	}
	if a > 0 || b > 0 {
		if c > 0 {
			return "ac"
		}
		if d > 0 {
			return "ad"
		}
	}
	switch {
	case a == 1:
		return "one"
	case a == 2:
		return "two"
	case a == 3:
		return "three"
	}
	for i := 0; i < d; i++ {
		if i%2 == 0 {
			continue
		}
	}
	return "none"
}
`

// fixtureLiteralGo binds a function literal to a package variable; the literal it returns is
// part of it.
const fixtureLiteralGo = `package main

var Handler = func(n int) func() int {
	return func() int {
		return n
	}
}
`

func writeFixtureFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), util.SecureDirPerm); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

// initGitRepo turns dir into a git repository or skips the test when git is unavailable.
func initGitRepo(t *testing.T, dir string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := util.RunGit(ctx, dir, "init", "-q"); err != nil {
		t.Skipf("git unavailable: %v", err)
	}
}

// renderFixtureRuleset renders the ruleset policy declares for a fixture without workflows.
func renderFixtureRuleset(t *testing.T, policy config.BranchProtectionPolicy) string {
	t.Helper()
	data, err := forge.RenderRepositoryRuleset("main", policy, nil)
	if err != nil {
		t.Fatalf("render fixture ruleset: %v", err)
	}
	return string(data)
}

// fixtureRuleset is the ruleset the default branch protection policy renders for a repository
// with no workflows, which is what the fixture is. The audit compares ruleset content, so a
// "{}" placeholder no longer passes it.
func fixtureRuleset(t *testing.T) string {
	t.Helper()
	return renderFixtureRuleset(t, config.DefaultPolicy().BranchProtection)
}

// newFixtureRepo builds a governed repository in a temporary directory: manifest,
// lockfile, baseline, labels, ruleset, hook config, a clean Go module and AGENTS.md
// with its compiled vendor targets in sync.
func newFixtureRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	initGitRepo(t, root)

	files := map[string]string{
		"AGENTS.md":                         fixtureAgentsMD,
		".standards.yaml":                   "version: 1\nrepository:\n  owner: \"fixture\"\n  name: \"repo\"\n  forge: \"github\"\nprofiles:\n  - \"framework\"\nfacets: []\n",
		".standards.lock":                   validAuditLock(t),
		".config/archetypes/framework.yaml": auditLockSource,
		".standards-baseline.json":          `{"version":1,"generated_at":"2026-01-01T00:00:00Z","repository":"fixture/repo","commit_sha":"","total_infractions":0,"infractions":[]}` + "\n",
		".config/labels.yaml":               "labels: []\n",
		".github/rulesets/main.json":        fixtureRuleset(t),
		"lefthook.yml":                      "pre-commit:\n  commands: {}\n",
		".gitignore":                        "/.workingdir/\n",
		"go.mod":                            "module fixture\n\ngo 1.27\n",
		"main.go":                           fixtureMainGo,
		"complex.go":                        fixtureComplexGo,
	}
	for rel, content := range files {
		writeFixtureFile(t, root, rel, content)
	}

	if _, err := compiler.SyncRegisterBlock(context.Background(), root, filepath.Join(root, "AGENTS.md"), true); err != nil {
		t.Fatalf("splice fixture text register: %v", err)
	}
	tr := compiler.NewTranspiler()
	res, err := tr.Compile(filepath.Join(root, "AGENTS.md"))
	if err != nil {
		t.Fatalf("compile fixture AGENTS.md: %v", err)
	}
	if err := tr.WriteOutputs(res, root); err != nil {
		t.Fatalf("write fixture vendor targets: %v", err)
	}
	if err := compiler.CompileReadOnlyContext(context.Background(), filepath.Join(root, "AGENTS.md"), root); err != nil {
		t.Fatalf("compile fixture AGENTS.readonly.md: %v", err)
	}
	return root
}

// newFixtureServer returns a server confined to a fresh fixture repository.
func newFixtureServer(t *testing.T) (*Server, string) {
	t.Helper()
	root := newFixtureRepo(t)
	srv, err := NewServer(root, "v1.0.0-test")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	return srv, root
}

// callTool invokes a registered tool through the JSON-RPC layer and returns its result.
func callTool(t *testing.T, srv *Server, name string, args map[string]any) *mcp.ToolResult {
	t.Helper()
	params, err := json.Marshal(map[string]any{"name": name, "arguments": args})
	if err != nil {
		t.Fatalf("marshal params: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	resp := srv.HandleRequest(ctx, JSONRPCRequest{JSONRPC: "2.0", ID: 1, Method: "tools/call", Params: params})
	if resp == nil {
		t.Fatalf("%s: nil response", name)
	}
	if resp.Error != nil {
		t.Fatalf("%s: JSON-RPC error %+v", name, resp.Error)
	}
	res, ok := resp.Result.(*mcp.ToolResult)
	if !ok || res == nil || len(res.Content) == 0 {
		t.Fatalf("%s: unexpected result %+v", name, resp.Result)
	}
	return res
}

// expectText asserts a successful tool result containing want.
func expectText(t *testing.T, name string, res *mcp.ToolResult, want string) {
	t.Helper()
	if res.IsError {
		t.Fatalf("%s: unexpected error result: %s", name, res.Content[0].Text)
	}
	if !strings.Contains(res.Content[0].Text, want) {
		t.Errorf("%s: output lacks %q:\n%s", name, want, res.Content[0].Text)
	}
}

// expectError asserts an error tool result containing want.
func expectError(t *testing.T, name string, res *mcp.ToolResult, want string) {
	t.Helper()
	if !res.IsError {
		t.Fatalf("%s: expected error result, got success:\n%s", name, res.Content[0].Text)
	}
	if !strings.Contains(res.Content[0].Text, want) {
		t.Errorf("%s: error lacks %q: %s", name, want, res.Content[0].Text)
	}
}

// ---- registration and protocol -------------------------------------------------------------

// TestServer_Positive_RegistrationAndAnnotations checks the tool list and its access hints.
func TestServer_Positive_RegistrationAndAnnotations(t *testing.T) {
	srv, _ := newFixtureServer(t)

	ro := mcp.ToolAnnotations{ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false}
	expected := map[string]mcp.ToolAnnotations{
		"standards_audit":                   {ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: true},
		"standards_plan":                    ro,
		"standards_compile_context":         {ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true, OpenWorldHint: false},
		"standards_explain_rule":            ro,
		"standards_inspect_symbols":         ro,
		"standards_needs_report":            ro,
		"standards_adopt":                   {ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true, OpenWorldHint: true},
		"standards_dogfood":                 {ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: true},
		"standards_dogfood_suite":           {ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: true},
		"standards_dogfood_discover":        {ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: true},
		"standards_dogfood_schedule_status": ro,
		"standards_dogfood_repair_status":   ro,
		"standards_harvest_workstation":     {ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: true},
		"standards_package_docs":            ro,
		"standards_version_audit":           {ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: true},
		"standards_memory_recall":           ro,
		"standards_context_analyze":         ro,
		"standards_wishes_status":           ro,
		"standards_client_capabilities":     ro,
		"standards_tools_index":             ro,
		"standards_tool_describe":           ro,
		"standards_output_read":             ro,
		"standards_wishes_update":           {ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false, OpenWorldHint: false},
		"standards_transcript_ingest":       {ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		"standards_notebook_prepare":        {ReadOnlyHint: true, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: false},
		"standards_planning_validate":       ro,
		"standards_planning_prepare":        {ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false, OpenWorldHint: false},
		"standards_hindsight_optimize":      {ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true, OpenWorldHint: false},
		"standards_issue_claim":             {ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: true},
		"standards_issue_status":            {ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: true},
		"standards_issue_release":           {ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: true, OpenWorldHint: true},
	}
	if len(srv.tools) != len(expected) || len(srv.order) != len(expected) {
		t.Fatalf("registered %d tools (order %d), want %d", len(srv.tools), len(srv.order), len(expected))
	}
	for name, want := range expected {
		tool, exists := srv.tools[name]
		if !exists {
			t.Errorf("tool %q not registered", name)
			continue
		}
		if tool.Annotations != want {
			t.Errorf("tool %q annotations = %+v, want %+v", name, tool.Annotations, want)
		}
		if tool.Handler == nil {
			t.Errorf("tool %q registered without handler", name)
		}
	}

	listResp := srv.HandleRequest(context.Background(), JSONRPCRequest{JSONRPC: "2.0", ID: 3, Method: "tools/list"})
	if listResp == nil || listResp.Error != nil {
		t.Fatalf("tools/list failed: %+v", listResp)
	}
	listed, ok := listResp.Result.(map[string]any)["tools"].([]map[string]any)
	if !ok || len(listed) != len(expected) {
		t.Fatalf("tools/list returned %d tools, want %d", len(listed), len(expected))
	}
}

func TestServer_Positive_ProtocolMethods(t *testing.T) {
	srv, _ := newFixtureServer(t)
	ctx := context.Background()

	resp := srv.HandleRequest(ctx, JSONRPCRequest{JSONRPC: "2.0", ID: 1, Method: "initialize"})
	if resp == nil || resp.Error != nil {
		t.Fatalf("initialize failed: %+v", resp)
	}
	resMap, ok := resp.Result.(map[string]any)
	if !ok || resMap["protocolVersion"] != "2024-11-05" {
		t.Errorf("unexpected initialize result: %+v", resp.Result)
	}

	if notif := srv.HandleRequest(ctx, JSONRPCRequest{JSONRPC: "2.0", Method: "notifications/initialized"}); notif != nil {
		t.Errorf("notification should not produce response, got: %+v", notif)
	}

	ping := srv.HandleRequest(ctx, JSONRPCRequest{JSONRPC: "2.0", ID: 2, Method: "ping"})
	if ping == nil || ping.Error != nil || ping.ID != 2 {
		t.Errorf("ping failed: %+v", ping)
	}
}

func TestServer_Negative_JSONRPC(t *testing.T) {
	srv, _ := newFixtureServer(t)
	ctx := context.Background()

	unk := srv.HandleRequest(ctx, JSONRPCRequest{JSONRPC: "2.0", ID: 40, Method: "unknown_method"})
	if unk == nil || unk.Error == nil || unk.Error.Code != -32601 {
		t.Fatalf("expected method not found error, got: %+v", unk)
	}

	mal := srv.HandleRequest(ctx, JSONRPCRequest{JSONRPC: "2.0", ID: 41, Method: "tools/call", Params: []byte(`not-json`)})
	if mal == nil || mal.Error == nil || mal.Error.Code != -32602 {
		t.Fatalf("expected invalid params error, got: %+v", mal)
	}

	badToolP, err := json.Marshal(map[string]any{"name": "nonexistent_tool"})
	if err != nil {
		t.Fatal(err)
	}
	bad := srv.HandleRequest(ctx, JSONRPCRequest{JSONRPC: "2.0", ID: 42, Method: "tools/call", Params: badToolP})
	if bad == nil || bad.Error == nil || bad.Error.Code != -32601 {
		t.Fatalf("expected tool not found error (-32601), got: %+v", bad)
	}

	// A tool registered without a handler must fail with -32603, not panic.
	srv.tools["broken_tool"] = mcp.Tool{Name: "broken_tool", InputSchema: mcp.ToolInputSchema{Type: "object"}}
	brokenP, err := json.Marshal(map[string]any{"name": "broken_tool"})
	if err != nil {
		t.Fatal(err)
	}
	broken := srv.HandleRequest(ctx, JSONRPCRequest{JSONRPC: "2.0", ID: 43, Method: "tools/call", Params: brokenP})
	if broken == nil || broken.Error == nil || broken.Error.Code != -32603 {
		t.Fatalf("expected -32603 for nil handler, got: %+v", broken)
	}

	// Absent arguments reach the handler as an empty map.
	res := callTool(t, srv, "standards_explain_rule", nil)
	expectError(t, "explain_rule without args", res, "Unknown rule")
}

func TestServer_Boundary_ToolTimeoutAndArgTypes(t *testing.T) {
	root := newFixtureRepo(t)
	srv, err := NewServerWithOptions(ServerOptions{RootDir: root, Version: "v", ToolTimeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewServerWithOptions: %v", err)
	}
	slow, err := mcp.NewReadOnlyTool("slow_tool", "waits for its deadline", mcp.ToolInputSchema{}, func(ctx context.Context, _ map[string]any) (*mcp.ToolResult, error) {
		<-ctx.Done()
		return mcp.ErrorResult(ctx.Err().Error()), nil
	})
	if err != nil {
		t.Fatalf("slow tool: %v", err)
	}
	srv.tools[slow.Name] = slow

	start := time.Now()
	res := callTool(t, srv, "slow_tool", nil)
	if time.Since(start) > 5*time.Second {
		t.Fatalf("tool call was not bounded by the tool timeout")
	}
	expectError(t, "slow_tool", res, context.DeadlineExceeded.Error())

	// Boundary: booleans given as strings are rejected instead of being coerced to false.
	res = callTool(t, srv, "standards_compile_context", map[string]any{"verify_only": "true"})
	expectError(t, "compile_context verify_only string", res, "verify_only must be a boolean")
	if _, err := argBool(map[string]any{"x": nil}, "x", true); err != nil {
		t.Errorf("nil argument should fall back to the default: %v", err)
	}
	if _, err := argString(map[string]any{"p": 42}, "p"); !errors.Is(err, ErrArgType) {
		t.Errorf("argString on int: got %v, want ErrArgType", err)
	}
}

// ---- path confinement -------------------------------------------------------------------------

func TestServer_Boundary_ResolvePathConfinement(t *testing.T) {
	root := newFixtureRepo(t)
	parent := filepath.Dir(root)
	t.Chdir(parent)

	// A relative -root is resolved once; defaults are never joined onto it twice.
	srv, err := NewServer(filepath.Base(root), "v")
	if err != nil {
		t.Fatalf("NewServer relative root: %v", err)
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatalf("eval root: %v", err)
	}
	got, err := srv.resolvePath(map[string]any{}, "path", srv.rootDir)
	if err != nil {
		t.Fatalf("default path: %v", err)
	}
	if gotResolved, evalErr := filepath.EvalSymlinks(got); evalErr != nil || gotResolved != resolvedRoot {
		t.Errorf("default path = %q (resolved %q), want root %q", got, gotResolved, resolvedRoot)
	}
	if got, err := srv.resolvePath(map[string]any{}, "config_path", ".standards.yaml"); err != nil || got != filepath.Join(srv.rootDir, ".standards.yaml") {
		t.Errorf("relative default = %q, %v", got, err)
	}

	// Inside the root: relative, absolute and interior "..".
	for _, in := range []string{"main.go", filepath.Join(root, "main.go"), filepath.Join("sub", "..", "main.go")} {
		if _, err := srv.resolvePath(map[string]any{"path": in}, "path", srv.rootDir); err != nil {
			t.Errorf("inside path %q rejected: %v", in, err)
		}
	}

	// Outside the root: lexical escape, absolute foreign path, symlink escape.
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	for _, in := range []string{"..", filepath.Join("..", "x"), outside, filepath.Join("escape", "f")} {
		if _, err := srv.resolvePath(map[string]any{"path": in}, "path", srv.rootDir); !errors.Is(err, ErrOutsideRoot) {
			t.Errorf("outside path %q: got %v, want ErrOutsideRoot", in, err)
		}
	}

	// The opt-in flag lifts the confinement.
	open, err := NewServerWithOptions(ServerOptions{RootDir: root, Version: "v", AllowOutsideRoot: true})
	if err != nil {
		t.Fatalf("open server: %v", err)
	}
	if got, err := open.resolvePath(map[string]any{"path": outside}, "path", open.rootDir); err != nil || got != filepath.Clean(outside) {
		t.Errorf("allow-outside-root absolute = %q, %v", got, err)
	}
	if got, err := open.resolvePath(map[string]any{"path": filepath.Join("escape", "f")}, "path", open.rootDir); err != nil || got == "" {
		t.Errorf("allow-outside-root symlink = %q, %v", got, err)
	}
}

func TestServer_Negative_NewServerRoot(t *testing.T) {
	if _, err := NewServer(filepath.Join(t.TempDir(), "missing"), "v"); err == nil {
		t.Error("expected error for a non-existent root")
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(file, "v"); err == nil {
		t.Error("expected error for a file root")
	}
}

// ---- explain_rule ------------------------------------------------------------------------------

func TestServer_Positive_ExplainRuleCoversDocumentedInvariants(t *testing.T) {
	srv, _ := newFixtureServer(t)

	// Every invariant documented in AGENTS.md must resolve, including HISS-17 through HISS-21.
	for _, id := range []string{
		"HISS-01", "HISS-02", "HISS-03", "HISS-04", "HISS-05", "HISS-06", "HISS-07",
		"HISS-08", "HISS-09", "HISS-10", "HISS-11", "HISS-12", "HISS-13", "HISS-14",
		"HISS-15", "HISS-16", "HISS-17", "HISS-18", "HISS-19", "HISS-20", "HISS-21",
	} {
		res := callTool(t, srv, "standards_explain_rule", map[string]any{"rule_id": id})
		expectText(t, id, res, "Rule: "+id)
	}
	for _, id := range knownRuleIDs() {
		res := callTool(t, srv, "standards_explain_rule", map[string]any{"rule_id": " " + strings.ToLower(id) + "\n"})
		expectText(t, "normalised "+id, res, "Rule: "+id)
	}

	schema := srv.tools["standards_explain_rule"].InputSchema.Properties["rule_id"]
	if len(schema.Enum) != len(hisscatalog.Rules()) {
		t.Errorf("schema enum lists %d rules, catalog has %d", len(schema.Enum), len(hisscatalog.Rules()))
	}
	// The served text is the registry's, adopted-repository line included (BUG-804).
	unenforced := callTool(t, srv, "standards_explain_rule", map[string]any{"rule_id": "HISS-03"})
	expectText(t, "unenforced adopted rule", unenforced, "Adopted repositories: not enforced")

	res := callTool(t, srv, "standards_explain_rule", map[string]any{"rule_id": "UNKNOWN-99"})
	expectError(t, "unknown rule", res, "Unknown rule")
	for _, id := range knownRuleIDs() {
		if !strings.Contains(res.Content[0].Text, id) {
			t.Errorf("error message does not list %s", id)
		}
	}
	res = callTool(t, srv, "standards_explain_rule", map[string]any{"rule_id": 7})
	expectError(t, "typed rule id", res, "must be a string")
}

// HISS-01 used to claim a universal "AST call-graph analyzer". Only Go builds a call graph;
// the explanation must state what each language actually decides, and name what it does not.
func TestServer_ExplainRuleHISS01ScopesEnforcementPerLanguage(t *testing.T) {
	srv, _ := newFixtureServer(t)
	res := callTool(t, srv, "standards_explain_rule", map[string]any{"rule_id": "HISS-01"})
	for _, want := range []string{
		"Go: goto, direct recursion, and mutual or indirect recursion",
		"cycle through methods is not decided",
		"Rust, Python, JavaScript, TypeScript, Svelte and shell: direct recursion only",
		"C and C++: goto only",
		".config/hiss/coverage.yaml",
	} {
		expectText(t, "HISS-01 scope", res, want)
	}
	if strings.Contains(res.Content[0].Text, "AST call-graph analyzer") {
		t.Errorf("HISS-01 must not claim a universal call-graph analyzer:\n%s", res.Content[0].Text)
	}
}

// ---- plan and audit ------------------------------------------------------------------------------

func TestServer_Positive_PlanAndAuditOnSyncedRepo(t *testing.T) {
	srv, root := newFixtureServer(t)

	plan := callTool(t, srv, "standards_plan", nil)
	// The tool never reads the forge, so a clean plan says the live branch protection was not
	// compared instead of that no change is required (#159).
	expectText(t, "plan", plan, "Status: Local files match the declared policy.\n"+adopt.PlanLiveNotCompared)
	if strings.Contains(plan.Content[0].Text, "No changes required") {
		t.Errorf("a plan that never reads the forge claims no change is required:\n%s", plan.Content[0].Text)
	}
	expectText(t, "plan default effective reviews", plan, "- approving_reviewers: 1.")
	expectText(t, "plan default configured reviews", plan, "- configured_reviewer_minimum: 1.")
	expectText(t, "plan default review mode", plan, "- review_mode: independent.")

	writeFixtureFile(t, root, ".standards.yaml", "version: 1\nrepository:\n  owner: fixture\n  name: repo\nprofiles: [framework]\nfacets: []\noverrides:\n  branch_protection:\n    review_mode: single_maintainer\n")
	plan = callTool(t, srv, "standards_plan", nil)
	expectText(t, "plan single-maintainer effective reviews", plan, "- approving_reviewers: 0.")
	expectText(t, "plan single-maintainer configured reviews", plan, "- configured_reviewer_minimum: 1.")
	expectText(t, "plan single-maintainer review mode", plan, "- review_mode: single_maintainer.")

	// The audit compares the committed ruleset with the one the policy renders, so the
	// single-maintainer policy needs its own ruleset (zero approvals, no code-owner review).
	single := config.DefaultPolicy().BranchProtection
	single.ReviewMode = config.BranchReviewModeSingleMaintainer
	ruleset, err := forge.RenderRepositoryRuleset("main", single, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeFixtureFile(t, root, ".github/rulesets/main.json", string(ruleset))

	audit := callTool(t, srv, "standards_audit", nil)
	expectText(t, "audit", audit, "[PASS] Technical debt baseline verified")
	expectText(t, "audit", audit, "[PASS] Cross-agent context targets verified in sync")
	expectText(t, "audit", audit, auditAllPassed())
}

// The heading names the tool, never a repository; the manifest identity follows it (#361).
func TestWritePlanHeader_NamesTheManifestRepository(t *testing.T) {
	for _, repo := range []config.RepositoryMetadata{{Owner: "acme", Name: "kit"}, {}} {
		var b mcpTextBuilder
		if err := writePlanHeader(&b, &config.Manifest{Repository: repo}, config.DefaultPolicy()); err != nil {
			t.Fatal(err)
		}
		text := string(b.Text())
		lines := strings.SplitN(text, "\n", 3)
		if lines[0] != "=== Praetor Reconcile Plan (Dry Run) ===" || lines[1] != "Repository: "+repo.Owner+"/"+repo.Name {
			t.Errorf("header for %+v = %q", repo, lines[:2])
		}
		if strings.Contains(text, "cordanaLLM/praetor") {
			t.Errorf("header names this product's repository:\n%s", text)
		}
	}
}

func TestWritePlanHeaderRejectsInvalidReviewMode(t *testing.T) {
	policy := config.DefaultPolicy()
	policy.BranchProtection.ReviewMode = "unreviewed"
	var b mcpTextBuilder
	if err := writePlanHeader(&b, &config.Manifest{}, policy); err == nil || !strings.Contains(err.Error(), "unsupported branch protection review mode") {
		t.Fatalf("invalid review mode was not propagated: %v", err)
	}
}

func TestServer_Negative_PlanDriftAndAuditFailures(t *testing.T) {
	srv, root := newFixtureServer(t)

	if err := os.Remove(filepath.Join(root, ".github", "rulesets", "main.json")); err != nil {
		t.Fatal(err)
	}
	plan := callTool(t, srv, "standards_plan", nil)
	expectText(t, "plan drift", plan, "[DRIFT] Policy drift detected")
	if strings.Contains(plan.Content[0].Text, "No changes required") {
		t.Error("drifted plan still claims no changes required")
	}
	audit := callTool(t, srv, "standards_audit", nil)
	expectError(t, "audit ruleset", audit, "[FAIL] Branch protection ruleset")
	// A gate error carries its own [FAIL] verdict; the report adds no second prefix.
	if text := audit.Content[0].Text; strings.Contains(text, "Audit gate") || strings.Count(text, "[FAIL]") != 1 {
		t.Errorf("gate failure prefixed twice:\n%s", text)
	}
	writeFixtureFile(t, root, ".github/rulesets/main.json", fixtureRuleset(t))

	// A new HISS-02 violation must trip the ratchet even though the baseline is empty.
	writeFixtureFile(t, root, "bad.go", "package main\n\nfunc spin() {\n\tfor {\n\t}\n}\n")
	audit = callTool(t, srv, "standards_audit", nil)
	expectError(t, "audit ratchet", audit, "[FAIL] HISS invariant violations the baseline does not record")
	expectError(t, "audit ratchet", audit, "bad.go")
	// The tool attributes the rejection as the CLI does (#599); this baseline names no commit.
	expectError(t, "audit ratchet", audit, "(the baseline records no commit to compare against)")
	if err := os.Remove(filepath.Join(root, "bad.go")); err != nil {
		t.Fatal(err)
	}

	if err := os.Remove(filepath.Join(root, ".standards.lock")); err != nil {
		t.Fatal(err)
	}
	audit = callTool(t, srv, "standards_audit", nil)
	expectError(t, "audit lock", audit, "[FAIL] Effective policy audit failed")
	plan = callTool(t, srv, "standards_plan", nil)
	expectText(t, "plan missing", plan, "[DRIFT] Missing baseline files: .standards.lock")
	writeFixtureFile(t, root, ".standards.lock", validAuditLock(t))

	bad := callTool(t, srv, "standards_audit", map[string]any{"config_path": "nonexistent.yaml"})
	expectError(t, "audit manifest", bad, "[FAIL] Effective policy audit failed")
	escaped := callTool(t, srv, "standards_audit", map[string]any{"config_path": "../outside.yaml"})
	expectError(t, "audit escape", escaped, "outside the server root")
}

// strictPlanProfile is a pinned framework profile stricter than the built-in defaults on every
// branch and supply-chain value the plan prints.
const strictPlanProfile = "id: framework\nname: Framework\n" +
	"branch_protection:\n  require_signed_commits: true\n  required_approving_reviewers: 2\n" +
	"supply_chain:\n  slsa_level: 3\n  require_sbom: true\n"

// pinStrictPlanProfile rewrites the fixture's framework profile and lock to strictPlanProfile.
func pinStrictPlanProfile(t *testing.T, root string) {
	t.Helper()
	writeFixtureFile(t, root, ".config/archetypes/framework.yaml", strictPlanProfile)
	writeFixtureFile(t, root, ".standards.lock", auditLockFor(t, strictPlanProfile))
}

// The MCP plan previews the joined policy adopt writes, not defaults plus overrides.
func TestServer_Positive_PlanShowsThePinnedProfilePolicy(t *testing.T) {
	srv, root := newFixtureServer(t)
	pinStrictPlanProfile(t, root)

	plan := callTool(t, srv, "standards_plan", nil)
	for _, want := range []string{
		"- signed_commits: true.",
		"- approving_reviewers: 2.",
		"- configured_reviewer_minimum: 2.",
		"- slsa_level: 3.",
		"- sbom_generation: true.",
		".github/workflows (no workflow generates an SBOM",
	} {
		expectText(t, "joined plan", plan, want)
	}
	// The live branch protection line is the plan's only [INFO] line besides the no-lock notice.
	if text := strings.ReplaceAll(plan.Content[0].Text, adopt.PlanLiveNotCompared, ""); strings.Contains(text, "[INFO]") {
		t.Errorf("a locked repository must not print the no-lock notice:\n%s", plan.Content[0].Text)
	}

	// Parity: the tool prints exactly what the shared resolver returns for this repository.
	confPath := filepath.Join(root, ".standards.yaml")
	policy, _, err := config.ResolveRepositoryPolicy(context.Background(), confPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := config.LoadManifest(confPath)
	if err != nil {
		t.Fatal(err)
	}
	var header mcpTextBuilder
	if err := writePlanHeader(&header, manifest, policy); err != nil {
		t.Fatal(err)
	}
	expectText(t, "resolver parity", plan, string(header.Text()))
}

// A lock that no longer verifies fails the plan instead of silently previewing defaults.
func TestServer_Negative_PlanRejectsAnUnverifiableLock(t *testing.T) {
	srv, root := newFixtureServer(t)
	pinStrictPlanProfile(t, root)
	writeFixtureFile(t, root, ".config/archetypes/framework.yaml", strictPlanProfile+"description: changed\n")

	plan := callTool(t, srv, "standards_plan", nil)
	expectError(t, "tampered profile", plan, "Failed to resolve plan policy")
	if strings.Contains(plan.Content[0].Text, "approving_reviewers") {
		t.Errorf("a failed resolution still printed a policy:\n%s", plan.Content[0].Text)
	}
}

// Overrides apply after the join: a looser one never loosens the profile, a stricter one wins,
// and without a lock the plan says it shows defaults plus overrides only.
func TestServer_Boundary_PlanOverridesAfterTheJoinAndWithoutALock(t *testing.T) {
	srv, root := newFixtureServer(t)
	pinStrictPlanProfile(t, root)
	manifest := "version: 1\nrepository:\n  owner: fixture\n  name: repo\nprofiles: [framework]\nfacets: []\n" +
		"overrides:\n  branch_protection:\n    required_approving_reviewers: %d\n"

	writeFixtureFile(t, root, ".standards.yaml", fmt.Sprintf(manifest, 1))
	expectText(t, "looser override", callTool(t, srv, "standards_plan", nil), "- approving_reviewers: 2.")
	writeFixtureFile(t, root, ".standards.yaml", fmt.Sprintf(manifest, 3))
	expectText(t, "stricter override", callTool(t, srv, "standards_plan", nil), "- approving_reviewers: 3.")

	if err := os.Remove(filepath.Join(root, ".standards.lock")); err != nil {
		t.Fatal(err)
	}
	plan := callTool(t, srv, "standards_plan", nil)
	expectText(t, "no-lock notice", plan, "[INFO] "+config.NoLockNotice)
	expectText(t, "no-lock defaults", plan, "- signed_commits: false.")
	expectText(t, "no-lock override", plan, "- approving_reviewers: 3.")
}

// A pinned catalog that is not materialized previews only through catalog_root, the same
// confined catalog selection standards_audit takes.
func TestServer_Boundary_PlanResolvesThroughTheSelectedCatalog(t *testing.T) {
	srv, root := newFixtureServer(t)
	pinStrictPlanProfile(t, root)
	relocateCatalog(t, root, "catalog")
	// Negative: the server root holds no catalog, and a blank catalog_root means the server root.
	expectError(t, "default catalog", callTool(t, srv, "standards_plan", nil), "materialized profile")
	expectError(t, "blank catalog", callTool(t, srv, "standards_plan", map[string]any{"catalog_root": "  "}), "materialized profile")
	// Positive: the selected catalog resolves the joined policy.
	plan := callTool(t, srv, "standards_plan", map[string]any{"catalog_root": "catalog"})
	expectText(t, "selected catalog", plan, "- signed_commits: true.")
	expectText(t, "selected catalog", plan, "- approving_reviewers: 2.")
	// Boundary: a catalog outside the server root is refused like any other confined path.
	outside := callTool(t, srv, "standards_plan", map[string]any{"catalog_root": t.TempDir()})
	expectError(t, "outside catalog", outside, ErrOutsideRoot.Error())
}

func TestServer_Boundary_AuditLockfileIsDirectory(t *testing.T) {
	srv, root := newFixtureServer(t)
	if err := os.Remove(filepath.Join(root, ".standards.lock")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, ".standards.lock"), util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	audit := callTool(t, srv, "standards_audit", nil)
	expectError(t, "audit lock dir", audit, "source must be regular")
}

// ---- inspect_symbols ---------------------------------------------------------------------------

// fixtureManifestWithComplexity is the fixture manifest with a repository complexity override.
func fixtureManifestWithComplexity(complexity string) string {
	return "version: 1\nrepository:\n  owner: \"fixture\"\n  name: \"repo\"\nprofiles:\n  - \"framework\"\nfacets: []\n" +
		"overrides:\n  complexity:\n" + complexity
}

func TestServer_Positive_InspectSymbolsMeasuresComplexity(t *testing.T) {
	srv, root := newFixtureServer(t)
	writeFixtureFile(t, root, ".standards.yaml", fixtureManifestWithComplexity(
		"    max_cyclomatic: 10\n    max_cognitive: 15\n    max_func_loc: 75\n    max_statements: 50\n"))

	res := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "."})
	expectText(t, "inspect dir", res, "Func: Greet")
	expectText(t, "inspect dir", res, "Func: Classify")
	expectText(t, "inspect dir", res, "Cyclo: 13 (<=10)")
	// Complexity is measured, not enforced: the verdict names it under the report severity
	// and prints the same line the audit prints, while only length can warn.
	expectText(t, "inspect dir", res, "[HISS-04 REPORT: cyclomatic]")
	expectText(t, "inspect dir", res, "[REPORT] HISS-04 complex.go:4 Function 'Classify' cyclomatic complexity 13 exceeds 10")
	if strings.Contains(res.Content[0].Text, "WARN") {
		t.Errorf("a complexity measurement was reported as a warning:\n%s", res.Content[0].Text)
	}

	// The manifest asks for 75 lines; the audit caps it at its own length, and so does this.
	single := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "main.go"})
	expectText(t, "inspect file", single, fmt.Sprintf(
		"Func: Greet | LOC: 6 (<=%d) | Stmts: 3 (<=50) | Cyclo: 2 (<=10) | Cognitive: 1 (<=15) [PASS]", config.AuditMaxFuncLOC))
	if strings.Contains(single.Content[0].Text, "WARN") {
		t.Errorf("clean file reported a warning:\n%s", single.Content[0].Text)
	}
}

// The verdict follows the inspected repository's resolved policy, not a literal ceiling (#360):
// the same function passes under a looser policy and fails under a tighter one.
func TestServer_Boundary_InspectSymbolsFollowsRepositoryPolicy(t *testing.T) {
	srv, root := newFixtureServer(t)
	loose := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "complex.go"})
	expectText(t, "resolved defaults", loose, "Cyclo: 13 (<=15)")
	if strings.Contains(loose.Content[0].Text, "WARN") {
		t.Errorf("the resolved default policy admits Classify:\n%s", loose.Content[0].Text)
	}

	writeFixtureFile(t, root, ".standards.yaml", fixtureManifestWithComplexity("    max_cyclomatic: 13\n    max_func_loc: 26\n"))
	tight := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "complex.go"})
	expectText(t, "tight policy", tight, "LOC: 27 (<=26)")
	expectText(t, "tight policy", tight, "Cyclo: 13 (<=13)")
	expectText(t, "tight policy", tight, "HISS-04 WARN: LOC]")
}

// A policy that exists but does not resolve reports against the HISS-04 ceiling, tightened by
// any readable override, and says so; only a resolution the caller interrupted fails the tool.
func TestServer_Negative_InspectSymbolsUnresolvablePolicy(t *testing.T) {
	srv, root := newFixtureServer(t)
	// The lock `praetorctl init` writes pins nothing and carries no digest.
	writeFixtureFile(t, root, ".standards.lock", "# SemVer lockfile\nversion: 1\npinned_version: \"v0.0.0\"\n")
	writeFixtureFile(t, root, ".standards.yaml", fixtureManifestWithComplexity("    max_func_loc: 26\n"))
	initLocked := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "complex.go"})
	expectText(t, "init lock", initLocked, "[WARN] repository policy unresolved")
	expectText(t, "init lock", initLocked, "LOC: 27 (<=26)")
	expectText(t, "init lock", initLocked, "Cyclo: 13 (<=10)")

	writeFixtureFile(t, root, ".standards.yaml", "version: [\n")
	corrupt := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "main.go"})
	expectText(t, "corrupt manifest", corrupt, "[WARN] repository policy unresolved")
	expectText(t, "corrupt manifest", corrupt, fmt.Sprintf("(<=%d)", config.AuditMaxFuncLOC))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := srv.inspectSymbolsAtPath(ctx, filepath.Join(root, "main.go")); err == nil ||
		!strings.Contains(err.Error(), "resolve complexity policy") {
		t.Errorf("interrupted resolution = %v, want an error", err)
	}
}

// Both a locked repository without a length of its own and an unadopted workspace are judged
// against the scanner's own default, hiss.DefaultMaxFuncLOC (BUG-309).
func TestServer_Boundary_InspectSymbolsLengthIsScannerDefault(t *testing.T) {
	srv, root := newFixtureServer(t)
	want := fmt.Sprintf("Func: Greet | LOC: 6 (<=%d)", hiss.DefaultMaxFuncLOC)
	locked := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "main.go"})
	expectText(t, "locked defaults", locked, want)

	if err := os.Remove(filepath.Join(root, ".standards.yaml")); err != nil {
		t.Fatal(err)
	}
	unadopted := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "main.go"})
	expectText(t, "no manifest", unadopted, want)
	if strings.Contains(unadopted.Content[0].Text, "WARN") {
		t.Errorf("an unadopted workspace is not an unresolved policy:\n%s", unadopted.Content[0].Text)
	}
}

func TestServer_Negative_InspectSymbols(t *testing.T) {
	srv, root := newFixtureServer(t)

	res := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "does-not-exist.go"})
	expectError(t, "missing path", res, "Inspection failed")
	res = callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": ""})
	expectError(t, "empty path", res, "path parameter required")
	res = callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "../"})
	expectError(t, "escaping path", res, "outside the server root")

	writeFixtureFile(t, root, "broken/broken.go", "package main\n\nfunc (")
	res = callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "broken"})
	expectText(t, "parse error", res, "Parse error")

	if err := os.Mkdir(filepath.Join(root, "empty"), util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	res = callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "empty"})
	expectText(t, "no go files", res, "no Go source files")
}

// inspect_symbols measures with the scanner's own visitor: every value it prints is the one
// hiss.MeasureDecl returns, and a literal bound to a package variable is measured as a unit.
func TestServer_Boundary_InspectSymbolsUsesTheScannerVisitor(t *testing.T) {
	srv, root := newFixtureServer(t)
	writeFixtureFile(t, root, "literal.go", fixtureLiteralGo)
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "complex.go", fixtureComplexGo, 0)
	if err != nil {
		t.Fatal(err)
	}
	units := hiss.MeasureDecl(fset, file.Decls[0])
	if len(units) != 1 {
		t.Fatalf("units = %+v, want Classify alone", units)
	}
	m := units[0].Metrics
	res := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "complex.go"})
	expectText(t, "shared visitor", res, fmt.Sprintf("Func: Classify | LOC: %d (<=", m.LOC))
	expectText(t, "shared visitor", res, fmt.Sprintf("| Stmts: %d (<=", m.Statements))
	expectText(t, "shared visitor", res, fmt.Sprintf("| Cyclo: %d (<=", m.Cyclomatic))
	expectText(t, "shared visitor", res, fmt.Sprintf("| Cognitive: %d (<=", m.Cognitive))

	literal := callTool(t, srv, "standards_inspect_symbols", map[string]any{"path": "literal.go"})
	expectText(t, "package literal", literal, "Func literal: Handler | LOC: 5")
	// Negative: a literal inside a function is part of that function, not a unit of its own.
	if strings.Count(literal.Content[0].Text, "Func literal") != 1 {
		t.Errorf("nested literal measured separately:\n%s", literal.Content[0].Text)
	}
}

// ---- argument strictness and JSON-RPC framing ----------------------------------------------

// registerSpyTool adds a mutating tool declaring only dry_run and returns a pointer to the
// number of times its handler ran. HandleRequest runs handlers synchronously.
func registerSpyTool(t *testing.T, srv *Server) *int {
	t.Helper()
	calls := 0
	schema := mcp.ToolInputSchema{Properties: map[string]mcp.PropertySchema{
		"dry_run": {Type: "boolean", Description: "Preview without writing."},
	}}
	tool, err := mcp.NewMutatingTool("spy_tool", "records its calls", schema, func(_ context.Context, args map[string]any) (*mcp.ToolResult, error) {
		calls++
		return mcp.TextResult(fmt.Sprintf("dry_run=%v", args["dry_run"])), nil
	}, true, true)
	if err != nil {
		t.Fatalf("spy tool: %v", err)
	}
	srv.tools[tool.Name] = tool
	return &calls
}

// rpc sends one in-process request under a bounded context.
func rpc(t *testing.T, srv *Server, req JSONRPCRequest) *JSONRPCResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return srv.HandleRequest(ctx, req)
}

// wantRPCError asserts a JSON-RPC error response with code and id.
func wantRPCError(t *testing.T, label string, resp *JSONRPCResponse, code int, id any) {
	t.Helper()
	if resp == nil || resp.Error == nil || resp.Error.Code != int64(code) || resp.ID != id {
		t.Errorf("%s: got %+v, want error %d with id %v", label, resp, code, id)
	}
}

func TestServer_Positive_DeclaredArgumentsDispatch(t *testing.T) {
	srv, _ := newFixtureServer(t)
	calls := registerSpyTool(t, srv)
	expectText(t, "spy declared", callTool(t, srv, "spy_tool", map[string]any{"dry_run": true}), "dry_run=true")
	expectText(t, "spy no args", callTool(t, srv, "spy_tool", nil), "dry_run=<nil>")
	if *calls != 2 {
		t.Errorf("handler ran %d times, want 2", *calls)
	}
	// Every advertised schema states the strictness the server enforces.
	list := rpc(t, srv, JSONRPCRequest{JSONRPC: "2.0", ID: 1, Method: "tools/list"})
	data, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	if want, got := len(srv.order), strings.Count(string(data), `"additionalProperties":false`); got != want {
		t.Errorf("tools/list publishes additionalProperties false on %d of %d tools", got, want)
	}
}

func TestServer_Negative_UndeclaredArgumentRefusedBeforeHandler(t *testing.T) {
	srv, _ := newFixtureServer(t)
	calls := registerSpyTool(t, srv)
	res := callTool(t, srv, "spy_tool", map[string]any{"dryrun": true})
	expectError(t, "spy misspelled", res, `argument not declared by the tool input schema: "dryrun" (declared: dry_run)`)
	if *calls != 0 {
		t.Fatalf("handler ran %d times for an undeclared argument", *calls)
	}
}

func TestServer_Negative_MisspelledPreviewFlagWritesNothing(t *testing.T) {
	dir := t.TempDir()
	initGitRepo(t, dir)
	writeFixtureFile(t, dir, "AGENTS.md", fixtureAgentsMD)
	fresh, err := NewServer(dir, "v")
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	expectError(t, "compile misspelled verify_only", callTool(t, fresh, "standards_compile_context", map[string]any{"verifyonly": true}), `"verifyonly"`)
	expectError(t, "adopt misspelled dry_run", callTool(t, fresh, "standards_adopt", map[string]any{"dryrun": true}), `"dryrun"`)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if len(names) != 2 || names[0] != ".git" || names[1] != "AGENTS.md" {
		t.Errorf("refused calls wrote into the root: %v", names)
	}
}

func TestServer_Negative_EnvelopeValidation(t *testing.T) {
	srv, _ := newFixtureServer(t)
	cases := []struct {
		label string
		req   JSONRPCRequest
		id    any
	}{
		{"missing jsonrpc", JSONRPCRequest{ID: 1, Method: "ping"}, 1},
		{"jsonrpc 1.0", JSONRPCRequest{JSONRPC: "1.0", ID: 2, Method: "ping"}, 2},
		{"missing method", JSONRPCRequest{JSONRPC: "2.0", ID: 3}, 3},
		{"missing method without id", JSONRPCRequest{JSONRPC: "2.0"}, nil},
		{"object id", JSONRPCRequest{JSONRPC: "2.0", ID: map[string]any{"x": 1}, Method: "ping"}, nil},
		{"bool id", JSONRPCRequest{JSONRPC: "2.0", ID: true, Method: "ping"}, nil},
	}
	for _, tc := range cases {
		wantRPCError(t, tc.label, rpc(t, srv, tc.req), codeInvalidRequest, tc.id)
	}
}

func TestServer_Boundary_NotificationsGetNoReplyAndRunNothing(t *testing.T) {
	srv, _ := newFixtureServer(t)
	calls := registerSpyTool(t, srv)
	params, err := json.Marshal(map[string]any{"name": "spy_tool", "arguments": map[string]any{"dry_run": false}})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"notifications/initialized", "notifications/cancelled", "unknown/method", "ping", "tools/call"} {
		if resp := rpc(t, srv, JSONRPCRequest{JSONRPC: "2.0", Method: method, Params: params}); resp != nil {
			t.Errorf("notification %s answered: %+v", method, resp)
		}
	}
	if *calls != 0 {
		t.Errorf("a tools/call notification ran the handler %d times", *calls)
	}
	// The same call with an id is a request: answered, and the handler runs once.
	if resp := rpc(t, srv, JSONRPCRequest{JSONRPC: "2.0", ID: "req-1", Method: "tools/call", Params: params}); resp == nil || resp.Error != nil || resp.ID != "req-1" || *calls != 1 {
		t.Errorf("request with string id: %+v, handler calls %d", resp, *calls)
	}
	// An error response always carries the id member, null when it was unreadable.
	data, err := json.Marshal(errorResponse(nil, codeParseError, "Parse error"))
	if err != nil || !strings.Contains(string(data), `"id":null`) {
		t.Errorf("error without a readable id must encode \"id\":null: %s (%v)", data, err)
	}
}

func TestServer_Positive_AuditReadmePresentationAndBaselineFilter(t *testing.T) {
	srv, root := newFixtureServer(t)

	// 1. Default report mode emits [REPORT] README presentation without failing standards_audit.
	audit := callTool(t, srv, "standards_audit", nil)
	expectText(t, "audit readme report", audit, "[REPORT] README presentation measured, not enforced:")

	// 2. Independent README file passes its ratchet without changing HISS debt.
	writeFixtureFile(t, root, "README.md", "# repo\n")
	findings, err := readmepresentation.CheckFile(t.Context(), root, "README.md")
	if err != nil || len(findings) == 0 {
		t.Fatalf("CheckFile: findings=%v err=%v", findings, err)
	}
	rec, err := baseline.Record(&baseline.Baseline{Absent: true}, readmepresentation.ToBaseline(findings), baseline.RecordOptions{Repository: "fixture/repo", AllowIncrease: true, Rationale: "initial README fixture"})
	if err != nil {
		t.Fatalf("RecordBaseline: %v", err)
	}
	if err := baseline.SaveBaseline(filepath.Join(root, ".readme-baseline.json"), rec); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}
	audit = callTool(t, srv, "standards_audit", nil)
	expectText(t, "audit hiss with readme baseline", audit, "[PASS] Technical debt baseline verified: 0 recorded legacy infractions; HISS scan found 0 active violations")
	expectText(t, "audit readme ratchet", audit, "[PASS] README presentation: 1 active finding(s) within 1 recorded in .readme-baseline.json.")
}

package ruleregistry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestAudit_EvidenceResolution(t *testing.T) {
	root := fixtureRoot(t, fixtureRegistry(t))
	report, err := Audit(t.Context(), root)
	if err != nil {
		t.Fatalf("Audit() error = %v", err)
	}
	row := findRow(t, report, "HISS-01")
	if row.Evidence != "resolved" || row.ProseOnly {
		t.Fatalf("HISS-01 = %#v, want resolved enforcement", row)
	}
	prose := findRow(t, report, "HISS-02")
	if !prose.ProseOnly || prose.Evidence != "prose-only" {
		t.Fatalf("HISS-02 = %#v, want prose-only", prose)
	}
}

func TestAudit_MissingTestFails(t *testing.T) {
	registry := strings.Replace(fixtureRegistry(t), "TestEnforced", "TestMissing", 1)
	report, err := Audit(t.Context(), fixtureRoot(t, registry))
	if err == nil {
		t.Fatal("Audit() error = nil, want unresolved evidence")
	}
	row := findRow(t, report, "HISS-01")
	if row.Evidence != "unresolved: test:internal/check.TestMissing" {
		t.Fatalf("evidence = %q", row.Evidence)
	}
}

func TestAudit_UnresolvablePointersFail(t *testing.T) {
	tests := map[string]string{
		"unknown kind":        "version: 1\nrules:\n  - id: HISS-01\n    class: ci-gate\n    evidence: [nosuchkind:value]\n",
		"unknown gate stage":  "version: 1\nrules:\n  - id: HISS-01\n    class: ci-gate\n    evidence: [gate:No Such Stage]\n",
		"missing make target": "version: 1\nrules:\n  - id: HISS-01\n    class: ci-gate\n    evidence: [make:no-such-target]\n",
	}
	for name, registry := range tests {
		t.Run(name, func(t *testing.T) {
			report, err := Audit(t.Context(), fixtureRoot(t, registry))
			if err == nil || !strings.HasPrefix(findRow(t, report, "HISS-01").Evidence, "unresolved: ") {
				t.Fatalf("Audit() error = %v, want the pointer unresolved", err)
			}
		})
	}
}

func TestAudit_ForgeEvidencePositiveOfflineAndRemote(t *testing.T) {
	registry := "version: 1\nrules:\n  - id: HISS-01\n    class: ci-gate\n    evidence: [forge:required_signatures]\n"
	root := fixtureRoot(t, registry)
	offline := forgeState("required", "", false, false)
	report, err := AuditWithOptions(t.Context(), root, forgeOptions(ForgeRequiredSignatures, offline, nil))
	if err != nil {
		t.Fatalf("offline AuditWithOptions() error = %v", err)
	}
	row := findRow(t, report, "HISS-01")
	if row.Enforced || row.Evidence != "asserted, not read back" || len(row.Forge) != 1 {
		t.Fatalf("offline HISS-01 = %#v", row)
	}

	remote := forgeState("required", "required", true, true)
	report, err = AuditWithOptions(t.Context(), root, forgeOptions(ForgeRequiredSignatures, remote, nil))
	if err != nil {
		t.Fatalf("remote AuditWithOptions() error = %v", err)
	}
	row = findRow(t, report, "HISS-01")
	if !row.Enforced || !row.Forge[0].Match || row.Forge[0].Observed != "required" {
		t.Fatalf("remote HISS-01 = %#v", row)
	}
}

func TestAudit_ForgeEvidenceNegative(t *testing.T) {
	registry := "version: 1\nrules:\n  - id: HISS-01\n    class: ci-gate\n    evidence: [forge:required_signatures]\n"
	root := fixtureRoot(t, registry)
	drift := forgeState("required", "not enforced", true, false)
	report, err := AuditWithOptions(t.Context(), root, forgeOptions(ForgeRequiredSignatures, drift, nil))
	if err == nil || !strings.Contains(strings.Join(report.Problems, "\n"),
		"HISS-01: forge setting required_signatures mismatch: asserted required, observed not enforced") {
		t.Fatalf("drift AuditWithOptions() = (%#v, %v)", report, err)
	}

	readErr := errors.New("forge unavailable")
	report, err = AuditWithOptions(t.Context(), root, forgeOptions(ForgeRequiredSignatures,
		forgeState("required", "", false, false), readErr))
	if err == nil || !strings.Contains(strings.Join(report.Problems, "\n"), "forge readback failed: forge unavailable") {
		t.Fatalf("read error AuditWithOptions() = (%#v, %v)", report, err)
	}

	unknown := strings.Replace(registry, "required_signatures", "unknown", 1)
	report, err = Audit(t.Context(), fixtureRoot(t, unknown))
	problems := strings.Join(report.Problems, "\n")
	if err == nil || !strings.Contains(problems, `unresolved evidence pointer "forge:unknown"`) {
		t.Fatalf("unknown setting Audit() = (%#v, %v)", report, err)
	}
}

func TestAudit_ForgeAndGateBoundary(t *testing.T) {
	registry := "version: 1\nrules:\n" +
		"  - id: HISS-01\n    class: ci-gate\n    evidence: [make:verify-all, forge:required_checks]\n" +
		"  - id: AGENTS-OP-1\n    class: ci-gate\n    evidence: [make:verify-all]\n"
	root := fixtureRoot(t, registry)
	report, err := AuditWithOptions(t.Context(), root, forgeOptions(ForgeRequiredChecks,
		forgeState("1", "", false, false), nil))
	if err != nil {
		t.Fatalf("AuditWithOptions() error = %v", err)
	}
	row := findRow(t, report, "HISS-01")
	if !row.Enforced || row.Evidence != "resolved; forge asserted, not read back" {
		t.Fatalf("HISS-01 = %#v", row)
	}
	if candidate := findRow(t, report, "AGENTS-OP-1"); candidate.Candidate {
		t.Fatalf("enforced instruction-only rule = %#v, want no candidate", candidate)
	}
	remote := forgeState("1", "1 of 1 required", true, true)
	report, err = AuditWithOptions(t.Context(), root, forgeOptions(ForgeRequiredChecks, remote, nil))
	if err != nil {
		t.Fatalf("remote AuditWithOptions() error = %v", err)
	}
	row = findRow(t, report, "HISS-01")
	if !row.Enforced || len(row.Forge) != 1 || !row.Forge[0].Match || row.Forge[0].Observed != "1 of 1 required" {
		t.Fatalf("remote gate and forge HISS-01 = %#v", row)
	}
}

func forgeState(asserted, observed string, readBack, match bool) ForgeState {
	return ForgeState{Asserted: asserted, Observed: observed, ReadBack: readBack, Match: match, AssertedEnforced: true}
}

func forgeOptions(setting ForgeSetting, state ForgeState, providerErr error) AuditOptions {
	return AuditOptions{Forge: func(_ context.Context) (map[ForgeSetting]ForgeState, error) {
		return map[ForgeSetting]ForgeState{setting: state}, providerErr
	}}
}

func TestAudit_InvalidRegistry(t *testing.T) {
	tests := []struct {
		name     string
		registry string
		want     string
	}{
		{"unknown class", "version: 1\nrules:\n  - id: HISS-01\n    class: absent\n    evidence: [make:verify-all]\n", "unknown class"},
		{"unknown id", "version: 1\nrules:\n  - id: HISS-99\n    class: guidance\n", "unknown rule id"},
		{"duplicate id", "version: 1\nrules:\n  - id: HISS-01\n    class: guidance\n  - id: HISS-01\n    class: guidance\n", "duplicate rule id"},
		{"guidance evidence", "version: 1\nrules:\n  - id: HISS-01\n    class: guidance\n    evidence: [make:verify-all]\n", "guidance must not"},
		{"ci no evidence", "version: 1\nrules:\n  - id: HISS-01\n    class: ci-gate\n", "requires evidence"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report, err := Audit(t.Context(), fixtureRoot(t, test.registry))
			if err == nil || !strings.Contains(strings.Join(report.Problems, "\n"), test.want) {
				t.Fatalf("Audit() = (%#v, %v), want %q", report, err, test.want)
			}
		})
	}
}

func TestAudit_EmptyRulesAndMaximumPointer(t *testing.T) {
	tests := []struct {
		name      string
		registry  string
		wantError bool
	}{
		{"empty", "version: 1\nrules: []\n", false},
		{"maximum pointer", maxPointerRegistry(), false},
		{"exceeds maximum pointer", overMaxPointerRegistry(), true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report, err := Audit(t.Context(), fixtureRoot(t, test.registry))
			if (err != nil) != test.wantError {
				t.Fatalf("Audit() error = %v, want error=%t", err, test.wantError)
			}
			if report == nil {
				t.Fatal("Audit() report = nil")
			}
		})
	}
}

func TestDecode_UnknownField(t *testing.T) {
	_, err := decode([]byte("version: 1\nrules: []\nextra: no\n"))
	if err == nil || !strings.Contains(err.Error(), "field extra") {
		t.Fatalf("decode() error = %v, want unknown field", err)
	}
}

func TestParseOperationalRules_Bounds(t *testing.T) {
	for _, count := range []int{64, 65} {
		t.Run("count", func(t *testing.T) {
			rules, err := ParseOperationalRules([]byte(operationalDocument(count)))
			if count == 64 && (err != nil || len(rules) != count) {
				t.Fatalf("ParseOperationalRules(64) = (%d, %v)", len(rules), err)
			}
			if count == 65 && err == nil {
				t.Fatal("ParseOperationalRules(65) error = nil")
			}
		})
	}
}

func TestProhibited_AllowList(t *testing.T) {
	tests := map[string]bool{
		"The agent is told not to bypass it.": true,
		"The agent MUST NOT bypass it.":       true,
		"Never bypass it.":                    true,
		"Do not bypass it.":                   false,
		"No bypass is accepted.":              false,
	}
	for text, want := range tests {
		if got := prohibited(text); got != want {
			t.Errorf("prohibited(%q) = %t, want %t", text, got, want)
		}
	}
}

func fixtureRoot(t *testing.T, registry string) string {
	t.Helper()
	root := t.TempDir()
	writeTestFile(t, root, "AGENTS.md", fixtureAgents(t))
	writeTestFile(t, root, File, registry)
	writeTestFile(t, root, "internal/check/check_test.go", "package check\nfunc TestEnforced(t *testing.T) {}\n")
	writeTestFile(t, root, "lefthook.yml", "commit-msg:\n  commands:\n    message-policy:\n      run: test\n")
	maxTarget := strings.Repeat("a", maxPointerLength-len("make:"))
	writeTestFile(t, root, "Makefile", "verify-all:\n\t@true\n"+maxTarget+":\n\t@true\n")
	writeTestFile(t, root, ".github/workflows/ci.yml", "jobs:\n  verify:\n    runs-on: ubuntu-latest\n")
	return root
}

func fixtureAgents(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func fixtureRegistry(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "enforcement.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func writeTestFile(t *testing.T, root, relative, data string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(relative))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func findRow(t *testing.T, report *Report, id string) Row {
	t.Helper()
	for i := 0; i < len(report.Rows); i++ {
		if report.Rows[i].ID == id {
			return report.Rows[i]
		}
	}
	t.Fatalf("row %s not found", id)
	return Row{}
}

func maxPointerRegistry() string {
	pointer := "make:" + strings.Repeat("a", maxPointerLength-len("make:"))
	return "version: 1\nrules:\n  - id: HISS-01\n    class: ci-gate\n    evidence: [" + pointer + "]\n"
}

func overMaxPointerRegistry() string {
	pointer := "make:" + strings.Repeat("a", maxPointerLength-len("make:")+1)
	return "version: 1\nrules:\n  - id: HISS-01\n    class: ci-gate\n    evidence: [" + pointer + "]\n"
}

func operationalDocument(count int) string {
	var builder strings.Builder
	builder.WriteString("## Operational Rules\n")
	for i := 1; i <= count; i++ {
		builder.WriteString("\n")
		builder.WriteString(strconv.Itoa(i) + ". Rule.\n")
	}
	builder.WriteString("\n## Text Register\n")
	return builder.String()
}

// TestResolveHookExtensions confines evidence to the registry's directory and sixteen-file budget.
func TestResolveHookExtensions(t *testing.T) {
	const policy = ".config/lefthook/"
	const hook = "pre-push:\n  commands:\n    guard: {run: test}\n"
	for _, tc := range []struct {
		name, path string
		count      int
		want       bool
	}{
		{"nested", policy, 15, true},
		{"overflow", policy, 16, false},
		{"escape", policy + "../", 1, false},
		{"outside", "", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			name := "lefthook.yml"
			for i := 0; i < tc.count; i++ {
				child := tc.path + strconv.Itoa(i) + ".yml"
				writeTestFile(t, root, name, "extends: ["+child+"]\n")
				name = child
			}
			writeTestFile(t, root, name, hook)
			if err := resolveHook(t.Context(), root, "pre-push.guard"); (err == nil) != tc.want {
				t.Fatalf("resolved = %v, want %v: %v", err == nil, tc.want, err)
			}
		})
	}
}

// TestResolveHookLocalEvidence checks local declarations alongside remotes and legacy YAML layers.
func TestResolveHookLocalEvidence(t *testing.T) {
	const hook = "pre-push: {commands: {guard: {run: test}}}\n"
	const remote = "remotes: [{git_url: https://example.invalid/hooks, configs: [.config/lefthook/remote.yml]}]\n"
	for _, tc := range []struct {
		name, main, path, body string
		want                   bool
	}{
		{"YAML in JSONC extension", "extends: [.config/lefthook/base.jsonc]\n", ".config/lefthook/base.jsonc", hook, true},
		{"YAML in TOML extension", "extends: [.config/lefthook/base.toml]\n", ".config/lefthook/base.toml", hook, true},
		{"malformed JSONC extension", "extends: [.config/lefthook/base.jsonc]\n" + hook, ".config/lefthook/base.jsonc", "[", false},
		{"root with remotes", remote + hook, "", "", true},
		{"extension with remotes", "extends: [.config/lefthook/base.yml]\n", ".config/lefthook/base.yml", remote + hook, true},
		{"remote only", remote, ".config/lefthook/remote.yml", hook, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeTestFile(t, root, "lefthook.yml", tc.main)
			if tc.path != "" {
				writeTestFile(t, root, tc.path, tc.body)
			}
			if err := resolveHook(t.Context(), root, "pre-push.guard"); (err == nil) != tc.want {
				t.Fatalf("resolved = %v, want %v: %v", err == nil, tc.want, err)
			}
		})
	}
}

// TestResolveHookPolicyFormats checks which hook a local extension actually declares.
func TestResolveHookPolicyFormats(t *testing.T) {
	const commented = `{
		// Local checks
		/* pre-commit */ "pre-push": {"commands": {"guard": {"run": "test"}}},
	}`
	const block = `{/* pre-commit */ "pre-push": {"commands": {"guard": {"run": "test"}}}}`
	const duplicate = `{"pre-push": {"commands": {"guard": {}, /* repeated */ "guard": {}}}}`
	for _, tc := range []struct {
		name, suffix, body, pointer string
		want                        bool
	}{
		{"JSONC comments and trailing comma", ".jsonc", commented, "pre-push.guard", true},
		{"JSON comments and trailing comma", ".json", commented, "pre-push.guard", true},
		{"block before key", ".jsonc", block, "pre-push.guard", true},
		{"comment names no hook", ".jsonc", block, "pre-commit.guard", false},
		{"duplicate command", ".jsonc", duplicate, "pre-push.guard", false},
		{"TOML table", ".toml", "[pre-push.commands.guard]\nrun = 'test'\n", "pre-push.guard", true},
		{"YAML keeps literal key", ".yaml", block, "pre-push.guard", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := ".config/lefthook/base" + tc.suffix
			writeTestFile(t, root, "lefthook.yml", "extends: ["+path+"]\n")
			writeTestFile(t, root, path, tc.body)
			if err := resolveHook(t.Context(), root, tc.pointer); (err == nil) != tc.want {
				t.Fatalf("%s resolved = %v, want %v: %v", tc.pointer, err == nil, tc.want, err)
			}
		})
	}
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/docstrings"
	"github.com/cordanaLLM/praetor/internal/util"
)

// TestCodeRabbitCIEvidenceCreated checks the actual scaffold's schema-defined review guidance.
func TestCodeRabbitCIEvidenceCreated(t *testing.T) {
	repo := t.TempDir()
	mustWrite(t, filepath.Join(repo, ".github/workflows/ci.yml"), "jobs:\n  verify:\n    steps:\n      - run: make verify-all\n")
	s := &adoptSession{repoPath: repo, report: &AdoptReport{}}
	if err := reconcileCodeRabbit(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	assertCodeRabbitCIEvidence(t, mustRead(t, filepath.Join(repo, codeRabbitFile)))
}

// assertCodeRabbitCIEvidence checks the global path, schema limit and evidence contract.
func assertCodeRabbitCIEvidence(t *testing.T, text string) {
	t.Helper()
	var got struct {
		Reviews struct {
			Instructions []struct {
				Path         string `yaml:"path"`
				Instructions string `yaml:"instructions"`
			} `yaml:"path_instructions"`
		} `yaml:"reviews"`
	}
	if err := util.DecodeYAMLDocument([]byte(text), &got, util.YAMLDocumentOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, entry := range got.Reviews.Instructions {
		if entry.Path != "**" {
			continue
		}
		if len([]rune(entry.Instructions)) > 20000 {
			t.Fatal("review guidance exceeds schema maxLength 20000")
		}
		for _, want := range []string{"CI verification job", ".github/workflows", "make verify-all", "green run", "pull request head", "AGENTS.md", "CLAUDE.md", "coding agents", "ran and passed", "step was skipped", "not the CodeRabbit reviewer"} {
			if !strings.Contains(entry.Instructions, want) {
				t.Errorf("review guidance missing %q: %s", want, entry.Instructions)
			}
		}
		contract := "only when that step ran and passed; a run in which the step was skipped is no evidence."
		if !strings.Contains(strings.Join(strings.Fields(entry.Instructions), " "), contract) {
			t.Error("review guidance lacks the executed-step condition and skipped-step refusal")
		}
		return
	}
	t.Fatal("reviews.path_instructions lacks a global CI evidence instruction")
}

// TestCodeRabbitCIEvidenceManaged checks additive edits and byte preservation of user policy.
func TestCodeRabbitCIEvidenceManaged(t *testing.T) {
	const prefix = "# keep header\nreviews:\n  auto_review:\n    drafts: true\n    base_branches: [.*] # keep bases\n"
	const custom = "  path_instructions: # keep instructions\n    - path: '*.go' # keep glob\n      instructions: |-\n        Keep  two spaces.\n        Keep this line.\n"
	const suffix = "# keep footer\nchat: {auto_reply: false} # keep chat\n"
	for name, policy := range map[string]string{"missing": "", "custom": custom} {
		t.Run(name, func(t *testing.T) {
			initial := prefix + policy + suffix
			got, err := mergeCodeRabbit(t.Context(), []byte(initial), true)
			if err != nil {
				t.Fatal(err)
			}
			assertCodeRabbitCIEvidence(t, string(got))
			if !strings.HasPrefix(string(got), prefix+policy) || !strings.HasSuffix(string(got), suffix) {
				t.Fatalf("user text or comments changed: %s", got)
			}
			rerun, err := mergeCodeRabbit(t.Context(), got, true)
			if err != nil || string(rerun) != string(got) {
				t.Fatalf("instruction not idempotent: %s, %v", rerun, err)
			}
		})
	}
}

// codeRabbitGlobalInstructions returns catch-all path instruction text in list order.
func codeRabbitGlobalInstructions(t *testing.T, data []byte) []string {
	t.Helper()
	var got struct {
		Reviews struct {
			Instructions []struct {
				Path         string `yaml:"path"`
				Instructions string `yaml:"instructions"`
			} `yaml:"path_instructions"`
		} `yaml:"reviews"`
	}
	if err := util.DecodeYAMLDocument(data, &got, util.YAMLDocumentOptions{}); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, entry := range got.Reviews.Instructions {
		if entry.Path == "**" {
			out = append(out, entry.Instructions)
		}
	}
	return out
}

// assertCodeRabbitManagedGlobalsRefresh checks managed catch-alls refresh while a user global stays byte-identical.
func assertCodeRabbitManagedGlobalsRefresh(t *testing.T, after []string, wantAbsent string, got []byte, userEntry string) {
	t.Helper()
	if len(after) != 3 || after[0] != wantAbsent || after[1] != wantAbsent {
		t.Fatalf("positive: managed globals want evidence-absent text: got %v", after)
	}
	if after[2] != "Use our custom CI policy." || !strings.Contains(string(got), userEntry) {
		t.Errorf("negative: user global changed: %q in %s", after[2], got)
	}
}

// TestCodeRabbitCIEvidenceRefreshesAllManagedGlobals checks every managed catch-all entry refreshes.
func TestCodeRabbitCIEvidenceRefreshesAllManagedGlobals(t *testing.T) {
	base := codeRabbitConfiguration(true)
	header := "  path_instructions:\n"
	prefix := base[:strings.Index(base, header)+len(header)]
	entry := base[len(prefix):]
	const userEntry = "    - path: '**'\n      instructions: 'Use our custom CI policy.'\n"
	initial := prefix + entry + entry + userEntry
	before := codeRabbitGlobalInstructions(t, []byte(initial))
	wantAbsent := codeRabbitGlobalInstructions(t, []byte(codeRabbitConfiguration(false)))[0]
	if len(before) != 3 || before[0] != before[1] || !strings.Contains(before[0], "CI verification job") {
		t.Fatalf("fixture globals: %v", before)
	}

	got, err := mergeCodeRabbit(t.Context(), []byte(initial), false)
	if err != nil {
		t.Fatal(err)
	}
	after := codeRabbitGlobalInstructions(t, got)
	assertCodeRabbitManagedGlobalsRefresh(t, after, wantAbsent, got, userEntry)
	again, err := mergeCodeRabbit(t.Context(), got, false)
	if err != nil || string(again) != string(got) {
		t.Fatalf("boundary: second merge changed bytes: %v", err)
	}
}

// TestCodeRabbitCIEvidenceKeepsUserGlobal checks existing global guidance remains byte-identical.
func TestCodeRabbitCIEvidenceKeepsUserGlobal(t *testing.T) {
	const initial = "reviews:\n  auto_review: {drafts: true, base_branches: [.*]}\n  path_instructions:\n    - path: '**' # user-owned global\n      instructions: 'Use our custom CI policy.' # keep wording\n"
	got, err := mergeCodeRabbit(t.Context(), []byte(initial), true)
	if err != nil || string(got) != initial {
		t.Fatalf("user global instruction changed: %s, %v", got, err)
	}
}

// TestCodeRabbitCIEvidenceEmittedFixture pins the scaffold, fixture and engine configuration.
func TestCodeRabbitCIEvidenceEmittedFixture(t *testing.T) {
	for _, path := range [2]string{"testdata/emitted/.coderabbit.yaml", "../../.coderabbit.yaml"} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		assertCodeRabbitCIEvidence(t, string(got))
		if string(got) != codeRabbitConfig {
			t.Errorf("%s differs from codeRabbitConfig", path)
		}
	}
}

// TestCodeRabbitCIEvidenceInstructionLimit checks character bounds and byte preservation.
func TestCodeRabbitCIEvidenceInstructionLimit(t *testing.T) {
	for _, tc := range []struct {
		name  string
		count int
		ok    bool
	}{{"empty", 0, true}, {"below limit", 19999, true}, {"at limit", 20000, true}, {"over limit", 20001, false}} {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.Repeat("\u00e4", tc.count)
			data := []byte(codeRabbitUserPolicy("instructions: '" + text + "'"))
			got, err := mergeCodeRabbit(t.Context(), data, true)
			if (err == nil) != tc.ok {
				t.Fatalf("%d characters: err = %v, want accepted %v", tc.count, err, tc.ok)
			}
			if tc.ok && string(got) != string(data) {
				t.Error("kept global instructions changed bytes")
			}
			if !tc.ok && !strings.Contains(err.Error(), "instructions have 20001 characters; the CodeRabbit schema allows at most 20000") {
				t.Errorf("error lacks actual and allowed character counts: %v", err)
			}
		})
	}
}

// codeRabbitUserPolicy supplies already-managed defaults around user-owned global guidance.
func codeRabbitUserPolicy(field string) string {
	return "reviews:\n  auto_review: {drafts: true, base_branches: [.*]}\n  path_instructions:\n    - path: '**'\n      " + field + "\n"
}

// TestCodeRabbitCIEvidenceRefusesMalformed checks that unsafe policy never gets replaced.
func TestCodeRabbitCIEvidenceRefusesMalformed(t *testing.T) {
	for name, policy := range map[string]string{
		"scalar": "true", "mapping": "{}", "scalar entry": "[false]",
		"missing instructions":    "[{path: '**'}]",
		"non-string instructions": "[{path: '**', instructions: false}]",
		"null instructions":       "[{path: '**', instructions: null}]",
		"invalid after global":    "[{path: '**', instructions: keep}, {path: 1, instructions: keep}]",
		"oversized scoped":        "[{path: '*.go', instructions: '" + strings.Repeat("x", 20001) + "'}]",
		"oversized after global":  "[{path: '**', instructions: keep}, {path: '*.go', instructions: '" + strings.Repeat("x", 20001) + "'}]",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := mergeCodeRabbit(t.Context(), []byte("reviews:\n  path_instructions: "+policy+"\n"), true); err == nil {
				t.Fatal("accepted malformed path instructions")
			}
		})
	}
}

// TestCodeRabbitCIEvidenceLayouts checks null, empty, flow and CRLF policy merges.
func TestCodeRabbitCIEvidenceLayouts(t *testing.T) {
	for name, policy := range map[string]string{
		"null":  "  path_instructions: null # keep null\n",
		"empty": "  path_instructions: [] # keep empty\n",
		"flow":  "  path_instructions: [{path: '*.go', instructions: 'Keep  spaces.'}] # keep flow\n",
		"CRLF":  "  path_instructions:\r\n    - path: '*.go'\r\n      instructions: Keep it. # keep CRLF\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			initial := "reviews:\n" + policy
			if name == "CRLF" {
				initial = "reviews:\r\n" + policy
			}
			got, err := mergeCodeRabbit(t.Context(), []byte(initial), true)
			if err != nil {
				t.Fatal(err)
			}
			assertCodeRabbitCIEvidence(t, string(got))
			if !strings.Contains(string(got), "# keep") {
				t.Fatal("lost policy comment")
			}
			rerun, err := mergeCodeRabbit(t.Context(), got, true)
			if err != nil || string(rerun) != string(got) {
				t.Fatalf("layout not idempotent: %s, %v", rerun, err)
			}
		})
	}
}

// TestCodeRabbitCIEvidenceInstructionBounds checks insertion and rejection at the entry cap.
func TestCodeRabbitCIEvidenceInstructionBounds(t *testing.T) {
	const prefix = "reviews:\n  auto_review: {drafts: true, base_branches: [.*]}\n  path_instructions:\n"
	const item = "    - {path: '*.go', instructions: keep}\n"
	below := prefix + strings.Repeat(item, maxAdoptManifestMappingNodes-1)
	got, err := mergeCodeRabbit(t.Context(), []byte(below), true)
	if err != nil {
		t.Fatal(err)
	}
	assertCodeRabbitCIEvidence(t, string(got))
	rerun, err := mergeCodeRabbit(t.Context(), got, true)
	if err != nil || string(rerun) != string(got) {
		t.Fatalf("configured list at cap changed: %v", err)
	}
	for name, initial := range map[string]string{"full": below + item, "overfull": string(got) + item} {
		t.Run(name, func(t *testing.T) {
			if _, err := mergeCodeRabbit(t.Context(), []byte(initial), true); err == nil {
				t.Fatal("accepted instruction list without capacity")
			}
		})
	}
}

// TestAdoptCodeRabbitCreatesAndPreserves verifies managed keys, unrelated text and rerun stability.
func TestAdoptCodeRabbitCreatesAndPreserves(t *testing.T) {
	for name, initial := range map[string]string{
		"absent":   "",
		"existing": "# repository review policy\nlanguage: en-US # keep language\nreviews:\n  profile: assertive # keep profile\n  auto_review:\n    drafts: false # managed switch\n    base_branches: ['release/.*'] # keep branches\n  pre_merge_checks:\n    docstrings:\n      threshold: 85 # keep threshold\nchat:\n  auto_reply: false # keep chat\n",
	} {
		t.Run(name, func(t *testing.T) {
			adoptCodeRabbitCase(t, name, initial, true)
		})
	}
}

// adoptCodeRabbitCase checks a complete adoption and a byte-identical second adoption.
func adoptCodeRabbitCase(t *testing.T, name, initial string, whole bool) {
	t.Helper()
	repo := newTestRepo(t, "coderabbit-"+name)
	mustWrite(t, filepath.Join(repo, ".github/workflows/ci.yml"), "jobs:\n  verify:\n    steps:\n      - run: make verify-all\n")
	file := filepath.Join(repo, ".coderabbit.yaml")
	if initial != "" {
		mustWrite(t, file, initial)
	}
	opts := AdoptOptions{Path: repo, LockSourceRoot: newAdoptLockSource(t), SkipHookActivation: true}
	report, err := adoptOrStep(t, opts, whole, reconcileCodeRabbit)
	if err != nil {
		t.Fatalf("adopt: %v", err)
	}
	got := mustRead(t, file)
	assertCodeRabbitDraftKeys(t, got)
	assertCodeRabbitCIEvidence(t, got)
	assertCodeRabbitSettings(t, repo, initial, got)
	if findActionDetail(report.ActionDetails, ".coderabbit.yaml") == "" {
		t.Fatal("managed keys absent from adoption report")
	}
	before := snapshotTree(t, repo)
	if _, err := adoptOrStep(t, opts, whole, reconcileCodeRabbit); err != nil {
		t.Fatalf("readopt: %v", err)
	}
	assertTreeUnchanged(t, before, snapshotTree(t, repo))
}

// assertCodeRabbitSettings checks unrelated bytes and the existing docstring reader.
func assertCodeRabbitSettings(t *testing.T, repo, initial, got string) {
	t.Helper()
	if initial == "" {
		if !strings.Contains(got, "# yaml-language-server: $schema=https://coderabbit.ai/integrations/schema.v2.json") {
			t.Fatal("created configuration lacks the v2 schema comment")
		}
		return
	}
	want := strings.Replace(initial, "drafts: false", "drafts: true", 1)
	want = strings.Replace(want, "['release/.*']", "['release/.*', .*]", 1)
	instructions := codeRabbitConfig[strings.Index(codeRabbitConfig, "  path_instructions:"):]
	want = strings.Replace(want, "\nchat:", "\n"+instructions+"chat:", 1)
	if got != want {
		t.Fatalf("unrelated text changed:\n%s\nwant:\n%s", got, want)
	}
	cfg, err := docstrings.LoadConfig(repo)
	if err != nil || cfg.Threshold != 85 {
		t.Fatalf("docstring configuration changed: %+v, %v", cfg, err)
	}
}

// assertCodeRabbitDraftKeys checks the parsed values rather than a particular YAML spelling.
func assertCodeRabbitDraftKeys(t *testing.T, text string) {
	t.Helper()
	var got struct {
		Reviews struct {
			AutoReview struct {
				Drafts   bool     `yaml:"drafts"`
				Branches []string `yaml:"base_branches"`
			} `yaml:"auto_review"`
		} `yaml:"reviews"`
	}
	if err := util.DecodeYAMLDocument([]byte(text), &got, util.YAMLDocumentOptions{}); err != nil {
		t.Fatalf("decode CodeRabbit configuration: %v", err)
	}
	if !got.Reviews.AutoReview.Drafts || !slices.Contains(got.Reviews.AutoReview.Branches, ".*") {
		t.Fatalf("draft and stacked-base review missing: %+v", got)
	}
}

// TestCodeRabbitBoundaryLayouts covers empty, partial, null, flow, list and CRLF configurations.
func TestCodeRabbitBoundaryLayouts(t *testing.T) {
	cases := []string{
		"", "# keep empty file comment\n", "language: en-US\n",
		"reviews:\n  profile: chill\n", "reviews: null # keep null comment\n",
		"reviews:\n  auto_review: null # keep nested comment\n",
		"{reviews: {profile: chill, auto_review: {drafts: false, base_branches: []}}, language: en-US}\n",
		"reviews:\n  auto_review:\n    base_branches:\n      - release # keep pattern\n    drafts: false\n",
		"reviews:\r\n  auto_review:\r\n    drafts: false\r\n    base_branches: []\r\n",
		"reviews:\n  auto_review:\n    drafts: true\n    base_branches: [.*] # already configured\n",
	}
	for i := 0; i < len(cases) && i < 16; i++ {
		got, err := mergeCodeRabbit(t.Context(), []byte(cases[i]), true)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		assertCodeRabbitDraftKeys(t, string(got))
		rerun, err := mergeCodeRabbit(t.Context(), got, true)
		if err != nil || string(rerun) != string(got) {
			t.Fatalf("case %d rerun changed bytes: %q, %v", i, rerun, err)
		}
		if strings.Contains(cases[i], "# keep") && !strings.Contains(string(got), "# keep") {
			t.Fatalf("case %d lost a comment: %s", i, got)
		}
		if strings.Contains(cases[i], "\r\n") && strings.Contains(strings.ReplaceAll(string(got), "\r\n", ""), "\n") {
			t.Fatalf("case %d changed CRLF endings: %q", i, got)
		}
	}
}

// TestCodeRabbitNegativeRefusesUnsafeYAML verifies malformed inputs fail instead of replacing data.
func TestCodeRabbitNegativeRefusesUnsafeYAML(t *testing.T) {
	cases := []string{
		"reviews: [", "reviews: {}\nreviews: {}\n", "---\nreviews: {}\n---\nchat: {}\n",
		"reviews: &reviews {}\n", "reviews: []\n", "reviews:\n  auto_review: []\n",
		"reviews:\n  auto_review:\n    base_branches: release\n",
		"reviews:\n  auto_review:\n    base_branches: [1]\n",
		"reviews:\n  auto_review:\n    base_branches: [.*, 1]\n",
		"reviews:\n  auto_review:\n    drafts: [false]\n",
		"reviews: {}\r\nchat: {}\n",
	}
	for i := 0; i < len(cases) && i < 16; i++ {
		if _, err := mergeCodeRabbit(t.Context(), []byte(cases[i]), true); err == nil {
			t.Fatalf("case %d accepted unsafe configuration: %q", i, cases[i])
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := mergeCodeRabbit(ctx, []byte("reviews: {}\n"), true); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled edit did not return cancellation: %v", err)
	}
}

// TestCodeRabbitBranchesBoundary checks the entry cap without breaking rerun stability at it.
func TestCodeRabbitBranchesBoundary(t *testing.T) {
	const prefix = "reviews:\n  auto_review:\n    drafts: true\n    base_branches:\n"
	const item = "      - release\n"
	below := prefix + strings.Repeat(item, maxAdoptManifestMappingNodes-1)
	at := below + "      - .*\n"
	got, err := mergeCodeRabbit(t.Context(), []byte(below), true)
	if err != nil {
		t.Fatalf("append at bound: %v", err)
	}
	assertCodeRabbitDraftKeys(t, string(got))
	configured, err := mergeCodeRabbit(t.Context(), []byte(at), true)
	if err != nil {
		t.Fatalf("configure at bound: %v", err)
	}
	for _, initial := range [2]string{string(configured), string(got)} {
		rerun, err := mergeCodeRabbit(t.Context(), []byte(initial), true)
		if err != nil || string(rerun) != initial {
			t.Fatalf("configured at-bound list changed on rerun: %v", err)
		}
	}
	for _, initial := range [2]string{below + item, at + item} {
		if _, err := mergeCodeRabbit(t.Context(), []byte(initial), true); err == nil {
			t.Fatal("list without space or over its bound was accepted")
		}
	}
}

// TestCodeRabbitDryRun plans both creation and replacement without changing the checkout.
func TestCodeRabbitDryRun(t *testing.T) {
	for _, initial := range [2]string{"", "reviews:\n  auto_review:\n    drafts: false\n"} {
		repo := t.TempDir()
		if initial != "" {
			mustWrite(t, filepath.Join(repo, codeRabbitFile), initial)
		}
		before := snapshotTree(t, repo)
		s := &adoptSession{repoPath: repo, opts: AdoptOptions{DryRun: true}, report: &AdoptReport{}}
		if err := reconcileCodeRabbit(t.Context(), s); err != nil {
			t.Fatal(err)
		}
		assertTreeUnchanged(t, before, snapshotTree(t, repo))
		assertCodeRabbitDraftKeys(t, string(s.dryRunWrites[codeRabbitFile]))
		if strings.Contains(string(s.dryRunWrites[codeRabbitFile]), "CI verification job") {
			t.Fatal("dry-run claims evidence without a workflow step")
		}
	}
}

// TestAdoptCodeRabbitInstructionValidation checks instruction validation through public Adopt and the isolated CodeRabbit step, including a completed outcome in the public dry-run report.
func TestAdoptCodeRabbitInstructionValidation(t *testing.T) {
	for _, mode := range []struct {
		name   string
		dryRun bool
	}{{"apply", false}, {"dry-run", true}} {
		t.Run(mode.name, func(t *testing.T) {
			for _, tc := range []struct {
				name, field, wantError    string
				publicApply, publicDryRun bool
			}{
				{"custom", "instructions: 'Keep our CI policy.'", "", true, true},
				{"empty", "instructions: ''", "", false, false},
				{"at limit", "instructions: '" + strings.Repeat("\u00e4", 20000) + "'", "", false, false},
				{"over limit", "instructions: '" + strings.Repeat("\u00e4", 20001) + "'", "instructions have 20001 characters; the CodeRabbit schema allows at most 20000", false, true},
				{"missing", "# no instructions key", "instructions must be a string", false, false},
				{"null", "instructions: null", "instructions must be a string", true, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					whole := tc.publicApply && !mode.dryRun || tc.publicDryRun && mode.dryRun
					assertAdoptCodeRabbitValidation(t, mode.dryRun, whole, tc.field, tc.wantError)
				})
			}
		})
	}
}

// runCodeRabbitStep runs the named reconciliation step so the report records its outcome.
func runCodeRabbitStep(ctx context.Context, s *adoptSession) error {
	return runOrSkipStep(ctx, s, namedStep{"coderabbit", reconcileCodeRabbit}, false)
}

// assertAdoptCodeRabbitValidation checks preserved bytes, reported failures and dry-run isolation.
func assertAdoptCodeRabbitValidation(t *testing.T, dryRun, whole bool, field, wantError string) {
	t.Helper()
	repo := newTestRepo(t, "coderabbit-validation")
	file := filepath.Join(repo, codeRabbitFile)
	initial := codeRabbitUserPolicy(field)
	mustWrite(t, file, initial)
	before := snapshotTree(t, repo)
	report, err := adoptOrStep(t, AdoptOptions{Path: repo, DryRun: dryRun,
		LockSourceRoot: newAdoptLockSource(t), SkipHookActivation: true}, whole, runCodeRabbitStep)
	if wantError == "" {
		if err != nil {
			t.Fatalf("adopt valid instructions: %v", err)
		}
		if stepOutcome(t, report, "coderabbit").Status != StepCompleted {
			t.Fatal("valid instructions not reported completed")
		}
	} else {
		assertCodeRabbitValidationFailure(t, report, err, wantError, whole)
	}
	if got := mustRead(t, file); got != initial {
		t.Fatal("adoption changed user-owned instructions")
	}
	if dryRun {
		assertTreeUnchanged(t, before, snapshotTree(t, repo))
	}
}

// assertCodeRabbitValidationFailure checks the step failure and the public adoption error report.
func assertCodeRabbitValidationFailure(t *testing.T, report *AdoptReport, err error, wantError string, whole bool) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "manage .coderabbit.yaml: reviews.path_instructions entry 0: "+wantError) {
		t.Fatalf("adopt error = %v, want entry-specific %q", err, wantError)
	}
	if stepOutcome(t, report, "coderabbit").Status != StepFailed {
		t.Fatal("invalid instructions not reported failed")
	}
	if whole && !slices.Contains(report.Errors, err.Error()) {
		t.Fatalf("Adopt report errors = %q, want %q", report.Errors, err)
	}
}

// TestAdoptCodeRabbitDeclined keeps user policy, including invalid instructions, when declined.
func TestAdoptCodeRabbitDeclined(t *testing.T) {
	for name, initial := range map[string]string{
		"disabled review":      "reviews:\n  auto_review:\n    drafts: false # intentional\n",
		"oversized guidance":   codeRabbitUserPolicy("instructions: '" + strings.Repeat("ä", 20001) + "'"),
		"missing instructions": codeRabbitUserPolicy("# intentionally missing instructions"),
	} {
		t.Run(name, func(t *testing.T) {
			repo := newTestRepo(t, "coderabbit-declined")
			mustWrite(t, filepath.Join(repo, codeRabbitFile), initial)
			mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nprofiles: [app-service]\nfacets: []\nadoption:\n  decline: [coderabbit]\n")
			report, err := Adopt(t.Context(), AdoptOptions{Path: repo, LockSourceRoot: newAdoptLockSource(t), SkipHookActivation: true})
			if err != nil {
				t.Fatalf("declined adoption: %v", err)
			}
			if got := mustRead(t, filepath.Join(repo, codeRabbitFile)); got != initial {
				t.Fatal("declined configuration changed")
			}
			if stepOutcome(t, report, "coderabbit").Status != StepDeclined {
				t.Fatal("declined configuration not reported declined")
			}
		})
	}
}

// TestCodeRabbitWorkflowEvidence requires a real workflow step before offering CI evidence guidance.
func TestCodeRabbitWorkflowEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, run string
		want      bool
	}{
		{"step", "make verify-all", true},
		{"no step", "go test ./...", false},
		{"no workflows", "", false},
		{"argument text", "echo make verify-all", false},
		{"comment", "|\n          # note; make verify-all", false},
		{"quoted command", "echo 'text; make verify-all'", false},
		{"other target", "make verify-all-extra", false},
		{"flags", "make -j4 verify-all", true},
		{"jobs spaced", "make -j 4 verify-all", true},
		{"directory", "make -C . verify-all", true},
		{"variable assignment", "make CI=1 verify-all", true},
		{"assignment newline printf goal", "|\n          make CI=1\n          printf verify-all", false},
		{"assignment newline make goal", "|\n          make CI=1\n          make verify-all", true},
		{"block assignment newline goal", "|\n          make CI=1 |\n          printf verify-all", false},
		{"prefix newline make goal", "|\n          CI=1\n          make verify-all", true},
		{"prefix newline printf spoof", "|\n          CI=1\n          printf make verify-all", false},
		{"goal list", "make lint verify-all", true},
		{"version long", "make --version verify-all", false},
		{"version short", "make -v verify-all", false},
		{"dry run", "make -n verify-all", false},
		{"question", "make -q verify-all", false},
		{"touch", "make -t verify-all", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			if tc.run != "" {
				mustWrite(t, filepath.Join(repo, ".github/workflows/ci.yml"), "jobs:\n  verify:\n    steps:\n      - run: "+tc.run+"\n")
			}
			s := &adoptSession{repoPath: repo, report: &AdoptReport{}}
			if err := reconcileCodeRabbit(t.Context(), s); err != nil {
				t.Fatal(err)
			}
			text := mustRead(t, filepath.Join(repo, codeRabbitFile))
			if got := strings.Contains(text, "CI verification job"); got != tc.want {
				t.Fatalf("CI evidence=%v want=%v: %s", got, tc.want, text)
			}
			detail := findActionDetail(s.report.ActionDetails, codeRabbitFile)
			if got := strings.Contains(detail, "CI evidence guidance"); got != tc.want {
				t.Fatalf("report CI evidence=%v want=%v: %s", got, tc.want, detail)
			}
		})
	}
}

// TestCodeRabbitWorkflowDiscovery checks missing folders, entry bounds and context cancellation.
func TestCodeRabbitWorkflowDiscovery(t *testing.T) {
	t.Run("missing folder", func(t *testing.T) {
		repo := t.TempDir()
		s := &adoptSession{repoPath: repo, report: &AdoptReport{}}
		if err := reconcileCodeRabbit(t.Context(), s); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(mustRead(t, filepath.Join(repo, codeRabbitFile)), "CI verification job") {
			t.Fatal("missing workflow folder reported CI evidence")
		}
	})
	t.Run("bound exceeded", func(t *testing.T) {
		repo := t.TempDir()
		for i := 0; i <= 64; i++ {
			mustWrite(t, filepath.Join(repo, ".github/workflows", "entry-"+strings.Repeat("a", i/16)+string(rune('a'+i%16))+".txt"), "note\n")
		}
		s := &adoptSession{repoPath: repo, report: &AdoptReport{}}
		err := reconcileCodeRabbit(t.Context(), s)
		if err == nil || !strings.Contains(err.Error(), ".github/workflows") || !strings.Contains(err.Error(), "exceeds 64 entries") {
			t.Fatalf("bound error = %v, want .github/workflows exceeds 64 entries", err)
		}
	})
	t.Run("cancelled context", func(t *testing.T) {
		repo := t.TempDir()
		mustWrite(t, filepath.Join(repo, ".github/workflows/README.md"), "workflows\n")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		s := &adoptSession{repoPath: repo, report: &AdoptReport{}}
		err := reconcileCodeRabbit(ctx, s)
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), ".github/workflows") {
			t.Fatalf("cancelled error = %v, want context.Canceled naming .github/workflows", err)
		}
	})
}

// TestCodeRabbitManagedEvidenceRefresh checks removal and restoration without taking user globals.
func TestCodeRabbitManagedEvidenceRefresh(t *testing.T) {
	without, err := mergeCodeRabbit(t.Context(), []byte(codeRabbitConfig), false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(without), "CI verification job") {
		t.Fatal("managed evidence retained without workflow step")
	}
	restored, err := mergeCodeRabbit(t.Context(), without, true)
	if err != nil {
		t.Fatal(err)
	}
	assertCodeRabbitCIEvidence(t, string(restored))
	// The removed-condition mutant always renders the with-step configuration.
	mutant := codeRabbitConfiguration(true)
	t.Logf("condition mutant: no-step evidence=%v; fixed evidence=%v", strings.Contains(mutant, "CI verification job"), strings.Contains(string(without), "CI verification job"))
	if !strings.Contains(mutant, "CI verification job") {
		t.Fatal("condition mutation lacks planted evidence")
	}
}

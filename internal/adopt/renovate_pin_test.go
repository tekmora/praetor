// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/clientjson"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

type pinManagerFixture struct {
	CustomType, DatasourceTemplate, PackageNameTemplate, CurrentValueTemplate, DepNameTemplate string
	MatchStrings, ManagerFilePatterns                                                          []string
}

// headPinManager is the manager as releases before 2026-12-22 wrote it, copied from an adopted repository.
const headPinManager = `{"currentValueTemplate":"HEAD","customType":"regex","datasourceTemplate":"git-refs","depNameTemplate":"praetor-workflow-engine-pin","description":"praetor workflow engine commit pin: track the engine default branch","managerFilePatterns":["/^\\.github/workflows/[^/]+\\.ya?ml$/"],"matchStrings":["(?m)^[\\t ]*(PRAETOR_COMMIT)[\\t ]*[:=][\\t ]*[\"']?(?<currentDigest>[0-9a-f]{40})[\"']?[\\t ]*(#[^\\r\\n]*)?\\r?$","(?m)^[\\t ]*(PRAETOR_REF)[\\t ]*[:=][\\t ]*[\"']?(?<currentDigest>[0-9a-fA-F]{7,40})[\"']?[\\t ]*(#[^\\r\\n]*)?\\r?$"],"packageNameTemplate":"https://github.com/cordanaLLM/praetor"}`

// TestRenovateWorkflowPinManager pins reconciliation and idempotency of the Renovate custom regex manager for workflow pins.
func TestRenovateWorkflowPinManager(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "renovate.json"), "{}\n")
	s := &adoptSession{repoPath: root, report: &AdoptReport{}}
	if err := reconcileRenovateIgnore(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	before := mustRead(t, filepath.Join(root, "renovate.json"))
	manager := onlyPinManager(t, before)
	if manager.CustomType != "regex" || manager.DatasourceTemplate != "git-refs" || manager.CurrentValueTemplate != "main" ||
		manager.PackageNameTemplate != currentPinAddress || manager.DepNameTemplate == "cordanaLLM/praetor" {
		t.Fatalf("manager cannot update the pin independently of engine suppression: %+v", manager)
	}
	if warnings := strings.Join(s.report.Warnings, "\n"); !strings.Contains(warnings, "renovate-engine-branch:") {
		t.Fatalf("the assumed branch is not named: %q", warnings)
	}
	assertRenovatePinPatterns(t, manager)
	if err := reconcileRenovateIgnore(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	if after := mustRead(t, filepath.Join(root, "renovate.json")); before != after {
		t.Fatal("manager rendering is not idempotent")
	}
}

// TestRenovatePinManagerFollowsRecordedBranch pins that adoption hands the branch it read to the manager it writes.
func TestRenovatePinManagerFollowsRecordedBranch(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "renovate.json"), "{}\n")
	engine := engineCheckout(t, "https://github.com/tekmora/praetor.git", "trunk")
	s := &adoptSession{repoPath: root, opts: AdoptOptions{LockSourceRoot: engine}, report: &AdoptReport{}}
	if err := reconcileRenovateIgnore(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	if manager := onlyPinManager(t, mustRead(t, filepath.Join(root, "renovate.json"))); manager.CurrentValueTemplate != "trunk" {
		t.Fatalf("the manager follows %q, the engine records trunk", manager.CurrentValueTemplate)
	}
	if warnings := strings.Join(s.report.Warnings, "\n"); strings.Contains(warnings, "renovate-engine-branch:") {
		t.Fatalf("a recorded branch is called assumed: %q", warnings)
	}
}

// onlyPinManager returns the one custom manager of a Renovate configuration.
func onlyPinManager(t *testing.T, data string) pinManagerFixture {
	t.Helper()
	var config struct {
		CustomManagers []pinManagerFixture `json:"customManagers"`
	}
	if err := json.Unmarshal([]byte(data), &config, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	if len(config.CustomManagers) != 1 {
		t.Fatalf("want one custom manager: %s", data)
	}
	return config.CustomManagers[0]
}

// assertRenovatePinPatterns verifies regex patterns capture exact commit SHAs and reject comments, branches, or invalid SHAs.
func assertRenovatePinPatterns(t *testing.T, manager pinManagerFixture) {
	t.Helper()
	for i, name := range []string{"PRAETOR_COMMIT", "PRAETOR_REF"} {
		pattern := regexp.MustCompile(manager.MatchStrings[i])
		pin := strings.Repeat("a", 40)
		line := "  " + name + ": '" + pin + "' # keep\r\n"
		matches := pattern.FindAllStringSubmatch("env:\r\n"+line+line, -1)
		if len(matches) != 2 || matches[0][pattern.SubexpIndex("currentDigest")] != pin {
			t.Fatalf("manager does not capture adjacent %s declarations", name)
		}
		if pattern.MatchString("# "+name+": "+pin) || pattern.MatchString(name+": main\n") {
			t.Fatal("manager matches comments or a branch")
		}
	}
	if regexp.MustCompile(manager.MatchStrings[0]).MatchString("PRAETOR_COMMIT: abcdef1\n") {
		t.Fatal("manager matches an invalid abbreviated PRAETOR_COMMIT")
	}
}

// TestRenovatePinManagerBoundaryAndRefusals pins manager array bounds and refusal of malformed customManagers configurations.
func TestRenovatePinManagerBoundaryAndRefusals(t *testing.T) {
	input := []byte(`{"customManagers":[` + strings.Repeat(`{},`, maxRenovateRules-2) + `{}]}`)
	merged, changed, err := mergeRenovatePinManager(input, "main")
	if err != nil || !changed {
		t.Fatalf("last manager slot rejected: changed=%v err=%v", changed, err)
	}
	if _, changed, err := mergeRenovatePinManager(merged, "main"); err != nil || changed {
		t.Fatalf("manager at bound not idempotent: changed=%v err=%v", changed, err)
	}
	for _, input := range []string{
		`{"customManagers":null}`, `{"customManagers":{}}`,
		`{"customManagers":[` + strings.Repeat(`{},`, maxRenovateRules-1) + `{}]}`,
		`{"customManagers":[{"description":"` + renovatePinDescription + `"},{"description":"` + renovatePinDescription + `"}]}`,
	} {
		if _, _, err := mergeRenovatePinManager([]byte(input), "main"); err == nil {
			t.Fatal("unsafe custom manager configuration accepted")
		}
	}
}

// TestRenovatePinManagerPreservesAdopterManager pins retention of adopter customManagers when adding the workflow pin manager.
func TestRenovatePinManagerPreservesAdopterManager(t *testing.T) {
	own := `{"customType":"regex","managerFilePatterns":["versions.txt"],"matchStrings":["version=(?<currentValue>.*)"],"depNameTemplate":"node","datasourceTemplate":"node-version"}`
	merged, _, err := mergeRenovatePinManager([]byte(`{"customManagers":[`+own+`]}`), "main")
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		CustomManagers []jsontext.Value `json:"customManagers"`
	}
	if err := json.Unmarshal(merged, &config); err != nil {
		t.Fatal(err)
	}
	if len(config.CustomManagers) != 2 || !clientjson.SameValue(config.CustomManagers[0], jsontext.Value(own)) {
		t.Fatal("adopter manager changed")
	}
}

// TestRenovatePinManagerReplacesHeadValue pins that adoption rewrites the manager earlier releases emitted, which named
// HEAD and never found an update, in place and once, and leaves the adopter's managers around it alone.
func TestRenovatePinManagerReplacesHeadValue(t *testing.T) {
	current, err := renderRenovatePinManager("main")
	if err != nil {
		t.Fatal(err)
	}
	const before, after = `{"customType":"regex","description":"before"}`, `{"customType":"regex","description":"after"}`
	merged, changed, err := mergeRenovatePinManager([]byte(`{"customManagers":[`+before+","+headPinManager+","+after+`]}`), "main")
	if err != nil || !changed {
		t.Fatalf("old manager kept: changed=%v err=%v", changed, err)
	}
	assertCustomManagers(t, merged, jsontext.Value(before), current, jsontext.Value(after))
	if _, changed, err := mergeRenovatePinManager(merged, "main"); err != nil || changed {
		t.Fatalf("second run is no no-op: changed=%v err=%v", changed, err)
	}
}

// assertCustomManagers fails unless the configuration holds exactly these managers in this order.
func assertCustomManagers(t *testing.T, data []byte, want ...jsontext.Value) {
	t.Helper()
	var config struct {
		CustomManagers []jsontext.Value `json:"customManagers"`
	}
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(config.CustomManagers, want, clientjson.SameValue) {
		t.Fatalf("custom managers differ: %s", data)
	}
}

// engineCheckout is a checkout whose origin is url and records head as the origin's default branch.
func engineCheckout(t *testing.T, url, head string) string {
	t.Helper()
	root := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, root, url)
	if head != "" {
		testsupport.RecordOriginHead(t, root, head)
	}
	return root
}

// TestRenovatePinBranch reads the branch from an engine checkout and names every case in which it assumes one.
func TestRenovatePinBranch(t *testing.T) {
	const engine, former = "https://github.com/tekmora/praetor.git", "git@github.com:cordanaLLM/praetor.git"
	for _, tc := range []struct{ name, root, branch, reason string }{
		{"engine", engineCheckout(t, engine, "trunk"), "trunk", ""},
		{"former name", engineCheckout(t, former, "release/next"), "release/next", ""},
		{"fork", engineCheckout(t, "https://github.com/acme/praetor.git", "trunk"), "main", "comes from github.com/acme/praetor"},
		{"other host", engineCheckout(t, "https://forge.example/tekmora/praetor.git", "trunk"), "main", "comes from forge.example/tekmora/praetor"},
		{"no record", engineCheckout(t, engine, ""), "main", "records no usable origin HEAD"},
		{"no origin", engineCheckout(t, "", ""), "main", "origin"},
		{"no checkout", "", "main", "no engine checkout is in use"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			branch, warning, err := renovatePinBranch(t.Context(), tc.root, []byte("{}"))
			if err != nil || branch != tc.branch {
				t.Fatalf("want %q, got %q, %v", tc.branch, branch, err)
			}
			if (warning == "") != (tc.reason == "") || !strings.Contains(warning, tc.reason) {
				t.Fatalf("want a warning naming %q, got %q", tc.reason, warning)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if branch, warning, err := renovatePinBranch(ctx, engineCheckout(t, engine, "trunk"), []byte("{}")); err == nil || branch != "" || warning != "" {
		t.Fatalf("a cancelled read passed as a missing branch: %q, %v, %q", branch, err, warning)
	}
}

// TestRenovatePinManagerKeepsItsBranch pins that a branch adoption cannot read changes no manager that is there, that one which names no
// branch gets the fallback, and that a branch which was read wins.
func TestRenovatePinManagerKeepsItsBranch(t *testing.T) {
	trunk, err := renderRenovatePinManager("trunk")
	if err != nil {
		t.Fatal(err)
	}
	next := engineCheckout(t, "https://github.com/tekmora/praetor.git", "next")
	for _, tc := range []struct{ name, manager, root, branch, warning string }{
		{"unread branch", string(trunk), "", "trunk", `keeps following branch "trunk"`},
		{"HEAD of earlier releases", headPinManager, "", "main", `follows branch "main"`},
		{"no branch name", strings.Replace(string(trunk), `"trunk"`, `"a..b"`, 1), "", "main", `follows branch "main"`},
		{"no value", strings.Replace(string(trunk), `"trunk"`, `7`, 1), "", "main", `follows branch "main"`},
		{"a branch that was read", string(trunk), next, "next", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &adoptSession{opts: AdoptOptions{LockSourceRoot: tc.root}, report: &AdoptReport{}}
			merged, changed, err := mergeEnginePin(t.Context(), s, []byte(`{"customManagers":[`+tc.manager+`]}`))
			if err != nil || changed != (tc.branch != "trunk") {
				t.Fatalf("changed=%v err=%v", changed, err)
			}
			if manager := onlyPinManager(t, string(merged)); manager.CurrentValueTemplate != tc.branch {
				t.Fatalf("the manager follows %q, want %q", manager.CurrentValueTemplate, tc.branch)
			}
			if warnings := strings.Join(s.report.Warnings, "\n"); (warnings == "") != (tc.warning == "") || !strings.Contains(warnings, tc.warning) {
				t.Fatalf("want a warning with %q, got %q", tc.warning, warnings)
			}
		})
	}
	s := &adoptSession{report: &AdoptReport{}}
	if _, _, err := mergeEnginePin(t.Context(), s, []byte(`{"customManagers":{}}`)); err == nil || len(s.report.Warnings) != 0 {
		t.Fatalf("a refused document must name its fault and no branch: %v, %v", err, s.report.Warnings)
	}
}

// TestRenovatePinManagerDuplicateNamesCollection pins refusal of duplicate managers and verifies error messages name customManagers.
func TestRenovatePinManagerDuplicateNamesCollection(t *testing.T) {
	input := `{"customManagers":[{"description":"` + renovatePinDescription + `"},{"description":"` + renovatePinDescription + `"}]}`
	out, changed, err := mergeRenovatePinManager([]byte(input), "main")
	if err == nil || !strings.Contains(err.Error(), "customManagers holds two entries") || strings.Contains(err.Error(), "packageRules") {
		t.Fatalf("duplicate manager diagnostic names wrong collection: %v", err)
	}
	if changed || out != nil {
		t.Fatal("duplicate managers produced a rewrite")
	}
}

// TestRenovatePinManagerDocumentSafety pins refusal of mixed line endings, non-objects, and duplicate members in Renovate JSON.
func TestRenovatePinManagerDocumentSafety(t *testing.T) {
	for _, tc := range []struct{ name, input, reason string }{
		{"mixed endings", "{\r\n\"extends\": []\n}\r\n", "its line endings are mixed"},
		{"not object", "[]", "pin manager requires an object"},
		{"duplicate members", `{"customManagers":[],"customManagers":[]}`, "pin manager requires an object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, changed, err := mergeRenovatePinManager([]byte(tc.input), "main")
			if err == nil || !strings.Contains(err.Error(), tc.reason) || changed || out != nil {
				t.Fatalf("unsafe document not refused without output: changed=%v out=%q err=%v", changed, out, err)
			}
		})
	}
}

// TestRenovatePinManagerPreservesCRLF pins preservation of CRLF line endings across pin manager reconciliation.
func TestRenovatePinManagerPreservesCRLF(t *testing.T) {
	input := []byte("{\r\n  \"customManagers\": []\r\n}\r\n")
	out, changed, err := mergeRenovatePinManager(input, "main")
	if err != nil || !changed || strings.Contains(strings.ReplaceAll(string(out), "\r\n", ""), "\n") {
		t.Fatalf("CRLF document not preserved: changed=%v out=%q err=%v", changed, out, err)
	}
	if next, changed, err := mergeRenovatePinManager(out, "main"); err != nil || changed || string(next) != string(out) {
		t.Fatalf("CRLF rerun changed bytes: changed=%v err=%v", changed, err)
	}
}

// TestRenovateEngineDocumentLineEndings pins preservation of LF and CRLF line endings in engine rule configuration.
func TestRenovateEngineDocumentLineEndings(t *testing.T) {
	for _, tc := range []struct{ name, input string }{
		{"LF", "{\n}\n"},
		{"CRLF", "{\r\n}\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, changed, err := mergeRenovateEngineRule(t.Context(), []byte(tc.input))
			if err != nil || !changed {
				t.Fatalf("engine document merge failed: changed=%v err=%v", changed, err)
			}
			if strings.Contains(tc.input, "\r\n") && strings.Contains(strings.ReplaceAll(string(out), "\r\n", ""), "\n") {
				t.Fatalf("engine merge lost CRLF: %q", out)
			}
			if _, changed, err := mergeRenovateEngineRule(t.Context(), out); err != nil || changed {
				t.Fatalf("engine rerun changed document: changed=%v err=%v", changed, err)
			}
		})
	}
}

// TestRenovateEngineRejectsMixedEndings pins refusal of documents with inconsistent mixed line endings.
func TestRenovateEngineRejectsMixedEndings(t *testing.T) {
	out, changed, err := mergeRenovateEngineRule(t.Context(), []byte("{\r\n}\n"))
	if err == nil || !strings.Contains(err.Error(), "its line endings are mixed") || changed || out != nil {
		t.Fatalf("mixed engine document not refused: changed=%v out=%q err=%v", changed, out, err)
	}
}

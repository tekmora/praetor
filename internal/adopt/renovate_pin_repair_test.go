// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/buildid"
)

// The addresses are written out on purpose: these tests pin what an adopter receives.
const (
	currentPinAddress = "https://github.com/tekmora/praetor"
	formerPinAddress  = "https://github.com/cordanaLLM/praetor"
)

// stalePinDocument is an adopter's configuration as its own formatter left it: tabs, one-line arrays, members of its own
// around the two entries adoption owns, and the pin manager earlier releases wrote.
const stalePinDocument = `{
	"$schema": "https://docs.renovatebot.com/renovate-schema.json",
	"extends": ["config:recommended", "helpers:pinGitHubActionDigests"],
	"packageRules": [
		{"matchPackageNames": ["undici"], "allowedVersions": "<8"},
		{
			"description": "praetor-managed engine: updates arrive in one coordinated adoption pull request",
			"matchPackageNames": [
				"github.com/cordanaLLM/praetor",
				"github.com/cordanaLLM/praetor/**",
				"github.com/cordanaLLM/praetor/cmd/standardsctl",
				"cordanaLLM/praetor",
				"cordanaLLM/praetor/**",
				"tekmora/praetor",
				"tekmora/praetor/**"
			],
			"minimumReleaseAge": "7 days",
			"enabled": false
		}
	],
	"customManagers": [
		{
			"currentValueTemplate": "HEAD",
			"customType": "regex",
			"datasourceTemplate": "git-refs",
			"depNameTemplate": "praetor-workflow-engine-pin",
			"description": "praetor workflow engine commit pin: track the engine default branch",
			"managerFilePatterns": ["/^\\.github/workflows/[^/]+\\.ya?ml$/"],
			"matchStrings": [
				"(?m)^[\\t ]*(PRAETOR_COMMIT)[\\t ]*[:=][\\t ]*[\"']?(?<currentDigest>[0-9a-f]{40})[\"']?[\\t ]*(#[^\\r\\n]*)?\\r?$",
				"(?m)^[\\t ]*(PRAETOR_REF)[\\t ]*[:=][\\t ]*[\"']?(?<currentDigest>[0-9a-fA-F]{7,40})[\"']?[\\t ]*(#[^\\r\\n]*)?\\r?$"
			],
			"packageNameTemplate": "https://github.com/cordanaLLM/praetor"
		},
		{"customType": "regex", "description": "adopter's own \u003cmanager\u003e", "managerFilePatterns": ["versions.txt"]}
	]
}
`

// repairedPinDocument is stalePinDocument with the two values of the pin manager moved and nothing else.
func repairedPinDocument(document string) string {
	return strings.NewReplacer(`"currentValueTemplate": "HEAD"`, `"currentValueTemplate": "main"`,
		`"packageNameTemplate": "`+formerPinAddress+`"`, `"packageNameTemplate": "`+currentPinAddress+`"`).Replace(document)
}

// TestRenovatePinRepairKeepsAdopterFormat pins that adoption moves the planted former address and HEAD value and keeps
// every other byte: indentation, one-line arrays, escapes, member order, line ends and the final newline.
func TestRenovatePinRepairKeepsAdopterFormat(t *testing.T) {
	spaces := strings.ReplaceAll(stalePinDocument, "\t\t", "        ")
	for _, tc := range []struct{ name, document string }{
		{"tabs", stalePinDocument},
		{"carriage returns", strings.ReplaceAll(stalePinDocument, "\n", "\r\n")},
		{"no final newline", strings.TrimSuffix(stalePinDocument, "\n")},
		{"mixed indentation", spaces},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "renovate.json")
			mustWrite(t, path, tc.document)
			// A DevContainer of the adopter's own, so adoption declares no managed file here.
			mustWrite(t, filepath.Join(root, ".devcontainer", "devcontainer.json"), "{}\n")
			s := &adoptSession{repoPath: root, report: &AdoptReport{}}
			if err := reconcileRenovateIgnore(t.Context(), s); err != nil {
				t.Fatal(err)
			}
			if got, want := mustRead(t, path), repairedPinDocument(tc.document); got != want {
				t.Fatalf("adoption changed more or less than its own values:\n--- got\n%s\n--- want\n%s", got, want)
			}
		})
	}
}

// TestRenovatePinAuditRefusesDifferingRule pins that a planted former address or HEAD value fails the audit, which names
// the file, the value found, the value wanted and the repair.
func TestRenovatePinAuditRefusesDifferingRule(t *testing.T) {
	healthy := repairedPinDocument(stalePinDocument)
	former := strings.Replace(healthy, currentPinAddress+`"`, formerPinAddress+`"`, 1)
	head := strings.Replace(healthy, `"currentValueTemplate": "main"`, `"currentValueTemplate": "HEAD"`, 1)
	for _, tc := range []struct {
		name, file, document string
		parts                []string
	}{
		{"former address", "renovate.json", former, []string{formerPinAddress, currentPinAddress, "praetorctl adopt"}},
		{"HEAD value", "renovate.json", head, []string{`"HEAD"`, `"main"`, "praetorctl adopt"}},
		{"file adoption never rewrites", "renovate.jsonc", stalePinDocument,
			[]string{formerPinAddress, currentPinAddress, `"HEAD"`, `"main"`, "by hand"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWrite(t, filepath.Join(root, tc.file), tc.document)
			line, err := AuditRenovateEngineBumps(t.Context(), root, buildid.Identity{})
			if err == nil {
				t.Fatalf("a differing pin rule passed: %s", line)
			}
			for _, part := range append(tc.parts, tc.file, "[FAIL]") {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("failure lacks %q: %v", part, err)
				}
			}
		})
	}
}

// runningEngine is an auditing engine built from a commit of its own.
var runningEngine = buildid.Identity{Revision: "aaaaaaaaaaaa"}

// TestRenovatePinAuditPinnedElsewhere pins that a differing rule warns only in a repository whose pins all name another
// build than the auditing one; a repository that pins it, or nothing, or an engine that names no build, fails.
func TestRenovatePinAuditPinnedElsewhere(t *testing.T) {
	other, own := strings.Repeat("b", 40), strings.Repeat("a", 40)
	const workflow, lock = ".github/workflows/ci.yml", ".standards.lock"
	env := func(pin string) string { return "env:\n  PRAETOR_REF: " + pin + " # engine\n" }
	uses := func(pin string) string {
		return "jobs:\n  a:\n    steps:\n      - uses: cordanaLLM/praetor/.github/actions/praetor-adopt@" + pin + "\n"
	}
	tools := func(version string) string {
		return "module tools\n\ngo 1.27\n\ntool github.com/cordanaLLM/praetor/cmd/standardsctl\n\n" +
			"require github.com/cordanaLLM/praetor " + version + "\n"
	}
	locked := func(version string) string {
		return "version: 1\npinned_version: " + version + "\ndigest: sha256:" + strings.Repeat("0", 64) + "\n"
	}
	for _, tc := range []struct {
		name    string
		files   map[string]string
		running buildid.Identity
		warn    bool
	}{
		{"another commit", map[string]string{workflow: env(other)}, runningEngine, true},
		{"this commit", map[string]string{workflow: env(own)}, runningEngine, false},
		{"this commit, short and upper case", map[string]string{workflow: env("AAAAAAA")}, runningEngine, false},
		{"another release tag", map[string]string{workflow: env("v1.2.3")}, buildid.Identity{Release: "v1.3.0"}, true},
		{"this release tag", map[string]string{workflow: env("v1.3.0")}, buildid.Identity{Release: "v1.3.0"}, false},
		{"this release tag, as its binary names it", map[string]string{workflow: env("v1.3.0")}, buildid.Identify("1.3.0", nil), false},
		{"another action ref", map[string]string{workflow: uses(other)}, runningEngine, true},
		{"this action ref", map[string]string{workflow: uses(own)}, runningEngine, false},
		{"a declaration wins over a uses ref", map[string]string{workflow: env(other) + uses(own)}, runningEngine, true},
		{"another tools module", map[string]string{toolsModuleFile: tools("v1.0.1-0.20261201000000-bbbbbbbbbbbb")}, runningEngine, true},
		{"one of two pins is this one", map[string]string{workflow: env(other),
			toolsModuleFile: tools("v1.0.1-0.20261201000000-aaaaaaaaaaaa")}, runningEngine, false},
		{"another locked build", map[string]string{lock: locked("v0.0.0+bbbbbbbbbbbb")}, runningEngine, true},
		{"the workflow wins over the lock", map[string]string{workflow: env(other), lock: locked("v0.0.0+aaaaaaaaaaaa")}, runningEngine, true},
		{"a catalog lock names no build", map[string]string{lock: locked("v0.0.0+catalog.8d69aa79bff0")}, runningEngine, false},
		{"a branch is no pin", map[string]string{workflow: uses("main")}, runningEngine, false},
		{"no pin", map[string]string{}, runningEngine, false},
		{"the engine names no build", map[string]string{workflow: env(other)}, buildid.Identity{Unknown: "no VCS stamp"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) { checkPinnedElsewhere(t, tc.files, tc.running, tc.warn) })
	}
}

// checkPinnedElsewhere audits a stale pin manager beside files under running and wants a warning or a failure.
func checkPinnedElsewhere(t *testing.T, files map[string]string, running buildid.Identity, warn bool) {
	t.Helper()
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "renovate.json"), stalePinDocument)
	for rel, content := range files {
		mustWrite(t, filepath.Join(root, filepath.FromSlash(rel)), content)
	}
	line, err := AuditRenovateEngineBumps(t.Context(), root, running)
	if warn != (err == nil) || warn != strings.HasPrefix(line, "[WARN] ") {
		t.Fatalf("line=%q err=%v, want warning %t", line, err, warn)
	}
	if warn && (!strings.Contains(line, currentPinAddress) || !strings.Contains(line, "nothing here changed") ||
		!strings.Contains(line, foundPin+removeThenAdopt)) {
		t.Errorf("warning lacks the wanted value, its reason or the repair: %s", line)
	}
}

// TestRenovatePinAuditCountsWhatTheLauncherReads: a pin that cannot be compared with the running engine, or one the hook
// launcher ignores, is no proof that the repository runs another build.
func TestRenovatePinAuditCountsWhatTheLauncherReads(t *testing.T) {
	const workflow = ".github/workflows/ci.yml"
	other := strings.Repeat("b", 40)
	env := func(pin string) string { return "env:\n  PRAETOR_REF: " + pin + " # engine\n" }
	commit := func(pin string) string { return "env:\n  PRAETOR_COMMIT: " + pin + "\n" }
	uses := func(pin string) string {
		return "jobs:\n  a:\n    steps:\n      - uses: cordanaLLM/praetor/.github/actions/praetor-adopt@" + pin + "\n"
	}
	tools := func(version string) string {
		return "module tools\n\ngo 1.27\n\ntool github.com/cordanaLLM/praetor/cmd/standardsctl\n\n" +
			"require github.com/cordanaLLM/praetor " + version + "\n"
	}
	for _, tc := range []struct {
		name    string
		files   map[string]string
		running buildid.Identity
		warn    bool
	}{
		{"a commit pin and a released engine", map[string]string{workflow: env(other)}, buildid.Identity{Release: "v1.3.0"}, false},
		{"a tag pin and an engine built from a commit", map[string]string{workflow: env("v1.3.0")}, runningEngine, false},
		{"one pin differs and one cannot be compared", map[string]string{workflow: env(other), toolsModuleFile: tools("v1.0.0")}, runningEngine, false},
		{"a short PRAETOR_COMMIT, which the launcher ignores", map[string]string{workflow: commit(other[:7])}, runningEngine, false},
		{"a tag in PRAETOR_COMMIT, which the launcher ignores", map[string]string{workflow: commit("v0.0.9")}, buildid.Identity{Release: "v1.3.0"}, false},
		{"an upper case PRAETOR_COMMIT, which the launcher ignores", map[string]string{workflow: commit(strings.ToUpper(other))}, runningEngine, false},
		{"a full PRAETOR_COMMIT", map[string]string{workflow: commit(strings.Replace(other, "b", "c", 1))}, runningEngine, true},
		{"an ignored PRAETOR_COMMIT leaves the uses ref", map[string]string{workflow: commit(other[:7]) + uses(other)}, runningEngine, true},
	} {
		t.Run(tc.name, func(t *testing.T) { checkPinnedElsewhere(t, tc.files, tc.running, tc.warn) })
	}
}

// TestRenovatePinAuditDeclinedStep: adoption skips a declined step, so the audit gives the values to set by hand.
func TestRenovatePinAuditDeclinedStep(t *testing.T) {
	for step, wants := range map[string]string{"renovate-ignore": "by hand", "labels": "run praetorctl adopt", "renovate-ignore, bogus": "bogus"} {
		root := t.TempDir()
		mustWrite(t, filepath.Join(root, "renovate.json"), stalePinDocument)
		mustWrite(t, filepath.Join(root, ".standards.yaml"),
			"version: 1\nrepository:\n  owner: acme\n  name: widget\nadoption:\n  decline: ["+step+"]\n")
		_, err := AuditRenovateEngineBumps(t.Context(), root, runningEngine)
		if err == nil || !strings.Contains(err.Error(), wants) || !strings.Contains(step, wants) && !strings.Contains(err.Error(), currentPinAddress) {
			t.Errorf("%s declined: %v, want %q", step, err, wants)
		}
	}
}

// TestRenovatePinAuditRemovesDoubledEntries: with the managed-files entry doubled adoption touches nothing, so the repair
// takes the doubled entries out before it sends anyone there, and then passes.
func TestRenovatePinAuditRemovesDoubledEntries(t *testing.T) {
	entry := `{"description": "` + renovateRuleDescription + `", "matchFileNames": ["a"], "enabled": false},`
	root := t.TempDir()
	path := filepath.Join(root, "renovate.json")
	mustWrite(t, path, strings.Replace(stalePinDocument, `"packageRules": [`, `"packageRules": [`+entry+entry, 1))
	_, err := AuditRenovateEngineBumps(t.Context(), root, runningEngine)
	if err == nil {
		t.Fatal("a differing pin rule passed")
	}
	named := namedIn(err.Error(), "; found in renovate.json: ")
	if !slices.Equal(named["packageRules"], []string{renovateRuleDescription}) ||
		!slices.Equal(named["customManagers"], []string{renovatePinDescription}) || !strings.Contains(err.Error(), removeThenAdopt) {
		t.Fatalf("%v", err)
	}
	mustWrite(t, path, string(edit(t, []byte(mustRead(t, path)), named, "")))
	if err := reconcileRenovateIgnore(t.Context(), &adoptSession{repoPath: root, report: &AdoptReport{}}); err != nil {
		t.Fatal(err)
	}
	if line, err := AuditRenovateEngineBumps(t.Context(), root, runningEngine); err != nil {
		t.Errorf("%s %v", line, err)
	}
}

// TestRenovatePinAuditJudgesOnlyItsRule covers what the audit passes, the members it names, the hand repair of a file
// adoption never rewrites, and the refusal of a doubled entry.
func TestRenovatePinAuditJudgesOnlyItsRule(t *testing.T) {
	healthy := repairedPinDocument(stalePinDocument)
	description := `"description": "praetor workflow engine commit pin: track the engine default branch",`
	for _, tc := range []struct {
		name, file, document string
		fail                 bool
		parts                []string
	}{
		{"repaired", "renovate.json", healthy, false, []string{"[PASS]"}},
		{"a branch the entry already follows", "renovate.json", strings.Replace(healthy, `"main"`, `"trunk"`, 1), false, []string{"[PASS]"}},
		{"no manager", "renovate.json", healthy[:strings.Index(healthy, `,
	"customManagers"`)] + "\n}\n", false, []string{"[PASS]"}},
		{"package.json", "package.json", `{"renovate":` + stalePinDocument + `}`, true,
			[]string{"praetorctl adopt does not write package.json"}},
		{"missing and added members", "renovate.jsonc", strings.Replace(healthy, `"depNameTemplate"`, `"depName"`, 1), true,
			[]string{"depNameTemplate is missing", "depName is not written by the engine", "praetorctl adopt does not write renovate.jsonc"}},
		{"only another member in a file adoption leaves alone", "renovate.jsonc", strings.Replace(healthy, "{40}", "{39}", 1), true,
			[]string{"praetorctl adopt does not write renovate.jsonc"}},
		{"another list", "renovate.json", strings.Replace(healthy, `"versions.txt"`, `"v"`, 1), false, []string{"[PASS]"}},
		{"changed pattern", "renovate.json", strings.Replace(healthy, "{40}", "{39}", 1), true, []string{"matchStrings differs"}},
		{"doubled entry", "renovate.json", strings.Replace(healthy, `{"customType": "regex", "description": "adopter's own \u003cmanager\u003e",`,
			`{`+description, 1), true, []string{"two entries"}},
		{"managers are no list", "renovate.json", healthy[:strings.Index(healthy, `,
	"customManagers"`)] + `, "customManagers": {}}`, true, []string{"customManagers must be an array"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			mustWrite(t, filepath.Join(root, tc.file), tc.document)
			line, err := AuditRenovateEngineBumps(t.Context(), root, runningEngine)
			if tc.fail != (err != nil) {
				t.Fatalf("line=%q err=%v, want failure %t", line, err, tc.fail)
			}
			if err != nil {
				line = err.Error()
			}
			for _, part := range tc.parts {
				if !strings.Contains(line, part) {
					t.Errorf("verdict lacks %q: %s", part, line)
				}
			}
		})
	}
}

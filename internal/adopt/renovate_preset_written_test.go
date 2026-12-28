// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
)

// TestSharedPresetEarlierFilesEntryBeyondThePreset pins a managed-files entry an earlier release wrote with a path the
// preset does not turn off: the audit does not call it a copy, and adoption, which would drop the path without the preset
// too, names it.
func TestSharedPresetEarlierFilesEntryBeyondThePreset(t *testing.T) {
	ctx, _ := servePreset(t, http.StatusOK, mainPreset(t))
	wider := edited(t, writtenFilesEntry, `".devcontainer/Dockerfile.praetor"`,
		`".devcontainer/Dockerfile.praetor", "tools/markdownlint/package.json"`)
	document := presetAdopter([]string{wider, writtenEngineEntry}, []string{writtenPinEntry})
	line, err := AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", presetAdopter(nil, nil), document), runningEngine)
	checkVerdict(t, line, err, "[FAIL]", []string{engineEntryName, pinEntryName})
	if err == nil || strings.Contains(err.Error(), filesEntryName) {
		t.Errorf("the entry that protects a path counts as a copy: %v", err)
	}
	got, report := reconcilePreset(ctx, t, presetRepository(t), document)
	if details := lastDetails(report); len(ownedEntries(t, got)) != 0 || !strings.Contains(details, "tools/markdownlint/package.json") {
		t.Errorf("details %s:\n%s", details, got)
	}
}

// earlierEntry is one text an earlier release wrote for an entry, with the changed form of it that no release wrote. The
// texts are stated here as the releases wrote them, not by the code that recognises them.
type earlierEntry struct {
	name, entry     string
	written, edited string
}

// historicalEngineEntries reconstructs the two age-free selectors as earlier releases wrote them.
func historicalEngineEntries(t *testing.T) (previous, former string) {
	t.Helper()
	previous = edited(t, writtenEngineEntry, `"minimumReleaseAge": "7 days",
      `, "")
	former = edited(t, previous, `"cordanaLLM/praetor/**",
        "tekmora/praetor",
        "tekmora/praetor/**"`, `"cordanaLLM/praetor/**"`)
	return previous, former
}

// earlierEntries pairs each historical generated entry with an adopter edit that must survive.
func earlierEntries(t *testing.T) []earlierEntry {
	t.Helper()
	former := edited(t, writtenPinEntry, currentPinAddress, formerPinAddress)
	head := edited(t, former, `"currentValueTemplate": "main"`, `"currentValueTemplate": "HEAD"`)
	previous, engine := historicalEngineEntries(t)
	fewer := edited(t, writtenFilesEntry, `".devcontainer/devcontainer.json",
        `, "")
	retired := edited(t, writtenFilesEntry, `".devcontainer/Dockerfile.praetor"`,
		`".devcontainer/Dockerfile.praetor", "tools/figures/dist/loader.js", "tools/figures/player/player.js"`)
	return []earlierEntry{
		{"pin following HEAD at the former address", pinEntryName, head, edited(t, head, `ya?ml$/"`, `ya?ml$/", "/^x$/"`)},
		{"pin at the former address", pinEntryName, former, edited(t, former, `"git-refs"`, `"github-tags"`)},
		{"engine entry before the age guard", engineEntryName, previous,
			edited(t, previous, `"tekmora/praetor/**"`, `"tekmora/praetor/**", "acme/own-tool"`)},
		{"engine entry with the former names alone", engineEntryName, engine,
			edited(t, engine, `"cordanaLLM/praetor/**"`, `"cordanaLLM/praetor/**", "acme/own-tool"`)},
		{"files entry with fewer paths", filesEntryName, fewer, edited(t, fewer, ".devcontainer/Dockerfile.praetor", "tools/own/package.json")},
		{"files entry with retired paths", filesEntryName, retired, edited(t, retired, "tools/figures/dist/loader.js", "tools/figures/own.js")},
	}
}

// holdingEntry is a configuration that extends the shared preset and holds entry in the place of name, beside own entries.
func holdingEntry(name, entry string) string {
	if name == pinEntryName {
		return presetAdopter([]string{ownRule}, []string{entry, ownManager})
	}
	return presetAdopter([]string{ownRule, entry}, []string{ownManager})
}

// TestSharedPresetEarlierTexts pins that an entry an earlier release wrote goes where the preset counts and is rewritten
// where it does not, that one changed since stays and is named, and that the audit passes after one adoption.
func TestSharedPresetEarlierTexts(t *testing.T) {
	for _, tc := range earlierEntries(t) {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := servePreset(t, http.StatusOK, presetFixture(t))
			document := holdingEntry(tc.entry, tc.written)
			got, report := reconcilePreset(ctx, t, presetRepository(t), document)
			if len(ownedEntries(t, got)) != 0 || !strings.Contains(lastDetails(report), tc.entry) || len(presetWarnings(report)) != 0 {
				t.Errorf("warnings %q, details %s:\n%s", report.Warnings, lastDetails(report), got)
			}
			line, err := AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", got, got), runningEngine)
			checkVerdict(t, line, err, "[PASS]", nil)

			changed := holdingEntry(tc.entry, tc.edited)
			got, report = reconcilePreset(ctx, t, presetRepository(t), changed)
			if ownedEntries(t, got)[tc.entry] != ownedEntries(t, changed)[tc.entry] ||
				!strings.Contains(strings.Join(presetWarnings(report), " "), tc.entry) {
				t.Errorf("a changed entry is not kept and named: %q\n%s", report.Warnings, got)
			}
		})
	}
}

// TestSharedPresetEarlierTextsRefreshed pins that where the preset does not stand in, or cannot be read, an earlier
// release's text is rewritten as without the preset.
func TestSharedPresetEarlierTextsRefreshed(t *testing.T) {
	texts := earlierEntries(t)
	for _, entry := range texts {
		if entry.entry == engineEntryName {
			t.Run(entry.name, func(t *testing.T) {
				checkPresetRefresh(t, presetAdopter([]string{entry.written}, []string{texts[0].written}))
			})
		}
	}
}

// checkPresetRefresh checks both absent entries and an unavailable preset.
func checkPresetRefresh(t *testing.T, document string) {
	t.Helper()
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"preset without the entries", `{"packageRules":[]}`, http.StatusOK},
		{"preset refused", "rate limit", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := reconcilePreset(answering(t, tc.status, tc.body), t, presetRepository(t), document)
			found := ownedEntries(t, got)
			want := ownedEntries(t, presetAdopter([]string{writtenEngineEntry}, []string{writtenPinEntry}))
			if found[engineEntryName] != want[engineEntryName] || found[pinEntryName] != want[pinEntryName] {
				t.Errorf("not refreshed:\n%s", got)
			}
		})
	}
}

// answering returns a context whose forge answers the read of the shared preset with status and body.
func answering(t *testing.T, status int, body string) context.Context {
	t.Helper()
	ctx, _ := servePreset(t, status, body)
	return ctx
}

// TestSharedPresetHistoricalDocument pins the configuration an adopter's formatter left of an earlier release: the preset
// counts, both entries adoption wrote go, and the adopter's own stay as written.
func TestSharedPresetHistoricalDocument(t *testing.T) {
	document := edited(t, stalePinDocument, `"config:recommended", `, `"config:recommended", "github>plurano/horistes", `)
	ctx, _ := servePreset(t, http.StatusOK, presetFixture(t))
	got, report := reconcilePreset(ctx, t, presetRepository(t), document)
	if len(ownedEntries(t, got)) != 0 || !strings.Contains(got, `{"matchPackageNames": ["undici"], "allowedVersions": "<8"}`) ||
		!strings.Contains(got, "versions.txt") || len(presetWarnings(report)) != 0 {
		t.Errorf("warnings %q:\n%s", report.Warnings, got)
	}
}

// memberValues is a value of each member of the plain form that came with the second list, and values outside it.
type memberValues struct {
	member, inside string
	outside        []string
}

func otherMembers() []memberValues {
	rows := []memberValues{
		{"milestone", `3`, []string{`"3"`}}, {"draftPR", `true`, []string{`"true"`}}, {"prHeader", `"x"`, []string{`["x"]`}},
		{"prBodyNotes", `["x"]`, []string{`"x"`}}, {"prCreation", `"immediate"`, []string{`true`}},
		{"commitBody", `"[skip ci]"`, []string{`{}`}}, {"commitMessagePrefix", `"chore(deps):"`, []string{`1`}},
		{"branchPrefix", `"renovate/"`, []string{`null`}}, {"platformCommit", `"enabled"`, []string{`true`}},
		{"platformAutomerge", `true`, []string{`"yes"`}}, {"gitIgnoredAuthors", `["a@b.c"]`, []string{`"a@b.c"`}},
		{"updateNotScheduled", `false`, []string{`"no"`}}, {"branchConcurrentLimit", `10`, []string{`"10"`}},
		{"commitHourlyLimit", `2`, []string{`false`}}, {"minimumReleaseAgeBehaviour", `"timestamp-required"`, []string{`{}`}},
		{"minimumReleaseAgePackageManagerSync", `true`, []string{`"true"`}}, {"internalChecksFilter", `"strict"`, []string{`1`}},
		{"rangeStrategy", `"pin"`, []string{`["pin"]`}}, {"postUpdateOptions", `["gomodTidy"]`, []string{`"gomodTidy"`}},
		{"constraints", `{"node": "26.15.0"}`, []string{`{"node": 26}`, `["node"]`}},
		{"lockFileMaintenance", `{"enabled": true, "schedule": ["x"]}`, []string{`{"enabled": true, "packageRules": []}`, `true`}},
		{"configMigration", `true`, []string{`"true"`}},
		{"forkProcessing", `"enabled"`, []string{`"disabled"`, `true`}},
		{"enabledManagers", `["github-actions", "pip-compile", "custom.regex"]`,
			[]string{`["github-actions", "pip-compile"]`, `["custom.regex"]`, `[]`, `"custom.regex"`}},
		{"osvVulnerabilityAlerts", `true`, []string{`"true"`}},
		{"vulnerabilityAlerts", `{"groupName": null, "packageRules": [{"matchPackageNames": ["x"], "allowedVersions": "<5"}]}`,
			[]string{`{"packageRules": [{"matchPackageNames": ["x"], "enabled": true}]}`, `{"force": {}}`, `[]`}},
		{"dependencyDashboard", `{"enabled": true, "title": "x", "osvVulnerabilitySummary": "all"}`, []string{`{"enabled": "yes"}`, `"x"`}},
		{"customDatasources", `{"x": {"defaultRegistryUrlTemplate": "https://example.org/", "format": "html"}}`,
			[]string{`{"x": {"enabled": false}}`, `{"x": "y"}`}},
		{"registryAliases", `{"a.example": "b.example"}`, []string{`{"a.example": 1}`}},
		{"hostRules", `[{"matchHost": "x", "timeout": 1, "abortOnError": false}]`, []string{`[{"matchHost": "github.com", "enabled": false}]`, `{}`}},
		{"logLevelRemap", `[{"matchMessage": "x", "newLogLevel": "warn"}]`, []string{`[{"matchMessage": "x", "level": "warn"}]`, `["x"]`}},
	}
	for _, manager := range []string{"ansible", "argocd", "devcontainer", "dockerfile", "git-submodules", "github-actions", "gomod",
		"helm-values", "kubernetes", "pep723", "pip-compile", "pip_requirements", "pip_setup", "pre-commit", "terraform"} {
		rows = append(rows, memberValues{manager, `{"enabled": false, "managerFilePatterns": ["/x/"], "description": "y"}`,
			[]string{`{"packageRules": [{"enabled": true}]}`, `{"extends": ["github>acme/x"]}`, `true`}})
	}
	return rows
}

// TestSharedPresetMembers pins each member of the second list in both directions: with a value of its shape the preset
// counts, with any other it does not and the line names the member.
func TestSharedPresetMembers(t *testing.T) {
	first := []string{"$schema", "description", "extends", "packageRules", "customManagers", "assignees", "reviewers", "labels",
		"timezone", "schedule", "prConcurrentLimit", "prHourlyLimit", "dependencyDashboard", "automerge", "rebaseWhen",
		"semanticCommits", "minimumReleaseAge"}
	stated := slices.Clone(first)
	together := copies()
	for _, row := range otherMembers() {
		if !slices.Contains(first, row.member) {
			stated = append(stated, row.member)
			together = strings.Replace(together, "{\n", "{\n  \""+row.member+"\": "+row.inside+",\n", 1)
		}
		document := func(value string) []byte {
			return []byte(strings.Replace(copies(), "{\n", "{\n  \""+row.member+"\": "+value+",\n", 1))
		}
		if reason := outsidePlainForm(t.Context(), document(row.inside)); reason != "" {
			t.Errorf("%s: %s: %s", row.member, row.inside, reason)
		}
		for _, value := range row.outside {
			if reason := outsidePlainForm(t.Context(), document(value)); reason != "its member "+row.member+" is outside the plain form" {
				t.Errorf("%s: %s: reason %q", row.member, value, reason)
			}
		}
	}
	if want := slices.Sorted(maps.Keys(plainMembers)); !slices.Equal(slices.Sorted(slices.Values(stated)), want) {
		t.Errorf("members without a case: %q beside %q", stated, want)
	}
	ctx, _ := servePreset(t, http.StatusOK, presetFixture(t))
	got, report := reconcilePreset(ctx, t, presetRepository(t), together)
	assertEntries(t, got, nil)
	if len(presetWarnings(report)) != 0 {
		t.Errorf("warnings %q", report.Warnings)
	}
}

// repairCase is a failing entry held beside preset, read, refused or not asked for: named is what the gate says to
// remove, and repair the sentence it gives: with the entries gone, adoption writes something or has nothing to write.
type repairCase struct {
	name, preset, document string
	status                 int
	parts                  []string
	named, repair          string
}

func repairCases(t *testing.T) []repairCase {
	t.Helper()
	const offline = 0
	pattern := edited(t, writtenPinEntry, `ya?ml$/"`, `ya?ml$/", "/^x$/"`)
	head := earlierEntries(t)[0].written
	short := edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)
	labelled := edited(t, short, `"enabled": false`, `"enabled": false, "labels": ["x"]`)
	entries := []string{writtenFilesEntry, writtenEngineEntry}
	pins := presetAdopter(entries, []string{pattern})
	const pin = `customManagers entry "praetor workflow engine commit pin: track the engine default branch"`
	noManager := edited(t, presetFixture(t), "track the engine default branch", "follow")
	earlier := presetAdopter(entries, []string{head})
	return []repairCase{
		{"edited pin, preset read", presetFixture(t), pins, http.StatusOK, []string{pin}, pin, removeAlone},
		{"edited pin, offline", "", pins, offline, []string{pin}, pin, removeThenAdopt},
		{"edited pin, preset refused", "", pins, http.StatusForbidden, []string{pin}, pin, removeThenAdopt},
		{"edited pin, preset without pins", noManager, pins, http.StatusOK, nil, pin, removeThenAdopt},
		{"earlier pin, offline", "", earlier, offline, nil, pin, removeThenAdopt},
		{"earlier pin, preset read", presetFixture(t), earlier, http.StatusOK, nil, pin, removeAlone},
		{"edited engine entry that rules the preset out", presetFixture(t), presetAdopter([]string{labelled}, nil), http.StatusOK,
			nil, foundEngine, removeAlone},
		{"edited engine entry, preset refused", "", presetAdopter([]string{short}, nil), http.StatusForbidden, nil, foundEngine, removeThenAdopt},
	}
}

// TestSharedPresetKeptRepair pins that an audit names the failing entry in its repair, whether adoption would keep that
// entry or rewrite it, and says to run adoption only where it would write something.
func TestSharedPresetKeptRepair(t *testing.T) {
	for _, tc := range repairCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			ctx := forge.WithOfflineWorkflowAudit(t.Context(), "--offline")
			if tc.status != 0 {
				ctx = answering(t, tc.status, tc.preset)
			}
			root := presetRepository(t)
			mustWrite(t, filepath.Join(root, "renovate.json"), tc.document)
			line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
			checkVerdict(t, line, err, "[FAIL]", append(slices.Clone(tc.parts), tc.repair))
			if named := namedIn(err.Error(), "; found in renovate.json: "); len(named) == 0 || !strings.Contains(err.Error(), tc.named) {
				t.Errorf("the failing entry is not named: %v", err)
			}
		})
	}
}

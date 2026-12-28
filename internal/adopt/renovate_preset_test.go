// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"encoding/json/jsontext"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/managedasset"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// presetFixture is a shared preset that has the effect of all three entries: the entries of the preset on its main
// branch and plain rules for every other file the engine writes.
func presetFixture(t *testing.T) string {
	t.Helper()
	return mustRead(t, filepath.Join("testdata", "shared-preset", "default.json"))
}

// mainPreset is the three entries as plurano/horistes holds them at 643a32b: the pins, the engine packages and, of the
// managed files, the DevContainer alone.
func mainPreset(t *testing.T) string {
	t.Helper()
	return mustRead(t, filepath.Join("testdata", "shared-preset", "main.json"))
}

// plannedPreset is default.json of plurano/horistes as planned and not published there: the file at 643a32b with its
// rule for the managed files replaced by two that leave repositories out by matchRepositories, and its description to
// match.
func plannedPreset(t *testing.T) string {
	t.Helper()
	return mustRead(t, filepath.Join("testdata", "shared-preset", "planned.json"))
}

// edited returns text with every old replaced, and fails where there is none.
func edited(t *testing.T, text, old, replacement string) string {
	t.Helper()
	if !strings.Contains(text, old) {
		t.Fatalf("no %q in\n%s", old, text)
	}
	return strings.ReplaceAll(text, old, replacement)
}

// standInPreset returns the address of a forge that answers the one read of the shared preset with status and body, and
// the number of reads.
func standInPreset(t *testing.T, status int, body string) (string, *atomic.Int32) {
	t.Helper()
	reads := new(atomic.Int32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if got := r.URL.RequestURI(); got != "/repos/plurano/horistes/contents/default.json" {
			t.Errorf("asked for %q", got)
		}
		w.WriteHeader(status)
		if _, err := w.Write([]byte(body)); err != nil {
			t.Errorf("reply: %v", err)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL, reads
}

// servePreset returns a context whose forge, with a login and without one, is standInPreset.
func servePreset(t *testing.T, status int, body string) (context.Context, *atomic.Int32) {
	t.Helper()
	address, reads := standInPreset(t, status, body)
	open := func(context.Context) (*forge.GitHubDriver, string) {
		return forge.NewGitHubDriver("fixture", address), ""
	}
	return forge.WithPublicEndpoint(forge.WithWorkflowAudit(t.Context(), open), address), reads
}

// The entries adoption writes into a repository without managed files of a family, as its own writer lays them out.
const (
	writtenFilesEntry = `    {
      "description": "praetor-managed files: praetorctl adopt ships their updates and praetorctl audit locks them byte for byte",
      "matchFileNames": [
        ".devcontainer/devcontainer.json",
        ".devcontainer/Dockerfile.praetor"
      ],
      "enabled": false
    }`
	writtenEngineEntry = `    {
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
    }`
	writtenPinEntry = `    {
      "currentValueTemplate": "main",
      "customType": "regex",
      "datasourceTemplate": "git-refs",
      "depNameTemplate": "praetor-workflow-engine-pin",
      "description": "praetor workflow engine commit pin: track the engine default branch",
      "managerFilePatterns": [
        "/^\\.github/workflows/[^/]+\\.ya?ml$/"
      ],
      "matchStrings": [
        "(?m)^[\\t ]*(PRAETOR_COMMIT)[\\t ]*[:=][\\t ]*[\"']?(?<currentDigest>[0-9a-f]{40})[\"']?[\\t ]*(#[^\\r\\n]*)?\\r?$",
        "(?m)^[\\t ]*(PRAETOR_REF)[\\t ]*[:=][\\t ]*[\"']?(?<currentDigest>[0-9a-fA-F]{7,40})[\"']?[\\t ]*(#[^\\r\\n]*)?\\r?$"
      ],
      "packageNameTemplate": "https://github.com/tekmora/praetor"
    }`
	ownRule    = `    {"matchPackageNames": ["undici"], "allowedVersions": "<8"}`
	ownManager = `    {"customType": "regex", "description": "adopter's own \u003cmanager\u003e", "managerFilePatterns": ["versions.txt"]}`
)

var allEntries = []string{filesEntryName, engineEntryName, pinEntryName}

// presetAdopter is a configuration that extends the shared preset and holds rules and managers.
func presetAdopter(rules, managers []string) string {
	text := "{\n  \"extends\": [\"github>plurano/horistes\", \":semanticCommits\"]"
	if len(rules) > 0 {
		text += ",\n  \"packageRules\": [\n" + strings.Join(rules, ",\n") + "\n  ]"
	}
	if len(managers) > 0 {
		text += ",\n  \"customManagers\": [\n" + strings.Join(managers, ",\n") + "\n  ]"
	}
	return text + "\n}\n"
}

// withoutPreset is document as a repository holds it that does not extend the shared preset.
func withoutPreset(document string) string {
	return strings.Replace(document, "github>plurano/horistes", "config:recommended", 1)
}

// copies is a configuration that holds each entry as this run writes it, beside entries of its own.
func copies() string {
	return presetAdopter([]string{ownRule, writtenFilesEntry, writtenEngineEntry}, []string{writtenPinEntry, ownManager})
}

// earlierCopies is copies as earlier releases wrote the pin manager.
func earlierCopies() string {
	return strings.NewReplacer(`"main"`, `"HEAD"`, `"https://github.com/tekmora/praetor"`, `"https://github.com/cordanaLLM/praetor"`).Replace(copies())
}

// presetRepository is a repository without a Renovate configuration, acme/widgets.
func presetRepository(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, root, "https://github.com/acme/widgets.git")
	return root
}

// adoptOnce runs the Renovate step in root over the configuration it holds, with facets declared.
func adoptOnce(ctx context.Context, t *testing.T, root string, facets ...string) (string, *AdoptReport) {
	t.Helper()
	s := &adoptSession{repoPath: root, report: &AdoptReport{}, facets: facets}
	if err := reconcileRenovateIgnore(ctx, s); err != nil {
		t.Fatal(err)
	}
	return mustRead(t, filepath.Join(root, "renovate.json")), s.report
}

// reconcilePreset runs the Renovate step over document twice in the repository root: the second run changes nothing.
func reconcilePreset(ctx context.Context, t *testing.T, root, document string, facets ...string) (string, *AdoptReport) {
	t.Helper()
	mustWrite(t, filepath.Join(root, "renovate.json"), document)
	first, report := adoptOnce(ctx, t, root, facets...)
	if second, _ := adoptOnce(ctx, t, root, facets...); second != first {
		t.Errorf("a second adoption changed the file:\n%s\nafter\n%s", second, first)
	}
	return first, report
}

func lastDetails(report *AdoptReport) string {
	return report.ActionDetails[len(report.ActionDetails)-1].Details
}

// ownedEntries returns each entry under a description of adoption's in data, by the name a report gives it, without its
// white space.
func ownedEntries(t *testing.T, data string) map[string]string {
	t.Helper()
	found := map[string]string{}
	for name, description := range map[string]string{filesEntryName: renovateRuleDescription, engineEntryName: renovateEngineDescription, pinEntryName: renovatePinDescription} {
		member := "packageRules"
		if name == pinEntryName {
			member = "customManagers"
		}
		entries, err := renovateEntries([]byte(data), member)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entryMember(entry, "description") != description {
				continue
			}
			compact := entry.Clone()
			if err := compact.Compact(); err != nil {
				t.Fatal(err)
			}
			found[name] += string(compact)
		}
	}
	return found
}

// assertEntries checks that data holds an entry under exactly the descriptions of kept.
func assertEntries(t *testing.T, data string, kept []string) {
	t.Helper()
	found := ownedEntries(t, data)
	for _, name := range allEntries {
		if _, present := found[name]; present != slices.Contains(kept, name) {
			t.Errorf("%s: present %t, want %t:\n%s", name, present, !present, data)
		}
	}
}

// pairOfRepositories is one repository for a run with the preset and one for the run without it.
func pairOfRepositories(t *testing.T) [2]string {
	t.Helper()
	return [2]string{presetRepository(t), presetRepository(t)}
}

// assertAsWithout adopts document once with the preset and once without it, in the two roots, and checks that the entries
// of the two runs are equal but for those of gone, which the run with the preset lacks.
func assertAsWithout(ctx context.Context, t *testing.T, roots [2]string, document string, gone []string, facets ...string) (string, *AdoptReport) {
	t.Helper()
	return assertBesidePreset(ctx, t, roots, document, gone, nil, facets...)
}

// assertBesidePreset is assertAsWithout for a document with edited entries: those of stays are in the run with the preset
// as the document holds them.
func assertBesidePreset(ctx context.Context, t *testing.T, roots [2]string, document string, gone, stays []string,
	facets ...string) (string, *AdoptReport) {
	t.Helper()
	root, control := roots[0], roots[1]
	mustWrite(t, filepath.Join(root, "renovate.json"), document)
	mustWrite(t, filepath.Join(control, "renovate.json"), withoutPreset(document))
	got, report := adoptOnce(ctx, t, root, facets...)
	plain, _ := adoptOnce(ctx, t, control, facets...)
	want := ownedEntries(t, plain)
	maps.DeleteFunc(want, func(name, _ string) bool { return slices.Contains(gone, name) })
	held := ownedEntries(t, document)
	for _, name := range stays {
		want[name] = held[name]
	}
	if found := ownedEntries(t, got); !maps.Equal(found, want) {
		t.Errorf("entries %q, want those of the run without the preset but %q, and %q as held:\n%s\nwithout:\n%s",
			slices.Sorted(maps.Keys(found)), gone, stays, got, plain)
	}
	return got, report
}

// TestSharedPresetRemovesCopies pins that beside a preset that has the effect of all three entries adoption removes each
// copy, says so, and writes none.
func TestSharedPresetRemovesCopies(t *testing.T) {
	own := presetAdopter([]string{ownRule}, []string{ownManager})
	twice := presetAdopter([]string{ownRule, writtenFilesEntry, writtenEngineEntry, writtenFilesEntry, writtenEngineEntry},
		[]string{writtenPinEntry, ownManager, writtenPinEntry})
	reordered := edited(t, copies(), `"currentValueTemplate": "main",
      "customType": "regex",`, `"customType": "regex",
      "currentValueTemplate": "main",`)
	for _, tc := range []struct{ name, document, want string }{
		{"copies", copies(), own},
		{"members in another order", reordered, own},
		{"each copy twice", twice, own},
		{"windows line ends", strings.ReplaceAll(copies(), "\n", "\r\n"), strings.ReplaceAll(own, "\n", "\r\n")},
		{"nothing of its own", presetAdopter([]string{writtenEngineEntry, writtenFilesEntry}, []string{writtenPinEntry}), presetAdopter(nil, nil)},
		{"no copies", own, own},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := servePreset(t, http.StatusOK, presetFixture(t))
			got, report := reconcilePreset(ctx, t, presetRepository(t), tc.document)
			if got != tc.want || len(report.Warnings) != 0 {
				t.Fatalf("warnings %q, got\n%s\nwant\n%s", report.Warnings, got, tc.want)
			}
			for _, name := range allEntries {
				if strings.Contains(lastDetails(report), name) != (tc.document != tc.want) {
					t.Errorf("the report names %s wrongly: %s", name, lastDetails(report))
				}
			}
		})
	}
}

// presetCase is one configuration beside a preset that has the effect of all three entries: gone are the entries the run
// without the preset holds and the run with it does not, stays the edited ones the run with it leaves as they are, landed
// and after are the verdicts of the audit on the configuration as the default branch holds it and after one adoption,
// without and with the preset.
type presetCase struct {
	name, document      string
	gone, stays         []string
	landed, landedPlain string
	after, afterPlain   string
}

func presetCases(t *testing.T) []presetCase {
	t.Helper()
	const files, engine, pin = filesEntryName, engineEntryName, pinEntryName
	ownActions := edited(t, edited(t, writtenPinEntry, "praetor workflow engine commit pin: track the engine default branch",
		"acme: pins in composite actions"), `\\.github/workflows/`, `\\.github/actions/`)
	editedPin := edited(t, writtenPinEntry, `ya?ml$/"`, `ya?ml$/", "/^\\.github/actions/.+$/"`)
	extended := edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"tekmora/praetor/**", "acme/own-tool"`)
	short := edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)
	ownPath := edited(t, writtenFilesEntry, ".devcontainer/Dockerfile.praetor", "tools/mine/package.json")
	enabled := edited(t, writtenEngineEntry, `"enabled": false`, `"enabled": true`)
	unset := edited(t, writtenEngineEntry, `"enabled": false`, `"automerge": false`)
	one := func(rule string) string { return presetAdopter([]string{rule}, nil) }
	manager := func(entry string) string { return presetAdopter([]string{writtenEngineEntry}, []string{entry}) }
	return []presetCase{
		{"copies", copies(), allEntries, nil, "[WARN]", "[PASS]", "[PASS]", "[PASS]"},
		{"copies of an earlier release", earlierCopies(), allEntries, nil, "[FAIL]", "[FAIL]", "[PASS]", "[PASS]"},
		{"own manager of another description", manager(ownActions), allEntries, nil, "[WARN]", "[PASS]", "[PASS]", "[PASS]"},
		{"edited pin manager", manager(editedPin), []string{files, engine}, []string{pin}, "[FAIL]", "[FAIL]", "[FAIL]", "[PASS]"},
		{"engine entry with a package of its own", one(extended), []string{files, pin}, []string{engine}, "[PASS]", "[PASS]", "[PASS]", "[PASS]"},
		{"engine entry short of a name", one(short), []string{files, pin}, []string{engine}, "[PASS]", "[FAIL]", "[PASS]", "[PASS]"},
		{"files entry with a path of its own", one(ownPath), []string{engine, pin}, []string{files}, "[PASS]", "[FAIL]", "[PASS]", "[PASS]"},
		{"engine entry that enables", one(enabled), nil, nil, "[FAIL]", "[FAIL]", "[FAIL]", "[FAIL]"},
		{"engine entry without enabled", one(unset), []string{files, pin}, []string{engine}, "[PASS]", "[FAIL]", "[PASS]", "[PASS]"},
	}
}

// assertOwnKept checks that got still holds the adopter's own entries of document and that the only warning about the
// preset names the edited entries of stays.
func assertOwnKept(t *testing.T, document, got string, report *AdoptReport, stays []string) {
	t.Helper()
	warned := strings.Join(presetWarnings(report), "\n")
	if (warned != "") != (len(stays) > 0) {
		t.Errorf("warnings %q for %q", warned, stays)
	}
	for _, name := range stays {
		if !strings.Contains(warned, name) {
			t.Errorf("the warning does not name %s: %q", name, warned)
		}
	}
	for _, own := range []string{`"allowedVersions": "<8"`, "composite actions", "versions.txt"} {
		if strings.Contains(document, own) && !strings.Contains(got, own) {
			t.Errorf("an entry of the adopter's is gone:\n%s", got)
		}
	}
}

// presetWarnings are the warnings of report about the shared preset.
func presetWarnings(report *AdoptReport) []string {
	return slices.DeleteFunc(slices.Clone(report.Warnings), func(w string) bool { return !strings.HasPrefix(w, "renovate-shared-preset:") })
}

// TestSharedPresetCases pins that every entry but a copy is treated as without the preset, by adoption and by the audit
// before and after it.
func TestSharedPresetCases(t *testing.T) {
	for _, tc := range presetCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := servePreset(t, http.StatusOK, presetFixture(t))
			got, report := assertBesidePreset(ctx, t, pairOfRepositories(t), tc.document, tc.gone, tc.stays)
			assertOwnKept(t, tc.document, got, report, tc.stays)
			line, err := AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", tc.document, tc.document), runningEngine)
			checkVerdict(t, line, err, tc.landed, nil)
			line, err = AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", withoutPreset(tc.document), withoutPreset(tc.document)), runningEngine)
			checkVerdict(t, line, err, tc.landedPlain, nil)
			for document, verdict := range map[string]string{tc.document: tc.after, withoutPreset(tc.document): tc.afterPlain} {
				root := presetHistory(t, "renovate.json", document, document)
				adoptOnce(ctx, t, root)
				line, err = AuditRenovateEngineBumps(ctx, root, runningEngine)
				checkVerdict(t, line, err, verdict, nil)
			}
		})
	}
}

// TestSharedPresetNamesWhatARewriteDrops pins that the report names each path an entry of adoption's no longer lists,
// where the preset has not the effect of that entry, and that the edited entry whose effect it has stays.
func TestSharedPresetNamesWhatARewriteDrops(t *testing.T) {
	ctx, _ := servePreset(t, http.StatusOK, mainPreset(t))
	document := presetAdopter([]string{edited(t, writtenFilesEntry, ".devcontainer/Dockerfile.praetor", "tools/mine/package.json"),
		edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)}, nil)
	_, report := assertBesidePreset(ctx, t, pairOfRepositories(t), document, []string{pinEntryName}, []string{engineEntryName}, "docs:seo-portal")
	if details := lastDetails(report); !strings.Contains(details, "tools/mine/package.json") || strings.Contains(details, "acme/own-tool") {
		t.Errorf("the report names the wrong values: %s", details)
	}
	if warned := presetWarnings(report); len(warned) != 1 || !strings.Contains(warned[0], engineEntryName) {
		t.Errorf("want one warning that names the kept engine entry, got %q", warned)
	}
}

// TestSharedPresetAllOrNothing pins that an entry the preset covers in part is the one adoption writes without it.
func TestSharedPresetAllOrNothing(t *testing.T) {
	docs := "docs:seo-portal"
	for _, tc := range []struct {
		name, preset string
		facets, gone []string
	}{
		{"main, DevContainer alone", mainPreset(t), nil, allEntries},
		{"main, documentation too", mainPreset(t), []string{docs}, []string{engineEntryName, pinEntryName}},
		{"every engine-written file, documentation too", presetFixture(t), []string{docs}, allEntries},
		{"planned rules, DevContainer alone", plannedPreset(t), nil, allEntries},
		{"planned rules, documentation too", plannedPreset(t), []string{docs}, []string{engineEntryName, pinEntryName}},
		{"none of the three", `{"packageRules":[{"matchManagers":["npm"],"groupName":"npm"}],"customManagers":[]}`, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := servePreset(t, http.StatusOK, tc.preset)
			assertAsWithout(ctx, t, pairOfRepositories(t), presetAdopter([]string{ownRule}, nil), tc.gone, tc.facets...)
		})
	}
}

// TestSharedPresetClosedList pins which rules and managers of a preset give it the effect of an entry. Whatever else
// could turn updates on again, or is not known, leaves the entry as without the preset.
func TestSharedPresetClosedList(t *testing.T) {
	fixture := presetFixture(t)
	without := func(old, replacement string) string { return edited(t, fixture, old, replacement) }
	last := func(rules string) string { return strings.TrimSuffix(fixture, "\n  ]\n}\n") + ", " + rules + "]}" }
	every := func(member string) string { return without(`"enabled": false`, `"enabled": false, `+member) }
	const files, engine, pin = filesEntryName, engineEntryName, pinEntryName
	both, none := []string{files, engine}, []string(nil)
	for _, tc := range []struct {
		name, preset string
		rules, kept  []string
	}{
		{"unchanged", fixture, nil, none},
		{"age on all selectors", every(`"minimumReleaseAge": "7 days"`), nil, []string{files}},
		{"different age on all selectors", every(`"minimumReleaseAge": "6 days"`), nil, both},
		{"a rule with a schedule", every(`"schedule": ["before 3am"]`), nil, both},
		{"a rule for some repositories", every(`"matchRepositories": ["acme/*"]`), nil, both},
		{"later enabled for everything", last(`{"matchPackageNames": ["*"], "enabled": true}`), nil, both},
		{"later enabled by another matcher", last(`{"matchDepTypes": ["x"], "enabled": true}`), nil, both},
		{"later enabled for another package", last(`{"matchPackageNames": ["lodash"], "enabled": true}`), nil, []string{files}},
		{"later enabled below the engine", last(`{"matchPackageNames": ["Tekmora/Praetor/tool"], "enabled": true}`), nil, both},
		{"later extends", last(`{"matchManagers": ["npm"], "extends": [":enableRenovate"]}`), nil, both},
		{"later force", last(`{"matchManagers": ["npm"], "force": {"enabled": true}}`), nil, both},
		{"later unknown member", last(`{"matchManagers": ["npm"], "newOption": 1}`), nil, both},
		{"later known members", last(`{"matchManagers": ["npm"], "automerge": true, "groupName": "npm"}`), nil, none},
		{"later enabled for another package, known members", last(`{"matchPackageNames": ["lodash"], "automerge": true, "enabled": true}`), nil, []string{files}},
		{"later enabled for another path", last(`{"matchFileNames": ["docs/package.json"], "enabled": true}`), nil, []string{engine}},
		{"later deprecated matcher beside another package", last(`{"matchPackageNames": ["lodash"], "matchPackagePrefixes": ["tekmora/"], "enabled": true}`), nil, both},
		{"later deprecated matcher beside another path", last(`{"matchFileNames": ["docs/package.json"], "matchPackagePatterns": ["."], "enabled": true}`), nil, both},
		{"later unknown member beside another package", last(`{"matchPackageNames": ["lodash"], "overridePackageName": "tekmora/praetor"}`), nil, both},
		{"later allowedVersions", last(`{"matchPackageNames": ["tekmora/praetor"], "allowedVersions": "<8"}`), nil, none},
		{"later enabled null", last(`{"matchPackageNames": ["tekmora/praetor"], "enabled": null}`), nil, both},
		{"later enabled null beside another package", last(`{"matchPackageNames": ["lodash"], "enabled": null}`), nil, both},
		{"later enabled as a string", last(`{"matchPackageNames": ["lodash"], "enabled": "true"}`), nil, both},
		{"later names of another kind", last(`{"matchPackageNames": "lodash", "enabled": false}`), nil, both},
		{"later force beside another package", last(`{"matchPackageNames": ["lodash"], "force": {"enabled": true}}`), nil, both},
		{"plain rules after the one that enables", last(`{"matchManagers": ["npm"], "enabled": true}, ` + writtenEngineEntry), nil, []string{files}},
		{"an engine rule that lacks a name", without(`        "tekmora/praetor",`+"\n", ""), nil, []string{engine}},
		{"a manager with a negated pattern", without(`ya?ml$/"`, `ya?ml$/", "!/ci\\.yml$/"`), nil, []string{pin}},
		{"a manager with a member more", without(`"customType": "regex",`, `"customType": "regex", "versioningTemplate": "loose",`), nil, []string{pin}},
		{"a manager for another branch", without(`"currentValueTemplate": "main"`, `"currentValueTemplate": "no-such"`), nil, []string{pin}},
		{"a manager under another description", without(`track the engine default branch`, `follow`), nil, []string{pin}},
		{"a rule of the repository that enables", fixture, []string{`    {"matchManagers": ["npm"], "enabled": true}`}, both},
		{"a rule of the repository with force", fixture, []string{`    {"matchManagers": ["npm"], "force": {"enabled": true}}`}, both},
		{"a rule of the repository that extends", fixture, []string{`    {"matchManagers": ["npm"], "extends": [":enableRenovate"]}`}, both},
		{"a rule of the repository with enabled null", fixture, []string{`    {"matchPackageNames": ["lodash"], "enabled": null}`}, both},
		{"a rule of the repository enabling other names", fixture, []string{`    {"matchPackageNames": ["lodash"], "enabled": true}`}, both},
		{"a rule of the repository with a member more", fixture, []string{`    {"matchPackageNames": ["lodash"], "labels": ["x"]}`}, both},
		{"a rule of the repository inside the form", fixture, []string{`    {"matchPackageNames": ["lodash"], "enabled": false}`}, none},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := servePreset(t, http.StatusOK, tc.preset)
			gone := slices.DeleteFunc(slices.Clone(allEntries), func(name string) bool { return slices.Contains(tc.kept, name) })
			assertAsWithout(ctx, t, pairOfRepositories(t), presetAdopter(tc.rules, nil), gone)
		})
	}
}

// TestSharedPresetMatchRepositories pins when a preset rule with matchRepositories counts: each entry excludes by
// "!owner/name" or "!owner/*", and none names the repository origin names, letter case ignored. The planned rules for the
// engine-written files leave tekmora/praetor out so.
func TestSharedPresetMatchRepositories(t *testing.T) {
	const written = `"!tekmora/praetor"`
	for _, tc := range []struct {
		name, origin, entries string
		counts                bool
	}{
		{"adopter outside", "https://github.com/acme/widgets.git", written, true},
		{"adopter is the excluded name", "https://github.com/tekmora/praetor.git", written, false},
		{"excluded name in another case", "git@github.com:Tekmora/Praetor.git", written, false},
		{"excluded owner", "https://github.com/acme/widgets.git", `"!ACME/*"`, false},
		{"another owner excluded", "https://github.com/acme/widgets.git", `"!other/*"`, true},
		{"owner wildcard stops at a slash, as in Renovate", "https://gitlab.com/acme/group/widgets.git", `"!acme/*"`, true},
		{"unknown origin", "", written, false},
		{"positive entry", "https://github.com/acme/widgets.git", `"acme/widgets"`, false},
		{"positive beside negated", "https://github.com/acme/widgets.git", written + `, "acme/widgets"`, false},
		{"regex entry", "https://github.com/acme/widgets.git", `"!/^tekmora/"`, false},
		{"another glob", "https://github.com/acme/widgets.git", `"!tek*/praetor"`, false},
		{"empty list", "https://github.com/acme/widgets.git", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The list of the managed-files rule, the one that names tekmora/praetor alone.
			preset := edited(t, plannedPreset(t), "[\n        "+written+"\n      ]", "[\n        "+tc.entries+"\n      ]")
			ctx, _ := servePreset(t, http.StatusOK, preset)
			root := t.TempDir()
			testsupport.RunFixtureGit(t, root, []string{"init", "-q"})
			if tc.origin != "" {
				testsupport.RunFixtureGit(t, root, []string{"remote", "add", "origin", tc.origin})
			}
			got, _ := reconcilePreset(ctx, t, root, copies())
			kept := []string{filesEntryName}
			if tc.counts {
				kept = nil
			}
			// The engine rule and the pin manager of the preset name no repository.
			assertEntries(t, got, kept)
		})
	}
}

// TestSharedPresetPlannedReuseRule pins the planned rule of the hosted REUSE gate, which excludes an owner and a name.
func TestSharedPresetPlannedReuseRule(t *testing.T) {
	for repository, covered := range map[string]bool{"acme/widgets": true, "plurano/widgets": false, "Plurano/Widgets": false,
		"tekmora/praetor": false, "": false} {
		preset, err := decodeSharedPreset([]byte(plannedPreset(t)), repository)
		if err != nil {
			t.Fatal(err)
		}
		if preset.has([]string{reuseWorkflowFile}, "matchFileNames") != covered {
			t.Errorf("%q: covered %t, want %t", repository, !covered, covered)
		}
	}
}

// TestSharedPresetUnread pins that a preset that was not read weakens nothing: adoption writes what it writes without it
// and says so, and the audit fails a missing entry. Only an offline audit, which asks for none, warns.
func TestSharedPresetUnread(t *testing.T) {
	served := func(status int, body string) context.Context {
		ctx, _ := servePreset(t, status, body)
		return ctx
	}
	for _, tc := range []struct {
		name, reason, missing string
		ctx                   context.Context
	}{
		{"offline", "--offline", "[WARN]", forge.WithOfflineWorkflowAudit(t.Context(), "--offline")},
		{"no forge reader", "no forge reader", "[FAIL]", t.Context()},
		{"absent", "not visible", "[FAIL]", served(http.StatusNotFound, "")},
		{"rate limited", "HTTP 403", "[FAIL]", served(http.StatusForbidden, "rate limit exceeded")},
		{"no object", "not one JSON object", "[FAIL]", served(http.StatusOK, "[]")},
		{"an object behind the object", "not one JSON object", "[FAIL]", served(http.StatusOK, presetFixture(t)+"{}")},
		{"text behind the object", "not one JSON object", "[FAIL]", served(http.StatusOK, presetFixture(t)+"x")},
		{"rules are no list", "packageRules is not an array", "[FAIL]", served(http.StatusOK, `{"packageRules":{}}`)},
		{"managers are no list", "customManagers must be an array", "[FAIL]", served(http.StatusOK, `{"customManagers":{}}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bare := presetAdopter([]string{ownRule}, nil)
			assertAsWithout(tc.ctx, t, pairOfRepositories(t), bare, nil)
			assertAsWithout(tc.ctx, t, pairOfRepositories(t), copies(), nil)
			_, report := reconcilePreset(tc.ctx, t, presetRepository(t), bare)
			// The other warning says which branch the new pin manager follows.
			warnings := slices.DeleteFunc(slices.Clone(report.Warnings), func(w string) bool { return !strings.HasPrefix(w, "renovate-shared-preset:") })
			if len(warnings) != 1 || !strings.Contains(warnings[0], tc.reason) {
				t.Errorf("want one warning that names %q, got %q", tc.reason, report.Warnings)
			}
			line, err := AuditRenovateEngineBumps(tc.ctx, presetHistory(t, "renovate.json", bare, bare), runningEngine)
			checkVerdict(t, line, err, tc.missing, []string{"not checked", tc.reason})
			line, err = AuditRenovateEngineBumps(tc.ctx, presetHistory(t, "renovate.json", "", copies()), runningEngine)
			checkVerdict(t, line, err, "[PASS]", []string{"not checked", tc.reason})
			root := presetRepository(t)
			mustWrite(t, filepath.Join(root, "renovate.jsonc"), bare)
			s := &adoptSession{repoPath: root, report: &AdoptReport{}}
			if err := reconcileRenovateIgnore(tc.ctx, s); err != nil {
				t.Fatal(err)
			}
			if joined := strings.Join(s.report.Warnings, " "); !strings.Contains(joined, "was not checked") || !strings.Contains(joined, tc.reason) {
				t.Errorf("the advice by hand lacks the reason: %q", joined)
			}
		})
	}
	ctx, cancel := context.WithCancel(served(http.StatusOK, presetFixture(t)))
	cancel()
	if _, err := readSharedPreset(ctx, t.TempDir(), []byte(copies())); err == nil {
		t.Error("an ended run read as an unread preset")
	}
}

// unreadPreset is an audit context under which the shared preset is not read.
type unreadPreset struct {
	name    string
	ctx     context.Context
	offline bool
}

// unreadPresets are an offline audit, which asks for no preset, and a forge that refuses the read, does not find the
// file or is unavailable.
func unreadPresets(t *testing.T) []unreadPreset {
	t.Helper()
	reads := []unreadPreset{{"offline", forge.WithOfflineWorkflowAudit(t.Context(), "--offline"), true}}
	for name, status := range map[string]int{"403": http.StatusForbidden, "404": http.StatusNotFound, "503": http.StatusServiceUnavailable} {
		ctx, _ := servePreset(t, status, "")
		reads = append(reads, unreadPreset{name: name, ctx: ctx})
	}
	return reads
}

// TestSharedPresetUnreadMissingEntry pins that a preset that was not read passes no missing entry: an online audit fails
// and names it, and an offline audit warns and names it, unless a rule of the repository rules the preset out.
func TestSharedPresetUnreadMissingEntry(t *testing.T) {
	const files, engine, pin = "praetor-managed files", "praetor-managed engine", renovatePinDependency
	const enabling = `    {"matchManagers": ["npm"], "enabled": true}`
	reads := unreadPresets(t)
	for _, tc := range []struct {
		name            string
		rules, managers []string
		// failed are the entries the online verdict names, warned those the offline one does; offline is its verdict.
		failed, warned []string
		offline        string
	}{
		{"all held", []string{writtenFilesEntry, writtenEngineEntry}, []string{writtenPinEntry}, nil, nil, "[PASS]"},
		{"no managed files", []string{writtenEngineEntry}, []string{writtenPinEntry}, []string{files}, []string{files}, "[WARN]"},
		{"no engine entry", []string{writtenFilesEntry}, []string{writtenPinEntry}, []string{engine}, []string{engine}, "[WARN]"},
		{"no pin manager", []string{writtenFilesEntry, writtenEngineEntry}, nil, []string{pin}, []string{pin}, "[WARN]"},
		{"no managed files and no pin manager", []string{writtenEngineEntry}, nil, []string{files, pin}, []string{files, pin}, "[WARN]"},
		{"none of the three", []string{ownRule}, nil, []string{files, engine, pin}, []string{files, engine, pin}, "[WARN]"},
		{"no managed files, a rule that enables", []string{enabling, writtenEngineEntry}, []string{writtenPinEntry},
			[]string{files}, []string{files}, "[FAIL]"},
		{"no pin manager, a rule that enables", []string{enabling, writtenFilesEntry, writtenEngineEntry}, nil,
			[]string{pin}, []string{pin}, "[WARN]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			document := presetAdopter(tc.rules, tc.managers)
			root := presetHistory(t, "renovate.json", document, document)
			verdict := "[FAIL]"
			if tc.failed == nil {
				verdict = "[PASS]"
			}
			for _, read := range reads {
				want, named := verdict, tc.failed
				if read.offline {
					want, named = tc.offline, tc.warned
				}
				t.Run(read.name, func(t *testing.T) { checkUnreadAudit(read.ctx, t, root, want, named) })
			}
		})
	}
}

// checkUnreadAudit audits root beside a preset that is not read: the verdict says so and names the entries of named and
// no other of the three.
func checkUnreadAudit(ctx context.Context, t *testing.T, root, verdict string, named []string) {
	t.Helper()
	line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
	checkVerdict(t, line, err, verdict, []string{"not checked"})
	if err != nil {
		line = err.Error()
	}
	for _, entry := range []string{"praetor-managed files", "praetor-managed engine", renovatePinDependency} {
		if strings.Contains(line, entry) != slices.Contains(named, entry) {
			t.Errorf("%q is named wrongly: %s", entry, line)
		}
	}
}

// TestSharedPresetUnreadKeepsBothWarnings pins that the warning about a missing entry stays beside the one about a pin
// manager that differs in a repository that pins another engine build.
func TestSharedPresetUnreadKeepsBothWarnings(t *testing.T) {
	ctx := forge.WithOfflineWorkflowAudit(t.Context(), "--offline")
	document := presetAdopter([]string{writtenEngineEntry}, []string{edited(t, writtenPinEntry, `"main"`, `"HEAD"`)})
	root := presetHistory(t, "renovate.json", document, document)
	mustWrite(t, filepath.Join(root, ".github/workflows/ci.yml"), "env:\n  PRAETOR_REF: "+strings.Repeat("b", 40)+"\n")
	line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
	checkVerdict(t, line, err, "[WARN]", []string{"holds no " + filesEntryName + " itself", "differs from what engine", "not checked"})
}

// TestSharedPresetReadWithoutLogin pins that the public preset is read where there is no login: adoption removes the
// copies and the audit refuses a new one.
func TestSharedPresetReadWithoutLogin(t *testing.T) {
	address, reads := standInPreset(t, http.StatusOK, presetFixture(t))
	none := func(context.Context) (*forge.GitHubDriver, string) { return nil, "no forge token" }
	ctx := forge.WithPublicEndpoint(forge.WithWorkflowAudit(t.Context(), none), address)
	got, report := reconcilePreset(ctx, t, presetRepository(t), copies())
	assertEntries(t, got, nil)
	if len(report.Warnings) != 0 || reads.Load() != 2 {
		t.Errorf("%d reads, warnings %q", reads.Load(), report.Warnings)
	}
	own := presetAdopter([]string{ownRule}, []string{ownManager})
	line, err := AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", own, copies()), runningEngine)
	checkVerdict(t, line, err, "[FAIL]", []string{"adds"})
	line, err = AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", own, own), runningEngine)
	checkVerdict(t, line, err, "[PASS]", []string{"leaves the engine to"})
}

// TestSharedPresetByHand pins the advice for a configuration adoption does not write: it lists what the preset does not
// have the effect of, and following it passes the audit.
func TestSharedPresetByHand(t *testing.T) {
	member := `{"extends": ["github>plurano/horistes"]}`
	for _, tc := range []struct {
		name, preset, member string
		advised              []string
	}{
		{"preset has both", presetFixture(t), member, nil},
		{"preset has the engine", mainPreset(t), member, []string{renovateRuleDescription}},
		{"no preset", presetFixture(t), `{"extends": ["config:recommended"]}`, []string{renovateRuleDescription, renovateEngineDescription}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := servePreset(t, http.StatusOK, tc.preset)
			inPackage := `{"name": "widgets", "renovate": ` + tc.member + "}\n"
			root := presetHistory(t, packageJSONFile, inPackage, inPackage)
			s := &adoptSession{repoPath: root, report: &AdoptReport{}, facets: []string{"docs:seo-portal"}}
			if tc.advised == nil {
				s.facets = nil
			}
			if err := reconcileRenovateIgnore(ctx, s); err != nil {
				t.Fatal(err)
			}
			followAdvice(t, root, inPackage, s.report.Warnings, tc.advised)
			line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
			checkVerdict(t, line, err, "[PASS]", nil)
		})
	}
}

// TestSharedPresetByHandEditedEntry pins the advice beside an edited engine entry: none where it turns nothing on, for the
// preset has the effect of all three, and the entries of a run without the preset where it turns updates on.
func TestSharedPresetByHandEditedEntry(t *testing.T) {
	for _, tc := range []struct {
		name, entry string
		advised     []string
	}{
		{"short of a name", edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`), nil},
		// Removing it lets the preset stand in for all three, so nothing has to be added beside it.
		{"turns updates on", edited(t, writtenEngineEntry, `"enabled": false`, `"enabled": true`), []string{renovateEngineDescription}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := servePreset(t, http.StatusOK, presetFixture(t))
			held := `{"name": "widgets", "renovate": ` + presetAdopter([]string{tc.entry}, nil) + "}\n"
			root := presetHistory(t, packageJSONFile, held, held)
			s := &adoptSession{repoPath: root, report: &AdoptReport{}}
			if err := reconcileRenovateIgnore(ctx, s); err != nil {
				t.Fatal(err)
			}
			advice := strings.Join(s.report.Warnings, " ")
			if len(tc.advised) > 0 && !strings.Contains(advice, "to repair by hand: remove "+foundEngine+" from package.json") {
				t.Errorf("the advice does not remove the entry: %q", advice)
			}
			for _, description := range []string{renovateRuleDescription, renovateEngineDescription} {
				if strings.Contains(advice, description) != slices.Contains(tc.advised, description) {
					t.Errorf("the advice on %q is wrong: %q", description, advice)
				}
			}
		})
	}
}

// followAdvice checks that the warnings name the entries of advised and no other of the two, and adds what they list to
// the renovate member of the package.json in root, which holds text.
func followAdvice(t *testing.T, root, text string, warnings, advised []string) {
	t.Helper()
	joined := strings.Join(warnings, " ")
	if len(warnings) > 0 && !strings.Contains(joined, "adoption does not rewrite package.json") {
		t.Errorf("the reason is wrong: %q", joined)
	}
	for _, description := range []string{renovateRuleDescription, renovateEngineDescription} {
		if strings.Contains(joined, description) != slices.Contains(advised, description) {
			t.Errorf("the advice on %q is wrong: %q", description, joined)
		}
	}
	rules := advisedEntries(t, joined, "packageRules")
	if (len(rules) > 0) != (len(advised) > 0) {
		t.Fatalf("warnings %q", warnings)
	}
	if len(rules) > 0 {
		list := make([]string, len(rules))
		for i, rule := range rules {
			list[i] = string(rule)
		}
		mustWrite(t, filepath.Join(root, packageJSONFile), edited(t, text, `"]}`, `"], "packageRules": [`+strings.Join(list, ",")+"]}"))
	}
}

// TestSharedPresetBrokenEngineEntry pins that an engine entry that turns updates on is no copy and stays outside the
// form: the audit fails as without the preset. One that only lacks enabled turns nothing on, so a preset with the effect
// of the entry stands in for it.
func TestSharedPresetBrokenEngineEntry(t *testing.T) {
	for _, tc := range []struct{ name, replacement, reason, beside string }{
		{"updates on", `"enabled": true`, "may re-enable engine packages", "[FAIL]"},
		{"updates null", `"enabled": null`, "may re-enable engine packages", "[FAIL]"},
		{"no enabled", `"automerge": false`, "missing effective packageRules entry", "[PASS]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := presetAdopter([]string{edited(t, writtenEngineEntry, `"enabled": false`, tc.replacement)}, nil)
			good := presetAdopter([]string{writtenEngineEntry}, nil)
			for _, preset := range []string{mainPreset(t), presetFixture(t)} {
				ctx, _ := servePreset(t, http.StatusOK, preset)
				for _, root := range []string{presetHistory(t, "renovate.json", good, broken), presetHistory(t, "renovate.json", broken, broken)} {
					line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
					checkVerdict(t, line, err, tc.beside, nil)
				}
				line, err := AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", withoutPreset(broken), withoutPreset(broken)), runningEngine)
				checkVerdict(t, line, err, "[FAIL]", []string{tc.reason})
			}
		})
	}
}

// presetHistory commits landed as file on the default branch of a repository, and leaves current in the worktree.
func presetHistory(t *testing.T, file, landed, current string) string {
	t.Helper()
	root := presetRepository(t)
	mustWrite(t, filepath.Join(root, "README.md"), "# Widgets\n")
	if landed != "" {
		mustWrite(t, filepath.Join(root, file), landed)
	}
	testsupport.RunFixtureGit(t, root, []string{"add", "-A"}, []string{"commit", "-q", "-m", "chore: landed"},
		[]string{"update-ref", "refs/remotes/origin/main", "HEAD"})
	mustWrite(t, filepath.Join(root, file), current)
	return root
}

// checkVerdict checks that an audit answered verdict, failed exactly when that is a failure, and names parts.
func checkVerdict(t *testing.T, line string, err error, verdict string, parts []string) {
	t.Helper()
	if (err != nil) != (verdict == "[FAIL]") {
		t.Fatalf("line %q, error %v, want %s", line, err, verdict)
	}
	if err != nil {
		line = err.Error()
	}
	if !strings.HasPrefix(line, verdict) {
		t.Errorf("want %s, got %s", verdict, line)
	}
	for _, part := range parts {
		if !strings.Contains(line, part) {
			t.Errorf("the verdict lacks %q: %s", part, line)
		}
	}
}

// TestSharedPresetAudit pins the verdict beside the preset. A copy where the default branch holds an entry already is a
// warning, for the preset may have changed and not the repository, and a new one fails. A preset that lacks an entry leaves it judged as without
// the preset, and one that dropped the pin manager fails a configuration without its own.
func TestSharedPresetAudit(t *testing.T) {
	fixture, main := presetFixture(t), mainPreset(t)
	own := presetAdopter([]string{ownRule}, []string{ownManager})
	inPackage := func(document string) string { return `{"name": "widgets", "renovate": ` + document + "}\n" }
	bare := `{"packageRules":[]}`
	noManager := edited(t, fixture, "track the engine default branch", "follow")
	current := presetAdopter(nil, []string{writtenPinEntry})
	full := presetAdopter([]string{edited(t, writtenFilesEntry, `".devcontainer/Dockerfile.praetor"`,
		`".devcontainer/Dockerfile.praetor", "tools/markdownlint/package.json"`)}, nil)
	noFiles := `{"packageRules": [` + writtenEngineEntry + `], "customManagers": [` + writtenPinEntry + `]}`
	engineAlone := `{"packageRules": [` + writtenEngineEntry + `]}`
	otherManager := edited(t, fixture, `"customType": "regex",`, `"customType": "regex", "versioningTemplate": "git",`)
	deprecated := strings.TrimSuffix(fixture, "\n  ]\n}\n") +
		`, {"matchPackageNames": ["lodash"], "matchPackagePrefixes": ["tekmora/"], "enabled": true}]}`
	kept := presetAdopter([]string{writtenFilesEntry}, nil)
	ownPaths := presetAdopter([]string{`    {"matchFileNames": [".devcontainer/**"], "enabled": false}`}, nil)
	editedFiles := presetAdopter([]string{edited(t, writtenFilesEntry, ".devcontainer/Dockerfile.praetor", "tools/mine/package.json")}, nil)
	const neither = "neither renovate.json nor github>plurano/horistes has the effect of "
	for _, tc := range []struct {
		name, file, preset, landed, current string
		verdict                             string
		parts                               []string
	}{
		{"nothing beside the preset", "renovate.json", fixture, own, own, "[PASS]", []string{"leaves the engine to"}},
		{"copies that landed", "renovate.json", fixture, copies(), copies(), "[WARN]", append(slices.Clone(allEntries), "nothing has to take their place")},
		{"new copies", "renovate.json", fixture, own, copies(), "[FAIL]", append(slices.Clone(allEntries), "adds", "nothing has to take their place")},
		{"new configuration", "renovate.json", fixture, "", copies(), "[FAIL]", allEntries},
		{"copies over entries the default branch holds", "renovate.json", fixture, earlierCopies(), copies(), "[WARN]", allEntries},
		{"a copy beside an own manager the default branch holds", "renovate.json", fixture,
			presetAdopter(nil, []string{edited(t, writtenPinEntry, "track the engine default branch", "follow")}), current, "[FAIL]", []string{pinEntryName}},
		{"new DevContainer copies beside main", "renovate.json", main, own, copies(), "[FAIL]", allEntries},
		{"an entry that is no copy beside main", "renovate.json", main, own, full, "[PASS]", nil},
		{"new copies in a jsonc file", "renovate.jsonc", fixture, own, copies(), "[FAIL]", []string{"praetorctl adopt does not write renovate.jsonc (its file name"}},
		{"new copies in package.json", packageJSONFile, fixture, inPackage(own), inPackage(copies()), "[FAIL]", []string{"; found in package.json: "}},
		{"copies that landed in package.json", packageJSONFile, fixture, inPackage(copies()), inPackage(copies()), "[WARN]", allEntries},
		{"preset without the entries, copies missing", "renovate.json", bare, own, own, "[FAIL]", []string{"missing effective packageRules entry"}},
		{"preset that dropped the manager", "renovate.json", noManager, own, own, "[FAIL]", []string{neither + pinEntryName + removeThenAdopt}},
		{"preset that dropped the manager, package.json", packageJSONFile, noManager, inPackage(own), inPackage(own), "[FAIL]",
			[]string{"has the effect of " + pinEntryName, "praetorctl adopt does not write package.json (adoption does not rewrite"}},
		{"preset with another manager", "renovate.json", otherManager, own, own, "[FAIL]", []string{neither + pinEntryName + removeThenAdopt}},
		{"preset that dropped the managed files", "renovate.json", noFiles, own, own, "[FAIL]", []string{neither + filesEntryName + removeThenAdopt}},
		{"preset that dropped the managed files, package.json", packageJSONFile, noFiles, inPackage(own), inPackage(own), "[FAIL]",
			[]string{"has the effect of " + filesEntryName, "praetorctl adopt does not write package.json (adoption does not rewrite"}},
		{"preset that dropped the managed files, own copy", "renovate.json", noFiles, kept, kept, "[PASS]", nil},
		{"preset that dropped the managed files, own rule over them", "renovate.json", noFiles, ownPaths, ownPaths, "[PASS]", nil},
		{"preset that dropped the managed files, edited entry", "renovate.json", noFiles, editedFiles, editedFiles, "[PASS]", nil},
		{"preset that dropped the managed files, not extended", "renovate.json", noFiles, "", withoutPreset(presetAdopter([]string{writtenEngineEntry}, nil)), "[PASS]", nil},
		{"preset that dropped the managed files and the manager", "renovate.json", engineAlone, own, own, "[FAIL]",
			[]string{neither + filesEntryName + " or of " + pinEntryName}},
		{"preset with a later rule in a deprecated form", "renovate.json", deprecated, own, own, "[FAIL]", []string{"missing effective packageRules entry"}},
		{"preset that dropped the manager, own copy", "renovate.json", noManager, current, current, "[PASS]", nil},
		{"preset that dropped the manager, not extended", "renovate.json", noManager, "", withoutPreset(presetAdopter([]string{writtenEngineEntry}, nil)), "[PASS]", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := servePreset(t, http.StatusOK, tc.preset)
			line, err := AuditRenovateEngineBumps(ctx, presetHistory(t, tc.file, tc.landed, tc.current), runningEngine)
			checkVerdict(t, line, err, tc.verdict, tc.parts)
		})
	}
}

// TestSharedPresetAuditManagedPaths pins that the audit takes the managed-files entry of the facets the manifest declares
// for a copy, and no entry that lists other paths.
func TestSharedPresetAuditManagedPaths(t *testing.T) {
	ctx, reads := servePreset(t, http.StatusOK, presetFixture(t))
	manifest := "version: 1\nrepository:\n  owner: acme\n  name: widgets\nfacets:\n  - docs:seo-portal\n"
	root := presetRepository(t)
	mustWrite(t, filepath.Join(root, "renovate.json"), withoutPreset(presetAdopter(nil, nil)))
	written, _ := adoptOnce(ctx, t, root, "docs:seo-portal")
	written = strings.Replace(written, "config:recommended", "github>plurano/horistes", 1)
	fewer := edited(t, written, `"tools/markdownlint/package.json",`, "")
	own := edited(t, written, `"tools/markdownlint/package.json"`, `"tools/own/package.json"`)
	for document, copy := range map[string]bool{written: true, fewer: true, own: false} {
		landed := presetHistory(t, "renovate.json", document, document)
		mustWrite(t, filepath.Join(landed, manifestFile), manifest)
		line, err := AuditRenovateEngineBumps(ctx, landed, runningEngine)
		checkVerdict(t, line, err, "[WARN]", []string{engineEntryName, pinEntryName})
		if strings.Contains(line, filesEntryName) != copy {
			t.Errorf("the files entry is judged wrongly: %s", line)
		}
	}
	if reads.Load() != 3 {
		t.Errorf("the preset was read %d times for three audits", reads.Load())
	}
}

// TestSharedPresetFixtures pins what the two presets have the effect of: main of the engine packages, the pins and the
// DevContainer, the other of every managed file of every family and the hosted REUSE gate too.
func TestSharedPresetFixtures(t *testing.T) {
	devContainer := []string{devcontainerFile, ".devcontainer/Dockerfile.praetor"}
	others := []string{reuseRequirementsFile, reuseWorkflowFile}
	for _, family := range managedasset.Families() {
		others = append(others, family.ManagedPaths()...)
	}
	pin, err := renderRenovatePinManager("main")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"complete": presetFixture(t), "main": mainPreset(t)} {
		preset, err := decodeSharedPreset([]byte(text), "acme/widgets")
		if err != nil {
			t.Fatal(err)
		}
		if !preset.has(devContainer, "matchFileNames") || !preset.has(renovateEngineNames(), "matchPackageNames") ||
			!slices.ContainsFunc(preset.managers, ownedEntry{want: pin}.copy) {
			t.Errorf("%s: the DevContainer, the engine packages or the pins are not covered", name)
		}
		if preset.has(others, "matchFileNames") != (name == "complete") {
			t.Errorf("%s: the other managed files", name)
		}
	}
	if (ownedEntry{}).copy(jsontext.Value(`{}`)) {
		t.Error("an entry is a copy of none")
	}
}

// TestSharedPresetAuditWhereHeadLeft pins that a branch behind the default branch is judged by what that branch held
// where HEAD left it: copies the default branch removed since are not new.
func TestSharedPresetAuditWhereHeadLeft(t *testing.T) {
	ctx, _ := servePreset(t, http.StatusOK, presetFixture(t))
	root := presetHistory(t, "renovate.json", copies(), copies())
	mustWrite(t, filepath.Join(root, "renovate.json"), presetAdopter(nil, nil))
	testsupport.RunFixtureGit(t, root, []string{"checkout", "-q", "-b", "ahead"}, []string{"commit", "-q", "-am", "chore: removed"},
		[]string{"update-ref", "refs/remotes/origin/main", "HEAD"}, []string{"checkout", "-q", "HEAD~1"})
	line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
	checkVerdict(t, line, err, "[WARN]", nil)
}

// TestSharedPresetEngineBranch pins that the preset gives the pin manager for the branch main alone. Under another
// default branch of the engine adoption keeps the manager or writes it, and under either the audit, which has no engine
// checkout, passes what adoption left.
func TestSharedPresetEngineBranch(t *testing.T) {
	for _, branch := range []string{"main", "trunk"} {
		t.Run(branch, func(t *testing.T) {
			preset := strings.ReplaceAll(presetFixture(t), `"currentValueTemplate": "main"`, `"currentValueTemplate": "`+branch+`"`)
			ctx, _ := servePreset(t, http.StatusOK, preset)
			engine := engineCheckout(t, "https://github.com/tekmora/praetor.git", branch)
			follows := strings.Replace(writtenPinEntry, `"main"`, `"`+branch+`"`, 1)
			for _, managers := range [][]string{{follows}, nil} {
				root := presetRepository(t)
				path := filepath.Join(root, "renovate.json")
				mustWrite(t, path, presetAdopter(nil, managers))
				s := &adoptSession{repoPath: root, report: &AdoptReport{}, opts: AdoptOptions{LockSourceRoot: engine}}
				if err := reconcileRenovateIgnore(ctx, s); err != nil {
					t.Fatal(err)
				}
				got := mustRead(t, path)
				if held := strings.Contains(got, renovatePinDescription); held != (branch != "main") {
					t.Errorf("manager held %t:\n%s", held, got)
				}
				line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
				checkVerdict(t, line, err, "[PASS]", nil)
			}
		})
	}
}

// TestRenovateAuditOwnEngineRuleWithoutPreset pins that an adopter's own rule beside the engine entry makes the entry
// no copy of a preset the configuration does not extend.
func TestRenovateAuditOwnEngineRuleWithoutPreset(t *testing.T) {
	ctx, reads := servePreset(t, http.StatusOK, presetFixture(t))
	document := withoutPreset(presetAdopter([]string{strings.Replace(writtenEngineEntry, "praetor-managed engine", "our engine rule", 1), writtenEngineEntry}, nil))
	line, err := AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", "", document), runningEngine)
	checkVerdict(t, line, err, "[PASS]", nil)
	if reads.Load() != 0 {
		t.Errorf("the preset was read %d times", reads.Load())
	}
}

// TestSharedPresetAuditWithoutHistory pins that a checkout without the default branch warns and says what it could not
// tell, and that a drifted manager fails before a copy warns.
func TestSharedPresetAuditWithoutHistory(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "renovate.json"), copies())
	ctx, _ := servePreset(t, http.StatusOK, presetFixture(t))
	line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
	checkVerdict(t, line, err, "[WARN]", []string{"Not checked whether this is new: this checkout does not hold origin/main"})
	mustWrite(t, filepath.Join(root, "renovate.json"), earlierCopies())
	line, err = AuditRenovateEngineBumps(ctx, root, runningEngine)
	checkVerdict(t, line, err, "[FAIL]", []string{"differs from what engine"})
}

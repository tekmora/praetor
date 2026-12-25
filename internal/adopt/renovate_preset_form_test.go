// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"maps"
	"math/rand/v2"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const namedPreset = `"github>plurano/horistes"`

// formCase is one configuration that holds a copy of each entry: change makes it from copies(), and reason is what the
// line about the preset names, "" where the preset counts.
type formCase struct {
	name, reason string
	change       func(*testing.T) string
}

func extending(list string) func(*testing.T) string {
	return func(t *testing.T) string {
		t.Helper()
		return edited(t, copies(), `["github>plurano/horistes", ":semanticCommits"]`, list)
	}
}

func holding(member string) func(*testing.T) string {
	return func(*testing.T) string { return strings.Replace(copies(), "{\n", "{\n  "+member+",\n", 1) }
}

func countedForms() []formCase {
	return []formCase{
		{"a preset before", "", extending(`["github>acme/renovate", ` + namedPreset + `]`)},
		{"a shared base before", "", extending(`["config:recommended", ` + namedPreset + `]`)},
		{"listed names behind", "", extending(`[` + namedPreset + `, ":dependencyDashboard", ":semanticCommits", ":gitSignOff"]`)},
		{"listed helpers behind", "", extending(`[` + namedPreset + `, "helpers:pinGitHubActionDigests", "docker:pinDigests"]`)},
		{"plain settings", "", holding(`"labels": ["deps"], "timezone": "Europe/Berlin", "dependencyDashboard": true,` +
			` "prConcurrentLimit": 5, "schedule": "before 3am", "minimumReleaseAge": null`)},
	}
}

func uncountedForms() []formCase {
	const member, behind, arguments = "its member ", "behind " + renovateSharedPreset, "takes arguments"
	const other = "does not hold " + renovateSharedPreset + " itself"
	forms := []formCase{
		{"a tag of the preset", other, extending(`["github>plurano/horistes#main"]`)},
		{"another preset of the repository", other, extending(`["github>plurano/horistes:settings-sync"]`)},
		{"extends as text", member + "extends", extending(namedPreset)},
		{"extends with a number", member + "extends", extending(`[` + namedPreset + `, 1]`)},
		{"ignorePresets as text", member + "ignorePresets", holding(`"ignorePresets": ` + namedPreset)},
		{"ignorePresets as a list", member + "ignorePresets", holding(`"ignorePresets": [` + namedPreset + `]`)},
		{"ignorePresets empty", member + "ignorePresets", holding(`"ignorePresets": []`)},
		{"a mistyped setting", member + "labels", holding(`"labels": "deps"`)},
		{"arguments before", arguments, extending(`[":timezone(Europe/Berlin)", ` + namedPreset + `]`)},
	}
	for _, name := range []string{":timezone(Europe/Berlin)", ":group(github>acme/enabling, engine)"} {
		forms = append(forms, formCase{"behind " + name, arguments, extending(`[` + namedPreset + `, "` + name + `"]`)})
	}
	for _, name := range []string{"config:recommended", ":enableRenovate", "default:gitSignOff", "docker:enableMajor",
		"group:allNonMajor", "github>acme/renovate", "github>plurano/horistes:settings-sync", "github>plurano/horistes"} {
		forms = append(forms, formCase{"behind " + name, behind, extending(`[` + namedPreset + `, "` + name + `"]`)})
	}
	for _, name := range []string{"enabledManagers", "force", "regexManagers", "npm", "major", "ignoreDeps"} {
		forms = append(forms, formCase{"a member " + name, member + name, holding(`"` + name + `": {}`)})
	}
	return forms
}

// TestSharedPresetPlainForm pins that the preset counts for the plain form alone. In it adoption removes each copy.
// Outside it adoption leaves the copies and says why in one line, nothing is read, and the audit wants each entry from the
// configuration.
func TestSharedPresetPlainForm(t *testing.T) {
	for _, tc := range append(countedForms(), uncountedForms()...) {
		t.Run(tc.name, func(t *testing.T) {
			ctx, reads := servePreset(t, http.StatusOK, presetFixture(t))
			document := tc.change(t)
			got, report := reconcilePreset(ctx, t, presetRepository(t), document)
			warned := presetWarnings(report)
			if tc.reason == "" {
				assertEntries(t, got, nil)
				if len(warned) != 0 {
					t.Errorf("warnings %q", warned)
				}
				return
			}
			if got != document || reads.Load() != 0 || len(warned) != 1 {
				t.Errorf("%d reads, warnings %q:\n%s", reads.Load(), warned, got)
			}
			assertOutsideForm(t, tc.reason, document, warned)
		})
	}
	ctx, reads := servePreset(t, http.StatusOK, presetFixture(t))
	document := extending(`["config:recommended"]`)(t)
	got, report := reconcilePreset(ctx, t, presetRepository(t), document)
	if got != document || reads.Load() != 0 || len(presetWarnings(report)) != 0 {
		t.Errorf("a configuration that does not name the preset: %d reads, %q", reads.Load(), report.Warnings)
	}
}

// assertOutsideForm checks the line about a configuration outside the form, warned, and what the audit says of it, with the
// entries of document and without them: it names reason each time.
func assertOutsideForm(t *testing.T, reason, document string, warned []string) {
	t.Helper()
	if line := strings.Join(warned, " "); !strings.Contains(line, "does not count") || !strings.Contains(line, reason) {
		t.Errorf("want a line that names %q, got %q", reason, warned)
	}
	ctx, _ := servePreset(t, http.StatusOK, presetFixture(t))
	line, err := AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", document, document), runningEngine)
	checkVerdict(t, line, err, "[PASS]", []string{"does not count", reason})
	without := edited(t, edited(t, document, writtenFilesEntry+",\n", ""), writtenPinEntry+",\n", "")
	line, err = AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", without, without), runningEngine)
	checkVerdict(t, line, err, "[FAIL]", []string{"holds no " + filesEntryName + " and no " + pinEntryName, reason})
}

// formKinds is the test's own statement of what each member of the plain form holds, by the tags of formValues: s a
// string, k one that lets a fork run, l a list of strings, z the empty list, m a list of managers that keeps the preset's,
// L and O other arrays, t true, f false, d a number, n null, e the empty object, E one that only says enabled.
var formKinds = map[string]string{
	"$schema": "s", "description": "sl", "extends": "l", "packageRules": "lLO", "customManagers": "lLO", "assignees": "l",
	"reviewers": "l", "labels": "l", "milestone": "d", "draftPR": "tf", "prHeader": "s", "prBodyNotes": "l", "prCreation": "s",
	"commitBody": "s", "commitMessagePrefix": "s", "branchPrefix": "s", "platformCommit": "s", "platformAutomerge": "tf",
	"automerge": "tf", "rebaseWhen": "s", "semanticCommits": "s", "gitIgnoredAuthors": "l", "timezone": "s", "schedule": "sl",
	"updateNotScheduled": "tf", "prConcurrentLimit": "d", "prHourlyLimit": "d", "branchConcurrentLimit": "d",
	"commitHourlyLimit": "d", "minimumReleaseAge": "sn", "minimumReleaseAgeBehaviour": "s",
	"minimumReleaseAgePackageManagerSync": "tf", "internalChecksFilter": "s", "rangeStrategy": "s", "postUpdateOptions": "l",
	"constraints": "e", "lockFileMaintenance": "eE", "configMigration": "tf", "forkProcessing": "k", "enabledManagers": "m",
	"osvVulnerabilityAlerts": "tf", "vulnerabilityAlerts": "eE", "dependencyDashboard": "tfeE", "customDatasources": "e",
	"registryAliases": "e", "hostRules": "Oz", "logLevelRemap": "Oz", "ansible": "eE", "argocd": "eE", "devcontainer": "eE",
	"dockerfile": "eE", "git-submodules": "eE", "github-actions": "eE", "gomod": "eE", "helm-values": "eE", "kubernetes": "eE",
	"pep723": "eE", "pip-compile": "eE", "pip_requirements": "eE", "pip_setup": "eE", "pre-commit": "eE", "terraform": "eE",
}

var formRuleKinds = map[string]string{
	"description": "sl", "enabled": "f", "allowedVersions": "s", "automerge": "tf", "groupName": "sn", "groupSlug": "s",
	"minimumReleaseAge": "sn", "prBodyNotes": "l", "schedule": "sl", "matchDatasources": "l", "matchDepTypes": "l",
	"matchFileNames": "l", "matchManagers": "l", "matchPackageNames": "l", "matchRepositories": "l", "matchUpdateTypes": "l",
}

// formValues are random values with their tags.
var formValues = []struct{ tags, text string }{
	{"s", `"x"`}, {"s", `""`}, {"sk", `"enabled"`}, {"sk", `"auto"`}, {"l", `["x","y"]`}, {"lz", `[]`},
	{"lm", `["custom.regex","github-actions"]`}, {"L", `["x",1]`}, {"O", `[{}]`}, {"t", `true`}, {"f", `false`}, {"d", `3`},
	{"d", `0`}, {"n", `null`}, {"e", `{}`}, {"E", `{"enabled":true}`}, {"q", `{"zz":1}`},
}

// strangers are member names outside the form, for a configuration and for a packageRules entry.
var strangers = []string{"ignorePresets", "force", "extends ", "Extends", "regexManagers", "npm", "major",
	"ignoreDeps", "ignorePaths", "includePaths", "enabled ", "matchPackagePrefixes", "excludePackageNames", "matchDepNames",
	"matchCurrentVersion", "overridePackageName", "npm", "cargo", "nuget"}

func pick[T any](random *rand.Rand, values []T) T {
	return values[random.IntN(len(values))]
}

// valueOf returns a random value that carries one of the tags of kinds, or none of them.
func valueOf(random *rand.Rand, kinds string, inside bool) jsontext.Value {
	var matching []string
	for _, value := range formValues {
		if strings.ContainsAny(value.tags, kinds) == inside {
			matching = append(matching, value.text)
		}
	}
	return jsontext.Value(pick(random, matching))
}

func encodedForm(t *testing.T, value any) jsontext.Value {
	t.Helper()
	text, err := json.Marshal(value, json.Deterministic(true))
	if err != nil {
		t.Fatal(err)
	}
	return text
}

type formDocument struct {
	members map[string]jsontext.Value
	extends []string
	rules   []jsontext.Value
}

// plainDocument is a random configuration inside the plain form.
func plainDocument(t *testing.T, random *rand.Rand) formDocument {
	t.Helper()
	doc := formDocument{members: map[string]jsontext.Value{}}
	for _, name := range slices.Sorted(maps.Keys(formKinds)) {
		if name != "extends" && name != "packageRules" && random.IntN(5) == 0 {
			doc.members[name] = valueOf(random, formKinds[name], true)
		}
	}
	for _, name := range []string{"config:recommended", "github>acme/renovate"} {
		if random.IntN(3) == 0 {
			doc.extends = append(doc.extends, name)
		}
	}
	doc.extends = append(doc.extends, renovateSharedPreset)
	for _, name := range plainFollowers {
		if random.IntN(4) == 0 {
			doc.extends = append(doc.extends, name)
		}
	}
	for range random.IntN(3) {
		doc.rules = append(doc.rules, plainRule(t, random))
	}
	return doc
}

// plainRule is a random packageRules entry inside the plain form.
func plainRule(t *testing.T, random *rand.Rand) jsontext.Value {
	t.Helper()
	rule := map[string]jsontext.Value{}
	for _, name := range slices.Sorted(maps.Keys(formRuleKinds)) {
		if random.IntN(6) == 0 {
			rule[name] = valueOf(random, formRuleKinds[name], true)
		}
	}
	return encodedForm(t, rule)
}

func (d formDocument) render(t *testing.T) []byte {
	t.Helper()
	members := maps.Clone(d.members)
	if _, set := members["extends"]; !set {
		members["extends"] = encodedForm(t, d.extends)
	}
	if _, set := members["packageRules"]; !set && len(d.rules) > 0 {
		members["packageRules"] = encodedForm(t, d.rules)
	}
	return encodedForm(t, members)
}

// formMutations take a plain document outside the form: a member, a kind, a name in extends or a notation.
func formMutations(t *testing.T) map[string]func(*rand.Rand, formDocument) []byte {
	t.Helper()
	with := func(d formDocument, name string, value jsontext.Value) []byte {
		d.members = maps.Clone(d.members)
		d.members[name] = value
		return d.render(t)
	}
	ruled := func(random *rand.Rand, d formDocument, name string, value jsontext.Value) []byte {
		rule := map[string]jsontext.Value{"matchPackageNames": jsontext.Value(`["x"]`), name: value}
		d.rules = append(slices.Clone(d.rules), encodedForm(t, rule))
		return d.render(t)
	}
	listed := func(d formDocument, at int, name string) []byte {
		d.extends = slices.Insert(slices.Clone(d.extends), at, name)
		return d.render(t)
	}
	notation := func(random *rand.Rand, d formDocument) []byte {
		text := string(d.render(t))
		return []byte(pick(random, []string{"{// c\n" + text[1:], "/* c */" + text, text[:len(text)-1] + ",}",
			"{'x':1," + text[1:], "{x:1," + text[1:], `{"extends":[],` + text[1:], text + "{}", text + " x", "\ufeff" + text}))
	}
	return map[string]func(*rand.Rand, formDocument) []byte{
		"notation": notation,
		"member": func(random *rand.Rand, d formDocument) []byte {
			return with(d, pick(random, strangers), valueOf(random, "eE", random.IntN(2) == 0))
		},
		"kind": func(random *rand.Rand, d formDocument) []byte {
			name := pick(random, slices.Sorted(maps.Keys(formKinds)))
			return with(d, name, valueOf(random, formKinds[name], false))
		},
		"rule member": func(random *rand.Rand, d formDocument) []byte {
			return ruled(random, d, pick(random, strangers), valueOf(random, "eE", random.IntN(2) == 0))
		},
		"rule kind": func(random *rand.Rand, d formDocument) []byte {
			name := pick(random, slices.Sorted(maps.Keys(formRuleKinds)))
			return ruled(random, d, name, valueOf(random, formRuleKinds[name], false))
		},
		"rule that is none": func(random *rand.Rand, d formDocument) []byte {
			d.rules = append(slices.Clone(d.rules), jsontext.Value(pick(random, []string{`1`, `"x"`, `null`, `[]`})))
			return d.render(t)
		},
		"follower": func(random *rand.Rand, d formDocument) []byte {
			return listed(d, len(d.extends), pick(random, []string{"config:recommended", ":enableRenovate", "", "x",
				"docker:enableMajor", ":GitSignOff", ":gitSignOff ", "default:gitSignOff", ":semanticCommits(x)",
				renovateSharedPreset, "github>acme/renovate", ":group(github>acme/enabling, engine)"}))
		},
		"arguments": func(random *rand.Rand, d formDocument) []byte {
			return listed(d, 0, pick(random, []string{":timezone(Europe/Berlin)", "default:label(a)", "x("}))
		},
		"preset name": func(random *rand.Rand, d formDocument) []byte {
			d.extends = slices.Clone(d.extends)
			d.extends[slices.Index(d.extends, renovateSharedPreset)] = renovateSharedPreset + pick(random, []string{"#main", ":x", " ", "(x)", ".json"})
			return d.render(t)
		},
	}
}

// TestSharedPresetPlainFormProperty pins that no random member, kind, name or notation outside the plain form lets the
// preset count for the engine entry, and that every random document inside it does.
func TestSharedPresetPlainFormProperty(t *testing.T) {
	if !slices.Equal(slices.Sorted(maps.Keys(formKinds)), slices.Sorted(maps.Keys(plainMembers))) ||
		!slices.Equal(slices.Sorted(maps.Keys(formRuleKinds)), slices.Sorted(maps.Keys(plainRuleMembers))) {
		t.Fatal("the plain form has members this test does not state")
	}
	preset, err := decodeSharedPreset([]byte(presetFixture(t)), "acme/widgets")
	if err != nil {
		t.Fatal(err)
	}
	counts := func(data []byte) bool {
		if !namesSharedPreset(data) || outsidePlainForm(t.Context(), data) != "" {
			return false
		}
		owned, err := preset.entries(data, nil, "main")
		return err == nil && owned[1].covered()
	}
	mutations := formMutations(t)
	names := slices.Sorted(maps.Keys(mutations))
	random := rand.New(rand.NewPCG(20261225, 1))
	for i := range 6000 {
		document := plainDocument(t, random)
		if text := document.render(t); !counts(text) {
			t.Fatalf("a plain document does not count: %s", text)
		}
		name := names[i%len(names)]
		if text := mutations[name](random, document); counts(text) {
			t.Fatalf("%s: counted outside the form: %s", name, text)
		}
	}
}

// editedCase is a configuration with edited entries of adoption's: named are those the line names, verdict and part what
// the audit says.
type editedCase struct {
	name            string
	rules, managers []string
	named           []string
	verdict, part   string
}

func editedCases(t *testing.T) []editedCase {
	t.Helper()
	files := edited(t, writtenFilesEntry, `".devcontainer/Dockerfile.praetor"`, `".devcontainer/Dockerfile.praetor", "tools/own/package.json"`)
	engine := edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"tekmora/praetor/**", "acme/own-tool"`)
	short := edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)
	labelled := edited(t, writtenFilesEntry, `"enabled": false`, `"enabled": false, "labels": ["x"]`)
	pattern := edited(t, writtenPinEntry, `ya?ml$/"`, `ya?ml$/", "/^x$/"`)
	const byHand = "remove this one from customManagers by hand"
	return []editedCase{
		{"files and engine with an addition", []string{files, engine}, nil, []string{filesEntryName, engineEntryName}, "[PASS]", ""},
		{"engine short of a name", []string{short}, nil, []string{engineEntryName}, "[PASS]", ""},
		{"files entry that rules the preset out", []string{labelled, writtenEngineEntry}, []string{writtenPinEntry},
			[]string{filesEntryName}, "[PASS]", "does not count for the packageRules entries"},
		{"pin manager with a pattern more", nil, []string{pattern}, []string{pinEntryName}, "[FAIL]", byHand},
		{"pin manager for another branch", nil, []string{edited(t, writtenPinEntry, `"main"`, `"release-line"`)}, []string{pinEntryName}, "[PASS]", ""},
	}
}

// TestSharedPresetEditedEntriesStay pins that an edited entry of adoption's beside a preset with its effect stays as it is
// and is named, that a second adoption leaves the file as the first did, and what the audit says.
func TestSharedPresetEditedEntriesStay(t *testing.T) {
	for _, tc := range editedCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := servePreset(t, http.StatusOK, presetFixture(t))
			document := presetAdopter(tc.rules, tc.managers)
			got, report := reconcilePreset(ctx, t, presetRepository(t), document)
			kept := slices.DeleteFunc(presetWarnings(report), func(w string) bool { return !strings.Contains(w, " keeps ") })
			for _, name := range allEntries {
				if held := ownedEntries(t, document)[name]; slices.Contains(tc.named, name) && ownedEntries(t, got)[name] != held {
					t.Errorf("%s changed:\n%s", name, got)
				}
				if strings.Contains(strings.Join(kept, " "), name) != slices.Contains(tc.named, name) {
					t.Errorf("%s is named wrongly: %q", name, kept)
				}
			}
			line, err := AuditRenovateEngineBumps(ctx, presetHistory(t, "renovate.json", got, got), runningEngine)
			checkVerdict(t, line, err, tc.verdict, []string{tc.part})
		})
	}
}

// TestSharedPresetEditedEntriesUnread pins that a run that cannot read the preset rewrites no entry the next run would
// remove: it adds what is missing, and the next run removes that alone.
func TestSharedPresetEditedEntriesUnread(t *testing.T) {
	unread, _ := servePreset(t, http.StatusForbidden, "rate limit")
	read, _ := servePreset(t, http.StatusOK, presetFixture(t))
	tc := editedCases(t)[0]
	document := presetAdopter([]string{tc.rules[0], edited(t, writtenEngineEntry, `"tekmora/praetor/**"`, `"acme/own-tool"`)}, nil)
	root := presetRepository(t)
	first, report := reconcilePreset(unread, t, root, document)
	held := ownedEntries(t, document)
	for name, entry := range held {
		if ownedEntries(t, first)[name] != entry {
			t.Errorf("%s was rewritten:\n%s", name, first)
		}
	}
	if warned := strings.Join(presetWarnings(report), "\n"); !strings.Contains(warned, "does not rewrite it while") {
		t.Errorf("warnings %q", warned)
	}
	assertEntries(t, first, allEntries)
	second, _ := adoptOnce(read, t, root)
	if !maps.Equal(ownedEntries(t, second), held) {
		t.Errorf("want the edited entries alone:\n%s", second)
	}
}

// TestSharedPresetDeclinedStep pins that with renovate-ignore declined the audit judges a configuration as without the
// preset, reads nothing and says so.
func TestSharedPresetDeclinedStep(t *testing.T) {
	const manifest = "version: 1\nrepository:\n  owner: acme\n  name: widgets\nfacets:\n  - docs:seo-portal\n"
	for _, tc := range []struct {
		name, document, verdict string
	}{
		{"engine held, files missing", presetAdopter([]string{writtenEngineEntry}, nil), "[PASS]"},
		{"engine missing", presetAdopter(nil, nil), "[FAIL]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, reads := servePreset(t, http.StatusOK, mainPreset(t))
			root := presetHistory(t, "renovate.json", tc.document, tc.document)
			mustWrite(t, filepath.Join(root, manifestFile), manifest+"adoption:\n  decline: [renovate-ignore]\n")
			line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
			checkVerdict(t, line, err, tc.verdict, []string{"adoption.decline names renovate-ignore"})
			if reads.Load() != 0 {
				t.Error("a declined step read the preset")
			}
		})
	}
	ctx, _ := servePreset(t, http.StatusOK, mainPreset(t))
	root := presetHistory(t, "renovate.json", presetAdopter([]string{writtenEngineEntry}, nil), presetAdopter([]string{writtenEngineEntry}, nil))
	mustWrite(t, filepath.Join(root, manifestFile), manifest)
	line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
	checkVerdict(t, line, err, "[FAIL]", []string{filesEntryName})
}

// adviceFor runs the Renovate step over document in rel, which adoption does not write, and returns what it says.
func adviceFor(t *testing.T, preset, rel, document string) (string, string, *AdoptReport) {
	t.Helper()
	ctx, _ := servePreset(t, http.StatusOK, preset)
	root := presetRepository(t)
	mustWrite(t, filepath.Join(root, rel), document)
	s := &adoptSession{repoPath: root, report: &AdoptReport{}}
	if err := reconcileRenovateIgnore(ctx, s); err != nil {
		t.Fatal(err)
	}
	return root, strings.Join(s.report.Warnings, " "), s.report
}

// TestSharedPresetByHandJSON5 pins that for a file adoption does not write the advice names each missing entry, the pin
// manager too, and that following it passes the audit.
func TestSharedPresetByHandJSON5(t *testing.T) {
	noPin := edited(t, presetFixture(t), "track the engine default branch", "follow")
	for _, rel := range []string{"renovate.json5", "renovate.jsonc"} {
		t.Run(rel, func(t *testing.T) {
			document := presetAdopter(nil, nil)
			root, advice, _ := adviceFor(t, noPin, rel, document)
			_, list, found := strings.Cut(advice, "add these entries to customManagers: ")
			if !found || strings.Contains(advice, "packageRules") || strings.Contains(advice, "nothing to add") {
				t.Fatalf("advice %q", advice)
			}
			mustWrite(t, filepath.Join(root, rel), edited(t, document, "\n}\n", ",\n  \"customManagers\": "+list+"\n}\n"))
			ctx, _ := servePreset(t, http.StatusOK, noPin)
			line, err := AuditRenovateEngineBumps(ctx, root, runningEngine)
			checkVerdict(t, line, err, "[PASS]", nil)
			_, commented, _ := adviceFor(t, noPin, rel, "// ours\n"+document)
			for _, part := range []string{renovateRuleDescription, renovateEngineDescription, renovatePinDescription, "strict JSON"} {
				if !strings.Contains(commented, part) {
					t.Errorf("the advice on a commented file lacks %q: %s", part, commented)
				}
			}
			_, none, report := adviceFor(t, presetFixture(t), rel, document)
			if none != "" || !strings.Contains(lastDetails(report), "no entry is missing") {
				t.Errorf("warnings %q, details %q", none, lastDetails(report))
			}
		})
	}
}

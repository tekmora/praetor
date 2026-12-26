// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/buildid"
	"github.com/cordanaLLM/praetor/internal/config"
)

// engineVerdict is what EngineTexts says of one text at one path.
type engineVerdict struct {
	engine bool
	note   string
}

// verdictOf asks check about text at rel.
func verdictOf(t *testing.T, check func(string, []byte) (bool, string, error), rel, text string) engineVerdict {
	t.Helper()
	engine, note, err := check(rel, []byte(text))
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return engineVerdict{engine: engine, note: note}
}

// engineTextsOf is EngineTexts for repo.
func engineTextsOf(t *testing.T, repo string) func(string, []byte) (bool, string, error) {
	t.Helper()
	check, err := EngineTexts(t.Context(), repo)
	if err != nil {
		t.Fatal(err)
	}
	return check
}

// adoptedGoRepo adopts a Go repository under framework with every default facet and the REUSE declaration.
func adoptedGoRepo(t *testing.T, name string) string {
	t.Helper()
	repo := newTestRepo(t, name)
	writeStaged(t, repo, map[string]string{
		"go.mod": "module example.test/w\n\ngo 1.27\n", "cmd/w/main.go": "package main\n\nfunc main() {}\n", "REUSE.toml": "version = 1\n",
	})
	opts := AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo, Profile: "framework"}
	if _, err := Adopt(context.Background(), opts); err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	return repo
}

// earlierText names a text an earlier engine wrote at rel, kept as the fixture at file.
type earlierText struct{ rel, file string }

// earlierTexts is one earlier text per kind of record the engine keeps.
func earlierTexts() []earlierText {
	texts := []earlierText{
		{".github/workflows/praetor-docs.yml", "../../tools/markdownlint/testdata/prior/praetor-docs.before-concurrency.yml"},
		{".github/workflows/praetor-api.yml", "../../tools/apicompat/testdata/prior/praetor-api.before-concurrency.yml"},
		{"tools/figures/dist/loader.js", "testdata/managed-family/loader.c9bf497702.js"},
		{evasionHookFile, "testdata/evasion/before-privilege.block_evasion.py"},
		{checkpointScript, "testdata/checkpoint/checkpoint/promote-14.checkpoint.py"},
		{reuseWorkflowFile, "testdata/reuse-workflow/reuse-action-v6.yml"},
		{".github/workflows/ci.yml", "../flavor/testdata/ci-prior/go/520.txt"},
		{SecurityWorkflowPath, "../flavor/testdata/security-prior/go/1371.yml"},
		{"ruff.toml", "../flavor/testdata/ruff-prior/py311.ruff.toml"},
	}
	for _, fixture := range lintPriorFixtures {
		texts = append(texts, earlierText{fixture.rel, filepath.Join(fixture.dir, fixture.fixture)})
	}
	return texts
}

// TestEngineTexts_EarlierTexts_3D: an unedited text an earlier engine wrote is the engine's and noted so, in either line-ending style; the
// same text edited, with mixed endings or at another path is the repository's own.
func TestEngineTexts_EarlierTexts_3D(t *testing.T) {
	check := engineTextsOf(t, adoptedGoRepo(t, "earlier-texts"))
	for _, earlier := range earlierTexts() {
		text := strings.ReplaceAll(mustRead(t, filepath.FromSlash(earlier.file)), "\r\n", "\n")
		crlf := strings.ReplaceAll(text, "\n", "\r\n")
		for name, tc := range map[string]struct {
			rel, text string
			want      engineVerdict
		}{
			"as written":      {earlier.rel, text, engineVerdict{true, engineTextEarlier}},
			"CRLF checkout":   {earlier.rel, crlf, engineVerdict{true, engineTextEarlier}},
			"edited":          {earlier.rel, text + "# one line of the repository\n", engineVerdict{}},
			"mixed endings":   {earlier.rel, strings.Replace(text, "\n", "\r\n", 1), engineVerdict{}},
			"at another path": {"own/" + earlier.rel, text, engineVerdict{}},
		} {
			if got := verdictOf(t, check, tc.rel, tc.text); got != tc.want {
				t.Errorf("%s (%s), %s: %+v, want %+v", earlier.rel, earlier.file, name, got, tc.want)
			}
		}
	}
}

// TestEngineTexts_EarlierTextKeptByPlainAdopt: under a lock that pins another engine, plain adoption keeps an earlier managed text; the text
// is still the engine's.
func TestEngineTexts_EarlierTextKeptByPlainAdopt(t *testing.T) {
	repo := adoptedGoRepo(t, "earlier-kept")
	const rel = "tools/markdownlint/verify.mjs"
	text := strings.ReplaceAll(mustRead(t, "../../tools/markdownlint/testdata/prior/verify.review-round1.mjs.txt"), "\r\n", "\n")
	full := filepath.Join(repo, filepath.FromSlash(rel))
	mustWrite(t, full, text)
	pinLockVersion(t, repo, "v1.0.0")
	opts := AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo, Profile: "framework", Engine: buildid.Identity{Release: "v9.9.9"}}
	if _, err := Adopt(context.Background(), opts); err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	if mustRead(t, full) != text {
		t.Fatal("plain adoption replaced the earlier text, so this proves nothing")
	}
	if got := verdictOf(t, engineTextsOf(t, repo), rel, text); got != (engineVerdict{true, engineTextEarlier}) {
		t.Errorf("the kept earlier text: %+v", got)
	}
}

// pinLockVersion rewrites the pinned_version of repo's lock.
func pinLockVersion(t *testing.T, repo, version string) {
	t.Helper()
	path := filepath.Join(repo, config.LockFileName)
	lines := strings.Split(mustRead(t, path), "\n")
	for i := range lines {
		if strings.HasPrefix(lines[i], "pinned_version:") {
			lines[i] = "pinned_version: " + version
		}
	}
	mustWrite(t, path, strings.Join(lines, "\n"))
}

// secretsException is a HISS-12 entry of the manifest.
func secretsException() string {
	today := time.Now()
	return "exceptions:\n  - rule: HISS-12\n    path: creds.py\n    tool: generic-api-key\n    reason: planted test waiver\n    category: C\n" +
		"    entered: \"" + today.Format(time.DateOnly) + "\"\n    expires: \"" + today.AddDate(0, 0, 8).Format(time.DateOnly) + "\"\n"
}

// TestEngineTexts_SecretsExceptions_3D: security.yml rendered with the manifest's HISS-12 exception is the engine's text; once the manifest
// no longer declares it, an earlier one; with a line the engine does not render, the repository's own.
func TestEngineTexts_SecretsExceptions_3D(t *testing.T) {
	repo := adoptedGoRepo(t, "secrets-exception")
	manifest := filepath.Join(repo, manifestFile)
	plain := mustRead(t, manifest)
	mustWrite(t, manifest, plain+secretsException())
	opts := AdoptOptions{LockSourceRoot: newAdoptLockSource(t), Path: repo, Profile: "framework"}
	if _, err := Adopt(context.Background(), opts); err != nil {
		t.Fatalf("re-adopt: %v", err)
	}
	text := mustRead(t, filepath.Join(repo, filepath.FromSlash(SecurityWorkflowPath)))
	if !strings.Contains(text, "SECRETS_EXCEPTIONS") {
		t.Fatal("adoption rendered no exception into security.yml, so this proves nothing")
	}
	check := engineTextsOf(t, repo)
	if got := verdictOf(t, check, SecurityWorkflowPath, text); got != (engineVerdict{engine: true}) {
		t.Errorf("with the declared exception: %+v", got)
	}
	for name, edited := range map[string]string{
		"an edited env line":  strings.Replace(text, "SECRETS_EXCEPTIONS: ", "SECRETS_EXCEPTIONS:  ", 1),
		"an added line":       text + "# one line of the repository\n",
		"a second env member": strings.Replace(text, "          SECRETS_EXCEPTIONS", "          OWN: x\n          SECRETS_EXCEPTIONS", 1),
	} {
		if edited == text {
			t.Fatalf("%s: nothing was changed", name)
		}
		if got := verdictOf(t, check, SecurityWorkflowPath, edited); got.engine {
			t.Errorf("%s: %+v, want the repository's own", name, got)
		}
	}
	mustWrite(t, manifest, plain)
	if got := verdictOf(t, engineTextsOf(t, repo), SecurityWorkflowPath, text); got != (engineVerdict{true, engineTextEarlier}) {
		t.Errorf("after the exception left the manifest: %+v", got)
	}
}

// TestEngineTexts_ReuseGate_3D: the hosted REUSE gate is the engine's as written now, an earlier one for another default branch, and the
// repository's own once edited; an edited shared-licence caller does not end the check.
func TestEngineTexts_ReuseGate_3D(t *testing.T) {
	repo := adoptedGoRepo(t, "reuse-gate")
	check := engineTextsOf(t, repo)
	text := mustRead(t, filepath.Join(repo, filepath.FromSlash(reuseWorkflowFile)))
	other, err := reuseWorkflow("develop")
	if err != nil {
		t.Fatal(err)
	}
	byTag := strings.Replace(renderPluranoLicenceWorkflow("main", pluranoHoristesLicenceWorkflowSHA), "@"+pluranoHoristesLicenceWorkflowSHA, "@v1", 1)
	for name, tc := range map[string]struct {
		text string
		want engineVerdict
	}{
		"as written":             {text, engineVerdict{engine: true}},
		"another default branch": {other, engineVerdict{true, engineTextEarlier}},
		"edited":                 {text + "# one line of the repository\n", engineVerdict{}},
		"a caller pinned by tag": {byTag, engineVerdict{}},
		"a caller with mixed line endings": {
			strings.Replace(renderPluranoLicenceWorkflow("main", pluranoHoristesLicenceWorkflowSHA), "\n", "\r\n", 1), engineVerdict{},
		},
		"a caller of the shared workflow": {
			renderPluranoLicenceWorkflow("main", pluranoHoristesLicenceWorkflowSHA), engineVerdict{true, engineTextEarlier},
		},
	} {
		if got := verdictOf(t, check, reuseWorkflowFile, tc.text); got != tc.want {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}
}

// TestEngineTexts_Remedy_3D: an edited file at a path whose earlier texts the engine does not record says what ends a finding in it, and doing
// that makes it the engine's again; an edited file at a path with records says nothing.
func TestEngineTexts_Remedy_3D(t *testing.T) {
	repo := adoptedGoRepo(t, "remedy")
	source := newAdoptLockSource(t)
	check := engineTextsOf(t, repo)
	for _, rel := range []string{".github/workflows/ci.yml", ".github/workflows/praetor-docs.yml", reuseWorkflowFile, engineLauncherFile} {
		edited := mustRead(t, filepath.Join(repo, filepath.FromSlash(rel))) + "# one line of the repository\n"
		if got := verdictOf(t, check, rel, edited); got != (engineVerdict{}) {
			t.Errorf("%s: %+v, want the repository's own without a note", rel, got)
		}
	}
	const command = "delete it, then run `praetorctl adopt`"
	for _, rel := range []string{"tools/secrets/gate/main.go", "lua/standards.lua", ".nvim.lua"} {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		edited := mustRead(t, full) + "\n// one line of the repository\n"
		got := verdictOf(t, check, rel, edited)
		if got.engine || !strings.Contains(got.note, "records no earlier text") || !strings.HasSuffix(got.note, command) {
			t.Errorf("%s: %+v, want the note to end with %q", rel, got, command)
		}
		mustWrite(t, full, edited)
		removeFiles(t, repo, []string{rel})
		if _, err := Adopt(context.Background(), AdoptOptions{LockSourceRoot: source, Path: repo, Profile: "framework"}); err != nil {
			t.Fatalf("%s: adopt: %v", rel, err)
		}
		if got := verdictOf(t, engineTextsOf(t, repo), rel, mustRead(t, full)); got != (engineVerdict{engine: true}) {
			t.Errorf("%s after the remedy: %+v, want the current engine text", rel, got)
		}
	}
}

// TestEngineTexts_Boundary_DeclinedSince: the files of a facet or a profile the manifest no longer declares stay the engine's.
func TestEngineTexts_Boundary_DeclinedSince(t *testing.T) {
	repo := adoptedGoRepo(t, "declined-since")
	texts := map[string]string{}
	for _, rel := range []string{"tools/markdownlint/verify.mjs", ".github/workflows/praetor-docs.yml", ".github/workflows/ci.yml"} {
		texts[rel] = mustRead(t, filepath.Join(repo, filepath.FromSlash(rel)))
	}
	mustWrite(t, filepath.Join(repo, manifestFile), "version: 1\nrepository:\n  owner: acme\n  name: declined-since\nprofiles: [os-image]\n")
	check := engineTextsOf(t, repo)
	for rel, text := range texts {
		if got := verdictOf(t, check, rel, text); !got.engine {
			t.Errorf("%s: %+v, want the engine's", rel, got)
		}
	}
}

// TestEngineTexts_AdoptionValues_3D: a file that differs from the engine's text only in a value adoption takes from outside the text stays
// engine text; the same file with another line changed is the repository's own.
func TestEngineTexts_AdoptionValues_3D(t *testing.T) {
	repo := adoptedGoRepo(t, "adoption-values")
	check := engineTextsOf(t, repo)
	for _, rel := range []string{".github/workflows/praetor-docs.yml", ".github/workflows/praetor-api.yml", reuseWorkflowFile} {
		text := mustRead(t, filepath.Join(repo, filepath.FromSlash(rel)))
		branch := strings.Replace(text, "branches: ['main']", "branches: ['mine']", 1)
		if branch == text {
			t.Fatalf("%s names no push branch, so this proves nothing", rel)
		}
		if got := verdictOf(t, check, rel, branch); got != (engineVerdict{true, engineTextEarlier}) {
			t.Errorf("%s with another push branch: %+v", rel, got)
		}
		if got := verdictOf(t, check, rel, branch+"# one line of the repository\n"); got.engine {
			t.Errorf("%s with another push branch and an added line: %+v", rel, got)
		}
	}
	caller := renderPluranoLicenceWorkflow("main", pluranoHoristesLicenceWorkflowSHA)
	for name, edited := range map[string]string{
		"commit":  strings.Replace(caller, pluranoHoristesLicenceWorkflowSHA, strings.Repeat("ab", 20), 1),
		"comment": strings.Replace(caller, "# "+pluranoHoristesPinBranch+"\n", "# held back\n", 1),
	} {
		if got := verdictOf(t, check, reuseWorkflowFile, edited); edited == caller || got != (engineVerdict{true, engineTextEarlier}) {
			t.Errorf("caller with another %s: %+v", name, got)
		}
	}
}

// gateOwnerCase is one repository by its origin owner (none when empty) and manifest owner, and whether adoption writes the caller there.
type gateOwnerCase struct {
	name, origin, manifest string
	caller                 bool
}

// TestEngineTexts_ReuseGateOwner_3D: the owner whose gate counts as current is the origin remote's, and the manifest's only without one, as
// adoption chooses it.
func TestEngineTexts_ReuseGateOwner_3D(t *testing.T) {
	for _, tc := range []gateOwnerCase{
		{"origin plurano over manifest", "plurano", "acme", true},
		{"origin over manifest plurano", "acme", "plurano", false},
		{"manifest without an origin", "", "plurano", true},
	} {
		t.Run(tc.name, func(t *testing.T) { assertGateOwner(t, tc) })
	}
}

// assertGateOwner asks about both gates in the repository of tc.
func assertGateOwner(t *testing.T, tc gateOwnerCase) {
	t.Helper()
	repo := newTestRepo(t, "gate-owner")
	if tc.origin == "" {
		mustWrite(t, filepath.Join(repo, ".git", "config"), "[core]\n\trepositoryformatversion = 0\n")
	} else {
		writeOriginRemote(t, repo, "https://github.com/"+tc.origin+"/gate-owner.git")
	}
	mustWrite(t, filepath.Join(repo, manifestFile),
		"version: 1\nrepository:\n  owner: "+tc.manifest+"\n  name: gate-owner\nprofiles: [framework]\n")
	copied, err := reuseWorkflow("main")
	if err != nil {
		t.Fatal(err)
	}
	current, other := copied, renderPluranoLicenceWorkflow("main", pluranoHoristesLicenceWorkflowSHA)
	if tc.caller {
		current, other = other, current
	}
	check := engineTextsOf(t, repo)
	if got := verdictOf(t, check, reuseWorkflowFile, current); got != (engineVerdict{engine: true}) {
		t.Errorf("the gate adoption writes here: %+v", got)
	}
	if got := verdictOf(t, check, reuseWorkflowFile, other); got != (engineVerdict{true, engineTextEarlier}) {
		t.Errorf("the other gate: %+v", got)
	}
}

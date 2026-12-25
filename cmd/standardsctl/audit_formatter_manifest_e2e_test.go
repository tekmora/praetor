// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// oversizedManifestValue pads a package manifest past the 1 MiB adoption reads.
var oversizedManifestValue = strings.Repeat("a", 1<<20)

// manifestForm is one package manifest that declares no Prettier: one adoption cannot read,
// which it warns about, or one whose "prettier" key is null.
type manifestForm struct {
	file, content string
	plant         func(t *testing.T, root, file string)
	unreadable    bool
	// refused marks a form adoption rejected before the key was looked for: its verification
	// discovery reads package.json. Such a form is planted after adoption.
	refused bool
}

// plantOversizedManifest writes a manifest past the size adoption reads.
func plantOversizedManifest(t *testing.T, root, file string) {
	t.Helper()
	writeFixtureFile(t, root, file, `{"name":"a","x":"`+oversizedManifestValue+`"}`)
}

// plantManifestFolder puts a folder in the place of the manifest.
func plantManifestFolder(t *testing.T, root, file string) {
	t.Helper()
	writeFixtureFile(t, root, file+"/keep", "x\n")
}

// plantManifestLinkedOut links the manifest to a file outside the repository.
func plantManifestLinkedOut(t *testing.T, root, file string) {
	t.Helper()
	outside := filepath.Join(t.TempDir(), file)
	writeFixtureFile(t, filepath.Dir(outside), file, "{}\n")
	if err := os.Symlink(outside, filepath.Join(root, file)); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
}

var manifestForms = map[string]manifestForm{
	"package.json over 1 MiB": {file: "package.json", content: `{"name":"a","x":"` + oversizedManifestValue + `"}`, unreadable: true,
		plant: plantOversizedManifest, refused: true},
	"package.yaml over 1 MiB": {file: "package.yaml", content: "name: a\nx: " + oversizedManifestValue + "\n", unreadable: true},
	"package.json folder":     {file: "package.json", plant: plantManifestFolder, unreadable: true},
	"package.yaml folder":     {file: "package.yaml", plant: plantManifestFolder, unreadable: true},
	"package.json linked out": {file: "package.json", plant: plantManifestLinkedOut, unreadable: true, refused: true},
	"package.yaml linked out": {file: "package.yaml", plant: plantManifestLinkedOut, unreadable: true},
	"package.json null key":   {file: "package.json", content: `{"name":"a","prettier":null}`},
	"package.yaml null key":   {file: "package.yaml", content: "name: a\nprettier:\n"},
}

func (f manifestForm) fixture() formatterFixture {
	fixture := formatterFixture{name: "go-manifest", args: []string{"--profile", "framework"}, unconfigured: true,
		files: map[string]string{"go.mod": "module example.org/app\n\ngo 1.27\n", "main.go": "package main\n\nfunc main() {}\n"}}
	if f.refused {
		return fixture
	}
	if f.plant == nil {
		fixture.files[f.file] = f.content
		return fixture
	}
	fixture.plant = func(t *testing.T, root string) {
		t.Helper()
		f.plant(t, root, f.file)
	}
	return fixture
}

// assertManifestWarnings fails unless out warns exactly once about an unreadable form, and not
// at all about a readable one.
func assertManifestWarnings(t *testing.T, command string, form manifestForm, out string) {
	t.Helper()
	want := 0
	if form.unreadable {
		want = 1
	}
	named := strings.Count(out, form.file+" cannot be read, so it declares no Prettier")
	if all := strings.Count(out, "declares no Prettier"); named != want || all != want {
		t.Errorf("%s: %d warnings naming %s and %d in all, want %d:\n%s", command, named, form.file, all, want, out)
	}
}

// Boundary (#371): a package manifest adoption cannot read, or with a null "prettier" key,
// declares no Prettier. Adoption and audit go on as before the key was looked for, write no
// .prettierignore, and name an unreadable manifest and the reason once. A form adoption already
// refused for another reason is planted in an adopted tree and judged by the documentation gate.
func TestAdoptedFormatterInventory_ManifestDeclaresNoPrettier(t *testing.T) {
	t.Parallel()
	for name, form := range manifestForms {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			repo := newFormatterRepo(t, form.fixture())
			code, out := repo.praetorctlIn(t, repo.adopt...)
			if code != 0 {
				t.Fatalf("adopt: exit %d\n%s", code, out)
			}
			if form.refused {
				form.plant(t, repo.root, form.file)
			} else {
				assertManifestWarnings(t, "adopt", form, out)
			}
			if util.FileExists(filepath.Join(repo.root, adopt.FormatterIgnoreFile)) {
				t.Errorf("adoption wrote %s", adopt.FormatterIgnoreFile)
			}
			repo.git(t, "add", "-A")
			auditManifestForm(t, repo, name, form)
		})
	}
}

// inProcessAudit lets one parallel case at a time collect the standard output of this process.
var inProcessAudit sync.Mutex

// auditManifestForm audits the adopted repository. A package.json folder, oversized file or
// outside link already fails the Renovate gate, which reads it too, so those forms run the
// documentation gate alone, the one that looks for Prettier.
func auditManifestForm(t *testing.T, repo adoptedFormatterRepo, name string, form manifestForm) {
	t.Helper()
	if !form.refused && name != "package.json folder" {
		code, out := repo.praetorctlIn(t, "audit", "--offline")
		if code != 0 {
			t.Fatalf("audit: exit %d\n%s", code, out)
		}
		assertManifestWarnings(t, "audit", form, out)
		return
	}
	inProcessAudit.Lock() // both calls below collect the standard output of this process
	defer inProcessAudit.Unlock()
	effective, err := auditManifestAndLockfileQuiet(t, repo.root)
	if err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error {
		return auditDocumentationGate(t.Context(), effective.Manifest, repo.root, effective.Policy.BranchProtection)
	})
	if err != nil {
		t.Fatalf("documentation gate: %v\n%s", err, out)
	}
	assertManifestWarnings(t, "documentation gate", form, out)
}

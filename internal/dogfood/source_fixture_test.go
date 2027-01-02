// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dogfood

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// sourceFixtureFiles names what adoption reads from its lock source: the pinned catalog, the checkpoint scripts with their
// launcher, the register skills and the module files. requireSameAdoption fails when the list lacks one that adoption installs.
var sourceFixtureFiles = []string{".standards.yaml", ".standards.lock", ".config/archetypes", ".config/lefthook",
	".agents/skills", "go.mod", "go.sum", "tools/lint/go.mod", "LICENSE"}

// sourceFixtureRoot is the folder of sourceFixture once it is built.
var sourceFixtureRoot struct {
	sync.Mutex
	path string
}

// sourceCheckout is the root of this checkout.
func sourceCheckout(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// sourceFixture is the Praetor source the public loops of this package adopt from, built once and only read. It holds
// sourceFixtureFiles of this checkout and one main package in place of the build source. Adoption parses the whole build source
// three times and compresses it for the DevContainer bootstrap, in the plan and again in the first attempt: nine tenths of the
// time of a loop, for work of internal/devcontainer. TestRunPublicLoopAppliesAndRechecksImmutableFixture still does all of it.
func sourceFixture(t *testing.T) string {
	t.Helper()
	sourceFixtureRoot.Lock()
	defer sourceFixtureRoot.Unlock()
	if sourceFixtureRoot.path != "" {
		return sourceFixtureRoot.path
	}
	shared, err := sharedFolder()
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.MkdirTemp(shared, "source-") // a folder of its own, so a build that failed half way leaves the next one free
	if err != nil {
		t.Fatal(err)
	}
	checkout := sourceCheckout(t)
	listed := testsupport.RunFixtureGit(t, checkout, append([]string{"ls-files", "-z", "--"}, sourceFixtureFiles...))
	files := fstest.MapFS{"cmd/standardsctl/main.go": {Data: []byte("package main\n\nfunc main() {}\n")}}
	for name := range strings.SplitSeq(strings.TrimRight(listed, "\x00"), "\x00") {
		files[name] = &fstest.MapFile{Data: []byte(publicRead(t, filepath.Join(checkout, filepath.FromSlash(name))))}
	}
	if err := os.CopyFS(root, files); err != nil {
		t.Fatalf("copy the source fixture: %v", err)
	}
	testsupport.InitGitRepoWithOrigin(t, root, "")
	sourceFixtureRoot.path = root
	return root
}

// adoptedBundle is the folder below which adoption from two sources differs in content: the bootstrap holds the build source
// and its digest, and even the number of archive frames follows the source.
const adoptedBundle, adoptedFrame = ".devcontainer/", ".devcontainer/praetor-source."

// adoptedBaseline records the time and the commit beside the findings.
const adoptedBaseline = ".standards-baseline.json"

// adoptedManifest holds the day each exception of adoption expires on, and manifestExpiry finds it.
const adoptedManifest = ".standards.yaml"

var manifestExpiry = regexp.MustCompile(`(?m)^(\s+expires: )"\d{4}-\d{2}-\d{2}"$`)

// requireSameAdoption adopts the upstream of opts again, from sourceFixture, and refuses a difference between the files that
// leaves and the files of adopted, which came from this checkout. Below adoptedBundle the names count, of the baseline the
// findings, of the manifest all but the days, of every other file the content.
func requireSameAdoption(t *testing.T, opts PublicLoopOptions, adopted string) {
	t.Helper()
	opts.SourceRoot, opts.ArtifactDir = sourceFixture(t), filepath.Join(t.TempDir(), "evidence")
	report, err := RunPublicLoop(t.Context(), opts)
	if err != nil || !report.Verified {
		t.Fatalf("adoption from the source fixture: %v (%+v)", err, report)
	}
	again := report.Results[0].Checkout
	if missing, added, changed := treeDifference(adoptedTree(t, adopted), adoptedTree(t, again)); len(missing)+len(added)+len(changed) > 0 {
		t.Errorf("adoption from the source fixture leaves out %q, adds %q and changes %q", missing, added, changed)
	}
	if want, got := adoptedFindings(t, adopted), adoptedFindings(t, again); !reflect.DeepEqual(got, want) {
		t.Errorf("adoption from the source fixture records %+v, want %+v", got, want)
	}
}

// adoptedTree is the tree adoption left in dir without the archive frames, of which it has to hold the first.
func adoptedTree(t *testing.T, dir string) publicTree {
	t.Helper()
	tree, err := snapshotPublicTree(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if tree[adoptedFrame+"000.b64"] == "" {
		t.Errorf("%s: no bootstrap was captured", dir)
	}
	maps.DeleteFunc(tree, func(name, _ string) bool { return strings.HasPrefix(name, adoptedFrame) })
	tree[adoptedManifest] = undatedEntry(tree[adoptedManifest], publicRead(t, filepath.Join(dir, adoptedManifest)))
	return tree
}

// undatedEntry is the entry of a manifest in a publicTree with text, the days left out, in place of its digest. The mode stays, and so does the
// whole entry of a link.
func undatedEntry(entry, text string) string {
	mode, _, _ := strings.Cut(entry, ":")
	if mode == "symlink" {
		return entry
	}
	return mode + ":" + undatedManifest(text)
}

// undatedManifest is text without the days its exceptions expire on: adoption counts them from the day it runs.
func undatedManifest(text string) string {
	return manifestExpiry.ReplaceAllString(text, "${1}a day")
}

// Planted: two adoptions with midnight between them counted as different. Negative: any other difference still counts, one of the mode and a
// link in place of the file included.
func TestAdoptedTree_LeavesOutTheDaysAlone(t *testing.T) {
	const first = "exceptions:\n  - rule: \"HISS-11\"\n    reason: \"until 2027-04-01\"\n    expires: \"2027-04-01\"\n"
	entry := func(text string, change func(path string) error) string {
		dir := t.TempDir()
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
		if err := os.Mkdir(filepath.Join(dir, ".devcontainer"), 0o700); err != nil {
			t.Fatal(err)
		}
		publicWrite(t, filepath.Join(dir, filepath.FromSlash(adoptedFrame+"000.b64")), "frame", 0o600)
		manifest := filepath.Join(dir, adoptedManifest)
		publicWrite(t, manifest, text, 0o600)
		if change != nil {
			if err := change(manifest); err != nil {
				t.Fatal(err)
			}
		}
		return adoptedTree(t, dir)[adoptedManifest]
	}
	want := entry(first, nil)
	if got := entry(strings.Replace(first, `expires: "2027-04-01"`, `expires: "2027-04-02"`, 1), nil); got != want {
		t.Errorf("another day: %s", got)
	}
	for _, other := range []string{strings.Replace(first, "HISS-11", "HISS-10", 1), strings.Replace(first, "until 2027-04-01", "until 2027-04-02", 1),
		strings.Replace(first, `    expires: "2027-04-01"`+"\n", "", 1)} {
		if entry(other, nil) == want {
			t.Errorf("no difference seen in %s", other)
		}
	}
	if runtime.GOOS == "windows" {
		return // no execute bit, and a link needs a right of its own
	}
	// Two links to files of the same text are as different as their targets.
	linked := func(target string) string {
		return entry(first, func(path string) error {
			return errors.Join(os.Rename(path, path+target), os.Symlink(adoptedManifest+target, path))
		})
	}
	if linked(".one") == linked(".two") {
		t.Error("another target of a link is not seen")
	}
	for name, change := range map[string]func(string) error{
		"mode": func(path string) error { return os.Chmod(path, 0o400) },
		"link": func(path string) error {
			return errors.Join(os.Rename(path, path+".own"), os.Symlink(adoptedManifest+".own", path))
		},
	} {
		if entry(first, change) == want {
			t.Errorf("another %s is not seen", name)
		}
	}
}

// adoptedFindings are the findings of the baseline adoption left in dir.
func adoptedFindings(t *testing.T, dir string) []baseline.Infraction {
	t.Helper()
	recorded, err := baseline.LoadBaseline(filepath.Join(dir, adoptedBaseline))
	if err != nil {
		t.Fatal(err)
	}
	return recorded.Infractions
}

// treeDifference names what got lacks of want, what it adds, and which content differs where content is compared.
func treeDifference(want, got publicTree) (missing, added, changed []string) {
	for _, name := range slices.Sorted(maps.Keys(want)) {
		digest, ok := got[name]
		switch {
		case !ok:
			missing = append(missing, name)
		case digest != want[name] && name != adoptedBaseline && !strings.HasPrefix(name, adoptedBundle):
			changed = append(changed, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(got)) {
		if _, ok := want[name]; !ok {
			added = append(added, name)
		}
	}
	return missing, added, changed
}

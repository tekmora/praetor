// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package needs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// revisionCases are the states of a checkout with one commit, and the end of the line that names each.
func revisionCases(t *testing.T) []revisionCase {
	type git = func(in string, args ...string)
	return []revisionCase{
		{"clean tag", "", func(root string, run git) { run(root, "tag", "v1.2.3") }, ", tag v1.2.3, clean tree"},
		{"annotated tag", "", func(root string, run git) { run(root, "tag", "-a", "-m", "release", "v1.2.3") }, ", tag v1.2.3, clean tree"},
		{"changed file", "", func(root string, run git) {
			run(root, "tag", "v1.2.3")
			writeRepoFile(t, filepath.Join(root, "requirements.txt"), "flask\n")
		}, ", tag v1.2.3, changed tree"},
		{"new file", "", func(root string, run git) {
			run(root, "tag", "v1.2.3")
			writeRepoFile(t, filepath.Join(root, "new.txt"), "new\n")
		}, ", tag v1.2.3, changed tree"},
		{"nested tag only", "", func(root string, run git) { run(root, "tag", "core/v0.14.2") }, ", no version tag of the root module, clean tree"},
		{"nested tag beside the root tag", "", func(root string, run git) {
			run(root, "tag", "core/v9.0.0")
			run(root, "tag", "v1.2.3")
		}, ", tag v1.2.3, clean tree"},
		{"release above its candidate", "", func(root string, run git) {
			run(root, "tag", "v1.10.0-rc.1")
			run(root, "tag", "v1.10.0")
			run(root, "tag", "v1.9.0")
		}, ", tag v1.10.0, clean tree"},
		{"release without the letter above one with it", "", func(root string, run git) {
			run(root, "tag", "v1.0.0")
			run(root, "tag", "2.0.0")
			run(root, "tag", "v2.0.0-rc.1")
		}, ", tag 2.0.0, clean tree"},
		{"release with the letter above one without it", "", func(root string, run git) {
			run(root, "tag", "9.0.0")
			run(root, "tag", "v10.0.0")
		}, ", tag v10.0.0, clean tree"},
		{"one version under two names", "", func(root string, run git) {
			run(root, "tag", "1.0.0")
			run(root, "tag", "v1.0.0")
			run(root, "tag", "v1.0.0+zzz")
		}, ", tag v1.0.0, clean tree"},
		{"the lowest version", "", func(root string, run git) { run(root, "tag", "v0.0.0") }, ", tag v0.0.0, clean tree"},
		{"a date that is no version", "", func(root string, run git) { run(root, "tag", "v2024.01.15") }, ", no version tag of the root module, clean tree"},
		{"tag of an earlier commit", "", func(root string, run git) {
			run(root, "tag", "v1.2.3")
			run(root, "commit", "-q", "--allow-empty", "-m", "later")
		}, ", no version tag of the root module, clean tree"},
		{"other tag", "", func(root string, run git) { run(root, "tag", "nightly") }, ", no version tag of the root module, clean tree"},
		{"ignored file", "", func(root string, run git) {
			run(root, "tag", "v1.2.3")
			writeRepoFile(t, filepath.Join(root, ".git", "info", "exclude"), "built.txt\n")
			writeRepoFile(t, filepath.Join(root, "built.txt"), "built\n")
		}, ", tag v1.2.3, clean tree"},
		{"tag with a space of another kind", "", func(root string, run git) { run(root, "tag", "core\u00a0v9.9.9") }, ", no version tag of the root module, clean tree"},
		{"folder below the root", "core", func(root string, run git) { run(root, "tag", "v1.2.3") }, ", no version tag of the root module, clean tree"},
	}
}

// versionTagCases are tags of which another one is easily taken for the highest version.
func versionTagCases() []revisionCase {
	type git = func(in string, args ...string)
	return []revisionCase{
		{"space of another kind around a tag", "", func(root string, run git) {
			run(root, "tag", "\u00a0v9.0.0")
			run(root, "tag", "v8.0.0\u00a0")
			run(root, "tag", "v1.0.0")
		}, ", tag v1.0.0, clean tree"},
		{"number no int holds", "", func(root string, run git) {
			run(root, "tag", "v1.0.0")
			run(root, "tag", "v1.99999999999999999999.0")
		}, ", version tag not read, clean tree (a version tag has a number that is too large to compare)"},
		{"long prereleases", "", func(root string, run git) {
			run(root, "tag", "v1.0.0-"+strings.Repeat("a.", 32)+"1")
			run(root, "tag", "v1.0.0-"+strings.Repeat("a.", 32)+"2")
			run(root, "tag", "v1.0.0-99999999999999999999")
		}, ", tag v1.0.0-" + strings.Repeat("a.", 32) + "2, clean tree"},
	}
}

// unreadRevisionCases are the states in which git cannot tell the tags or the tree, or would run a command to tell the tree.
func unreadRevisionCases(t *testing.T) []revisionCase {
	type git = func(in string, args ...string)
	return []revisionCase{
		{"clean filter", "", func(root string, run git) {
			run(root, "tag", "v1.2.3")
			writeRepoFile(t, filepath.Join(root, ".git", "info", "attributes"), "*.txt filter=planted\n")
			run(root, "config", "filter.planted.clean", "false")
		}, ", tag v1.2.3, tree not compared (the checkout has a clean or process filter, which is not run)"},
		{"clean filter that works", "", func(root string, run git) {
			writeRepoFile(t, filepath.Join(root, ".git", "info", "attributes"), "*.txt filter=planted\n")
			run(root, "config", "filter.planted.clean", "cat")
		}, ", no version tag of the root module, tree not compared (the checkout has a clean or process filter, which is not run)"},
		{"damaged index", "", func(root string, _ git) {
			writeRepoFile(t, filepath.Join(root, ".git", "index"), "damaged\n")
		}, ", no version tag of the root module, tree not compared (git could not compare the working tree)"},
		{"unreadable tag and filter", "", func(root string, run git) {
			writeRepoFile(t, filepath.Join(root, ".git", "info", "attributes"), "*.txt filter=planted\n")
			run(root, "config", "filter.planted.clean", "cat")
			writeRepoFile(t, filepath.Join(root, ".git", "refs", "tags", "v9.0.0"), strings.Repeat("1", 40)+"\n")
		}, ", version tag not read, tree not compared (git could not list the tags, and " +
			"the checkout has a clean or process filter, which is not run)"},
		{"unreadable tag", "", func(root string, run git) {
			run(root, "tag", "v1.2.3")
			writeRepoFile(t, filepath.Join(root, ".git", "refs", "tags", "v9.0.0"), strings.Repeat("1", 40)+"\n")
		}, ", version tag not read, clean tree (git could not list the tags)"},
		{"tags in columns", "", func(root string, run git) {
			run(root, "config", "column.ui", "always")
			run(root, "tag", "v1.2.3")
			run(root, "tag", "v1.3.0")
		}, ", tag v1.3.0, clean tree"},
		{"submodule", "", func(root string, run git) {
			run(root, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("1", 40)+",mod")
		}, ", no version tag of the root module, tree not compared (the checkout has submodules, which are not compared)"},
	}
}

// revisionCase prepares a checkout, inspects the folder below its root and expects the line to end with want.
type revisionCase struct {
	name, folder string
	prepare      func(root string, run func(in string, args ...string))
	want         string
}

// The report names commit, root module tag and tree state of a framework checkout. The tag of a nested module is no tag of the root, and
// a checkout git cannot tell anything about is no error. The statement on compatibility is the same in every case.
func TestInspectFramework_Revision(t *testing.T) {
	for _, tc := range slices.Concat(revisionCases(t), versionTagCases(), unreadRevisionCases(t)) {

		t.Run(tc.name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "framework")
			writeRepoFile(t, filepath.Join(root, "core", "core.txt"), "core\n")
			run := identityCheckout(t, root, "", "")
			run(root, "add", ".")
			run(root, "commit", "-q", "-m", "init")
			tc.prepare(root, run)
			index, header := inspectedHeader(t, filepath.Join(root, tc.folder))
			if index.Revision == nil || !strings.Contains(header, "\nFramework source: commit "+index.Revision.Commit+tc.want+"\n") {
				t.Errorf("want %q, unread %q:\n%s", tc.want, index.RevisionUnread, header)
			}
		})
	}
}

// A checkout reached through a linked folder is the root of its repository all the same, so its tag counts.
func TestInspectFramework_RevisionThroughALink(t *testing.T) {
	root := filepath.Join(t.TempDir(), "framework")
	run := identityCheckout(t, root, "", "")
	run(root, "add", ".")
	run(root, "commit", "-q", "-m", "init")
	run(root, "tag", "v1.2.3")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(filepath.Dir(root), link); err != nil {
		t.Skipf("no link on this host: %v", err)
	}
	if index, header := inspectedHeader(t, filepath.Join(link, "framework")); index.Revision == nil || index.Revision.Tag != "v1.2.3" {
		t.Errorf("%+v\n%s", index.Revision, header)
	}
}

// What git could not tell stands on one line that holds no folder of the host, however the checkout was given and whatever git said.
func TestInspectFramework_RevisionUnreadNamesNoFolder(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "framework")
	writeRepoFile(t, filepath.Join(root, "core", "core.txt"), "core\n")
	identityCheckout(t, root, "", "")
	writeRepoFile(t, filepath.Join(root, ".git", "config"), "[core\n")
	given := []string{root, root + string(filepath.Separator), ".", filepath.Join(root, "core"), "core"}
	if link := filepath.Join(t.TempDir(), "link"); os.Symlink(base, link) == nil {
		given = append(given, filepath.Join(link, "framework"))
	}
	t.Chdir(root)
	for _, checkout := range given {
		_, header := inspectedHeader(t, checkout)
		if want := "\nFramework source: revision not read (git could not read the commit)\n"; !strings.Contains(header, want) {
			t.Errorf("%s: want %q:\n%s", checkout, want, header)
		}
	}
	t.Setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
	writeRepoFile(t, filepath.Join(root, ".git", "config"), "[core]\n\trepositoryformatversion = 0\n")
	if _, header := inspectedHeader(t, root); strings.Contains(header, "safe.directory") || strings.Contains(header, base) {
		t.Errorf("the words of git are in the report:\n%s", header)
	}
}

// Planted: a commit made while the tree is compared. The tree of the new commit is clean, and nothing says so about the commit that was read.
func TestFrameworkTree_AnotherCommitMeanwhile(t *testing.T) {
	root := filepath.Join(t.TempDir(), "framework")
	writeRepoFile(t, filepath.Join(root, "core.txt"), "core\n")
	run := identityCheckout(t, root, "", "")
	run(root, "add", ".")
	run(root, "commit", "-q", "-m", "first")
	first, err := util.ResolveGitCommit(t.Context(), root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if tree, unread := frameworkTree(t.Context(), root, first); tree != frameworkTreeClean || unread != "" {
		t.Errorf("same commit: %s, %q", tree, unread)
	}
	run(root, "commit", "-q", "--allow-empty", "-m", "second")
	writeRepoFile(t, filepath.Join(root, "new.txt"), "new\n")
	for _, state := range []string{"changed", "clean"} {
		if tree, unread := frameworkTree(t.Context(), root, first); tree != frameworkTreeUncompared || unread != movedHead {
			t.Errorf("%s tree of another commit: %s, %q", state, tree, unread)
		}
		run(root, "add", ".")
		run(root, "commit", "-q", "--allow-empty", "-m", "third")
	}
}

// Without git data, without a commit and with git data nobody can read there is no revision, and the inspection succeeds.
func TestInspectFramework_RevisionAbsent(t *testing.T) {
	const absent = "\nFramework source: no commit, the checkout is in no git repository, in an empty one or in none of its commits\n"
	plain := filepath.Join(t.TempDir(), "plain")
	writeRepoFile(t, filepath.Join(plain, "requirements.txt"), "flask\n")
	unborn := filepath.Join(t.TempDir(), "unborn")
	identityCheckout(t, unborn, "", "")
	outer := filepath.Join(t.TempDir(), "outer")
	writeRepoFile(t, filepath.Join(outer, ".gitignore"), "vendor/\n")
	run := identityCheckout(t, outer, "", "")
	run(outer, "add", ".")
	run(outer, "commit", "-q", "-m", "init")
	copied := filepath.Join(outer, "vendor", "framework")
	writeRepoFile(t, filepath.Join(copied, "requirements.txt"), "flask\n")
	damaged := filepath.Join(t.TempDir(), "damaged")
	identityCheckout(t, damaged, "", "")
	writeRepoFile(t, filepath.Join(damaged, ".git", "config"), "[core\n")
	for root, want := range map[string]string{plain: absent, unborn: absent, copied: absent, damaged: "\nFramework source: revision not read ("} {
		index, header := inspectedHeader(t, root)
		if index.Revision != nil || !strings.Contains(header, want) || strings.Contains(header, root) {
			t.Errorf("%s: want %q:\n%s", filepath.Base(root), want, header)
		}
	}
	declared, err := InspectFramework(t.Context(), FrameworkSource{Module: "example.com/acme/framework"})
	if err != nil {
		t.Fatal(err)
	}
	if header := FormatReportHeader(&RepoNeeds{}, declared); strings.Contains(header, "Framework source:") {
		t.Errorf("a framework without a checkout has no source:\n%s", header)
	}
}

// inspectedHeader inspects the checkout and renders its report header, which always leaves compatibility unverified. The JSON of the index
// says what the index does.
func inspectedHeader(t *testing.T, checkout string) (*FrameworkIndex, string) {
	t.Helper()
	index, err := InspectFramework(t.Context(), FrameworkSource{Checkout: checkout, Module: "example.com/acme/framework"})
	if err != nil {
		t.Fatalf("inspect %s: %v", checkout, err)
	}
	header := FormatReportHeader(&RepoNeeds{Repository: "consumer"}, index)
	if index.Version != "unverified" || !strings.Contains(header, "(unverified) | Mapping availability: ") {
		t.Errorf("the compatibility statement changed: version %q\n%s", index.Version, header)
	}
	data, err := json.Marshal(index)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"revision":`) != (index.Revision != nil) || strings.Contains(string(data), `"revision_unread":`) != (index.RevisionUnread != "") {
		t.Errorf("the JSON does not say what the index does: %s", data)
	}
	return index, header
}

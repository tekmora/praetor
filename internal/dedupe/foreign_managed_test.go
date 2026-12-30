// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package dedupe_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dedupe"
)

// managedEngineText is what the check of managedCloneFixture takes for the engine's gate.py.
const managedEngineText = "# the text of the engine\n"

// managedCloneFixture is a repository whose script gate.py holds the engine's text, beside a script of its own, with one duplicate inside
// gate.py and one between the two.
func managedCloneFixture(t *testing.T, module string) (root string, managed func(string, []byte) (bool, string, error)) {
	t.Helper()
	root = realTempDir(t)
	writeFile(t, root, "go.mod", "module "+module+"\n\ngo 1.27\n")
	writeFile(t, root, "gate.py", managedEngineText)
	writeFile(t, root, "own.py", "# a script of the repository\n")
	gate, own := filepath.Join(root, "gate.py"), filepath.Join(root, "own.py")
	plantFakeJscpdReport(t, fmt.Sprintf(`{"duplicates":[
		{"format":"python","lines":10,"tokens":50,"fragment":"first","firstFile":{"name":%q,"start":1,"end":10},"secondFile":{"name":%q,"start":30,"end":39}},
		{"format":"python","lines":12,"tokens":60,"fragment":"second","firstFile":{"name":%q,"start":50,"end":61},"secondFile":{"name":%q,"start":70,"end":81}}
	]}`, gate, gate, gate, own))
	return root, func(rel string, text []byte) (bool, string, error) {
		return rel == "gate.py" && string(text) == managedEngineText, "", nil
	}
}

// realTempDir is a temporary directory under its real name, the name the pinned detector reports files by.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// plantSelfClone makes the detector report one duplicate inside the file it names name.
func plantSelfClone(t *testing.T, name string) {
	t.Helper()
	plantFakeJscpdReport(t, fmt.Sprintf(`{"duplicates":[
		{"format":"python","lines":10,"tokens":50,"firstFile":{"name":%q,"start":1,"end":10},"secondFile":{"name":%q,"start":30,"end":39}}
	]}`, name, name))
}

// groupFiles names the files of each group, one string per group, in a steady order.
func groupFiles(groups []dedupe.DuplicateGroup) string {
	var out []string
	for _, group := range groups {
		var files []string
		for _, loc := range group.Locations {
			files = append(files, loc.Path)
		}
		out = append(out, strings.Join(files, "+"))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

// assertGroups compares the files of the managed groups and of the failing ones, which are never empty in this fixture.
func assertGroups(t *testing.T, report *dedupe.DedupeReport, managed, duplicates string) {
	t.Helper()
	if got := groupFiles(report.ForeignManaged); got != managed {
		t.Errorf("ForeignManaged %q, want %q", got, managed)
	}
	if got := groupFiles(report.ForeignDuplicates); got != duplicates {
		t.Errorf("ForeignDuplicates %q, want %q", got, duplicates)
	}
	if report.Passed {
		t.Error("the duplicate with a file of the repository passed")
	}
}

// TestForeignScan_ManagedFiles_3D: a duplicate that lies only in unedited files of the engine does not fail an adopter. One file of the
// repository, one changed byte, another root, or the engine's own repository keeps it a failure.
func TestForeignScan_ManagedFiles_3D(t *testing.T) {
	const adopter = "example.test/adopter"
	for _, tc := range []struct {
		name, module, change string
		plain                bool
		managed, duplicates  string
	}{
		{name: "only managed locations", module: adopter, managed: "gate.py+gate.py", duplicates: "gate.py+own.py"},
		{name: "one changed byte", module: adopter, change: "# the text of the Engine\n", duplicates: "gate.py+gate.py gate.py+own.py"},
		{name: "no check given", module: adopter, plain: true, duplicates: "gate.py+gate.py gate.py+own.py"},
		{name: "inside the engine", module: "github.com/cordanaLLM/praetor", duplicates: "gate.py+gate.py gate.py+own.py"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, managed := managedCloneFixture(t, tc.module)
			if tc.change != "" {
				writeFile(t, root, "gate.py", tc.change)
			}
			if tc.plain {
				managed = nil
			}
			report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{RepoPath: root, Managed: managed})
			if err != nil {
				t.Fatal(err)
			}
			assertGroups(t, report, tc.managed, tc.duplicates)
		})
	}
}

// TestForeignScan_Boundary_ManagedAlonePasses: with no other finding such a repository passes, and an exception entry that covers the group
// is still used, so it does not turn stale.
func TestForeignScan_Boundary_ManagedAlonePasses(t *testing.T) {
	root, managed := managedCloneFixture(t, "example.test/adopter")
	plantSelfClone(t, filepath.Join(root, "gate.py"))
	opts := dedupe.ScanOptions{RepoPath: root, Managed: managed, Today: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)}
	report, err := dedupe.ScanRepoWithOptions(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if !report.Passed || len(report.ForeignManaged) != 1 {
		t.Fatalf("passed=%v managed=%d, want a pass with one managed group", report.Passed, len(report.ForeignManaged))
	}
	opts.Exceptions = []config.Exception{{
		Rule: config.ExceptionRuleDedupe, Path: "gate.py", Fingerprint: report.ForeignManaged[0].Hash[:12], Reason: "Category C: planted", Expires: "2026-12-30",
	}}
	if report, err = dedupe.ScanRepoWithOptions(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if !report.Passed || len(report.ForeignExcepted) != 1 || len(report.StaleExceptions) != 0 {
		t.Fatalf("passed=%v excepted=%d stale=%v, want the entry in use", report.Passed, len(report.ForeignExcepted), report.StaleExceptions)
	}
}

// TestForeignScan_Negative_ManagedOnlyInOwnRoot: the check speaks for the scanned repository. A file of another root is not excused by it.
func TestForeignScan_Negative_ManagedOnlyInOwnRoot(t *testing.T) {
	root, managed := managedCloneFixture(t, "example.test/adopter")
	other := t.TempDir()
	writeFile(t, other, "gate.py", "# the text of the engine\n")
	plantFakeJscpdReport(t, fmt.Sprintf(`{"duplicates":[
		{"format":"python","lines":10,"tokens":50,"firstFile":{"name":%q,"start":1,"end":10},"secondFile":{"name":%q,"start":1,"end":10}}
	]}`, filepath.Join(root, "gate.py"), filepath.Join(other, "gate.py")))
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{RepoPath: root, AcrossRoots: []string{other}, Managed: managed})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.ForeignManaged) != 0 || len(report.ForeignDuplicates) != 1 || report.Passed {
		t.Fatalf("managed=%d duplicates=%d passed=%v, want one failing duplicate", len(report.ForeignManaged), len(report.ForeignDuplicates), report.Passed)
	}
}

// TestForeignScan_Negative_ManagedCheckError: a check that fails ends the scan with the file named, never with a pass.
func TestForeignScan_Negative_ManagedCheckError(t *testing.T) {
	root, _ := managedCloneFixture(t, "example.test/adopter")
	planted := errors.New("planted")
	_, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{
		RepoPath: root, Managed: func(string, []byte) (bool, string, error) { return false, "", planted },
	})
	if !errors.Is(err, planted) || !strings.Contains(err.Error(), "gate.py") {
		t.Fatalf("got %v, want the planted error with the file", err)
	}
}

// TestForeignScan_Negative_ExpiredEntryOverManagedGroup: an expired entry excuses nothing, so over a group in the engine's files it is named
// as stale and fails the scan.
func TestForeignScan_Negative_ExpiredEntryOverManagedGroup(t *testing.T) {
	root, managed := managedCloneFixture(t, "example.test/adopter")
	plantSelfClone(t, filepath.Join(root, "gate.py"))
	opts := dedupe.ScanOptions{RepoPath: root, Managed: managed, Today: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)}
	report, err := dedupe.ScanRepoWithOptions(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Exceptions = []config.Exception{{
		Rule: config.ExceptionRuleDedupe, Path: "gate.py", Fingerprint: report.ForeignManaged[0].Hash[:12], Reason: "Category C: planted", Expires: "2026-11-01",
	}}
	if report, err = dedupe.ScanRepoWithOptions(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if report.Passed || len(report.ForeignManaged) != 1 || len(report.StaleExceptions) != 1 {
		t.Fatalf("passed=%v managed=%d stale=%q, want a failure that names the expired entry once", report.Passed, len(report.ForeignManaged), report.StaleExceptions)
	}
	for _, want := range []string{"gate.py", "expired on 2026-11-01", "remove the entry"} {
		if !strings.Contains(report.StaleExceptions[0], want) {
			t.Errorf("stale entry %q does not say %q", report.StaleExceptions[0], want)
		}
	}
}

// TestForeignScan_Negative_ExpiredEntriesStayApart: two expired entries of one file over two groups are two stale lines, each naming the
// fingerprint of the entry to remove.
func TestForeignScan_Negative_ExpiredEntriesStayApart(t *testing.T) {
	root, managed := managedCloneFixture(t, "example.test/adopter")
	gate := filepath.Join(root, "gate.py")
	plantFakeJscpdReport(t, fmt.Sprintf(`{"duplicates":[
		{"format":"python","lines":10,"tokens":50,"fragment":"first","firstFile":{"name":%q,"start":1,"end":10},"secondFile":{"name":%q,"start":30,"end":39}},
		{"format":"python","lines":12,"tokens":60,"fragment":"second","firstFile":{"name":%q,"start":50,"end":61},"secondFile":{"name":%q,"start":70,"end":81}}
	]}`, gate, gate, gate, gate))
	opts := dedupe.ScanOptions{RepoPath: root, Managed: managed, Today: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)}
	report, err := dedupe.ScanRepoWithOptions(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.ForeignManaged) != 2 {
		t.Fatalf("managed=%d, want the two planted groups", len(report.ForeignManaged))
	}
	prints := []string{report.ForeignManaged[0].Hash[:12], report.ForeignManaged[1].Hash[:12]}
	for _, print := range prints {
		opts.Exceptions = append(opts.Exceptions, config.Exception{
			Rule: config.ExceptionRuleDedupe, Path: "gate.py", Fingerprint: print, Reason: "Category C: planted", Expires: "2026-11-01",
		})
	}
	if report, err = dedupe.ScanRepoWithOptions(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if len(report.StaleExceptions) != 2 {
		t.Fatalf("stale=%q, want one line for each entry", report.StaleExceptions)
	}
	stale := strings.Join(report.StaleExceptions, "\n")
	for _, print := range prints {
		if !strings.Contains(stale, "fingerprint "+print) {
			t.Errorf("no stale line names fingerprint %s: %q", print, report.StaleExceptions)
		}
	}
}

// TestForeignScan_Boundary_ManagedUnderSymlinkedParent: the detector names files by their real path, and a scan through a symlinked parent
// directory still maps them into the repository.
func TestForeignScan_Boundary_ManagedUnderSymlinkedParent(t *testing.T) {
	root, managed := managedCloneFixture(t, "example.test/adopter")
	link := filepath.Join(t.TempDir(), "via")
	if err := os.Symlink(filepath.Dir(root), link); err != nil {
		t.Skipf("symlinks not supported on this platform: %v", err)
	}
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{RepoPath: filepath.Join(link, filepath.Base(root)), Managed: managed})
	if err != nil {
		t.Fatal(err)
	}
	assertGroups(t, report, "gate.py+gate.py", "gate.py+own.py")
}

// TestForeignScan_Boundary_AcrossRootUnderLink: an extra root reached through a link maps like any other: its copy carries that root and the
// path inside it, not the absolute name the detector reports.
func TestForeignScan_Boundary_AcrossRootUnderLink(t *testing.T) {
	root, managed := managedCloneFixture(t, "example.test/adopter")
	other := realTempDir(t)
	writeFile(t, other, "gate.py", managedEngineText)
	link := filepath.Join(t.TempDir(), "via")
	if err := os.Symlink(filepath.Dir(other), link); err != nil {
		t.Skipf("symlinks not supported on this platform: %v", err)
	}
	across := filepath.Join(link, filepath.Base(other))
	plantFakeJscpdReport(t, fmt.Sprintf(`{"duplicates":[
		{"format":"python","lines":10,"tokens":50,"firstFile":{"name":%q,"start":1,"end":10},"secondFile":{"name":%q,"start":1,"end":10}}
	]}`, filepath.Join(root, "gate.py"), filepath.Join(across, "gate.py")))
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{RepoPath: root, AcrossRoots: []string{across}, Managed: managed})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.ForeignDuplicates) != 1 || len(report.ForeignDuplicates[0].Locations) != 2 {
		t.Fatalf("duplicates=%+v, want one group of two copies", report.ForeignDuplicates)
	}
	var places []string
	for _, loc := range report.ForeignDuplicates[0].Locations {
		places = append(places, loc.Root+" "+loc.Path)
	}
	slices.Sort(places)
	want := []string{root + " gate.py", across + " gate.py"}
	slices.Sort(want)
	if !slices.Equal(places, want) {
		t.Errorf("copies %q, want %q", places, want)
	}
}

// TestForeignScan_Negative_ManagedPathLinkedOutside: a managed path that links out of the repository holds the repository's own code. The
// detector names the target of the link; the scan reports it and does not abort.
func TestForeignScan_Negative_ManagedPathLinkedOutside(t *testing.T) {
	root, managed := managedCloneFixture(t, "example.test/adopter")
	outside := realTempDir(t)
	writeFile(t, outside, "gate.py", managedEngineText)
	gate := filepath.Join(root, "gate.py")
	if err := os.Remove(gate); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "gate.py"), gate); err != nil {
		t.Skipf("symlinks not supported on this platform: %v", err)
	}
	plantSelfClone(t, gate)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{RepoPath: root, Managed: managed})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.ForeignManaged) != 0 || len(report.ForeignDuplicates) != 1 || report.Passed {
		t.Fatalf("managed=%d duplicates=%d passed=%v, want one failing duplicate", len(report.ForeignManaged), len(report.ForeignDuplicates), report.Passed)
	}
}

// nativeCloneFixture is a repository without foreign sources whose two Go files hold one duplicate function, and a check that knows the files
// engine names as engine texts; a file note names carries that note.
func nativeCloneFixture(t *testing.T, engine []string, note map[string]string) (string, func(string, []byte) (bool, string, error)) {
	t.Helper()
	root := realTempDir(t)
	writeFile(t, root, "go.mod", "module example.test/adopter\n\ngo 1.27\n")
	writeFile(t, root, "a/gate.go", duplicateBody)
	writeFile(t, root, "b/gate.go", duplicateBody)
	return root, func(rel string, _ []byte) (bool, string, error) {
		return slices.Contains(engine, rel), note[rel], nil
	}
}

// nativeCase is one scan of nativeCloneFixture: the files known as engine texts, their notes, and what the report must hold.
type nativeCase struct {
	name            string
	engine          []string
	note            map[string]string
	managed, failed int
	notes           string
}

// TestScan_NativeManaged_3D: a native duplicate that lies only in engine texts passes and is listed; one file of the repository keeps it a
// failure. A failure made only of files the engine writes carries their notes, any other one carries none.
func TestScan_NativeManaged_3D(t *testing.T) {
	const earlier, remedy = "earlier engine text", "planted remedy"
	for _, tc := range []nativeCase{
		{"both engine texts", []string{"a/gate.go", "b/gate.go"}, map[string]string{"b/gate.go": earlier}, 1, 0, "," + earlier},
		{"one file of the repository", []string{"a/gate.go"}, map[string]string{"a/gate.go": earlier}, 0, 1, ","},
		{"one file with a remedy", []string{"a/gate.go"}, map[string]string{"b/gate.go": remedy}, 0, 1, "," + remedy},
		{"neither known", nil, nil, 0, 1, ","},
	} {
		t.Run(tc.name, func(t *testing.T) { assertNativeScan(t, tc) })
	}
}

// assertNativeScan scans the fixture of tc and compares the report.
func assertNativeScan(t *testing.T, tc nativeCase) {
	t.Helper()
	root, check := nativeCloneFixture(t, tc.engine, tc.note)
	report, err := dedupe.ScanRepoWithOptions(t.Context(), dedupe.ScanOptions{RepoPath: root, Managed: check})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Managed) != tc.managed || len(report.Duplicates) != tc.failed || report.Passed != (tc.failed == 0) {
		t.Fatalf("managed=%d duplicates=%d passed=%v", len(report.Managed), len(report.Duplicates), report.Passed)
	}
	var notes []string
	for _, group := range append(report.Managed, report.Duplicates...) {
		for _, loc := range group.Locations {
			notes = append(notes, loc.EngineNote)
		}
	}
	slices.Sort(notes)
	if got := strings.Join(notes, ","); got != tc.notes {
		t.Errorf("notes %q, want %q", got, tc.notes)
	}
}

// TestScansSource_3D: program source and workflow definitions are read, configuration and prose are not, and neither is a skipped path.
func TestScansSource_3D(t *testing.T) {
	for rel, want := range map[string]bool{
		"main.go": true, "lua/standards.lua": true, ".nvim.lua": true, ".github/workflows/ci.yml": true,
		".config/labels.yaml": false, "AGENTS.md": false, "lefthook.yml": false, "pkg/testdata/a.py": false, "": false,
	} {
		if got := dedupe.ScansSource(rel); got != want {
			t.Errorf("ScansSource(%q) = %v, want %v", rel, got, want)
		}
	}
}

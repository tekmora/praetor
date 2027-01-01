// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mutantrun

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/sandbox"
	"github.com/cordanaLLM/praetor/internal/util"
)

// treeWithLink returns a repository with sub/target.txt and a link to it at sub/link.
func treeWithLink(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	if err := util.MkdirSecure(filepath.Join(repo, "sub", "deep"), 0); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"target.txt", "deep/file.txt"} {
		if err := util.WriteFileSecure(filepath.Join(repo, "sub", filepath.FromSlash(name)), []byte("four"), 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("target.txt", filepath.Join(repo, "sub", "link")); err != nil {
		t.Skipf("no link here: %v", err)
	}
	return repo
}

// Planted: a path that is named and lies below another named one was copied twice. The second link failed with "file exists", and a file
// was charged twice. Each order of the names gives one whole copy.
func TestCopyPaths_OverlappingPathsAreCopiedOnce(t *testing.T) {
	repo := treeWithLink(t)
	for _, paths := range [][]string{{"sub", "sub/link"}, {"sub/link", "sub"}, {"sub/deep", "sub", "sub/target.txt"}, {".", "sub", "sub/link"}} {
		scratch := t.TempDir()
		if err := copyPathsToScratch(t.Context(), repo, scratch, paths); err != nil {
			t.Errorf("%v: %v", paths, err)
			continue
		}
		for _, name := range []string{"target.txt", "link", "deep/file.txt"} {
			if data, err := os.ReadFile(filepath.Join(scratch, "sub", filepath.FromSlash(name))); err != nil || string(data) != "four" {
				t.Errorf("%v: %s holds %q, %v", paths, name, data, err)
			}
		}
	}
	budget := &copyBudget{remaining: 8} // two files of four bytes
	for _, path := range []string{"sub/target.txt", "sub", "sub/deep"} {
		if err := copyOneTree(t.Context(), repo, t.TempDir(), path, budget); err != nil {
			t.Errorf("%s was charged again: %v", path, err)
		}
	}
	if budget.remaining != 0 {
		t.Errorf("%d bytes left of 8", budget.remaining)
	}
}

// Planted: a file name with backslashes passed the check of the spec and was not found in the repository.
func TestCaseFile_BackslashNamesTheSameFile(t *testing.T) {
	repo := treeWithLink(t)
	spec := Spec{Copy: []string{`sub\deep`}, TimeoutSeconds: 1, Cases: []Case{
		{Name: "one", File: `sub\deep\file.txt`, Old: "four", New: "five", Command: []string{"true"}}}}
	if err := ValidateSpec(spec); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateRepoPaths(t.Context(), repo, spec); err != nil {
		t.Errorf("repository check: %v", err)
	}
	scratch := t.TempDir()
	if err := copyPathsToScratch(t.Context(), repo, scratch, spec.Copy); err != nil {
		t.Fatal(err)
	}
	reason, err := applyMutation(scratch, spec.Cases[0])
	data, readErr := os.ReadFile(filepath.Join(scratch, "sub", "deep", "file.txt"))
	if err != nil || readErr != nil || reason != "" || string(data) != "five" {
		t.Errorf("mutation: %q, %v; file %q, %v", reason, err, data, readErr)
	}
}

// Planted: a line break in a file name made one case two lines of the report, which a script reads line by line.
func TestWriteReport_PathStaysOnItsLine(t *testing.T) {
	report := Report{Cases: []CaseResult{{Name: "one", File: "calc\n.go", Status: StatusKilled, ExitCode: 1}, {Name: "two", File: "a b/ä.go", Status: StatusSurvived}}}
	var text, asJSON bytes.Buffer
	if err := WriteReport(&text, report, false); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(text.String()), "\n")
	if len(lines) != 3 || lines[0] != `killed one "calc\n.go" rc=1` || lines[1] != "survived two a b/ä.go rc=0" {
		t.Errorf("lines: %q", lines)
	}
	if err := WriteReport(&asJSON, report, true); err != nil || !strings.Contains(asJSON.String(), `"calc\n.go"`) {
		t.Errorf("JSON: %v\n%s", err, asJSON.String())
	}
}

// Planted: the start proof puts words of its own in front, and the box counted them as the command's, so one of 252 to 256 words was
// reported as a box that is missing. Boundary: 256 words pass the check of the spec and the box, one more is refused by the box too.
func TestStartProof_LongestCommandFitsTheBox(t *testing.T) {
	if own := len(startProof{token: "x"}.command(nil)); own != sandbox.StartWords || MaxCommandWords != sandbox.MaxCommandWords {
		t.Fatalf("start words %d, box %d; command words %d, box %d", own, sandbox.StartWords, MaxCommandWords, sandbox.MaxCommandWords)
	}
	binaries := sandbox.Binaries{SystemdRun: "/usr/bin/systemd-run", Prlimit: "/usr/bin/prlimit", Bwrap: "/usr/bin/bwrap"}
	for words, fits := range map[int]bool{MaxCommandWords: true, MaxCommandWords + 1: false} {
		command := slices.Repeat([]string{"w"}, words)
		if err := validateCaseCommand("one", command); (err == nil) != fits {
			t.Errorf("%d words in the spec: %v", words, err)
		}
		spec, err := sandbox.LaneProfile("mutant", nil)
		if err != nil {
			t.Fatal(err)
		}
		spec.Workspace, spec.Command = "/tmp/praetor-case", startProof{token: "x"}.command(command)
		if _, err := sandbox.Build(spec, binaries, nil); (err == nil) != fits {
			t.Errorf("%d words in the box: %v", words, err)
		}
	}
}

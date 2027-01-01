// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mutantrun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/sandbox"
	"github.com/cordanaLLM/praetor/internal/util"
)

// validSpecFixture returns a valid spec with two cases over the files of createFixtureRepo.
func validSpecFixture() Spec {
	return Spec{
		Copy:           []string{"go.mod", "calc.go", "calc_test.go"},
		TimeoutSeconds: 30,
		Cases: []Case{
			{Name: "add-to-sub", File: "calc.go", Old: "a + b", New: "a - b", Command: []string{"go", "test", "./..."}},
			{Name: "zero-sum", File: "calc.go", Old: "return a + b", New: "return 0", Command: []string{"go", "test", "./..."}},
		},
	}
}

// TestDecodeAndValidateSpec3D proves that a valid spec decodes, that broken JSON and broken fields are refused and that the bounds
// themselves are accepted.
func TestDecodeAndValidateSpec3D(t *testing.T) {
	t.Run("positive valid spec", func(t *testing.T) {
		raw, err := json.Marshal(validSpecFixture())
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeSpec(raw)
		if err != nil || len(got.Cases) != 2 || got.TimeoutSeconds != 30 {
			t.Fatalf("DecodeSpec = %+v, %v", got, err)
		}
	})
	t.Run("negative strict JSON and invalid fields", func(t *testing.T) {
		assertDecodeSpecNegatives(t)
		assertValidateSpecNegatives(t)
	})
	t.Run("boundary limits", func(t *testing.T) {
		assertSpecBoundaries(t)
	})
}

// assertDecodeSpecNegatives checks that DecodeSpec returns an error for empty input, documents with unknown or repeated keys, null or
// trailing text, and input over MaxSpecBytes.
func assertDecodeSpecNegatives(t *testing.T) {
	t.Helper()
	const cases = `"cases":[{"name":"m1","file":"a.go","old":"x","new":"y","command":["true"]}]`
	if _, err := DecodeSpec([]byte(`{"copy":["a.go"],"timeout_seconds":10,` + cases + `}`)); err != nil {
		t.Fatalf("the document that each bad one differs from in one point: %v", err)
	}
	badJSON := []string{
		``,
		`{"copy":["a.go"],"timeout_seconds":10,` + cases + `,"unknown":1}`,
		`{"copy":["a.go"],"Copy":["a.go"],"timeout_seconds":10,` + cases + `}`,
		`{"copy":null,"timeout_seconds":10,` + cases + `}`,
		`{"copy":["a.go"],"timeout_seconds":10,` + cases + `} trailing`,
	}
	for i := 0; i < len(badJSON); i++ {
		if _, err := DecodeSpec([]byte(badJSON[i])); err == nil {
			t.Fatalf("accepted invalid JSON #%d: %s", i, badJSON[i])
		}
	}
	oversize := bytes.Repeat([]byte(" "), MaxSpecBytes+1)
	if _, err := DecodeSpec(oversize); err == nil {
		t.Fatal("accepted spec over MaxSpecBytes")
	}
}

// assertValidateSpecNegatives checks that ValidateSpec refuses each fault planted in a valid spec: timeout, copy list, case list, case
// name, case file and command.
func assertValidateSpecNegatives(t *testing.T) {
	t.Helper()
	cases := []struct {
		name string
		edit func(*Spec)
	}{
		{"timeout zero", func(s *Spec) { s.TimeoutSeconds = 0 }},
		{"timeout negative", func(s *Spec) { s.TimeoutSeconds = -5 }},
		{"timeout over 600", func(s *Spec) { s.TimeoutSeconds = 601 }},
		{"empty copy", func(s *Spec) { s.Copy = nil }},
		{"duplicate copy", func(s *Spec) { s.Copy = []string{"calc.go", "./calc.go"} }},
		{"absolute copy", func(s *Spec) { s.Copy = []string{"/etc/passwd"} }},
		{"escape copy", func(s *Spec) { s.Copy = []string{"../escape.go"} }},
		{"empty cases", func(s *Spec) { s.Cases = nil }},
		{"65 cases", func(s *Spec) { s.Cases = makeManyCases(MaxCases + 1) }},
		{"duplicate case name", func(s *Spec) { s.Cases[1].Name = s.Cases[0].Name }},
		{"slash in case name", func(s *Spec) { s.Cases[0].Name = "../bad" }},
		{"escape case file", func(s *Spec) { s.Cases[0].File = "../secret.go" }},
		{"uncovered case file", func(s *Spec) { s.Cases[0].File = "other/uncovered.go" }},
		{"empty command", func(s *Spec) { s.Cases[0].Command = nil }},
		{"nul in command", func(s *Spec) { s.Cases[0].Command = []string{"go\x00"} }},
	}
	for i := 0; i < len(cases); i++ {
		spec := validSpecFixture()
		cases[i].edit(&spec)
		if err := ValidateSpec(spec); err == nil {
			t.Fatalf("ValidateSpec accepted %s", cases[i].name)
		}
	}
}

// makeManyCases returns count valid cases with distinct names, all of which mutate calc.go.
func makeManyCases(count int) []Case {
	out := make([]Case, count)
	for i := 0; i < count; i++ {
		out[i] = Case{
			Name:    fmt.Sprintf("case-%02d", i),
			File:    "calc.go",
			Old:     "a + b",
			New:     "a - b",
			Command: []string{"true"},
		}
	}
	return out
}

// assertSpecBoundaries checks that the smallest and largest timeout, 1 and MaxCases cases and a spec of exactly MaxSpecBytes are accepted.
func assertSpecBoundaries(t *testing.T) {
	t.Helper()
	minSpec := Spec{
		Copy:           []string{"."},
		TimeoutSeconds: MinTimeoutSeconds,
		Cases:          makeManyCases(1),
	}
	if err := ValidateSpec(minSpec); err != nil {
		t.Fatalf("min boundary rejected: %v", err)
	}
	maxSpec := Spec{
		Copy:           []string{"calc.go"},
		TimeoutSeconds: MaxTimeoutSeconds,
		Cases:          makeManyCases(MaxCases),
	}
	if err := ValidateSpec(maxSpec); err != nil {
		t.Fatalf("max boundary (64 cases, 600s) rejected: %v", err)
	}
	raw, err := json.Marshal(minSpec)
	if err != nil {
		t.Fatal(err)
	}
	exactMax := append(raw, bytes.Repeat([]byte(" "), MaxSpecBytes-len(raw))...)
	if _, err := DecodeSpec(exactMax); err != nil {
		t.Fatalf("exact 1 MiB spec rejected: %v", err)
	}
}

// TestLoadSpec3D proves that LoadSpec reads a valid file, refuses an empty path, a missing file and a directory, and holds the size bound.
func TestLoadSpec3D(t *testing.T) {
	dir := t.TempDir()
	raw, err := json.Marshal(validSpecFixture())
	if err != nil {
		t.Fatal(err)
	}
	validPath := filepath.Join(dir, "spec.json")
	if err := util.WriteFileSecure(validPath, raw, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(validPath); err != nil {
		t.Fatalf("LoadSpec positive: %v", err)
	}
	for _, invalidPath := range []string{"", filepath.Join(dir, "missing.json"), dir} {
		if _, err := LoadSpec(invalidPath); err == nil {
			t.Fatalf("LoadSpec accepted invalid path %q", invalidPath)
		}
	}
	assertLoadSpecSizeBoundaries(t, dir, raw)
}

// assertLoadSpecSizeBoundaries checks that a file of exactly MaxSpecBytes loads and that one byte more is refused.
func assertLoadSpecSizeBoundaries(t *testing.T, dir string, raw []byte) {
	t.Helper()
	exactPath := filepath.Join(dir, "exact.json")
	padded := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), MaxSpecBytes-len(raw))...)
	if err := util.WriteFileSecure(exactPath, padded, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(exactPath); err != nil {
		t.Fatalf("LoadSpec boundary 1 MiB failed: %v", err)
	}
	overPath := filepath.Join(dir, "over.json")
	if err := util.WriteFileSecure(overPath, append(padded, ' '), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(overPath); err == nil {
		t.Fatal("LoadSpec accepted >1 MiB file")
	}
}

// TestValidateRepoPaths3D proves that paths inside the repository are accepted, and that escaping or absolute symlinks and a symlink as
// mutation target are refused.
func TestValidateRepoPaths3D(t *testing.T) {
	outer := t.TempDir()
	repo := filepath.Join(outer, "repo")
	outside := filepath.Join(outer, "outside.txt")
	if err := util.MkdirSecure(filepath.Join(repo, "sub"), 0); err != nil {
		t.Fatal(err)
	}
	if err := util.WriteFileSecure(outside, []byte("secret"), 0); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"go.mod", "calc.go", "calc_test.go", "sub/ok.txt"} {
		if err := util.WriteFileSecure(filepath.Join(repo, filepath.FromSlash(rel)), []byte("x"), 0); err != nil {
			t.Fatal(err)
		}
	}
	spec := validSpecFixture()
	spec.Copy = append(spec.Copy, "sub")
	if _, err := ValidateRepoPaths(t.Context(), repo, spec); err != nil {
		t.Fatalf("positive ValidateRepoPaths failed: %v", err)
	}
	assertRepoPathEscapesRefused(t, repo, outside)
}

// assertRepoPathEscapesRefused checks that a relative symlink out of the repository and an absolute one inside a copied directory are
// refused.
func assertRepoPathEscapesRefused(t *testing.T, repo, outside string) {
	t.Helper()
	if err := os.Symlink("../../outside.txt", filepath.Join(repo, "sub", "rel-escape")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	escapeSpec := validSpecFixture()
	escapeSpec.Copy = append(escapeSpec.Copy, "sub")
	if _, err := ValidateRepoPaths(t.Context(), repo, escapeSpec); err == nil {
		t.Fatal("accepted relative symlink escaping repository")
	}
	if err := os.Remove(filepath.Join(repo, "sub", "rel-escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repo, "calc.go"), filepath.Join(repo, "sub", "abs-in-repo")); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateRepoPaths(t.Context(), repo, escapeSpec); err == nil {
		t.Fatal("accepted absolute symlink inside copied directory")
	}
	if err := os.Remove(filepath.Join(repo, "sub", "abs-in-repo")); err != nil {
		t.Fatal(err)
	}
	assertConfinedSymlinkBehavior(t, repo, outside, escapeSpec)
}

// assertConfinedSymlinkBehavior checks that a relative symlink inside the repository may be copied but may not be the file that a case
// mutates.
func assertConfinedSymlinkBehavior(t *testing.T, repo, outside string, escapeSpec Spec) {
	t.Helper()
	if err := os.Symlink("ok.txt", filepath.Join(repo, "sub", "rel-in-repo")); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateRepoPaths(t.Context(), repo, escapeSpec); err != nil {
		t.Fatalf("rejected confined relative symlink: %v", err)
	}
	linkTargetSpec := validSpecFixture()
	linkTargetSpec.Copy = []string{"go.mod", "calc.go", "calc_test.go", "sub"}
	linkTargetSpec.Cases[0].File = "sub/rel-in-repo"
	_, err := ValidateRepoPaths(t.Context(), repo, linkTargetSpec)
	if err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("accepted symlink as mutation target file: %v (%s)", err, outside)
	}
}

type failingReportWriter struct{}

// Write fails on every call, so a test sees whether WriteReport passes the error on.
func (failingReportWriter) Write([]byte) (int, error) {
	return 0, errors.New("planted writer failure")
}

// TestWriteReport3D proves the summary counts of mixed results, the text form with a line per case and a summary line, the JSON form and
// the writer errors.
func TestWriteReport3D(t *testing.T) {
	rep := summarizeCases([]CaseResult{
		{Name: "m1", File: "calc.go", Command: []string{"test"}, Status: StatusKilled, ExitCode: 1},
		{Name: "m2", File: "calc.go", Command: []string{"test"}, Status: StatusSurvived},
		{Name: "m3", File: "calc.go", Command: []string{"test"}, Status: StatusTimeout, Reason: "exceeded 5s\ntimeout"},
		{Name: "m4", File: "calc.go", Command: []string{"test"}, Status: StatusInvalid, Reason: "old text found 2 times"},
	})
	wantSummary := Summary{Total: 4, Killed: 1, Survived: 1, Timeout: 1, Invalid: 1}
	if rep.ExitCode != ExitFailed || rep.Summary != wantSummary {
		t.Fatalf("unexpected report summary: %+v", rep)
	}
	var textBuf bytes.Buffer
	if err := WriteReport(&textBuf, rep, false); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(textBuf.String(), "\n"), "\n")
	if len(lines) != 5 || !strings.HasPrefix(lines[4], "summary: total=4 killed=1 survived=1 timeout=1 invalid=1") {
		t.Fatalf("unexpected text report lines (%d):\n%s", len(lines), textBuf.String())
	}
	assertReportJSONAndWriterErrors(t, rep)
}

// assertReportJSONAndWriterErrors checks that the JSON report decodes with its exit code and cases, and that a failing writer gives an
// error in both forms.
func assertReportJSONAndWriterErrors(t *testing.T, rep Report) {
	t.Helper()
	var jsonBuf bytes.Buffer
	if err := WriteReport(&jsonBuf, rep, true); err != nil {
		t.Fatal(err)
	}
	var decoded Report
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil || decoded.ExitCode != ExitFailed || len(decoded.Cases) != 4 {
		t.Fatalf("JSON round-trip failed: %+v, %v", decoded, err)
	}
	for _, asJSON := range []bool{false, true} {
		if err := WriteReport(failingReportWriter{}, rep, asJSON); err == nil {
			t.Fatalf("WriteReport(asJSON=%v) ignored writer failure", asJSON)
		}
	}
}

// A device of the specification is a character node that exists: a missing node, a folder, a link and a file are refused before anything
// runs, and so is a block device, through which a mutated command could write to a disk.
func TestCheckDevices(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the box needs Linux, and device nodes have other names here")
	}
	dir := t.TempDir()
	file, link := filepath.Join(dir, "file"), filepath.Join(dir, "link")
	if err := errors.Join(os.WriteFile(file, nil, 0o600), os.Symlink("/dev/null", link)); err != nil {
		t.Fatal(err)
	}
	if err := checkDevices([]string{"/dev/null", "/dev/zero"}); err != nil {
		t.Errorf("character nodes: %v", err)
	}
	for _, device := range append(blockDevices(t), filepath.Join(dir, "absent"), dir, file, link) {
		if err := checkDevices([]string{"/dev/null", device}); err == nil || !strings.Contains(err.Error(), "devices[1]") {
			t.Errorf("%s: %v", device, err)
		}
	}
}

// blockDevices returns one disk of this host, or none where it shows none.
func blockDevices(t *testing.T) []string {
	t.Helper()
	blocks, err := filepath.Glob("/sys/class/block/*")
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range blocks {
		if device := filepath.Join("/dev", filepath.Base(block)); fileThere(device) {
			return []string{device}
		}
	}
	t.Log("this host shows no block device, so none is tried")
	return nil
}

// fileThere reports whether path names anything.
func fileThere(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// A node that the box has of its own is refused with the file, before the host is looked at.
func TestDecodeSpec_Negative_OwnDevice(t *testing.T) {
	if _, err := DecodeSpec([]byte(`{"copy":["."],"devices":["/dev/null"],"timeout_seconds":5,"cases":[{"name":"a","file":"x","old":"a","new":"b","command":["true"]}]}`)); err == nil || !strings.Contains(err.Error(), "mutant spec devices") {
		t.Errorf("a node the box has of its own: %v", err)
	}
}

// Both forms of the report name each device, and a run without one names none.
func TestWriteReportDevices(t *testing.T) {
	report := summarizeCases([]CaseResult{{Name: "a", File: "x", Status: StatusKilled, ExitCode: 1}})
	for _, devices := range [][]string{nil, {"/dev/kvm", "/dev/fuse"}} {
		report.Devices = devices
		var text, asJSON strings.Builder
		if err := errors.Join(WriteReport(&text, report, false), WriteReport(&asJSON, report, true)); err != nil {
			t.Fatal(err)
		}
		if named := strings.HasPrefix(text.String(), "device /dev/kvm\ndevice /dev/fuse\nkilled a"); named != (len(devices) > 0) {
			t.Errorf("text with %v: %q", devices, text.String())
		}
		if named := strings.Contains(asJSON.String(), `"devices":["/dev/kvm","/dev/fuse"]`); named != (len(devices) > 0) || strings.Contains(asJSON.String(), "devices") != named {
			t.Errorf("JSON with %v: %s", devices, asJSON.String())
		}
	}
}

// Planted: the check of the host's nodes stood in no path a test ran, and neither did the way of the names into the box.
func TestRunnerDevices(t *testing.T) {
	runner, _ := newRecordingRunner(t, "procs=2\nns=pid:[4026539001]\noutside=refused\n", nil)
	spec := validSpecFixture()
	spec.Devices = []string{"/dev/praetor-absent"}
	if _, err := runner.Run(t.Context(), createFixtureRepo(t), spec); err == nil || !strings.Contains(err.Error(), "mutant spec devices[0]") {
		t.Errorf("absent node: %v", err)
	}
	var bound []string
	runner.runSandbox = func(_ context.Context, box sandbox.Spec, _, _ io.Writer) error {
		bound = box.Devices
		return errors.New("no box")
	}
	if _, _, _, err := runner.executeCaseCommand(t.Context(), t.TempDir(), []string{"true"}, spec); err == nil || !slices.Equal(bound, spec.Devices) {
		t.Errorf("the box got %q, %v", bound, err)
	}
	if got := withDevices(spec.Devices); got != ` with devices ["/dev/praetor-absent"]` || withDevices(nil) != "" {
		t.Errorf("devices in an error: %q", got)
	}
}

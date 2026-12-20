// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package dedupe

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Moving only b.py to a temporary directory changes which end of a pair
// jscpd sees first. Compare the entire sorted groups against a direct scan.
func TestJscpdMixedHeadersPreserveGroups(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), jscpdScanTimeout)
	defer cancel()
	root := t.TempDir()
	bin, _, skipped := resolveJscpdBinary(ctx, root)
	if skipped != "" {
		if os.Getenv(jscpdBinaryEnv) != "" {
			t.Fatal(skipped)
		}
		t.Skip(skipped)
	}
	first := strings.Repeat("total += price * quantity - discount + shipping\n", 8)
	last := strings.Repeat("records.append(normalize(item, index, options))\n", 8)
	files := []string{filepath.Join(root, "a.py"), filepath.Join(root, "b.py"), filepath.Join(root, "c.py")}
	// REUSE-IgnoreStart
	middle := "# SPDX-License-Identifier: MIT\n\n" + first + "separator()\n" + last
	// REUSE-IgnoreEnd
	for i, body := range []string{first, middle, last} {
		if err := os.WriteFile(files[i], []byte(body), util.SecureFilePerm); err != nil {
			t.Fatal(err)
		}
	}
	roots := []rootMapping{{raw: root, abs: root}}
	assertJscpdGroups(t, ctx, root, bin, files, roots, 2)
	t.Run("oversized", func(t *testing.T) {
		large := filepath.Join(root, "large.py")
		data := []byte(first + strings.Repeat(" ", maxJscpdInputBytes))
		if err := os.WriteFile(large, data, util.SecureFilePerm); err != nil {
			t.Fatal(err)
		}
		assertJscpdGroups(t, ctx, root, bin, append(files, large), roots, 2)
	})
	t.Run("in_root_alias", func(t *testing.T) {
		link := filepath.Join(root, "alias.py")
		if err := os.Symlink("a.py", link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		assertJscpdGroups(t, ctx, root, bin, append(files, link), roots, 2)
		assertJscpdGroups(t, ctx, root, bin, []string{link, files[1], files[2]}, roots, 2)
	})
	checkJscpdRootPaths(t, ctx, root, bin, first)
}

// canonicalTestPath accounts for symlinks in the platform's temporary directory.
func canonicalTestPath(t *testing.T, path string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// checkJscpdRootPaths moves the same two clone members through a root alias.
// The alias sorts after the across root, while its target sorts before it.
func checkJscpdRootPaths(t *testing.T, ctx context.Context, root, bin, body string) {
	t.Helper()
	real, other := canonicalTestPath(t, root), canonicalTestPath(t, t.TempDir())
	if err := util.WriteFileConfined(other, "a.py", []byte(body), util.SecureFilePerm); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(canonicalTestPath(t, t.TempDir()), "alias")
	linkErr := os.Symlink(real, alias)
	for _, tc := range []struct{ name, main, plain string }{
		{"ordinary", real, real},
		{"symlink", alias, alias},
		{"across", alias, other},
	} {
		t.Run("root_paths/"+tc.name, func(t *testing.T) {
			if tc.main == alias && linkErr != nil {
				t.Skipf("symlinks unavailable: %v", linkErr)
			}
			roots, _, _, err := normalizeScanRoots(tc.main, []string{tc.plain})
			if err != nil {
				t.Fatal(err)
			}
			files := []string{filepath.Join(tc.plain, "a.py"), filepath.Join(tc.main, "b.py")}
			assertJscpdGroups(t, ctx, tc.main, bin, files, roots, 1)
		})
	}
}

// assertJscpdGroups compares clone hashes and locations from direct and staged scans.
func assertJscpdGroups(t *testing.T, ctx context.Context, root, bin string, files []string, roots []rootMapping, minGroups int) {
	t.Helper()
	direct, err := runJscpd(ctx, root, bin, t.TempDir(), files)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(direct, func(pair rawJscpdDuplicate) bool {
		return pair.FirstFile.Name != pair.SecondFile.Name
	}) {
		t.Fatal("direct scan found no clone spanning two files")
	}
	staged, err := executeJscpd(ctx, root, bin, files, roots)
	if err != nil {
		t.Fatal(err)
	}
	across := len(roots) > 1
	want := mergeDuplicatePairs(direct, roots, root, across)
	got := mergeDuplicatePairs(staged, roots, root, across)
	if len(want) < minGroups || !reflect.DeepEqual(got, want) {
		t.Fatalf("staged groups = %+v, direct groups = %+v", got, want)
	}
}

// TestJscpdInputsSkip checks that a skipped file neither triggers nor breaks mirroring.
func TestJscpdInputsSkip(t *testing.T) {
	for _, kind := range []string{"oversized", "dangling", "loop", "outside"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			bad := filepath.Join(root, "skip.py")
			plantSkippedInput(t, root, bad, kind)
			scope, err := gitSourceFiles(t.Context(), root)
			if err != nil || !slices.Equal(scope.foreignFiles, []string{"skip.py"}) {
				t.Fatalf("tracked inputs = %q, err = %v", scope.foreignFiles, err)
			}
			for _, name := range []string{"direct", "mirror"} {
				t.Run(name, func(t *testing.T) {
					checkJscpdSkip(t, root, bad, name == "mirror")
				})
			}
		})
	}
}

// plantSkippedInput tracks a source path that must be omitted before jscpd starts.
func plantSkippedInput(t *testing.T, root, path, kind string) {
	t.Helper()
	if kind == "oversized" {
		data := bytes.Repeat([]byte("x"), maxJscpdInputBytes+1)
		copy(data, "# licence\n")
		if err := os.WriteFile(path, data, util.SecureFilePerm); err != nil {
			t.Fatal(err)
		}
	} else {
		target := "missing.py"
		if kind == "loop" {
			target = filepath.Base(path)
		}
		if kind == "outside" {
			target = filepath.Join(t.TempDir(), "outside.py")
			if err := os.WriteFile(target, []byte("# licence\n"), util.SecureFilePerm); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(target, path); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	testsupport.InitGitRepoWithOrigin(t, root, "")
	testsupport.RunFixtureGit(t, root, []string{"add", "skip.py"})
}

// checkJscpdSkip puts the skipped entry before detection or after the header that triggers staging.
func checkJscpdSkip(t *testing.T, root, bad string, mirror bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), jscpdScanTimeout)
	defer cancel()
	keep := filepath.Join(root, "keep.py")
	files := []string{bad, keep}
	body := "print(42)\n"
	if mirror {
		files = []string{keep, bad}
		body = "# licence\n" + body
	}
	if err := os.WriteFile(keep, []byte(body), util.SecureFilePerm); err != nil {
		t.Fatal(err)
	}
	roots := []rootMapping{{raw: root, abs: root}}
	inputs, originals, err := jscpdInputs(ctx, t.TempDir(), files, roots)
	if err != nil || len(inputs) != 1 {
		t.Fatalf("inputs = %q, err = %v, want only keep.py", inputs, err)
	}
	if mirror {
		if !maps.Equal(originals, map[string]string{inputs[0]: canonicalTestPath(t, keep)}) {
			t.Fatalf("unexpected mirror: %v", originals)
		}
		assertJscpdInput(t, inputs[0], []byte("         \nprint(42)\n"))
	} else if inputs[0] != keep || originals != nil {
		t.Fatalf("unexpected direct inputs: %q, originals %v", inputs, originals)
	}
}

// TestJscpdInputsMirrorAtByteLimit verifies that jscpdInputs mirrors all files when any file has a leading licence header, accepts inputs up to maxJscpdInputBytes, and leaves source files untouched.
func TestJscpdInputsMirrorAtByteLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), jscpdScanTimeout)
	defer cancel()
	root, stage := t.TempDir(), t.TempDir()
	rel := filepath.Join("src", "plain.py")
	if err := util.MkdirConfined(root, "src", util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("x"), maxJscpdInputBytes)
	if err := util.WriteFileConfined(root, rel, plain, util.SecureFilePerm); err != nil {
		t.Fatal(err)
	}
	const source = "# licence\r\nprint(42)\r\n"
	if err := util.WriteFileConfined(root, "other.py", []byte(source), util.SecureFilePerm); err != nil {
		t.Fatal(err)
	}
	files := []string{filepath.Join(root, rel), filepath.Join(root, "other.py")}
	inputs, originals, err := jscpdInputs(ctx, stage, files, []rootMapping{{raw: root, abs: root}})
	if err != nil {
		t.Fatal(err)
	}
	if len(inputs) != 2 || !maps.Equal(originals, map[string]string{
		inputs[0]: canonicalTestPath(t, files[0]), inputs[1]: canonicalTestPath(t, files[1]),
	}) {
		t.Fatalf("incomplete mirror: %q, originals %v", inputs, originals)
	}
	if inputs[0] != filepath.Join(filepath.Dir(inputs[1]), rel) || inputs[1] == files[1] {
		t.Fatalf("relative paths changed or originals passed through: %q", inputs)
	}
	assertJscpdInput(t, inputs[0], plain)
	assertJscpdInput(t, inputs[1], []byte("         \r\nprint(42)\r\n"))
	assertJscpdInput(t, files[1], []byte(source))
}

// assertJscpdInput reads path up to maxJscpdInputBytes and fails the test if reading fails or its contents differ from want.
func assertJscpdInput(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := util.ReadFileLimited(path, maxJscpdInputBytes)
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("unexpected contents for %q, read error %v", path, err)
	}
}

// TestJscpdMainRootAtLimit puts the shortest root last in the lookup order.
func TestJscpdMainRootAtLimit(t *testing.T) {
	root := t.TempDir()
	across := make([]string, maxAcrossRoots)
	for i := 0; i < maxAcrossRoots; i++ {
		across[i] = filepath.Join(root, strconv.Itoa(i))
	}
	roots, mainAbs, cross, err := normalizeScanRoots(root, across)
	if err != nil {
		t.Fatal(err)
	}
	if len(roots) != len(across)+1 || roots[len(across)].abs != mainAbs {
		t.Fatalf("expected all %d additional roots before the main root", len(across))
	}
	file := rawJscpdFile{Name: filepath.Join(mainAbs, "main.py"), Start: 2, End: 8}
	loc := resolveFileLocation(file, roots, cross)
	want := FileLocation{Root: root, Path: "main.py", Line: file.Start, EndLine: file.End}
	if loc != want {
		t.Errorf("main file location = %+v, want %+v", loc, want)
	}
	key, rel := relPathForGroupHash(file.Name, mainAbs, roots)
	if key != "" || rel != "main.py" || hashLocationRoot(loc, mainAbs, roots) != "" {
		t.Errorf("main file hash identity = %q, %q, location %+v", key, rel, loc)
	}
}

// TestJscpdInputsNestedRootOrder verifies that jscpdInputs preserves sorted path order and maps all files back to originals when scan roots are nested.
func TestJscpdInputsNestedRootOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), jscpdScanTimeout)
	defer cancel()
	root := t.TempDir()
	if err := util.MkdirConfined(root, "middle", util.SecureDirPerm); err != nil {
		t.Fatal(err)
	}
	roots, _, _, err := normalizeScanRoots(root, []string{filepath.Join(root, "middle")})
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, path := range []string{"a.py", "middle/b.py", "z.py"} {
		if err := util.WriteFileConfined(root, path, []byte("# licence\n"), util.SecureFilePerm); err != nil {
			t.Fatal(err)
		}
		files = append(files, filepath.Join(root, path))
	}
	inputs, originals, err := jscpdInputs(ctx, t.TempDir(), files, roots)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.IsSorted(inputs) || len(originals) != len(files) {
		t.Fatalf("nested root changed input order or lost files: %q", inputs)
	}
}

// TestJscpdInputsRejectOutOfBounds checks path, count and cancellation errors and an all-skipped scan.
func TestJscpdInputsRejectOutOfBounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), jscpdScanTimeout)
	defer cancel()
	root, stage := t.TempDir(), t.TempDir()
	roots := []rootMapping{{raw: root, abs: root}}
	if _, _, err := jscpdInputs(ctx, stage, make([]string, maxForeignScanFiles+1), roots); err == nil {
		t.Error("excess file count accepted")
	}
	if _, _, err := jscpdInputs(ctx, stage, []string{stage}, roots); err == nil {
		t.Error("input outside scan roots accepted")
	}
	if err := util.WriteFileConfined(root, "large.py", make([]byte, maxJscpdInputBytes+1), util.SecureFilePerm); err != nil {
		t.Fatal(err)
	}
	files := []string{filepath.Join(root, "large.py")}
	if pairs, err := executeJscpd(ctx, root, "must-not-run", files, roots); err != nil || len(pairs) != 0 {
		t.Errorf("all-skipped scan = %v, %v, want no invocation", pairs, err)
	}
	cancel()
	if _, _, err := jscpdInputs(ctx, stage, files, roots); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled scan error = %v, want context.Canceled", err)
	}
}

// TestForeignLeadingLicence verifies that leadingLicence extracts only the initial licence comment across supported languages while preserving shebangs, inline code, and later comments.
func TestForeignLeadingLicence(t *testing.T) {
	// REUSE-IgnoreStart
	const (
		slash  = "// SPDX-FileCopyrightText: Example\n// retained terms\n"
		hash   = "# SPDX-License-Identifier: MIT\r\n# terms\r\n"
		block  = "/* A License\n * with terms. */"
		html   = "<!-- LICENCE -->"
		nested = "/* notice /* inner */\n SPDX-License-Identifier: MIT */"
	)
	// REUSE-IgnoreEnd
	for _, tc := range []struct{ name, path, source, want string }{
		{"c_inline_code", "a.h", block + " int a;", block},
		{"c_no_nesting", "a.c", "/* licence /* inner */ int x;", "/* licence /* inner */"},
		{"rust_marker_after_inner", "a.rs", nested + " fn f() {}", nested},
		{"swift", "a.swift", nested, nested},
		{"kotlin", "a.kt", nested, nested},
		{"scala", "a.scala", nested, nested},
		{"dart", "a.dart", nested, nested},
		{"rust_unclosed_outer", "a.rs", "/* licence /* inner */", ""},
		{"cpp", "b.cpp", slash + "int b;", slash},
		{"cuda", "kernel.cu", block + "/* licence */", block},
		{"go", "x.go", slash + "\n// Package x ...", slash},
		{"shell", "hook.sh", "#!/bin/sh\r\n" + hash + "exit 0", hash},
		{"python", "app.py", "\xef\xbb\xbf#!/usr/bin/python\n\n" + hash, hash},
		{"yaml", "flow.yml", hash + "name: example", hash},
		{"markdown", "README.md", html + "\n# Heading", html},
		{"directive", "a.c", "#define LICENSE 1\n" + slash, ""},
		{"heading", "README.md", "# License\n" + html, ""},
		{"ordinary_first", "a.c", "/* overview */\n" + block, ""},
		{"after_blank", "a.py", "# overview\n\n" + hash, ""},
		{"after_code", "a.c", "void work() {\n" + block, ""},
		{"word_boundary", "a.c", "// unlicensed\n", ""},
		{"unterminated", "a.c", "/* licence\nint a;", ""},
		{"no_final_lf", "a.sh", "# licence", "# licence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(leadingLicence(tc.path, []byte(tc.source))); got != tc.want {
				t.Errorf("header = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestJscpdNestedRustHeader checks the staged bytes through the outer close and same-line code.
func TestJscpdNestedRustHeader(t *testing.T) {
	dir := t.TempDir()
	const first = "/* licence /* inner /* deeper */ */"
	const last = " terms */"
	const code = " fn f() {}\n"
	if err := stageJscpdInput(dir, "lib.rs", []byte(first+"\r\n"+last+code)); err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat(" ", len(first)) + "\r\n" + strings.Repeat(" ", len(last)) + code
	assertJscpdInput(t, filepath.Join(dir, "lib.rs"), []byte(want))
}

// TestForeignLeadingLicence_LineCap verifies that leadingLicence accepts headers up to maxLicenceLines and returns nil when a line or block header exceeds the cap.
func TestForeignLeadingLicence_LineCap(t *testing.T) {
	for _, tc := range []struct{ name, path, open, line, closeMark string }{
		{"line", "a.c", "// license\n", "// terms\n", "// end"},
		{"block", "a.c", "/* license\n", " * terms\n", " */"},
		{"nested", "a.rs", "/* license /* nested */\n", " * terms\n", " */"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.open + strings.Repeat(tc.line, maxLicenceLines-2)
			atCap := body + tc.closeMark
			if got := string(leadingLicence(tc.path, []byte(atCap))); got != atCap {
				t.Error("complete header at line cap missed")
			}
			if got := leadingLicence(tc.path, []byte(body+tc.line+tc.closeMark)); len(got) != 0 {
				t.Error("overlong header partially stripped")
			}
		})
	}
}

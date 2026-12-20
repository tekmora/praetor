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
	"strings"
	"testing"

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
	for i, body := range []string{first, "# SPDX-License-Identifier: MIT\n\n" + first + "separator()\n" + last, last} {
		if err := os.WriteFile(files[i], []byte(body), util.SecureFilePerm); err != nil {
			t.Fatal(err)
		}
	}
	roots := []rootMapping{{raw: root, abs: root}}
	direct, err := runJscpd(ctx, root, bin, t.TempDir(), files)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := executeJscpd(ctx, root, bin, files, roots)
	if err != nil {
		t.Fatal(err)
	}
	want := mergeDuplicatePairs(direct, roots, root, false)
	got := mergeDuplicatePairs(staged, roots, root, false)
	if len(want) < 2 || !reflect.DeepEqual(got, want) {
		t.Fatalf("staged groups = %+v, direct groups = %+v", got, want)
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
	if len(inputs) != 2 || !maps.Equal(originals, map[string]string{inputs[0]: files[0], inputs[1]: files[1]}) {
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

// TestJscpdInputsRejectOutOfBounds verifies that jscpdInputs rejects excess file counts, paths outside scan roots, files larger than maxJscpdInputBytes, and cancelled contexts.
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
	if _, _, err := jscpdInputs(ctx, stage, files, roots); !errors.Is(err, util.ErrFileTooLarge) {
		t.Errorf("oversized input error = %v, want ErrFileTooLarge", err)
	}
	cancel()
	if _, _, err := jscpdInputs(ctx, stage, files, roots); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled scan error = %v, want context.Canceled", err)
	}
}

// TestForeignLeadingLicence verifies that leadingLicence extracts only the initial licence comment across supported languages while preserving shebangs, inline code, and later comments.
func TestForeignLeadingLicence(t *testing.T) {
	const (
		slash = "// SPDX-FileCopyrightText: Example\n// retained terms\n"
		hash  = "# SPDX-License-Identifier: MIT\r\n# terms\r\n"
		block = "/* A License\n * with terms. */"
		html  = "<!-- LICENCE -->"
	)
	for _, tc := range []struct{ name, path, source, want string }{
		{"c_inline_code", "a.h", block + " int a;", block},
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

// TestForeignLeadingLicence_LineCap verifies that leadingLicence accepts headers up to maxLicenceLines and returns nil when a line or block header exceeds the cap.
func TestForeignLeadingLicence_LineCap(t *testing.T) {
	for _, tc := range []struct{ name, open, line, closeMark string }{
		{"line", "// license\n", "// terms\n", "// end"},
		{"block", "/* license\n", " * terms\n", " */"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.open + strings.Repeat(tc.line, maxLicenceLines-2)
			atCap := body + tc.closeMark
			if got := string(leadingLicence("a.c", []byte(atCap))); got != atCap {
				t.Error("complete header at line cap missed")
			}
			if got := leadingLicence("a.c", []byte(body+tc.line+tc.closeMark)); len(got) != 0 {
				t.Error("overlong header partially stripped")
			}
		})
	}
}

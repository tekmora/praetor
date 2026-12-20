// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package dedupe

import (
	"strings"
	"testing"
)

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

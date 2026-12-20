// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// gateMissingModule names the standard module the gate's toolchain container Python lacks; the
// name is split so this file does not match its own scan.
const gateMissingModule = "unit" + "test"

// gateMissingModuleLines lists the non-comment lines of src that name gateMissingModule.
func gateMissingModuleLines(name string, src []byte) []string {
	var found []string
	for i, line := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") || !strings.Contains(line, gateMissingModule) {
			continue
		}
		found = append(found, name+":"+strconv.Itoa(i+1))
	}
	return found
}

// TestPythonProgramsAvoidGateMissingModule keeps every Python program this package's tests run
// runnable on the gate's toolchain container: plain attribute swaps stand in for mock patching.
func TestPythonProgramsAvoidGateMissingModule(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		src, err := os.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if found := gateMissingModuleLines(entry.Name(), src); len(found) > 0 {
			t.Errorf("Python programs import %s, absent on the gate container: %v", gateMissingModule, found)
		}
	}
}

// TestGateMissingModuleLines_3D: a planted import is found, a comment is not, an empty source yields nothing.
func TestGateMissingModuleLines_3D(t *testing.T) {
	planted := []byte("x := `\nfrom " + gateMissingModule + ".mock import patch\n`\n")
	if got := gateMissingModuleLines("p.go", planted); len(got) != 1 || got[0] != "p.go:2" {
		t.Fatalf("positive: planted import not found: %v", got)
	}
	comment := []byte("\t// no " + gateMissingModule + " here\n")
	if got := gateMissingModuleLines("c.go", comment); len(got) != 0 {
		t.Fatalf("negative: comment flagged: %v", got)
	}
	if got := gateMissingModuleLines("e.go", nil); len(got) != 0 {
		t.Fatalf("boundary: empty source flagged: %v", got)
	}
}

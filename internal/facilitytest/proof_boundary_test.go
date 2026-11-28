// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build unix

package facilitytest

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// writeBoundaryFile writes contents to path with mode 0600, failing the test on error.
func writeBoundaryFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

// prepareBoundaryPath creates the path fixture for the given kind (valid, too large,
// symlink, or FIFO), leaving the path absent for other kinds such as missing.
func prepareBoundaryPath(t *testing.T, kind, dir, path string) {
	t.Helper()
	switch kind {
	case "valid":
		writeBoundaryFile(t, path, "0\n")
	case "too large":
		writeBoundaryFile(t, path, "000\n")
	case "symlink":
		target := filepath.Join(dir, "target")
		writeBoundaryFile(t, target, "0\n")
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	case "FIFO":
		if err := syscall.Mkfifo(path, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// checkBoundaryRead asserts that readProofFile returned "0\n" without error for the valid
// kind and returned an error for every other kind.
func checkBoundaryRead(t *testing.T, kind string, got []byte, err error) {
	t.Helper()
	if kind != "valid" {
		if err == nil {
			t.Fatalf("readProofFile accepted %s: %q", kind, got)
		}
		return
	}
	if err != nil || !bytes.Equal(got, []byte("0\n")) {
		t.Fatalf("readProofFile = %q, %v; want %q, nil", got, err, "0\n")
	}
}

// TestReadProofFileBoundary checks that readProofFile with a size limit of 2 accepts a
// valid file and rejects oversized, missing, symlink, and FIFO paths.
func TestReadProofFileBoundary(t *testing.T) {
	for _, kind := range []string{"valid", "too large", "missing", "symlink", "FIFO"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "repairrun.exit")
			prepareBoundaryPath(t, kind, dir, path)
			got, err := readProofFile(path, 2)
			checkBoundaryRead(t, kind, got, err)
		})
	}
}

// TestReadFacilityChildExitCanonical checks that readFacilityChild accepts only canonical
// decimal exit codes from 0 to 255 with at most one trailing newline.
func TestReadFacilityChildExitCanonical(t *testing.T) {
	for _, tc := range []struct {
		text string
		code int
		ok   bool
	}{
		{"0", 0, true},
		{"0\n", 0, true},
		{"255\n", 255, true},
		{"not an exit status\n", 0, false},
		{"", 0, false},
		{"\n", 0, false},
		{"0\n\n", 0, false},
		{"00", 0, false},
		{"01", 0, false},
		{"+0", 0, false},
		{"-0", 0, false},
		{"-1", 0, false},
		{"256", 0, false},
		{" 0", 0, false},
		{"0 ", 0, false},
		{"0\r\n", 0, false},
		{"1_0", 0, false},
		{"0x1", 0, false},
		{"0\x00", 0, false},
	} {
		dir := t.TempDir()
		writeBoundaryFile(t, filepath.Join(dir, "repairrun.exit"), tc.text)
		writeBoundaryFile(t, filepath.Join(dir, "repairrun.events"), "")
		child, err := readFacilityChild(dir, "repairrun")
		if tc.ok {
			if err != nil || child.Exit.Code != tc.code {
				t.Errorf("readFacilityChild(%q) = code %d, %v; want code %d, nil", tc.text, child.Exit.Code, err, tc.code)
			}
		} else if err == nil {
			t.Errorf("readFacilityChild accepted exit text %q", tc.text)
		}
	}
}

// TestOrdinaryFailureReportsControl checks that a failing ordinary run returns an error and
// logs the control test name and the tool's output.
func TestOrdinaryFailureReportsControl(t *testing.T) {
	goTool := filepath.Join(t.TempDir(), "go")
	if err := util.WriteFileExclusive(goTool, []byte("#!/bin/sh\nprintf 'planted control reason\\n'\nexit 23\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	err := checkOrdinary(t.Context(), goTool, "loopback", &log)
	if err == nil || !bytes.Contains(log.Bytes(), []byte("TestGoRaceRealNamespacePlanted")) || !bytes.Contains(log.Bytes(), []byte("planted control reason")) {
		t.Fatalf("control failure = %v, diagnostic %q", err, log.String())
	}
}

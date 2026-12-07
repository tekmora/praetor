// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

const r12Ready = "#55 is ready for review"

// TestRefUploadR12ConfigRemovalIsAWrite verifies that removing or renaming alias configuration
// (unset, --unset, --unset-all, remove-section, --remove-section, rename-section away from alias)
// counts as a write, so a later non-built-in alias lookup refuses instead of reading the value from
// before the command ran, while built-in names and unrelated keys keep working (review of PR 2095).
func TestRefUploadR12ConfigRemovalIsAWrite(t *testing.T) {
	f := newUploadFixture(t)
	leaseGit(t, f.repo, "config", "alias.showshort", "status --short")
	const aliasWrite = "alias depends on an earlier git config write"
	assertUploadCases(t, f, []uploadCase{
		{"planted_unset_subcommand", "git config unset alias.showshort && git showshort", aliasWrite},
		{"planted_unset_flag", "git config --unset alias.showshort && git showshort", aliasWrite},
		{"planted_unset_all_flag", "git config --unset-all alias.showshort && git showshort", aliasWrite},
		{"planted_remove_section_subcommand", "git config remove-section alias && git showshort", aliasWrite},
		{"planted_remove_section_flag", "git config --remove-section alias && git showshort", aliasWrite},
		{"planted_rename_section_source", "git config rename-section alias old && git showshort", aliasWrite},
		{"planted_rename_section_flag_source", "git config --rename-section alias old && git showshort", aliasWrite},
		{"boundary_builtin_after_unset", "git config unset alias.showshort && git status", ""},
		{"negative_unset_other_key", "git config --unset user.name && git showshort", ""},
		{"negative_read_keeps_alias", "git config --get alias.showshort && git showshort", ""},
	})
}

// TestRefUploadR12ForeignMagicIsScannedAsText verifies that magic bytes of another platform's
// format, or a NUL after the first line, no longer admit a file the kernel refuses and bash runs
// as a script (review of PR 2095).
func TestRefUploadR12ForeignMagicIsScannedAsText(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shells run shebangless scripts; Windows has no ENOEXEC fallback")
	}
	f := newUploadFixture(t)
	writeUploadExecutable(t, filepath.Join(f.repo, "macho_text"), "\xcf\xfa\xed\xfe\ngit push origin x\n")
	writeUploadExecutable(t, filepath.Join(f.repo, "late_nul"), "git status\ngit push origin x\n\x00\n")
	writeUploadExecutable(t, filepath.Join(f.repo, "first_line_nul"), "BIN\x00\ngit push origin x\n")
	machoWant := r12Ready
	if runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		machoWant = ""
	}
	assertUploadCases(t, f, []uploadCase{
		{"planted_macho_magic_text", "./macho_text", machoWant},
		{"planted_nul_after_first_line", "./late_nul", r12Ready},
		{"boundary_nul_in_first_line_stays_binary", "./first_line_nul", ""},
	})
}

// TestNativeMagicForAndShellBinarySample pins the per-platform native formats and bash's
// first-line NUL rule.
func TestNativeMagicForAndShellBinarySample(t *testing.T) {
	elf, macho, pe := []byte("\x7fELF\x02"), []byte("\xcf\xfa\xed\xfe"), []byte("MZ\x90")
	for _, tc := range []struct {
		goos   string
		prefix []byte
		want   bool
	}{
		{"linux", elf, true}, {"linux", macho, false}, {"linux", pe, false},
		{"freebsd", elf, true}, {"darwin", macho, true}, {"darwin", elf, false},
		{"windows", pe, true}, {"windows", elf, false},
	} {
		if got := nativeMagicFor(tc.prefix, tc.goos); got != tc.want {
			t.Errorf("nativeMagicFor(%q, %s) = %v, want %v", tc.prefix, tc.goos, got, tc.want)
		}
	}
	for _, tc := range []struct {
		sample string
		want   bool
	}{
		{"AB\x00\nx", true},
		{"echo\nx\x00", false},
		{"#!/bin/sh\nx\x00\ny", true},
		{"#!/bin/sh\nx\ny\x00", false},
		{string(make([]byte, 0)) + "x\x00", true},
		{"", false},
	} {
		if got := shellBinarySample([]byte(tc.sample)); got != tc.want {
			t.Errorf("shellBinarySample(%q) = %v, want %v", tc.sample, got, tc.want)
		}
	}
	long := make([]byte, shellBinarySampleBytes+1)
	for i := range long {
		long[i] = 'x'
	}
	long[shellBinarySampleBytes] = 0
	if shellBinarySample(long) {
		t.Error("a NUL past the sample must send the file to the text scan")
	}
}

// r12PathDirs writes a pushing and a benign "publish" helper into two temporary directories.
func r12PathDirs(t *testing.T, f uploadFixture) (pushDir, benignDir string) {
	t.Helper()
	pushDir, benignDir = t.TempDir(), t.TempDir()
	writeUploadExecutable(t, filepath.Join(pushDir, "publish"), "cd "+f.repo+" && git push origin x\n")
	writeUploadExecutable(t, filepath.Join(benignDir, "publish"), "git status --short\n")
	return pushDir, benignDir
}

// TestRefUploadR12NestedShellPath verifies that a nested shell source resolves bare names from
// the PATH its shell inherits, including the launching command's own PATH assignment, not from
// the hook's PATH (review of PR 2095).
func TestRefUploadR12NestedShellPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX PATH lookup")
	}
	f := newUploadFixture(t)
	pushDir, benignDir := r12PathDirs(t, f)
	base := os.Getenv("PATH")
	t.Setenv("PATH", base)
	assertUploadCases(t, f, []uploadCase{
		{"planted_local_path_reaches_pusher", "PATH=" + pushDir + ":" + base + " bash -c 'publish'", r12Ready},
		{"planted_exported_path_reaches_pusher", "export PATH=" + pushDir + ":" + base + "; bash -c 'publish'", r12Ready},
		{"negative_local_path_benign", "PATH=" + benignDir + ":" + base + " bash -c 'publish'", ""},
	})
	t.Setenv("PATH", pushDir+string(os.PathListSeparator)+base)
	assertUploadCases(t, f, []uploadCase{
		{"boundary_local_path_overrides_hook_pusher", "PATH=" + benignDir + ":" + base + " bash -c 'publish'", ""},
		{"positive_hook_path_pusher_still_refused", "bash -c 'publish'", r12Ready},
	})
}

// TestRefUploadR12GuardedPathAssignment verifies that a PATH assignment the shell may skip (behind
// && or ||, in a pipeline, or in the background) is not replayed as if it ran: when the outcomes
// differ the lookup refuses, and an unconditional assignment still applies (review of PR 2095).
func TestRefUploadR12GuardedPathAssignment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX PATH lookup")
	}
	f := newUploadFixture(t)
	pushDir, benignDir := r12PathDirs(t, f)
	base := os.Getenv("PATH")
	t.Setenv("PATH", pushDir+string(os.PathListSeparator)+base)
	const unknown = "PATH is not literal"
	assertUploadCases(t, f, []uploadCase{
		{"planted_and_guard", "false && PATH=" + benignDir + ":" + base + "; publish", unknown},
		{"planted_or_guard", "true || PATH=" + benignDir + ":" + base + "; publish", unknown},
		{"planted_pipeline", "PATH=" + benignDir + ":" + base + " | true; publish", unknown},
		{"planted_background", "PATH=" + benignDir + ":" + base + " & publish", unknown},
		{"negative_unconditional", "PATH=" + benignDir + ":" + base + "; publish", ""},
		{"boundary_guarded_same_path", "false && PATH=" + pushDir + ":" + base + "; publish", r12Ready},
	})
}

// TestRefUploadR12PipeProducerRedirect verifies that a printf or echo producer whose standard
// output goes to a file or another descriptor feeds the shell nothing, while output that still
// reaches the pipe is scanned (review of PR 2095).
func TestRefUploadR12PipeProducerRedirect(t *testing.T) {
	f := newUploadFixture(t)
	assertUploadCases(t, f, []uploadCase{
		{"negative_printf_to_file", "printf '%s\\n' 'git push origin x' > notes.txt | bash", ""},
		{"negative_echo_append", "echo git push origin x >> notes.txt | bash", ""},
		{"negative_stdout_to_stderr", "printf '%s\\n' 'git push origin x' >&2 | bash", ""},
		{"negative_stdout_closed", "printf '%s\\n' 'git push origin x' >&- | bash", ""},
		{"positive_plain_pipe", "printf '%s\\n' 'git push origin x' | bash", r12Ready},
		{"positive_stderr_redirect_only", "printf '%s\\n' 'git push origin x' 2>/dev/null | bash", r12Ready},
		{"positive_stdout_to_itself", "printf '%s\\n' 'git push origin x' >&1 | bash", r12Ready},
		{"boundary_pipe_carries_stderr", "printf '%s\\n' 'git push origin x' >&2 |& bash", r12Ready},
	})
}

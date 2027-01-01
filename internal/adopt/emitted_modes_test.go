// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// scriptWithMode is a script with a #! line that adoption renders, with the step that writes it and an earlier text of it.
type scriptWithMode struct {
	current, earlier string
	step             func(*testing.T, *adoptSession) error
}

// scriptsWithMode returns every rendered file that starts with #!. One without a step here fails, so a new script gets a mode test.
func scriptsWithMode(t *testing.T) map[string]scriptWithMode {
	t.Helper()
	scripts := map[string]scriptWithMode{
		evasionHookFile: {earlier: earlierInterceptor(t),
			step: func(t *testing.T, s *adoptSession) error { return reconcileEvasionHook(t.Context(), s, false) }},
		engineLauncherFile:      {step: func(t *testing.T, s *adoptSession) error { return reconcileEngineLauncher(t.Context(), s) }},
		commitMessageScriptFile: {step: func(t *testing.T, s *adoptSession) error { return reconcileCommitMessageScript(t.Context(), s) }},
	}
	for rel, text := range emittedHookRenderings(t) {
		if !strings.HasPrefix(text, "#!") {
			continue
		}
		script, ok := scripts[rel]
		if !ok {
			t.Fatalf("%s starts with #! and has no mode test", rel)
		}
		script.current = text
		scripts[rel] = script
	}
	return scripts
}

// scriptMode returns the permission bits of the script at rel.
func scriptMode(t *testing.T, repo, rel string) os.FileMode {
	t.Helper()
	info, err := os.Stat(filepath.Join(repo, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

// runScriptStep writes existing at rel with mode 0644, unless it is empty, runs the step and returns the mode the script has afterwards.
func runScriptStep(t *testing.T, rel, existing string, step func(*testing.T, *adoptSession) error) os.FileMode {
	t.Helper()
	s := plantScript(t, rel, existing, filePerm)
	if err := step(t, s); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return scriptMode(t, s.repoPath, rel)
}

// plantScript returns a session over a new repository that holds text at rel with mode, or nothing for an empty text.
func plantScript(t *testing.T, rel, text string, mode os.FileMode) *adoptSession {
	t.Helper()
	s := &adoptSession{repoPath: t.TempDir(), report: &AdoptReport{DebtBreakdown: map[string]int{}}}
	if text == "" {
		return s
	}
	full := filepath.Join(s.repoPath, filepath.FromSlash(rel))
	mustWrite(t, full, text)
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
	return s
}

// A script that starts with #! and that nobody may run is the finding EXE001 of Ruff, so adoption leaves none: a new one, one that holds
// the current text and an unedited earlier one are executable afterwards. Negative: an edited copy keeps its mode with its text.
func TestEmittedScripts_AreExecutable(t *testing.T) {
	skipWithoutModes(t)
	for rel, script := range scriptsWithMode(t) {
		for name, existing := range map[string]string{"new": "", "current": script.current} {
			if got := runScriptStep(t, rel, existing, script.step); got != execPerm {
				t.Errorf("%s, %s: mode %04o, want %04o", rel, name, got, execPerm)
			}
		}
		if got := runScriptStep(t, rel, script.current+"# own line\n", script.step); got != filePerm {
			t.Errorf("%s, edited: mode %04o, want %04o", rel, got, filePerm)
		}
	}
	// The launcher: TestScriptMode_Boundary_EarlierLauncher. The commit-msg script: TestCheckpointSourceModeRefresh covers its writer.
	interceptor := scriptsWithMode(t)[evasionHookFile]
	if got := runScriptStep(t, evasionHookFile, interceptor.earlier, interceptor.step); got != execPerm {
		t.Errorf("earlier interceptor: mode %04o, want %04o", got, execPerm)
	}
}

// Boundary: an unedited earlier launcher is refreshed in every mode, one that takes no write included, gets the execute bit and no right for
// others, and the report says so. A read-only one was refused when its refresh went through the writer of the interceptor.
func TestScriptMode_Boundary_EarlierLauncher(t *testing.T) {
	skipWithoutModes(t)
	earlier := engineLauncherScript + "# earlier\n"
	digest := fixtureDigest(t, "planted earlier launcher", []byte(earlier))
	priorEngineLauncherDigests[digest] = "planted"
	t.Cleanup(func() { delete(priorEngineLauncherDigests, digest) })
	// Planted: 0744 and 0754 ended at 0755, since the writer takes every execute bit and the mode was read behind it.
	for mode, want := range map[os.FileMode]os.FileMode{0o644: 0o755, 0o444: 0o555, 0o600: 0o700, 0o640: 0o750, 0o744: 0o744, 0o754: 0o754, 0o775: 0o755} {
		s := plantScript(t, engineLauncherFile, earlier, mode)
		err := reconcileEngineLauncher(t.Context(), s)
		text := mustRead(t, filepath.Join(s.repoPath, filepath.FromSlash(engineLauncherFile)))
		if got := scriptMode(t, s.repoPath, engineLauncherFile); err != nil || got != want || text != engineLauncherScript {
			t.Errorf("%04o became %04o, want %04o, refreshed %t: %v", mode, got, want, text == engineLauncherScript, err)
		}
		if said := fmt.Sprintf("%+v", s.report.ActionDetails); strings.Contains(said, "and made it executable") != (mode&0o100 == 0) {
			t.Errorf("%04o: what the report says of the mode: %s", mode, said)
		}
	}
}

// The mode is made from the one the script has under the lock. Planted: a right that somebody took away behind the first lookup came back.
func TestScriptMode_MadeFromThePresentOne(t *testing.T) {
	current, refreshed := scaffold{executeAsRead: true}, scaffold{executeAsRead: true, formerMode: 0o744}
	for name, tc := range map[string]struct {
		sc        scaffold
		now, want os.FileMode
	}{
		"current text":                      {current, 0o644, 0o755},
		"current text, rights taken away":   {current, 0o600, 0o700},
		"owner may run it":                  {current, 0o744, 0o744},
		"refreshed":                         {refreshed, 0o644, 0o744},
		"refreshed, rights taken away":      {refreshed, 0o600, 0o700},
		"another script has the mode of sc": {scaffold{perm: execPerm}, 0o600, execPerm},
	} {
		if got := tc.sc.scriptMode(tc.now); got != tc.want {
			t.Errorf("%s: %04o, want %04o", name, got, tc.want)
		}
	}
}

// Planted: on Windows, which has no execute bit, a refreshed script counted as one that had just been made executable.
func TestMayRun_Platforms(t *testing.T) {
	for _, tc := range []struct {
		goos, text string
		mode       os.FileMode
		want       bool
	}{
		{"windows", engineLauncherScript, 0o644, true}, {"windows", "echo\n", 0o755, false},
		{"linux", engineLauncherScript, 0o644, false}, {"linux", engineLauncherScript, 0o744, true},
	} {
		if runtime.GOOS == "windows" && tc.goos != "windows" {
			continue // a file here has no execute bit to read
		}
		s := plantScript(t, engineLauncherFile, tc.text, tc.mode)
		s.goos = tc.goos
		if got := s.mayRun(filepath.Join(s.repoPath, filepath.FromSlash(engineLauncherFile)), []byte(tc.text)); got != tc.want {
			t.Errorf("%s, %04o, %.9q: %t", tc.goos, tc.mode, tc.text, got)
		}
	}
	if s := plantScript(t, engineLauncherFile, "", filePerm); !s.mayRun(filepath.Join(s.repoPath, "absent"), nil) {
		t.Error("an absent file counts as one that lacks the bit")
	}
}

// Planted: the plan of a new script did not say that it is executable.
func TestEmittedScripts_PlanNamesTheExecuteBit(t *testing.T) {
	skipWithoutModes(t)
	for rel, script := range scriptsWithMode(t) {
		if rel == commitMessageScriptFile {
			continue // its mode is exact, and its text says what installs it
		}
		for _, dry := range []bool{true, false} {
			s := plantScript(t, rel, "", filePerm)
			s.opts.DryRun = dry
			if err := script.step(t, s); err != nil {
				t.Fatal(err)
			}
			if said := fmt.Sprintf("%+v", s.report.ActionDetails); !strings.Contains(said, "(executable)") {
				t.Errorf("%s, dry run %t: %s", rel, dry, said)
			}
		}
	}
}

// Boundary: a narrower mode gets no right for others, and one that its owner may run stays.
func TestInterceptorMode_Boundary_NarrowerModes(t *testing.T) {
	skipWithoutModes(t)
	for mode, want := range map[os.FileMode]os.FileMode{0o600: 0o700, 0o640: 0o750, 0o744: 0o744, 0o755: 0o755} {
		s := plantScript(t, evasionHookFile, buildBlockEvasionPY(), mode)
		if err := reconcileEvasionHook(t.Context(), s, false); err != nil || scriptMode(t, s.repoPath, evasionHookFile) != want {
			t.Errorf("%04o became %04o, want %04o: %v", mode, scriptMode(t, s.repoPath, evasionHookFile), want, err)
		}
	}
}

// Boundary: a dry run names the mode and changes nothing.
func TestInterceptorMode_Boundary_DryRun(t *testing.T) {
	skipWithoutModes(t)
	s := plantScript(t, evasionHookFile, buildBlockEvasionPY(), filePerm)
	s.opts.DryRun = true
	err := reconcileEvasionHook(t.Context(), s, false)
	named := slices.ContainsFunc(s.report.ActionDetails, func(d ActionDetail) bool { return d.Details == "Restored file mode to 0755" })
	if err != nil || !named || scriptMode(t, s.repoPath, evasionHookFile) != filePerm {
		t.Errorf("dry run: named %t, mode %04o, %v", named, scriptMode(t, s.repoPath, evasionHookFile), err)
	}
}

// Boundary: a repository that links the folder of its hook files keeps adopting, and both scripts behind the link are made executable. The
// launcher was refused there when its mode went through the writer that follows no link.
func TestScriptMode_Boundary_LinkedFolder(t *testing.T) {
	skipWithoutModes(t)
	for rel, script := range scriptsWithMode(t) {
		if rel == commitMessageScriptFile {
			continue // stands in .lefthook, and its writer follows no link on main either
		}
		s := plantScript(t, rel, script.current, filePerm)
		if err := errors.Join(os.Rename(filepath.Join(s.repoPath, ".config"), filepath.Join(s.repoPath, "tooling")),
			os.Symlink("tooling", filepath.Join(s.repoPath, ".config"))); err != nil {
			t.Fatal(err)
		}
		if err := script.step(t, s); err != nil || scriptMode(t, s.repoPath, rel) != execPerm {
			t.Errorf("%s: mode %04o, %v", rel, scriptMode(t, s.repoPath, rel), err)
		}
	}
}

// Boundary: a link to the interceptor is left alone with its target.
func TestInterceptorMode_Boundary_Link(t *testing.T) {
	skipWithoutModes(t)
	s := plantScript(t, evasionHookFile, buildBlockEvasionPY(), filePerm)
	full := filepath.Join(s.repoPath, filepath.FromSlash(evasionHookFile))
	if err := errors.Join(os.Rename(full, full+".store"), os.Symlink(filepath.Base(full)+".store", full)); err != nil {
		t.Fatal(err)
	}
	if err := reconcileEvasionHook(t.Context(), s, false); err != nil || scriptMode(t, s.repoPath, evasionHookFile) != filePerm {
		t.Errorf("link: mode %04o, %v", scriptMode(t, s.repoPath, evasionHookFile), err)
	}
}

// Negative: a payload of another type is refused with its reason and never crashes, which the harness would read as an approval or an
// error of the hook. Ruff wants a TypeError there, and the refusal caught a ValueError alone.
func TestEmittedInterceptor_Negative_PayloadOfAnotherType(t *testing.T) {
	python, script := emittedInterceptor(t)
	for payload, want := range map[string]string{
		"[]": "hook input must be one JSON object", "null": "hook input must be one JSON object",
		`{"tool_input":[]}`: "tool_input must be an object", `{}`: "tool_input must be an object",
		`{"tool_input":{"command":1}}`: "tool_input.command must be nonempty text",
	} {
		if code, stderr := runInterceptorOutput(t, python, script, []byte(payload), nil); code == 0 || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit %d, %q, want %q", payload, code, stderr, want)
		}
	}
}

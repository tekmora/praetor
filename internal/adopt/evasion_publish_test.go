// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package adopt

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// refreshInterceptor publishes the current interceptor over the one in a new repository, as the refresh does after it read observed there.
// onDisk is what the file holds by then. It returns the file, its state before the publish and the publish error.
func refreshInterceptor(t *testing.T, observed, onDisk string) (string, os.FileInfo, error) {
	t.Helper()
	repo := t.TempDir()
	full := filepath.Join(repo, filepath.FromSlash(evasionHookFile))
	mustWrite(t, full, onDisk)
	before, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	s := &adoptSession{repoPath: repo, goos: "linux", report: &AdoptReport{DebtBreakdown: map[string]int{}}}
	sc := scaffold{rel: evasionHookFile, perm: execPerm, content: []byte(buildBlockEvasionPY())}
	return full, before, s.publishPriorRefresh(context.Background(), full, []byte(observed), sc.content, sc)
}

// The refresh writes the interceptor beside the old one and renames it over it, so no reader and no interrupted run sees half a file.
func TestPublishPriorRefresh_Positive_InterceptorReplacedNotRewritten(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the engine compares access on Linux alone, so the refresh writes in place here")
	}
	const earlier = "#!/usr/bin/env python3\n# earlier rendering\n"
	full, before, err := refreshInterceptor(t, earlier, earlier)
	if err != nil {
		t.Fatalf("publish: %v", err)
	}
	after, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	if mustRead(t, full) != buildBlockEvasionPY() {
		t.Error("interceptor does not hold the current rendering")
	}
	if os.SameFile(before, after) {
		t.Error("interceptor was rewritten in place")
	}
}

// An edit between the read that classified the file and the publish is kept, and the refresh fails.
func TestPublishPriorRefresh_Negative_InterceptorEditedInBetweenKept(t *testing.T) {
	const earlier = "#!/usr/bin/env python3\n# earlier rendering\n"
	const edited = earlier + "# repository note\n"
	full, _, err := refreshInterceptor(t, earlier, edited)
	if err == nil {
		t.Error("publish over changed bytes reported no error")
	}
	if got := mustRead(t, full); got != edited {
		t.Errorf("edit was overwritten: %d bytes", len(got))
	}
}

// earlierInterceptor returns an interceptor an earlier release wrote, which a plain run refreshes.
func earlierInterceptor(t *testing.T) string {
	t.Helper()
	text := string(readFixtureDir(t, priorEvasionFixtures)["abbrev-windows.block_evasion.py"])
	if text == "" || text == buildBlockEvasionPY() {
		t.Fatal("the earlier rendering fixture is gone or current")
	}
	return text
}

// refreshStep runs the interceptor step of adoption over repo.
func refreshStep(repo string) (*adoptSession, error) {
	s := &adoptSession{repoPath: repo, report: &AdoptReport{DebtBreakdown: map[string]int{}}}
	return s, reconcileEvasionHook(context.Background(), s, false)
}

// plantInterceptor writes an earlier rendering at the interceptor's place in a new repository.
func plantInterceptor(t *testing.T) (repo, full string) {
	t.Helper()
	repo = t.TempDir()
	full = filepath.Join(repo, filepath.FromSlash(evasionHookFile))
	mustWrite(t, full, earlierInterceptor(t))
	return repo, full
}

// moveBehindLink renames the directory at rel to store and leaves a symlink to store in its place.
func moveBehindLink(t *testing.T, repo, rel, store string) string {
	t.Helper()
	link := filepath.Join(repo, filepath.FromSlash(rel))
	if err := os.Rename(link, store); err != nil {
		t.Fatal(err)
	}
	target, err := filepath.Rel(filepath.Dir(link), store)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	return link
}

// setMode changes a mode for one test and puts the old one back afterwards, so the temporary directory can be removed.
func setMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(path, before.Mode().Perm()); err != nil {
			t.Error(err)
		}
	})
}

// skipWithoutModes skips where a permission bit refuses nothing.
func skipWithoutModes(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission bits refuse nothing here: Windows has no such bits and root passes them")
	}
}

// A link above the hooks folder that stays inside the repository is followed, as the write in place followed it.
func TestRefreshInterceptor_Positive_LinkInsideRepositoryFollowed(t *testing.T) {
	for _, linked := range []string{".config", ".config/agent"} {
		t.Run(linked, func(t *testing.T) {
			repo, full := plantInterceptor(t)
			link := moveBehindLink(t, repo, linked, filepath.Join(repo, "store"))
			if _, err := refreshStep(repo); err != nil {
				t.Fatalf("refresh: %v", err)
			}
			if mustRead(t, full) != buildBlockEvasionPY() {
				t.Error("interceptor does not hold the current rendering")
			}
			if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Errorf("the link is gone: %v %v", info, err)
			}
		})
	}
}

// A hooks folder that is a link itself is not read, so the file is kept and reported as not compared, as before.
func TestRefreshInterceptor_Boundary_LinkedHooksFolderKeptAndNamed(t *testing.T) {
	repo, full := plantInterceptor(t)
	moveBehindLink(t, repo, ".config/agent/hooks", filepath.Join(repo, "store"))
	s, err := refreshStep(repo)
	if err != nil {
		t.Fatalf("step: %v", err)
	}
	if mustRead(t, full) != earlierInterceptor(t) {
		t.Error("the file behind a linked hooks folder changed")
	}
	if got := strings.Join(s.report.Warnings, "\n"); !strings.Contains(got, "not compared") {
		t.Errorf("the report does not say the file was not compared: %q", got)
	}
}

// A symlink that leaves the repository is refused, by the step and by the publish on its own.
func TestRefreshInterceptor_Negative_LinkLeavingRepositoryRefused(t *testing.T) {
	repo, full := plantInterceptor(t)
	outside := filepath.Join(t.TempDir(), "store")
	moveBehindLink(t, repo, ".config", outside)
	if _, err := refreshStep(repo); err == nil {
		t.Error("the step wrote through a link that leaves the repository")
	}
	s := &adoptSession{repoPath: repo, report: &AdoptReport{DebtBreakdown: map[string]int{}}}
	sc := scaffold{rel: evasionHookFile, perm: execPerm, content: []byte(buildBlockEvasionPY())}
	// It refuses before it opens the file: one outside that takes no write is still reported as leaving the repository.
	setMode(t, filepath.Join(outside, "agent", "hooks", "block_evasion.py"), 0o444)
	err := s.publishPriorRefresh(context.Background(), full, []byte(earlierInterceptor(t)), sc.content, sc)
	if !errors.Is(err, util.ErrPathEscapesRoot) {
		t.Errorf("the publish through a link that leaves the repository: %v", err)
	}
	if mustRead(t, full) != earlierInterceptor(t) {
		t.Error("the file outside the repository changed")
	}
}

// The refresh keeps the permission bits the file had, up to 0755: group and other write bits are dropped, as the write in place
// dropped them.
func TestRefreshInterceptor_Positive_ModeKept(t *testing.T) {
	skipWithoutModes(t)
	for mode, want := range map[os.FileMode]os.FileMode{0o700: 0o700, 0o755: 0o755, 0o750: 0o750, 0o775: 0o755} {
		t.Run(mode.String(), func(t *testing.T) {
			repo, full := plantInterceptor(t)
			setMode(t, full, mode)
			if _, err := refreshStep(repo); err != nil {
				t.Fatalf("refresh: %v", err)
			}
			info, err := os.Stat(full)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != want || mustRead(t, full) != buildBlockEvasionPY() {
				t.Errorf("mode %v, want %v with the current rendering", info.Mode().Perm(), want)
			}
		})
	}
}

// A file that takes no write is kept, as the write in place kept it.
func TestRefreshInterceptor_Negative_ReadOnlyFileRefused(t *testing.T) {
	skipWithoutModes(t)
	repo, full := plantInterceptor(t)
	setMode(t, full, 0o444)
	_, err := refreshStep(repo)
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("want a permission refusal, got %v", err)
	}
	if mustRead(t, full) != earlierInterceptor(t) {
		t.Error("a read-only interceptor changed")
	}
}

// A directory that takes no new file cannot get the part the interceptor loads, so the refresh fails and the earlier interceptor, which
// needs no part, stays at work.
func TestRefreshInterceptor_Negative_NoRoomForThePart(t *testing.T) {
	skipWithoutModes(t)
	repo, full := plantInterceptor(t)
	setMode(t, filepath.Dir(full), 0o555)
	if _, err := refreshStep(repo); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("want a permission refusal, got %v", err)
	}
	if mustRead(t, full) != earlierInterceptor(t) {
		t.Error("the interceptor was refreshed without its part")
	}
}

// In a directory that takes no new file the interceptor is rewritten in place, its mode kept, and the report says so.
func TestRefreshInterceptor_Boundary_DirectoryWithoutWriteRight(t *testing.T) {
	skipWithoutModes(t)
	repo, full := plantInterceptor(t)
	mustWrite(t, wordsBeside(full), evasionShellWords)
	setMode(t, full, 0o700)
	setMode(t, filepath.Dir(full), 0o555)
	before, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	s, err := refreshStep(repo)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	after, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	if mustRead(t, full) != buildBlockEvasionPY() || !os.SameFile(before, after) || after.Mode().Perm() != 0o700 {
		t.Errorf("want the current rendering in place with mode 0700, got mode %v", after.Mode().Perm())
	}
	if got := strings.Join(s.report.Warnings, "\n"); !strings.Contains(got, "rewritten in place") {
		t.Errorf("the report does not name the write in place: %q", got)
	}
}

// The write in place compares the bytes again: an edit that arrives after the staged publish was refused is kept, and the refresh
// fails. The stage is replaced by one that makes the edit and refuses as a directory without a write right does.
func TestRefreshInterceptor_Negative_EditedBeforeWriteInPlaceKept(t *testing.T) {
	repo, full := plantInterceptor(t)
	edited := earlierInterceptor(t) + "# repository note\n"
	s := &adoptSession{repoPath: repo, goos: "linux", report: &AdoptReport{DebtBreakdown: map[string]int{}}}
	s.stageInterceptor = func(context.Context, string, string, []byte, contextopt.ReplaceOptions) error {
		mustWrite(t, full, edited)
		return contextopt.ErrStageRefused
	}
	sc := scaffold{rel: evasionHookFile, perm: execPerm, content: []byte(buildBlockEvasionPY())}
	err := s.publishPriorRefresh(context.Background(), full, []byte(earlierInterceptor(t)), sc.content, sc)
	if err == nil || !strings.Contains(err.Error(), "changed before replacement") {
		t.Errorf("write in place over changed bytes: %v", err)
	}
	if got := mustRead(t, full); got != edited {
		t.Errorf("edit was overwritten: %d bytes", len(got))
	}
	if len(s.report.Warnings) != 0 {
		t.Errorf("a refused write warned: %q", s.report.Warnings)
	}
}

// A staged publish that fails once the pending file exists is reported as it is: the write in place would hide the file it names.
func TestRefreshInterceptor_Negative_LatePublishFailureReported(t *testing.T) {
	repo, full := plantInterceptor(t)
	s := &adoptSession{repoPath: repo, goos: "linux", report: &AdoptReport{DebtBreakdown: map[string]int{}}}
	s.stageInterceptor = func(context.Context, string, string, []byte, contextopt.ReplaceOptions) error {
		return fmt.Errorf("publish snapshot (inspect hooks/.praetor-x.pending): %w", fs.ErrPermission)
	}
	err := reconcileEvasionHook(context.Background(), s, false)
	if err == nil || !strings.Contains(err.Error(), ".praetor-x.pending") {
		t.Errorf("the pending file is not named: %v", err)
	}
	if mustRead(t, full) != earlierInterceptor(t) {
		t.Error("the interceptor was rewritten in place")
	}
}

// An interceptor that a new file would take away from its group or its access list is rewritten in place, and the report says why.
func TestRefreshInterceptor_Boundary_AccessWouldChange(t *testing.T) {
	repo, full := plantInterceptor(t)
	before, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	s := &adoptSession{repoPath: repo, goos: "linux", report: &AdoptReport{DebtBreakdown: map[string]int{}}}
	s.stageInterceptor = func(_ context.Context, _, _ string, _ []byte, options contextopt.ReplaceOptions) error {
		if !options.KeepAccess {
			t.Error("the publish does not ask for the same access")
		}
		return contextopt.ErrAccessWouldChange
	}
	if err := reconcileEvasionHook(context.Background(), s, false); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	after, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	if mustRead(t, full) != buildBlockEvasionPY() || !os.SameFile(before, after) {
		t.Error("want the current rendering in the same file")
	}
	if got := strings.Join(s.report.Warnings, "\n"); !strings.Contains(got, "rewritten in place") || !strings.Contains(got, "group") {
		t.Errorf("the report does not name the write in place and its reason: %q", got)
	}
}

// Windows and macOS keep an access list the engine cannot read, and on Windows the directory lock is a new file beside the target. The
// interceptor is rewritten in place there: nothing is staged, the file keeps its identity, and the report says so.
func TestRefreshInterceptor_Positive_RewrittenInPlaceWithoutReadableAccess(t *testing.T) {
	for _, goos := range []string{"windows", "darwin"} {
		t.Run(goos, func(t *testing.T) { checkRewrittenInPlace(t, goos) })
	}
}

// checkRewrittenInPlace refreshes an earlier interceptor as on goos.
func checkRewrittenInPlace(t *testing.T, goos string) {
	t.Helper()
	repo, full := plantInterceptor(t)
	before, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	s := &adoptSession{repoPath: repo, goos: goos, report: &AdoptReport{DebtBreakdown: map[string]int{}}}
	s.stageInterceptor = func(context.Context, string, string, []byte, contextopt.ReplaceOptions) error {
		t.Error("the refresh staged a replacement")
		return errors.New("staged")
	}
	if err := reconcileEvasionHook(context.Background(), s, false); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	after, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	if mustRead(t, full) != buildBlockEvasionPY() || !os.SameFile(before, after) {
		t.Error("want the current rendering in the same file")
	}
	got := strings.Join(s.report.Warnings, "\n")
	if !strings.Contains(got, "rewritten in place") || !strings.Contains(got, "access list") {
		t.Errorf("the report does not name the write in place and its reason: %q", got)
	}
}

// A write in place that was cut off names the way back: adoption would keep the partial file as an edited one.
func TestInterceptorRewriteError(t *testing.T) {
	cut := interceptorRewriteError("hook.py", fmt.Errorf("%w: disk full", contextopt.ErrPartialRewrite))
	if !errors.Is(cut, contextopt.ErrPartialRewrite) || !strings.Contains(cut.Error(), "hook.py") || !strings.Contains(cut.Error(), "delete it and re-run adopt") {
		t.Errorf("cut off: %v", cut)
	}
	whole := interceptorRewriteError("hook.py", errors.New("snapshot changed"))
	if whole == nil || whole.Error() != "snapshot changed" || interceptorRewriteError("hook.py", nil) != nil {
		t.Error("a write that never began is reported as cut off")
	}
}

// The rewrite on Windows compares the bytes too: an edited interceptor is kept, the refresh fails and nothing is reported as done.
func TestRefreshInterceptor_Negative_WindowsEditedInBetweenKept(t *testing.T) {
	repo, full := plantInterceptor(t)
	edited := earlierInterceptor(t) + "# repository note\n"
	mustWrite(t, full, edited)
	s := &adoptSession{repoPath: repo, goos: "windows", report: &AdoptReport{DebtBreakdown: map[string]int{}}}
	sc := scaffold{rel: evasionHookFile, perm: execPerm, content: []byte(buildBlockEvasionPY())}
	err := s.publishPriorRefresh(context.Background(), full, []byte(earlierInterceptor(t)), sc.content, sc)
	if err == nil || !strings.Contains(err.Error(), "changed before replacement") {
		t.Errorf("rewrite over changed bytes: %v", err)
	}
	if mustRead(t, full) != edited || len(s.report.Warnings) != 0 {
		t.Errorf("edit lost, or a refused write warned: %q", s.report.Warnings)
	}
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

func requireGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git is not installed: %v", err)
	}
}

// runGit runs git in dir with env and returns its trimmed combined output.
func runGit(t *testing.T, dir string, env []string, args ...string) (string, error) {
	t.Helper()
	return runTool(t, "git", dir, env, args...)
}

// runTool runs the named program in dir with env, under the bound every fixture command
// gets, and returns its trimmed combined output.
func runTool(t *testing.T, name, dir string, env []string, args ...string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), fixtureGitTimeout)
	defer cancel()
	// The environment under test reaches the child unchanged: util passes a WithCommandEnvironment
	// list as given, without the git-variable filter it applies to the ambient environment.
	ctx, err := util.WithCommandEnvironment(ctx, env)
	if err != nil {
		return "", err
	}
	res, err := util.RunCommandBytes(ctx, dir, name, util.MaxCommandOutputBytes, args...)
	return strings.TrimSpace(string(res.Stdout) + string(res.Stderr)), err
}

// hostileGitEnvironment makes the process environment carry what a developer or an
// enclosing git hook can: command-line configuration that demands signing through a
// program that does not exist, and a GIT_DIR/GIT_INDEX_FILE naming another repository.
// It returns that other repository.
//
// The missing program is planted for every signing format (gpg.program, gpg.ssh.program,
// gpg.x509.program), because git reads only the one gpg.format selects, and that comes
// from the host's own configuration. With only gpg.program planted, a host that signs with
// SSH committed the inherited case, signed with the developer's key (#1305).
func hostileGitEnvironment(t *testing.T) string {
	t.Helper()
	outer := t.TempDir()
	if out, err := runGit(t, outer, HermeticGitEnv(t), "init", "-q"); err != nil {
		t.Fatalf("init outer repository: %v: %s", err, out)
	}
	missing := filepath.Join(outer, "no-such-signing-program")
	planted := [][2]string{
		{"commit.gpgsign", "true"},
		{"gpg.program", missing},
		{"gpg.ssh.program", missing},
		{"gpg.x509.program", missing},
	}
	t.Setenv("GIT_CONFIG_COUNT", strconv.Itoa(len(planted)))
	for i, entry := range planted {
		t.Setenv("GIT_CONFIG_KEY_"+strconv.Itoa(i), entry[0])
		t.Setenv("GIT_CONFIG_VALUE_"+strconv.Itoa(i), entry[1])
	}
	t.Setenv("GIT_CONFIG_PARAMETERS", "'user.name'='Inherited'")
	t.Setenv("GIT_DIR", filepath.Join(outer, ".git"))
	t.Setenv("GIT_INDEX_FILE", filepath.Join(outer, ".git", "index"))
	t.Setenv("GIT_WORK_TREE", outer)
	return outer
}

// TestHermeticGitEnv_Positive_CommitsUnderAHostileEnvironment is the property every caller
// relies on: a fixture repository initialises and commits in its own directory with the
// fixed identity, whatever the process environment carries.
func TestHermeticGitEnv_Positive_CommitsUnderAHostileEnvironment(t *testing.T) {
	requireGit(t)
	outer := hostileGitEnvironment(t)
	fixture := t.TempDir()
	env := HermeticGitEnv(t)
	for _, args := range [][]string{{"init", "-q"}, {"commit", "-q", "--allow-empty", "-m", "fixture"}} {
		if out, err := runGit(t, fixture, env, args...); err != nil {
			t.Fatalf("git %v under the hermetic environment: %v: %s", args, err, out)
		}
	}
	author, err := runGit(t, fixture, env, "log", "-1", "--format=%an <%ae>")
	if err != nil || author != hermeticGitName+" <"+hermeticGitEmail+">" {
		t.Fatalf("fixture commit author = %q (err %v)", author, err)
	}
	if _, err := os.Stat(filepath.Join(fixture, ".git")); err != nil {
		t.Fatalf("fixture repository was not created in its own directory: %v", err)
	}
	if out, err := runGit(t, outer, env, "rev-parse", "--verify", "-q", "HEAD"); err == nil {
		t.Fatalf("the fixture commit landed in the enclosing repository: %s", out)
	}
}

// TestHermeticGitEnv_Positive_AutomaticMaintenanceIsOff checks what git itself resolves: under
// the hermetic environment a fixture repository has automatic maintenance and automatic gc
// off, and without the two pairs both are unset, so git's detaching default applies.
func TestHermeticGitEnv_Positive_AutomaticMaintenanceIsOff(t *testing.T) {
	requireGit(t)
	fixture := t.TempDir()
	env := HermeticGitEnv(t)
	if out, err := runGit(t, fixture, env, "init", "-q"); err != nil {
		t.Fatalf("init fixture: %v: %s", err, out)
	}
	for key, want := range map[string]string{"maintenance.auto": "false", "gc.auto": "0"} {
		if got, err := runGit(t, fixture, env, "config", "--get", key); err != nil || got != want {
			t.Errorf("git config %s = %q (err %v), want %q", key, got, err, want)
		}
	}
	var unpaired []string
	for _, entry := range env {
		if !strings.HasPrefix(entry, "GIT_CONFIG_COUNT=") && !strings.HasPrefix(entry, "GIT_CONFIG_KEY_") &&
			!strings.HasPrefix(entry, "GIT_CONFIG_VALUE_") {
			unpaired = append(unpaired, entry)
		}
	}
	if got, err := runGit(t, fixture, unpaired, "config", "--get", "maintenance.auto"); err == nil {
		t.Fatalf("without the pairs maintenance.auto resolved to %q; the positive check proves nothing", got)
	}
}

// TestHermeticGitEnv_Negative_InheritedEnvironmentIsHostile proves the positive case is
// evidence: the same commit with the inherited environment fails, and the inherited GIT_DIR
// redirects git to the enclosing repository.
func TestHermeticGitEnv_Negative_InheritedEnvironmentIsHostile(t *testing.T) {
	requireGit(t)
	outer := hostileGitEnvironment(t)
	fixture := t.TempDir()
	inherited := os.Environ()
	gitDir, err := runGit(t, fixture, inherited, "rev-parse", "--absolute-git-dir")
	want, wantErr := filepath.EvalSymlinks(filepath.Join(outer, ".git"))
	got, gotErr := filepath.EvalSymlinks(gitDir)
	if err != nil || wantErr != nil || gotErr != nil || got != want {
		t.Fatalf("inherited GIT_DIR did not redirect git: %q (err %v, %v, %v)", gitDir, err, wantErr, gotErr)
	}
	if out, err := runGit(t, fixture, inherited, "commit", "-q", "--allow-empty", "-m", "inherited"); err == nil {
		t.Fatalf("inherited signing configuration did not break the commit: %s", out)
	}
}

// TestHermeticGitEnv_Boundary_EnvironmentContents pins the environment itself: no inherited
// GIT_* variable survives, every isolation setting appears exactly once, ordinary variables
// are kept, and each call gets its own home away from the developer's.
func TestHermeticGitEnv_Boundary_EnvironmentContents(t *testing.T) {
	requireGit(t)
	hostileGitEnvironment(t)
	t.Setenv("PRAETOR_TESTSUPPORT_KEEP", "kept")
	env := HermeticGitEnv(t)
	set := map[string]string{}
	for _, entry := range env {
		key, value, _ := strings.Cut(entry, "=")
		if key == "" {
			// Windows keeps each drive's working directory as a hidden entry ("=C:=C:\\dir"),
			// and os.Environ returns them; they are not variables a caller sets.
			continue
		}
		if _, dup := set[key]; dup {
			t.Errorf("%s is set twice", key)
		}
		set[key] = value
	}
	for _, key := range []string{"GIT_CONFIG_PARAMETERS", "GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE"} {
		if value, ok := set[key]; ok {
			t.Errorf("inherited %s=%q survived", key, value)
		}
	}
	// The inherited signing pairs sit at the same indexes; only the hermetic pairs may remain.
	required := map[string]string{
		"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_SYSTEM": os.DevNull, "GIT_CONFIG_GLOBAL": os.DevNull,
		"GIT_CONFIG_COUNT": "2", "GIT_CONFIG_KEY_0": "maintenance.auto", "GIT_CONFIG_VALUE_0": "false",
		"GIT_CONFIG_KEY_1": "gc.auto", "GIT_CONFIG_VALUE_1": "0",
		"GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "", "PRAETOR_TESTSUPPORT_KEEP": "kept",
		"GIT_AUTHOR_NAME": hermeticGitName, "GIT_COMMITTER_EMAIL": hermeticGitEmail,
		goTelemetryChild: goTelemetryChildOff,
	}
	for key, want := range required {
		if got, ok := set[key]; !ok || got != want {
			t.Errorf("%s = %q (present %v), want %q", key, got, ok, want)
		}
	}
	other := HermeticGitEnv(t)
	if set["HOME"] == "" || set["HOME"] == os.Getenv("HOME") || set["USERPROFILE"] != set["HOME"] {
		t.Errorf("HOME must be a fresh directory shared with USERPROFILE, got %q / %q", set["HOME"], set["USERPROFILE"])
	}
	for _, entry := range other {
		if entry == "HOME="+set["HOME"] {
			t.Errorf("two calls share one home %q", set["HOME"])
		}
	}
}

// TestHermeticGitEnv_Positive_GoStartsNoTelemetryChild looks for upload.token. The go command makes
// that file before it starts its child, so the answer does not depend on when the child ends. The
// second part drops the variable and finds the file, so the first part can fail.
func TestHermeticGitEnv_Positive_GoStartsNoTelemetryChild(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("os.UserConfigDir is HOME/.config only on Linux")
	}
	requireGo(t)
	t.Setenv("XDG_CONFIG_HOME", "")    // HOME/.config counts only when nothing names another folder
	t.Setenv("TEST_TELEMETRY_DIR", "") // names the telemetry folder of the go command itself
	home := t.TempDir()
	env := append(HermeticGitEnv(t), "HOME="+home) // the last entry of a name wins
	if goMakesUploadToken(t, home, env) {
		t.Errorf("go starts a telemetry child although %s is set", noGoTelemetryChild)
	}
	control := controlHome(t)
	env = append(HermeticGitEnv(t), "HOME="+control, goTelemetryChild+"=")
	if !goMakesUploadToken(t, control, env) {
		t.Errorf("without %s go makes no upload.token; the check above proves nothing", goTelemetryChild)
	}
}

// goMakesUploadToken runs a short go command and reports whether it was about to start its child.
func goMakesUploadToken(t *testing.T, home string, env []string) bool {
	t.Helper()
	if out, err := runTool(t, "go", home, env, "version"); err != nil {
		t.Fatalf("go version: %v: %s", err, out)
	}
	_, err := os.Stat(filepath.Join(home, ".config", "go", "telemetry", "local", "upload.token"))
	return err == nil
}

// controlHome returns a home for a go command that does start its telemetry child. The child runs in a session of its own
// and outlives the command, so the cleanup waits until no process holds this home in its environment and kills those left
// after ten seconds. The cleanup of t.TempDir removes the folder behind it. The child exists when the go command returns.
func controlHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Cleanup(func() {
		// Two empty looks in a row: one can miss a process that starts another and ends meanwhile.
		for empty, round := 0, 0; empty < 2; round++ {
			pids := processesWithHome(t, home)
			empty++
			if len(pids) > 0 {
				empty = 0
			}
			if round >= 600 {
				t.Errorf("processes %v still hold the home %s", pids, home)
				return
			}
			for _, pid := range pids {
				if process, err := os.FindProcess(pid); err == nil && round >= 500 {
					t.Logf("telemetry child %d killed after ten seconds: %v", pid, process.Kill())
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	return home
}

// processesWithHome lists the processes whose environment names home, from /proc of Linux. A process that ended while it was
// read, or that belongs to another user, is none of them.
func processesWithHome(t *testing.T, home string) []int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatalf("list the processes: %v", err)
	}
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		environ, err := os.ReadFile(filepath.Join("/proc", entry.Name(), "environ"))
		if err == nil && slices.Contains(strings.Split(string(environ), "\x00"), "HOME="+home) {
			pids = append(pids, pid)
		}
	}
	return pids
}

// TestControlHome_WaitsForAProcessThatOutlivesTheCommand starts a process in a session of its own that writes into the home
// late, as a paused telemetry child does. The home has to be gone when the subtest that asked for it has ended.
func TestControlHome_WaitsForAProcessThatOutlivesTheCommand(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the processes are read from /proc")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skipf("requires setsid: %v", err)
	}
	var home string
	t.Run("late writer", func(t *testing.T) {
		home = controlHome(t)
		// The command ends once the writer runs in its own session: the group of the command is killed behind it.
		late := `setsid sh -c ': > "$HOME/started"; sleep 1; mkdir -p "$HOME/.config/go"; echo late > "$HOME/.config/go/late"' > /dev/null 2>&1 &
while [ ! -e "$HOME/started" ] && kill -0 $!; do sleep 0.01; done`
		env := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		if out, err := runTool(t, "sh", home, env, "-c", late); err != nil {
			t.Fatalf("start the late writer: %v: %s", err, out)
		}
		if pids := processesWithHome(t, home); len(pids) == 0 {
			t.Fatal("the late writer is not seen, so the wait below proves nothing")
		}
	})
	time.Sleep(1200 * time.Millisecond)
	if _, err := os.Lstat(home); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the home came back after the cleanup: %v", err)
	}
}

// isCeilingVariable reports the GIT_CEILING_DIRECTORIES entry, so a filtered environment is
// the one HermeticGitEnv returned before it bounded repository discovery.
func isCeilingVariable(name string) bool { return name == "GIT_CEILING_DIRECTORIES" }

// sameDirectory reports whether git's answer names the directory want, compared by file
// identity, so a resolved symlink, a short name or git's forward slashes on Windows do not
// make one directory look like two.
func sameDirectory(got, want string) bool {
	gotInfo, gotErr := os.Stat(got)
	wantInfo, wantErr := os.Stat(want)
	return gotErr == nil && wantErr == nil && os.SameFile(gotInfo, wantInfo)
}

// commitFixture makes dir a repository with one commit, a stand-in for a real checkout.
func commitFixture(t *testing.T, dir string) {
	t.Helper()
	env := HermeticGitEnv(t)
	for _, args := range [][]string{{"init", "-q"}, {"commit", "-q", "--allow-empty", "-m", "checkout"}} {
		if out, err := runGit(t, dir, env, args...); err != nil {
			t.Fatalf("git %v in %s: %v: %s", args, dir, err, out)
		}
	}
}

// TestHermeticGitEnv_Positive_ScratchRepositoryFoundFromItsSubdirectory checks the ceiling
// stops discovery above the scratch directories, not inside them: git run from a
// subdirectory of a scratch repository still finds that repository.
func TestHermeticGitEnv_Positive_ScratchRepositoryFoundFromItsSubdirectory(t *testing.T) {
	requireGit(t)
	scratch := t.TempDir()
	commitFixture(t, scratch)
	nested := filepath.Join(scratch, "a", "b")
	if err := os.MkdirAll(nested, 0o750); err != nil {
		t.Fatalf("create a subdirectory of the scratch repository: %v", err)
	}
	top, err := runGit(t, nested, HermeticGitEnv(t), "rev-parse", "--show-toplevel")
	if err != nil || !sameDirectory(top, scratch) {
		t.Fatalf("git from %s found %q (err %v), want the scratch repository %s", nested, top, err, scratch)
	}
}

// TestHermeticGitEnv_Negative_ScratchUnderACheckoutDoesNotFindIt is the leak the ceiling
// closes. t.TempDir reads GOTMPDIR on every platform, so pointing it into a committed
// repository puts a subtest's scratch directories inside that checkout, as on a runner whose
// temporary directory lies in its workspace. Without the ceiling, git run from a scratch
// directory climbs into the checkout and reads it; with HermeticGitEnv it answers that the
// scratch directory is not a repository.
func TestHermeticGitEnv_Negative_ScratchUnderACheckoutDoesNotFindIt(t *testing.T) {
	requireGit(t)
	checkout := t.TempDir()
	commitFixture(t, checkout)
	temporary := filepath.Join(checkout, "tmp")
	if err := os.Mkdir(temporary, 0o750); err != nil {
		t.Fatalf("create the temporary directory inside the checkout: %v", err)
	}
	t.Setenv("GOTMPDIR", temporary)
	t.Run("scratch", func(t *testing.T) {
		scratch := t.TempDir()
		if !strings.HasPrefix(scratch, temporary+string(filepath.Separator)) {
			t.Fatalf("scratch directory %s is not inside %s; the fixture proves nothing", scratch, temporary)
		}
		env := HermeticGitEnv(t)
		top, err := runGit(t, scratch, util.FilterEnvironment(env, isCeilingVariable), "rev-parse", "--show-toplevel")
		if err != nil || !sameDirectory(top, checkout) {
			t.Fatalf("without the ceiling git found %q (err %v), want the enclosing checkout %s", top, err, checkout)
		}
		for _, args := range [][]string{{"rev-parse", "--show-toplevel"}, {"log", "-1", "--format=%H"}} {
			if out, err := runGit(t, scratch, env, args...); err == nil {
				t.Errorf("git %v from a scratch directory read the enclosing checkout: %s", args, out)
			}
		}
	})
}

// TestHermeticGitEnv_Boundary_CeilingIsTheScratchParent pins the ceiling's value: one entry,
// replacing an inherited one, naming the resolved parent of the calling test's own scratch
// directories, so a subtest gets the parent of its own and not of its parent test's.
func TestHermeticGitEnv_Boundary_CeilingIsTheScratchParent(t *testing.T) {
	requireGit(t)
	t.Setenv("GIT_CEILING_DIRECTORIES", os.DevNull)
	ceilingOf := func(t *testing.T) string {
		t.Helper()
		var values []string
		for _, entry := range HermeticGitEnv(t) {
			if value, ok := strings.CutPrefix(entry, "GIT_CEILING_DIRECTORIES="); ok {
				values = append(values, value)
			}
		}
		want, err := filepath.EvalSymlinks(filepath.Dir(t.TempDir()))
		if err != nil || len(values) != 1 || values[0] != want {
			t.Fatalf("GIT_CEILING_DIRECTORIES entries = %q, want exactly [%q] (err %v)", values, want, err)
		}
		return values[0]
	}
	parent := ceilingOf(t)
	t.Run("subtest", func(t *testing.T) {
		if child := ceilingOf(t); child == parent {
			t.Fatalf("a subtest shares its parent's ceiling %q", parent)
		}
	})
}

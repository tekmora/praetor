// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// assertKept expects a step to stay here and the line to name why.
func assertKept(t *testing.T, step, name, why string) {
	t.Helper()
	out, log, code := runAdmitCaptured(t, append([]string{"--max-local-builders=0", "--"}, strings.Fields(step)...)...)
	want := "may need the workstation: " + name + "; " + why + "; pass --remote to send it\n"
	if code != 1 || out != "" || !strings.Contains(log, want) || strings.Contains(log, "canary") {
		t.Errorf("%s: want %q, got %d %q %q", step, want, code, out, log)
	}
}

// userSetting sets a variable for the test and for the Git the command starts, which has the environment of
// the fixture.
func userSetting(t *testing.T, name, value string) {
	t.Helper()
	t.Setenv(name, value)
	user, err := util.WithCommandEnvironmentEntry(rootCtx, name, value)
	if err != nil {
		t.Fatal(err)
	}
	previous := rootCtx
	t.Cleanup(func() { rootCtx = previous })
	rootCtx = user
}

// userGitConfig names content as the user's own Git configuration for the rest of the test.
func userGitConfig(t *testing.T, content string) {
	t.Helper()
	userSetting(t, "GIT_CONFIG_GLOBAL", writeFixtureFile(t, t.TempDir(), "gitconfig", content))
}

// TestAdmitWorkstationScopeForms reads a scope through only when each option and each value has a form on
// the list. Any other wrapper stays, so the step runs as written, and fails here as it would without
// Admission. A bound an executor does not hold the step to keeps it here by name.
func TestAdmitWorkstationScopeForms(t *testing.T) {
	workstationFixture(t)
	for _, options := range []string{
		"--nice=0", "--nice=19", "--unit=u-1", "-p MemoryHigh=infinity", "-p MemorySwapMax=infinity",
		"-p CPUWeight=idle", "-p CPUWeight=10000", "-p IOWeight=1",
	} {
		assertWorkstationRoute(t, strings.Join(scopedStep(options), " "), "")
	}
	for _, options := range []string{
		"--nice=canary", "--nice=-5", "--nice=20", "--nice=+5", "--slice=limited.slice", "--unit=x.service", "--unit=a@b",
		"-p CPUWeight=canary", "-p CPUWeight=0", "-p CPUWeight=10001", "-p IOWeight=idle", "-p MemoryHigh=canary",
		"-p MemoryHigh=0", "-p MemoryHigh=8GB", "-p MemoryMax=1.5T", "-p MemoryMax=50%", "-p MemoryMax=25769803776",
		"-p MemoryMax=99999999999999999T", "-p MemoryLow=1G", "-p MemoryMin=1M", "-p TasksMax=canary",
		"-p CPUQuota=canary", "-p MemorySwapMax=canary",
	} {
		assertWorkstationRoute(t, strings.Join(scopedStep(options), " "), "systemd-run")
	}
	for _, property := range []string{"MemorySwapMax=0", "MemorySwapMax=4G"} {
		said := "the scope sets " + property + ", which an executor does not enforce"
		step := scopedStep("-p " + property)
		_, log, code := runAdmitCaptured(t, append([]string{"--max-local-builders=0", "--"}, step...)...)
		if code != 1 || !strings.Contains(log, "may need the workstation: go test; "+said+"\n") {
			t.Errorf("%s: %d %q", property, code, log)
		}
		if _, log, code = runAdmitCaptured(t, append([]string{"--remote", "--"}, step...)...); code != 2 || !strings.Contains(log, "--remote: "+said) {
			t.Errorf("--remote %s: %d %q", property, code, log)
		}
	}
}

// TestAdmitWorkstationAttributes keeps a step here when an attribute file that no snapshot holds has a line
// that can change what a checkout holds. The first case is the difference itself: the file here is UTF-16,
// Git calls it unchanged, and an executor would write UTF-8.
func TestAdmitWorkstationAttributes(t *testing.T) {
	workstationFixture(t)
	writeFixtureFile(t, ".", ".git/info/attributes", "pkg/main.go working-tree-encoding=UTF-16LE\n")
	if err := os.Remove("pkg/main.go"); err != nil {
		t.Fatal(err)
	}
	admitFixtureGit(t, ".", "checkout", "--", "pkg/main.go")
	if got := readFixtureFile(t, ".", "pkg/main.go"); !strings.HasPrefix(got, "p\x00a\x00") {
		t.Fatalf("the checkout was not converted: %q", got)
	}
	assertKept(t, "go test ./pkg", "go test", "info/attributes is not in the snapshot")
	writeFixtureFile(t, ".", ".git/info/attributes", "# comment\n\n*.pdf diff=astextplain\r\n*.md  -diff\n")
	writeFixtureFile(t, ".", "pkg/main.go", "package pkg\n")
	admitFixtureGit(t, ".", "add", "pkg/main.go")
	assertWorkstationRoute(t, "go test ./pkg", "")
	for _, line := range []string{"*.go text eol=crlf", "*.go ident", "*.go binary", "*.go canarymacro", "[attr]canary text", `"a b" diff`} {
		writeFixtureFile(t, ".", ".git/info/attributes", line+"\n")
		assertKept(t, "go test ./pkg", "go test", "info/attributes is not in the snapshot")
	}
}

// TestAdmitWorkstationUserAttributes covers the two places of the user's attribute file and the settings
// that move the source of attributes.
func TestAdmitWorkstationUserAttributes(t *testing.T) {
	workstationFixture(t)
	dir := t.TempDir()
	named := filepath.ToSlash(writeFixtureFile(t, dir, "named", "* text=auto\n"))
	writeFixtureFile(t, dir, "git/attributes", "* text=auto\n")
	const user = "the user's attributes file is not in the snapshot"
	t.Run("default place", func(t *testing.T) {
		userSetting(t, "XDG_CONFIG_HOME", dir)
		assertKept(t, "go test ./pkg", "go test", user)
	})
	t.Run("repository setting", func(t *testing.T) {
		admitFixtureGit(t, ".", "config", "core.attributesFile", named)
		assertKept(t, "go test ./pkg", "go test", user)
		admitFixtureGit(t, ".", "config", "core.attributesFile", os.DevNull)
		assertWorkstationRoute(t, "go test ./pkg", "")
		admitFixtureGit(t, ".", "config", "core.attributesFile", "relative")
		assertKept(t, "go test ./pkg", "go test", user)
		admitFixtureGit(t, ".", "config", "--unset", "core.attributesFile")
	})
	t.Run("user setting with a tilde", func(t *testing.T) {
		userSetting(t, "HOME", dir)
		userGitConfig(t, "[core]\n\tattributesFile = ~/named\n")
		assertKept(t, "go test ./pkg", "go test", user)
	})
	t.Run("moved source", func(t *testing.T) {
		for _, name := range []string{"GIT_ATTR_SOURCE", "GIT_GRAFT_FILE", "GIT_REPLACE_REF_BASE"} {
			t.Run(name, func(t *testing.T) {
				t.Setenv(name, "HEAD")
				assertKept(t, "go test ./pkg", "go test", name+" is not in the snapshot")
			})
		}
	})
	admitFixtureGit(t, ".", "config", "attr.tree", "HEAD")
	assertKept(t, "go test ./pkg", "go test", "attr.tree is not in the snapshot")
}

// TestAdmitWorkstationIgnoredAttributes keeps a step here when Git reads a .gitattributes beside tracked
// files that it also ignores, so no listing counts it and no bundle holds it.
func TestAdmitWorkstationIgnoredAttributes(t *testing.T) {
	workstationFixture(t)
	writeFixtureFile(t, ".", ".git/info/exclude", ".gitattributes\n")
	const why = "an untracked .gitattributes is not in the snapshot"
	for _, name := range []string{"pkg/.gitattributes", ".gitattributes"} {
		writeFixtureFile(t, ".", name, "*.go working-tree-encoding=UTF-16LE\n")
		assertKept(t, "go test ./pkg", "go test", why)
		t.Chdir("tools")
		assertKept(t, "python3 test_one.py", "python3", why)
		t.Chdir("..")
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	writeFixtureFile(t, ".", "elsewhere/.gitattributes", "* text\n")
	assertWorkstationRoute(t, "go test ./pkg", "")
}

// TestAdmitWorkstationExcludesSetting reads core.excludesFile as git status does: from every level of the
// configuration, includes too, with a tilde expanded.
func TestAdmitWorkstationExcludesSetting(t *testing.T) {
	for _, tc := range []struct{ name, user, repository, local string }{
		{"repository, with a tilde", "", "~/hides", ""},
		{"repository before user", "[core]\n\texcludesFile = ~/hides\n", "~/other", "make"},
		{"included by the user", "[include]\n\tpath = ~/included\n", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			workstationFixture(t)
			home := t.TempDir()
			userSetting(t, "HOME", home)
			writeFixtureFile(t, home, "hides", "cache.local\n")
			writeFixtureFile(t, home, "other", "nothing\n")
			writeFixtureFile(t, home, "included", "[core]\n\texcludesFile = ~/hides\n")
			if tc.user != "" {
				userGitConfig(t, tc.user)
			}
			if tc.repository != "" {
				admitFixtureGit(t, ".", "config", "core.excludesFile", tc.repository)
			}
			writeFixtureFile(t, ".", "cache.local", "x")
			assertWorkstationRoute(t, "make test", tc.local)
		})
	}
}

// TestAdmitWorkstationHistory keeps a step here for Git state that gives the checkout or its history
// another content than the bundle carries, or that leaves the bundle without objects.
func TestAdmitWorkstationHistory(t *testing.T) {
	for _, tc := range []struct {
		name, why string
		plant     func(t *testing.T, f admitFixture)
	}{
		{"replace ref", "replace refs are not in the snapshot", func(t *testing.T, _ admitFixture) {
			writeFixtureFile(t, ".", ".git/other", "replaced\n")
			other := admitFixtureGit(t, ".", "hash-object", "-w", ".git/other")
			admitFixtureGit(t, ".", "replace", admitFixtureGit(t, ".", "rev-parse", ":pkg/main.go"), other)
		}},
		{"grafts", "info/grafts is not in the snapshot", func(t *testing.T, f admitFixture) {
			writeFixtureFile(t, ".", ".git/info/grafts", f.head+"\n")
		}},
		{"shallow", "a shallow clone lacks history", func(t *testing.T, f admitFixture) {
			writeFixtureFile(t, ".", ".git/shallow", f.head+"\n")
		}},
		{"partial clone", "a partial clone can lack objects", func(t *testing.T, _ admitFixture) {
			admitFixtureGit(t, ".", "config", "remote.canary.promisor", "true")
		}},
		{"partial clone by extension", "a partial clone can lack objects", func(t *testing.T, _ admitFixture) {
			admitFixtureGit(t, ".", "config", "core.repositoryformatversion", "1")
			admitFixtureGit(t, ".", "config", "extensions.partialClone", "canary")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := workstationFixture(t)
			assertWorkstationRoute(t, "make test", "")
			tc.plant(t, f)
			assertKept(t, "make test", "make", tc.why)
		})
	}
}

// filterReason is the line of a step that a selected filter keeps here.
const filterReason = "a tracked file selects a Git filter, which an executor does not have"

// TestAdmitWorkstationSmudge keeps a step here when a tracked file selects a smudge driver alone: the file
// here is what that program wrote, Git can call it unchanged, and the executor writes what the index holds.
func TestAdmitWorkstationSmudge(t *testing.T) {
	workstationFixture(t)
	writeFixtureFile(t, ".", ".gitattributes", "*.go filter=canary\n")
	admitFixtureGit(t, ".", "add", ".gitattributes")
	assertWorkstationRoute(t, "go test ./pkg", "")
	admitFixtureGit(t, ".", "config", "filter.canary.smudge", "cat")
	assertKept(t, "go test ./pkg", "go test", filterReason)
	admitFixtureGit(t, ".", "config", "--unset", "filter.canary.smudge")
	userGitConfig(t, "[filter \"canary\"]\n\tsmudge = cat\n")
	assertKept(t, "go test ./pkg", "go test", filterReason)
}

// TestAdmitWorkstationGoSettings counts a setting that `go env -w` stored like a variable of its name.
func TestAdmitWorkstationGoSettings(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the folder of the user's settings differs by system")
	}
	workstationFixture(t)
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	writeFixtureFile(t, dir, "go/env", "GOPRIVATE=example.invalid\nGOFLAGS=-p=4\n")
	assertWorkstationRoute(t, "go test ./pkg", "")
	writeFixtureFile(t, dir, "go/env", "GOPRIVATE=example.invalid\nGOFLAGS=-tags=canary\n")
	const why = "go env -w sets GOFLAGS, which an executor does not get"
	assertKept(t, "go test ./pkg", "go test", why)
	assertKept(t, "make test", "make", why)
	if err := os.Remove(filepath.Join(dir, "go", "env")); err != nil {
		t.Fatal(err)
	}
	mkdirAll(t, filepath.Join(dir, "go", "env"))
	assertKept(t, "go test ./pkg", "go test", "the settings of go env -w cannot be read")
}

// TestAdmitWorkstationProvenLocal pins two states that already kept a step here.
func TestAdmitWorkstationProvenLocal(t *testing.T) {
	workstationFixture(t)
	writeFixtureFile(t, ".", "empty.go", "")
	admitFixtureGit(t, ".", "add", "--intent-to-add", "empty.go")
	assertWorkstationRoute(t, "make test", "make")
	admitFixtureGit(t, ".", "rm", "--cached", "--quiet", "empty.go")
	if err := os.Remove("empty.go"); err != nil {
		t.Fatal(err)
	}
	assertWorkstationRoute(t, "make test", "")
	admitFixtureGit(t, ".", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgSign=false", "commit", "-qm", "all")
	admitFixtureGit(t, ".", "sparse-checkout", "set", "--no-cone", "/*", "!/tools/")
	if _, err := os.Stat("tools"); !os.IsNotExist(err) {
		t.Fatalf("nothing is sparse: %v", err)
	}
	assertWorkstationRoute(t, "make test", "make")
}

// TestAdmitWorkstationInvalidWhileWaiting spoils the checkout during the probe of the executor so that no
// snapshot can be made of it. A step sent without being asked then runs here; --remote keeps the failure.
func TestAdmitWorkstationInvalidWhileWaiting(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local execution requires Linux")
	}
	const unmerged = `b=$(git rev-parse :pkg/main.go); git update-index --force-remove pkg/main.go; ` +
		`printf '100644 %s 1\tpkg/main.go\n100644 %s 2\tpkg/main.go\n' $b $b | git update-index --index-info`
	for _, tc := range []struct{ name, then, refusal string }{
		{"unmerged", unmerged, "unmerged"},
		{"split index", "git update-index --split-index", "split index"},
		{"unborn HEAD", "git symbolic-ref HEAD refs/heads/none", "HEAD does not resolve"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, log, code := spoiledRun(t, "automatic", tc.then)
			if code != 0 || out != "edited\n" || !strings.Contains(log, fellBack) {
				t.Errorf("automatic: %d %q %q", code, out, log)
			}
			out, log, code = spoiledRun(t, "--remote", tc.then)
			if code == 0 || strings.Contains(log, fellBack) || !strings.Contains(log, "prepare Git snapshot") || !strings.Contains(log, tc.refusal) {
				t.Errorf("--remote: %d %q %q", code, out, log)
			}
		})
	}
}

// fellBack is the line of a step that runs here after all.
const fellBack = "running on local after the checkout changed while the step waited"

// spoiledRun sends cargo test and runs then in the checkout while the executor is probed.
func spoiledRun(t *testing.T, mode, then string) (stdout, stderr string, code int) {
	t.Helper()
	f := writingFixture(t, "cat pkg/main.go")
	plantEdit(t, f, "pkg/main.go", then)
	return runAdmitCaptured(t, append(workstationArgs(t, mode), "cargo", "test")...)
}

// TestAdmitWorkstationPreparationFails keeps the failure of a preparation that the checkout is not the
// cause of, also for a step sent without being asked.
func TestAdmitWorkstationPreparationFails(t *testing.T) {
	f := writingFixture(t, "cat pkg/main.go")
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	writeAdmitExecutable(t, f.bin, "git", "#!/bin/sh\ncase \" $* \" in *\" bundle create \"*) echo 'planted: no space left' >&2; exit 128 ;; esac\nexec "+
		util.QuotePOSIXShellArg(real)+" \"$@\"\n")
	out, log, code := runAdmitCaptured(t, append(workstationArgs(t, "automatic"), "cargo", "test")...)
	if code == 0 || out != "" || !strings.Contains(log, "prepare Git snapshot") || !strings.Contains(log, "planted") || strings.Contains(log, "running on local") {
		t.Errorf("%d %q %q", code, out, log)
	}
}

// answerGit puts a git in front of the real one that answers the calls of one shell pattern itself.
func answerGit(t *testing.T, bin, pattern, answer string) {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	writeAdmitExecutable(t, bin, "git", "#!/bin/sh\ncase \" $* \" in "+pattern+") "+answer+" ;; esac\nexec "+util.QuotePOSIXShellArg(real)+" \"$@\"\n")
}

// TestAdmitWorkstationSystemAttributes reads the system's attributes file, which Git names itself.
func TestAdmitWorkstationSystemAttributes(t *testing.T) {
	f := workstationFixture(t)
	system := filepath.Join(t.TempDir(), "gitattributes")
	answerGit(t, f.bin, `*" var GIT_ATTR_SYSTEM "*`, "echo "+util.QuotePOSIXShellArg(system)+"; exit 0")
	assertWorkstationRoute(t, "go test ./pkg", "")
	writeFixtureFile(t, filepath.Dir(system), "gitattributes", "*.doc diff=astextplain\n")
	assertWorkstationRoute(t, "go test ./pkg", "")
	writeFixtureFile(t, filepath.Dir(system), "gitattributes", "* text=auto\n")
	assertKept(t, "go test ./pkg", "go test", "the system's attributes file is not in the snapshot")
}

// TestAdmitWorkstationOlderGit plays a Git before 2.42, which has no variable for an attributes file and ends
// with its usage status: the default place of the file is read, and nothing is claimed about a file that is not there.
func TestAdmitWorkstationOlderGit(t *testing.T) {
	f := workstationFixture(t)
	dir := t.TempDir()
	userSetting(t, "XDG_CONFIG_HOME", dir)
	answerGit(t, f.bin, `*" var GIT_ATTR_"*`, "echo 'usage: git var (-l | <variable>)' >&2; exit 129")
	assertWorkstationRoute(t, "go test ./pkg", "")
	const why = "the user's attributes file is not in the snapshot"
	writeFixtureFile(t, dir, "git/attributes", "* text=auto\n")
	assertKept(t, "go test ./pkg", "go test", why)
	named := filepath.ToSlash(writeFixtureFile(t, dir, "named", "* text=auto\n"))
	admitFixtureGit(t, ".", "config", "core.attributesFile", "")
	assertWorkstationRoute(t, "go test ./pkg", "")
	admitFixtureGit(t, ".", "config", "core.attributesFile", named)
	assertKept(t, "go test ./pkg", "go test", why)
}

// stageCRLF stages a file with CRLF line ends under an attribute that converts such a file. Stored as it
// is, the blob holds the CRLF and the attribute comes later; normalized, the blob holds LF and only the file
// here keeps the CRLF. Git calls the file unchanged either way.
func stageCRLF(t *testing.T, attribute string, normalized bool) {
	t.Helper()
	if normalized {
		writeFixtureFile(t, ".", ".gitattributes", attribute+"\n")
	}
	writeFixtureFile(t, ".", "run.bat", "echo a\r\necho b\r\n")
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes("run.bat", old, old); err != nil {
		t.Fatal(err)
	}
	admitFixtureGit(t, ".", "add", "run.bat")
	writeFixtureFile(t, ".", ".gitattributes", attribute+"\n")
	admitFixtureGit(t, ".", "add", ".gitattributes")
}

// TestAdmitWorkstationConvertedBlob sends checkouts that differ from their tree before anything ran: a CRLF
// blob that reads as changed under its attribute, and an LF blob that the executor writes with CRLF. A step
// that writes nothing keeps its status, and each real write still counts.
func TestAdmitWorkstationConvertedBlob(t *testing.T) {
	for _, stored := range []struct {
		attribute  string
		normalized bool
	}{
		{"*.bat text eol=lf", false}, {"*.bat text eol=crlf", false}, {"*.bat text", false}, {"* text eol=lf", false},
		{"*.bat text eol=crlf", true},
	} {
		for _, tc := range []struct {
			name, body string
			written    bool
		}{
			{"nothing written", "true", false},
			{"write beside", "echo x > report.json", true},
			{"write into the file", "printf 'echo c\\r\\n' > run.bat", true},
			{"line ends rewritten", "printf 'echo a\\necho b\\n' > run.bat", true},
			{"file removed", "rm run.bat", true},
		} {
			t.Run(fmt.Sprintf("%s, normalized %v, %s", stored.attribute, stored.normalized, tc.name), func(t *testing.T) {
				writingFixture(t, tc.body)
				stageCRLF(t, stored.attribute, stored.normalized)
				_, log, code := runAdmitCaptured(t, append(workstationArgs(t, "automatic"), "cargo", "test")...)
				if (code != 0) != tc.written || !strings.Contains(log, "on best") || strings.Contains(log, "wrote into the checkout (1 files)") != tc.written {
					t.Errorf("exit %d, written %v: %q", code, tc.written, log)
				}
			})
		}
	}
}

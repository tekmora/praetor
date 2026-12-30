// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// plantCommand puts a script of this name first on PATH.
func plantCommand(t *testing.T, name, body string) {
	t.Helper()
	bin := t.TempDir()
	// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a stub run through PATH needs the owner execute bit
	if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// plantDu puts a du on PATH whose body sees the folder it was asked for as $root and counts its runs in the file
// it returns.
func plantDu(t *testing.T, body string) string {
	t.Helper()
	runs := filepath.Join(t.TempDir(), "du-runs")
	plantCommand(t, "du", "for root; do :; done\necho x >>"+util.QuotePOSIXShellArg(runs)+"\n"+body)
	return runs
}

// total prints the record du gives for the whole folder.
func total(bytes int) string { return fmt.Sprintf(`printf '%d\t%%s\000' "$root"`, bytes) }

// duRuns says how often the du of plantDu ran.
func duRuns(t *testing.T, runs string) int {
	t.Helper()
	data, err := os.ReadFile(runs) // #nosec G304 -- a file of this test
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.Count(string(data), "x")
}

// readingLock is the lock file of a reading in the work folder.
const readingLock = ".praetor-admit-du.flock"

// awaitRefresh waits until no reading of root is running any more, so the test leaves no process behind.
func awaitRefresh(t *testing.T, root string) {
	t.Helper()
	if _, err := util.RunCommandBytes(t.Context(), "", "flock", 1<<10, "-w", "30", filepath.Join(root, readingLock), "true"); err != nil {
		t.Fatalf("a reading of %s still runs after 30 s: %v", root, err)
	}
}

// keepReading writes the state a reading of root leaves, as one that began age ago and found bytes in the whole folder.
func keepReading(t *testing.T, root string, age time.Duration, bytes int) {
	t.Helper()
	state := fmt.Sprintf("%d\nrc=0\n\n%d 1000000000 %s\x00", time.Now().Add(-age).Unix(), bytes, root)
	if err := os.WriteFile(filepath.Join(root, ".praetor-admit-du"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestRemoteProbe_SlowDu plants a du that takes longer than a probe waits: the folder is held by name while it runs, and
// the next probe takes what it wrote. A slow reading alone never holds the executor for good.
func TestRemoteProbe_SlowDu(t *testing.T) {
	_, root := plantWorkFolder(t)
	runs := plantDu(t, "sleep 8; "+total(5))
	start := time.Now()
	first := probedWorkspace(t, root)
	if !errors.Is(first.usedErr, errStillReading) || time.Since(start) > 8*time.Second {
		t.Fatalf("first probe: %+v after %s", first, time.Since(start))
	}
	first.free = workspaceFloorBytes // the slow du alone holds it, whatever room this disk has
	if admit, text := workspaceGate(20, first, workspaceFloorBytes); admit ||
		!strings.Contains(text, "workspace use unread: du is still reading the folder; next: wait, a later reading") {
		t.Errorf("held by name: %v %q", admit, text)
	}
	probedWorkspace(t, root) // while it runs: no second du
	awaitRefresh(t, root)
	if got := probedWorkspace(t, root); got.usedErr != nil || got.used != 5 || duRuns(t, runs) != 1 {
		t.Errorf("after du ended: %+v, %d du runs", got, duRuns(t, runs))
	}
}

// TestRemoteProbe_KeptReading takes a reading younger than two minutes as it is, replaces an older one, falls back to it
// while the new du is slow, and judges by none older than ten minutes.
func TestRemoteProbe_KeptReading(t *testing.T) {
	for _, tc := range []struct {
		name, du   string
		age        time.Duration
		used       uint64
		runs       int
		stillReads bool
	}{
		{"young", total(9), time.Minute, 7, 0, false},
		{"older than fresh, quick du", total(9), 5 * time.Minute, 9, 1, false},
		{"older than fresh, slow du", "sleep 8; " + total(9), 5 * time.Minute, 7, 1, false},
		{"older than the oldest, slow du", "sleep 8; " + total(9), 15 * time.Minute, 0, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, root := plantWorkFolder(t)
			runs := plantDu(t, tc.du)
			keepReading(t, root, tc.age, 7)
			got := probedWorkspace(t, root)
			awaitRefresh(t, root)
			if got.used != tc.used || duRuns(t, runs) != tc.runs || errors.Is(got.usedErr, errStillReading) != tc.stillReads ||
				!tc.stillReads && got.usedErr != nil {
				t.Errorf("%+v, %d du runs", got, duRuns(t, runs))
			}
		})
	}
}

// TestRemoteProbe_ReadingLock leaves a reading that runs alone, however long ago its files changed.
func TestRemoteProbe_ReadingLock(t *testing.T) {
	_, root := plantWorkFolder(t)
	runs, lock := plantDu(t, total(9)), filepath.Join(root, readingLock)
	ctx, release := context.WithCancel(t.Context())
	var holder sync.WaitGroup
	holder.Go(func() {
		if _, err := util.RunCommandBytes(ctx, "", "flock", 1<<10, lock, "sleep", "60"); ctx.Err() == nil {
			t.Errorf("the lock ended early: %v", err)
		}
	})
	defer holder.Wait()
	defer release()
	awaitLock(t, lock)
	long := time.Now().Add(-time.Hour)
	if err := os.Chtimes(lock, long, long); err != nil {
		t.Fatal(err)
	}
	if got := probedWorkspace(t, root); duRuns(t, runs) != 0 || !errors.Is(got.usedErr, errStillReading) {
		t.Errorf("%d du runs beside a running one: %+v", duRuns(t, runs), got)
	}
}

// awaitLock waits until another process holds the lock file.
func awaitLock(t *testing.T, lock string) {
	t.Helper()
	for range 200 {
		if _, err := util.RunCommandBytes(t.Context(), "", "flock", 1<<10, "-n", lock, "true"); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no process took the lock")
}

// killReadingScript finds, for a planted du, the script that started it: the parent of its timeout, and nothing else.
const killReadingScript = `read -r _ _ _ script _ </proc/$PPID/stat
tr '\0' ' ' </proc/$script/cmdline | grep -q praetor-du || exit 9
`

// TestRemoteProbe_KilledReading kills a reading with its du: the next probe reads anew at once and drops what it left.
func TestRemoteProbe_KilledReading(t *testing.T) {
	eachWorkspaceShell(t, func(t *testing.T) {
		_, root := plantWorkFolder(t)
		// The du of the first reading kills the script that started it, the parent of its timeout, and then itself.
		once := filepath.Join(t.TempDir(), "once")
		runs := plantDu(t, `if mkdir `+util.QuotePOSIXShellArg(once)+` 2>/dev/null; then
`+killReadingScript+`kill -KILL "$script" "$PPID" $$
fi
`+total(9))
		if got := probedWorkspace(t, root); !errors.Is(got.usedErr, errStillReading) {
			t.Fatalf("the killed reading: %+v", got)
		}
		if _, err := os.Stat(filepath.Join(root, ".praetor-admit-du.work")); err != nil {
			t.Fatalf("the killed reading left no files, so the case proves nothing: %v", err)
		}
		if got := probedWorkspace(t, root); got.usedErr != nil || got.used != 9 || duRuns(t, runs) != 2 {
			t.Errorf("after a killed reading: %+v, %d du runs", got, duRuns(t, runs))
		}
	})
}

// TestRemoteProbe_OrphanedDu kills the script of a reading and leaves its du at work: while that runs, no second one starts.
func TestRemoteProbe_OrphanedDu(t *testing.T) {
	_, root := plantWorkFolder(t)
	busy, beside := filepath.Join(t.TempDir(), "busy"), filepath.Join(t.TempDir(), "beside")
	runs := plantDu(t, `mkdir `+util.QuotePOSIXShellArg(busy)+` || : >`+util.QuotePOSIXShellArg(beside)+"\n"+
		killReadingScript+`kill -KILL "$script"
sleep 2; rmdir `+util.QuotePOSIXShellArg(busy))
	for range 2 {
		if got := probedWorkspace(t, root); !errors.Is(got.usedErr, errStillReading) {
			t.Errorf("a reading whose script is gone: %+v", got)
		}
	}
	awaitRefresh(t, root)
	if _, err := os.Stat(beside); !errors.Is(err, os.ErrNotExist) || duRuns(t, runs) != 2 {
		t.Errorf("a du ran beside another: %v, %d du runs, want 2 in turn", err == nil, duRuns(t, runs))
	}
}

// TestRemoteProbe_CannotStart names the cause where a reading cannot begin, and asks nobody to wait for one.
func TestRemoteProbe_CannotStart(t *testing.T) {
	eachWorkspaceShell(t, func(t *testing.T) {
		for name, tc := range map[string]struct {
			plant func(root string) error
			cause string
		}{
			"folder at the lock path": {func(root string) error {
				plantAged(t, filepath.Join(root, readingLock), 0)
				return nil
			}, "directory"},
			"folder not writable": {func(root string) error { return os.Chmod(root, 0o500) }, "not writable"}, // #nosec G302 -- a directory needs the owner search bit
		} {
			if name == "folder not writable" && os.Geteuid() == 0 {
				continue // root writes everywhere
			}
			_, root := plantWorkFolder(t)
			runs := plantDu(t, total(9))
			if err := tc.plant(root); err != nil {
				t.Fatal(err)
			}
			got := probedWorkspace(t, root)
			_, text := workspaceGate(20, got, workspaceFloorBytes)
			if !errors.Is(got.usedErr, errNotStarted) || !strings.Contains(strings.ToLower(text), tc.cause) || !strings.Contains(text, "next: let the SSH user write") || duRuns(t, runs) != 0 {
				t.Errorf("%s: %q, %d du runs", name, text, duRuns(t, runs))
			}
			// nosemgrep: go_file-permissions_rule-fileperm, go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the test folder gets its owner bits back so it can be removed
			if err := os.Chmod(root, 0o700); err != nil { // #nosec G302 -- as above
				t.Fatal(err)
			}
		}
	})
}

// TestRemoteProbe_ManyAtOnce starts many probes beside a reading that was killed: one reads, and each of them gets a
// whole reading.
func TestRemoteProbe_ManyAtOnce(t *testing.T) {
	_, root := plantWorkFolder(t)
	runs := plantDu(t, "sleep 1; "+total(9))
	plantAged(t, filepath.Join(root, ".praetor-admit-du.work"), time.Hour)
	t.Setenv("PRAETOR_ADMIT_LIMIT_FILE", filepath.Join(t.TempDir(), "none"))
	var probes sync.WaitGroup
	for range 8 {
		probes.Go(func() {
			if got, err := tryExecutorFolder(t.Context(), Executor{WorkspaceRoot: root, WorkspaceGiB: 20}); err != nil || got.usedErr != nil || got.used != 9 {
				t.Errorf("%+v, %v", got, err)
			}
		})
	}
	probes.Wait()
	if duRuns(t, runs) != 1 {
		t.Errorf("%d du runs, want 1", duRuns(t, runs))
	}
}

// TestRemoteProbe_RootNamedLikeItsFiles reads a work folder whose own name begins as the files of a reading do.
func TestRemoteProbe_RootNamedLikeItsFiles(t *testing.T) {
	skipUnlessWorkspaceHost(t)
	for _, name := range []string{".praetor-admit-du-work", ".praetor-admit-du.work", ".praetor-admit-du"} {
		root := filepath.Join(t.TempDir(), name)
		plantAged(t, root, 0)
		plantFilled(t, filepath.Join(root, "big"), 1<<20)
		if got := probedWorkspace(t, root); got.usedErr != nil || got.used < 1<<20 || len(got.folders) != 1 || got.folders[0].name != "big" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// TestRemoteProbe_LargestFolders names the three largest folders of the work folder with size, kind and age, the hidden
// caches among them, and not the files of the reading itself.
func TestRemoteProbe_LargestFolders(t *testing.T) {
	_, root := plantWorkFolder(t)
	for name, size := range map[string]int{".cache": 3 << 20, "praetor-admit.dead": 2 << 20, "big": 1 << 20, "small": 0} {
		plantFilled(t, filepath.Join(root, name), size)
	}
	ago := time.Now().Add(-5 * time.Hour)
	if err := os.Chtimes(filepath.Join(root, "praetor-admit.dead"), ago, ago); err != nil {
		t.Fatal(err)
	}
	got := probedWorkspace(t, root)
	var named []string
	for _, f := range got.folders {
		named = append(named, f.name+" "+f.kind())
	}
	if want := []string{".cache cache", "praetor-admit.dead run folder", "big folder"}; !slices.Equal(named, want) {
		t.Fatalf("largest folders %q, want %q (%+v)", named, want, got)
	}
	if dead := got.folders[1]; dead.age < 5*time.Hour || dead.age > 6*time.Hour || dead.bytes < 2<<20 {
		t.Errorf("the dead run folder: %+v", dead)
	}
}

// plantFilled makes a directory that holds one file of size random bytes.
func plantFilled(t *testing.T, path string, size int) {
	t.Helper()
	plantAged(t, path, 0)
	if size == 0 {
		return
	}
	if err := os.WriteFile(filepath.Join(path, "payload"), randomBytes(t, size), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestRemoteProbe_EntryNames plants folder names that a shell, a line reader or arithmetic would take apart: each comes
// back as it is, and nothing in it runs.
func TestRemoteProbe_EntryNames(t *testing.T) {
	eachWorkspaceShell(t, func(t *testing.T) {
		for _, name := range []string{"left\nover", "x\n0 forged", "x\na[$(id>pwned)] z", "$(id>pwned)", `back\tslash`,
			`cut\coff`, "trailing ", "-rf", "tab\tname"} {
			dir, cwd := t.TempDir(), t.TempDir()
			t.Chdir(cwd)
			plantAged(t, filepath.Join(dir, name), time.Hour)
			got := probedWorkspace(t, dir)
			_, err := os.Stat(filepath.Join(cwd, "pwned"))
			if len(got.folders) != 1 || got.folders[0].name != name || got.folders[0].age < time.Hour || !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%q: %+v, command ran: %v", name, got.folders, err == nil)
			}
		}
	})
}

// TestReadUsage reads the section of a reading: numbers from digits alone, paths as data up to their NUL, and no use
// where the reading is damaged, over its bound, complained, without a total or too old.
func TestReadUsage(t *testing.T) {
	const head = "1000\n940\nrc=0\n\n"
	for _, tc := range []struct {
		name, section string
		used          uint64
		folders       []folderUse
		fault         string
	}{
		{"total and folders", head + "7 900 /w\x005 880 /w/.cache\x00", 7, []folderUse{{".cache", 5, 2 * time.Minute}}, ""},
		{"line breaks in a name", head + "5 900 /w/a\n7 0 /w\x007 900 /w\x00", 7, []folderUse{{"a\n7 0 /w", 5, 100 * time.Second}}, ""},
		{"change time not digits", head + "7 900 /w\x005 a[$(id)] /w/a\x00", 7, []folderUse{{"a", 5, 0}}, ""},
		{"a record cut short", head + "7 900 /w\x005 /w", 7, nil, ""},
		{"nothing kept yet", "1000\n", 0, nil, "du is still reading the folder"},
		{"over its bound", "1000\n940\nrc=124\n\n5 900 /w/a\x00", 0, []folderUse{{"a", 5, 100 * time.Second}}, "du over its 300s bound"},
		{"killed", "1000\n940\nrc=137\n\n", 0, nil, "du over its 300s bound"},
		{"a complaint", "1000\n940\nrc=1\ndu: cannot read 'x': Permission denied\n7 900 /w\x00", 0, nil, "Permission denied"},
		{"only vanished files", "1000\n940\nrc=1\n\n7 900 /w\x00", 7, nil, ""},
		{"another status", "1000\n940\nrc=2\n\n7 900 /w\x00", 0, nil, "du ended with status 2"},
		{"no total", head, 0, nil, "du gave no total"},
		{"just young enough", "1000\n400\nrc=0\n\n7 900 /w\x00", 7, nil, ""},
		{"too old", "1001\n400\nrc=0\n\n7 900 /w\x00", 0, nil, "its last reading is 10m1s old"},
		{"no time of the executor", "", 0, nil, "du reported no reading"},
		{"start not digits", "1000\nsoon\nrc=0\n\n7 900 /w\x00", 0, nil, "damaged reading"},
		{"no status", "1000\n940\nstatus\n\n7 900 /w\x00", 0, nil, "damaged reading"},
	} {
		var reading workspaceReading
		used, err := reading.readUsage("/w", []byte(tc.section))
		if used != tc.used || (err == nil) != (tc.fault == "") || err != nil && !strings.Contains(err.Error(), tc.fault) {
			t.Errorf("%s: %d %v, want %d %q", tc.name, used, err, tc.used, tc.fault)
		}
		if tc.folders != nil && !slices.Equal(reading.folders, tc.folders) {
			t.Errorf("%s: folders %+v, want %+v", tc.name, reading.folders, tc.folders)
		}
	}
}

// TestPublishedLimit reads nothing or a whole number of GiB, and takes the smaller of the declared and published limit.
func TestPublishedLimit(t *testing.T) {
	for _, tc := range []struct {
		section string
		want    uint64
		fault   bool
	}{{"", 0, false}, {"34\n", 34, false}, {"1048576", 1 << 20, false}, {"1048577", 0, true}, {"0", 0, true}, {"-1", 0, true},
		{"34Gi", 0, true}, {"cat: x: Permission denied", 0, true}} {
		if got, err := publishedLimit([]byte(tc.section)); got != tc.want || (err != nil) != tc.fault {
			t.Errorf("%q: %d %v", tc.section, got, err)
		}
	}
	for _, tc := range []struct{ declared, published, want uint64 }{{0, 0, 0}, {20, 0, 20}, {0, 8, 8}, {20, 8, 8}, {8, 20, 8}} {
		if got := effectiveLimit(tc.declared, tc.published); got != tc.want {
			t.Errorf("declared %d published %d: %d, want %d", tc.declared, tc.published, got, tc.want)
		}
	}
}

// TestRemoteProbe_PublishedLimit reads the limit an executor publishes: it judges by it also where the inventory declares
// none, and holds by name where the file holds no number.
func TestRemoteProbe_PublishedLimit(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		declared      uint64
		admit         bool
		want          string
	}{
		{"published alone", "8\n", 0, true, "of 8.0 GiB limit"},
		{"published below declared", "8\n", 30, true, "of 8.0 GiB limit"},
		{"published below the floor", "5\n", 30, false, "workspace limit 5.0 GiB is not above the 6.0 GiB floor"},
		{"no number", "plenty\n", 30, false, "published workspace limit unread: \"plenty\" is no whole number of GiB; next: correct"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, root := plantWorkFolder(t)
			file := filepath.Join(t.TempDir(), "workspace-gib")
			if err := os.WriteFile(file, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PRAETOR_ADMIT_LIMIT_FILE", file)
			reading := probeExecutorFolder(t, Executor{WorkspaceRoot: root, WorkspaceGiB: tc.declared})
			admit, text := workspaceGate(tc.declared, reading, workspaceFloorBytes)
			if admit != tc.admit || !strings.Contains(text, tc.want) {
				t.Errorf("admit %v %q, want %v %q", admit, text, tc.admit, tc.want)
			}
		})
	}
}

// TestRemoteProbe_Locale runs the probe where the session speaks another language: df and du still answer in C.
func TestRemoteProbe_Locale(t *testing.T) {
	_, root := plantWorkFolder(t)
	t.Setenv("LANG", "de_DE.UTF-8")
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	plantCommand(t, "df", `if [ "${LC_ALL:-}" = C ]; then printf '      Avail\n53687091200\n'; else printf '      Verf.\n53687091200\n'; fi`)
	plantDu(t, `if [ "${LC_ALL:-}" = C ]; then `+total(5)+`; else echo 'du: Zugriff nicht moeglich' >&2; exit 1; fi`)
	if got := probedWorkspace(t, root); got.freeErr != nil || got.free != 53687091200 || got.usedErr != nil || got.used != 5 {
		t.Errorf("%+v", got)
	}
}

// TestRemoteProbe_DuBound calls du under its own bound with a KILL behind it, and reads a du past it as over the bound.
func TestRemoteProbe_DuBound(t *testing.T) {
	_, root := plantWorkFolder(t)
	found, err := exec.LookPath("timeout")
	if err != nil {
		t.Skipf("requires timeout: %v", err)
	}
	calls := filepath.Join(t.TempDir(), "calls")
	plantCommand(t, "timeout", `if [ "$3" = du ]; then echo "$1 $2 $3" >>`+util.QuotePOSIXShellArg(calls)+`; exit 124; fi
exec `+util.QuotePOSIXShellArg(found)+` "$@"`)
	got := probedWorkspace(t, root)
	data, err := os.ReadFile(calls) // #nosec G304 -- a file of this test
	if err != nil || string(data) != "--kill-after=1s 300s du\n" || !errors.Is(got.usedErr, errScanBound) {
		t.Errorf("du call %q (%v), reading %+v", data, err, got)
	}
}

// probeExecutorFolder runs the probe of an executor on this host and reads its three work folder sections.
func probeExecutorFolder(t *testing.T, e Executor) workspaceReading {
	t.Helper()
	reading, err := tryExecutorFolder(t.Context(), e)
	if err != nil {
		t.Fatal(err)
	}
	return reading
}

// tryExecutorFolder is probeExecutorFolder for a goroutine, which may not end the test.
func tryExecutorFolder(ctx context.Context, e Executor) (workspaceReading, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := util.RunCommandBytes(ctx, "", "sh", 64<<10, "-c", remoteProbeCommand(e, workspaceFloorBytes))
	if err != nil {
		return workspaceReading{}, fmt.Errorf("probe: %w %s", err, out.Stderr)
	}
	sections, err := parseRemoteProbeSections(out.Stdout)
	if err != nil {
		return workspaceReading{}, err
	}
	return readWorkspace(e.WorkspaceRoot, sections[8], sections[9], sections[10]), nil
}

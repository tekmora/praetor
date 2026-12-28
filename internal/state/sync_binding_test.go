package state

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

func syncFixture(t *testing.T) string {
	t.Helper()
	return syncFixtureAt(t, t.TempDir())
}

// syncFixtureAt builds the fixture repository at a caller-chosen root, so a case can put it
// under a directory it controls -- an aliased ancestor, for instance -- instead of directly
// under the test's own temporary directory.
func syncFixtureAt(t *testing.T, root string) string {
	t.Helper()
	stateFixtureGit(t, root, "init", "-b", "main")
	writeIntegrityFile(t, filepath.Join(root, ".gitignore"), "/.workingdir/\n")
	writeIntegrityFile(t, filepath.Join(root, "tracked.txt"), "initial\n")
	stateFixtureGit(t, root, "add", ".")
	stateFixtureGit(t, root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "fixture")
	if _, err := SyncState(t.Context(), root, "fixture"); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestVerifyStateSyncReadOnlyAndPrivateEvidenceExcluded(t *testing.T) {
	root := syncFixture(t)
	path := filepath.Join(root, WorkingDirName, "STATE.md")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeIntegrityFile(t, filepath.Join(root, WorkingDirName, "evidence", "ignored.bin"), strings.Repeat("x", contextopt.MaxSourceBytes+1))
	if err := VerifyStateSync(t.Context(), root); err != nil {
		t.Fatal(err)
	}
	assertIntegrityFile(t, path, string(before))
	if !strings.Contains(string(before), " | git available clean\n") {
		t.Fatal("sync did not persist working tree observation")
	}
}

func TestVerifyStateSyncRejectsChangedInputs(t *testing.T) {
	for _, kind := range []string{"tracked", "staged", "untracked", "untracked-same-size", "ledger", "history", "branch", "head"} {
		t.Run(kind, func(t *testing.T) {
			root := syncFixture(t)
			if kind == "untracked-same-size" {
				writeIntegrityFile(t, filepath.Join(root, "new.bin"), "\x00one")
				if _, err := SyncState(t.Context(), root, "binary input"); err != nil {
					t.Fatal(err)
				}
			}
			changeSyncInput(t, root, kind)
			if err := VerifyStateSync(t.Context(), root); err == nil {
				t.Fatalf("changed %s input accepted", kind)
			}
			if _, err := SyncState(t.Context(), root, "explicit reconciliation"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestStateSyncIgnoresAutocrlfIndexRefreshNoise(t *testing.T) {
	root := t.TempDir()
	stateFixtureGit(t, root, "init", "-b", "main")
	writeIntegrityFile(t, filepath.Join(root, ".gitignore"), "/.workingdir/\r\n")
	tracked := filepath.Join(root, "tracked.txt")
	writeIntegrityFile(t, tracked, "initial\r\n")
	stateFixtureGit(t, root, "-c", "core.autocrlf=true", "add", ".")
	stateFixtureGit(t, root, "-c", "core.autocrlf=true", "-c", "user.name=Test",
		"-c", "user.email=test@example.invalid", "commit", "-m", "CRLF fixture")

	// Make the worktree observation non-racy after Git cached the checkout produced under
	// autocrlf=true. The bytes stay unchanged; only the stat metadata is invalidated.
	stableTime := time.Unix(1_700_000_000, 0)
	if err := os.Chtimes(tracked, stableTime, stableTime); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncState(t.Context(), root, "CRLF checkout"); err != nil {
		t.Fatal(err)
	}

	// Git may refresh the live index through the operator's core.autocrlf setting between
	// sync and Stop. That stat-cache write must not change the state binding when neither
	// the index nor the worktree bytes changed.
	stateFixtureGit(t, root, "-c", "core.autocrlf=true", "update-index", "--really-refresh")
	if err := VerifyStateSync(t.Context(), root); err != nil {
		t.Fatalf("an autocrlf index refresh made unchanged state stale: %v", err)
	}

	// Content still binds after line-ending normalization; only CRLF-vs-LF noise is ignored.
	writeIntegrityFile(t, tracked, "changed\r\n")
	if err := VerifyStateSync(t.Context(), root); err == nil {
		t.Fatal("changed tracked content survived the normalized state binding")
	}
}

func changeSyncInput(t *testing.T, root, kind string) {
	t.Helper()
	switch kind {
	case "tracked", "staged":
		writeIntegrityFile(t, filepath.Join(root, "tracked.txt"), "changed\n")
		if kind == "staged" {
			stateFixtureGit(t, root, "add", "tracked.txt")
			writeIntegrityFile(t, filepath.Join(root, "tracked.txt"), "initial\n")
		}
	case "untracked", "untracked-same-size":
		writeIntegrityFile(t, filepath.Join(root, "new.bin"), "\x00two")
	case "ledger":
		if err := AddTask(root, "maintain the ledger"); err != nil {
			t.Fatal(err)
		}
	case "history":
		writeIntegrityFile(t, filepath.Join(root, WorkingDirName, "STATE.md"), "edited history\n")
	case "branch":
		stateFixtureGit(t, root, "checkout", "-b", "other")
	case "head":
		stateFixtureGit(t, root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "new head")
	}
}

func TestStateSyncMissingLedgerDoesNotRepairExistingDirectory(t *testing.T) {
	root := syncFixture(t)
	path := filepath.Join(root, WorkingDirName, "BACKLOG.md")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := SyncState(t.Context(), root, "must not repair"); err == nil {
		t.Fatal("sync silently repaired an incomplete existing ledger")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("missing ledger was recreated: %v", err)
	}
}

func TestVerifyStateSyncRejectsAbsentCancelledAndMovedRoots(t *testing.T) {
	if err := VerifyStateSync(t.Context(), t.TempDir()); err == nil {
		t.Fatal("absent state accepted")
	}
	root := syncFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, ctx := range []context.Context{ctx, nil} {
		if err := VerifyStateSync(ctx, root); err == nil {
			t.Fatal("invalid context accepted")
		}
	}
	moved := filepath.Join(t.TempDir(), "moved")
	if err := os.Rename(root, moved); err != nil {
		t.Fatal(err)
	}
	if err := VerifyStateSync(t.Context(), moved); err == nil {
		t.Fatal("state binding accepted another worktree root")
	}
}

// TestStateSyncUntrackedByteBound: an untracked file at the per-file bound is bound by its
// bytes, and one byte more is bound by its metadata instead of failing the sync (#776). The
// count bound and the other metadata cases are in sync_bounds_test.go.
func TestStateSyncUntrackedByteBound(t *testing.T) {
	root := syncFixture(t)
	path := filepath.Join(root, "binary.bin")
	writeIntegrityFile(t, path, strings.Repeat("\x00", contextopt.MaxSourceBytes))
	if _, err := SyncState(t.Context(), root, "exact boundary"); err != nil {
		t.Fatal(err)
	}
	writeIntegrityFile(t, path, strings.Repeat("\x00", contextopt.MaxSourceBytes+1))
	if _, err := SyncState(t.Context(), root, "oversized"); err != nil {
		t.Fatalf("an untracked file one byte over the bound failed the sync: %v", err)
	}
	if err := VerifyStateSync(t.Context(), root); err != nil {
		t.Fatalf("a metadata-bound untracked file does not verify: %v", err)
	}
}

func TestStateSyncRejectsConfiguredFilterBeforeExecution(t *testing.T) {
	root := syncFixture(t)
	marker := filepath.Join(root, "filter-executed")
	writeIntegrityFile(t, filepath.Join(root, ".gitattributes"), "tracked.txt filter=probe\n")
	stateFixtureGit(t, root, "config", "filter.probe.clean", "touch "+marker)
	if _, err := SyncState(t.Context(), root, "must not run filter"); err == nil {
		t.Fatal("configured filter accepted")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("Git filter executed: %v", err)
	}
}

// TestStateInspectionSelectedFilterDriver_3D: the filter.lfs block a stock Git for Windows
// install defines, configured in the repository itself, leaves status and sync working while
// no tracked path selects it, and also while only an untracked path does, since status never
// cleans one; once a tracked path selects it, inspection refuses by key (#640).
func TestStateInspectionSelectedFilterDriver_3D(t *testing.T) {
	root := syncFixture(t)
	writeIntegrityFile(t, filepath.Join(root, "data.bin"), "payload\n")
	stateFixtureGit(t, root, "add", "data.bin")
	stateFixtureGit(t, root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "data")
	for _, entry := range [][2]string{
		{"filter.lfs.clean", "git-lfs clean -- %f"},
		{"filter.lfs.smudge", "git-lfs smudge -- %f"},
		{"filter.lfs.process", "git-lfs filter-process"},
		{"filter.lfs.required", "true"},
	} {
		stateFixtureGit(t, root, "config", entry[0], entry[1])
	}
	if _, err := InspectState(t.Context(), root); err != nil {
		t.Fatalf("state status refused an unselected driver: %v", err)
	}
	if _, err := SyncState(t.Context(), root, "unselected driver"); err != nil {
		t.Fatalf("state sync refused an unselected driver: %v", err)
	}
	if err := VerifyStateSync(t.Context(), root); err != nil {
		t.Fatalf("sync beside an unselected driver does not verify: %v", err)
	}

	writeIntegrityFile(t, filepath.Join(root, ".gitattributes"), "*.untracked filter=lfs\n")
	writeIntegrityFile(t, filepath.Join(root, "new.untracked"), "untracked\n")
	if _, err := SyncState(t.Context(), root, "untracked selection"); err != nil {
		t.Fatalf("a selection on an untracked path only was refused: %v", err)
	}

	writeIntegrityFile(t, filepath.Join(root, ".gitattributes"), "*.bin filter=lfs\n")
	_, err := InspectState(t.Context(), root)
	if !errors.Is(err, util.ErrGitStatusFilters) || !strings.Contains(err.Error(), "filter.lfs.clean (filter=lfs on data.bin)") {
		t.Fatalf("a tracked path selecting the driver was not refused by key: %v", err)
	}
}

func TestStateSyncUnbornInitialCommitTransition(t *testing.T) {
	root := t.TempDir()
	stateFixtureGit(t, root, "init", "-b", "main")
	snap, err := SyncState(t.Context(), root, "before first commit")
	if err != nil || snap.GitState != "unborn" || snap.HeadSHA != "(unborn)" {
		t.Fatalf("unborn state unavailable: %+v, %v", snap, err)
	}
	if err := VerifyStateSync(t.Context(), root); err != nil {
		t.Fatal(err)
	}
	stateFixtureGit(t, root, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--allow-empty", "-m", "initial")
	if err := VerifyStateSync(t.Context(), root); err == nil {
		t.Fatal("first commit did not invalidate unborn state")
	}
	if _, err := SyncState(t.Context(), root, "after first commit"); err != nil {
		t.Fatal(err)
	}
}

func TestStateSyncRejectsHiddenIndexFlagsAndSubmodules(t *testing.T) {
	for _, flag := range []string{"--assume-unchanged", "--skip-worktree"} {
		t.Run(flag, func(t *testing.T) {
			root := syncFixture(t)
			stateFixtureGit(t, root, "update-index", flag, "tracked.txt")
			writeIntegrityFile(t, filepath.Join(root, "tracked.txt"), "hidden modification\n")
			if err := VerifyStateSync(t.Context(), root); err == nil {
				t.Fatal("hidden index modification accepted")
			}
			_, err := SyncState(t.Context(), root, "cannot observe fully")
			requireErrorContains(t, err, `index entry "tracked.txt"`)
		})
	}
	root := syncFixture(t)
	head, err := stateGitHead(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	stateFixtureGit(t, root, "update-index", "--add", "--cacheinfo", "160000,"+head+",module")
	_, err = SyncState(t.Context(), root, "nested worktree unsupported")
	requireErrorContains(t, err, `submodule worktree "module"`)
}

// TestStateSyncBinaryDiffIdentity checks both sides of the index. The probe must keep
// the full blob name without serializing an applicable binary patch into the ledger input.
func TestStateSyncBinaryDiffIdentity(t *testing.T) {
	for _, staged := range []bool{false, true} {
		label := "unstaged diff"
		if staged {
			label = "staged diff"
		}
		t.Run(label, func(t *testing.T) {
			root := syncFixture(t)
			write := func(content string) {
				t.Helper()
				writeIntegrityFile(t, filepath.Join(root, "tracked.txt"), content)
				if staged {
					stateFixtureGit(t, root, "add", "tracked.txt")
				}
			}
			write("\x00one")
			checkBinaryDiffProbe(t, root, label)
			if _, err := SyncState(t.Context(), root, label); err != nil {
				t.Fatal(err)
			}
			if err := VerifyStateSync(t.Context(), root); err != nil {
				t.Fatal(err)
			}
			write("\x00two")
			if err := VerifyStateSync(t.Context(), root); err == nil {
				t.Fatal("same-size binary change left state current")
			}
		})
	}
}

// checkBinaryDiffProbe requires the exact tracked blob identity without a binary payload.
func checkBinaryDiffProbe(t *testing.T, root, label string) {
	t.Helper()
	oid := strings.TrimSpace(stateFixtureGit(t, root, "hash-object", "tracked.txt"))
	for _, probe := range stateGitProbes("available") {
		if probe.label != label {
			continue
		}
		output, err := runSyncProbe(t.Context(), root, probe, 1)
		if err != nil || !strings.Contains(output, ".."+oid) || strings.Contains(output, "GIT binary patch") {
			t.Fatalf("want full object name without patch payload, got %q: %v", output, err)
		}
		return
	}
	t.Fatalf("missing probe %s", label)
}

package stress

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/cordanaLLM/praetor/internal/astmerge"
	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/compiler"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/testsupport"
	"github.com/cordanaLLM/praetor/internal/util"
	"github.com/cordanaLLM/praetor/internal/worktree"
)

func TestProperty_TranspileIdempotency(t *testing.T) {
	tr := compiler.NewTranspiler()
	for i := 0; i < 50; i++ {
		content := fmt.Sprintf("# Section %d\nInvariant: HISS-%02d\n`code`\n", i, i%16+1)
		res1, err := tr.CompileContent(content)
		if err != nil {
			t.Fatalf("first compile failed: %v", err)
		}
		res2, err := tr.CompileContent(content)
		if err != nil {
			t.Fatalf("second compile failed: %v", err)
		}

		if len(res1.Files) != len(res2.Files) {
			t.Fatalf("file count mismatch: %d vs %d", len(res1.Files), len(res2.Files))
		}
		for j := range res1.Files {
			if res1.Files[j].Content != res2.Files[j].Content {
				t.Fatalf("idempotency violated for %s", res1.Files[j].RelativePath)
			}
			if res1.Files[j].LineCount > compiler.MaxLineBudget {
				t.Fatalf("budget exceeded for %s: %d lines", res1.Files[j].RelativePath, res1.Files[j].LineCount)
			}
		}
	}
}

func TestProperty_RatchetMonotonicity(t *testing.T) {
	for i := 1; i <= 30; i++ {
		b := &baseline.Baseline{
			Version:          1,
			TotalInfractions: i,
			Infractions: []baseline.Infraction{
				{RuleID: "HISS-04", FilePath: "a.go", Fingerprint: "fp_a"},
			},
		}

		// Clean file touched with zero infractions: must pass
		cleanRes := baseline.EvaluateRatchet(b, []baseline.Infraction{}, []string{"b.go"})
		if !cleanRes.Passed {
			t.Fatalf("expected clean debt reduction to pass at iteration %d", i)
		}

		// Touched file with infraction: must always fail
		touchedViolations := []baseline.Infraction{{RuleID: "HISS-04", FilePath: "a.go", Fingerprint: "fp_a"}}
		failRes := baseline.EvaluateRatchet(b, touchedViolations, []string{"a.go"})
		if failRes.Passed {
			t.Fatalf("expected touched file with infraction to fail at iteration %d", i)
		}
	}
}

func TestProperty_ASTMergeOrthogonalIndependence(t *testing.T) {
	base := "package main\n\nfunc Main() {}\n"
	for i := 0; i < 20; i++ {
		ours := fmt.Sprintf("package main\n\nfunc Main() {}\nfunc Ours%d() string { return \"ours\" }\n", i)
		theirs := fmt.Sprintf("package main\n\nfunc Main() {}\nfunc Theirs%d() string { return \"theirs\" }\n", i)

		res, err := astmerge.Merge(base, ours, theirs)
		if err != nil {
			t.Fatalf("merge failed at iteration %d: %v", i, err)
		}
		if !res.Clean {
			t.Fatalf("expected clean merge, got conflicts: %+v", res.Conflicts)
		}
		if !strings.Contains(res.MergedCode, fmt.Sprintf("Ours%d", i)) ||
			!strings.Contains(res.MergedCode, fmt.Sprintf("Theirs%d", i)) {
			t.Fatalf("merged code missing symbols at iteration %d", i)
		}
	}
}

// setupTestGitRepo creates the fixture repository the worktree stress test operates on.
//
// It runs git under a hermetic environment. Inherited configuration decided the outcome
// before: a developer carrying commit.gpgsign, a core.hooksPath or a template directory in
// their global config failed the commit here, and the stress suite then reported their
// machine rather than the code under test.
func setupTestGitRepo(t *testing.T, dir string) {
	t.Helper()
	cmdCtx, envErr := util.WithCommandEnvironment(t.Context(), testsupport.HermeticGitEnv(t))
	if envErr != nil {
		t.Fatal(envErr)
	}
	cmds := [][]string{
		{"init"},
		{"config", "user.name", "Test"},
		{"config", "user.email", "test@example.com"},
		{"commit", "--allow-empty", "-m", "init"},
	}
	for _, c := range cmds {
		out, err := util.RunGit(cmdCtx, dir, c...)
		if err != nil {
			t.Fatalf("failed setup cmd %v: %v: %s", append([]string{"git"}, c...), err, strings.TrimSpace(out))
		}
	}
}

// TestStress_ConcurrentWorktreeOperations: ten workers create and remove a worktree of one
// repository at the same time, and none of them fails.
func TestStress_ConcurrentWorktreeOperations(t *testing.T) {
	tmpDir := t.TempDir()
	setupTestGitRepo(t, tmpDir)

	mgr := worktree.NewManager(tmpDir)

	ctx := testsupport.DeadlineContext(t)
	var wg sync.WaitGroup
	errCh := make(chan error, 10)

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(taskIdx int) {
			defer wg.Done()
			taskID := fmt.Sprintf("stress-task-%d", taskIdx)
			wt, err := mgr.Create(ctx, taskID, "HEAD")
			if err != nil {
				errCh <- fmt.Errorf("create worktree %d: %w", taskIdx, err)
				return
			}

			if err := mgr.Remove(ctx, wt.TaskID, true); err != nil {
				errCh <- fmt.Errorf("remove worktree %d: %w", taskIdx, err)
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent worktree error: %v", err)
	}
}

const (
	// stressWorkers and stressIterations shape the concurrent compiler and scanner run.
	stressWorkers    = 20
	stressIterations = 10
)

// stressIteration is one worker iteration: a scan of dir, then a compile of a small context.
func stressIteration(ctx context.Context, tr *compiler.Transpiler, dir string, workerID, iter int) error {
	rep, err := hiss.Scan(ctx, dir, hiss.ScanOptions{MaxFuncLOC: 60})
	if err != nil {
		return fmt.Errorf("worker %d scan failed: %w", workerID, err)
	}
	if rep == nil {
		return fmt.Errorf("worker %d scan returned no report", workerID)
	}
	content := fmt.Sprintf("# Agent Worker %d-%d\nmake verify-all\n", workerID, iter)
	if _, err := tr.CompileContent(content); err != nil {
		return fmt.Errorf("worker %d compile failed: %w", workerID, err)
	}
	return nil
}

// TestStress_ConcurrentCompilerAndScanner: stressWorkers workers scan one folder and compile a
// context stressIterations times each, and none of them fails.
func TestStress_ConcurrentCompilerAndScanner(t *testing.T) {
	tmpDir := t.TempDir()
	goCode := "package stress\n\nfunc Worker() int { return 42 }\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "worker.go"), []byte(goCode), 0644); err != nil {
		t.Fatal(err)
	}

	tr := compiler.NewTranspiler()
	// One iteration starts git, which costs a Windows runner far more under load than alone, so
	// neither a fixed deadline nor one scaled from a serial run fits (#558). Work that hangs on
	// its context still ends here, shortly before the test binary's own deadline.
	ctx := testsupport.DeadlineContext(t)
	var wg sync.WaitGroup
	errCh := make(chan error, stressWorkers)

	for i := 0; i < stressWorkers; i++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for iter := 0; iter < stressIterations; iter++ {
				if err := stressIteration(ctx, tr, tmpDir, workerID, iter); err != nil {
					errCh <- err
					return
				}
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("stress failure: %v", err)
	}
}

const (
	// memoryStabilityIterations is the scan count the retention measurement averages over.
	memoryStabilityIterations = 50
	// maxRetainedBytesPerScan bounds what one scan of a three-line file may still hold
	// after a collection. The scan's own working set is kilobytes, so a bound in the tens
	// of kilobytes is loose enough for allocator noise and tight enough to see a report,
	// an AST or a file buffer being retained per call. The previous bound was 100 MB over
	// the whole loop, four orders of magnitude away from the workload, which no realistic
	// leak could reach.
	maxRetainedBytesPerScan = 64 * 1024
)

// retainedBytesPerIteration runs work the given number of times and returns the heap it
// still holds afterwards, per iteration. Both measurements follow a collection, so what is
// counted is retention rather than allocation. A workload that retains nothing measures at
// or below zero, which is reported as zero.
func retainedBytesPerIteration(t *testing.T, iterations int, work func(i int)) float64 {
	t.Helper()
	if iterations <= 0 {
		t.Fatalf("iterations must be positive, got %d", iterations)
	}
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	for i := 0; i < iterations; i++ {
		work(i)
	}

	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if after.HeapAlloc <= before.HeapAlloc {
		return 0
	}
	return float64(after.HeapAlloc-before.HeapAlloc) / float64(iterations)
}

func TestStress_MemoryStabilityUnderLoad(t *testing.T) {
	tmpDir := t.TempDir()
	goCode := "package memcheck\n\nfunc Alpha() string { return \"clean\" }\n"
	if err := os.WriteFile(filepath.Join(tmpDir, "check.go"), []byte(goCode), 0644); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	retained := retainedBytesPerIteration(t, memoryStabilityIterations, func(i int) {
		if _, err := hiss.Scan(ctx, tmpDir, hiss.ScanOptions{MaxFuncLOC: 60}); err != nil {
			t.Fatalf("scan %d failed: %v", i, err)
		}
	})
	if retained > maxRetainedBytesPerScan {
		t.Fatalf("suspected retention: %.0f bytes still held per scan, bound is %d",
			retained, maxRetainedBytesPerScan)
	}
}

// TestStress_MemoryStabilityDetectorSeesARetainedAllocation pins the detector itself. The
// bound above is only evidence if it can fail, so the same measurement is run against a
// workload that deliberately retains a megabyte per iteration and must be caught.
func TestStress_MemoryStabilityDetectorSeesARetainedAllocation(t *testing.T) {
	var sink [][]byte
	retained := retainedBytesPerIteration(t, memoryStabilityIterations, func(int) {
		sink = append(sink, make([]byte, 1<<20))
	})
	if retained <= maxRetainedBytesPerScan {
		t.Fatalf("a 1 MiB per-iteration retention must exceed the %d byte bound, measured %.0f bytes",
			maxRetainedBytesPerScan, retained)
	}
	runtime.KeepAlive(sink)
}

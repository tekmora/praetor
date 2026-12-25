package compiler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
)

func TestTranspiler_CompileAndBudget(t *testing.T) {
	tmpDir := t.TempDir()
	agentsPath := filepath.Join(tmpDir, "AGENTS.md")

	sampleAgentsMD := `# Sample Agent Harness
Run verification:
` + "```bash\nmake verify-all\n```\n" + `
- Invariant 1: Recursion banned
- Invariant 2: Bounded loops
`
	if err := os.WriteFile(agentsPath, []byte(sampleAgentsMD), 0644); err != nil {
		t.Fatalf("failed to write test AGENTS.md: %v", err)
	}

	tr := NewTranspiler()
	res, err := tr.Compile(agentsPath)
	if err != nil {
		t.Fatalf("unexpected compile error: %v", err)
	}

	if len(res.Files) != 6 {
		t.Fatalf("expected 6 compiled files, got %d", len(res.Files))
	}

	for _, f := range res.Files {
		if f.LineCount > MaxLineBudget {
			t.Fatalf("file %s exceeded line budget: %d > %d", f.RelativePath, f.LineCount, MaxLineBudget)
		}
	}

	// Test write and verify
	if err := tr.WriteOutputs(res, tmpDir); err != nil {
		t.Fatalf("failed to write outputs: %v", err)
	}

	if err := tr.Verify(agentsPath, tmpDir); err != nil {
		t.Fatalf("expected verification to pass, got: %v", err)
	}
}

func TestTranspilerProductionBound(t *testing.T) {
	if DefaultAgentBound < contextopt.MaxDuration || DefaultAgentBound <= 10*time.Second {
		t.Fatalf("DefaultAgentBound = %s; want at least contextopt.MaxDuration (%s) above 10s", DefaultAgentBound, contextopt.MaxDuration)
	}
	if got := NewTranspiler().Bound; got != DefaultAgentBound {
		t.Fatalf("NewTranspiler().Bound = %s; want %s", got, DefaultAgentBound)
	}
}

func compileSampleFixture(t *testing.T) (string, string, *CompileResult) {
	t.Helper()
	dir := t.TempDir()
	source := filepath.Join(dir, "AGENTS.md")
	writeCanonicalFixture(t, source, "# Policy\n")
	res, err := NewTranspiler().Compile(source)
	if err != nil {
		t.Fatal(err)
	}
	return dir, source, res
}

// slowTargetWrite is the time a run has to leave for one target. On a busy Windows runner whole runs
// took 10.9 and 12.3 seconds and ended at the former 10-second budget (#1518).
const slowTargetWrite = 12 * time.Second

// TestTranspilerWriteOutputsSlowWithinBound reads the time a target gets from its context. It used to
// wait and write a real file inside a bound scaled down to 600 ms, and a busy Windows runner reached
// that bound.
func TestTranspilerWriteOutputsSlowWithinBound(t *testing.T) {
	dir, source, res := compileSampleFixture(t)
	tr := NewTranspiler()
	var left time.Duration
	tr.writeTarget = func(ctx context.Context, root, rel string, data []byte) error {
		if deadline, ok := ctx.Deadline(); ok && rel == ".windsurfrules" {
			left = time.Until(deadline)
		}
		return writeConfinedText(ctx, root, rel, data)
	}
	if err := tr.WriteOutputs(res, dir); err != nil {
		t.Fatal(err)
	}
	if left < slowTargetWrite {
		t.Fatalf("target .windsurfrules has %s of bound %s left; a slow write needs %s", left, tr.bound(), slowTargetWrite)
	}
	if err := tr.Verify(source, dir); err != nil {
		t.Fatalf("verify written outputs: %v", err)
	}
}

// deadlineCaseBound bounds the deadline-naming cases. One context bounds every target of a
// run, so a real slow write or read of another target could spend it first: the Windows
// runner spent 80 ms on .github/copilot-instructions.md and the deadline named that target
// (main 4f04246c6, 2026-10-23). The other targets therefore never touch the disk inside the
// bound, and the bound leaves room for the directory checks that run before the stubbed target.
const deadlineCaseBound = 500 * time.Millisecond

func TestTranspilerWriteOutputsDeadlineNamesBoundAndTarget(t *testing.T) {
	const bound = deadlineCaseBound
	for _, lateSuccess := range []bool{false, true} {
		dir, _, res := compileSampleFixture(t)
		tr := NewTranspiler()
		tr.Bound = bound
		tr.writeTarget = func(ctx context.Context, root, rel string, data []byte) error {
			if rel != ".windsurfrules" {
				return nil // only the stubbed target may meet the deadline
			}
			<-ctx.Done()
			if lateSuccess {
				return nil
			}
			return ctx.Err()
		}
		err := tr.WriteOutputs(res, dir)
		assertTargetDeadline(t, err, bound, ".windsurfrules")
	}
}

func TestTranspilerVerifyDeadlineNamesBoundAndTarget(t *testing.T) {
	const bound = deadlineCaseBound
	for _, lateSuccess := range []bool{false, true} {
		dir, source, res := compileSampleFixture(t)
		if err := NewTranspiler().WriteOutputs(res, dir); err != nil {
			t.Fatal(err)
		}
		// The other targets answer from the compiled result, so the comparison stays real while
		// no disk read spends the bound: Verify checks the context after every target.
		written := make(map[string][]byte, len(res.Files))
		for _, file := range res.Files {
			written[file.RelativePath] = []byte(file.Content)
		}
		tr := NewTranspiler()
		tr.Bound = bound
		tr.readTarget = func(ctx context.Context, root, rel string) ([]byte, error) {
			if rel != ".codex/rules.md" {
				return written[rel], nil
			}
			<-ctx.Done()
			if lateSuccess {
				return []byte("drifted\n"), nil
			}
			return nil, ctx.Err()
		}
		err := tr.Verify(source, dir)
		assertTargetDeadline(t, err, bound, ".codex/rules.md")
	}
}

func assertTargetDeadline(t *testing.T, err error, bound time.Duration, target string) {
	t.Helper()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want wrapped context.DeadlineExceeded, got %v", err)
	}
	for _, want := range []string{"target " + target, bound.String(), "bound"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q lacks %q", err.Error(), want)
		}
	}
	for _, avoid := range []string{"out of sync", "missing or unreadable"} {
		if strings.Contains(err.Error(), avoid) {
			t.Fatalf("deadline error misclassified as %q: %v", avoid, err)
		}
	}
}

func TestTranspilerVerifyMismatchDistinctFromDeadline(t *testing.T) {
	dir, source, res := compileSampleFixture(t)
	tr := NewTranspiler()
	if err := tr.WriteOutputs(res, dir); err != nil {
		t.Fatal(err)
	}
	writeCanonicalFixture(t, filepath.Join(dir, ".codex", "rules.md"), "tampered\n")
	err := tr.Verify(source, dir)
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want content mismatch, got %v", err)
	}
	if !strings.Contains(err.Error(), "target .codex/rules.md is out of sync") || strings.Contains(err.Error(), "bound") {
		t.Fatalf("mismatch error = %v; want out-of-sync without bound", err)
	}
}

func TestTranspilerCompileDeadlineNamesBoundAndSource(t *testing.T) {
	_, source, _ := compileSampleFixture(t)
	tr := NewTranspiler()
	tr.Bound = 80 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	_, err := tr.CompileContext(ctx, source)
	assertTargetDeadline(t, err, tr.Bound, source)
}

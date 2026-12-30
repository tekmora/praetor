package harvester

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/compiler"
)

// mustMkdirAll creates dir or fails the test.
func mustMkdirAll(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
}

// mustWriteFile writes body to path, creating the parent directory.
func mustWriteFile(t *testing.T, path, body string) {
	t.Helper()
	mustMkdirAll(t, filepath.Dir(path))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// mustAge back-dates a path so that it counts as stale.
func mustAge(t *testing.T, path string, age time.Duration) {
	t.Helper()
	stamp := time.Now().Add(-age)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatalf("chtimes %s: %v", path, err)
	}
}

// =========================================================================
// Positive 3D Tests
// =========================================================================

func TestScanLocalWorkstation_Positive(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	repoA := filepath.Join(tmpDir, "repo-a")
	mustMkdirAll(t, filepath.Join(repoA, ".git"))
	mustWriteFile(t, filepath.Join(repoA, "AGENTS.md"), "# Rules")

	repoB := filepath.Join(tmpDir, "repo-b")
	mustMkdirAll(t, filepath.Join(repoB, ".git"))

	staleWt := filepath.Join(tmpDir, "k8s-worktrees", "task-123")
	mustMkdirAll(t, staleWt)
	mustAge(t, staleWt, DefaultStaleWorktreeAge+time.Hour)

	freshWt := filepath.Join(tmpDir, "k8s-worktrees", "task-live")
	mustMkdirAll(t, freshWt)

	rep, err := ScanLocalWorkstation(ctx, tmpDir)
	if err != nil {
		t.Fatalf("ScanLocalWorkstation failed: %v", err)
	}

	if rep.DevReposCount != 2 {
		t.Fatalf("expected 2 dev repos, got: %d", rep.DevReposCount)
	}
	if len(rep.MissingRulesRepos) != 1 || rep.MissingRulesRepos[0] != "repo-b" {
		t.Fatalf("expected repo-b in missing rules, got: %v", rep.MissingRulesRepos)
	}
	if len(rep.StaleWorktrees) != 1 {
		t.Fatalf("expected only the back-dated worktree to be stale, got: %v", rep.StaleWorktrees)
	}
	if rep.StaleWorktrees[0] != filepath.Join("k8s-worktrees", "task-123") {
		t.Fatalf("unexpected stale worktree: %v", rep.StaleWorktrees)
	}
}

func TestScanLocalWorkstation_Boundary_FreshWorktreeIsNotStale(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	mustMkdirAll(t, filepath.Join(tmpDir, "praetor-worktrees", "just-created"))

	rep, err := ScanLocalWorkstation(ctx, tmpDir)
	if err != nil {
		t.Fatalf("ScanLocalWorkstation failed: %v", err)
	}
	if len(rep.StaleWorktrees) != 0 {
		t.Fatalf("a worktree created seconds ago must not be reported stale, got: %v", rep.StaleWorktrees)
	}
}

// ageWorktree back-dates every entry of a worktree fixture, deepest first, so that writing
// a child never refreshes an already aged parent.
func ageWorktree(t *testing.T, paths ...string) {
	t.Helper()
	for i := len(paths) - 1; i >= 0; i-- {
		mustAge(t, paths[i], DefaultStaleWorktreeAge+time.Hour)
	}
}

// TestScanWorktreeDir_NestedEditKeepsWorktreeFresh pins BUG-875: a worktree whose directory is
// old but whose nested file was just edited is live work, not stale, and a fully aged tree
// is stale.
func TestScanWorktreeDir_NestedEditKeepsWorktreeFresh(t *testing.T) {
	devDir := t.TempDir()
	container := filepath.Join(devDir, "praetor-worktrees")
	live := filepath.Join(container, "live")
	liveFile := filepath.Join(live, "src", "main.go")
	mustWriteFile(t, liveFile, "package main")
	ageWorktree(t, live, filepath.Join(live, "src"))
	idle := filepath.Join(container, "idle")
	idleFile := filepath.Join(idle, "src", "main.go")
	mustWriteFile(t, idleFile, "package main")
	ageWorktree(t, idle, filepath.Join(idle, "src"), idleFile)

	rep, err := ScanLocalWorkstation(context.Background(), devDir)
	if err != nil {
		t.Fatalf("ScanLocalWorkstation failed: %v", err)
	}
	want := filepath.Join("praetor-worktrees", "idle")
	if len(rep.StaleWorktrees) != 1 || rep.StaleWorktrees[0] != want {
		t.Fatalf("stale worktrees = %v, want only %s", rep.StaleWorktrees, want)
	}
	if !rep.RepositoryInventoryComplete {
		t.Fatalf("measurable worktrees must leave the inventory complete: %v", rep.RepositoryInventoryErrors)
	}
}

// TestScanWorktreeDir_UnmeasurableWorktreeIsRecorded pins the BUG-875 error half: a worktree
// whose contents cannot be read is an inventory error, never silently skipped or guessed.
func TestScanWorktreeDir_UnmeasurableWorktreeIsRecorded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are required to make a directory unreadable")
	}
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-000 directory, so the fixture cannot fail")
	}
	devDir := t.TempDir()
	locked := filepath.Join(devDir, "praetor-worktrees", "locked", "private")
	mustMkdirAll(t, locked)
	// Everything is aged, so no fresh entry can settle the answer before the locked directory.
	ageWorktree(t, filepath.Dir(locked), locked)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if chmodErr := os.Chmod(locked, 0o755); chmodErr != nil {
			t.Errorf("restore %s so the temp dir can be removed: %v", locked, chmodErr)
		}
	})

	rep, err := ScanLocalWorkstation(context.Background(), devDir)
	if err != nil {
		t.Fatalf("ScanLocalWorkstation failed: %v", err)
	}
	if len(rep.StaleWorktrees) != 0 || rep.RepositoryInventoryComplete {
		t.Fatalf("an unmeasurable worktree was classified: stale=%v complete=%v", rep.StaleWorktrees, rep.RepositoryInventoryComplete)
	}
	if !strings.Contains(strings.Join(rep.RepositoryInventoryErrors, "\n"), filepath.Join("praetor-worktrees", "locked")) {
		t.Fatalf("the unreadable worktree was not recorded: %v", rep.RepositoryInventoryErrors)
	}
}

func TestScanLocalWorkstation_NestedOrgLayout(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	repoC := filepath.Join(tmpDir, "acme", "kit")
	mustMkdirAll(t, filepath.Join(repoC, ".git"))
	mustWriteFile(t, filepath.Join(repoC, "AGENTS.md"), "# Rules")

	repoD := filepath.Join(tmpDir, "acme", "app")
	mustMkdirAll(t, filepath.Join(repoD, ".git"))

	rep, err := ScanLocalWorkstation(ctx, tmpDir)
	if err != nil {
		t.Fatalf("ScanLocalWorkstation failed: %v", err)
	}

	if rep.DevReposCount != 2 {
		t.Fatalf("expected 2 dev repos in nested layout, got: %d", rep.DevReposCount)
	}
	expectedMissing := filepath.Join("acme", "app")
	if len(rep.MissingRulesRepos) != 1 || rep.MissingRulesRepos[0] != expectedMissing {
		t.Fatalf("expected %s in missing rules, got: %v", expectedMissing, rep.MissingRulesRepos)
	}
}

func TestAuditSkills_Positive(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	mustWriteFile(t, filepath.Join(tmpDir, "skills", "skill-a", "SKILL.md"), "skill a")
	mustWriteFile(t, filepath.Join(tmpDir, "config", "skills", "skill-a", "SKILL.md"), "skill a")
	mustWriteFile(t, filepath.Join(tmpDir, "GEMINI.md.bak-12345"), "backup")

	rep, err := AuditSkills(ctx, tmpDir, "")
	if err != nil {
		t.Fatalf("AuditSkills failed: %v", err)
	}

	if rep.TotalSkills != 2 {
		t.Fatalf("expected 2 total skills, got: %d", rep.TotalSkills)
	}
	if rep.UniqueSkills != 1 {
		t.Fatalf("expected 1 unique skill, got: %d", rep.UniqueSkills)
	}
	if len(rep.Duplicates["skill-a"]) != 2 {
		t.Fatalf("expected duplicate for skill-a, got: %v", rep.Duplicates)
	}
	if len(rep.StaleBackups) != 1 {
		t.Fatalf("expected 1 stale backup, got: %v", rep.StaleBackups)
	}
}

// TestAuditSkills_GeminiBaseDirIsNotDoubleCounted covers the CLI default path, where
// baseDir is ~/.gemini itself: the "direct-*" roots are then the very same directories as
// the "gemini-*" roots and must be scanned once, not twice.
func TestAuditSkills_GeminiBaseDirIsNotDoubleCounted(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	geminiDir := filepath.Join(home, ".gemini")
	mustWriteFile(t, filepath.Join(geminiDir, "skills", "solo", "SKILL.md"), "solo")

	rep, err := AuditSkills(ctx, geminiDir, "")
	if err != nil {
		t.Fatalf("AuditSkills failed: %v", err)
	}
	if rep.TotalSkills != 1 {
		t.Fatalf("expected 1 skill manifest, got: %d (%v)", rep.TotalSkills, rep.Duplicates)
	}
	if len(rep.Duplicates) != 0 {
		t.Fatalf("a single skill must not be a duplicate of itself, got: %v", rep.Duplicates)
	}
}

// =========================================================================
// Negative 3D Tests
// =========================================================================

func TestScanLocalWorkstation_Negative_CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := ScanLocalWorkstation(ctx, t.TempDir())
	if err == nil {
		t.Fatal("expected error with cancelled context")
	}
}

func TestScanLocalWorkstation_Negative_InvalidDir(t *testing.T) {
	ctx := context.Background()
	_, err := ScanLocalWorkstation(ctx, filepath.Join(t.TempDir(), "nonexistent"))
	if err == nil {
		t.Fatal("expected error on nonexistent directory")
	}
}

func TestAuditSkills_Negative_CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := AuditSkills(ctx, t.TempDir(), "")
	if err == nil {
		t.Fatal("expected error with cancelled context")
	}
}

func TestAuditSkills_Boundary_AbsentBaseDir(t *testing.T) {
	ctx := context.Background()
	rep, err := AuditSkills(ctx, filepath.Join(t.TempDir(), "absent"), "")
	if err != nil {
		t.Fatalf("an absent base dir must yield an empty report, got: %v", err)
	}
	if rep.TotalSkills != 0 || rep.UniqueSkills != 0 || len(rep.Duplicates) != 0 {
		t.Fatalf("expected an empty report, got: %+v", rep)
	}
}

// =========================================================================
// Boundary 3D Tests
// =========================================================================

func TestScanLocalWorkstation_Boundary_EmptyDir(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	rep, err := ScanLocalWorkstation(ctx, tmpDir)
	if err != nil {
		t.Fatalf("ScanLocalWorkstation on empty dir failed: %v", err)
	}
	if rep.DevReposCount != 0 {
		t.Fatalf("expected 0 repos in empty dir, got: %d", rep.DevReposCount)
	}
	if len(rep.StaleWorktrees) != 0 {
		t.Fatalf("expected 0 stale worktrees, got: %d", len(rep.StaleWorktrees))
	}
}

func TestDeduplicateSkills_PositiveAndDryRun(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	geminiSkills := filepath.Join(tmpDir, ".gemini", "skills", "my-skill")
	configSkills := filepath.Join(tmpDir, ".gemini", "config", "skills", "my-skill")
	mustWriteFile(t, filepath.Join(geminiSkills, "SKILL.md"), "data")
	mustWriteFile(t, filepath.Join(configSkills, "SKILL.md"), "data")

	rep, err := AuditSkills(ctx, filepath.Join(tmpDir, ".gemini"), "")
	if err != nil {
		t.Fatal(err)
	}

	dRep, err := DeduplicateSkills(ctx, rep, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(dRep.PrunedSkills) != 1 {
		t.Fatalf("expected 1 pruned skill in dry-run, got: %d", len(dRep.PrunedSkills))
	}
	if _, err := os.Stat(geminiSkills); os.IsNotExist(err) {
		t.Fatal("dry-run should not delete files")
	}

	dRepLive, err := DeduplicateSkills(ctx, rep, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(dRepLive.PrunedSkills) != 1 {
		t.Fatalf("expected 1 pruned skill in live, got: %d", len(dRepLive.PrunedSkills))
	}
	if _, err := os.Stat(geminiSkills); !os.IsNotExist(err) {
		t.Fatal("live deduplication should remove redundant skill folder")
	}
	if _, err := os.Stat(configSkills); os.IsNotExist(err) {
		t.Fatal("canonical config skill folder must be preserved")
	}
}

// TestDeduplicateSkills_Negative_NeverTouchesOtherAgentRoots pins the blast-radius fix:
// only ~/.gemini/skills is a prune candidate. A same-named skill belonging to Claude,
// Codex, Copilot, the universal root or a repository working tree must survive.
func TestDeduplicateSkills_Negative_NeverTouchesOtherAgentRoots(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	repoSkills := filepath.Join(t.TempDir(), "checkout", ".agents", "skills")

	roots := map[string]string{
		"claude":       filepath.Join(home, ".claude", "skills", "commit"),
		"codex":        filepath.Join(home, ".codex", "skills", "commit"),
		"copilot":      filepath.Join(home, ".copilot", "skills", "commit"),
		"universal":    filepath.Join(home, ".agents", "skills", "commit"),
		"repo":         filepath.Join(repoSkills, "commit"),
		"geminiConfig": filepath.Join(home, ".gemini", "config", "skills", "commit"),
	}
	for _, dir := range roots {
		mustWriteFile(t, filepath.Join(dir, "SKILL.md"), "commit skill")
	}

	rep, err := AuditSkills(ctx, filepath.Join(home, ".gemini"), repoSkills)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Duplicates["commit"]) != len(roots) {
		t.Fatalf("expected %d copies of commit, got: %v", len(roots), rep.Duplicates["commit"])
	}

	dRep, err := DeduplicateSkills(ctx, rep, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(dRep.PrunedSkills) != 0 {
		t.Fatalf("no gemini-root copy exists, nothing may be pruned, got: %v", dRep.PrunedSkills)
	}
	for label, dir := range roots {
		if _, err := os.Stat(dir); err != nil {
			t.Fatalf("%s skill directory was destroyed: %v", label, err)
		}
	}
}

func TestDeduplicateSkills_Negative_CancelledContextAndNilReport(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DeduplicateSkills(ctx, &SkillAuditReport{}, true); err == nil {
		t.Fatal("expected an error on a cancelled context")
	}
	if _, err := DeduplicateSkills(context.Background(), nil, true); err == nil {
		t.Fatal("expected an error for a nil audit report")
	}
}

func TestDeduplicateSkills_Boundary_NoDuplicates(t *testing.T) {
	dRep, err := DeduplicateSkills(context.Background(), &SkillAuditReport{
		Duplicates: map[string][]SkillLocation{},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if dRep.ReclaimedEntries != 0 || len(dRep.PrunedSkills) != 0 {
		t.Fatalf("expected nothing pruned, got: %+v", dRep)
	}
}

func TestPurgeBackups_Positive(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	backupFile := filepath.Join(tmpDir, "GEMINI.md.bak-999")
	mustWriteFile(t, backupFile, "backup")

	purged, err := PurgeBackups(ctx, tmpDir, []string{"GEMINI.md.bak-999"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(purged) != 1 {
		t.Fatalf("expected 1 purged file in dry-run, got: %d", len(purged))
	}
	if _, err := os.Stat(backupFile); os.IsNotExist(err) {
		t.Fatal("dry-run should not delete backup file")
	}

	_, err = PurgeBackups(ctx, tmpDir, []string{"GEMINI.md.bak-999"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(backupFile); !os.IsNotExist(err) {
		t.Fatal("live purge should delete backup file")
	}
}

func TestPurgeBackups_Negative_CancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := PurgeBackups(ctx, t.TempDir(), []string{"GEMINI.md.bak-1"}, true); err == nil {
		t.Fatal("expected an error on a cancelled context")
	}
}

func TestPurgeBackups_Boundary_EmptyInput(t *testing.T) {
	purged, err := PurgeBackups(context.Background(), t.TempDir(), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(purged) != 0 {
		t.Fatalf("expected nothing purged, got: %v", purged)
	}
}

func TestOnboardRepository_Positive(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	repoPath := filepath.Join(tmpDir, "sample-repo")
	mustMkdirAll(t, repoPath)
	mustWriteFile(t, filepath.Join(repoPath, "go.mod"), "module sample\n")

	plan, err := OnboardRepository(ctx, repoPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Archetype != "framework" {
		t.Fatalf("expected framework archetype, got: %s", plan.Archetype)
	}
	if _, err := os.Stat(filepath.Join(repoPath, ".standards.yaml")); !os.IsNotExist(err) {
		t.Fatal("dry-run should not create .standards.yaml")
	}

	planLive, err := OnboardRepository(ctx, repoPath, false)
	if !errors.Is(err, ErrOnboardingIncomplete) {
		t.Fatalf("expected incomplete lock diagnostic, got %v", err)
	}
	if len(planLive.Actions) == 0 {
		t.Fatal("expected actions in live onboarding plan")
	}
	for _, name := range []string{".standards.yaml", ".standards-baseline.json", "AGENTS.md", "CLAUDE.md"} {
		if _, err := os.Stat(filepath.Join(repoPath, name)); err != nil {
			t.Fatalf("live onboarding should create %s: %v", name, err)
		}
	}

	if _, err := os.Lstat(filepath.Join(repoPath, ".standards.lock")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("onboarding must not fabricate dependency pins: %v", err)
	}

	manifest, err := os.ReadFile(filepath.Join(repoPath, ".standards.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(manifest), "visibility: public") {
		t.Fatalf("onboarding must not declare an unknown repository public:\n%s", manifest)
	}
	if strings.Contains(string(manifest), "owner: cordanaLLM") {
		t.Fatalf("onboarding must not invent an owner:\n%s", manifest)
	}

	agents, err := os.ReadFile(filepath.Join(repoPath, "AGENTS.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(agents), "make verify-all") {
		t.Fatalf("scaffolded AGENTS.md must not reference a make target onboarding never writes:\n%s", agents)
	}
	// The scaffold tells its reader to run compile-context --verify, so it must pass it.
	if changed, err := compiler.SyncRegisterBlock(ctx, repoPath, filepath.Join(repoPath, "AGENTS.md"), false); err != nil || changed {
		t.Fatalf("onboarded AGENTS.md must carry an in-sync text register block: changed=%v err=%v", changed, err)
	}
	if err := compiler.NewTranspiler().VerifyContext(ctx, filepath.Join(repoPath, "AGENTS.md"), repoPath); err != nil {
		t.Fatalf("onboarded vendor files must match the spliced source: %v", err)
	}
}

func TestOnboardRepository_Negative_NotADirectory(t *testing.T) {
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "notes.txt")
	mustWriteFile(t, file, "just a file")

	_, err := OnboardRepository(ctx, file, true)
	if err == nil {
		t.Fatal("expected an error when the repo path is a file")
	}
	if !errors.Is(err, ErrNotADirectory) {
		t.Fatalf("expected ErrNotADirectory, got: %v", err)
	}
	if strings.Contains(err.Error(), "%!w") {
		t.Fatalf("error message must not render a nil wrapped error: %v", err)
	}
}

func TestOnboardRepository_Negative_MissingPath(t *testing.T) {
	_, err := OnboardRepository(context.Background(), filepath.Join(t.TempDir(), "absent"), true)
	if err == nil {
		t.Fatal("expected an error for an absent repository path")
	}
}

func TestOnboardRepository_Boundary_EmptyRepo(t *testing.T) {
	repoPath := t.TempDir()
	plan, err := OnboardRepository(context.Background(), repoPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Archetype != "template-seed" {
		t.Fatalf("expected template-seed for an empty repository, got: %s", plan.Archetype)
	}
}

func TestDetectArchetype_Positive(t *testing.T) {
	gpuArch := DetectArchetype("C", "A high-performance Vulkan GPU pre-encode filter engine")
	if gpuArch != "native-gpu-systems" {
		t.Fatalf("expected native-gpu-systems, got: %s", gpuArch)
	}

	k8sArch := DetectArchetype("Python", "Kubernetes cluster GitOps deployment with ArgoCD")
	if k8sArch != "gitops-infra" {
		t.Fatalf("expected gitops-infra, got: %s", k8sArch)
	}

	fwArch := DetectArchetype("Go", "Composable Go framework with opt-in fx modules")
	if fwArch != "framework" {
		t.Fatalf("expected framework, got: %s", fwArch)
	}
}

func TestDetectArchetype_Boundary_EmptyInputs(t *testing.T) {
	arch := DetectArchetype("", "")
	if arch != "template-seed" {
		t.Fatalf("expected template-seed for empty inputs, got: %s", arch)
	}

	arch2 := DetectArchetype("UnknownLang", "Just an ordinary project")
	if arch2 != "template-seed" {
		t.Fatalf("expected template-seed for unknown inputs, got: %s", arch2)
	}
}

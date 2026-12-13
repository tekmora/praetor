// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package compiler

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// trackedAgentFixture builds a temporary Git work tree with AGENTS.md, .gitignore, tracked files
// staged into the index (git add -f so later ignore rules do not block staging), and untracked
// files written onto disk after staging.
func trackedAgentFixture(t *testing.T, gitignore string, tracked, untracked map[string]string) string {
	t.Helper()
	root := t.TempDir()
	testsupport.InitGitRepoWithOrigin(t, root, "")
	writeOutputFixture(t, filepath.Join(root, "AGENTS.md"), lintTerseAgents)
	if gitignore != "" {
		writeOutputFixture(t, filepath.Join(root, ".gitignore"), gitignore)
	}
	testsupport.RunFixtureGit(t, root, []string{"add", "--", "AGENTS.md"})
	for rel, content := range tracked {
		writeOutputFixture(t, filepath.Join(root, filepath.FromSlash(rel)), content)
		testsupport.RunFixtureGit(t, root, []string{"add", "-f", "--", rel})
	}
	for rel, content := range untracked {
		writeOutputFixture(t, filepath.Join(root, filepath.FromSlash(rel)), content)
	}
	return root
}

// TestLintCanonicalSkillFiles_Positive_TrackedPassIgnoresGitignoredUntracked verifies that a
// Git work tree with one clean tracked skill and an untracked, gitignored prose skill passes the
// skill caveman lint and counts only the tracked skill.
func TestLintCanonicalSkillFiles_Positive_TrackedPassIgnoresGitignoredUntracked(t *testing.T) {
	goodRel := CanonicalSkillRel("tracked-clean")
	badRel := CanonicalSkillRel("leftover-bad")
	root := trackedAgentFixture(t, ".agents/skills/*\n",
		map[string]string{goodRel: lintTerseAgents},
		map[string]string{badRel: lintProseAgents},
	)
	testsupport.RunFixtureGit(t, root, []string{"check-ignore", "-q", "--", badRel})

	count, err := LintCanonicalSkillFiles(t.Context(), root)
	if err != nil || count != 1 {
		t.Fatalf("LintCanonicalSkillFiles = %d, %v; want 1, nil", count, err)
	}
	line, err := AuditAgentSources(t.Context(), root, filepath.Join(root, "AGENTS.md"))
	if err != nil || !strings.Contains(line, "[PASS] 0 nested AGENTS.md, 0 personas and 1 skills passed the caveman lint") {
		t.Fatalf("AuditAgentSources = %q, %v", line, err)
	}
}

// TestLintCanonicalSkillFiles_Negative_TrackedBadSkillFails verifies that tracking the prose
// skill fails LintCanonicalSkillFiles and AuditAgentSources naming that file.
func TestLintCanonicalSkillFiles_Negative_TrackedBadSkillFails(t *testing.T) {
	goodRel := CanonicalSkillRel("tracked-clean")
	badRel := CanonicalSkillRel("leftover-bad")
	root := trackedAgentFixture(t, ".agents/skills/*\n",
		map[string]string{goodRel: lintTerseAgents, badRel: lintProseAgents},
		nil,
	)
	wantLabel := filepath.Join(CanonicalSkillsRel, "leftover-bad", SkillEntryName)

	_, err := LintCanonicalSkillFiles(t.Context(), root)
	if !errors.Is(err, ErrAgentTextProse) || !strings.Contains(err.Error(), wantLabel) {
		t.Fatalf("LintCanonicalSkillFiles = %v; want ErrAgentTextProse naming %s", err, wantLabel)
	}
	_, auditErr := AuditAgentSources(t.Context(), root, filepath.Join(root, "AGENTS.md"))
	if !errors.Is(auditErr, ErrAgentTextProse) || !strings.Contains(auditErr.Error(), wantLabel) {
		t.Fatalf("AuditAgentSources = %v; want ErrAgentTextProse naming %s", auditErr, wantLabel)
	}
}

// TestLintCanonicalPersonas_Positive_TrackedPassIgnoresGitignoredUntracked verifies that a Git
// work tree with one clean tracked persona and an untracked, gitignored prose persona passes the
// persona caveman lint and counts only the tracked persona.
func TestLintCanonicalPersonas_Positive_TrackedPassIgnoresGitignoredUntracked(t *testing.T) {
	goodRel := CanonicalAgentsRel + "/tracked-clean.md"
	badRel := CanonicalAgentsRel + "/leftover-bad.md"
	root := trackedAgentFixture(t, ".agents/agents/*\n",
		map[string]string{goodRel: lintTerseAgents},
		map[string]string{badRel: lintProseAgents},
	)
	testsupport.RunFixtureGit(t, root, []string{"check-ignore", "-q", "--", badRel})

	count, err := LintCanonicalPersonas(t.Context(), root)
	if err != nil || count != 1 {
		t.Fatalf("LintCanonicalPersonas = %d, %v; want 1, nil", count, err)
	}
	line, err := AuditAgentSources(t.Context(), root, filepath.Join(root, "AGENTS.md"))
	if err != nil || !strings.Contains(line, "[PASS] 0 nested AGENTS.md, 1 personas and 0 skills passed the caveman lint") {
		t.Fatalf("AuditAgentSources = %q, %v", line, err)
	}
}

// TestLintCanonicalPersonas_Negative_TrackedBadPersonaFails verifies that tracking the prose
// persona fails LintCanonicalPersonas and AuditAgentSources naming that file.
func TestLintCanonicalPersonas_Negative_TrackedBadPersonaFails(t *testing.T) {
	goodRel := CanonicalAgentsRel + "/tracked-clean.md"
	badRel := CanonicalAgentsRel + "/leftover-bad.md"
	root := trackedAgentFixture(t, ".agents/agents/*\n",
		map[string]string{goodRel: lintTerseAgents, badRel: lintProseAgents},
		nil,
	)
	wantLabel := filepath.Join(CanonicalAgentsRel, "leftover-bad.md")

	_, err := LintCanonicalPersonas(t.Context(), root)
	if !errors.Is(err, ErrAgentTextProse) || !strings.Contains(err.Error(), wantLabel) {
		t.Fatalf("LintCanonicalPersonas = %v; want ErrAgentTextProse naming %s", err, wantLabel)
	}
	_, auditErr := AuditAgentSources(t.Context(), root, filepath.Join(root, "AGENTS.md"))
	if !errors.Is(auditErr, ErrAgentTextProse) || !strings.Contains(auditErr.Error(), wantLabel) {
		t.Fatalf("AuditAgentSources = %v; want ErrAgentTextProse naming %s", auditErr, wantLabel)
	}
}

// TestLintAgentSources_Boundary_NonGitAndUnstagedDeletion verifies that a directory outside Git
// keeps directory-walk linting, while a tracked persona or skill deleted from the working tree
// without staging holds no text and is not counted.
func TestLintAgentSources_Boundary_NonGitAndUnstagedDeletion(t *testing.T) {
	outside := t.TempDir()
	writeOutputFixture(t, filepath.Join(outside, filepath.FromSlash(CanonicalAgentsRel), "clean.md"), lintTerseAgents)
	writeOutputFixture(t, filepath.Join(outside, filepath.FromSlash(CanonicalSkillRel("prose"))), lintProseAgents)
	if n, err := LintCanonicalPersonas(t.Context(), outside); err != nil || n != 1 {
		t.Fatalf("outside Git personas = %d, %v; want 1, nil", n, err)
	}
	wantSkill := filepath.Join(CanonicalSkillsRel, "prose", SkillEntryName)
	if _, err := LintCanonicalSkillFiles(t.Context(), outside); !errors.Is(err, ErrAgentTextProse) || !strings.Contains(err.Error(), wantSkill) {
		t.Fatalf("outside Git skills = %v; want ErrAgentTextProse naming %s", err, wantSkill)
	}

	deleted := trackedAgentFixture(t, "", map[string]string{
		CanonicalAgentsRel + "/gone.md": lintProseAgents,
		CanonicalSkillRel("gone"):       lintProseAgents,
	}, nil)
	if err := os.RemoveAll(filepath.Join(deleted, ".agents")); err != nil {
		t.Fatal(err)
	}
	if n, err := LintCanonicalPersonas(t.Context(), deleted); err != nil || n != 0 {
		t.Fatalf("unstaged deleted persona = %d, %v; want 0, nil", n, err)
	}
	if n, err := LintCanonicalSkillFiles(t.Context(), deleted); err != nil || n != 0 {
		t.Fatalf("unstaged deleted skill = %d, %v; want 0, nil", n, err)
	}
}

// walkPersonasMutant is the directory-walk lister mutant for LintCanonicalPersonas: it lists
// every persona file on disk through listCanonicalAgents instead of querying the Git index.
func walkPersonasMutant(ctx context.Context, rootDir string) ([]string, bool, error) {
	names, err := listCanonicalAgents(ctx, rootDir)
	return names, false, err
}

// walkSkillsMutant is the directory-walk lister mutant for LintCanonicalSkillFiles: it lists
// every skill directory on disk through listCanonicalSkills instead of querying the Git index.
func walkSkillsMutant(ctx context.Context, rootDir string) ([]string, bool, error) {
	names, err := listCanonicalSkills(ctx, rootDir)
	return names, false, err
}

// TestLintAgentSources_DirectoryWalkMutant replays the directory-walk mutant (walkPersonasMutant,
// walkSkillsMutant) on a Git work tree with clean tracked sources and untracked, gitignored prose
// leftovers: the fixed tracked lints pass with count 1, whereas the mutant fails naming each
// untracked file.
func TestLintAgentSources_DirectoryWalkMutant(t *testing.T) {
	root := trackedAgentFixture(t, ".agents/agents/*\n.agents/skills/*\n",
		map[string]string{
			CanonicalAgentsRel + "/tracked-clean.md": lintTerseAgents,
			CanonicalSkillRel("tracked-clean"):       lintTerseAgents,
		},
		map[string]string{
			CanonicalAgentsRel + "/leftover-bad.md": lintProseAgents,
			CanonicalSkillRel("leftover-bad"):       lintProseAgents,
		},
	)
	if n, err := LintCanonicalPersonas(t.Context(), root); err != nil || n != 1 {
		t.Fatalf("fixed personas = %d, %v; want 1, nil", n, err)
	}
	if n, err := LintCanonicalSkillFiles(t.Context(), root); err != nil || n != 1 {
		t.Fatalf("fixed skills = %d, %v; want 1, nil", n, err)
	}

	wantPersona := filepath.Join(CanonicalAgentsRel, "leftover-bad.md")
	if _, err := lintCanonicalPersonas(t.Context(), root, walkPersonasMutant); !errors.Is(err, ErrAgentTextProse) ||
		!strings.Contains(err.Error(), wantPersona) {
		t.Fatalf("walkPersonasMutant = %v; want ErrAgentTextProse naming %s", err, wantPersona)
	}
	wantSkill := filepath.Join(CanonicalSkillsRel, "leftover-bad", SkillEntryName)
	if _, err := lintCanonicalSkillFiles(t.Context(), root, walkSkillsMutant); !errors.Is(err, ErrAgentTextProse) ||
		!strings.Contains(err.Error(), wantSkill) {
		t.Fatalf("walkSkillsMutant = %v; want ErrAgentTextProse naming %s", err, wantSkill)
	}
}

// TestTrackedAgentNames_Boundary verifies case-exact filtering, subdirectory exclusion, sorting,
// and count caps for trackedPersonaNames and trackedSkillNames.
func TestTrackedAgentNames_Boundary(t *testing.T) {
	personaOut := strings.Join([]string{
		".agents/agents/z.md",
		".agents/agents/a.md",
		".agents/agents/sub/nested.md",
		".agents/agents/notes.txt",
		".AGENTS/agents/fold.MD",
	}, "\x00") + "\x00"
	gotPersonas, err := trackedPersonaNames([]byte(personaOut), 2)
	if err != nil || !reflect.DeepEqual(gotPersonas, []string{"a.md", "z.md"}) {
		t.Fatalf("trackedPersonaNames = %q, %v; want [a.md z.md]", gotPersonas, err)
	}
	if _, err := trackedPersonaNames([]byte(personaOut), 1); err == nil || !strings.Contains(err.Error(), "holds more than 1 files") {
		t.Fatalf("trackedPersonaNames cap = %v; want cap error", err)
	}

	skillOut := strings.Join([]string{
		".agents/skills/zeta/SKILL.md",
		".agents/skills/alpha/SKILL.md",
		".agents/skills/alpha/sub/SKILL.md",
		".agents/skills/alpha/skill.md",
		".agents/skills/SKILL.md",
	}, "\x00") + "\x00"
	gotSkills, err := trackedSkillNames([]byte(skillOut), 2)
	if err != nil || !reflect.DeepEqual(gotSkills, []string{"alpha", "zeta"}) {
		t.Fatalf("trackedSkillNames = %q, %v; want [alpha zeta]", gotSkills, err)
	}
	if _, err := trackedSkillNames([]byte(skillOut), 1); err == nil || !strings.Contains(err.Error(), "holds more than 1 skills") {
		t.Fatalf("trackedSkillNames cap = %v; want cap error", err)
	}
}

// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
//
// SPDX-License-Identifier: EUPL-1.2

package compiler

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode"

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

// stagedRecord formats a stage-0 H-tagged git ls-files record for unit parser tests.
func stagedRecord(mode, rel string) string {
	return "H " + mode + " " + strings.Repeat("a", 40) + " 0\t" + rel
}

// assertAgentNames verifies got, err equals want, nil.
func assertAgentNames(t *testing.T, label string, got []string, err error, want []string) {
	t.Helper()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %q, %v; want %q, nil", label, got, err, want)
	}
}

// assertAgentErrContains verifies err is non-nil, matches target when non-nil, and contains want.
func assertAgentErrContains(t *testing.T, label string, err, target error, want string) {
	t.Helper()
	if err == nil || (target != nil && !errors.Is(err, target)) || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s = %v; want target=%v substr=%q", label, err, target, want)
	}
}

// TestTrackedAgentNames_Boundary verifies case-exact filtering, subdirectory exclusion, sorting,
// skip-worktree/executable/untracked acceptance, and count caps for trackedPersonaNames and
// trackedSkillNames.
func TestTrackedAgentNames_Boundary(t *testing.T) {
	dir := t.TempDir()
	gotEmpty, emptyErr := trackedPersonaNames(t.Context(), dir, nil, 2)
	assertAgentNames(t, "empty persona listing", gotEmpty, emptyErr, nil)
	personaOut := strings.Join([]string{
		stagedRecord("100644", ".agents/agents/z.md"),
		"S 100755 " + strings.Repeat("b", 40) + " 0\t.agents/agents/a.md",
		"? .agents/agents/a.md",
		stagedRecord("100644", ".agents/agents/sub/nested.md"),
		stagedRecord("100644", ".agents/agents/notes.txt"),
		stagedRecord("100644", ".AGENTS/agents/fold.MD"),
	}, "\x00") + "\x00"
	gotPersonas, err := trackedPersonaNames(t.Context(), dir, []byte(personaOut), 2)
	assertAgentNames(t, "trackedPersonaNames", gotPersonas, err, []string{"a.md", "z.md"})
	_, capErr := trackedPersonaNames(t.Context(), dir, []byte(personaOut), 1)
	assertAgentErrContains(t, "trackedPersonaNames cap", capErr, nil, "holds more than 1 files")

	skillOut := strings.Join([]string{
		stagedRecord("100644", ".agents/skills/zeta/SKILL.md"),
		"? .agents/skills/alpha/SKILL.md",
		stagedRecord("100644", ".agents/skills/alpha/sub/SKILL.md"),
		stagedRecord("100644", ".agents/skills/alpha/skill.md"),
		stagedRecord("100644", ".agents/skills/SKILL.md"),
	}, "\x00") + "\x00"
	gotSkills, err := trackedSkillNames(t.Context(), dir, []byte(skillOut), 2)
	assertAgentNames(t, "trackedSkillNames", gotSkills, err, []string{"alpha", "zeta"})
	_, skillCapErr := trackedSkillNames(t.Context(), dir, []byte(skillOut), 1)
	assertAgentErrContains(t, "trackedSkillNames cap", skillCapErr, nil, "holds more than 1 skills")
}

// TestTrackedAgentNames_Negative_FailsClosedOnMalformedIndex verifies that every malformed,
// unmerged, unsupported-mode, truncated, or over-bound ls-files record fails closed.
func TestTrackedAgentNames_Negative_FailsClosedOnMalformedIndex(t *testing.T) {
	oid := strings.Repeat("a", 40)
	cases := map[string]struct {
		raw  string
		want string
	}{
		"truncated framing": {stagedRecord("100644", ".agents/agents/a.md"), "truncated NUL framing"},
		"empty entry":       {stagedRecord("100644", ".agents/agents/a.md") + "\x00\x00", "empty entry"},
		"empty untracked":   {"? \x00", "empty untracked path"},
		"unknown tag":       {"X 100644 " + oid + " 0\t.agents/agents/a.md\x00", "malformed git ls-files entry"},
		"short record":      {"H\x00", "malformed git ls-files entry"},
		"missing tab":       {"H 100644 " + oid + " 0 .agents/agents/a.md\x00", "malformed git index entry"},
		"wrong field count": {"H 100644 " + oid + "\t.agents/agents/a.md\x00", "malformed git index entry"},
		"invalid oid":       {"H 100644 not-an-oid 0\t.agents/agents/a.md\x00", "malformed git index entry"},
		"empty staged path": {"H 100644 " + oid + " 0\t\x00", "malformed git index entry"},
		"conflict tag M":    {"M 100644 " + oid + " 1\t.agents/agents/a.md\x00", "unmerged git index entry"},
		"conflict stage 2":  {"H 100644 " + oid + " 2\t.agents/agents/a.md\x00", "unmerged git index entry"},
		"conflict stage 3":  {"H 100644 " + oid + " 3\t.agents/agents/a.md\x00", "unmerged git index entry"},
		"unsupported mode":  {"H 040000 " + oid + " 0\t.agents/agents/a.md\x00", "unsupported git index mode"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if _, err := trackedPersonaNames(t.Context(), dir, []byte(tc.raw), 10); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("trackedPersonaNames(%s) = %v; want %q", name, err, tc.want)
			}
			if _, err := trackedSkillNames(t.Context(), dir, []byte(tc.raw), 10); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("trackedSkillNames(%s) = %v; want %q", name, err, tc.want)
			}
		})
	}
}

// TestTrackedAgentNames_Boundary_RecordBoundControlCharsAndCancel verifies the listing record
// cap, terminal control-character quoting in error paths, and context cancellation.
func TestTrackedAgentNames_Boundary_RecordBoundControlCharsAndCancel(t *testing.T) {
	dir := t.TempDir()
	over := strings.Repeat("? .agents/other\x00", maxAgentListingRecords+1)
	if _, err := parseAgentListing([]byte(over)); err == nil || !strings.Contains(err.Error(), "more than the bound") {
		t.Fatalf("over-bound listing = %v; want bound error", err)
	}
	ctrl := stagedRecord("120000", ".agents/skills/evil\x1b[31m") + "\x00"
	_, err := trackedSkillNames(t.Context(), dir, []byte(ctrl), 10)
	if !errors.Is(err, errSkillDirSymlink) || strings.Contains(err.Error(), "\x1b") || !strings.Contains(err.Error(), `\x1b`) {
		t.Fatalf("control-char path not escaped: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	valid := stagedRecord("100644", ".agents/agents/a.md") + "\x00"
	if _, err := trackedPersonaNames(ctx, dir, []byte(valid), 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context = %v; want context.Canceled", err)
	}
}

// untrackedAgentLink creates an unstaged relative symlink at linkRel pointing to targetRel inside root.
func untrackedAgentLink(t *testing.T, root, linkRel, targetRel string) {
	t.Helper()
	linkPath := filepath.Join(root, filepath.FromSlash(linkRel))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o700); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, filepath.FromSlash(targetRel), linkPath)
}

// stageAgentLink creates a relative symlink at linkRel pointing to targetRel inside root and
// stages linkRel into the Git index.
func stageAgentLink(t *testing.T, root, linkRel, targetRel string) {
	t.Helper()
	untrackedAgentLink(t, root, linkRel, targetRel)
	testsupport.RunFixtureGit(t, root, []string{"add", "--", linkRel})
}

// assertNoControlChars verifies err is non-nil and contains no raw control character.
func assertNoControlChars(t *testing.T, label string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s = nil; want error", label)
	}
	if strings.ContainsFunc(err.Error(), unicode.IsControl) {
		t.Fatalf("%s holds raw control byte: %q", label, err.Error())
	}
}

// TestLintAgentSources_Negative_RefusesTrackedSymlinks verifies that tracked symlinks at or
// below .agents/skills and .agents/agents fail closed with the canonical refusal messages.
func TestLintAgentSources_Negative_RefusesTrackedSymlinks(t *testing.T) {
	t.Run("tracked symlinked skill directory", func(t *testing.T) {
		root := trackedAgentFixture(t, "", map[string]string{"real-skill/SKILL.md": lintProseAgents}, nil)
		stageAgentLink(t, root, CanonicalSkillsRel+"/linked", "../../real-skill")
		want := CanonicalSkillsRel + "/linked: " + errSkillDirSymlink.Error()
		_, err := LintCanonicalSkillFiles(t.Context(), root)
		assertAgentErrContains(t, "LintCanonicalSkillFiles", err, errSkillDirSymlink, want)
		_, auditErr := AuditAgentSources(t.Context(), root, filepath.Join(root, "AGENTS.md"))
		assertAgentErrContains(t, "AuditAgentSources", auditErr, errSkillDirSymlink, want)
	})
	t.Run("tracked .agents/skills symlink", func(t *testing.T) {
		root := trackedAgentFixture(t, "", map[string]string{"real-skills/bad/SKILL.md": lintProseAgents}, nil)
		stageAgentLink(t, root, CanonicalSkillsRel, "../real-skills")
		want := "read .agents/skills: path component must be a directory, never a symlink"
		_, err := LintCanonicalSkillFiles(t.Context(), root)
		assertAgentErrContains(t, "LintCanonicalSkillFiles", err, errPathComponentNotDir, want)
		_, auditErr := AuditAgentSources(t.Context(), root, filepath.Join(root, "AGENTS.md"))
		assertAgentErrContains(t, "AuditAgentSources", auditErr, errPathComponentNotDir, want)
	})
	t.Run("tracked persona symlink", func(t *testing.T) {
		root := trackedAgentFixture(t, "", map[string]string{"real.md": lintTerseAgents}, nil)
		stageAgentLink(t, root, CanonicalAgentsRel+"/linked.md", "../../real.md")
		want := CanonicalAgentsRel + "/linked.md: " + errPersonaNotRegular.Error()
		_, err := LintCanonicalPersonas(t.Context(), root)
		assertAgentErrContains(t, "LintCanonicalPersonas", err, errPersonaNotRegular, want)
		_, auditErr := AuditAgentSources(t.Context(), root, filepath.Join(root, "AGENTS.md"))
		assertAgentErrContains(t, "AuditAgentSources", auditErr, errPersonaNotRegular, want)
	})
}

// TestLintAgentSources_Negative_RefusesTrackedContainerAndSkillEntrySymlinks covers a tracked
// .agents symlink, tracked .agents/agents symlink, and tracked symlinked SKILL.md entry.
func TestLintAgentSources_Negative_RefusesTrackedContainerAndSkillEntrySymlinks(t *testing.T) {
	t.Run("tracked .agents symlink", func(t *testing.T) {
		root := trackedAgentFixture(t, "", map[string]string{"real/skills/bad/SKILL.md": lintProseAgents}, nil)
		stageAgentLink(t, root, ".agents", "real")
		_, pErr := LintCanonicalPersonas(t.Context(), root)
		assertAgentErrContains(t, "LintCanonicalPersonas", pErr, errPathComponentNotDir, "read .agents/agents: path component must be a directory")
		_, sErr := LintCanonicalSkillFiles(t.Context(), root)
		assertAgentErrContains(t, "LintCanonicalSkillFiles", sErr, errPathComponentNotDir, "read .agents/skills: path component must be a directory")
	})
	t.Run("tracked .agents/agents symlink", func(t *testing.T) {
		root := trackedAgentFixture(t, "", map[string]string{"real-agents/bad.md": lintProseAgents}, nil)
		stageAgentLink(t, root, CanonicalAgentsRel, "../real-agents")
		_, pErr := LintCanonicalPersonas(t.Context(), root)
		assertAgentErrContains(t, "LintCanonicalPersonas", pErr, errPathComponentNotDir, "read .agents/agents: path component must be a directory")
	})
	t.Run("tracked symlinked SKILL.md", func(t *testing.T) {
		root := trackedAgentFixture(t, "", map[string]string{"real.md": lintTerseAgents}, nil)
		stageAgentLink(t, root, CanonicalSkillRel("linked-entry"), "../../../real.md")
		_, sErr := LintCanonicalSkillFiles(t.Context(), root)
		assertAgentErrContains(t, "LintCanonicalSkillFiles path", sErr, nil, CanonicalSkillRel("linked-entry"))
		assertAgentErrContains(t, "LintCanonicalSkillFiles msg", sErr, nil, "source must be regular")
	})
}

// TestLintAgentSources_Negative_RefusesGitlinks verifies that gitlink (mode 160000) and nested
// repository entries under .agents/skills and .agents/agents fail closed naming the path.
func TestLintAgentSources_Negative_RefusesGitlinks(t *testing.T) {
	root := trackedAgentFixture(t, "", nil, nil)
	sub := filepath.Join(root, filepath.FromSlash(CanonicalSkillsRel), "submod")
	writeOutputFixture(t, filepath.Join(sub, SkillEntryName), lintProseAgents)
	testsupport.InitGitRepoWithOrigin(t, sub, "")
	testsupport.RunFixtureGit(t, sub, []string{"add", "--all"}, []string{"commit", "--quiet", "-m", "submod"})
	testsupport.RunFixtureGit(t, root, []string{"add", "--", CanonicalSkillsRel + "/submod"})
	if staged := testsupport.RunFixtureGit(t, root, []string{"ls-files", "--stage", "--", CanonicalSkillsRel + "/submod"}); !strings.HasPrefix(staged, "160000 ") {
		t.Fatalf("expected 160000 gitlink, got %q", staged)
	}
	wantSkill := CanonicalSkillsRel + "/submod"
	_, skillErr := LintCanonicalSkillFiles(t.Context(), root)
	assertAgentErrContains(t, "LintCanonicalSkillFiles", skillErr, errAgentGitlink, wantSkill)
	_, auditErr := AuditAgentSources(t.Context(), root, filepath.Join(root, "AGENTS.md"))
	assertAgentErrContains(t, "AuditAgentSources skill", auditErr, errAgentGitlink, wantSkill)

	personaRoot := trackedAgentFixture(t, "", nil, nil)
	oid := strings.Repeat("1", 40)
	testsupport.RunFixtureGit(t, personaRoot, []string{"update-index", "--add", "--cacheinfo", "160000," + oid + "," + CanonicalAgentsRel + "/submod"})
	wantPersona := CanonicalAgentsRel + "/submod"
	_, personaErr := LintCanonicalPersonas(t.Context(), personaRoot)
	assertAgentErrContains(t, "LintCanonicalPersonas", personaErr, errAgentGitlink, wantPersona)
	_, personaAuditErr := AuditAgentSources(t.Context(), personaRoot, filepath.Join(personaRoot, "AGENTS.md"))
	assertAgentErrContains(t, "AuditAgentSources persona", personaAuditErr, errAgentGitlink, wantPersona)
}

// TestLintCanonicalSkillFiles_Negative_NonGitMissingSkillEntry verifies that a skill directory
// without SKILL.md outside Git fails closed with fs.ErrNotExist.
func TestLintCanonicalSkillFiles_Negative_NonGitMissingSkillEntry(t *testing.T) {
	outside := t.TempDir()
	writeOutputFixture(t, filepath.Join(outside, filepath.FromSlash(CanonicalSkillRel("clean"))), lintTerseAgents)
	emptyDir := filepath.Join(outside, filepath.FromSlash(CanonicalSkillsRel), "missing-entry")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	wantRel := CanonicalSkillRel("missing-entry")
	_, err := LintCanonicalSkillFiles(t.Context(), outside)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), wantRel) {
		t.Fatalf("LintCanonicalSkillFiles = %v; want fs.ErrNotExist naming %s", err, wantRel)
	}
	_, auditErr := AuditAgentSources(t.Context(), outside, filepath.Join(outside, "AGENTS.md"))
	if !errors.Is(auditErr, fs.ErrNotExist) || !strings.Contains(auditErr.Error(), wantRel) {
		t.Fatalf("AuditAgentSources = %v; want fs.ErrNotExist naming %s", auditErr, wantRel)
	}
}

// TestLintAgentSources_UntrackedNotIgnoredLinted verifies that untracked, non-ignored new
// skills and personas are linted before staging, while gitignored untracked ones stay skipped.
func TestLintAgentSources_UntrackedNotIgnoredLinted(t *testing.T) {
	root := trackedAgentFixture(t, ".agents/skills/ignored-*\n.agents/agents/ignored-*.md\n",
		map[string]string{CanonicalSkillRel("tracked-clean"): lintTerseAgents},
		map[string]string{
			CanonicalSkillRel("ignored-prose"):         lintProseAgents,
			CanonicalSkillRel("untracked-clean"):       lintTerseAgents,
			CanonicalAgentsRel + "/ignored-prose.md":   lintProseAgents,
			CanonicalAgentsRel + "/untracked-clean.md": lintTerseAgents,
		},
	)
	if n, err := LintCanonicalSkillFiles(t.Context(), root); err != nil || n != 2 {
		t.Fatalf("clean tracked+untracked skills = %d, %v; want 2, nil", n, err)
	}
	if n, err := LintCanonicalPersonas(t.Context(), root); err != nil || n != 1 {
		t.Fatalf("clean untracked persona = %d, %v; want 1, nil", n, err)
	}

	writeOutputFixture(t, filepath.Join(root, filepath.FromSlash(CanonicalSkillRel("untracked-prose"))), lintProseAgents)
	wantSkill := filepath.Join(CanonicalSkillsRel, "untracked-prose", SkillEntryName)
	if _, err := LintCanonicalSkillFiles(t.Context(), root); !errors.Is(err, ErrAgentTextProse) || !strings.Contains(err.Error(), wantSkill) {
		t.Fatalf("untracked prose skill = %v; want ErrAgentTextProse naming %s", err, wantSkill)
	}
	writeOutputFixture(t, filepath.Join(root, filepath.FromSlash(CanonicalAgentsRel), "untracked-prose.md"), lintProseAgents)
	wantPersona := filepath.Join(CanonicalAgentsRel, "untracked-prose.md")
	if _, err := LintCanonicalPersonas(t.Context(), root); !errors.Is(err, ErrAgentTextProse) || !strings.Contains(err.Error(), wantPersona) {
		t.Fatalf("untracked prose persona = %v; want ErrAgentTextProse naming %s", err, wantPersona)
	}
}

// TestLintAgentSources_Negative_UntrackedSymlinksAndNestedRepos verifies that untracked
// non-ignored symlinks, nested Git repositories, and container gitlinks under .agents fail
// closed while a plain non-skill file directly under .agents/skills is skipped.
func TestLintAgentSources_Negative_UntrackedSymlinksAndNestedRepos(t *testing.T) {
	root := trackedAgentFixture(t, "",
		map[string]string{CanonicalSkillRel("clean"): lintTerseAgents},
		map[string]string{CanonicalSkillsRel + "/README.md": lintProseAgents, "real-skill/SKILL.md": lintProseAgents},
	)
	if n, err := LintCanonicalSkillFiles(t.Context(), root); err != nil || n != 1 {
		t.Fatalf("plain file beside skills = %d, %v; want 1, nil", n, err)
	}
	symlinkOrSkip(t, filepath.FromSlash("../../real-skill"), filepath.Join(root, filepath.FromSlash(CanonicalSkillsRel), "untracked-link"))
	if _, err := LintCanonicalSkillFiles(t.Context(), root); !errors.Is(err, errSkillDirSymlink) {
		t.Fatalf("untracked symlinked skill dir = %v; want errSkillDirSymlink", err)
	}

	nestedRoot := trackedAgentFixture(t, "", nil, nil)
	nestedSkill := filepath.Join(nestedRoot, filepath.FromSlash(CanonicalSkillsRel), "nested-untracked")
	writeOutputFixture(t, filepath.Join(nestedSkill, SkillEntryName), lintProseAgents)
	testsupport.InitGitRepoWithOrigin(t, nestedSkill, "")
	if _, err := LintCanonicalSkillFiles(t.Context(), nestedRoot); !errors.Is(err, errAgentGitlink) || !strings.Contains(err.Error(), CanonicalSkillsRel+"/nested-untracked") {
		t.Fatalf("untracked nested repo skill = %v; want errAgentGitlink", err)
	}

	containerGitlink := stagedRecord("160000", CanonicalSkillsRel) + "\x00"
	if _, err := trackedSkillNames(t.Context(), t.TempDir(), []byte(containerGitlink), 10); !errors.Is(err, errAgentGitlink) || !strings.Contains(err.Error(), CanonicalSkillsRel) {
		t.Fatalf("container gitlink = %v; want errAgentGitlink naming %s", err, CanonicalSkillsRel)
	}
}

// TestLintAgentSources_Boundary_GitProbeErrors covers missing-root worktree detection and
// dangling gitlink probe failures.
func TestLintAgentSources_Boundary_GitProbeErrors(t *testing.T) {
	if _, err := LintCanonicalPersonas(t.Context(), filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("missing rootDir must fail worktree detection")
	}
	dangling := t.TempDir()
	writeOutputFixture(t, filepath.Join(dangling, ".git"), "gitdir: nonexistent-gitdir\n")
	if _, err := LintCanonicalSkillFiles(t.Context(), dangling); err == nil {
		t.Fatal("dangling gitlink must fail LintCanonicalSkillFiles")
	}
	if _, err := ListNestedContextFiles(t.Context(), dangling); err == nil {
		t.Fatal("dangling gitlink must fail ListNestedContextFiles")
	}
}

// TestLintAgentSources_Boundary_UntrackedLstatBranches covers untracked persona symlinks and
// confined Lstat edge cases on absent or symlinked parents.
func TestLintAgentSources_Boundary_UntrackedLstatBranches(t *testing.T) {
	root := trackedAgentFixture(t, "", map[string]string{"real.md": lintTerseAgents}, nil)
	personaLink := filepath.Join(root, filepath.FromSlash(CanonicalAgentsRel), "untracked.md")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Dir(personaLink), 0o700); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, filepath.FromSlash("../../real.md"), personaLink)
	if _, err := LintCanonicalPersonas(t.Context(), root); !errors.Is(err, errPersonaNotRegular) {
		t.Fatalf("untracked persona symlink = %v; want errPersonaNotRegular", err)
	}
	for _, dir := range []string{t.TempDir(), root} {
		if got, err := trackedPersonaNames(t.Context(), dir, []byte("? .agents/agents/gone.md\x00"), 10); err != nil || !reflect.DeepEqual(got, []string{"gone.md"}) {
			t.Fatalf("absent path lstat = %q, %v; want [gone.md]", got, err)
		}
	}
	linkedParent := t.TempDir()
	symlinkOrSkip(t, root, filepath.Join(linkedParent, ".agents"))
	if _, err := trackedPersonaNames(t.Context(), linkedParent, []byte("? .agents/agents/a.md\x00"), 10); err == nil {
		t.Fatal("symlinked .agents parent must fail checkUntrackedPersona")
	}
	if _, err := trackedSkillNames(t.Context(), linkedParent, []byte("? .agents/skills/readme\x00"), 10); err == nil {
		t.Fatal("symlinked .agents parent must fail checkUntrackedDirectSkillChild")
	}
}

// TestLintAgentSources_Negative_EmptyRootRefusesUntrackedSymlinks verifies that passing an
// empty rootDir normalises to the process working directory and refuses untracked symlinks.
func TestLintAgentSources_Negative_EmptyRootRefusesUntrackedSymlinks(t *testing.T) {
	skillRoot := trackedAgentFixture(t, "", map[string]string{"real-skill/SKILL.md": lintProseAgents}, nil)
	untrackedAgentLink(t, skillRoot, CanonicalSkillsRel+"/linked", "../../real-skill")
	t.Chdir(skillRoot)
	_, sErr := LintCanonicalSkillFiles(t.Context(), "")
	assertAgentErrContains(t, "empty root skill symlink", sErr, errSkillDirSymlink, CanonicalSkillsRel+"/linked")
	_, sAuditErr := AuditAgentSources(t.Context(), "", "AGENTS.md")
	assertAgentErrContains(t, "empty root audit skill symlink", sAuditErr, errSkillDirSymlink, CanonicalSkillsRel+"/linked")

	personaRoot := trackedAgentFixture(t, "", map[string]string{"real.md": lintProseAgents}, nil)
	untrackedAgentLink(t, personaRoot, CanonicalAgentsRel+"/linked.md", "../../real.md")
	t.Chdir(personaRoot)
	_, pErr := LintCanonicalPersonas(t.Context(), "")
	assertAgentErrContains(t, "empty root persona symlink", pErr, errPersonaNotRegular, CanonicalAgentsRel+"/linked.md")
	_, pAuditErr := AuditAgentSources(t.Context(), "", "AGENTS.md")
	assertAgentErrContains(t, "empty root audit persona symlink", pAuditErr, errPersonaNotRegular, CanonicalAgentsRel+"/linked.md")

	cleanRoot := trackedAgentFixture(t, "", map[string]string{
		"sub/AGENTS.md":               lintTerseAgents,
		CanonicalAgentsRel + "/ok.md": lintTerseAgents,
		CanonicalSkillRel("ok-skill"): lintTerseAgents,
	}, nil)
	t.Chdir(cleanRoot)
	line, cleanErr := AuditAgentSources(t.Context(), "", "AGENTS.md")
	if cleanErr != nil || !strings.Contains(line, "[PASS] 1 nested AGENTS.md, 1 personas and 1 skills passed the caveman lint") {
		t.Fatalf("clean empty root AuditAgentSources = %q, %v", line, cleanErr)
	}
}

// TestLintAgentSources_Negative_EscapesControlCharsInNames verifies that persona names, skill
// names, and nested context paths holding ESC bytes never emit raw control bytes in errors.
func TestLintAgentSources_Negative_EscapesControlCharsInNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows filesystems reject ASCII control characters (0x00-0x1F) in paths")
	}
	badPersona := "evil-\x1b[31m.md"
	badSkill := "evil-\x1b[31m"
	root := trackedAgentFixture(t, "", map[string]string{
		CanonicalAgentsRel + "/" + badPersona: lintProseAgents,
		CanonicalSkillRel(badSkill):           lintProseAgents,
		"sub-\x1b[31m/AGENTS.md":              lintProseAgents,
	}, nil)
	_, pErr := LintCanonicalPersonas(t.Context(), root)
	assertNoControlChars(t, "persona ESC", pErr)
	assertAgentErrContains(t, "persona ESC", pErr, nil, `\x1b[31m`)

	_, sErr := LintCanonicalSkillFiles(t.Context(), root)
	assertNoControlChars(t, "skill prose ESC", sErr)
	assertAgentErrContains(t, "skill prose ESC", sErr, ErrAgentTextProse, `\x1b[31m`)

	_, nErr := lintNestedContexts(t.Context(), root, filepath.Join(root, "AGENTS.md"))
	assertNoControlChars(t, "nested prose ESC", nErr)
	assertAgentErrContains(t, "nested prose ESC", nErr, ErrNestedContextProse, `\x1b[31m`)

	outside := t.TempDir()
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Join(outside, filepath.FromSlash(CanonicalSkillsRel), badSkill), 0o700); err != nil {
		t.Fatal(err)
	}
	_, mErr := LintCanonicalSkillFiles(t.Context(), outside)
	assertNoControlChars(t, "missing skill ESC", mErr)
	assertAgentErrContains(t, "missing skill ESC", mErr, fs.ErrNotExist, `\x1b[31m`)

	linkRoot := trackedAgentFixture(t, "", map[string]string{"real.md": lintTerseAgents}, nil)
	untrackedAgentLink(t, linkRoot, CanonicalSkillRel(badSkill), "../../../real.md")
	_, lErr := LintCanonicalSkillFiles(t.Context(), linkRoot)
	assertNoControlChars(t, "untracked skill entry symlink ESC", lErr)
	assertAgentErrContains(t, "untracked skill entry symlink ESC", lErr, nil, `\x1b[31m`)
}

// TestLintAgentSources_Negative_EscapesControlCharsInProbeAndStage verifies that Git probe
// rootDir and stderr diagnostics plus non-digit index stage fields emit no raw control bytes.
func TestLintAgentSources_Negative_EscapesControlCharsInProbeAndStage(t *testing.T) {
	oid := strings.Repeat("a", 40)
	for name, stage := range map[string]string{"esc": "1\x1b[31m", "alpha": "x", "four": "4", "two-digit": "10"} {
		raw := "H 100644 " + oid + " " + stage + "\t.agents/agents/a.md\x00"
		_, err := trackedPersonaNames(t.Context(), t.TempDir(), []byte(raw), 10)
		assertNoControlChars(t, "stage "+name, err)
		assertAgentErrContains(t, "stage "+name, err, nil, "malformed git index entry")
	}
	_, stderrErr := runTrackedFilesProbe(t.Context(), t.TempDir(), "canonical skills", maxAgentListingBytes, "--bad-\x1b[32m")
	assertNoControlChars(t, "probe stderr ESC", stderrErr)
	assertAgentErrContains(t, "probe stderr preview", stderrErr, nil, "bad-.[32m")

	if runtime.GOOS == "windows" {
		t.Skip("Windows filesystems reject ASCII control characters (0x00-0x1F) in paths")
	}
	dangling := filepath.Join(t.TempDir(), "root-\x1b[31m")
	writeOutputFixture(t, filepath.Join(dangling, ".git"), "gitdir: bad-\x1b[32m\n")
	_, pErr := LintCanonicalPersonas(t.Context(), dangling)
	assertNoControlChars(t, "probe personas ESC", pErr)
	assertAgentErrContains(t, "probe personas rootDir", pErr, nil, `\x1b[31m`)
	_, sErr := LintCanonicalSkillFiles(t.Context(), dangling)
	assertNoControlChars(t, "probe skills ESC", sErr)
	_, nErr := ListNestedContextFiles(t.Context(), dangling)
	assertNoControlChars(t, "probe nested ESC", nErr)
}

// TestLintCanonicalPersonas_Negative_DirectoryNamedMdAgreesGitAndNonGit verifies that a
// directory named foo.md under .agents/agents holding files fails with errPersonaNotRegular
// across non-Git, Git tracked, and Git untracked paths.
func TestLintCanonicalPersonas_Negative_DirectoryNamedMdAgreesGitAndNonGit(t *testing.T) {
	want := CanonicalAgentsRel + "/foo.md: " + errPersonaNotRegular.Error()
	outside := t.TempDir()
	writeOutputFixture(t, filepath.Join(outside, filepath.FromSlash(CanonicalAgentsRel), "foo.md", "nested.txt"), "notes\n")
	_, nonGitErr := LintCanonicalPersonas(t.Context(), outside)
	assertAgentErrContains(t, "non-Git foo.md dir", nonGitErr, errPersonaNotRegular, want)

	trackedRoot := trackedAgentFixture(t, "", map[string]string{CanonicalAgentsRel + "/foo.md/nested.txt": "notes\n"}, nil)
	_, trackedErr := LintCanonicalPersonas(t.Context(), trackedRoot)
	assertAgentErrContains(t, "Git tracked foo.md dir", trackedErr, errPersonaNotRegular, want)
	_, trackedAudit := AuditAgentSources(t.Context(), trackedRoot, filepath.Join(trackedRoot, "AGENTS.md"))
	assertAgentErrContains(t, "Git tracked audit foo.md dir", trackedAudit, errPersonaNotRegular, want)

	untrackedRoot := trackedAgentFixture(t, "", nil, map[string]string{CanonicalAgentsRel + "/foo.md/nested.txt": "notes\n"})
	_, untrackedErr := LintCanonicalPersonas(t.Context(), untrackedRoot)
	assertAgentErrContains(t, "Git untracked foo.md dir", untrackedErr, errPersonaNotRegular, want)

	escListing := stagedRecord("100644", CanonicalAgentsRel+"/foo-\x1b[31m.md/nested.txt") + "\x00"
	_, escErr := trackedPersonaNames(t.Context(), t.TempDir(), []byte(escListing), 10)
	assertNoControlChars(t, "foo.md dir ESC", escErr)
	assertAgentErrContains(t, "foo.md dir ESC", escErr, errPersonaNotRegular, `\x1b[31m`)
}

// TestLintAgentSources_Boundary_CancelledAndExpiredContext verifies that LintCanonicalPersonas
// and LintCanonicalSkillFiles propagate cancelled and expired contexts inside and outside Git.
func TestLintAgentSources_Boundary_CancelledAndExpiredContext(t *testing.T) {
	gitRoot := trackedAgentFixture(t, "", map[string]string{
		CanonicalAgentsRel + "/clean.md": lintTerseAgents,
		CanonicalSkillRel("clean"):       lintTerseAgents,
	}, nil)
	nonGitRoot := t.TempDir()
	writeOutputFixture(t, filepath.Join(nonGitRoot, filepath.FromSlash(CanonicalAgentsRel), "clean.md"), lintTerseAgents)
	writeOutputFixture(t, filepath.Join(nonGitRoot, filepath.FromSlash(CanonicalSkillRel("clean"))), lintTerseAgents)

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, expireCancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer expireCancel()

	for label, root := range map[string]string{"git": gitRoot, "non-git": nonGitRoot} {
		_, cpErr := LintCanonicalPersonas(cancelled, root)
		assertAgentErrContains(t, label+" cancelled personas", cpErr, context.Canceled, "")
		_, csErr := LintCanonicalSkillFiles(cancelled, root)
		assertAgentErrContains(t, label+" cancelled skills", csErr, context.Canceled, "")
		_, epErr := LintCanonicalPersonas(expired, root)
		assertAgentErrContains(t, label+" expired personas", epErr, context.DeadlineExceeded, "")
		_, esErr := LintCanonicalSkillFiles(expired, root)
		assertAgentErrContains(t, label+" expired skills", esErr, context.DeadlineExceeded, "")
	}
}

// TestLintAgentSources_Negative_RefusesUntrackedNestedRepoAndLinks covers an untracked nested
// repository under .agents/agents, untracked container symlinks, and an untracked symlinked
// SKILL.md end to end.
func TestLintAgentSources_Negative_RefusesUntrackedNestedRepoAndLinks(t *testing.T) {
	nestedRoot := trackedAgentFixture(t, "", nil, nil)
	nestedPersona := filepath.Join(nestedRoot, filepath.FromSlash(CanonicalAgentsRel), "nested-untracked")
	writeOutputFixture(t, filepath.Join(nestedPersona, "AGENTS.md"), lintProseAgents)
	testsupport.InitGitRepoWithOrigin(t, nestedPersona, "")
	_, nErr := LintCanonicalPersonas(t.Context(), nestedRoot)
	assertAgentErrContains(t, "untracked nested repo persona", nErr, errAgentGitlink, CanonicalAgentsRel+"/nested-untracked")

	t.Run("untracked .agents symlink", func(t *testing.T) {
		root := trackedAgentFixture(t, "", map[string]string{"real/skills/bad/SKILL.md": lintProseAgents}, nil)
		untrackedAgentLink(t, root, ".agents", "real")
		_, pErr := LintCanonicalPersonas(t.Context(), root)
		assertAgentErrContains(t, "LintCanonicalPersonas", pErr, errPathComponentNotDir, "read .agents/agents")
		_, sErr := LintCanonicalSkillFiles(t.Context(), root)
		assertAgentErrContains(t, "LintCanonicalSkillFiles", sErr, errPathComponentNotDir, "read .agents/skills")
	})
	t.Run("untracked .agents/agents and .agents/skills symlinks", func(t *testing.T) {
		pRoot := trackedAgentFixture(t, "", map[string]string{"real-agents/bad.md": lintProseAgents}, nil)
		untrackedAgentLink(t, pRoot, CanonicalAgentsRel, "../real-agents")
		_, pErr := LintCanonicalPersonas(t.Context(), pRoot)
		assertAgentErrContains(t, "LintCanonicalPersonas", pErr, errPathComponentNotDir, "read .agents/agents")

		sRoot := trackedAgentFixture(t, "", map[string]string{"real-skills/bad/SKILL.md": lintProseAgents}, nil)
		untrackedAgentLink(t, sRoot, CanonicalSkillsRel, "../real-skills")
		_, sErr := LintCanonicalSkillFiles(t.Context(), sRoot)
		assertAgentErrContains(t, "LintCanonicalSkillFiles", sErr, errPathComponentNotDir, "read .agents/skills")
	})
	t.Run("untracked symlinked SKILL.md", func(t *testing.T) {
		root := trackedAgentFixture(t, "", map[string]string{"real.md": lintTerseAgents}, nil)
		untrackedAgentLink(t, root, CanonicalSkillRel("linked-entry"), "../../../real.md")
		_, sErr := LintCanonicalSkillFiles(t.Context(), root)
		assertAgentErrContains(t, "LintCanonicalSkillFiles", sErr, nil, "source must be regular")
		_, auditErr := AuditAgentSources(t.Context(), root, filepath.Join(root, "AGENTS.md"))
		assertAgentErrContains(t, "AuditAgentSources", auditErr, nil, "source must be regular")
	})
}

// TestLintAgentSources_Negative_RefusesTrackedNonEntrySymlinks verifies that tracked symlinks
// at .agents/skills/NAME/other and non-.md paths under .agents/agents fail closed.
func TestLintAgentSources_Negative_RefusesTrackedNonEntrySymlinks(t *testing.T) {
	skillRoot := trackedAgentFixture(t, "", map[string]string{
		CanonicalSkillRel("clean"): lintTerseAgents,
		"real.txt":                 "notes\n",
	}, nil)
	stageAgentLink(t, skillRoot, CanonicalSkillsRel+"/clean/other", "../../../real.txt")
	wantSkill := CanonicalSkillsRel + "/clean/other: " + errSkillDirSymlink.Error()
	_, sErr := LintCanonicalSkillFiles(t.Context(), skillRoot)
	assertAgentErrContains(t, "tracked non-entry skill symlink", sErr, errSkillDirSymlink, wantSkill)
	_, sAudit := AuditAgentSources(t.Context(), skillRoot, filepath.Join(skillRoot, "AGENTS.md"))
	assertAgentErrContains(t, "audit tracked non-entry skill symlink", sAudit, errSkillDirSymlink, wantSkill)

	personaRoot := trackedAgentFixture(t, "", map[string]string{
		CanonicalAgentsRel + "/clean.md": lintTerseAgents,
		"real.txt":                       "notes\n",
	}, nil)
	stageAgentLink(t, personaRoot, CanonicalAgentsRel+"/notes", "../../real.txt")
	wantPersona := CanonicalAgentsRel + "/notes: " + errPersonaNotRegular.Error()
	_, pErr := LintCanonicalPersonas(t.Context(), personaRoot)
	assertAgentErrContains(t, "tracked non-md persona symlink", pErr, errPersonaNotRegular, wantPersona)
	_, pAudit := AuditAgentSources(t.Context(), personaRoot, filepath.Join(personaRoot, "AGENTS.md"))
	assertAgentErrContains(t, "audit tracked non-md persona symlink", pAudit, errPersonaNotRegular, wantPersona)
}

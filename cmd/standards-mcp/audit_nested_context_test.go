package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/compiler"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// nestedProse is a nested AGENTS.md written in prose: it fails the caveman context check.
const nestedProse = "# Service\n\nSearch for an existing implementation before adding one. Grep the repository for the " +
	"capability and extend the code that is already there. Two implementations of one behavior are a " +
	"defect: they drift, and the second one stops matching the first.\n"

// trackNested writes text to rel below root and stages it, so the fixture repository tracks it.
func trackNested(t *testing.T, root, rel, text string) {
	t.Helper()
	writePathFixture(t, filepath.Join(root, filepath.FromSlash(rel)), text)
	testsupport.RunFixtureGit(t, root, []string{"add", "--", rel})
}

// Positive: a clean tracked nested AGENTS.md passes standards_audit, whose caveman gate counts
// it, and standards_compile_context verify_only.
func TestMCPAuditNestedContext_Positive(t *testing.T) {
	srv, root := newFixtureServer(t)
	trackNested(t, root, "service/AGENTS.md", fixtureSkill)
	audit := callTool(t, srv, "standards_audit", nil)
	expectText(t, "clean nested audit", audit, "[PASS] 1 nested AGENTS.md, 0 personas and 0 skills passed the caveman lint")
	expectText(t, "clean nested audit count", audit, auditAllPassed())
	expectText(t, "clean nested verify", verifyInPlace(t, srv), "1 nested AGENTS.md, 0 personas and 0 skills passed")
}

// Negative, the #311 sentinel for the MCP mirrors: a tracked nested AGENTS.md in prose fails
// standards_audit and standards_compile_context verify_only, each naming the file. A persona in
// prose fails standards_audit as it fails the CLI audit, which the MCP audit used to skip.
func TestMCPAuditNestedContext_Negative(t *testing.T) {
	srv, root := newFixtureServer(t)
	trackNested(t, root, "service/AGENTS.md", nestedProse)
	label := filepath.Join("service", "AGENTS.md")
	audit := callTool(t, srv, "standards_audit", nil)
	expectError(t, "prose nested audit", audit, "[FAIL] Agent source caveman lint: nested AGENTS.md fails the caveman lint")
	expectError(t, "prose nested audit label", audit, label)
	verify := verifyInPlace(t, srv)
	expectError(t, "prose nested verify", verify, "nested AGENTS.md fails the caveman lint")
	expectError(t, "prose nested verify label", verify, label)

	srv, root = newFixtureServer(t)
	trackNested(t, root, compiler.CanonicalAgentsRel+"/reviewer.md", fixturePersona+nestedProse)
	expectError(t, "prose persona audit", callTool(t, srv, "standards_audit", nil), "agent text fails the caveman lint")
}

// Boundary: the audit reads only tracked files, so the same prose in an untracked nested
// AGENTS.md is never read and every gate passes; and the prose fixture really fails the check
// the gate runs, so the pass is no empty one.
func TestMCPAuditNestedContext_Boundary(t *testing.T) {
	if _, err := compiler.LintContextText("fixture", nestedProse); err == nil {
		t.Fatal("the prose fixture passes the context lint, so this case proves nothing")
	}
	srv, root := newFixtureServer(t)
	writePathFixture(t, filepath.Join(root, "untracked", "AGENTS.md"), nestedProse)
	audit := callTool(t, srv, "standards_audit", nil)
	expectText(t, "untracked nested audit", audit, "[PASS] 0 nested AGENTS.md, 0 personas and 0 skills passed the caveman lint")
	expectText(t, "untracked nested audit count", audit, auditAllPassed())
}

// TestMCPAuditAgentSources_TrackedSymlinksGitlinksAndUntrackedSkills verifies that MCP
// standards_audit refuses tracked symlinks, gitlinks and unignored untracked prose skills while
// skipping gitignored untracked prose skills.
func TestMCPAuditAgentSources_TrackedSymlinksGitlinksAndUntrackedSkills(t *testing.T) {
	t.Run("tracked symlinked skill directory refused", func(t *testing.T) {
		srv, root := newFixtureServer(t)
		writePathFixture(t, filepath.Join(root, "real-skill", compiler.SkillEntryName), nestedProse)
		linkDir := filepath.Join(root, filepath.FromSlash(compiler.CanonicalSkillsRel))
		// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
		if err := os.MkdirAll(linkDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.FromSlash("../../real-skill"), filepath.Join(linkDir, "linked")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		testsupport.RunFixtureGit(t, root, []string{"add", "--", compiler.CanonicalSkillsRel + "/linked"})
		expectError(t, "tracked symlink audit", callTool(t, srv, "standards_audit", nil),
			".agents/skills/linked: skill directory must be a directory, never a symlink")
	})
	t.Run("tracked gitlink skill refused", func(t *testing.T) {
		srv, root := newFixtureServer(t)
		oid := strings.Repeat("2", 40)
		testsupport.RunFixtureGit(t, root, []string{"update-index", "--add", "--cacheinfo",
			"160000," + oid + "," + compiler.CanonicalSkillsRel + "/submod"})
		expectError(t, "tracked gitlink audit", callTool(t, srv, "standards_audit", nil),
			".agents/skills/submod: canonical agent source must not be a gitlink")
	})
	t.Run("untracked unignored fails while gitignored passes", func(t *testing.T) {
		srv, root := newFixtureServer(t)
		gi := filepath.Join(root, ".gitignore")
		writePathFixture(t, gi, readPathFixture(t, gi)+"\n.agents/skills/ignored-*\n")
		writePathFixture(t, filepath.Join(root, filepath.FromSlash(compiler.CanonicalSkillRel("ignored-bad"))), nestedProse)
		expectText(t, "ignored skill audit", callTool(t, srv, "standards_audit", nil),
			"[PASS] 0 nested AGENTS.md, 0 personas and 0 skills passed the caveman lint")
		writePathFixture(t, filepath.Join(root, filepath.FromSlash(compiler.CanonicalSkillRel("new-bad"))), nestedProse)
		expectError(t, "untracked unignored skill audit", callTool(t, srv, "standards_audit", nil),
			"agent text fails the caveman lint")
	})
}

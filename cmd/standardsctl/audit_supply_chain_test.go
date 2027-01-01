package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/testsupport"
)

// fixtureReleaseWorkflow builds the fixture's archives and attests them in the same job:
// SLSA Build Level 2.
const fixtureReleaseWorkflow = "on:\n  push:\n    tags: ['v*']\njobs:\n  release:\n    runs-on: ubuntu-latest\n    steps:\n" +
	"      - run: make dist\n      - uses: actions/attest-build-provenance@v4\n        with:\n          subject-path: dist/*\n"

// The CLI audit runs the HISS-11 supply-chain gate (#330). Positive: the fixture policy declares
// no supply-chain control, so the gate passes without a workflow. Negative: an override raising
// slsa_level to 2 fails the audit while no workflow writes provenance. Boundary: a release that
// attests in its build job meets Level 2 exactly, and the pass line names the measurement and
// its scope.
//
// Between the two, without any workflow that could publish, the raised level does not apply and the line says so.
func TestAuditSupplyChain_CLI_MeasuresTheDeclaredLevel(t *testing.T) {
	f := newAuditFixture(t)
	out, err := f.audit(t)
	if err != nil {
		t.Fatalf("audit failed: %v\nOutput: %s", err, out)
	}
	mustContain(t, out, "[PASS] Supply chain (HISS-11): policy declares SLSA Build Level 0, no cosign signing and no SBOM")

	writeFixtureFile(t, f.dir, ".standards.yaml",
		fixtureManifest("acme", "widgets", false)+"overrides:\n  supply_chain:\n    slsa_level: 2\n")
	out, err = f.audit(t)
	if err != nil {
		t.Fatalf("audit failed a repository that publishes nothing: %v\n%s", err, out)
	}
	mustContain(t, out, "[PASS] Supply chain (HISS-11): not applicable: no artifacts.", "What the policy declares (SLSA Build Level 2) applies as soon as one has")

	writeFixtureFile(t, f.dir, ".github/workflows/release.yml", unsignedReleaseWorkflow)
	out, err = f.audit(t)
	if err == nil {
		t.Fatalf("audit passed a declared Level 2 with an unsigned release workflow:\n%s", out)
	}
	mustErrContain(t, err, "[FAIL] Supply chain (HISS-11): policy declares SLSA Build Level 2 but the workflows reach Level 0")

	writeFixtureFile(t, f.dir, ".github/workflows/release.yml", fixtureReleaseWorkflow)
	out, err = f.audit(t)
	if err != nil {
		t.Fatalf("audit failed with a Level 2 release workflow: %v\nOutput: %s", err, out)
	}
	mustContain(t, out, "[PASS] Supply chain (HISS-11): SLSA Build Level 2 declared, Level 2 measured from release.yml.")
	if !strings.Contains(out, "published attestations and signatures were not checked") {
		t.Fatalf("pass line does not state the scope of the measurement:\n%s", out)
	}
}

// unsignedReleaseWorkflow publishes a release without provenance, signature or SBOM.
const unsignedReleaseWorkflow = "on:\n  push:\n    tags: ['v*']\npermissions:\n  contents: read\njobs:\n  release:\n    runs-on: ubuntu-latest\n" +
	"    permissions:\n      contents: write\n    steps:\n      - run: gh release create \"$GITHUB_REF_NAME\"\n"

// #1154: a fresh adoption publishes nothing, so it needs no exception for a release workflow that does not exist, and the workflows that adoption
// writes are none that could publish either.
func TestAdoptThenAudit_RepositoryWithoutArtifactsNeedsNoException(t *testing.T) {
	root, adopted := adoptedGoRepository(t)
	if strings.Contains(adopted, "recorded rule HISS-11") || strings.Contains(readFixtureFile(t, root, ".standards.yaml"), `rule: "HISS-11"`) {
		t.Errorf("adoption recorded an exception although nothing is published:\n%s", adopted)
	}
	out, err := captureStdout(t, func() error {
		return dispatchCommand("audit", []string{"--config=" + filepath.Join(root, ".standards.yaml"), "--offline"})
	})
	if err != nil {
		t.Fatalf("audit --offline of a fresh adoption failed: %v\n%s", err, out)
	}
	mustContain(t, out, "[PASS] Supply chain (HISS-11): not applicable: no artifacts.")
}

// adoptedGoRepository adopts a fresh Go repository with an origin remote, under the default
// profile and facets unless flags choose others, stages what adoption wrote so the audit reads it as tracked, and returns its root and
// the adoption output.
func adoptedGoRepository(t *testing.T, flags ...string) (string, string) {
	t.Helper()
	return adoptedRepository(t, map[string]string{
		"go.mod": "module example.com/widgets\n\ngo 1.24\n", "main.go": "package main\n\nfunc main() {}\n",
	}, flags...)
}

// adoptedRepository is adoptedGoRepository over a fresh repository holding files.
func adoptedRepository(t *testing.T, files map[string]string, flags ...string) (string, string) {
	t.Helper()
	source, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for name, body := range files {
		writeFixtureFile(t, root, name, body)
	}
	env := testsupport.HermeticGitEnv(t)
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"}, {"remote", "add", "origin", "https://github.com/acme/widgets.git"},
		{"add", "-A"}, {"commit", "-q", "-m", "fixture"},
	} {
		if out, err := runFixtureGit(t, root, env, args...); err != nil {
			t.Skipf("git %v failed in sandbox: %v (%s)", args, err, out)
		}
	}
	code, out := praetorctl(t, append([]string{"adopt", "--path", root, "--lock-source-root", source}, flags...)...)
	if code != 0 {
		t.Fatalf("adopt: exit %d\n%s", code, out)
	}
	if staged, err := runFixtureGit(t, root, env, "add", "-A"); err != nil {
		t.Fatalf("git add -A after adopt: %v\n%s\n%s", err, staged, fixtureStatus(t, root, env))
	}
	return root, out
}

// fixtureStatus names the paths of a fixture whose git add failed (#1275): the porcelain status,
// or why it could not be read. git add itself may have printed nothing.
func fixtureStatus(t *testing.T, root string, env []string) string {
	t.Helper()
	status, err := runFixtureGit(t, root, env, "status", "--porcelain", "--untracked-files=all")
	if err != nil {
		return fmt.Sprintf("git status --porcelain failed too: %v\n%s", err, status)
	}
	return "git status --porcelain:\n" + status
}

// End to end (#330): the default facet security:high declares SLSA Build Level 3, cosign signing
// and an SBOM, and the release workflow of the repository has none of them. Positive: adoption records that gap as
// a HISS-11 exceptions entry expiring config.MaxExceptionDays ahead and says so, and
// audit --offline passes, printing the declared and measured level with the entry's reason and
// expiry. Negative: the same entry expired fails the audit like a missing one, and without the
// entry the audit fails and names the entry it would accept. Boundary: a profile declaring Level
// 0 under a facet that raises no supply-chain control has no gap, so adoption records no entry and the audit still passes.
func TestAdoptThenAuditDeclaresTheSupplyChainGap(t *testing.T) {
	before := time.Now()
	root, adopted := adoptedRepository(t, map[string]string{
		"go.mod": "module example.com/widgets\n\ngo 1.24\n", "main.go": "package main\n\nfunc main() {}\n",
		".github/workflows/release.yml": unsignedReleaseWorkflow,
	})
	after := time.Now()
	expires := matchExpiry(t, adopted, "exceptions: recorded rule HISS-11 for .github/workflows/release.yml until ",
		expiryDays(before, after, config.MaxExceptionDays))
	manifestPath := filepath.Join(root, ".standards.yaml")
	audit := func() (string, error) {
		return captureStdout(t, func() error { return dispatchCommand("audit", []string{"--config=" + manifestPath, "--offline"}) })
	}
	out, err := audit()
	if err != nil {
		t.Fatalf("audit --offline of a fresh adoption failed: %v\n%s", err, out)
	}
	mustContain(t, out, "[PASS] Supply chain (HISS-11): declared gap, excepted until "+expires+
		" by the exceptions entry (rule HISS-11, .github/workflows/release.yml)",
		"SLSA Build Level 3 declared, Level 0 measured", "policy declares SLSA Build Level 3 but the workflows reach Level 0")

	manifest := readFixtureFile(t, root, ".standards.yaml")
	writeFixtureFile(t, root, ".standards.yaml", strings.Replace(manifest, `expires: "`+expires+`"`, `expires: "2020-01-01"`, 1))
	out, err = audit()
	if err == nil {
		t.Fatalf("audit passed with an expired HISS-11 exception:\n%s", out)
	}
	mustErrContain(t, err, "[FAIL] Supply chain (HISS-11): the exceptions entry (rule HISS-11, .github/workflows/release.yml) expired on 2020-01-01")

	cut := strings.Index(manifest, "exceptions:")
	if cut < 0 {
		t.Fatalf("adoption wrote no exceptions list:\n%s", manifest)
	}
	writeFixtureFile(t, root, ".standards.yaml", manifest[:cut])
	out, err = audit()
	if err == nil {
		t.Fatalf("audit passed without the HISS-11 exception:\n%s", out)
	}
	mustErrContain(t, err, "no exceptions entry declares the gap above")
	mustErrContain(t, err, "rule HISS-11, path .github/workflows/release.yml")

	root, adopted = adoptedGoRepository(t, "--profile", "org-health", "--facets", "docs:seo-portal")
	if strings.Contains(adopted, "exceptions: recorded rule HISS-11") || strings.Contains(readFixtureFile(t, root, ".standards.yaml"), `rule: "HISS-11"`) {
		t.Fatalf("adoption recorded an exception for a policy declaring no supply-chain control:\n%s", adopted)
	}
	manifestPath = filepath.Join(root, ".standards.yaml")
	if out, err := audit(); err != nil || !strings.Contains(out, "policy declares SLSA Build Level 0, no cosign signing and no SBOM") {
		t.Fatalf("audit --offline of an org-health adoption: %v\n%s", err, out)
	}
}

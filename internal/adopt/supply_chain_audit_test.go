package adopt

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
)

// hiss11Fixtures holds the HISS-11 workflow fixtures .config/hiss/coverage.yaml attributes to
// this gate; TestAuditSupplyChainReplaysTheHISS11Fixtures replays them.
const hiss11Fixtures = "../../.config/hiss/testdata/HISS-11/github-actions"

// supplyChainRepo writes files (slash path to content) into a fresh repository directory.
func supplyChainRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		mustWrite(t, filepath.Join(root, filepath.FromSlash(rel)), content)
	}
	return root
}

// auditSupplyChainAt runs the gate over root under policy with no exceptions entry, today.
func auditSupplyChainAt(ctx context.Context, root string, policy *config.ResolvedPolicy) (string, error) {
	return AuditSupplyChain(ctx, SupplyChainOptions{Root: root, Policy: policy, Today: time.Now()})
}

// supplyChainPolicy is the default policy with supply_chain replaced.
func supplyChainPolicy(level int, cosign, sbom bool) *config.ResolvedPolicy {
	policy := config.DefaultPolicy()
	policy.SupplyChain = config.SupplyChainPolicy{SLSALevel: level, EnforceCosign: cosign, RequireSBOM: sbom}
	return policy
}

// releaseSteps wraps steps into a release workflow a tag push starts.
func releaseSteps(steps string) string {
	return "on:\n  push:\n    tags: ['v*']\njobs:\n  release:\n    runs-on: ubuntu-latest\n    steps:\n" + steps
}

// unsignedRelease holds a release workflow without provenance, signature or SBOM.
var unsignedRelease = map[string]string{".github/workflows/release.yml": releaseSteps("      - run: gh release create v1 dist/*\n")}

// checkWorkflow is a workflow that only reads the repository.
const checkWorkflow = "on: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n" +
	"      - uses: actions/checkout@v7\n      - run: make check\n"

// #1154: a repository that publishes nothing failed the provenance its security facet declares, and the exception named a workflow that did not
// exist. Positive: it passes, and the line names what does not apply and what was not seen. Negative: the same repository with an unsigned
// release workflow fails as before, and an entry that excuses nothing is stale.
func TestAuditSupplyChain_RepositoryWithoutArtifacts(t *testing.T) {
	policy, checks := supplyChainPolicy(3, true, true), map[string]string{".github/workflows/ci.yml": checkWorkflow}
	out, err := auditWithEntries(t, checks, policy)
	if err != nil || !strings.HasPrefix(out, "[PASS] Supply chain (HISS-11): not applicable: no artifacts.") ||
		!strings.Contains(out, "(SLSA Build Level 3, cosign signing, an SBOM)") || !strings.Contains(out, "self-hosted runner") {
		t.Errorf("no artifacts: %q, %v", out, err)
	}
	_, err = auditWithEntries(t, checks, policy, supplyChainEntry(".github/workflows/release.yml", "2026-12-31"))
	if err == nil || !strings.Contains(err.Error(), "excuse no gap, because the repository publishes no artifact; remove them") {
		t.Errorf("an entry without a gap: %v", err)
	}
	checks[".github/workflows/release.yml"] = unsignedRelease[".github/workflows/release.yml"]
	_, err = auditWithEntries(t, checks, policy)
	for _, want := range []string{"workflows reach Level 0", "enforce_cosign", "require_sbom", "could publish an artifact: release.yml", "no exceptions entry"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("an unsigned release: %v does not say %q", err, want)
		}
	}
}

const (
	directAttestation = "      - run: make dist\n      - uses: actions/attest-build-provenance@v4\n        with:\n          subject-path: dist/*\n"
	cosignSignBlob    = "      - run: cosign sign-blob --yes --bundle c.sigstore.json dist/checksums.txt\n"
	syftSBOM          = "      - run: syft dir:dist -o spdx-json=sbom.spdx.json\n"
	generatorCall     = "  provenance:\n    uses: slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@v2.1.0\n"
)

// Positive: each declaration the workflows meet passes, and the pass line states that the
// level was measured from workflow files and that no published attestation was checked.
func TestAuditSupplyChainPassesWhatTheWorkflowsMeasure(t *testing.T) {
	cases := map[string]struct {
		files  map[string]string
		policy *config.ResolvedPolicy
		want   string
	}{
		"Level 2 with a direct attestation": {
			map[string]string{".github/workflows/release.yml": releaseSteps(directAttestation)},
			supplyChainPolicy(2, false, false), "SLSA Build Level 2 declared, Level 2 measured from release.yml"},
		"Level 3 through the SLSA generator": {
			map[string]string{".github/workflows/release.yml": releaseSteps(cosignSignBlob+syftSBOM) + generatorCall},
			supplyChainPolicy(3, true, true),
			"SLSA Build Level 3 declared, Level 3 measured from release.yml; cosign signing in release.yml; SBOM generated in release.yml"},
		"Level 3 through a reusable workflow of the repository": {
			map[string]string{
				".github/workflows/release.yml": "on:\n  push:\n    tags: ['v*']\njobs:\n  build:\n    uses: ./.github/workflows/build.yml\n",
				".github/workflows/build.yml":   "on: workflow_call\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n" + directAttestation,
			},
			supplyChainPolicy(3, false, false), "Level 3 measured from release.yml"},
		"a measured level above the declared one": {
			map[string]string{".github/workflows/release.yml": releaseSteps(directAttestation)},
			supplyChainPolicy(1, false, false), "SLSA Build Level 1 declared, Level 2 measured"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			line, err := auditSupplyChainAt(context.Background(), supplyChainRepo(t, tc.files), tc.policy)
			if err != nil {
				t.Fatalf("AuditSupplyChain: %v", err)
			}
			if !strings.HasPrefix(line, "[PASS] Supply chain (HISS-11): ") || !strings.Contains(line, tc.want) ||
				!strings.Contains(line, "published attestations and signatures were not checked") {
				t.Fatalf("pass line = %q; want %q and the scope of the measurement", line, tc.want)
			}
		})
	}
}

// Negative: a declaration above the measurement fails, naming the declared level, the
// measured one and the workflow read (#330).
func TestAuditSupplyChainFailsDeclarationsAboveTheMeasurement(t *testing.T) {
	cases := map[string]struct {
		files  map[string]string
		policy *config.ResolvedPolicy
		want   []string
	}{
		"Level 3 declared over a direct attestation": {
			map[string]string{".github/workflows/release.yml": releaseSteps(directAttestation)},
			supplyChainPolicy(3, false, false),
			[]string{"declares SLSA Build Level 3 but the workflows reach Level 2 (.github/workflows/release.yml)", "isolated reusable workflow"}},
		"Level 3 declared over another repository's reusable workflow": {
			map[string]string{".github/workflows/release.yml": "on: push\njobs:\n  build:\n    uses: acme/shared/.github/workflows/build.yml@v1\n"},
			supplyChainPolicy(3, false, false),
			[]string{"reach Level 0", "Not credited: release.yml: acme/shared/.github/workflows/build.yml@v1: a reusable workflow in another repository is not read"}},
		"enforce_cosign without a cosign signing step": {
			map[string]string{".github/workflows/release.yml": releaseSteps(directAttestation + "      - uses: sigstore/cosign-installer@v4.1.2\n")},
			supplyChainPolicy(2, true, false),
			[]string{"policy sets enforce_cosign but no workflow signs with cosign"}},
		"require_sbom without an SBOM step": {
			map[string]string{".github/workflows/release.yml": releaseSteps(directAttestation)},
			supplyChainPolicy(2, false, true),
			[]string{"policy sets require_sbom but no workflow generates an SBOM"}},
		"every shortfall at once": {
			map[string]string{".github/workflows/release.yml": releaseSteps("      - run: make dist\n")},
			supplyChainPolicy(2, true, true),
			[]string{"declares SLSA Build Level 2 but the workflows reach Level 0. Level 2 needs", "enforce_cosign", "require_sbom"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := auditSupplyChainAt(context.Background(), supplyChainRepo(t, tc.files), tc.policy)
			if err == nil {
				t.Fatal("AuditSupplyChain passed; want a failure")
			}
			for i := 0; i < len(tc.want); i++ {
				if !strings.HasPrefix(err.Error(), "[FAIL] Supply chain (HISS-11): ") || !strings.Contains(err.Error(), tc.want[i]) {
					t.Fatalf("failure = %q; want it to contain %q", err, tc.want[i])
				}
			}
		})
	}
}

// Boundary: under Level 0 nothing is read. Without a workflow nothing can be published, so Level 1 does not apply, and with an unsigned release
// it fails.
func TestAuditSupplyChainBoundaries(t *testing.T) {
	bare := map[string]string{"README.md": "x\n"}
	if line, err := auditSupplyChainAt(context.Background(), supplyChainRepo(t, bare), supplyChainPolicy(0, false, false)); err != nil ||
		!strings.Contains(line, "declares SLSA Build Level 0, no cosign signing and no SBOM") {
		t.Fatalf("Level 0 without a workflow = %q, %v; want a pass", line, err)
	}
	if line, err := auditSupplyChainAt(context.Background(), supplyChainRepo(t, bare), supplyChainPolicy(1, false, false)); err != nil ||
		!strings.Contains(line, "not applicable: no artifacts") || !strings.Contains(line, "What the policy declares (SLSA Build Level 1) applies as soon as one has") {
		t.Fatalf("Level 1 without a workflow = %q, %v; want a pass that says why", line, err)
	}
	if _, err := auditSupplyChainAt(context.Background(), supplyChainRepo(t, unsignedRelease), supplyChainPolicy(1, false, false)); err == nil ||
		!strings.Contains(err.Error(), "declares SLSA Build Level 1 but the workflows reach Level 0. Level 1 needs") ||
		!strings.Contains(err.Error(), "the declaration applies, since this could publish an artifact: release.yml is called a release") {
		t.Fatalf("Level 1 with an unsigned release = %v; want a failure", err)
	}
}

// Boundary: an empty or malformed workflow fails closed, a policy that declares nothing reads none, and a nil context or policy is refused.
func TestAuditSupplyChainFailsClosed(t *testing.T) {
	malformed := map[string]string{
		"empty":     "",
		"malformed": "jobs: [unclosed\n",
	}
	for name, content := range malformed {
		t.Run(name, func(t *testing.T) {
			root := supplyChainRepo(t, map[string]string{".github/workflows/release.yml": content})
			_, err := auditSupplyChainAt(context.Background(), root, supplyChainPolicy(1, false, false))
			if err == nil || !strings.Contains(err.Error(), "cannot measure the workflows: workflow release.yml") {
				t.Fatalf("AuditSupplyChain(%s workflow) = %v; want a closed failure naming the workflow", name, err)
			}
			if _, err := auditSupplyChainAt(context.Background(), root, supplyChainPolicy(0, false, false)); err != nil {
				t.Fatalf("a policy declaring nothing read the %s workflow: %v", name, err)
			}
		})
	}
	//nolint:staticcheck // SA1012: a nil context is the refused input under test.
	if _, err := auditSupplyChainAt(nil, t.TempDir(), supplyChainPolicy(0, false, false)); err == nil {
		t.Fatal("AuditSupplyChain(nil context) passed; want a failure")
	}
	if _, err := auditSupplyChainAt(context.Background(), t.TempDir(), nil); err == nil {
		t.Fatal("AuditSupplyChain(nil policy) passed; want a failure")
	}
}

// HISS-20: the HISS-11 workflow fixtures .config/hiss/coverage.yaml attributes to this gate
// replay in both directions under a policy declaring Level 3 and cosign signing. Positive
// fixtures fail it, negative ones pass, and gap fixtures pass although they release nothing
// attested: the gap the catalog records.
func TestAuditSupplyChainReplaysTheHISS11Fixtures(t *testing.T) {
	buckets := map[string]bool{"positive": true, "negative": false, "gap": false}
	for bucket, wantFail := range buckets {
		entries, err := os.ReadDir(filepath.Join(hiss11Fixtures, bucket))
		if err != nil || len(entries) == 0 {
			t.Fatalf("read %s fixtures: %d entries, %v", bucket, len(entries), err)
		}
		for i := 0; i < len(entries); i++ {
			data, err := os.ReadFile(filepath.Join(hiss11Fixtures, bucket, entries[i].Name()))
			if err != nil {
				t.Fatal(err)
			}
			root := supplyChainRepo(t, map[string]string{".github/workflows/" + entries[i].Name(): string(data)})
			_, err = auditSupplyChainAt(context.Background(), root, supplyChainPolicy(3, true, false))
			if (err != nil) != wantFail {
				t.Errorf("%s/%s: AuditSupplyChain error = %v; want failure %t", bucket, entries[i].Name(), err, wantFail)
			}
		}
	}
}

// supplyChainToday is the day the exception cases judge expiry against.
var supplyChainToday = time.Date(2026, time.October, 6, 12, 0, 0, 0, time.UTC)

// supplyChainEntry is a HISS-11 exceptions entry for the workflow path, expiring on expires.
func supplyChainEntry(path, expires string) config.Exception {
	return config.Exception{Rule: config.ExceptionRuleSupplyChain, Path: path, Category: "D",
		Reason: "release provenance not yet built by an isolated Level 3 builder", Expires: expires}
}

// auditWithEntries runs the gate over files under policy with the exceptions list entries.
func auditWithEntries(t *testing.T, files map[string]string, policy *config.ResolvedPolicy, entries ...config.Exception) (string, error) {
	t.Helper()
	return AuditSupplyChain(context.Background(), SupplyChainOptions{
		Root: supplyChainRepo(t, files), Policy: policy, Exceptions: entries, Today: supplyChainToday,
	})
}

// A HISS-11 entry of the exceptions list declares the gap the measurement finds (#330).
// Positive: a live entry naming the workflow the measurement read passes, printing the entry's
// expiry and reason with the declared and measured level; with no workflow writing provenance,
// an entry for the release workflow still to be added declares the gap, cosign and SBOM
// shortfalls included. Boundary: the entry still holds on its expires day.
func TestAuditSupplyChainPassesADeclaredGap(t *testing.T) {
	release := map[string]string{".github/workflows/release.yml": releaseSteps(directAttestation)}
	cases := map[string]struct {
		files  map[string]string
		policy *config.ResolvedPolicy
		entry  config.Exception
		want   []string
	}{
		"Level 2 measured, Level 3 declared": {release, supplyChainPolicy(3, false, false),
			supplyChainEntry(".github/workflows/release.yml", "2026-12-31"),
			[]string{"declared gap, excepted until 2026-12-31 by the exceptions entry (rule HISS-11, .github/workflows/release.yml): " +
				"release provenance not yet built", "policy declares SLSA Build Level 3 but the workflows reach Level 2 (.github/workflows/release.yml)"}},
		"no provenance workflow yet": {unsignedRelease, supplyChainPolicy(3, true, true),
			supplyChainEntry(".github/workflows/release.yml", "2026-12-31"),
			[]string{"reach Level 0", "enforce_cosign", "require_sbom"}},
		"an entry on its expires day": {release, supplyChainPolicy(3, false, false),
			supplyChainEntry(".github/workflows/release.yml", "2026-10-06"), []string{"excepted until 2026-10-06"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := auditWithEntries(t, tc.files, tc.policy, tc.entry)
			if err != nil {
				t.Fatalf("AuditSupplyChain: %v", err)
			}
			if !strings.HasPrefix(out, "[PASS] Supply chain (HISS-11): declared gap") || !strings.HasSuffix(out, supplyChainScope) {
				t.Fatalf("output = %q; want the declared-gap pass line and the measurement's scope", out)
			}
			for i := 0; i < len(tc.want); i++ {
				if !strings.Contains(out, tc.want[i]) {
					t.Fatalf("output = %q; want it to contain %q", out, tc.want[i])
				}
			}
		})
	}
}

// Negative: an expired entry fails like a missing one, naming its expiry; an entry naming
// another workflow than the one the measurement read, or one with no gap to excuse, is stale and
// fails; a malformed entry fails the gate before anything is measured.
func TestAuditSupplyChainRefusesExpiredStaleAndMalformedEntries(t *testing.T) {
	release := map[string]string{".github/workflows/release.yml": releaseSteps(directAttestation)}
	cases := map[string]struct {
		policy *config.ResolvedPolicy
		entry  config.Exception
		want   []string
	}{
		"an expired entry": {supplyChainPolicy(3, false, false), supplyChainEntry(".github/workflows/release.yml", "2026-10-05"),
			[]string{"reach Level 2", "the exceptions entry (rule HISS-11, .github/workflows/release.yml) expired on 2026-10-05"}},
		"an entry for another workflow": {supplyChainPolicy(3, false, false), supplyChainEntry(".github/workflows/publish.yml", "2026-12-31"),
			[]string{"for .github/workflows/publish.yml excuse no gap, because the measurement read .github/workflows/release.yml",
				"no exceptions entry declares the gap above"}},
		"an entry with no gap to excuse": {supplyChainPolicy(2, false, false), supplyChainEntry(".github/workflows/release.yml", "2026-12-31"),
			[]string{"excuse no gap, because the workflows meet every declaration; remove them"}},
		"an entry under a policy declaring nothing": {supplyChainPolicy(0, false, false), supplyChainEntry(".github/workflows/release.yml", "2026-12-31"),
			[]string{"because the policy declares no supply-chain control"}},
		"a malformed entry": {supplyChainPolicy(3, false, false),
			config.Exception{Rule: config.ExceptionRuleSupplyChain, Glob: ".github/workflows/*.yml", Reason: "globbed", Category: "A", Expires: "2026-12-31"},
			[]string{"rule HISS-11 must name one file by path, not a glob"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := auditWithEntries(t, release, tc.policy, tc.entry)
			if err == nil {
				t.Fatalf("AuditSupplyChain passed:\n%s", out)
			}
			for i := 0; i < len(tc.want); i++ {
				if !strings.Contains(err.Error(), tc.want[i]) {
					t.Fatalf("failure = %q; want it to contain %q", err, tc.want[i])
				}
			}
		})
	}
}

// The entry adoption records for a gap (supplyChainException) is one the validator accepts and
// the gate reads as declaring that gap: its path is the workflow the measurement read, its reason
// one line naming the shortfalls and the guide, and its expiry the latest the list allows.
func TestNewSupplyChainExceptionDeclaresTheGap(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"a Level 2 release":      {".github/workflows/publish.yml": releaseSteps(directAttestation)},
		"no provenance workflow": unsignedRelease,
	} {
		t.Run(name, func(t *testing.T) {
			root := supplyChainRepo(t, files)
			declared := supplyChainPolicy(3, true, true)
			gap, err := measureSupplyChainGap(context.Background(), root, declared.SupplyChain)
			if err != nil || len(gap.Shortfalls) != 3 {
				t.Fatalf("measureSupplyChainGap = %+v, %v; want three shortfalls", gap, err)
			}
			entry := newSupplyChainException(gap, supplyChainToday)
			if err := config.ValidateExceptions([]config.Exception{entry}, supplyChainToday); err != nil {
				t.Fatalf("adoption's entry %+v refused: %v", entry, err)
			}
			if entry.Expires != "2027-01-04" || !strings.Contains(entry.Reason, "SLSA Build Level 3 declared") ||
				!strings.Contains(entry.Reason, supplyChainGuide) {
				t.Fatalf("entry = %+v; want the latest expiry and a reason naming the gap and the guide", entry)
			}
			out, err := AuditSupplyChain(context.Background(), SupplyChainOptions{Root: root, Policy: declared,
				Exceptions: []config.Exception{entry}, Today: supplyChainToday})
			if err != nil || !strings.Contains(out, "declared gap") {
				t.Fatalf("the gate did not read adoption's entry as declaring the gap: %q, %v", out, err)
			}
		})
	}
}

// TestAuditSupplyChainReplaysImageRefFixtures replays the HISS-11 container image fixtures across
// go, python, rust, c, typescript, dockerfile and compose through AuditSupplyChain (HISS-20).
func TestAuditSupplyChainReplaysImageRefFixtures(t *testing.T) {
	const rootDir = "../../.config/hiss/testdata/HISS-11"
	langs := []string{"go", "python", "rust", "c", "typescript", "dockerfile", "compose"}
	buckets := map[string]bool{"positive": true, "negative": false, "gap": false}
	for _, lang := range langs {
		for bucket, wantFail := range buckets {
			dir := filepath.Join(rootDir, lang, bucket)
			entries := imageRefFixtureEntries(dir)
			for i := 0; i < len(entries); i++ {
				name := entries[i].Name()
				data, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				repo := supplyChainRepo(t, map[string]string{name: string(data)})
				_, err = auditSupplyChainAt(context.Background(), repo, supplyChainPolicy(0, false, false))
				if (err != nil) != wantFail {
					t.Errorf("%s/%s/%s: AuditSupplyChain error = %v; want failure %t", lang, bucket, name, err, wantFail)
				}
			}
		}
	}
}

func imageRefFixtureEntries(dir string) []os.DirEntry {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	fixtures := make([]os.DirEntry, 0, len(entries))
	for i := 0; i < len(entries); i++ {
		if entries[i].Name() != "missing-lockfile-entry.go" {
			fixtures = append(fixtures, entries[i])
		}
	}
	return fixtures
}

func TestAuditSupplyChainImageRefsBaselineAndExceptions_3D(t *testing.T) {
	policy := supplyChainPolicy(0, false, false)
	floating := map[string]string{"Dockerfile": "FROM golang:1.27-alpine\n"}

	root := supplyChainRepo(t, floating)
	if _, err := auditSupplyChainAt(t.Context(), root, policy); err == nil || !strings.Contains(err.Error(), "golang:1.27-alpine") {
		t.Fatalf("expected unpinned Dockerfile image to fail AuditSupplyChain, got: %v", err)
	}

	liveEntry := supplyChainEntry("Dockerfile", "2026-12-31")
	if out, err := AuditSupplyChain(t.Context(), SupplyChainOptions{
		Root: root, Policy: policy, Exceptions: []config.Exception{liveEntry}, Today: supplyChainToday,
	}); err != nil {
		t.Fatalf("live HISS-11 exception for Dockerfile failed: %v\n%s", err, out)
	}

	expiredEntry := supplyChainEntry("Dockerfile", "2026-10-05")
	if _, err := AuditSupplyChain(t.Context(), SupplyChainOptions{
		Root: root, Policy: policy, Exceptions: []config.Exception{expiredEntry}, Today: supplyChainToday,
	}); err == nil || !strings.Contains(err.Error(), "expired on 2026-10-05") {
		t.Fatalf("expected expired HISS-11 exception for Dockerfile to fail, got: %v", err)
	}

	mustWrite(t, filepath.Join(root, ".standards-baseline.json"),
		`{"version":1,"total_infractions":1,"infractions":[{"rule_id":"HISS-11","file_path":"Dockerfile","line_number":1,"message":"golang:1.27-alpine","fingerprint":"Dockerfile:HISS-11:image:golang:1.27-alpine"}]}`)
	if out, err := auditSupplyChainAt(t.Context(), root, policy); err != nil {
		t.Fatalf("baselined HISS-11 image finding should pass: %v\n%s", err, out)
	}

	cleanRoot := supplyChainRepo(t, map[string]string{
		"Dockerfile":               "FROM scratch\n",
		".standards-baseline.json": `{"version":1,"total_infractions":1,"infractions":[{"rule_id":"HISS-11","file_path":"Dockerfile","line_number":1,"message":"golang:1.27-alpine","fingerprint":"Dockerfile:HISS-11:image:golang:1.27-alpine"}]}`,
	})
	out, err := auditSupplyChainAt(t.Context(), cleanRoot, policy)
	if err != nil || !strings.Contains(out, "stale HISS-11 baseline entry") {
		t.Fatalf("expected stale HISS-11 baseline entry warning on pass, got out=%q err=%v", out, err)
	}
}

func TestAuditSupplyChainUnresolvableAndHelmTemplates_3D(t *testing.T) {
	policy := supplyChainPolicy(0, false, false)
	assertUnresolvableImageRefsPass(t, policy)
	assertMixedImageRefsFail(t, policy)
	assertUnresolvableImageRefPreviewBound(t, policy)
}

func assertUnresolvableImageRefsPass(t *testing.T, policy *config.ResolvedPolicy) {
	t.Helper()
	// Positive: unresolvable references only (including Helm printf digest template) pass and emit [INFO] with count.
	unresolvableRepo := supplyChainRepo(t, map[string]string{
		"Dockerfile": "ARG BASE_IMAGE=alpine:3.19\nFROM ${BASE_IMAGE}\n",
		"deploy/helm/templates/deployment.yaml": "spec:\n  containers:\n" +
			"    - image: {{ printf \"%s@%s\" .Values.x.image.repository .Values.x.image.digest }}\n" +
			"    - image: \"{{ printf \\\"%s@%s\\\" .Values.y.image.repository .Values.y.image.digest }}\"\n",
		".github/workflows/ci.yml": "jobs:\n  test:\n    container: ${{ inputs.container }}\n",
	})
	out, err := auditSupplyChainAt(t.Context(), unresolvableRepo, policy)
	if err != nil {
		t.Fatalf("unresolvable-only references must not block AuditSupplyChain: %v\n%s", err, out)
	}
	wantInfo := "[INFO] HISS-11 image references not verified: 4 unresolvable (template, variable or link outside the repository); first 5:"
	if !strings.Contains(out, wantInfo) {
		t.Fatalf("expected [INFO] summary line %q in output, got:\n%s", wantInfo, out)
	}
}

func assertMixedImageRefsFail(t *testing.T, policy *config.ResolvedPolicy) {
	t.Helper()
	// Negative: mixed resolvable floating reference + unresolvable references blocks on resolvable only and counts unresolvable in [INFO].
	mixedRepo := supplyChainRepo(t, map[string]string{
		"Dockerfile":                            "FROM golang:1.27-alpine\n",
		"deploy/helm/templates/deployment.yaml": "spec:\n  containers:\n    - image: {{ printf \"%s@%s\" .Values.x.image.repository .Values.x.image.digest }}\n",
		".github/workflows/ci.yml":              "jobs:\n  test:\n    container: ${{ inputs.container }}\n",
	})
	mixedOut, err := auditSupplyChainAt(t.Context(), mixedRepo, policy)
	if err == nil {
		t.Fatalf("expected mixed repo with resolvable floating reference to fail, got pass:\n%s", mixedOut)
	}
	for _, want := range []string{
		"golang:1.27-alpine",
		`praetorctl baseline --record-image-refs --reason "<why>"`,
		"[INFO] HISS-11 image references not verified: 2 unresolvable (template, variable or link outside the repository); first 5:",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("mixed audit error missing %q:\n%s", want, err.Error())
		}
	}
	if strings.Contains(err.Error(), "[FAIL] Supply chain (HISS-11): deploy/helm") ||
		strings.Contains(err.Error(), "[FAIL] Supply chain (HISS-11): .github/workflows/ci.yml") {
		t.Errorf("unresolvable reference was formatted as [FAIL]:\n%s", err.Error())
	}
}

func assertUnresolvableImageRefPreviewBound(t *testing.T, policy *config.ResolvedPolicy) {
	t.Helper()
	// Boundary: more than 5 unresolvable references reports total count 6 and lists only first 5.
	sixUnresolvable := supplyChainRepo(t, map[string]string{
		"deploy/helm/templates/deployment.yaml": strings.Join([]string{
			"spec:",
			"  containers:",
			"    - image: {{ .Values.img1 }}",
			"    - image: {{ .Values.img2 }}",
			"    - image: {{ .Values.img3 }}",
			"    - image: {{ .Values.img4 }}",
			"    - image: {{ .Values.img5 }}",
			"    - image: {{ .Values.img6 }}",
		}, "\n") + "\n",
	})
	sixOut, err := auditSupplyChainAt(t.Context(), sixUnresolvable, policy)
	if err != nil {
		t.Fatalf("6 unresolvable references must pass: %v\n%s", err, sixOut)
	}
	if !strings.Contains(sixOut, "[INFO] HISS-11 image references not verified: 6 unresolvable (template, variable or link outside the repository); first 5:") ||
		!strings.Contains(sixOut, "img5") || strings.Contains(sixOut, "img6") {
		t.Fatalf("expected 6 counted and only first 5 listed in [INFO], got:\n%s", sixOut)
	}
}

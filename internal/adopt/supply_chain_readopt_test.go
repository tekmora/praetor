package adopt

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/forge"
)

// readoptManifest is a manifest an older engine wrote: no exceptions list at all.
const readoptManifest = "---\nversion: 1\nrepository:\n  owner: acme\n  name: readopt\nprofiles:\n  - framework\nfacets:\n  - security:high\n"

// gapSession returns a session whose supply-chain measurement is already resolved to entry, as
// supplyChainException caches it for the run.
func gapSession(t *testing.T, entry *config.Exception) *adoptSession {
	t.Helper()
	repo := t.TempDir()
	s := &adoptSession{repoPath: repo, report: &AdoptReport{}, opts: AdoptOptions{Path: repo}}
	s.supplyChain.resolved, s.supplyChain.entry = true, entry
	return s
}

// measuredGap is the entry a first adoption records for a repository without a release workflow.
func measuredGap() *config.Exception {
	entry := newSupplyChainException(supplyChainGap{}, time.Date(2026, 10, 13, 0, 0, 0, 0, time.UTC))
	return &entry
}

// readoptedManifest returns manifest with the exceptions the re-adoption records, written through
// the manifest writer the run uses (setManifestExceptions).
func readoptedManifest(t *testing.T, s *adoptSession, manifest string) string {
	t.Helper()
	decoded, err := config.DecodeManifest([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	next, _ := s.withSupplyChainException(t.Context(), decoded.Exceptions)
	out, err := setManifestExceptions(t.Context(), []byte(manifest), next)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// Positive (#1069): a manifest without a HISS-11 entry gets the one a first adoption records,
// after the entries it already declares, and the manifest writer keeps the rest of the file.
func TestWithSupplyChainException_Positive_ReadoptionRecordsTheGap(t *testing.T) {
	linter := config.Exception{Rule: "declared-linters", Tool: "gitleaks", Reason: "r", Category: "A", Expires: "2027-01-11"}
	got, recorded := gapSession(t, measuredGap()).withSupplyChainException(t.Context(), []config.Exception{linter})
	if recorded == nil || len(got) != 2 || !reflect.DeepEqual(got[0], linter) || got[1].Rule != config.ExceptionRuleSupplyChain {
		t.Fatalf("exceptions %+v, recorded %+v; want the linter entry then the HISS-11 entry", got, recorded)
	}
	if note := supplyChainExceptionNote(*recorded); !strings.Contains(note, "recorded rule HISS-11") {
		t.Fatalf("report note %q", note)
	}
	text := readoptedManifest(t, gapSession(t, measuredGap()), readoptManifest)
	if !strings.Contains(text, "rule: HISS-11") || !strings.HasPrefix(text, "---\nversion: 1") {
		t.Fatalf("the re-adopted manifest declares no HISS-11 entry or lost its head:\n%s", text)
	}
}

// Negative: an entry the manifest declares stands, renewed or narrowed by hand, and workflows that
// meet the declared supply chain record nothing.
func TestWithSupplyChainException_Negative_DeclaredEntryOrNoGap(t *testing.T) {
	own := config.Exception{Rule: config.ExceptionRuleSupplyChain, Path: ".github/workflows/ship.yml", Reason: "own", Category: "A", Expires: "2026-12-01"}
	if got, recorded := gapSession(t, measuredGap()).withSupplyChainException(t.Context(), []config.Exception{own}); recorded != nil || len(got) != 1 || !reflect.DeepEqual(got[0], own) {
		t.Fatalf("declared entry replaced: %+v, %+v", got, recorded)
	}
	if got, recorded := gapSession(t, nil).withSupplyChainException(t.Context(), nil); recorded != nil || len(got) != 0 {
		t.Fatalf("no gap recorded %+v, %+v", got, recorded)
	}
}

// Boundary: a second re-adoption over the manifest the first wrote records nothing more, and a
// manifest without the gap measured is left byte for byte.
func TestWithSupplyChainException_Boundary_Idempotent(t *testing.T) {
	once := readoptedManifest(t, gapSession(t, measuredGap()), readoptManifest)
	decoded, err := config.DecodeManifest([]byte(once))
	if err != nil {
		t.Fatal(err)
	}
	if _, recorded := gapSession(t, measuredGap()).withSupplyChainException(t.Context(), decoded.Exceptions); recorded != nil {
		t.Fatalf("a second re-adoption records another entry: %+v", recorded)
	}
	if got := readoptedManifest(t, gapSession(t, nil), readoptManifest); got != readoptManifest {
		t.Fatalf("a manifest with no gap was rewritten:\n%s", got)
	}
}

// publisherWorkflow is a workflow whose job may write packages.
const publisherWorkflow = "on: push\npermissions:\n  packages: write\njobs:\n  a:\n    steps:\n      - run: make\n"

// adoptedUnderSecurityHigh adopts a repository whose one workflow is ci.yml, with the supply chain that the engine's own security:high declares.
func adoptedUnderSecurityHigh(t *testing.T, name, workflow string) (repoPath, source string) {
	t.Helper()
	repoPath = newTestRepo(t, name)
	mustWrite(t, filepath.Join(repoPath, ".github", "workflows", "ci.yml"), workflow)
	source = newCatalogLockSource(t, &config.Manifest{Version: 1, Profiles: []string{"framework", "template-seed"},
		Facets: config.DefaultFacets()}, map[string]string{"security:high": mustRead(t, filepath.Join("..", "..", ".config", "archetypes", "facets", "security-high.yaml"))})
	if _, err := Adopt(t.Context(), AdoptOptions{LockSourceRoot: source, Path: repoPath, Facets: config.DefaultFacets()}); err != nil {
		t.Fatalf("first adoption: %v", err)
	}
	return repoPath, source
}

// Positive, through Adopt (#1069): a re-adoption over a manifest without the HISS-11 entry the
// first adoption recorded, as an older engine wrote it, records the entry again and says so.
func TestAdopt_Readoption_RecordsTheSupplyChainGap(t *testing.T) {
	repoPath, source := adoptedUnderSecurityHigh(t, "readopt-supply-chain", publisherWorkflow)
	full := filepath.Join(repoPath, manifestFile)
	adopted := mustRead(t, full)
	at := strings.Index(adopted, "\nexceptions:")
	if at < 0 {
		t.Fatalf("the first adoption recorded no HISS-11 entry:\n%s", adopted)
	}
	mustWrite(t, full, adopted[:at+1])
	rep := readoptWith(t, repoPath, source, AdoptOptions{Force: true})
	if !strings.Contains(mustRead(t, full), "rule: HISS-11") || !hasWarningContaining(rep, "declared no HISS-11 exception") {
		t.Fatalf("re-adoption did not record the gap: %v\n%s", rep.Warnings, mustRead(t, full))
	}
}

// #1154: an entry that an earlier adoption recorded for a release workflow nobody added is stale now, so a re-adoption takes it out and says so.
// Negative: an entry in the repository's own words stays, and so does adoption's own one when a workflow can publish or when it excuses an image.
func TestWithoutIdleSupplyChainException(t *testing.T) {
	own := newSupplyChainException(supplyChainGap{}, supplyChainToday)
	build := newSupplyChainException(supplyChainGap{Measured: forge.ProvenanceMeasurement{LevelWorkflow: "build.yml"}}, time.Now())
	hand := supplyChainEntry(own.Path, own.Expires)
	publisher := map[string]string{".github/workflows/images.yml": publisherWorkflow}
	for name, tc := range map[string]struct {
		files map[string]string
		entry config.Exception
		gone  bool
		dry   bool
	}{
		"nothing published":   {map[string]string{".github/workflows/ci.yml": checkWorkflow}, own, true, false},
		"a dry run":           {map[string]string{".github/workflows/ci.yml": checkWorkflow}, own, true, true},
		"a hand-written one":  {map[string]string{".github/workflows/ci.yml": checkWorkflow}, hand, false, false},
		"the workflow exists": {map[string]string{build.Path: checkWorkflow}, build, true, false},
		"an image it excuses": {map[string]string{build.Path: strings.Replace(checkWorkflow, "    steps:", "    container: ghcr.io/acme/build:latest\n    steps:", 1)}, build, false, false},
		"another publisher":   {publisher, own, false, false},
		"unreadable":          {map[string]string{".github/workflows/ci.yml": "jobs: [unclosed\n"}, own, false, false},
	} {
		s := &adoptSession{repoPath: supplyChainRepo(t, tc.files), report: &AdoptReport{DebtBreakdown: map[string]int{}}}
		s.opts.DryRun = tc.dry
		next, idle := s.withoutIdleSupplyChainException(t.Context(), []config.Exception{{Rule: "HISS-10"}, tc.entry})
		if idle != tc.gone || (len(next) == 1) != tc.gone || (len(s.report.Warnings) == 1) != tc.gone {
			t.Errorf("%s: gone %t, %d entries, warnings %q", name, idle, len(next), s.report.Warnings)
		}
		if said := strings.Join(s.report.Warnings, ""); strings.Contains(said, "would be removed") != tc.dry {
			t.Errorf("%s: %s", name, said)
		}
	}
}

// Planted (review of #1154): the run measured a gap before it wrote its workflows, and the reconciliation took the entry out as idle and put the
// measured one back. Both directions: after the workflows are written, a repository without a publisher keeps no entry, and one with a publisher
// gets one although none was measured before.
func TestReconcileDeclaredLinterManifest_MeasuresTheWrittenWorkflows(t *testing.T) {
	for name, tc := range map[string]struct {
		workflow string
		before   *config.Exception
		want     bool
	}{
		"limited by this run": {checkWorkflow, measuredGap(), false},
		"written by this run": {publisherWorkflow, nil, true},
	} {
		repo, source := adoptedUnderSecurityHigh(t, "written-workflows", tc.workflow)
		full := filepath.Join(repo, manifestFile)
		manifest, _, _ := strings.Cut(mustRead(t, full), "\nexceptions:")
		s := gapSession(t, tc.before)
		s.repoPath, s.opts.Path, s.opts.LockSourceRoot = repo, repo, source
		manifest += "\n"
		if tc.before != nil {
			manifest = readoptedManifest(t, s, manifest)
		}
		mustWrite(t, full, manifest)
		if err := s.reconcileDeclaredLinterManifest(t.Context(), full, []byte(manifest), nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.Contains(mustRead(t, full), "rule: HISS-11"); got != tc.want {
			t.Errorf("%s: entry %t, want %t; warnings %q\n%s", name, got, tc.want, s.report.Warnings, mustRead(t, full))
		}
	}
}

// Planted (review of #1154): the use for an image was asked for the first entry alone, and every entry of adoption went with it. Each one is judged
// by its own use, in both orders, and each one that goes is named.
func TestWithoutIdleSupplyChainException_EachEntry(t *testing.T) {
	idle := newSupplyChainException(supplyChainGap{}, time.Now())
	used := newSupplyChainException(supplyChainGap{Measured: forge.ProvenanceMeasurement{LevelWorkflow: "build.yml"}}, time.Now())
	image := strings.Replace(checkWorkflow, "    steps:", "    container: ghcr.io/acme/build:latest\n    steps:", 1)
	for name, entries := range map[string][]config.Exception{"idle first": {idle, used}, "used first": {used, idle}} {
		s := &adoptSession{repoPath: supplyChainRepo(t, map[string]string{used.Path: image}), report: &AdoptReport{DebtBreakdown: map[string]int{}}}
		next, changed := s.withoutIdleSupplyChainException(t.Context(), entries)
		if said := strings.Join(s.report.Warnings, ""); !changed || len(next) != 1 || next[0].Path != used.Path || len(s.report.Warnings) != 1 || !strings.Contains(said, idle.Path) {
			t.Errorf("%s: %t, left %+v, warnings %q", name, changed, next, s.report.Warnings)
		}
	}
}

package dogfood

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/config"
)

// TestMain removes the package's shared fixtures once every test has run.
func TestMain(m *testing.M) {
	code := m.Run()
	if err := removeSharedFixtures(); err != nil {
		fmt.Fprintf(os.Stderr, "remove shared dogfood fixtures: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

// sharedFolder makes the folder that holds what the package builds once for all of its tests.
var sharedFolder = sync.OnceValues(func() (string, error) { return os.MkdirTemp("", "praetor-dogfood-shared-") })

func removeSharedFixtures() error {
	root, err := sharedFolder()
	return errors.Join(err, os.RemoveAll(root))
}

// loopTemplate is one verified public-loop run that the package builds once and never
// hands out: callers receive copies of its evidence directory and of its report.
type loopTemplate struct {
	evidence string
	report   *PublicLoopReport
}

// loopTemplates caches templates by the content of the upstream they adopted. The mutex is held
// for the whole build, so a second caller waits for the first run instead of starting its own; a
// build that fails stores nothing and fails its own test.
var loopTemplates = struct {
	sync.Mutex
	byUpstream map[string]*loopTemplate
}{byUpstream: map[string]*loopTemplate{}}

// sharedLoopTemplate returns the template for an upstream that holds files, building it with
// runAdoptedLoop on first use. The build installs the git shim with t.Setenv, so its callers
// stay serial.
func sharedLoopTemplate(t *testing.T, files map[string]string) *loopTemplate {
	t.Helper()
	loopTemplates.Lock()
	defer loopTemplates.Unlock()
	key := publicTree(files).digest()[:12] // short: Windows bounds the length of a path below it
	if template, ok := loopTemplates.byUpstream[key]; ok {
		return template
	}
	root, err := sharedFolder()
	if err != nil {
		t.Fatal(err)
	}
	evidence := filepath.Join(root, key, "evidence")
	template := &loopTemplate{evidence: evidence, report: runAdoptedLoop(t, files, evidence)}
	loopTemplates.byUpstream[key] = template
	return template
}

// runAdoptedLoop applies Praetor to an upstream that holds files through RunPublicLoop, its
// evidence under artifactDir, and returns the verified report.
func runAdoptedLoop(t *testing.T, files map[string]string, artifactDir string) *PublicLoopReport {
	t.Helper()
	opts, _ := publicLoopFixture(t, files)
	opts.Apply = true
	opts.ArtifactDir = artifactDir
	report, err := RunPublicLoop(t.Context(), opts)
	if err != nil || !report.Verified {
		t.Fatalf("adoption failed: %v (%+v)", err, report)
	}
	return report
}

// copyLoopTemplate gives one test its own copy of the template's evidence directory,
// checkout included, and a report whose paths name that copy. The report is copied through
// its JSON form; the policy members JSON leaves out are restored from the template.
func copyLoopTemplate(t *testing.T, template *loopTemplate) *PublicLoopReport {
	t.Helper()
	evidence := filepath.Join(t.TempDir(), "evidence")
	copyFixtureTree(t, template.evidence, evidence)
	data, err := json.Marshal(template.report)
	if err != nil {
		t.Fatal(err)
	}
	rebased := strings.ReplaceAll(string(data), jsonStringContent(t, template.evidence), jsonStringContent(t, evidence))
	var report PublicLoopReport
	if err := json.Unmarshal([]byte(rebased), &report); err != nil {
		t.Fatal(err)
	}
	// A path the loop spelled differently from the template root would keep naming the
	// template, and a test changing that checkout would change every later copy.
	within := evidence + string(filepath.Separator)
	for _, path := range append([]string{report.RunDir}, reportCheckouts(&report)...) {
		if !strings.HasPrefix(path, within) {
			t.Fatalf("report copy names %s outside its copy %s", path, evidence)
		}
	}
	if err := restoreHiddenPolicies(&report, template.report); err != nil {
		t.Fatal(err)
	}
	return &report
}

func reportCheckouts(report *PublicLoopReport) []string {
	checkouts := make([]string, 0, len(report.Results))
	for i := range report.Results {
		checkouts = append(checkouts, report.Results[i].Checkout)
	}
	return checkouts
}

// restoreHiddenPolicies copies the effective policies' manifest and catalog artifacts, which
// config keeps out of JSON, from the template report into its copy. The scans read the
// manifest's declared HISS exceptions, so a copy without it would scan differently. Each copy
// gets its own manifest and artifact bytes: a test changing them must not change the template.
func restoreHiddenPolicies(copied, template *PublicLoopReport) error {
	if len(copied.Results) != len(template.Results) {
		return fmt.Errorf("report copy has %d results, template %d", len(copied.Results), len(template.Results))
	}
	for i := range template.Results {
		if len(copied.Results[i].Attempts) != len(template.Results[i].Attempts) {
			return fmt.Errorf("report copy result %d has %d attempts, template %d", i, len(copied.Results[i].Attempts), len(template.Results[i].Attempts))
		}
		source, target := &template.Results[i], &copied.Results[i]
		if source.Plan != nil {
			if target.Plan == nil {
				return fmt.Errorf("report copy result %d has no plan", i)
			}
			if err := restoreHiddenPolicy(target.Plan.EffectivePolicy, source.Plan.EffectivePolicy); err != nil {
				return fmt.Errorf("report copy result %d plan: %w", i, err)
			}
		}
		for j := range source.Attempts {
			if source.Attempts[j].Adoption == nil {
				continue
			}
			if target.Attempts[j].Adoption == nil {
				return fmt.Errorf("report copy result %d attempt %d has no adoption", i, j)
			}
			if err := restoreHiddenPolicy(target.Attempts[j].Adoption.EffectivePolicy, source.Attempts[j].Adoption.EffectivePolicy); err != nil {
				return fmt.Errorf("report copy result %d attempt %d: %w", i, j, err)
			}
		}
	}
	return nil
}

// restoreHiddenPolicy gives target its own copy of source's manifest, through the one text
// Praetor writes a manifest as and the one decoder that reads it back, and of the artifacts.
func restoreHiddenPolicy(target, source *config.EffectivePolicy) error {
	if target == nil || source == nil {
		return nil
	}
	target.Manifest = nil
	if source.Manifest != nil {
		data, err := config.RenderManifest(source.Manifest)
		if err != nil {
			return err
		}
		if target.Manifest, err = config.DecodeManifest(data); err != nil {
			return err
		}
	}
	target.CatalogArtifacts = make([]config.PolicyArtifact, len(source.CatalogArtifacts))
	for k, artifact := range source.CatalogArtifacts {
		artifact.Content = bytes.Clone(artifact.Content)
		target.CatalogArtifacts[k] = artifact
	}
	return nil
}

// copyFixtureTree copies src to dst, links included, then restores each entry's exact mode:
// os.CopyFS creates files at 0o666 and directories at 0o777 before the umask, while the
// public snapshot digest covers modes and the evidence directories are owner-only.
func copyFixtureTree(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
		t.Fatalf("copy fixture template: %v", err)
	}
	err := filepath.WalkDir(src, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		return os.Chmod(filepath.Join(dst, rel), info.Mode().Perm())
	})
	if err != nil {
		t.Fatalf("restore fixture template modes: %v", err)
	}
}

// Positive and boundary: two copies of one template are independent trees and reports, each
// confined to its own test directory, and each copy is the exact tree the loop verified (its
// snapshot digest equals the last attempt's), modes included.
func TestAdoptedPolicyFixtureCopiesAreIndependent(t *testing.T) {
	first, firstAnchor := adoptedPolicyFixture(t, 35, 40)
	second, _ := adoptedPolicyFixture(t, 35, 40)
	a, b := first.Results[0], second.Results[0]
	if a.Checkout == b.Checkout || !strings.HasPrefix(a.Checkout, first.Options.ArtifactDir) || !strings.HasPrefix(first.RunDir, first.Options.ArtifactDir) {
		t.Fatalf("copies share or escape their evidence directory: %s, %s (%s)", a.Checkout, b.Checkout, first.Options.ArtifactDir)
	}
	for _, item := range []PublicRepositoryResult{a, b} {
		tree, err := snapshotPublicTree(t.Context(), item.Checkout)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := tree.digest(), item.Attempts[len(item.Attempts)-1].TreeDigest; got != want {
			t.Fatalf("copied checkout digest %s, verified tree %s", got, want)
		}
	}
	requireApart(t, a.Checkout, b.Checkout)
	if firstAnchor.Policy != a.Plan.EffectivePolicy || firstAnchor.Policy.Manifest == nil || a.Plan.EffectivePolicy == b.Plan.EffectivePolicy {
		t.Fatal("anchor must alias its own copy's planned policy, manifest restored, never another copy's")
	}
	publicWrite(t, filepath.Join(a.Checkout, "only-first.go"), "package fixture\n", 0o600)
	if _, err := os.Stat(filepath.Join(b.Checkout, "only-first.go")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a write to one copy reached another: %v", err)
	}
	first.Results[0].Plan.EffectivePolicy.Sources[0].SHA256 = "changed"
	if second.Results[0].Plan.EffectivePolicy.Sources[0].SHA256 == "changed" {
		t.Fatal("a change to one report copy reached another")
	}
	assertHiddenPolicyCopied(t, a.Plan.EffectivePolicy, b.Plan.EffectivePolicy)
}

// requireApart refuses a file of first, its git objects included, that shares its storage with the same file of second: a test
// that damages an object would damage it for every other copy.
func requireApart(t *testing.T, first, second string) {
	t.Helper()
	objects := 0
	err := filepath.WalkDir(first, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || !entry.Type().IsRegular() {
			return walkErr
		}
		rel, err := filepath.Rel(first, path)
		if err != nil {
			return err
		}
		one, errOne := os.Stat(path)
		other, errOther := os.Stat(filepath.Join(second, rel))
		if err := errors.Join(errOne, errOther); err != nil {
			return err
		}
		if os.SameFile(one, other) {
			t.Errorf("two copies share the storage of %s", rel)
		}
		if strings.HasPrefix(filepath.ToSlash(rel), ".git/objects/") {
			objects++
		}
		return nil
	})
	if err != nil || objects == 0 {
		t.Fatalf("compare two copies: %v, %d git objects", err, objects)
	}
}

// assertHiddenPolicyCopied holds two copies' manifests and catalog artifacts equal in content
// and apart in storage: changing one copy's manifest or artifact bytes leaves the other as is.
func assertHiddenPolicyCopied(t *testing.T, first, second *config.EffectivePolicy) {
	t.Helper()
	if first.Manifest == second.Manifest || !reflect.DeepEqual(first.Manifest, second.Manifest) {
		t.Fatalf("copies must hold equal manifests apart: %p, %p", first.Manifest, second.Manifest)
	}
	first.Manifest.Repository.Name = "changed"
	if second.Manifest.Repository.Name == "changed" {
		t.Fatal("a change to one copy's manifest reached another")
	}
	if len(first.CatalogArtifacts) == 0 || !reflect.DeepEqual(first.CatalogArtifacts, second.CatalogArtifacts) {
		t.Fatalf("copies must carry the template's catalog artifacts: %d, %d", len(first.CatalogArtifacts), len(second.CatalogArtifacts))
	}
	first.CatalogArtifacts[0].Content[0] ^= 0xff
	if bytes.Equal(first.CatalogArtifacts[0].Content, second.CatalogArtifacts[0].Content) {
		t.Fatal("a change to one copy's artifact bytes reached another")
	}
}

// Negative and boundary: a copy whose shape differs from its template is refused rather than
// restored partially; matching empty reports restore nothing and pass.
func TestRestoreHiddenPoliciesRefusesMismatchedCopy(t *testing.T) {
	template := &PublicLoopReport{Results: []PublicRepositoryResult{{Attempts: []PublicAttempt{{}}}}}
	for _, copied := range []*PublicLoopReport{{}, {Results: []PublicRepositoryResult{{}}}} {
		if err := restoreHiddenPolicies(copied, template); err == nil {
			t.Fatalf("a copy shaped %+v was restored from %+v", copied, template)
		}
	}
	policy := &config.EffectivePolicy{}
	planned := &PublicLoopReport{Results: []PublicRepositoryResult{{Plan: &adopt.AdoptReport{EffectivePolicy: policy}}}}
	if err := restoreHiddenPolicies(&PublicLoopReport{Results: []PublicRepositoryResult{{}}}, planned); err == nil {
		t.Fatal("a copy without the template's plan was restored")
	}
	adopted := &PublicLoopReport{Results: []PublicRepositoryResult{{Attempts: []PublicAttempt{{Adoption: &adopt.AdoptReport{EffectivePolicy: policy}}}}}}
	if err := restoreHiddenPolicies(&PublicLoopReport{Results: []PublicRepositoryResult{{Attempts: []PublicAttempt{{}}}}}, adopted); err == nil {
		t.Fatal("a copy without the template's adoption was restored")
	}
	if err := restoreHiddenPolicies(&PublicLoopReport{}, &PublicLoopReport{}); err != nil {
		t.Fatalf("matching empty reports refused: %v", err)
	}
}

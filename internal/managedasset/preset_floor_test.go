// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package managedasset

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	markdownassets "github.com/cordanaLLM/praetor/tools/markdownlint"
)

// maxRangeBranches bounds evaluation of disjunctive ranges (HISS-02).
const maxRangeBranches = 16

// maxLockedPackages bounds iteration over locked package entries (HISS-02).
const maxLockedPackages = 8192

// maxPresetScanDirs bounds the scan of preset directories (HISS-02).
const maxPresetScanDirs = 32

var semverPattern = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){0,2}$`)

// optionalPlatformExceptions names optional platform binaries a preset may go without on its
// declared Node floor, each with the reason. npm skips an optional package whose engines do not
// match, so only that platform lacks the binary; every other optional package is checked like a
// required one, because a platform binary raising its floor breaks every adopter on that platform.
var optionalPlatformExceptions = map[string]string{
	"node_modules/@img/sharp-win32-ia32": "sharp publishes its 32-bit Windows binary for Node ^20.9.0 only; " +
		"npm skips it on Node 22, so sharp is unavailable on win32-ia32 alone",
}

type presetManifest struct {
	Engines struct {
		Node string `json:"node"`
	} `json:"engines"`
}

type presetPackageLock struct {
	Packages map[string]struct {
		Optional bool `json:"optional"`
		Engines  struct {
			Node string `json:"node"`
		} `json:"engines"`
	} `json:"packages"`
}

// PresetFloorViolation records a locked package requiring a newer Node than declared
// or a range that does not admit the declared Node floor.
type PresetFloorViolation struct {
	Package  string
	Range    string
	Required markdownassets.NodeVersion
	Declared markdownassets.NodeVersion
}

// Error names the package, its range and the declared floor it fails.
func (v PresetFloorViolation) Error() string {
	if v.Required.Compare(v.Declared) > 0 {
		return fmt.Sprintf("locked package %s requires node %s (minimum %s), exceeding declared floor %s",
			v.Package, v.Range, v.Required, v.Declared)
	}
	return fmt.Sprintf("locked package %s requires node %s, which does not admit declared floor %s",
		v.Package, v.Range, v.Declared)
}

// parseBranchVersion extracts and validates the semver string from an allowed branch form:
// >= (optional spaces) X[.Y[.Z]], ^X[.Y[.Z]], or bare X[.Y[.Z]].
func parseBranchVersion(b string) (prefix string, v markdownassets.NodeVersion, err error) {
	if strings.HasPrefix(b, ">=") {
		rest := strings.TrimSpace(b[2:])
		if !semverPattern.MatchString(rest) {
			return "", markdownassets.NodeVersion{}, errors.New("unsupported or malformed range")
		}
		ver, err := markdownassets.ParseNodeVersion(rest)
		return ">=", ver, err
	}
	if strings.HasPrefix(b, "^") {
		rest := b[1:]
		if !semverPattern.MatchString(rest) {
			return "", markdownassets.NodeVersion{}, errors.New("unsupported or malformed range")
		}
		ver, err := markdownassets.ParseNodeVersion(rest)
		return "^", ver, err
	}
	if !semverPattern.MatchString(b) {
		return "", markdownassets.NodeVersion{}, errors.New("unsupported or malformed range")
	}
	ver, err := markdownassets.ParseNodeVersion(b)
	return "", ver, err
}

// branchFloor evaluates a single range branch. It enforces an allow-list of exactly
// >= (optional spaces) X[.Y[.Z]], ^X[.Y[.Z]], and bare X[.Y[.Z]]. Any other form returns
// an error naming the package and full range. If the branch admits declaredFloor, it returns
// the floor bound and true; otherwise it returns the floor bound and false.
func branchFloor(pkgName, fullRange, branch string, declaredFloor markdownassets.NodeVersion) (*markdownassets.NodeVersion, bool, error) {
	b := strings.TrimSpace(branch)
	prefix, v, err := parseBranchVersion(b)
	if err != nil {
		return nil, false, fmt.Errorf("package %s engines.node %q: unsupported range %q", pkgName, fullRange, b)
	}
	if prefix == ">=" {
		return &v, declaredFloor.Compare(v) >= 0, nil
	}
	upper := markdownassets.NodeVersion{Major: v.Major + 1, Minor: 0, Patch: 0}
	admits := declaredFloor.Compare(v) >= 0 && declaredFloor.Compare(upper) < 0
	return &v, admits, nil
}

// packageRequiredFloor evaluates all branches in spec against declaredFloor. If at least
// one branch admits declaredFloor, it returns the lowest bound of admitting branches.
// It also returns the highest lower bound across all valid branches in highestBound.
func packageRequiredFloor(pkgName, spec string, declaredFloor markdownassets.NodeVersion) (best *markdownassets.NodeVersion, highestBound markdownassets.NodeVersion, err error) {
	branches := strings.Split(spec, "||")
	if len(branches) > maxRangeBranches {
		return nil, markdownassets.NodeVersion{}, fmt.Errorf("package %s engines.node %q has %d branches, above the check limit %d",
			pkgName, spec, len(branches), maxRangeBranches)
	}
	for i := 0; i < len(branches); i++ {
		floor, ok, bErr := branchFloor(pkgName, spec, branches[i], declaredFloor)
		if bErr != nil {
			return nil, markdownassets.NodeVersion{}, bErr
		}
		if floor != nil && floor.Compare(highestBound) > 0 {
			highestBound = *floor
		}
		if ok && (best == nil || floor.Compare(*best) < 0) {
			best = floor
		}
	}
	return best, highestBound, nil
}

// declaredPresetFloor reads the engines.node minimum a preset package.json declares.
func declaredPresetFloor(manifestData []byte) (markdownassets.NodeVersion, error) {
	var manifest presetManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return markdownassets.NodeVersion{}, fmt.Errorf("decode preset package.json: %w", err)
	}
	if strings.TrimSpace(manifest.Engines.Node) == "" {
		return markdownassets.NodeVersion{}, errors.New("preset package.json lacks engines.node field")
	}
	floor, err := markdownassets.ParseNodeFloor(manifest.Engines.Node)
	if err != nil {
		return markdownassets.NodeVersion{}, fmt.Errorf("invalid declared engines.node: %w", err)
	}
	return floor, nil
}

// lockedPackageNames validates the dependency count before sorting the non-root package keys.
func lockedPackageNames(lock presetPackageLock) ([]string, error) {
	count := len(lock.Packages)
	if _, hasRoot := lock.Packages[""]; hasRoot {
		count--
	}
	if count == 0 {
		return nil, errors.New("preset package-lock.json has no locked packages")
	}
	if count > maxLockedPackages {
		return nil, fmt.Errorf("preset package-lock.json has %d packages, above the check limit %d", count, maxLockedPackages)
	}
	keys := make([]string, 0, count)
	for k := range lock.Packages {
		if k != "" {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys, nil
}

// judgeLockedPackage returns the floor a locked package needs on declaredFloor, or the
// violation when no branch of its range admits declaredFloor. A package without engines.node,
// or an optional one named in optionalPlatformExceptions, needs nothing (nil, nil, nil).
func judgeLockedPackage(lock presetPackageLock, pkgName string, declaredFloor markdownassets.NodeVersion) (*markdownassets.NodeVersion, *PresetFloorViolation, error) {
	entry := lock.Packages[pkgName]
	if entry.Optional && optionalPlatformExceptions[pkgName] != "" {
		return nil, nil, nil
	}
	spec := strings.TrimSpace(entry.Engines.Node)
	if spec == "" {
		return nil, nil, nil
	}
	req, highestBound, err := packageRequiredFloor(pkgName, spec, declaredFloor)
	if err != nil || req != nil {
		return req, nil, err
	}
	return nil, &PresetFloorViolation{Package: pkgName, Range: spec, Required: highestBound, Declared: declaredFloor}, nil
}

// CheckPresetNodeFloor verifies that the declared engines.node minimum in manifestData
// is at least the highest plain minimum or admitting branch bound in lockData.
func CheckPresetNodeFloor(manifestData, lockData []byte) (*markdownassets.NodeVersion, error) {
	declaredFloor, err := declaredPresetFloor(manifestData)
	if err != nil {
		return nil, err
	}
	var lock presetPackageLock
	if err := json.Unmarshal(lockData, &lock); err != nil {
		return nil, fmt.Errorf("decode preset package-lock.json: %w", err)
	}
	keys, err := lockedPackageNames(lock)
	if err != nil {
		return nil, err
	}
	var fold presetFloorFold
	for i := 0; i < len(keys); i++ {
		req, violation, err := judgeLockedPackage(lock, keys[i], declaredFloor)
		if err != nil {
			return nil, err
		}
		fold.add(req, violation)
	}
	if fold.worst != nil {
		return &fold.highest, fold.worst
	}
	return &fold.highest, nil
}

// presetFloorFold accumulates the highest floor locked packages need and the worst violation.
type presetFloorFold struct {
	highest markdownassets.NodeVersion
	worst   *PresetFloorViolation
}

// add folds one judged package into the accumulator.
func (f *presetFloorFold) add(req *markdownassets.NodeVersion, violation *PresetFloorViolation) {
	if violation != nil && (f.worst == nil || violation.Required.Compare(f.worst.Required) > 0) {
		f.worst = violation
	}
	if req != nil && req.Compare(f.highest) > 0 {
		f.highest = *req
	}
}

// openPresetsRoot opens docs/presets as an os.Root, so every preset read stays below it.
func openPresetsRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(filepath.Join("..", "..", "docs", "presets"))
	if err != nil {
		t.Fatalf("open docs/presets: %v", err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Errorf("close docs/presets: %v", err)
		}
	})
	return root
}

// presetDirEntries lists the entries of the docs/presets tree and refuses a tree with more than
// maxPresetScanDirs entries, so no preset goes unchecked.
func presetDirEntries(presets fs.FS) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(presets, ".")
	if err != nil {
		return nil, err
	}
	if len(entries) > maxPresetScanDirs {
		return nil, fmt.Errorf("docs/presets holds %d entries, above the check limit %d", len(entries), maxPresetScanDirs)
	}
	return entries, nil
}

// readPresetFile reads rel below docs/presets; a missing file reports found false, any other
// read error fails the test.
func readPresetFile(t *testing.T, presets *os.Root, rel string) ([]byte, bool) {
	t.Helper()
	data, err := presets.ReadFile(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		t.Fatalf("read docs/presets/%s: %v", rel, err)
	}
	return data, true
}

// Positive: each preset package.json with a package-lock.json declares an engines.node floor
// that satisfies the highest minimum required across its locked dependency tree.
func TestPresetNodeFloorMatchesLockedDependencies(t *testing.T) {
	presets := openPresetsRoot(t)
	entries, err := presetDirEntries(presets.FS())
	if err != nil {
		t.Fatalf("read docs/presets: %v", err)
	}
	verified := 0
	for i := 0; i < len(entries); i++ {
		if !entries[i].IsDir() {
			continue
		}
		manifestData, found := readPresetFile(t, presets, entries[i].Name()+"/package.json")
		if !found {
			continue // preset without package.json (e.g. mkdocs)
		}
		lockData, found := readPresetFile(t, presets, entries[i].Name()+"/package-lock.json")
		if !found {
			continue // preset without package-lock.json
		}

		highest, err := CheckPresetNodeFloor(manifestData, lockData)
		if err != nil {
			t.Fatalf("preset %s floor check failed: %v", entries[i].Name(), err)
		}
		verified++
		t.Logf("preset %s: declared floor satisfies highest locked minimum %s", entries[i].Name(), highest)
	}
	if verified == 0 {
		t.Fatal("no documentation preset with package-lock.json was checked")
	}
}

// requireStarlightFile reads a required fixture from the shipped preset.
func requireStarlightFile(t *testing.T, presets *os.Root, name string) []byte {
	t.Helper()
	data, found := readPresetFile(t, presets, "starlight/"+name)
	if !found {
		t.Fatalf("docs/presets/starlight/%s is missing", name)
	}
	return data
}

// TestStarlightScopedStyleStrategy guards the preset's low-specificity selectors.
func TestStarlightScopedStyleStrategy(t *testing.T) {
	config := requireStarlightFile(t, openPresetsRoot(t), "astro.config.mjs")
	where := regexp.MustCompile(`(?m)^\s*scopedStyleStrategy:\s*('where'|"where"),?\s*$`)
	if !where.Match(config) {
		t.Fatal("starlight/astro.config.mjs must set scopedStyleStrategy to 'where'")
	}
	for _, invalid := range [...]string{"", "// scopedStyleStrategy: 'where',", "scopedStyleStrategy: 'class',"} {
		if where.MatchString(invalid) {
			t.Errorf("accepted inactive or incorrect style setting %q", invalid)
		}
	}
}

// TestPresetNodeFloorRejectsEmptyLock requires at least one dependency besides the root.
func TestPresetNodeFloorRejectsEmptyLock(t *testing.T) {
	manifest := []byte(`{"engines":{"node":">=22.23.4"}}`)
	for _, lock := range [...]string{
		`{}`, `{"packages":null}`, `{"packages":{}}`, `{"packages":{"":{}}}`,
		`{"lockfileVersion":1,"dependencies":{"astro":{"version":"1.0.0"}}}`,
	} {
		if _, err := CheckPresetNodeFloor(manifest, []byte(lock)); err == nil || !strings.Contains(err.Error(), "no locked packages") {
			t.Errorf("lock %s returned %v, want a refusal naming the missing dependencies", lock, err)
		}
	}
}

// TestPresetNodeFloorOverlappingBranches takes the lower of two admitting alternatives.
func TestPresetNodeFloorOverlappingBranches(t *testing.T) {
	declared := markdownassets.NodeVersion{Major: 22, Minor: 23, Patch: 4}
	for _, spec := range [...]string{"^22.0.0 || >=22.13.0", ">=22.13.0 || ^22.0.0"} {
		best, highest, err := packageRequiredFloor("overlap", spec, declared)
		if err != nil || best == nil || best.String() != "22.0.0" || highest.String() != "22.13.0" {
			t.Errorf("%q returned %v, %v, %v, want minimum 22.0.0 and highest bound 22.13.0", spec, best, highest, err)
		}
	}
}

// plantNodeRequirement adds a dependency with the given engines.node range to a real lock.
func plantNodeRequirement(t *testing.T, lockData []byte, pkg, spec string) []byte {
	t.Helper()
	var lock presetPackageLock
	if err := json.Unmarshal(lockData, &lock); err != nil {
		t.Fatal(err)
	}
	if lock.Packages == nil {
		t.Fatal("cannot plant a dependency in a lock without packages")
	}
	entry := lock.Packages[pkg]
	entry.Engines.Node = spec
	lock.Packages[pkg] = entry
	tamperedLock, err := json.Marshal(lock)
	if err != nil {
		t.Fatal(err)
	}
	return tamperedLock
}

// Negative: a planted locked package requiring a newer Node than declared fails, naming
// both the offending package and its range.
func TestPresetNodeFloorRejectsHigherLockedDependency(t *testing.T) {
	presets := openPresetsRoot(t)
	manifestData := requireStarlightFile(t, presets, "package.json")
	lockData := requireStarlightFile(t, presets, "package-lock.json")
	const plantedPkg = "node_modules/planted-future-pkg"
	const plantedRange = ">=99.0.0"
	tamperedLock := plantNodeRequirement(t, lockData, plantedPkg, plantedRange)
	_, err := CheckPresetNodeFloor(manifestData, tamperedLock)
	if err == nil {
		t.Fatal("planted >=99.0.0 package requirement was accepted")
	}
	var violation *PresetFloorViolation
	if !errors.As(err, &violation) {
		t.Fatalf("expected PresetFloorViolation, got %T: %v", err, err)
	}
	if violation.Package != plantedPkg {
		t.Fatalf("violation package = %q, want %q", violation.Package, plantedPkg)
	}
	if violation.Range != plantedRange {
		t.Fatalf("violation range = %q, want %q", violation.Range, plantedRange)
	}
	if !strings.Contains(err.Error(), plantedPkg) || !strings.Contains(err.Error(), plantedRange) {
		t.Fatalf("error message %q does not name package %q and range %q", err.Error(), plantedPkg, plantedRange)
	}
}

// Boundary: a declared floor exactly equal to the highest locked minimum passes.
func TestPresetNodeFloorBoundaryEqualPasses(t *testing.T) {
	manifest := []byte(`{"name":"preset","engines":{"node":">=22.23.4"}}`)
	lock := []byte(`{
		"packages": {
			"": {},
			"node_modules/astro": {"engines":{"node":">=22.23.4"}}
		}
	}`)
	highest, err := CheckPresetNodeFloor(manifest, lock)
	if err != nil {
		t.Fatalf("exact floor boundary failed: %v", err)
	}
	if highest == nil || highest.String() != "22.23.4" {
		t.Fatalf("highest = %v, want 22.23.4", highest)
	}
}

// Boundary: a preset manifest missing the engines field fails closed.
func TestPresetNodeFloorBoundaryMissingEnginesFails(t *testing.T) {
	manifestWithoutEngines := []byte(`{"name":"preset"}`)
	lock := []byte(`{
		"packages": {
			"": {},
			"node_modules/astro": {"engines":{"node":">=22.23.4"}}
		}
	}`)
	_, err := CheckPresetNodeFloor(manifestWithoutEngines, lock)
	if err == nil {
		t.Fatal("missing engines field was accepted")
	}
	if !strings.Contains(err.Error(), "lacks engines.node") {
		t.Fatalf("error %q does not describe missing engines.node", err.Error())
	}
}

// Negative: a lone ^20.19.0 against declared >=22.23.4 fails closed, naming the package.
func TestPresetNodeFloorRejectsLoneCaretMismatch(t *testing.T) {
	manifest := []byte(`{"name":"preset","engines":{"node":">=22.23.4"}}`)
	const pkg = "node_modules/planted-caret-pkg"
	const spec = "^20.19.0"
	lock := []byte(fmt.Sprintf(`{
		"packages": {
			"": {},
			%q: {"engines":{"node":%q}}
		}
	}`, pkg, spec))
	_, err := CheckPresetNodeFloor(manifest, lock)
	if err == nil {
		t.Fatal("planted lone ^20.19.0 package requirement was accepted against declared >=22.23.4")
	}
	if !strings.Contains(err.Error(), pkg) {
		t.Fatalf("error %q does not name package %q", err.Error(), pkg)
	}
	var violation *PresetFloorViolation
	if !errors.As(err, &violation) {
		t.Fatalf("expected PresetFloorViolation, got %T: %v", err, err)
	}
	if violation.Package != pkg {
		t.Fatalf("violation package = %q, want %q", violation.Package, pkg)
	}
	if violation.Range != spec {
		t.Fatalf("violation range = %q, want %q", violation.Range, spec)
	}
}

// Negative: ~18.0.0 fails as an unsupported form, naming the package and full range.
func TestPresetNodeFloorRejectsUnsupportedRangeForm(t *testing.T) {
	manifest := []byte(`{"name":"preset","engines":{"node":">=22.23.4"}}`)
	const pkg = "node_modules/planted-tilde-pkg"
	const spec = "~18.0.0"
	lock := []byte(fmt.Sprintf(`{
		"packages": {
			"": {},
			%q: {"engines":{"node":%q}}
		}
	}`, pkg, spec))
	_, err := CheckPresetNodeFloor(manifest, lock)
	if err == nil {
		t.Fatal("unsupported ~18.0.0 package requirement was accepted")
	}
	if !strings.Contains(err.Error(), pkg) || !strings.Contains(err.Error(), spec) {
		t.Fatalf("error %q does not name package %q and range %q", err.Error(), pkg, spec)
	}
	if !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("error %q does not indicate unsupported range", err.Error())
	}
}

// Positive: ^20.19.0 || ^22.13.0 || >=23.5.0 against >=22.23.4 passes with required 22.13.0.
func TestPresetNodeFloorDisjunctionAdmittingBranchPasses(t *testing.T) {
	manifest := []byte(`{"name":"preset","engines":{"node":">=22.23.4"}}`)
	const pkg = "node_modules/multi-branch-pkg"
	const spec = "^20.19.0 || ^22.13.0 || >=23.5.0"
	lock := []byte(fmt.Sprintf(`{
		"packages": {
			"": {},
			%q: {"engines":{"node":%q}}
		}
	}`, pkg, spec))
	highest, err := CheckPresetNodeFloor(manifest, lock)
	if err != nil {
		t.Fatalf("multi-branch admitting declared floor failed: %v", err)
	}
	if highest == nil || highest.String() != "22.13.0" {
		t.Fatalf("highest = %v, want 22.13.0", highest)
	}
}

// Negative: an optional platform binary outside optionalPlatformExceptions is checked like a
// required package, so one that needs a newer Node than declared fails, naming the package.
// Boundary: the one named exception is skipped, and only while it is optional.
func TestPresetNodeFloorOptionalPlatformBinaries(t *testing.T) {
	manifest := []byte(`{"name":"preset","engines":{"node":">=22.23.4"}}`)
	const planted = "node_modules/@astrojs/compiler-binding-linux-x64-gnu"
	lock := []byte(fmt.Sprintf(`{"packages": {"": {}, %q: {"optional": true, "engines":{"node":">=99.0.0"}}}}`, planted))
	_, err := CheckPresetNodeFloor(manifest, lock)
	var violation *PresetFloorViolation
	if !errors.As(err, &violation) || violation.Package != planted {
		t.Fatalf("optional %s needing >=99.0.0 was not reported: %v", planted, err)
	}
	const excepted = "node_modules/@img/sharp-win32-ia32"
	if optionalPlatformExceptions[excepted] == "" {
		t.Fatalf("%s lost its exception reason", excepted)
	}
	optional := []byte(fmt.Sprintf(`{"packages": {"": {}, %q: {"optional": true, "engines":{"node":"^20.9.0"}}}}`, excepted))
	if _, err := CheckPresetNodeFloor(manifest, optional); err != nil {
		t.Fatalf("the named optional exception %s was refused: %v", excepted, err)
	}
	required := []byte(fmt.Sprintf(`{"packages": {"": {}, %q: {"engines":{"node":"^20.9.0"}}}}`, excepted))
	if _, err := CheckPresetNodeFloor(manifest, required); err == nil {
		t.Fatalf("%s as a required package was skipped by its optional exception", excepted)
	}
}

// Boundary: a docs/presets tree with more entries than maxPresetScanDirs is refused naming the
// bound instead of scanning only the first entries; a tree at the bound is listed whole.
func TestPresetDirEntriesFailClosed(t *testing.T) {
	planted := func(n int) fstest.MapFS {
		tree := fstest.MapFS{}
		for i := 0; i < n; i++ {
			tree[fmt.Sprintf("preset%02d/README.md", i)] = &fstest.MapFile{Data: []byte("x")}
		}
		return tree
	}
	if _, err := presetDirEntries(planted(maxPresetScanDirs + 1)); err == nil || !strings.Contains(err.Error(), fmt.Sprint(maxPresetScanDirs)) {
		t.Fatalf("a tree of %d presets: err %v, want a refusal naming %d", maxPresetScanDirs+1, err, maxPresetScanDirs)
	}
	entries, err := presetDirEntries(planted(maxPresetScanDirs))
	if err != nil || len(entries) != maxPresetScanDirs {
		t.Fatalf("a tree at the bound: %d entries, err %v", len(entries), err)
	}
}

// Boundary: a range with more branches than maxRangeBranches, or a lock with more packages than
// maxLockedPackages, fails naming the bound instead of checking only the first entries.
func TestPresetNodeFloorBoundsFailClosed(t *testing.T) {
	manifest := []byte(`{"name":"preset","engines":{"node":">=22.23.4"}}`)
	t.Run("branches", func(t *testing.T) {
		spec := strings.Repeat(">=1 || ", maxRangeBranches) + ">=1"
		lock := []byte(fmt.Sprintf(`{"packages": {"": {}, "node_modules/wide": {"engines":{"node":%q}}}}`, spec))
		_, err := CheckPresetNodeFloor(manifest, lock)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprint(maxRangeBranches)) {
			t.Fatalf("a range of %d branches: err %v, want a refusal naming %d", maxRangeBranches+1, err, maxRangeBranches)
		}
	})
	t.Run("packages", func(t *testing.T) {
		var entries strings.Builder
		for i := 0; i <= maxLockedPackages; i++ {
			fmt.Fprintf(&entries, `, "node_modules/p%05d": {}`, i)
		}
		lock := []byte(`{"packages": {"": {}` + entries.String() + `}}`)
		_, err := CheckPresetNodeFloor(manifest, lock)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprint(maxLockedPackages)) {
			t.Fatalf("a lock of %d packages: err %v, want a refusal naming %d", maxLockedPackages+1, err, maxLockedPackages)
		}
	})
}

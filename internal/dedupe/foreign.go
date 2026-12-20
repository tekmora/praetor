package dedupe

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxJscpdReportBytes = 16 << 20
	maxForeignScanFiles = 100000
	maxDuplicatePairs   = 100000
	jscpdVersionTimeout = 10 * time.Second
	jscpdScanTimeout    = 120 * time.Second
	jscpdMinTokens      = 50
	jscpdMinLines       = 5
	jscpdBinaryEnv      = "PRAETOR_JSCPD_BIN"
)

type rootMapping struct {
	raw string
	abs string
}

type jscpdConfig struct {
	FormatsExts map[string][]string `json:"formatsExts"`
	MinTokens   int                 `json:"minTokens"`
	MinLines    int                 `json:"minLines"`
	Reporters   []string            `json:"reporters"`
	Output      string              `json:"output"`
	Absolute    bool                `json:"absolute"`
}

type rawJscpdReport struct {
	Duplicates []rawJscpdDuplicate `json:"duplicates"`
}

type rawJscpdFile struct {
	Name  string `json:"name"`
	Start int    `json:"start"`
	End   int    `json:"end"`
}

type rawJscpdDuplicate struct {
	Format     string       `json:"format"`
	Lines      int          `json:"lines"`
	Tokens     int          `json:"tokens"`
	Fragment   string       `json:"fragment"`
	FirstFile  rawJscpdFile `json:"firstFile"`
	SecondFile rawJscpdFile `json:"secondFile"`
}

// scanForeign runs jscpd over the scope's non-Go files (and any --across roots), minus the files git marks
// linguist-generated, and records the clone groups, scanned languages and skipped generated files in report.
func scanForeign(ctx context.Context, repoPath string, acrossRoots []string, scope sourceScope, report *DedupeReport) error {
	if ctx == nil {
		return fmt.Errorf("dedupe scan requires a context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	roots, mainAbs, isCrossRoot, err := normalizeScanRoots(repoPath, acrossRoots)
	if err != nil {
		return fmt.Errorf("normalize scan roots: %w", err)
	}
	files, skippedGenerated, err := collectForeignFiles(ctx, repoPath, mainAbs, roots, scope, isCrossRoot)
	if err != nil {
		return fmt.Errorf("collect foreign files: %w", err)
	}
	report.SkippedGeneratedFiles += skippedGenerated
	reconcileSkippedGeneratedUnscanned(scope, report)
	if len(files) == 0 {
		return nil
	}
	bin, scanner, skipped := resolveJscpdBinary(ctx, repoPath)
	if skipped != "" {
		report.ForeignSkipped = skipped
		return nil
	}
	report.ForeignScanner = scanner

	data, err := executeJscpd(ctx, repoPath, bin, files)
	if err != nil {
		return fmt.Errorf("execute jscpd: %w", err)
	}
	duplicates, err := parseJscpdReport(data)
	if err != nil {
		return fmt.Errorf("parse jscpd report: %w", err)
	}
	groups := mergeDuplicatePairs(duplicates, roots, mainAbs, isCrossRoot)
	report.ForeignDuplicates = filterDuplicateGroups(groups, repoPath, isCrossRoot)
	updateForeignScannedLanguages(files, report)
	reconcileForeignUnscanned(report)
	return nil
}

// normalizeScanRoots resolves repoPath and acrossRoots to cleaned absolute paths, longest-first then lexicographically.
func normalizeScanRoots(repoPath string, acrossRoots []string) ([]rootMapping, string, bool, error) {
	absRepo, err := filepath.Abs(repoPath)
	if err != nil {
		return nil, "", false, fmt.Errorf("resolve repo root %q: %w", repoPath, err)
	}
	cleanMain := filepath.Clean(absRepo)
	mainMapping := rootMapping{raw: repoPath, abs: cleanMain}
	roots := []rootMapping{mainMapping}
	seen := map[string]bool{cleanMain: true}

	for i := 0; i < len(acrossRoots) && i < 1000; i++ {
		r := acrossRoots[i]
		absR, err := filepath.Abs(r)
		if err != nil {
			return nil, "", false, fmt.Errorf("resolve across root %q: %w", r, err)
		}
		cleanR := filepath.Clean(absR)
		if !seen[cleanR] {
			seen[cleanR] = true
			roots = append(roots, rootMapping{raw: r, abs: cleanR})
		}
	}
	isCrossRoot := len(roots) > 1
	sort.Slice(roots, func(i, j int) bool {
		if len(roots[i].abs) != len(roots[j].abs) {
			return len(roots[i].abs) > len(roots[j].abs)
		}
		return roots[i].abs < roots[j].abs
	})
	return roots, cleanMain, isCrossRoot, nil
}

// collectForeignFiles lists the absolute paths jscpd scans and counts the linguist-generated files left out,
// the same marking the native scanner skips (one classifier, both scanners).
func collectForeignFiles(ctx context.Context, repoPath, mainAbs string, roots []rootMapping, scope sourceScope, isCrossRoot bool) ([]string, int, error) {
	files, skipped, err := appendForeignScope(mainAbs, scope, nil, 0)
	if err != nil {
		return nil, 0, err
	}
	if isCrossRoot {
		files, skipped, err = collectAcrossRootsFiles(ctx, mainAbs, roots, files, skipped)
		if err != nil {
			return nil, 0, err
		}
	}
	return files, skipped, nil
}

// appendForeignScope applies the combined file cap after generated-file filtering, without truncation.
func appendForeignScope(root string, scope sourceScope, files []string, skipped int) ([]string, int, error) {
	if len(scope.foreignFiles) > maxScopeEntries {
		return nil, 0, fmt.Errorf("foreign scope exceeds %d entries", maxScopeEntries)
	}
	for i := 0; i < len(scope.foreignFiles) && i < maxScopeEntries; i++ {
		rel := scope.foreignFiles[i]
		if scope.isLinguistGenerated(rel) {
			skipped++
			continue
		}
		files = append(files, filepath.Join(root, rel))
		if len(files) > maxForeignScanFiles {
			return nil, 0, fmt.Errorf("foreign files count %d exceeds limit %d", len(files), maxForeignScanFiles)
		}
	}
	return files, skipped, nil
}

// collectAcrossRootsFiles appends each extra root's non-generated foreign files to files and adds the generated
// files it left out to skipped.
func collectAcrossRootsFiles(ctx context.Context, mainAbs string, roots []rootMapping, files []string, skipped int) ([]string, int, error) {
	for i := 0; i < len(roots) && i < 1000; i++ {
		r := roots[i]
		if r.abs == mainAbs {
			continue
		}
		rScope, err := sourceFiles(ctx, r.raw)
		if err != nil {
			return nil, 0, fmt.Errorf("scan root %s: %w", r.raw, err)
		}
		files, skipped, err = appendForeignScope(r.abs, rScope, files, skipped)
		if err != nil {
			return nil, 0, fmt.Errorf("scan root %s: %w", r.raw, err)
		}
	}
	return files, skipped, nil
}

func resolveJscpdBinary(ctx context.Context, dir string) (string, string, string) {
	bin := os.Getenv(jscpdBinaryEnv)
	if bin == "" {
		bin = "jscpd"
	}
	versionCtx, cancel := context.WithTimeout(ctx, jscpdVersionTimeout)
	defer cancel()

	expected := "jscpd " + JscpdVersion
	out, err := util.RunCommandBytes(versionCtx, dir, bin, 4096, "--version")
	if err != nil {
		// order engine-dedupe-jscpd-skip-fails-closed-20261027: binary path, error, wanted version, install hint.
		return "", "", fmt.Sprintf("resolve jscpd %q: %v (want %q; install with `npm ci --prefix tools/jscpd` or set %s)",
			bin, err, expected, jscpdBinaryEnv)
	}
	version := strings.TrimSpace(string(out.Stdout))
	if version != expected {
		// order engine-dedupe-jscpd-skip-fails-closed-20261027: found and wanted version both quoted.
		return "", "", fmt.Sprintf("unexpected jscpd version: %q, want %q", version, expected)
	}
	return bin, version, ""
}

func executeJscpd(ctx context.Context, dir, bin string, files []string) (reportData []byte, retErr error) {
	tmpDir, err := os.MkdirTemp("", "praetor-jscpd-*")
	if err != nil {
		return nil, fmt.Errorf("create jscpd temp dir: %w", err)
	}
	defer func() {
		if rmErr := os.RemoveAll(tmpDir); rmErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("remove jscpd temp dir: %w", rmErr))
		}
	}()

	outDir := filepath.Join(tmpDir, "out")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the jscpd output directory holds the report file, so it needs the owner execute bit; 0o700 is least privilege
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("create jscpd output dir: %w", err)
	}

	cfgPath := filepath.Join(tmpDir, "jscpd.json")
	if err := writeJscpdConfig(cfgPath, outDir); err != nil {
		return nil, err
	}

	args := make([]string, 0, len(files)+3)
	args = append(args, "-c", cfgPath, "-s")
	args = append(args, files...)

	scanCtx, cancel := context.WithTimeout(ctx, jscpdScanTimeout)
	defer cancel()

	if _, err := util.RunCommandBytes(scanCtx, dir, bin, maxJscpdReportBytes, args...); err != nil {
		return nil, fmt.Errorf("run jscpd: %w", err)
	}

	reportPath := filepath.Join(outDir, "jscpd-report.json")
	data, err := util.ReadFileLimited(reportPath, maxJscpdReportBytes)
	if err != nil {
		return nil, fmt.Errorf("read jscpd report: %w", err)
	}
	return data, nil
}

func writeJscpdConfig(path, outputDir string) error {
	cfg := jscpdConfig{
		FormatsExts: map[string][]string{
			"cpp": {"cpp", "cc", "cxx", "hpp", "cu", "cuh"},
		},
		MinTokens: jscpdMinTokens,
		MinLines:  jscpdMinLines,
		Reporters: []string{"json"},
		Output:    outputDir,
		Absolute:  true,
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("marshal jscpd config: %w", err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write jscpd config: %w", err)
	}
	return nil
}

var errJscpdReportNoDuplicates = errors.New("jscpd report missing duplicates array")

// parseJscpdReport parses JSON output from jscpd and returns its duplicate clone entries.
func parseJscpdReport(data []byte) ([]rawJscpdDuplicate, error) {
	var envelope struct {
		Duplicates json.RawMessage `json:"duplicates"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil {
		return nil, fmt.Errorf("unmarshal jscpd report: %w", err)
	}
	if envelope.Duplicates == nil {
		return nil, errJscpdReportNoDuplicates
	}
	if string(envelope.Duplicates) == "null" {
		return nil, errJscpdReportNoDuplicates
	}
	var rep rawJscpdReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, fmt.Errorf("unmarshal jscpd report: %w", err)
	}
	return rep.Duplicates, nil
}

func fileEnd(f rawJscpdFile, lines int) int {
	if f.End != 0 {
		return f.End
	}
	return f.Start + lines - 1
}

func rangesOverlap(f1, f2 rawJscpdFile, lines int) bool {
	e1 := fileEnd(f1, lines)
	e2 := fileEnd(f2, lines)
	return f1.Start <= e2 && f2.Start <= e1
}

func duplicatePairsShareFragment(p1, p2 rawJscpdDuplicate) bool {
	if p1.Format != p2.Format || p1.Lines != p2.Lines {
		return false
	}
	if filepath.Clean(p1.FirstFile.Name) != filepath.Clean(p2.FirstFile.Name) {
		return false
	}
	return rangesOverlap(p1.FirstFile, p2.FirstFile, p1.Lines)
}

func findRoot(parent []int, x int) int {
	curr := x
	for step := 0; step < len(parent) && step < maxDuplicatePairs; step++ {
		if parent[curr] == curr {
			return curr
		}
		curr = parent[curr]
	}
	return curr
}

func unionRoots(parent []int, x, y int) {
	rx := findRoot(parent, x)
	ry := findRoot(parent, y)
	if rx != ry {
		parent[ry] = rx
	}
}

// mergeDuplicatePairs merges overlapping pairwise jscpd duplicates into connected duplicate groups using disjoint-set union.
func mergeDuplicatePairs(duplicates []rawJscpdDuplicate, roots []rootMapping, mainAbs string, isCrossRoot bool) []DuplicateGroup {
	n := min(len(duplicates), maxDuplicatePairs)
	if n == 0 {
		return nil
	}
	components, compRoots := groupDuplicateComponents(duplicates[:n])
	groups := make([]DuplicateGroup, 0, len(compRoots))
	for i := 0; i < len(compRoots) && i < maxDuplicatePairs; i++ {
		g := buildDuplicateGroup(components[compRoots[i]], roots, mainAbs, isCrossRoot)
		if len(g.Locations) >= 2 {
			groups = append(groups, g)
		}
	}
	numberEqualGroupsWithRoots(groups, mainAbs, roots)
	sortDuplicateGroups(groups)
	return groups
}

// groupDuplicateComponents partitions duplicates into disjoint-set components keyed in sorted root-index order.
func groupDuplicateComponents(duplicates []rawJscpdDuplicate) (map[int][]rawJscpdDuplicate, []int) {
	n := min(len(duplicates), maxDuplicatePairs)
	parent := make([]int, n)
	for i := 0; i < n; i++ {
		parent[i] = i
	}
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			if duplicatePairsShareFragment(duplicates[i], duplicates[j]) {
				unionRoots(parent, i, j)
			}
		}
	}
	components := make(map[int][]rawJscpdDuplicate, n)
	compRoots := make([]int, 0, n)
	for i := 0; i < n; i++ {
		r := findRoot(parent, i)
		if _, ok := components[r]; !ok {
			compRoots = append(compRoots, r)
		}
		components[r] = append(components[r], duplicates[i])
	}
	sort.Ints(compRoots)
	return components, compRoots
}

// numberEqualGroups folds an occurrence ordinal into every group hash using each group's stored locations.
func numberEqualGroups(groups []DuplicateGroup) {
	numberEqualGroupsWithRoots(groups, "", nil)
}

// numberEqualGroupsWithRoots folds an occurrence ordinal into every group hash. Groups whose position-free hash is
// equal (same fragments, counts and files) count up in canonical location order (all root-normalized locations compared
// by Root, Path, Line, EndLine, then location count, then PriorHash), so identical clone groups keep distinct
// deterministic fingerprints and a line shift preserves their ordinals.
func numberEqualGroupsWithRoots(groups []DuplicateGroup, mainAbs string, roots []rootMapping) {
	n := min(len(groups), maxDuplicatePairs)
	canonical := make([][]FileLocation, n)
	order := make([]int, n)
	for i := 0; i < n; i++ {
		canonical[i] = canonicalLocations(groups[i].Locations, mainAbs, roots)
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		ia, ib := order[a], order[b]
		ga, gb := groups[ia], groups[ib]
		if ga.Hash != gb.Hash {
			return ga.Hash < gb.Hash
		}
		if c := compareLocations(canonical[ia], canonical[ib]); c != 0 {
			return c < 0
		}
		return ga.PriorHash < gb.PriorHash
	})
	seen := make(map[string]int, n)
	for k := 0; k < n; k++ {
		i := order[k]
		base := groups[i].Hash
		ordinal := seen[base]
		seen[base] = ordinal + 1
		sum := sha256.Sum256([]byte(base + "\noccurrence:" + strconv.Itoa(ordinal)))
		groups[i].Hash = hex.EncodeToString(sum[:])
	}
}

// canonicalLocations returns locs with roots normalized against mainAbs and roots, sorted in canonical order.
func canonicalLocations(locs []FileLocation, mainAbs string, roots []rootMapping) []FileLocation {
	limit := min(len(locs), maxDuplicatePairs)
	out := make([]FileLocation, limit)
	for i := 0; i < limit; i++ {
		out[i] = locs[i]
		out[i].Root = hashLocationRoot(locs[i], mainAbs, roots)
	}
	sortLocations(out)
	return out
}

// locationBefore orders two groups lexicographically across all locations (Root, Path, Line, EndLine, then length).
func locationBefore(a, b []FileLocation) bool {
	return compareLocations(a, b) < 0
}

// compareLocations compares two location slices lexicographically by Root, Path, Line, EndLine, then length.
func compareLocations(a, b []FileLocation) int {
	limit := min(len(a), len(b), maxDuplicatePairs)
	for i := 0; i < limit; i++ {
		if c := compareFileLocation(a[i], b[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}

// compareFileLocation orders two FileLocations by Root, Path, Line, then EndLine.
func compareFileLocation(a, b FileLocation) int {
	return cmp.Or(
		cmp.Compare(a.Root, b.Root),
		cmp.Compare(a.Path, b.Path),
		cmp.Compare(a.Line, b.Line),
		cmp.Compare(a.EndLine, b.EndLine),
	)
}

func sortDuplicateGroups(groups []DuplicateGroup) {
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Language != groups[j].Language {
			return groups[i].Language < groups[j].Language
		}
		if groups[i].LOC != groups[j].LOC {
			return groups[i].LOC > groups[j].LOC
		}
		return groups[i].Hash < groups[j].Hash
	})
}

type rawFileSpan struct {
	root     string
	path     string
	start    int
	end      int  // May be inferred for grouping; publish only when endKnown.
	endKnown bool // Every merged member supplied its own scanner end.
}

type spanRangeKey struct {
	root   string
	path   string
	start1 int
	end1   int
	start2 int
	end2   int
}

func makePartnerKey(root, path string, s1, e1, s2, e2 int) spanRangeKey {
	if s1 > s2 || (s1 == s2 && e1 > e2) {
		s1, s2 = s2, s1
		e1, e2 = e2, e1
	}
	return spanRangeKey{
		root:   root,
		path:   path,
		start1: s1,
		end1:   e1,
		start2: s2,
		end2:   e2,
	}
}

func arePartners(partners map[spanRangeKey]struct{}, s1, s2 rawFileSpan) bool {
	k := makePartnerKey(s1.root, s1.path, s1.start, s1.end, s2.start, s2.end)
	_, ok := partners[k]
	return ok
}

// partnerOfAny reports whether next is the other end of a pair with any of members: two ends of
// one pair are real repeats, so they never merge into one block, directly or through a span
// merged in between.
func partnerOfAny(partners map[spanRangeKey]struct{}, members []rawFileSpan, next rawFileSpan) bool {
	return slices.ContainsFunc(members, func(member rawFileSpan) bool { return arePartners(partners, member, next) })
}

func addSpan(byFile map[string][]rawFileSpan, seen map[rawFileSpan]struct{}, span rawFileSpan) {
	if _, ok := seen[span]; ok {
		return
	}
	seen[span] = struct{}{}
	fileKey := fmt.Sprintf("%s\x00%s", span.root, span.path)
	byFile[fileKey] = append(byFile[fileKey], span)
}

// collectSpansAndPartners retains scanner-end provenance alongside grouping ranges.
func collectSpansAndPartners(dups []rawJscpdDuplicate, roots []rootMapping, isCrossRoot bool) (map[string][]rawFileSpan, map[spanRangeKey]struct{}) {
	spansByFile := make(map[string][]rawFileSpan)
	seenSpans := make(map[rawFileSpan]struct{})
	partners := make(map[spanRangeKey]struct{})

	for i := 0; i < len(dups) && i < maxDuplicatePairs; i++ {
		d := dups[i]
		loc1 := resolveFileLocation(d.FirstFile, roots, isCrossRoot)
		loc2 := resolveFileLocation(d.SecondFile, roots, isCrossRoot)
		s1 := d.FirstFile.Start
		e1 := fileEnd(d.FirstFile, d.Lines)
		s2 := d.SecondFile.Start
		e2 := fileEnd(d.SecondFile, d.Lines)

		if loc1.Root == loc2.Root && loc1.Path == loc2.Path && s1 == s2 && e1 == e2 {
			continue
		}
		if loc1.Root == loc2.Root && loc1.Path == loc2.Path {
			k := makePartnerKey(loc1.Root, loc1.Path, s1, e1, s2, e2)
			partners[k] = struct{}{}
		}
		addSpan(spansByFile, seenSpans, rawFileSpan{root: loc1.Root, path: loc1.Path, start: s1, end: e1, endKnown: d.FirstFile.End != 0})
		addSpan(spansByFile, seenSpans, rawFileSpan{root: loc2.Root, path: loc2.Path, start: s2, end: e2, endKnown: d.SecondFile.End != 0})
	}
	return spansByFile, partners
}

// mergeFileSpans combines adjacent nonpartners; any inferred member keeps the end unknown.
func mergeFileSpans(spans []rawFileSpan, partners map[spanRangeKey]struct{}) []rawFileSpan {
	n := len(spans)
	if n <= 1 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end < spans[j].end
	})

	merged := make([]rawFileSpan, 0, n)
	cur := spans[0]
	first := 0 // spans[first:i] are the raw spans merged into cur
	for i := 1; i < n && i < maxDuplicatePairs; i++ {
		next := spans[i]
		if next.start <= cur.end+1 && !partnerOfAny(partners, spans[first:i], next) {
			cur.endKnown = cur.endKnown && next.endKnown
			if next.end > cur.end {
				cur.end = next.end
			}
		} else {
			merged = append(merged, cur)
			cur, first = next, i
		}
	}
	merged = append(merged, cur)
	return merged
}

// buildDuplicateGroup records each merged copy's span and the longest span's LOC.
func buildDuplicateGroup(dups []rawJscpdDuplicate, roots []rootMapping, mainAbs string, isCrossRoot bool) DuplicateGroup {
	spansByFile, partners := collectSpansAndPartners(dups, roots, isCrossRoot)

	locations := make([]FileLocation, 0, len(spansByFile))
	maxLOC := dups[0].Lines
	for _, spans := range spansByFile {
		merged := mergeFileSpans(spans, partners)
		for j := 0; j < len(merged) && j < maxDuplicatePairs; j++ {
			span := merged[j]
			spanLen := span.end - span.start + 1
			if spanLen > maxLOC {
				maxLOC = spanLen
			}
			endLine := 0
			if span.endKnown {
				endLine = span.end
			}
			locations = append(locations, FileLocation{
				Root:    span.root,
				Path:    span.path,
				Line:    span.start,
				EndLine: endLine,
			})
		}
	}
	sortLocations(locations)

	lang := determineLanguage(dups[0].Format, locations)
	hash := computeJscpdGroupHash(lang, dups, locations, mainAbs, roots)

	return DuplicateGroup{
		Language:  lang,
		Hash:      hash,
		PriorHash: priorJscpdGroupHash(lang, dups, locations, mainAbs, roots),
		LOC:       maxLOC,
		Locations: locations,
	}
}

// sortLocations orders locations by Root, Path, Line, then EndLine.
func sortLocations(locations []FileLocation) {
	sort.Slice(locations, func(i, j int) bool {
		return compareFileLocation(locations[i], locations[j]) < 0
	})
}

func determineLanguage(format string, locations []FileLocation) string {
	if len(locations) > 0 {
		if l := sourceLanguageOf(locations[0].Path); l != "" {
			return l
		}
	}
	return format
}

// computeJscpdGroupHash fingerprints a foreign clone group from what a line shift leaves unchanged: format, line and
// token counts, fragment digest, paths and span lengths. Start lines stay out, so an edit above a clone keeps its
// fingerprint (order engine-dedupe-fingerprint-lines-20261219); numberEqualGroups tells identical groups apart.
// Main-root paths omit a root key so adding --across roots does not change their hashes.
func computeJscpdGroupHash(language string, dups []rawJscpdDuplicate, locations []FileLocation, mainAbs string, roots []rootMapping) string {
	return jscpdGroupHash(language, dups, locations, mainAbs, roots, false)
}

// priorJscpdGroupHash is the position-bound fingerprint of releases before computeJscpdGroupHash; only dedupe rekey
// reads it, to move exceptions entries recorded under it.
func priorJscpdGroupHash(language string, dups []rawJscpdDuplicate, locations []FileLocation, mainAbs string, roots []rootMapping) string {
	return jscpdGroupHash(language, dups, locations, mainAbs, roots, true)
}

// jscpdGroupHash hashes a group's sorted pair signatures and merged locations, with start lines when positioned.
// Unpositioned hashes also sort the root-normalized location lines so --across root spelling cannot flip their order.
func jscpdGroupHash(language string, dups []rawJscpdDuplicate, locations []FileLocation, mainAbs string, roots []rootMapping, positioned bool) string {
	var buf strings.Builder
	buf.WriteString(language)
	buf.WriteByte('\n')
	dupBound := min(len(dups), maxDuplicatePairs)
	pairSigs := make([]string, 0, dupBound)
	for i := 0; i < dupBound; i++ {
		pairSigs = append(pairSigs, formatJscpdPairSignature(dups[i], mainAbs, roots, positioned))
	}
	sort.Strings(pairSigs)
	for i := 0; i < dupBound; i++ {
		buf.WriteString(pairSigs[i])
		buf.WriteByte('\n')
	}
	locBound := min(len(locations), maxDuplicatePairs)
	locLines := make([]string, 0, locBound)
	for i := 0; i < locBound; i++ {
		locLines = append(locLines, formatHashLocationLine(locations[i], mainAbs, roots, positioned))
	}
	if !positioned {
		sort.Strings(locLines)
	}
	for i := 0; i < locBound; i++ {
		buf.WriteString(locLines[i])
		buf.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(buf.String()))
	return hex.EncodeToString(sum[:])
}

// formatJscpdPairSignature encodes one jscpd duplicate pair's format, span counts, fragment digest and files, with
// start and end lines when positioned; unpositioned, the endpoints are sorted and merged locations carry span lengths.
func formatJscpdPairSignature(d rawJscpdDuplicate, mainAbs string, roots []rootMapping, positioned bool) string {
	fragSum := sha256.Sum256([]byte(d.Fragment))
	first := formatPairEndpoint(d.FirstFile, d.Lines, mainAbs, roots, positioned)
	second := formatPairEndpoint(d.SecondFile, d.Lines, mainAbs, roots, positioned)
	if !positioned && first > second {
		first, second = second, first
	}
	var b strings.Builder
	b.WriteString(d.Format)
	b.WriteByte(':')
	b.WriteString(strconv.Itoa(d.Lines))
	b.WriteByte(':')
	b.WriteString(strconv.Itoa(d.Tokens))
	b.WriteByte(':')
	b.WriteString(hex.EncodeToString(fragSum[:]))
	b.WriteByte(';')
	b.WriteString(first)
	b.WriteByte(';')
	b.WriteString(second)
	return b.String()
}

// formatPairEndpoint formats one jscpd pair endpoint as rootKey:relPath, adding :start:end when positioned.
func formatPairEndpoint(f rawJscpdFile, lines int, mainAbs string, roots []rootMapping, positioned bool) string {
	rootKey, rel := relPathForGroupHash(f.Name, mainAbs, roots)
	if !positioned {
		return rootKey + ":" + rel
	}
	return rootKey + ":" + rel + ":" + strconv.Itoa(f.Start) + ":" + strconv.Itoa(fileEnd(f, lines))
}

// formatHashLocationLine encodes one merged group location with root-normalized identity: start and end lines when
// positioned, else the span length alone.
func formatHashLocationLine(loc FileLocation, mainAbs string, roots []rootMapping, positioned bool) string {
	rootKey := hashLocationRoot(loc, mainAbs, roots)
	if !positioned {
		if loc.EndLine > loc.Line {
			return rootKey + ":" + loc.Path + ":+" + strconv.Itoa(loc.EndLine-loc.Line)
		}
		return rootKey + ":" + loc.Path
	}
	if loc.EndLine > loc.Line && loc.EndLine != 0 {
		return rootKey + ":" + loc.Path + ":" + strconv.Itoa(loc.Line) + ":" + strconv.Itoa(loc.EndLine)
	}
	return rootKey + ":" + loc.Path + ":" + strconv.Itoa(loc.Line)
}

// relPathForGroupHash resolves an absolute file path to a root key and a slash-separated path relative to its enclosing repository root.
func relPathForGroupHash(absName, mainAbs string, roots []rootMapping) (rootKey, rel string) {
	absPath := filepath.Clean(absName)
	for i := 0; i < len(roots) && i < 1000; i++ {
		r := roots[i]
		if absPath != r.abs && !strings.HasPrefix(absPath, r.abs+string(filepath.Separator)) {
			continue
		}
		relPath, err := filepath.Rel(r.abs, absPath)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(relPath)
		if r.abs == mainAbs {
			return "", rel
		}
		return r.abs, rel
	}
	return "", filepath.ToSlash(absPath)
}

// hashLocationRoot returns the root identifier for a file location, returning empty string for the main repository root.
func hashLocationRoot(loc FileLocation, mainAbs string, roots []rootMapping) string {
	if loc.Root == "" {
		return ""
	}
	for i := 0; i < len(roots) && i < 1000; i++ {
		r := roots[i]
		if r.raw != loc.Root {
			continue
		}
		if r.abs == mainAbs {
			return ""
		}
		return r.abs
	}
	return loc.Root
}

// resolveFileLocation maps a scanner span to its root-relative path without reading source.
func resolveFileLocation(file rawJscpdFile, roots []rootMapping, isCrossRoot bool) FileLocation {
	absPath := filepath.Clean(file.Name)
	for i := 0; i < len(roots) && i < 1000; i++ {
		r := roots[i]
		if absPath == r.abs || strings.HasPrefix(absPath, r.abs+string(filepath.Separator)) {
			rel, err := filepath.Rel(r.abs, absPath)
			if err == nil {
				path := filepath.ToSlash(rel)
				rootName := ""
				if isCrossRoot {
					rootName = r.raw
				}
				return FileLocation{
					Path:    path,
					Line:    file.Start,
					EndLine: file.End, // Zero if omitted; this resolver has no pair length.
					Root:    rootName,
				}
			}
		}
	}
	return FileLocation{
		Path:    filepath.ToSlash(file.Name),
		Line:    file.Start,
		EndLine: file.End, // Zero if omitted; this resolver has no pair length.
	}
}

func filterDuplicateGroups(groups []DuplicateGroup, mainRoot string, isCrossRoot bool) []DuplicateGroup {
	if !isCrossRoot {
		return groups
	}
	filtered := make([]DuplicateGroup, 0, len(groups))
	for i := 0; i < len(groups) && i < maxDuplicatePairs; i++ {
		if len(groups[i].Locations) >= 2 && shouldKeepGroup(groups[i], mainRoot) {
			filtered = append(filtered, groups[i])
		}
	}
	return filtered
}

// classifyForeignDuplicates partitions foreign duplicate groups in a report into ForeignDuplicates or ForeignExcepted based on active exceptions.
func classifyForeignDuplicates(mainRoot string, exceptions []config.Exception, today time.Time, used []bool, report *DedupeReport) {
	groups := report.ForeignDuplicates
	report.ForeignDuplicates = nil
	for i := 0; i < len(groups) && i < maxDuplicatePairs; i++ {
		group, allExcepted := classifyDuplicateGroup(groups[i], mainRoot, exceptions, today, used, true)
		if allExcepted {
			report.ForeignExcepted = append(report.ForeignExcepted, group)
		} else {
			report.ForeignDuplicates = append(report.ForeignDuplicates, group)
		}
	}
}

func shouldKeepGroup(g DuplicateGroup, mainRoot string) bool {
	roots := make(map[string]struct{})
	for j := 0; j < len(g.Locations) && j < maxDuplicatePairs; j++ {
		roots[g.Locations[j].Root] = struct{}{}
	}
	if len(roots) >= 2 {
		return true
	}
	_, inMain := roots[mainRoot]
	return inMain
}

// updateForeignScannedLanguages records per-language file counts jscpd read in ForeignScanned.
func updateForeignScannedLanguages(files []string, report *DedupeReport) {
	for i := 0; i < len(files) && i < maxForeignScanFiles; i++ {
		if language := foreignSourceLanguage(files[i]); language != "" {
			if report.ForeignScanned == nil {
				report.ForeignScanned = make(map[string]int)
			}
			report.ForeignScanned[language]++
		}
	}
}

// reconcileSkippedGeneratedUnscanned drops linguist-generated foreign files from Unscanned
// because generated outputs are excluded from clone measurement rather than left unscanned.
func reconcileSkippedGeneratedUnscanned(scope sourceScope, report *DedupeReport) {
	if len(report.Unscanned) == 0 || len(scope.linguistGenerated) == 0 {
		return
	}
	for i := 0; i < len(scope.foreignFiles) && i < maxScopeEntries; i++ {
		rel := scope.foreignFiles[i]
		if !scope.isLinguistGenerated(rel) {
			continue
		}
		lang := foreignSourceLanguage(rel)
		if remain := report.Unscanned[lang]; remain <= 1 {
			delete(report.Unscanned, lang)
		} else {
			report.Unscanned[lang] = remain - 1
		}
	}
}

// reconcileForeignUnscanned drops languages jscpd scanned from Unscanned so partial coverage
// names only sources the foreign scan did not read.
func reconcileForeignUnscanned(report *DedupeReport) {
	if report.Unscanned == nil || report.ForeignScanned == nil {
		return
	}
	for lang, scanned := range report.ForeignScanned {
		remain, ok := report.Unscanned[lang]
		if !ok {
			continue
		}
		if remain <= scanned {
			delete(report.Unscanned, lang)
			continue
		}
		report.Unscanned[lang] = remain - scanned
	}
}

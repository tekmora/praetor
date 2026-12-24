package hiss

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	slashpath "path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/baseline"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// DefaultMaxFuncLOC is the one HISS-04 function-length default (Gerard Holzmann, NASA
	// JPL Power-of-10 Rule 4). The scanner, config.DefaultPolicy, the audit-compatibility
	// ceiling config.AuditMaxFuncLOC, adoption's legacy-debt scan and the editor, language
	// server and MCP inspection fallbacks all derive from it, so none can drift (BUG-309).
	DefaultMaxFuncLOC = 60
	MaxInfractionsCap = 10000
	// DefaultScanTimeout bounds a scan whose caller context carries no deadline (HISS-02).
	DefaultScanTimeout = 30 * time.Second
	// MaxScanFileSize bounds the bytes read from any single source file. Larger files
	// are counted in ScanReport.Skips.Oversize and never scanned.
	MaxScanFileSize = 2 * 1024 * 1024
	// DefaultMaxScanFiles bounds how many file entries one walk visits (HISS-02). A tree
	// larger than this truncates the report instead of walking without a scalar bound.
	DefaultMaxScanFiles = 200000
	// maxReportedSkippedDirs bounds the ignored-directory list carried by a report.
	maxReportedSkippedDirs = 128
	// maxPathSegments bounds the per-segment ignore match (HISS-02).
	maxPathSegments = 256
)

// ErrScanTruncated is wrapped by callers that refuse to certify a partial report.
var ErrScanTruncated = errors.New("hiss: scan truncated at an analysis bound; the report is a lower bound")

// ErrScanIncomplete is wrapped by callers that refuse to certify a report whose scope was
// not fully examined, whether because the scan truncated or because a file yielded no
// analyzable structure. It is the error form of ScanReport.Incomplete.
var ErrScanIncomplete = errors.New("hiss: scan did not cover its scope; the report is a lower bound")

// ScanOptions configures the static invariant scanner.
type ScanOptions struct {
	MaxFuncLOC int
	// Complexity holds the cyclomatic, cognitive and statement limits Go functions are
	// measured against. Values over them are reported in ScanReport.Complexity and are never
	// violations. Zero limits fall back to the HISS-04 defaults.
	Complexity ComplexityLimits
	Cap        int
	// Timeout bounds the scan. Zero keeps the caller's deadline when it has one and
	// applies DefaultScanTimeout otherwise.
	Timeout time.Duration
	// IgnoreDirs lists additional directory names to skip at any depth, matched per
	// path segment and case-insensitively, on top of the built-in generated,
	// dependency and tool-state directories.
	IgnoreDirs []string
	// MaxFiles bounds how many file entries the walk visits, so the traversal carries a
	// scalar bound and not only a deadline (HISS-02). Zero applies DefaultMaxScanFiles.
	// Crossing the bound stops the walk and marks the report Truncated.
	MaxFiles int
	// CleanupGoto is the C/C++ cleanup-goto exception the repository declares and documents.
	// The zero value reports every native `goto`.
	CleanupGoto CleanupGoto
}

// InvariantViolation captures an individual HISS infraction.
type InvariantViolation struct {
	RuleID     string `json:"rule_id"`
	FilePath   string `json:"file_path"`
	LineNumber int    `json:"line_number"`
	Symbol     string `json:"symbol,omitempty"`
	Message    string `json:"message"`
	// Anchor is the part of the finding's place that survives a line shift (anchor.go): the
	// function holding it, or a hash of its own line. The debt baseline keys an entry by it
	// (baseline.AssignFingerprints). A report written before anchors existed carries none.
	Anchor string `json:"anchor,omitempty"`
}

// ScanSkips records what the scanner deliberately left out, so that a clean report
// can never be mistaken for a complete one.
type ScanSkips struct {
	// Dirs lists the first maxReportedSkippedDirs ignored directories, relative to the root.
	Dirs []string `json:"dirs,omitempty"`
	// DirCount is the total number of ignored directories, including unlisted ones.
	DirCount int `json:"dir_count"`
	// Symlinks counts symbolic links that were not followed.
	Symlinks int `json:"symlinks"`
	// Oversize counts files above MaxScanFileSize that were not read.
	Oversize int `json:"oversize"`
	// Irregular counts entries that are neither regular files nor symlinks — FIFOs,
	// devices, sockets — which are refused before any open. Opening one blocks past the
	// scan deadline, because the deadline is only consulted between walk entries.
	Irregular int `json:"irregular"`
	// Unparsed counts files that were read but yielded no analyzable structure, so no
	// rule ever ran against their contents. They are not clean: they are unexamined, and
	// a zero-infraction report covering them is a lower bound rather than a verdict.
	Unparsed int `json:"unparsed"`
}

// ScanReport aggregates all discovered invariant violations.
type ScanReport struct {
	TotalInfractions int                  `json:"total_infractions"`
	Breakdown        map[string]int       `json:"breakdown"`
	Violations       []InvariantViolation `json:"violations"`
	// Truncated is true when an infraction or AST-depth bound prevented a complete
	// scan. TotalInfractions is a lower bound, including when zero were observed.
	Truncated bool `json:"truncated,omitempty"`
	// Skips accounts for directories and files excluded from the scan.
	Skips ScanSkips `json:"skips"`
	// Coverage is present on newly executed scans. A missing value in a retained
	// report means coverage was not recorded, not that every source was analyzed.
	Coverage *ScanCoverage `json:"coverage,omitempty"`
	// Unread names the shell scripts and run: blocks no shell rule ran over (unread.go), so that a gate which judges one of them
	// cannot call it clean. They are counted in Coverage as unscanned too.
	Unread []UnreadUnit `json:"unread,omitempty"`
	// Complexity lists the Go functions whose cyclomatic, cognitive or statement values
	// exceed their limits. It is measured and reported, never enforced: nothing in it counts
	// toward TotalInfractions, Breakdown, the debt baseline or any gate verdict.
	Complexity ComplexityReport `json:"complexity"`

	// contentClaims records successful content dispatches during the bounded file walk.
	contentClaims map[string]string
	capLimit      int
	// functions are the functions the scanner located in the file being read (noteFunction);
	// the walk anchors that file's findings to them and starts the next file empty.
	functions []funcSpan
	// ioProofs are the Go HISS-02 findings the package pass may discharge once every file has
	// been read (go_io_proof.go resolveIOProofs), which empties it.
	ioProofs []ioProof
}

// Incomplete reports whether the scan left part of its scope unexamined, so that
// TotalInfractions is a lower bound rather than a verdict. A caller that turns a scan
// into a pass/fail decision must consult this: zero infractions over an incomplete scope
// is not evidence of compliance, and treating it as such is how a truncated or
// unparseable tree reports clean.
func (r *ScanReport) Incomplete() bool {
	if r == nil {
		return true
	}
	return r.Truncated || r.Skips.Unparsed > 0
}

// Scan audits repository source code against HISS-01, HISS-02, HISS-04, HISS-07,
// HISS-08 and HISS-09.
//
// HISS-02: the walk always runs under a deadline (ScanOptions.Timeout, the caller's
// own deadline, or DefaultScanTimeout). HISS-07: an unreadable root or subtree fails
// the scan instead of producing an empty, error-free report.
func Scan(ctx context.Context, repoPath string, opts ScanOptions) (*ScanReport, error) {
	return scanTree(ctx, repoPath, opts, GitVisiblePaths)
}

// pathVisibility answers which paths below a scanned root belong to it; a nil tree means every
// path does.
type pathVisibility func(ctx context.Context, root string) *GitVisibleTree

// everyPathVisible gives no git answer, so the walk reads every file below the root. A tree the
// scan stages itself, such as the copy of a commit AttributeRatchet scans, is its own scope: a
// git work tree around the temporary directory, one that ignores it included, must not narrow it.
func everyPathVisible(context.Context, string) *GitVisibleTree {
	return nil
}

// scanTree is Scan with the answer to which paths belong to the root taken from visibility.
func scanTree(ctx context.Context, repoPath string, opts ScanOptions, visibility pathVisibility) (*ScanReport, error) {
	if ctx == nil {
		return nil, errors.New("hiss: context cannot be nil")
	}
	opts = opts.withDefaults()
	ctx, cancel := scanContext(ctx, opts.Timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("hiss cancelled: %w", err)
	}

	rep := newScanReport(opts.Cap)
	w := &scanWalker{
		ctx: ctx, root: repoPath, opts: opts, rep: rep,
		extra:   ignoreSet(opts.IgnoreDirs),
		visible: visibility(ctx, repoPath),
	}
	if err := filepath.Walk(repoPath, w.visit); err != nil {
		return nil, fmt.Errorf("hiss: scan %q: %w", repoPath, err)
	}
	w.finish()
	anchorBySymbol(rep.Violations)
	rep.functions = nil
	rep.TotalInfractions = len(rep.Violations)
	return rep, nil
}

// withDefaults fills the zero-valued limits.
func (o ScanOptions) withDefaults() ScanOptions {
	if o.MaxFuncLOC <= 0 {
		o.MaxFuncLOC = DefaultMaxFuncLOC
	}
	if o.Cap <= 0 {
		o.Cap = MaxInfractionsCap
	}
	if o.MaxFiles <= 0 {
		o.MaxFiles = DefaultMaxScanFiles
	}
	o.Complexity = o.Complexity.WithDefaults()
	return o
}

// scanContext derives the bounded scan context: an explicit timeout wins, a caller
// deadline is preserved, and a deadline-free context receives DefaultScanTimeout.
func scanContext(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if timeout > 0 {
		return context.WithTimeout(ctx, timeout)
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return context.WithCancel(ctx)
	}
	return context.WithTimeout(ctx, DefaultScanTimeout)
}

func newScanReport(capLimit int) *ScanReport {
	return &ScanReport{
		Breakdown:     make(map[string]int),
		Violations:    make([]InvariantViolation, 0),
		Coverage:      &ScanCoverage{UnscannedByExtension: make(map[string]int)},
		Complexity:    ComplexityReport{Measurements: make([]Measurement, 0)},
		contentClaims: make(map[string]string),
		capLimit:      capLimit,
	}
}

// scanWalker carries the per-scan state through the filepath.Walk callback.
type scanWalker struct {
	ctx     context.Context
	root    string
	opts    ScanOptions
	rep     *ScanReport
	extra   map[string]struct{}
	visible *GitVisibleTree
	// packages accumulates, per package scanner (languageScanners index), the files this walk
	// examined, so a pass such as the Go call graph can close cycles that span files. No single
	// file shows a two-function loop closing.
	packages [len(languageScanners)][]string
	// files counts the file entries visited, bounding the walk by ScanOptions.MaxFiles.
	files int
	// admitted counts, per bounded scanner (languageScanners index), the files it was handed.
	admitted [len(languageScanners)]int
	// objcMarker records whether an Objective-C marker (.mm, .metal, or *.xcodeproj) was seen.
	objcMarker bool
	// unscannedM counts unscanned .m files seen during traversal.
	unscannedM int
}

// maxGitFileListBytes bounds the file list read from git (HISS-02). A listing larger than
// this yields no git answer at all, so the scan walks the directory instead of trusting a
// truncated set: a short list would silently exclude real source files.
const maxGitFileListBytes = 8 << 20

// maxGitPathDepth bounds the ancestor walk of a single repository path (HISS-02).
const maxGitPathDepth = 64

// maxGitVisibleFiles bounds how many repository paths a single git listing contributes
// (HISS-02).
const maxGitVisibleFiles = 200000

// GitVisibleTree is the set of paths git reports as belonging to the repository, plus the
// directories on the way to them. A nil tree means git gave no answer, and every path is
// then treated as visible.
type GitVisibleTree struct {
	files map[string]struct{}
	dirs  map[string]struct{}
}

// GitVisiblePaths asks git which paths belong to the repository: tracked files plus
// untracked files that are not ignored. Gitignored material — vendored caches, build
// output, an audit clone of another repository — is therefore never counted as this
// repository's own debt, which is what inflated a downstream baseline more than tenfold.
//
// Any failure (not a work tree, git absent, output over the cap) returns nil and the scan
// falls back to walking everything. Failing open over-reports; failing closed on a
// truncated list would under-report, and for a gate that is the worse error.
//
// It is exported so that a caller outside the scan deciding which files are the repository's
// own (adopt's C source detection) reads the scan's own answer instead of a second listing.
func GitVisiblePaths(ctx context.Context, repoPath string) *GitVisibleTree {
	out, err := util.RunGitProbe(ctx, repoPath, maxGitFileListBytes,
		"ls-files", "--cached", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil
	}
	tree := &GitVisibleTree{files: make(map[string]struct{}), dirs: make(map[string]struct{})}
	entries := strings.Split(string(out.Stdout), "\x00")
	for i := 0; i < len(entries) && i < maxGitVisibleFiles; i++ {
		rel := entries[i]
		if rel == "" {
			continue
		}
		tree.files[rel] = struct{}{}
		tree.addAncestors(rel)
	}
	return tree
}

// addAncestors records every parent directory of rel so the walk still descends into a
// directory whose own name git never prints.
func (t *GitVisibleTree) addAncestors(rel string) {
	dir := slashpath.Dir(rel)
	for i := 0; i < maxGitPathDepth && dir != "." && dir != "/" && dir != ""; i++ {
		t.dirs[dir] = struct{}{}
		dir = slashpath.Dir(dir)
	}
}

// HasFile reports whether a file, a slash-separated path relative to the listed directory,
// belongs to the repository. Without a git answer every file is in scope, preserving the
// pre-git behaviour outside a work tree.
func (t *GitVisibleTree) HasFile(rel string) bool {
	if t == nil {
		return true
	}
	_, ok := t.files[rel]
	return ok
}

// Files returns every file the listing holds, slash-separated and sorted. A nil tree, git having
// given no answer, holds none: a caller that needs the repository's own files cannot read them
// without git, and says so (supplychain.ReuseHeadersOnlyNotice).
func (t *GitVisibleTree) Files() []string {
	if t == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(t.files))
}

// HasDir reports whether a directory, a slash-separated path relative to the listed directory,
// can contain repository files. The scan root itself is always entered; otherwise a directory
// git never mentioned holds only ignored material. Without a git answer every directory can.
// The HISS scan and the build-warnings source walk (internal/forge) skip a directory by it.
func (t *GitVisibleTree) HasDir(rel string) bool {
	if t == nil || rel == "." {
		return true
	}
	_, ok := t.dirs[rel]
	return ok
}

func (w *scanWalker) visit(path string, info os.FileInfo, err error) error {
	if ctxErr := w.ctx.Err(); ctxErr != nil {
		return fmt.Errorf("cancelled at %q: %w", path, ctxErr)
	}
	rel, relErr := filepath.Rel(w.root, path)
	if relErr != nil {
		return fmt.Errorf("relativize %q: %w", path, relErr)
	}
	if err != nil {
		// An ignored directory that cannot be listed is skipped like any other; every
		// other walk error (missing root, unreadable subtree) fails the scan (HISS-07).
		if w.isIgnoredDir(info, rel) {
			w.rep.recordSkippedDir(rel)
			return filepath.SkipDir
		}
		return fmt.Errorf("walk %q: %w", path, err)
	}
	if info.IsDir() {
		return w.visitDir(rel, info)
	}
	return w.visitFile(path, rel, info)
}

// visitDir skips a directory the scan must not descend into: one the ignore policy
// excludes, or one git never mentioned, which therefore holds only ignored material.
func (w *scanWalker) visitDir(rel string, info os.FileInfo) error {
	if w.isIgnoredDir(info, rel) || !w.visible.HasDir(filepath.ToSlash(rel)) {
		w.rep.recordSkippedDir(rel)
		return filepath.SkipDir
	}
	if isObjCDir(info.Name()) {
		w.objcMarker = true
	}
	return nil
}

func (w *scanWalker) isIgnoredDir(info os.FileInfo, rel string) bool {
	return info != nil && info.IsDir() && rel != "." && ignoreDir(info.Name(), rel, w.extra)
}

func (w *scanWalker) visitFile(path, rel string, info os.FileInfo) error {
	if w.rep.Truncated {
		return filepath.SkipAll
	}
	w.files++
	if w.files > w.opts.MaxFiles {
		// The walk carries a scalar bound, not only a deadline: past it the report is a
		// lower bound and says so, instead of traversing an unbounded tree (HISS-02).
		w.rep.Truncated = true
		return filepath.SkipAll
	}
	if w.skipFile(rel, info) {
		return nil
	}
	return w.scanFile(path, rel)
}

// skipFile reports whether a file entry is out of scope for the scan, recording why in
// the report's skip and coverage counters.
//
// The regular-file guard runs before any open. Opening a FIFO blocks until a writer
// appears, and the scan deadline cannot interrupt it: the context is only consulted
// between walk entries, so a planted pipe in an untrusted tree wedges the scanner
// instead of truncating it.
func (w *scanWalker) skipFile(rel string, info os.FileInfo) bool {
	switch {
	// A file git does not report is not this repository's source, so it is neither
	// scanned nor counted as unscanned coverage.
	case !w.visible.HasFile(filepath.ToSlash(rel)), ShouldIgnorePath(rel):
		return true
	}
	if isObjCFileMarker(rel) {
		w.objcMarker = true
	}
	switch {
	case !isScannableExt(strings.ToLower(filepath.Ext(rel))):
		return w.skipCandidate(rel, info)
	case info.Mode()&os.ModeSymlink != 0:
		w.rep.Skips.Symlinks++
		return true
	case !info.Mode().IsRegular():
		w.rep.Skips.Irregular++
		return true
	case info.Size() > MaxScanFileSize:
		w.rep.Skips.Oversize++
		return true
	}
	return false
}

// skipCandidate decides a file no extension assigns to a scanner. A path a content scanner may
// claim is read when it is a regular file within MaxScanFileSize; every other such file, a
// candidate that is a symlink, a special file or oversize included, is counted as unscanned and
// never opened, exactly as before content scanners existed.
func (w *scanWalker) skipCandidate(rel string, info os.FileInfo) bool {
	if ContentCandidateLanguage(rel) != "" &&
		info.Mode().IsRegular() && info.Size() <= MaxScanFileSize {
		return false
	}
	if strings.ToLower(filepath.Ext(rel)) == ".m" {
		w.unscannedM++
	}
	w.rep.Coverage.recordUnscanned(rel)
	return true
}

// ShouldIgnoreDir reports whether a directory is skipped completely during traversal.
// name is the directory's base name and rel its path relative to the scan root; a match
// on any segment of rel exempts the directory.
func ShouldIgnoreDir(name, rel string) bool {
	return ignoreDir(name, rel, nil)
}

func ignoreDir(name, rel string, extra map[string]struct{}) bool {
	if isIgnoredDirName(name, extra) {
		return true
	}
	return hasIgnoredSegment(rel, true, extra)
}

// ShouldIgnorePath reports whether a file path (relative to the scan root) lies under
// an ignored directory. Only directory segments are matched: a file whose own name
// resembles an ignored directory (pkg/build_helpers.go) is still scanned.
func ShouldIgnorePath(rel string) bool {
	return hasIgnoredSegment(rel, false, nil)
}

// ignoredDirNames are the built-in directory names skipped at any depth: generated
// output, dependency trees, caches and tool state. They are matched per path segment,
// never as substrings. Project-specific names belong in ScanOptions.IgnoreDirs. The agent and
// ledger scratch directories (.claude, .standards, .workingdir, .workingdir2) come from
// util.IsScratchDir, the list adopt's verification planner and dedupe share, and the trees a
// build toolchain writes inside the checkout (zig-pkg, zig-out, .zig-cache) from
// util.IsToolchainTreeDir.
var ignoredDirNames = map[string]struct{}{
	".git": {}, ".corpus": {}, ".harvest": {},
	"vendor": {}, "node_modules": {}, "third_party": {},
	".venv": {}, "build": {}, "target": {}, "testdata": {},
	".cache": {}, ".idea": {}, ".vscode": {},
	".pytest_cache": {}, ".mypy_cache": {}, ".ruff_cache": {},
}

// ignoredDirPrefixes are directory-name prefixes skipped at any depth (CMake-style
// build-<variant> output trees).
var ignoredDirPrefixes = []string{"build-", "build_"}

func isIgnoredDirName(name string, extra map[string]struct{}) bool {
	norm := strings.ToLower(name)
	if _, ok := ignoredDirNames[norm]; ok || util.IsScratchDir(norm) || util.IsToolchainTreeDir(norm) {
		return true
	}
	if _, ok := extra[norm]; ok {
		return true
	}
	for _, p := range ignoredDirPrefixes {
		if strings.HasPrefix(norm, p) {
			return true
		}
	}
	return false
}

// hasIgnoredSegment matches every directory segment of rel against the ignore set.
// includeLast treats the final segment as a directory too.
func hasIgnoredSegment(rel string, includeLast bool, extra map[string]struct{}) bool {
	segments := strings.Split(filepath.ToSlash(rel), "/")
	n := len(segments)
	if !includeLast {
		n--
	}
	for i := 0; i < n && i < maxPathSegments; i++ {
		if segments[i] != "" && isIgnoredDirName(segments[i], extra) {
			return true
		}
	}
	return false
}

func ignoreSet(names []string) map[string]struct{} {
	if len(names) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(names))
	for _, n := range names {
		if trimmed := strings.ToLower(strings.TrimSpace(n)); trimmed != "" {
			set[trimmed] = struct{}{}
		}
	}
	return set
}

// SupportsExtension reports whether a HISS language scanner reads files with ext, in any case.
// The answer comes from languageScanners, the dispatch table Scan itself uses.
func SupportsExtension(ext string) bool {
	return isScannableExt(strings.ToLower(ext))
}

var errOversize = errors.New("hiss: file exceeds MaxScanFileSize")

// readBounded reads at most MaxScanFileSize bytes of the file at root/rel and refuses
// anything larger, so a file that grew after its Walk stat (or a special file that never
// reaches EOF) cannot exhaust memory.
func readBounded(root, rel string) (data []byte, err error) {
	path, err := util.ConfinePath(root, rel)
	if err != nil {
		return nil, fmt.Errorf("confine %q: %w", rel, err)
	}
	// #nosec G304 -- path was produced by filepath.Walk under the scan root and re-confined
	// through util.ConfinePath, which rejects symlink escapes; the read is byte-bounded.
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", rel, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close %q: %w", rel, cerr)
		}
	}()
	data, err = io.ReadAll(io.LimitReader(f, MaxScanFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", rel, err)
	}
	if len(data) > MaxScanFileSize {
		return nil, errOversize
	}
	return data, nil
}

func isObjCDir(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), ".xcodeproj")
}

func isObjCFileMarker(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".mm") || strings.HasSuffix(lower, ".metal")
}

// IsNativeExtension reports whether ext, in any case as filepath.Ext returns it, names a file the
// native (C, C++, Objective-C++, CUDA, HIP) scanner reads, the files HISS-01's `goto` and HISS-08's
// banned-libc checks cover. Scan folds the extension to lower case and dispatches on the same set,
// so a caller deciding which files make a repository C/C++ (adopt's source detection) reads the
// audit's own scope instead of a second extension table.
func IsNativeExtension(ext string) bool {
	return isNativeExt(strings.ToLower(ext))
}

// isNativeExt is the one C-family table: C, C++, Objective-C++ (sources and the .h/.hpp/.hh
// headers), CUDA and HIP. ci filter reads it through SupportsExtension, so a file the native
// scanner reads is always code to the CI gate selection as well.
func isNativeExt(ext string) bool {
	return ext == ".c" || ext == ".cpp" || ext == ".cc" || ext == ".cxx" ||
		ext == ".h" || ext == ".hpp" || ext == ".hh" || ext == ".cu" || ext == ".hip" ||
		ext == ".mm"
}

// recordViolation appends a violation unless the cap is reached, in which case the
// report is marked truncated so no caller can mistake it for a complete result.
func recordViolation(rep *ScanReport, ruleID, file string, line int, symbol, msg string) {
	if rep.capLimit > 0 && len(rep.Violations) >= rep.capLimit {
		rep.Truncated = true
		return
	}
	if rep.Breakdown == nil {
		rep.Breakdown = make(map[string]int)
	}
	rep.Violations = append(rep.Violations, InvariantViolation{
		RuleID:     ruleID,
		FilePath:   file,
		LineNumber: line,
		Symbol:     symbol,
		Message:    msg,
	})
	rep.Breakdown[ruleID]++
}

func (r *ScanReport) recordSkippedDir(rel string) {
	r.Skips.DirCount++
	if len(r.Skips.Dirs) < maxReportedSkippedDirs {
		r.Skips.Dirs = append(r.Skips.Dirs, filepath.ToSlash(rel))
	}
}

// ConvertToBaseline converts an InvariantViolation slice to baseline infractions, each with
// the fingerprint the ratchet matches it on (baseline.AssignFingerprints). It is the one place a
// scan becomes baseline entries: the audit, `praetorctl baseline`, the gate, the standards_audit
// MCP tool, adoption and the dogfood verification all key a finding here, so a baseline one of
// them records is one every other verifies.
func ConvertToBaseline(violations []InvariantViolation) []baseline.Infraction {
	result := make([]baseline.Infraction, 0, len(violations))
	for _, v := range violations {
		result = append(result, baseline.Infraction{
			RuleID:     v.RuleID,
			FilePath:   v.FilePath,
			LineNumber: v.LineNumber,
			Symbol:     v.Symbol,
			Message:    v.Message,
			Anchor:     v.Anchor,
		})
	}
	baseline.AssignFingerprints(result)
	return result
}

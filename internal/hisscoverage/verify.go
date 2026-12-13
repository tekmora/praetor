package hisscoverage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	slashpath "path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"go.yaml.in/yaml/v3"
)

const (
	// CatalogFile is the declared enforcement evidence, relative to the repository root.
	CatalogFile = ".config/hiss/coverage.yaml"
	// FixtureDir holds the corpus that backs every claim in the catalog. It is named testdata
	// because the HISS scanner already ignores that directory name, and these files are
	// inputs to the rules rather than source governed by them: scanning them would report
	// the engine's own test data as the repository's debt.
	FixtureDir = ".config/hiss/testdata"
	// maxCatalogBytes bounds the catalog read (HISS-02).
	maxCatalogBytes = 256 * 1024
	// maxFixturesPerBucket bounds one positive, negative, gap or measured directory (HISS-02).
	maxFixturesPerBucket = 256
	// maxFixtureMarkerLines bounds the leading comment lines inspected for a hiss-fixture marker (HISS-02).
	maxFixtureMarkerLines = 32
	// fixtureMarkerPrefix introduces an intentional gap marker inside a leading fixture comment.
	fixtureMarkerPrefix = "hiss-fixture:"
	// maxCorpusDirs bounds the directories Verify walks below FixtureDir (HISS-02).
	maxCorpusDirs = 4096
	// maxCorpusEntries bounds the entries read from one directory below FixtureDir (HISS-02).
	maxCorpusEntries = 4096
	// corpusReadChunk bounds each incremental ReadDir batch while walking FixtureDir (HISS-02).
	corpusReadChunk = 256
	// maxUnownedSubtreeFindings bounds per-file findings emitted for one unowned subtree (HISS-02).
	maxUnownedSubtreeFindings = 64
)

// Bucket names within a fixture directory. A measured fixture holds a shape the scanner
// measures and reports without enforcing it: it must yield a measurement for the rule and no
// violation. A negative fixture must yield neither.
const (
	bucketPositive = "positive"
	bucketNegative = "negative"
	bucketGap      = "gap"
	bucketMeasured = "measured"
)

// ErrCatalogAbsent reports that no catalog is present.
var ErrCatalogAbsent = errors.New("hisscoverage: no coverage catalog")

// ErrClaimUnsupported reports a claim the corpus contradicts.
var ErrClaimUnsupported = errors.New("hisscoverage: declared coverage is not supported by its fixtures")

// LoadCatalog reads and validates the declared enforcement evidence.
func LoadCatalog(ctx context.Context, rootDir string) (*Catalog, error) {
	data, err := readCatalogFile(ctx, rootDir)
	if err != nil {
		return nil, err
	}
	return parseCatalog(data)
}

// readCatalogFile reads the coverage file below rootDir, bounded by maxCatalogBytes.
func readCatalogFile(ctx context.Context, rootDir string) ([]byte, error) {
	path := filepath.Join(rootDir, filepath.FromSlash(CatalogFile))
	data, err := contextopt.ReadSnapshot(ctx, path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w at %s", ErrCatalogAbsent, CatalogFile)
		}
		return nil, fmt.Errorf("read coverage catalog: %w", err)
	}
	if len(data) > maxCatalogBytes {
		return nil, fmt.Errorf("coverage catalog exceeds %d bytes", maxCatalogBytes)
	}
	return data, nil
}

// parseCatalog decodes and validates the text of a coverage file.
func parseCatalog(data []byte) (*Catalog, error) {
	catalog, err := decodeCatalog(data)
	if err != nil {
		return nil, err
	}
	if err := catalog.Validate(); err != nil {
		return nil, err
	}
	return catalog, nil
}

// decodeCatalog parses exactly one document with no unknown fields, so a misspelled key is
// an error rather than a silently dropped claim.
func decodeCatalog(data []byte) (*Catalog, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var catalog Catalog
	if err := decoder.Decode(&catalog); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("%w: document is empty", ErrCatalogAbsent)
		}
		return nil, fmt.Errorf("decode coverage catalog: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: catalog must contain exactly one document", ErrInvalidCatalog)
	}
	return &catalog, nil
}

// Finding is one way the corpus contradicted the catalog.
type Finding struct {
	Rule     string
	Language string
	Bucket   string
	Fixture  string
	Detail   string
}

// String renders a finding for a terminal report, omitting empty cell or bucket segments so
// corpus-ownership findings outside a full rule/language/bucket/fixture path format cleanly.
func (f Finding) String() string {
	head := slashJoinNonEmpty(f.Rule, f.Language)
	leaf := slashJoinNonEmpty(f.Bucket, f.Fixture)
	switch {
	case head != "" && leaf != "":
		return fmt.Sprintf("%s %s: %s", head, leaf, f.Detail)
	case head != "":
		return fmt.Sprintf("%s: %s", head, f.Detail)
	case leaf != "":
		return fmt.Sprintf("%s: %s", leaf, f.Detail)
	default:
		return f.Detail
	}
}

// slashJoinNonEmpty joins a and b with a slash when both are non-empty, or returns whichever is set.
func slashJoinNonEmpty(a, b string) string {
	switch {
	case a != "" && b != "":
		return a + "/" + b
	case a != "":
		return a
	default:
		return b
	}
}

// Report is the outcome of replaying the corpus against the catalog.
type Report struct {
	Claims   int
	Fixtures int
	Findings []Finding
	// Unbacked lists claims of detection that have no positive fixture at all. They are
	// reported separately because an unbacked claim is not yet wrong, it is merely
	// undemonstrated, and the distinction matters while the corpus is being filled in.
	Unbacked []string
	// Delegated lists claims decided by a tool this package does not run. Their enforcement
	// is not proven here, only their attribution, and saying so is the point: a claim this
	// gate cannot replay must not be indistinguishable from one it verified.
	Delegated []string
	// Unexamined lists gap fixtures explicitly marked as intentionally unparsed or
	// unrecognised by the scanner, with their stated reason, so an intentional parser or
	// scope gap is surfaced rather than silently certified.
	Unexamined []string
}

// Passed reports whether every claim survived its fixtures.
func (r *Report) Passed() bool {
	return r != nil && len(r.Findings) == 0
}

// Verify replays the fixture corpus, reconciles FixtureDir against catalog, and reports
// contradictions and unowned paths.
//
// The check runs in both directions across claims and across the directory tree. A state
// claiming detection must report each of its positive fixtures, and a state claiming none must
// leave its gap fixtures undetected, stopping the catalog from quietly becoming pessimistic
// when a rule gains coverage. Walking FixtureDir in reverse ensures every file and language
// directory on disk belongs to a valid bucket of a declared rule and language cell, naming up to
// 64 file paths in each unowned subtree and counting further files in a summary.
// An incomplete (unparsed or truncated) or zero-file fixture scan never certifies a
// negative, gap, measured, positive or delegated claim.
func Verify(ctx context.Context, rootDir string, catalog *Catalog) (*Report, error) {
	if ctx == nil {
		return nil, errors.New("hisscoverage: verify requires a context")
	}
	if err := catalog.Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	report := &Report{}
	if err := verifyCatalog(ctx, rootDir, catalog, report); err != nil {
		return nil, err
	}
	sort.Slice(report.Findings, func(a, b int) bool {
		return report.Findings[a].String() < report.Findings[b].String()
	})
	return report, nil
}

// verifyCatalog pins the corpus once and uses that handle for both replay and the ownership walk.
func verifyCatalog(ctx context.Context, rootDir string, catalog *Catalog, report *Report) (err error) {
	corpus, err := openCorpus(ctx, rootDir)
	if err != nil {
		return err
	}
	defer func() {
		if corpus != nil {
			err = errors.Join(err, corpus.Close())
		}
	}()
	if err := verifyClaims(ctx, corpus, catalog, report); err != nil {
		return err
	}
	if corpus == nil {
		return ctx.Err()
	}
	return newCorpusChecker(catalog, report).walk(ctx, corpus)
}

// openCorpus treats a missing component as an absent corpus after checking cancellation.
func openCorpus(ctx context.Context, rootDir string) (*os.Root, error) {
	corpus, err := contextopt.OpenDirectoryIn(ctx, rootDir, filepath.FromSlash(FixtureDir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("read fixture corpus %s: %w", FixtureDir, err)
	}
	return corpus, nil
}

// verifyClaims replays each declared rule and language cell against the pinned corpus.
func verifyClaims(ctx context.Context, corpus *os.Root, catalog *Catalog, report *Report) error {
	for i := 0; i < len(catalog.Rules); i++ {
		rule := &catalog.Rules[i]
		for j := 0; j < len(rule.Coverage); j++ {
			if err := verifyClaim(ctx, corpus, rule.ID, &rule.Coverage[j], report); err != nil {
				return err
			}
		}
	}
	return nil
}

// openOptionalCorpusChild pins name below parent when it is a real directory, or returns nil when
// name is absent, a symlink, or a non-directory entry (which the corpus ownership walk reports).
func openOptionalCorpusChild(ctx context.Context, parent *os.Root, name string) (*os.Root, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if parent == nil {
		return nil, nil
	}
	info, err := parent.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read fixtures %s: %w", name, err)
	}
	if !info.IsDir() {
		return nil, nil
	}
	child, err := contextopt.OpenChildDirectory(ctx, parent, name)
	if err != nil {
		return nil, fmt.Errorf("read fixtures %s: %w", name, err)
	}
	return child, nil
}

// openClaimLanguage pins FixtureDir/<ruleID>/<lang> below corpus when both segments are real directories.
func openClaimLanguage(ctx context.Context, corpus *os.Root, ruleID, lang string) (*os.Root, error) {
	ruleRoot, err := openOptionalCorpusChild(ctx, corpus, ruleID)
	if err != nil || ruleRoot == nil {
		return nil, err
	}
	langRoot, openErr := openOptionalCorpusChild(ctx, ruleRoot, lang)
	if closeErr := ruleRoot.Close(); openErr != nil || closeErr != nil {
		if langRoot != nil {
			closeErr = errors.Join(closeErr, langRoot.Close())
		}
		return nil, errors.Join(openErr, closeErr)
	}
	return langRoot, nil
}

// verifyClaim replays one rule/language claim against its pinned fixture buckets.
func verifyClaim(ctx context.Context, corpus *os.Root, ruleID string, cov *Coverage, report *Report) (err error) {
	report.Claims++
	langRoot, err := openClaimLanguage(ctx, corpus, ruleID, cov.Language)
	if err != nil {
		return err
	}
	defer func() {
		if langRoot != nil {
			err = errors.Join(err, langRoot.Close())
		}
	}()
	if err := verifyMeasured(ctx, langRoot, ruleID, cov, report); err != nil {
		return err
	}
	if !cov.ReplayedHere() {
		return verifyDelegatedClaim(ctx, langRoot, ruleID, cov, report)
	}
	if err := verifyPositiveBucket(ctx, langRoot, ruleID, cov, report); err != nil {
		return err
	}
	if err := verifyNegativeBucket(ctx, langRoot, ruleID, cov, report); err != nil {
		return err
	}
	return verifyGapBucket(ctx, langRoot, ruleID, cov, report)
}

// verifyPositiveBucket replays the positive bucket of a HISS-replayed claim.
func verifyPositiveBucket(ctx context.Context, langRoot *os.Root, ruleID string, cov *Coverage, report *Report) error {
	positives, err := replayPinnedBucket(ctx, langRoot, cov.Language, bucketPositive, ruleID, report)
	if err != nil {
		return err
	}
	appendUncertified(report, ruleID, cov.Language, bucketPositive, "", positives)
	if cov.State.ClaimsDetection() {
		if len(positives) == 0 {
			report.Unbacked = append(report.Unbacked,
				fmt.Sprintf("%s/%s claims %s with no positive fixture", ruleID, cov.Language, cov.State))
		}
		appendFindings(report, ruleID, cov.Language, bucketPositive, positives, undetected,
			"declared "+string(cov.State)+" but the fixture is not reported")
		return nil
	}
	appendFindings(report, ruleID, cov.Language, bucketPositive, positives, detected,
		"declared "+string(cov.State)+" yet the fixture is reported; the catalog understates coverage")
	return nil
}

// verifyNegativeBucket replays the negative bucket of a HISS-replayed claim: every fixture must
// be completely scanned in the claim's language and yield neither a violation nor a measurement.
func verifyNegativeBucket(ctx context.Context, langRoot *os.Root, ruleID string, cov *Coverage, report *Report) error {
	negatives, err := replayPinnedBucket(ctx, langRoot, cov.Language, bucketNegative, ruleID, report)
	if err != nil {
		return err
	}
	appendUncertified(report, ruleID, cov.Language, bucketNegative, "", negatives)
	appendFindings(report, ruleID, cov.Language, bucketNegative, negatives, detected,
		"legitimate code is reported; the rule over-matches")
	appendFindings(report, ruleID, cov.Language, bucketNegative, negatives, measured,
		"legitimate code is measured over a limit; the measurement over-matches")
	return nil
}

// verifyGapBucket replays the gap bucket of a HISS-replayed claim: every unmarked fixture must
// be completely scanned in the claim's language and go undetected, while a fixture explicitly
// marked unparsed or unexamined must still exhibit that non-analysed state.
func verifyGapBucket(ctx context.Context, langRoot *os.Root, ruleID string, cov *Coverage, report *Report) error {
	gaps, err := replayPinnedBucket(ctx, langRoot, cov.Language, bucketGap, ruleID, report)
	if err != nil {
		return err
	}
	appendUncertified(report, ruleID, cov.Language, bucketGap, "", gaps)
	appendFindings(report, ruleID, cov.Language, bucketGap, gaps, detected,
		"a fixture recorded as an undetected gap is now reported; close the gap in the catalog")
	return nil
}

// verifyMeasured replays the measured bucket in both directions: each fixture must be
// completely scanned in the claim's language, yield a measurement for the rule, and yield no
// violation. Together with the negative bucket, whose fixtures sit exactly at the limits and
// must yield no measurement, this pins the limits from both sides.
func verifyMeasured(ctx context.Context, langRoot *os.Root, ruleID string, cov *Coverage, report *Report) error {
	results, err := replayPinnedBucket(ctx, langRoot, cov.Language, bucketMeasured, ruleID, report)
	if err != nil {
		return err
	}
	appendUncertified(report, ruleID, cov.Language, bucketMeasured, "", results)
	appendFindings(report, ruleID, cov.Language, bucketMeasured, results, unmeasured,
		"declared measured but the fixture yields no measurement")
	appendFindings(report, ruleID, cov.Language, bucketMeasured, results, detected,
		"a measured fixture is reported as a violation; a measurement must never be enforced")
	return nil
}

// verifyDelegatedClaim checks a claim whose runner is not the HISS scanner.
//
// What can be verified here is the attribution, not the enforcement: the deciding tool is
// golangci-lint, gitleaks, the forge commit check or a CI step, none of which this package
// runs. So every bucket is held to one expectation -- a complete scan by the HISS scanner must
// report none of them, and for every language a HISS scanner reads it must examine at least one
// file of that language. If it reports one, or fails to complete its scan, attribution is not
// certified.
//
// The delegation itself is recorded so a reader can see which claims this gate proves and
// which it only attributes. An unreplayed claim that passes silently would be indistinguishable
// from a verified one, which is the state this whole mechanism replaced.
func verifyDelegatedClaim(ctx context.Context, langRoot *os.Root, ruleID string, cov *Coverage, report *Report) error {
	note := fmt.Sprintf("%s/%s is decided by %s, not replayed here", ruleID, cov.Language, cov.Runner)
	if !scannerLanguages[cov.Language] {
		note += fmt.Sprintf(" (no HISS scanner reads %s)", cov.Language)
	}
	report.Delegated = append(report.Delegated, note)
	buckets := [...]string{bucketPositive, bucketNegative, bucketGap}
	for i := 0; i < len(buckets); i++ {
		results, err := replayPinnedBucket(ctx, langRoot, cov.Language, buckets[i], ruleID, report)
		if err != nil {
			return err
		}
		appendUncertified(report, ruleID, cov.Language, buckets[i], cov.Runner, results)
		appendFindings(report, ruleID, cov.Language, buckets[i], results, detected,
			"attributed to "+cov.Runner+" yet the HISS scanner reports it; the runner is wrong")
	}
	return nil
}

// intentionalKind names the non-analysed outcome a gap fixture explicitly marks as its subject.
type intentionalKind string

const (
	// intentionalNone means the fixture carries no non-analysed gap marker.
	intentionalNone intentionalKind = ""
	// intentionalUnparsed marks a gap fixture whose syntax error keeps the scanner from parsing it.
	intentionalUnparsed intentionalKind = "unparsed"
	// intentionalUnexamined marks a gap fixture whose path or shape the language scanner declines.
	intentionalUnexamined intentionalKind = "unexamined"
)

// nativeLanguages lists the coverage keys internal/hiss records for the native ("c") scanner.
var nativeLanguages = [...]string{"c", "cpp", "cuda", "objective-c++"}

// scannerLanguages lists the coverage language names implemented by internal/hiss scanners.
var scannerLanguages = map[string]bool{
	"go": true, "c": true, "cpp": true, "cuda": true, "objective-c++": true,
	"python": true, "rust": true, "javascript": true, "typescript": true,
	"svelte": true, "shell": true, "github-actions": true, "systemd": true, "ansible": true,
}

// commentPrefixes lists the leading comment openers a fixture header marker may sit behind.
var commentPrefixes = [...]string{"//", "#", ";", "/*", "<!--"}

// fixtureResult records what the scanner said about one fixture for one rule.
type fixtureResult struct {
	// name is the fixture file name within its bucket directory.
	name string
	// detected is true when a certified scan reported the fixture as a violation of the rule.
	detected bool
	// measured is true when a certified scan measured the fixture over a limit of the rule.
	measured bool
	// rawDetected records whether Breakdown named the rule before certification gating.
	rawDetected bool
	// incomplete states why ScanReport.Incomplete refused to certify the scan, or "".
	incomplete string
	// unexamined states why no HISS language scanner examined a file of stage.language, or "".
	unexamined string
	// unparsed is true when the scan recorded at least one unparseable file.
	unparsed bool
	// truncated is true when the scan stopped at an infraction, file or AST-depth bound.
	truncated bool
	// hasUnscanned is true when the walk observed at least one regular unscanned file.
	hasUnscanned bool
	// marked names the intentional non-analysed class declared in the fixture header, if any.
	marked intentionalKind
	// markedReason holds the mandatory explanation accompanying marked.
	markedReason string
	// markerErr describes a malformed hiss-fixture header comment, if any.
	markerErr string
}

// certified reports whether the fixture's scan completed over its declared language with no
// intentional non-analysed marker, allowing detection and measurement predicates to read it.
func (r fixtureResult) certified() bool {
	return r.incomplete == "" && r.unexamined == "" && r.markerErr == "" && r.marked == intentionalNone
}

// detected selects certified fixtures reported as violations.
func detected(r fixtureResult) bool { return r.certified() && r.detected }

// undetected selects certified fixtures not reported as violations.
func undetected(r fixtureResult) bool { return r.certified() && !r.detected }

// measured selects certified fixtures measured over a complexity limit of the rule.
func measured(r fixtureResult) bool { return r.certified() && r.measured }

// unmeasured selects certified fixtures yielding no measurement for the rule.
func unmeasured(r fixtureResult) bool { return r.certified() && !r.measured }

// appendFindings records a finding for every fixture the predicate selects.
func appendFindings(report *Report, ruleID, lang, bucket string, results []fixtureResult, selects func(fixtureResult) bool, detail string) {
	for i := 0; i < len(results); i++ {
		if selects(results[i]) {
			report.Findings = append(report.Findings, Finding{
				Rule: ruleID, Language: lang, Bucket: bucket, Fixture: results[i].name, Detail: detail,
			})
		}
	}
}

// appendUncertified records findings for fixtures whose scan could not certify their bucket's
// expectation, and records accepted intentional gap markers in report.Unexamined.
func appendUncertified(report *Report, ruleID, lang, bucket, runner string, results []fixtureResult) {
	for i := 0; i < len(results); i++ {
		r := results[i]
		if r.certified() {
			continue
		}
		detail := uncertifiedDetail(r, lang, bucket, runner)
		if detail != "" {
			report.Findings = append(report.Findings, Finding{
				Rule: ruleID, Language: lang, Bucket: bucket, Fixture: r.name, Detail: detail,
			})
			continue
		}
		if r.marked != intentionalNone {
			report.Unexamined = append(report.Unexamined,
				fmt.Sprintf("%s/%s %s/%s: intentionally %s (%s)", ruleID, lang, bucket, r.name, r.marked, r.markedReason))
		}
	}
}

// uncertifiedDetail returns the finding text for an uncertified fixture result, or "" when the
// non-analysed outcome is an accepted intentional gap or a scannerless delegated language.
func uncertifiedDetail(r fixtureResult, lang, bucket, runner string) string {
	if r.markerErr != "" {
		return "invalid fixture marker: " + r.markerErr
	}
	replayedHere := runner == "" || runner == RunnerHISS
	if r.marked != intentionalNone {
		if !replayedHere || bucket != bucketGap {
			return fmt.Sprintf("fixture is marked %s (%s), which is only valid in %s/ of a HISS-replayed claim",
				r.marked, r.markedReason, bucketGap)
		}
		return markedGapDetail(r, lang)
	}
	if !replayedHere {
		return delegatedUncertifiedDetail(r, lang, runner)
	}
	if r.incomplete != "" {
		return "fixture scan is incomplete: " + r.incomplete
	}
	return fmt.Sprintf("fixture scan examined no %s file: %s", lang, r.unexamined)
}

// delegatedUncertifiedDetail checks an uncertified fixture of a claim delegated to runner.
func delegatedUncertifiedDetail(r fixtureResult, lang, runner string) string {
	if r.incomplete != "" {
		return fmt.Sprintf("attributed to %s yet fixture scan is incomplete: %s", runner, r.incomplete)
	}
	if r.rawDetected {
		return fmt.Sprintf("attributed to %s yet the HISS scanner reports it; the runner is wrong", runner)
	}
	if !scannerLanguages[lang] && r.hasUnscanned {
		return ""
	}
	return fmt.Sprintf("attributed to %s yet fixture scan examined no %s file: %s", runner, lang, r.unexamined)
}

// markedGapDetail checks a gap fixture that explicitly declares itself unparsed or unexamined.
func markedGapDetail(r fixtureResult, lang string) string {
	if r.truncated {
		return "marked " + string(r.marked) + " yet fixture scan truncated at an analysis bound"
	}
	if r.rawDetected {
		return "a fixture recorded as an undetected gap is now reported; close the gap in the catalog"
	}
	if r.marked == intentionalUnparsed {
		if !r.unparsed {
			return fmt.Sprintf("marked unparsed (%s) yet the scanner parsed the %s fixture cleanly", r.markedReason, lang)
		}
		return ""
	}
	if r.incomplete != "" {
		return "marked unexamined yet fixture scan is incomplete: " + r.incomplete
	}
	if r.unexamined == "" {
		return fmt.Sprintf("marked unexamined (%s) yet the scanner examined the %s fixture", r.markedReason, lang)
	}
	return ""
}

// replayBucket opens base as a confinement root and replays bucket through replayPinnedBucket.
func replayBucket(ctx context.Context, base, bucket, ruleID string, report *Report) (_ []fixtureResult, err error) {
	langRoot, err := contextopt.OpenDirectory(ctx, base)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, langRoot.Close()) }()
	return replayPinnedBucket(ctx, langRoot, filepath.Base(base), bucket, ruleID, report)
}

// openReplayBucket pins bucket below langRoot, skipping absent or symlinked buckets and refusing a non-directory file.
func openReplayBucket(ctx context.Context, langRoot *os.Root, bucket string) (*os.Root, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if langRoot == nil {
		return nil, nil
	}
	info, err := langRoot.Lstat(bucket)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read fixtures %s: %w", bucket, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("read fixtures %s: not a directory", bucket)
	}
	bucketRoot, err := contextopt.OpenChildDirectory(ctx, langRoot, bucket)
	if err != nil {
		return nil, fmt.Errorf("read fixtures %s: %w", bucket, err)
	}
	return bucketRoot, nil
}

// replayPinnedBucket scans every fixture in bucket below langRoot and reports whether ruleID fired.
// An absent or symlinked bucket returns nil without error (symlinks are reported by corpusChecker).
func replayPinnedBucket(ctx context.Context, langRoot *os.Root, language, bucket, ruleID string, report *Report) (_ []fixtureResult, err error) {
	bucketRoot, err := openReplayBucket(ctx, langRoot, bucket)
	if err != nil || bucketRoot == nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, bucketRoot.Close()) }()
	entries, err := readPinnedDir(ctx, bucketRoot, slashpath.Join(ruleID, language, bucket))
	if err != nil {
		return nil, err
	}
	staged := fixtureStage{ruleID: ruleID, language: language}
	results := make([]fixtureResult, 0, len(entries))
	for i := 0; i < len(entries) && i < maxFixturesPerBucket; i++ {
		if entries[i].IsDir() {
			continue
		}
		result, err := staged.reported(ctx, bucketRoot, entries[i].Name())
		if err != nil {
			return nil, err
		}
		report.Fixtures++
		results = append(results, result)
	}
	return results, nil
}

// fixtureStage is the rule a bucket's fixtures are replayed for and the language they are
// staged as.
type fixtureStage struct {
	ruleID   string
	language string
}

// reported scans one fixture from the pinned bucket directory in isolation and propagates scan
// completion and language examination into the fixtureResult before recording rule violations.
//
// Each fixture is scanned alone in a temporary directory so a finding cannot be attributed
// to a neighbouring file, and so a fixture that fails to parse cannot silently suppress the
// rest of its bucket. It is staged where the scan reads its language (hiss.FixturePath): a
// GitHub Actions workflow in .github/workflows, any other fixture at the root. An archive
// fixture (archive.go) is staged as the files it holds, each at its own path.
func (stage fixtureStage) reported(ctx context.Context, dir *os.Root, name string) (result fixtureResult, err error) {
	result.name = name
	data, err := contextopt.ReadRootSnapshot(ctx, dir, name)
	if err != nil {
		return result, fmt.Errorf("read fixture %s: %w", name, err)
	}
	result.marked, result.markedReason, result.markerErr = parseFixtureMarker(data)
	tmp, err := os.MkdirTemp("", "hiss-fixture-")
	if err != nil {
		return result, fmt.Errorf("create fixture root: %w", err)
	}
	// A cleanup failure leaves a scratch directory behind and is joined into the result
	// rather than discarded: a verifier that silently ignores its own errors is the shape
	// this package exists to detect.
	defer func() { err = errors.Join(err, os.RemoveAll(tmp)) }()
	if err := stage.stage(tmp, name, data); err != nil {
		return result, fmt.Errorf("stage fixture %s: %w", name, err)
	}
	rep, scanErr := hiss.Scan(ctx, tmp, hiss.ScanOptions{})
	if scanErr != nil {
		return result, fmt.Errorf("scan fixture %s: %w", name, scanErr)
	}
	result.recordScan(rep, stage.ruleID, stage.language)
	return result, nil
}

// recordScan propagates scan completion and language examination into r before recording
// rule findings or complexity measurements, so no predicate can read an unexamined or
// incomplete scan as clean compliance or valid detection.
func (r *fixtureResult) recordScan(rep *hiss.ScanReport, ruleID, language string) {
	if rep == nil {
		r.incomplete = "scan returned no report"
		return
	}
	r.rawDetected = rep.Breakdown[ruleID] > 0
	r.truncated = rep.Truncated
	r.unparsed = rep.Skips.Unparsed > 0
	r.hasUnscanned = rep.Coverage != nil && rep.Coverage.UnscannedFiles > 0
	r.incomplete = scanIncompleteReason(rep)
	if r.incomplete == "" && !examinedLanguage(rep.Coverage, language) {
		r.unexamined = scanUnexaminedReason(rep, language)
	}
	if !r.certified() {
		return
	}
	r.detected = r.rawDetected
	r.measured = measuresRule(rep.Complexity.Measurements, ruleID)
}

// scanIncompleteReason explains why rep.Incomplete refused to certify the scan, or returns "".
func scanIncompleteReason(rep *hiss.ScanReport) string {
	if !rep.Incomplete() {
		return ""
	}
	switch {
	case rep.Truncated && rep.Skips.Unparsed > 0:
		return fmt.Sprintf("scan truncated at an analysis bound and %d file(s) yielded no analyzable structure", rep.Skips.Unparsed)
	case rep.Truncated:
		return "scan truncated at an analysis bound"
	default:
		return fmt.Sprintf("%d file(s) yielded no analyzable structure", rep.Skips.Unparsed)
	}
}

// scanUnexaminedReason explains why no HISS scanner examined any file of language.
func scanUnexaminedReason(rep *hiss.ScanReport, language string) string {
	if !scannerLanguages[language] {
		return fmt.Sprintf("no HISS scanner reads %s", language)
	}
	if rep.Coverage != nil && rep.Coverage.UnscannedFiles > 0 {
		return fmt.Sprintf("0 %s file(s) examined (%d file(s) left unscanned)", language, rep.Coverage.UnscannedFiles)
	}
	if rep.Skips.Oversize > 0 || rep.Skips.Symlinks > 0 || rep.Skips.Irregular > 0 {
		return fmt.Sprintf("0 %s file(s) examined (skipped oversize=%d symlinks=%d irregular=%d)",
			language, rep.Skips.Oversize, rep.Skips.Symlinks, rep.Skips.Irregular)
	}
	return fmt.Sprintf("0 %s file(s) examined", language)
}

// examinedLanguage reports whether cov records at least one examined file for language.
func examinedLanguage(cov *hiss.ScanCoverage, language string) bool {
	if cov == nil || cov.FilesRead <= 0 {
		return false
	}
	if language == "c" {
		total := 0
		for i := 0; i < len(nativeLanguages); i++ {
			total += cov.LanguagesRead[nativeLanguages[i]]
		}
		return total > 0
	}
	return cov.LanguagesRead[language] > 0
}

// parseFixtureMarker reads an optional `hiss-fixture: <unparsed|unexamined>: <reason>` header
// from the leading comment lines of a fixture, returning (kind, reason, errDetail).
func parseFixtureMarker(data []byte) (intentionalKind, string, string) {
	text := string(data)
	var kind intentionalKind
	var reason string
	for i := 0; i < maxFixtureMarkerLines && text != ""; i++ {
		var line string
		line, text, _ = strings.Cut(text, "\n")
		body, stop := nextHeaderComment(line)
		if stop {
			break
		}
		spec, marked := strings.CutPrefix(body, fixtureMarkerPrefix)
		if !marked {
			continue
		}
		if kind != intentionalNone {
			return intentionalNone, "", "declares hiss-fixture marker more than once"
		}
		parsedKind, parsedReason, errDetail := parseMarkerSpec(spec)
		if errDetail != "" {
			return intentionalNone, "", errDetail
		}
		kind, reason = parsedKind, parsedReason
	}
	return kind, reason, ""
}

// nextHeaderComment classifies one leading fixture line as comment text, blank, or code start.
func nextHeaderComment(line string) (string, bool) {
	if strings.TrimSpace(line) == "" {
		return "", false
	}
	body, ok := trimFixtureComment(line)
	return body, !ok
}

// trimFixtureComment strips one leading comment opener and any closing comment token.
func trimFixtureComment(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	for i := 0; i < len(commentPrefixes); i++ {
		if rest, ok := strings.CutPrefix(trimmed, commentPrefixes[i]); ok {
			rest = strings.TrimSuffix(strings.TrimSpace(rest), "*/")
			rest = strings.TrimSuffix(strings.TrimSpace(rest), "-->")
			return strings.TrimSpace(rest), true
		}
	}
	return "", false
}

// parseMarkerSpec validates the `<unparsed|unexamined>: <reason>` payload after `hiss-fixture:`.
func parseMarkerSpec(spec string) (intentionalKind, string, string) {
	rawKind, rawReason, hasColon := strings.Cut(strings.TrimSpace(spec), ":")
	kind := intentionalKind(strings.TrimSpace(rawKind))
	if kind != intentionalUnparsed && kind != intentionalUnexamined {
		return intentionalNone, "", fmt.Sprintf("unknown hiss-fixture class %q (want unparsed or unexamined)", strings.TrimSpace(rawKind))
	}
	reason := strings.TrimSpace(rawReason)
	if !hasColon || reason == "" {
		return intentionalNone, "", fmt.Sprintf("hiss-fixture %s marker requires a non-empty ': <reason>'", kind)
	}
	return kind, reason, ""
}

// stage writes one fixture's bytes below root: an archive as the files it holds, any other
// fixture where the scan reads its language.
func (stage fixtureStage) stage(root, name string, data []byte) error {
	if filepath.Ext(name) == archiveExt {
		return stageArchive(root, data)
	}
	target := filepath.Join(root, filepath.FromSlash(hiss.FixturePath(stage.language, name)))
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return err
	}
	return os.WriteFile(target, data, 0o600)
}

// measuresRule reports whether any measurement belongs to ruleID.
func measuresRule(measurements []hiss.Measurement, ruleID string) bool {
	for i := 0; i < len(measurements); i++ {
		if measurements[i].RuleID == ruleID {
			return true
		}
	}
	return false
}

// checkBelowRoot verifies target resolves strictly below rootDir with no ".." traversal.
func checkBelowRoot(rootDir, target string) error {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return fmt.Errorf("resolve repository root %s: %w", rootDir, err)
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("resolve fixture path %s: %w", target, err)
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || !filepath.IsLocal(rel) {
		return fmt.Errorf("fixture corpus path %s escapes repository root %s", target, rootDir)
	}
	return nil
}

// childKind classifies one filesystem entry discovered inside a corpus directory.
type childKind int

const (
	// childRegular marks a regular file inside FixtureDir.
	childRegular childKind = iota
	// childDir marks a real directory (never a symlink) inside FixtureDir.
	childDir
	// childSymlink marks a symbolic link inside FixtureDir.
	childSymlink
	// childIrregular marks a non-regular, non-directory, non-symlink entry inside FixtureDir.
	childIrregular
)

// corpusChecker walks FixtureDir and reports every file or directory that belongs to no
// declared rule/language cell or sits outside a valid fixture bucket.
type corpusChecker struct {
	rules    map[string]bool
	cells    map[string]bool
	report   *Report
	dirsLeft int
}

// newCorpusChecker indexes catalog's rules and rule/language cells for the corpus walk.
func newCorpusChecker(catalog *Catalog, report *Report) *corpusChecker {
	c := &corpusChecker{
		rules:    make(map[string]bool, len(catalog.Rules)),
		cells:    make(map[string]bool, len(catalog.Rules)*4),
		report:   report,
		dirsLeft: maxCorpusDirs,
	}
	for i := 0; i < len(catalog.Rules); i++ {
		rule := &catalog.Rules[i]
		c.rules[rule.ID] = true
		for j := 0; j < len(rule.Coverage); j++ {
			c.cells[rule.ID+"/"+rule.Coverage[j].Language] = true
		}
	}
	return c
}

// readPinnedDir lists a pinned directory in bounded chunks under ctx.
func readPinnedDir(ctx context.Context, dir *os.Root, label string) (entries []fs.DirEntry, err error) {
	f, err := dir.Open(".")
	if err != nil {
		return nil, fmt.Errorf("read fixture corpus %s: %w", label, err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return readDirChunks(ctx, f, label)
}

// readDirBounded lists the pinned directory itself, charging it once to the walk budget.
func (c *corpusChecker) readDirBounded(ctx context.Context, dir *os.Root) ([]fs.DirEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if c.dirsLeft <= 0 {
		return nil, fmt.Errorf("fixture corpus exceeds %d directories", maxCorpusDirs)
	}
	c.dirsLeft--
	return readPinnedDir(ctx, dir, dir.Name())
}

// readDirChunks reads entries from f in corpusReadChunk batches up to maxCorpusEntries+1,
// checking ctx.Err() before every read and sorting the result once io.EOF is reached.
func readDirChunks(ctx context.Context, f fs.ReadDirFile, dir string) ([]fs.DirEntry, error) {
	var entries []fs.DirEntry
	for step := 0; step <= maxCorpusEntries+1; step++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("verify fixture corpus: %w", err)
		}
		batch, readErr := f.ReadDir(min(corpusReadChunk, maxCorpusEntries+1-len(entries)))
		entries = append(entries, batch...)
		if len(entries) > maxCorpusEntries {
			overflow := fmt.Errorf("fixture directory %s exceeds %d entries", dir, maxCorpusEntries)
			if errors.Is(readErr, io.EOF) {
				return nil, overflow
			}
			return nil, errors.Join(overflow, readErr)
		}
		if errors.Is(readErr, io.EOF) {
			sort.Slice(entries, func(a, b int) bool {
				return entries[a].Name() < entries[b].Name()
			})
			return entries, nil
		}
		if readErr != nil {
			return nil, fmt.Errorf("read fixture corpus %s: %w", dir, readErr)
		}
	}
	return nil, fmt.Errorf("fixture directory %s exceeds %d read steps", dir, maxCorpusEntries+1)
}

// entryKind classifies the directory entry as listed, without resolving its path again.
func entryKind(entry fs.DirEntry) childKind {
	mode := entry.Type()
	switch {
	case mode&os.ModeSymlink != 0:
		return childSymlink
	case mode.IsDir():
		return childDir
	case mode.IsRegular():
		return childRegular
	default:
		return childIrregular
	}
}

// nonRegularFindingDetail describes a symlink or special file found inside FixtureDir.
func nonRegularFindingDetail(rel string, kind childKind) string {
	if kind == childSymlink {
		return fmt.Sprintf("unowned symlink %s: symbolic links inside %s are not followed", rel, FixtureDir)
	}
	return fmt.Sprintf("unowned non-regular entry %s: only regular fixture files are permitted", rel)
}

// leafFindingDetail formats the finding detail for a non-directory entry at rel.
func leafFindingDetail(rel, regularSuffix string, kind childKind) string {
	if kind != childRegular {
		return nonRegularFindingDetail(rel, kind)
	}
	return fmt.Sprintf("unowned fixture %s %s", rel, regularSuffix)
}

// isValidBucket reports whether name is one of the four replayed fixture buckets.
func isValidBucket(name string) bool {
	switch name {
	case bucketPositive, bucketNegative, bucketGap, bucketMeasured:
		return true
	default:
		return false
	}
}

// corpusLocation identifies a directory in the report independently of its pinned handle.
type corpusLocation struct {
	rel    string
	rule   string
	lang   string
	bucket string
}

// unownedTarget shares the file count and report limit across one entire unowned subtree.
type unownedTarget struct {
	corpusLocation
	kind   string
	reason string
	files  int
}

type corpusFrame struct {
	corpusLocation
	dir     *os.Root
	entries []fs.DirEntry
	target  *unownedTarget
}

// directoryFrame assigns ownership only until the first unowned directory on a branch.
func (c *corpusChecker) directoryFrame(parent *corpusFrame, name string) corpusFrame {
	loc := parent.corpusLocation
	loc.rel = slashpath.Join(loc.rel, name)
	if parent.target != nil {
		return corpusFrame{corpusLocation: loc, target: parent.target}
	}
	var kind, reason string
	switch {
	case loc.rule == "":
		loc.rule = name
		if !c.rules[name] {
			kind, reason = "rule directory", fmt.Sprintf("%s is not declared in %s", name, CatalogFile)
		}
	case loc.lang == "":
		loc.lang = name
		if !c.cells[loc.rule+"/"+name] {
			kind, reason = "language directory", fmt.Sprintf("%s/%s is not declared in %s", loc.rule, name, CatalogFile)
		}
	case loc.bucket == "":
		loc.bucket = name
		if !isValidBucket(name) {
			kind, reason = "bucket directory", fmt.Sprintf("bucket %q is not positive, negative, gap or measured", name)
		}
	default:
		kind, reason = "nested directory", "nested directories inside a fixture bucket are not replayed"
	}
	frame := corpusFrame{corpusLocation: loc}
	if kind != "" {
		frame.target = &unownedTarget{corpusLocation: loc, kind: kind, reason: reason}
	}
	return frame
}

// walk visits one entry or finishes one directory per step. Only the current chain holds
// handles. The caller owns corpus and walk closes all handles below it, including on error.
func (c *corpusChecker) walk(ctx context.Context, corpus *os.Root) (err error) {
	entries, err := c.readDirBounded(ctx, corpus)
	if err != nil {
		return err
	}
	stack := []corpusFrame{{corpusLocation: corpusLocation{rel: FixtureDir}, dir: corpus, entries: entries}}
	defer func() {
		for i := len(stack) - 1; i > 0; i-- {
			err = errors.Join(err, stack[i].dir.Close())
		}
	}()
	for step := 0; step < maxCorpusDirs*(maxCorpusEntries+1); step++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		stack, err = c.advance(ctx, stack)
		if err != nil || len(stack) == 0 {
			return err
		}
	}
	return fmt.Errorf("fixture corpus exceeded walk step limit")
}

// advance visits the next entry or finishes the current directory and pops its frame.
func (c *corpusChecker) advance(ctx context.Context, stack []corpusFrame) ([]corpusFrame, error) {
	top := len(stack) - 1
	parent := &stack[top]
	if len(parent.entries) != 0 {
		return c.visitEntry(ctx, stack)
	}
	if target := parent.target; target != nil && parent.rel == target.rel {
		c.finishUnownedSubtree(target)
	}
	if top == 0 {
		return nil, nil
	}
	return stack[:top], parent.dir.Close()
}

// visitEntry consumes an entry from its pinned parent and pushes a pinned frame for a directory.
func (c *corpusChecker) visitEntry(ctx context.Context, stack []corpusFrame) ([]corpusFrame, error) {
	parent := &stack[len(stack)-1]
	entry := parent.entries[0]
	parent.entries = parent.entries[1:]
	name, kind := entry.Name(), entryKind(entry)
	if kind != childDir {
		c.recordLeaf(parent, name, kind)
		return stack, nil
	}
	child := c.directoryFrame(parent, name)
	dir, err := contextopt.OpenChildDirectory(ctx, parent.dir, name)
	if err != nil {
		return stack, fmt.Errorf("open fixture directory %s: %w", child.rel, err)
	}
	child.dir = dir
	child.entries, err = c.readDirBounded(ctx, dir)
	if err != nil {
		return stack, errors.Join(err, dir.Close())
	}
	return append(stack, child), nil
}

// recordLeaf counts leaves against their unowned subtree or checks their declared location.
func (c *corpusChecker) recordLeaf(parent *corpusFrame, name string, kind childKind) {
	rel := slashpath.Join(parent.rel, name)
	if t := parent.target; t != nil {
		t.files++
		if t.files <= maxUnownedSubtreeFindings {
			sub := strings.TrimPrefix(rel, t.rel+"/")
			c.report.Findings = append(c.report.Findings, t.entryFinding(rel, sub, kind))
		}
		return
	}
	if parent.bucket != "" && kind == childRegular {
		return
	}
	suffix := "maps to no declared rule and language cell"
	if parent.lang != "" {
		suffix = "sits outside a fixture bucket"
	}
	c.report.Findings = append(c.report.Findings, Finding{Rule: parent.rule, Language: parent.lang,
		Bucket: parent.bucket, Fixture: name, Detail: leafFindingDetail(rel, suffix, kind)})
}

// finishUnownedSubtree appends the empty-directory finding or the overflow summary finding.
func (c *corpusChecker) finishUnownedSubtree(target *unownedTarget) {
	if target.files == 0 {
		detail := fmt.Sprintf("unowned %s %s: %s", target.kind, target.rel, target.reason)
		c.report.Findings = append(c.report.Findings, Finding{
			Rule: target.rule, Language: target.lang, Bucket: target.bucket, Detail: detail,
		})
		return
	}
	if target.files > maxUnownedSubtreeFindings {
		extra := target.files - maxUnownedSubtreeFindings
		detail := fmt.Sprintf("unowned %s %s: %d further unowned file(s) omitted (%s)",
			target.kind, target.rel, extra, target.reason)
		c.report.Findings = append(c.report.Findings, Finding{
			Rule: target.rule, Language: target.lang, Bucket: target.bucket, Detail: detail,
		})
	}
}

// entryFinding builds the Finding for one unowned leaf entry at entryRel (entrySub below target.rel).
func (t unownedTarget) entryFinding(entryRel, entrySub string, kind childKind) Finding {
	lang, bucket, fixture := t.lang, t.bucket, entrySub
	if lang == "" {
		if head, rest, ok := strings.Cut(fixture, "/"); ok {
			lang, fixture = head, rest
		}
	}
	if bucket == "" {
		if head, rest, ok := strings.Cut(fixture, "/"); ok {
			bucket, fixture = head, rest
		}
	}
	detail := fmt.Sprintf("unowned fixture %s: %s", entryRel, t.reason)
	if kind != childRegular {
		detail = nonRegularFindingDetail(entryRel, kind)
	}
	return Finding{Rule: t.rule, Language: lang, Bucket: bucket, Fixture: fixture, Detail: detail}
}

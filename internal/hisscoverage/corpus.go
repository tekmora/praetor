package hisscoverage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// fixtureBuckets lists every bucket captured or reported incomplete for a catalog claim.
var fixtureBuckets = [...]string{bucketMeasured, bucketPositive, bucketNegative, bucketGap}

// corpusSnapshot owns the captured buckets for each catalog claim in one Verify run.
type corpusSnapshot map[fixtureStage]claimSnapshot

// claimSnapshot indexes a rule and language's captured buckets by catalog bucket name.
type claimSnapshot map[string]bucketSnapshot

// bucketSnapshot retains the captured fixture bytes and findings about the same listing.
type bucketSnapshot struct {
	stage    fixtureStage
	store    *fixtureStore
	files    []capturedFixture
	findings []Finding
}

// corpusOpenerKey lets a test return a descriptor inspection failure after acquisition.
type corpusOpenerKey struct{}

// openCorpusSnapshot pins the corpus once, captures the catalog's buckets, then closes all
// source directory handles before replay. Further consumers, including ownership checks, share this snapshot.
func (store *fixtureStore) openCorpusSnapshot(ctx context.Context, rootDir string, catalog *Catalog) (_ corpusSnapshot, err error) {
	corpus := make(corpusSnapshot)
	open := contextopt.OpenSnapshotDirectoryIn
	if stub, ok := ctx.Value(corpusOpenerKey{}).(func(context.Context, string, string) (*contextopt.SnapshotDirectory, error)); ok {
		open = stub
	}
	root, err := open(ctx, rootDir, filepath.FromSlash(FixtureDir))
	if err != nil {
		if !contextopt.MissingSnapshotComponent(err) {
			return nil, fmt.Errorf("open fixture corpus: %w", err)
		}
		absent, inspectErr := util.DirectoryAbsentContext(ctx, filepath.Join(rootDir, filepath.FromSlash(FixtureDir)), err)
		if absent {
			return corpus, nil
		}
		return nil, fmt.Errorf("open fixture corpus: %w", inspectErr)
	}
	defer func() { err = errors.Join(err, root.Close(), ctx.Err()) }()
	for i := 0; i < len(catalog.Rules); i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := corpus.captureRule(ctx, root, &catalog.Rules[i], store); err != nil {
			return nil, err
		}
	}
	return corpus, nil
}

// captureRule reads a catalog rule through its directory in the pinned corpus.
func (corpus corpusSnapshot) captureRule(ctx context.Context, root *contextopt.SnapshotDirectory, rule *Rule, store *fixtureStore) (err error) {
	dir, err := contextopt.OpenOptionalChildDirectory(ctx, root, rule.ID)
	if err != nil {
		return fmt.Errorf("open fixture rule %s: %w", rule.ID, err)
	}
	if dir == nil {
		return nil
	}
	defer func() { err = errors.Join(err, dir.Close(), ctx.Err()) }()
	var seen languageDirectories
	if len(rule.Coverage) > 1 {
		seen = make(languageDirectories, len(rule.Coverage))
	}
	for i := 0; i < len(rule.Coverage); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		stage := fixtureStage{ruleID: rule.ID, language: rule.Coverage[i].fixtureLanguage()}
		claim, err := stage.captureClaim(ctx, dir, store, seen)
		if err != nil {
			return err
		}
		corpus[stage] = claim
	}
	return nil
}

// languageDirectories records the first language to capture each physical directory of a rule.
type languageDirectories map[contextopt.DirectoryIdentity]string

// register rejects a second spelling before its buckets can be listed again.
func (seen languageDirectories) register(ctx context.Context, stage fixtureStage, identify func(context.Context) (contextopt.DirectoryIdentity, error)) error {
	if seen == nil {
		return nil // A rule with one language cannot alias a previous claim.
	}
	ctx, cancel := context.WithTimeout(ctx, contextopt.MaxDuration)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	id, err := identify(ctx)
	if err := errors.Join(err, ctx.Err()); err != nil {
		return fmt.Errorf("identify fixture directory for rule %s language %q: %w", stage.ruleID, stage.language, err)
	}
	if first, ok := seen[id]; ok {
		return fmt.Errorf("%w: rule %s language %q shares its fixture directory with %q",
			ErrInvalidCatalog, stage.ruleID, stage.language, first)
	}
	seen[id] = stage.language
	return nil
}

// captureClaim captures each bucket relative to the pinned language directory.
func (stage fixtureStage) captureClaim(ctx context.Context, rule *contextopt.SnapshotDirectory, store *fixtureStore, seen languageDirectories) (_ claimSnapshot, err error) {
	dir, err := contextopt.OpenOptionalChildDirectory(ctx, rule, stage.language)
	if err != nil {
		return nil, escapedError{fmt.Errorf("open fixture language %s: %w", stage.language, err)}
	}
	if dir == nil {
		return nil, nil
	}
	defer func() { err = errors.Join(err, dir.Close(), ctx.Err()) }()
	if err := seen.register(ctx, stage, dir.Identity); err != nil {
		return nil, err
	}
	claim := make(claimSnapshot, len(fixtureBuckets))
	for _, name := range fixtureBuckets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		bucket, err := stage.captureBucket(ctx, dir, name, store)
		if err != nil {
			return nil, err
		}
		claim[name] = bucket
	}
	return claim, nil
}

// captureBucket pins one bucket for both its bounded listing and its regular file reads.
func (stage fixtureStage) captureBucket(ctx context.Context, parent *contextopt.SnapshotDirectory, name string, store *fixtureStore) (bucket bucketSnapshot, err error) {
	bucket.stage, bucket.store = stage, store
	dir, err := contextopt.OpenOptionalChildDirectory(ctx, parent, name)
	if err != nil {
		return bucket, fmt.Errorf("open fixture bucket %s: %w", name, err)
	}
	if dir == nil {
		return bucket, nil
	}
	defer func() { err = errors.Join(err, dir.Close(), ctx.Err()) }()
	var report Report
	entries, err := readBucketEntries(ctx, dir)
	if errors.Is(util.SoleCause(err), contextopt.ErrUnionDirectory) {
		stage.recordFixtureError(&report, name, "", escapedError{err})
		bucket.findings = report.Findings
		return bucket, nil
	}
	if err != nil {
		return bucket, err
	}
	files, err := stage.listedFixtures(ctx, name, entries, &report)
	if err != nil {
		return bucket, err
	}
	for _, listed := range files {
		if err := bucket.captureFile(ctx, dir, name, listed, &report); err != nil {
			return bucket, err
		}
	}
	bucket.findings = report.Findings
	return bucket, nil
}

// listedFixtures records the bounds and inspects every returned lookup, including the
// overflow sentinel. Only the first 256 eligible regular files proceed to capture.
func (stage fixtureStage) listedFixtures(ctx context.Context, bucket string, entries []os.DirEntry, report *Report) ([]os.FileInfo, error) {
	if len(entries) > maxBucketEntries {
		recordIncompleteBucket(report, stage.ruleID, stage.language, bucket,
			entries[maxBucketEntries].Name(), maxBucketEntries, "directory entries")
	}
	var files []os.FileInfo
	for i, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		listed, err := stage.regularFixture(ctx, bucket, entry, report)
		if err != nil {
			return nil, err
		}
		if listed != nil && i < maxBucketEntries && len(files) <= maxFixturesPerBucket {
			files = append(files, listed)
		}
	}
	if len(files) > maxFixturesPerBucket {
		recordIncompleteBucket(report, stage.ruleID, stage.language, bucket,
			files[maxFixturesPerBucket].Name(), maxFixturesPerBucket, "regular files")
		files = files[:maxFixturesPerBucket]
	}
	return files, ctx.Err()
}

// regularFixture returns one regular file's frozen identity or records its listing finding.
func (stage fixtureStage) regularFixture(ctx context.Context, bucket string, entry os.DirEntry, report *Report) (os.FileInfo, error) {
	class, listed, err := classifyBucketEntry(ctx, entry)
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil, err
	}
	if err != nil {
		stage.recordFixtureError(report, bucket, entry.Name(), err)
		return nil, nil
	}
	switch class {
	case entryRegularFile:
		return listed, nil
	case entryNonRegular:
		recordNonRegularEntry(report, stage.ruleID, stage.language, bucket, entry.Name())
	case entryChanged:
		recordChangedBucket(report, stage.ruleID, stage.language, bucket, entry.Name())
	}
	return nil, nil
}

// recordFixtureError names a fixture whose listing or open could not supply its identity.
func (stage fixtureStage) recordFixtureError(report *Report, bucket, name string, err error) {
	report.Findings = append(report.Findings, Finding{
		Rule: stage.ruleID, Language: stage.language, Bucket: bucket, Fixture: name,
		Detail: "incomplete replay: " + err.Error(),
	})
}

// listedSnapshotReader reads a fixture using the identity saved by the bucket listing.
type listedSnapshotReader interface {
	ReadListedSnapshot(context.Context, string, os.FileInfo) ([]byte, error)
}

// captureFile saves one stable regular file or records a change since listing.
func (b *bucketSnapshot) captureFile(
	ctx context.Context, dir listedSnapshotReader, bucket string, listed os.FileInfo, report *Report,
) error {
	name := listed.Name()
	bounded, cancel := context.WithTimeout(ctx, contextopt.MaxDuration)
	defer cancel()
	data, err := util.CheckedIO(bounded, func() ([]byte, error) {
		return dir.ReadListedSnapshot(bounded, name, listed)
	})
	if err != nil {
		return b.stage.recordCaptureFailure(report, bucket, name, err)
	}
	file, err := b.store.save(bounded, name, data)
	if err != nil {
		return err
	}
	b.files = append(b.files, file)
	return nil
}

// recordCaptureFailure abbreviates an isolated kind change or disappearance.
// A second cause, including a failed close, remains in the fixture's diagnostic.
func (stage fixtureStage) recordCaptureFailure(report *Report, bucket, name string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	cause := util.SoleCause(err)
	switch {
	case errors.Is(cause, os.ErrNotExist), cause != nil && errors.Is(err, contextopt.ErrSourceNotRegular):
		recordChangedBucket(report, stage.ruleID, stage.language, bucket, name)
	case errors.Is(err, contextopt.ErrSourceIdentityUnavailable), errors.Is(err, contextopt.ErrSourceNotRegular),
		errors.Is(err, os.ErrNotExist):
		stage.recordFixtureError(report, bucket, name, escapedError{err})
	default:
		return escapedError{fmt.Errorf("read fixture %s: %w", name, err)}
	}
	return nil
}

// snapshotReadyKey carries a test callback run after all capture handles close and before replay.
type snapshotReadyKey struct{}

// bucketReaderKey carries a test observer of a bucket's single bounded listing.
type bucketReaderKey struct{}

// bucketEntryObserver may alter the test tree or the entries returned by the pinned reader.
type bucketEntryObserver func(dir string, entries []os.DirEntry) []os.DirEntry

// readBucketEntries reads up to maxBucketEntries plus one overflow sentinel through dir.
func readBucketEntries(ctx context.Context, dir *contextopt.SnapshotDirectory) ([]os.DirEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, contextopt.MaxDuration)
	defer cancel()
	var entries []os.DirEntry
	var err error
	if stub, ok := ctx.Value(bucketReaderKey{}).(func(string, int) ([]os.DirEntry, error)); ok {
		entries, err = collectBucketEntries(ctx, func(n int) ([]os.DirEntry, error) { return stub(dir.Name(), n) })
	} else {
		entries, err = dir.ReadEntries(ctx, maxBucketEntries+1)
	}
	if err != nil && !contextopt.IsDirectoryEOF(err) {
		return nil, fmt.Errorf("list fixture bucket %s: %w", dir.Name(), err)
	}
	sort.Slice(entries, func(a, b int) bool { return entries[a].Name() < entries[b].Name() })
	if observe, ok := ctx.Value(bucketReaderKey{}).(bucketEntryObserver); ok {
		entries = observe(dir.Name(), entries)
	}
	return entries, nil
}

// collectBucketEntries consumes a single directory cursor through EOF or the overflow entry.
// Every successful nonterminal read advances by at least one entry, bounding calls at 4097.
func collectBucketEntries(ctx context.Context, next func(int) ([]os.DirEntry, error)) ([]os.DirEntry, error) {
	return contextopt.CollectDirectoryEntries(ctx, maxBucketEntries+1, next)
}

// entryClass describes a bucket entry's observed kind or a change since listing.
type entryClass uint8

const (
	entryDirectory entryClass = iota
	entryRegularFile
	entryNonRegular
	entryChanged
)

// classifyBucketEntry inspects zero and unknown type bits with the descriptor-relative metadata saved by the listing.
func classifyBucketEntry(ctx context.Context, entry os.DirEntry) (entryClass, os.FileInfo, error) {
	if entry.IsDir() {
		return entryDirectory, nil, nil
	}
	typ := entry.Type() & fs.ModeType
	if typ != 0 && typ != fs.ModeIrregular {
		return entryNonRegular, nil, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	info, err := util.CheckedIO(ctx, entry.Info)
	if util.SoleNotExist(err) {
		return entryChanged, nil, nil
	}
	if err != nil {
		return 0, nil, escapedError{fmt.Errorf("stat fixture %s: %w", entry.Name(), err)}
	}
	return modeClass(typ, info.Mode()), info, nil
}

// modeClass classifies the observed mode, detecting when a listed regular file changed kind.
func modeClass(listedType, mode os.FileMode) entryClass {
	if mode.IsRegular() {
		return entryRegularFile
	}
	if listedType.IsRegular() {
		return entryChanged
	}
	if mode.IsDir() {
		return entryDirectory
	}
	return entryNonRegular
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/util"
)

func runDedupe(args []string) error {
	if len(args) == 0 {
		printDedupeUsage()
		return nil
	}

	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "scan":
		return runDedupeScan(subArgs)
	case "cadence":
		return runDedupeCadence(subArgs)
	case "rekey":
		return runDedupeRekey(subArgs)
	default:
		if isHelpToken(sub) {
			printDedupeUsage()
			return nil
		}
		return fmt.Errorf("unknown dedupe subcommand: %s", sub)
	}
}

func printDedupeUsage() {
	fmt.Println("Usage: praetorctl dedupe <subcommand> [args]")
	fmt.Println("\nSubcommands:")
	fmt.Println("  " + dedupeScanSynopsis)
	fmt.Println("                                     Scan repository for AST clones and utility sprawl")
	fmt.Println("  cadence [--threshold=20] [--added-lines=1000] [--added-files=10] [--record]")
	fmt.Println("                                     Trigger a sweep every N commits or on Go source growth")
	fmt.Println("  " + dedupeRekeySynopsis)
	fmt.Println("                                     Move HISS-19 fingerprints from prior foreign group hashes to current ones")
}

// dedupeRekeySynopsis is the argument form of `dedupe rekey`, shared by the dedupe usage and its -h output.
const dedupeRekeySynopsis = "rekey [--write] [--path=.] [--across=DIR] [dir]"

// dedupeRekeyScan is the scan rekey reads groups from; tests replace it to feed a report without jscpd.
var dedupeRekeyScan = dedupe.ScanRepoWithOptions

// runDedupeRekey scans the repository and moves every .standards.yaml fingerprint recorded under a foreign group's
// prior, position-bound hash to its current hash; without --write it lists the moves and changes nothing.
func runDedupeRekey(args []string) error {
	fs := flag.NewFlagSet("dedupe rekey", flag.ContinueOnError)
	pathFlag := fs.String("path", ".", "Repository root to rekey (a positional dir takes precedence)")
	write := fs.Bool("write", false, "Rewrite .standards.yaml; without it the moves are listed only")
	var acrossFlags stringSliceFlag
	fs.Var(&acrossFlags, "across", "Additional root directory the scan includes, as dedupe scan --across (repeatable)")
	var usageErr error
	fs.Usage = func() {
		_, usageErr = fmt.Fprintln(fs.Output(), "Usage: praetorctl dedupe "+dedupeRekeySynopsis)
		fs.PrintDefaults()
	}
	if len(args) > 0 && isHelpToken(args[0]) {
		fs.SetOutput(os.Stdout)
		fs.Usage()
		return usageErr
	}
	positional, err := parseInterspersed(fs, args)
	if err != nil {
		return errors.Join(err, usageErr)
	}
	if len(positional) > 1 {
		return fmt.Errorf("dedupe rekey accepts at most one directory, got %q", positional)
	}
	dir := positionalAt(positional, 0, *pathFlag)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	report, err := dedupeRekeyScan(ctx, dedupe.ScanOptions{RepoPath: dir, AcrossRoots: acrossFlags})
	if err != nil {
		return fmt.Errorf("dedupe rekey: scan failed: %w", err)
	}
	return rekeyManifest(ctx, dir, report, *write)
}

// maxRekeyManifestBytes bounds the .standards.yaml read rekey takes in (HISS-02).
const maxRekeyManifestBytes = 16 << 20

// rekeyManifest applies dedupe.RekeyFingerprints to dir/.standards.yaml and prints each move. With write it
// refuses a rewrite the manifest parser rejects (an entry moved onto one already there repeats it), then writes
// through writeExceptionMigration: the source unchanged since the read, its mode kept, a confined write and a
// read-back.
func rekeyManifest(ctx context.Context, dir string, report *dedupe.DedupeReport, write bool) error {
	path := filepath.Join(dir, config.ManifestFileName)
	data, rewritten, moved, err := loadRekeyMoves(ctx, dir, report)
	if err != nil {
		return err
	}
	for i := 0; i < len(moved); i++ {
		fmt.Printf("%s:%d fingerprint %s -> %s\n", path, moved[i].Line, moved[i].From, moved[i].To)
	}
	if len(moved) == 0 {
		fmt.Println("0 fingerprints to move")
		return nil
	}
	// The listing runs the check --write runs, so it never promises moves the write then refuses.
	if _, err := config.ParseManifest(path, []byte(rewritten)); err != nil {
		return fmt.Errorf("dedupe rekey: the rewritten manifest is refused, nothing written: %w", err)
	}
	if !write {
		return printRekeyPreviewVerdict(dir, len(moved))
	}
	return writeRekeyManifest(ctx, dir, path, []byte(rewritten), data, len(moved))
}

// manifestOwnerWriteBit is the owner-write permission bit util.WriteFileConfined requires to replace an existing file.
const manifestOwnerWriteBit os.FileMode = 0o200

// writeRekeyManifest refuses a symlinked .standards.yaml with ErrSymlinkDestination (including an absolute
// in-repository link before StatConfined rejects it as escaping), then writes through writeExceptionMigration.
func writeRekeyManifest(ctx context.Context, dir, path string, rewritten, source []byte, count int) error {
	mode, err := inspectManifestMode(dir)
	if err != nil {
		return err
	}
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("dedupe rekey: %w: %q is a symbolic link", util.ErrSymlinkDestination, path)
	}
	if err := writeExceptionMigration(ctx, path, rewritten, source); err != nil {
		return fmt.Errorf("dedupe rekey: %w", err)
	}
	fmt.Printf("%d fingerprint(s) moved in %s\n", count, path)
	return nil
}

// loadRekeyMoves reads dir/.standards.yaml, locates its HISS-19 fingerprint lines and rewrites prior foreign group
// hashes while refusing collisions against function-clone group hashes.
func loadRekeyMoves(ctx context.Context, dir string, report *dedupe.DedupeReport) ([]byte, string, []dedupe.Rekey, error) {
	if report.ForeignSkipped != "" {
		return nil, "", nil, fmt.Errorf("dedupe rekey: foreign scan skipped (%s); install the pinned jscpd first", report.ForeignSkipped)
	}
	data, err := util.ReadConfinedLimited(dir, config.ManifestFileName, maxRekeyManifestBytes)
	if err != nil {
		return nil, "", nil, fmt.Errorf("dedupe rekey: %w", err)
	}
	fields, err := config.DedupeFingerprintLines(ctx, data)
	if err != nil {
		return nil, "", nil, fmt.Errorf("dedupe rekey: %w", err)
	}
	groups := append(append([]dedupe.DuplicateGroup{}, report.ForeignDuplicates...), report.ForeignExcepted...)
	functionCloneHashes := dedupe.DuplicateGroupHashes(report.Duplicates, report.Excepted)
	rewritten, moved, err := dedupe.RekeyFingerprints(string(data), groups, fields, functionCloneHashes...)
	if err != nil {
		return nil, "", nil, err
	}
	return data, rewritten, moved, nil
}

// printRekeyPreviewVerdict reports the validated dry-run summary, distinguishing a symlinked or write-protected
// .standards.yaml destination that --write refuses under no-follow write protection.
func printRekeyPreviewVerdict(dir string, count int) error {
	mode, err := inspectManifestMode(dir)
	if err != nil {
		return err
	}
	if mode&os.ModeSymlink != 0 {
		fmt.Printf("%d fingerprint(s) to move; plan is valid, but %s is a symbolic link and not writable with --write (apply the listed moves directly to its canonical target file)\n",
			count, config.ManifestFileName)
		return nil
	}
	if mode.Perm()&manifestOwnerWriteBit == 0 {
		fmt.Printf("%d fingerprint(s) to move; plan is valid, but %s is write-protected (mode %#o) and not writable with --write\n",
			count, config.ManifestFileName, mode.Perm())
		return nil
	}
	fmt.Printf("%d fingerprint(s) to move; rerun with --write\n", count)
	return nil
}

// inspectManifestMode returns the confined no-follow lstat mode of dir/.standards.yaml.
func inspectManifestMode(dir string) (os.FileMode, error) {
	var mode os.FileMode
	err := util.InConfinedDirectory(dir, ".", func(pinned *os.Root) error {
		info, statErr := pinned.Lstat(config.ManifestFileName)
		if statErr != nil {
			return statErr
		}
		mode = info.Mode()
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("dedupe rekey: inspect %s: %w", config.ManifestFileName, err)
	}
	return mode, nil
}

// dedupeScanSynopsis is the argument form of `dedupe scan`, shared by the dedupe usage and
// the scan's own -h output so the two cannot drift apart.
const dedupeScanSynopsis = "scan [--path=.] [--across=DIR] [--json] [dir]"

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ", ")
}

func (s *stringSliceFlag) Set(val string) error {
	*s = append(*s, val)
	return nil
}

// runDedupeScan parses its arguments through parseInterspersed, so a flag is a flag wherever
// it stands: `--json .` and `. --json` both print JSON, an unknown flag is rejected, and
// -h/--help prints usage. It used to read args[0] as the directory and drop the rest.
func runDedupeScan(args []string) error {
	fs := flag.NewFlagSet("dedupe scan", flag.ContinueOnError)
	pathFlag := fs.String("path", ".", "Repository root to scan (a positional dir takes precedence)")
	asJSON := fs.Bool("json", false, "Print the report as JSON")
	var acrossFlags stringSliceFlag
	fs.Var(&acrossFlags, "across", "Additional root directory to include in foreign clone detection (repeatable)")
	var usageErr error
	fs.Usage = func() {
		_, usageErr = fmt.Fprintln(fs.Output(), "Usage: praetorctl dedupe "+dedupeScanSynopsis)
		fs.PrintDefaults()
	}
	if len(args) > 0 && isHelpToken(args[0]) {
		fs.SetOutput(os.Stdout)
		fs.Usage()
		return usageErr
	}
	positional, err := parseInterspersed(fs, args)
	if err != nil {
		return errors.Join(err, usageErr)
	}
	if len(positional) > 1 {
		return fmt.Errorf("dedupe scan accepts at most one directory, got %q", positional)
	}
	dir := positionalAt(positional, 0, *pathFlag)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	report, err := dedupe.ScanRepoWithOptions(ctx, dedupe.ScanOptions{
		RepoPath:    dir,
		AcrossRoots: acrossFlags,
	})
	if err != nil {
		return fmt.Errorf("dedupe scan failed: %w", err)
	}
	if *asJSON {
		return printDedupeJSON(report)
	}
	return printDedupeReport(dir, report)
}

// printDedupeJSON prints report as JSON and returns the same verdict the text form does, so
// a caller that switches formats does not also switch exit codes.
func printDedupeJSON(report *dedupe.DedupeReport) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("encode dedupe report: %w", err)
	}
	fmt.Println(string(data))
	return dedupeVerdict(report)
}

// printDedupeReport prints the human-readable report and returns its verdict.
func printDedupeReport(dir string, report *dedupe.DedupeReport) error {
	fmt.Printf("=== Codebase Deduplication & Unification Audit: %s ===\n", dir)
	if !report.Applicable {
		return printDedupeNotApplicableReport(report)
	}
	fmt.Printf("  Files Scanned:     %d\n", report.TotalFilesScanned)
	if report.SkippedGeneratedFiles > 0 {
		fmt.Printf("  Generated Skipped: %d\n", report.SkippedGeneratedFiles)
	}
	fmt.Printf("  Functions Scanned: %d\n", report.TotalFuncsScanned)
	fmt.Printf("  Cleanliness Score: %.1f%% (%d of %d scanned functions in findings)\n",
		report.CleanlinessScore, report.FindingFunctions, report.TotalFuncsScanned)
	if report.Partial {
		// A verdict over the Go files of a polyglot repository used to read as a clean bill
		// for all of it (#161); the verdict now says what it covers.
		fmt.Printf("  Passed:            %v (partial: Go sources only)\n", report.Passed)
		printUnscannedLanguages(report)
	} else {
		fmt.Printf("  Passed:            %v\n", report.Passed)
	}
	if report.ForeignScanner != "" {
		fmt.Printf("  Foreign Scanner:   %s\n", report.ForeignScanner)
	} else if report.ForeignSkipped != "" {
		fmt.Printf("  Foreign Scanner:   skipped (%s)\n", report.ForeignSkipped)
	}

	printDuplicateBlocks(report.Duplicates)
	printExceptedBlocks("Excepted Duplicate Function Blocks", report.Excepted)
	printExceptedBlocks("Excepted Foreign Duplicate Blocks", report.ForeignExcepted)
	printForeignDuplicates(report)
	printSprawlInfractions(report.SprawlItems)
	printStaleExceptions(report.StaleExceptions)
	printNotCheckedExceptions(report.NotCheckedExceptions)
	return dedupeVerdict(report)
}

// printDedupeNotApplicableReport prints the no-Go-sources report: Go AST cleanliness scoring is
// not applicable, while foreign clone coverage still prints a Passed verdict when jscpd ran, was
// skipped, or left stale exceptions.
func printDedupeNotApplicableReport(report *dedupe.DedupeReport) error {
	if !dedupeHasForeignCoverageOrFailure(report) {
		// Neither Go nor foreign sources were examined, so there is no verdict to give.
		fmt.Println("  Not applicable: no Go sources found; this detector reads Go only.")
		printUnscannedLanguages(report)
		printDedupeForeignScannerLine(report)
		printNotCheckedExceptions(report.NotCheckedExceptions)
		return nil
	}
	fmt.Println("  Not applicable: no Go sources found; Go AST cleanliness score is not measured.")
	printUnscannedLanguages(report)
	fmt.Printf("  Passed:            %v\n", report.Passed)
	printDedupeForeignScannerLine(report)
	printForeignDuplicates(report)
	printExceptedBlocks("Excepted Foreign Duplicate Blocks", report.ForeignExcepted)
	printStaleExceptions(report.StaleExceptions)
	printNotCheckedExceptions(report.NotCheckedExceptions)
	if dedupeNotApplicableNeedsVerdict(report) {
		return dedupeVerdict(report)
	}
	return nil
}

// dedupeHasForeignCoverageOrFailure reports whether a Go-free scan examined foreign sources or
// recorded foreign findings, a skipped foreign scanner, or stale exceptions.
func dedupeHasForeignCoverageOrFailure(report *dedupe.DedupeReport) bool {
	return report.ForeignScanner != "" || len(report.ForeignScanned) > 0 ||
		len(report.ForeignExcepted) > 0 || dedupeNotApplicableNeedsVerdict(report)
}

// printDedupeForeignScannerLine prints the foreign scanner name, its skipped reason, or a notice that clone detection is not implemented.
func printDedupeForeignScannerLine(report *dedupe.DedupeReport) {
	if report.ForeignScanner != "" {
		fmt.Printf("  Foreign Scanner:   %s\n", report.ForeignScanner)
		return
	}
	if report.ForeignSkipped != "" {
		fmt.Printf("  Foreign Scanner:   skipped (%s)\n", report.ForeignSkipped)
		return
	}
	fmt.Println("  Clone detection for other languages is not implemented.")
}

// dedupeNotApplicableNeedsVerdict reports whether a Go-free dedupe report requires returning a verdict due to stale exceptions, a skipped scanner, or foreign duplicates.
func dedupeNotApplicableNeedsVerdict(report *dedupe.DedupeReport) bool {
	return len(report.StaleExceptions) > 0 || report.ForeignSkipped != "" || len(report.ForeignDuplicates) > 0
}

// printForeignDuplicates prints the foreign (non-Go) clone groups with a count per language and their file spans.
func printForeignDuplicates(report *dedupe.DedupeReport) {
	if len(report.ForeignDuplicates) == 0 {
		return
	}
	langCounts := make(map[string]int)
	for i := 0; i < len(report.ForeignDuplicates); i++ {
		langCounts[report.ForeignDuplicates[i].Language]++
	}
	fmt.Printf("\nForeign Duplicate Blocks (%d):\n", len(report.ForeignDuplicates))
	for _, lang := range slices.Sorted(maps.Keys(langCounts)) {
		unit := "groups"
		if langCounts[lang] == 1 {
			unit = "group"
		}
		fmt.Printf("  %s: %d %s\n", lang, langCounts[lang], unit)
	}
	for i, d := range report.ForeignDuplicates {
		fmt.Printf("  [%d] %s, %d lines (hash: %s):\n", i+1, d.Language, d.LOC, d.Hash)
		for _, loc := range d.Locations {
			location := formatDedupeLocation(loc)
			if loc.Expired != "" {
				fmt.Printf("      - %s (root: %s; its %s exception expired on %s)\n", location, loc.Root, config.ExceptionRuleDedupe, loc.Expired)
				continue
			}
			if loc.Root != "" {
				fmt.Printf("      - %s (root: %s)\n", location, loc.Root)
			} else {
				fmt.Printf("      - %s\n", location)
			}
		}
	}
}

// formatDedupeLocation renders one clone location as path:line or path:start-end through dedupe.FormatFileLocation.
func formatDedupeLocation(loc dedupe.FileLocation) string {
	return dedupe.FormatFileLocation(loc)
}

func printDuplicateBlocks(duplicates []dedupe.DuplicateGroup) {
	if len(duplicates) == 0 {
		return
	}
	fmt.Printf("\nDuplicate Function Blocks (%d):\n", len(duplicates))
	for i, d := range duplicates {
		fmt.Printf("  [%d] %d lines (hash: %s):\n", i+1, d.LOC, d.Hash)
		for _, loc := range d.Locations {
			if loc.Expired != "" {
				fmt.Printf("      - %s:%d in %s() (its %s exception expired on %s)\n",
					loc.Path, loc.Line, loc.FuncName, config.ExceptionRuleDedupe, loc.Expired)
			} else {
				fmt.Printf("      - %s:%d in %s()\n", loc.Path, loc.Line, loc.FuncName)
			}
		}
	}
}

// printExceptedBlocks prints clone locations and their active exception entries.
func printExceptedBlocks(title string, excepted []dedupe.DuplicateGroup) {
	if len(excepted) == 0 {
		return
	}
	fmt.Printf("\n%s (%d):\n", title, len(excepted))
	for i, d := range excepted {
		fmt.Printf("  [%d] %d lines (hash: %s):\n", i+1, d.LOC, d.Hash)
		for _, loc := range d.Locations {
			if loc.FuncName == "" {
				fmt.Printf("      - %s\n", formatDedupeLocation(loc))
			} else {
				fmt.Printf("      - %s:%d in %s()\n", loc.Path, loc.Line, loc.FuncName)
			}
		}
		for _, exc := range d.Exceptions {
			fmt.Printf("      excepted until %s by the exceptions entry (rule %s, %s): %s\n",
				exc.Expires, config.ExceptionRuleDedupe, exc.Path, exc.Reason)
		}
	}
}

func printSprawlInfractions(sprawl []dedupe.SprawlItem) {
	if len(sprawl) == 0 {
		return
	}
	fmt.Printf("\nUtility Sprawl Infractions (%d):\n", len(sprawl))
	for _, sp := range sprawl {
		fmt.Printf("  - %s:%d: uses %s (should use %s)\n", sp.File, sp.Line, sp.Pattern, sp.Replacement)
	}
}

// printUnscannedLanguages names the source languages the scan found but cannot read, with
// their file counts, and says HISS-19 is not measured for them. It prints nothing for a
// repository whose source is all Go.
func printUnscannedLanguages(report *dedupe.DedupeReport) {
	if len(report.Unscanned) == 0 {
		return
	}
	fmt.Printf("  Not Scanned:       %s\n", dedupe.LanguageFileCounts(report.Unscanned))
	fmt.Println("  HISS-19 is not measured for these languages; this detector reads Go only.")
}

func printStaleExceptions(stale []string) {
	if len(stale) == 0 {
		return
	}
	fmt.Printf("\nStale Exceptions (%d):\n", len(stale))
	for _, s := range stale {
		fmt.Printf("  - %s\n", s)
	}
}

func printNotCheckedExceptions(notChecked []string) {
	if len(notChecked) == 0 {
		return
	}
	fmt.Printf("\nNot Checked Exceptions (%d):\n", len(notChecked))
	for _, s := range notChecked {
		fmt.Printf("  - %s\n", s)
	}
}

// dedupeVerdict turns a report into the command's exit: nil when the scan passed or did not
// apply, an error naming the finding counts otherwise.
func dedupeVerdict(report *dedupe.DedupeReport) error {
	// order engine-dedupe-jscpd-skip-fails-closed-20261027: a skipped foreign scan fails closed.
	if report.ForeignSkipped != "" {
		return fmt.Errorf("dedupe audit failed: foreign clone scan skipped: %s", report.ForeignSkipped)
	}
	if report.Passed {
		return nil
	}
	if !report.Applicable && len(report.StaleExceptions) == 0 && len(report.ForeignDuplicates) == 0 {
		return nil
	}
	foreignSuffix := dedupe.ForeignDuplicateVerdictSuffix(report.ForeignDuplicates)
	if len(report.StaleExceptions) > 0 {
		return fmt.Errorf("dedupe audit failed: %d duplicate function group(s), %d foreign duplicate block group(s)%s, %d utility sprawl finding(s), %d stale exception(s); cleanliness %.1f%%",
			len(report.Duplicates), len(report.ForeignDuplicates), foreignSuffix, len(report.SprawlItems), len(report.StaleExceptions), report.CleanlinessScore)
	}
	return fmt.Errorf("dedupe audit failed: %d duplicate function group(s), %d foreign duplicate block group(s)%s, %d utility sprawl finding(s); cleanliness %.1f%%",
		len(report.Duplicates), len(report.ForeignDuplicates), foreignSuffix, len(report.SprawlItems), report.CleanlinessScore)
}

func runDedupeCadence(args []string) error {
	fs := flag.NewFlagSet("dedupe cadence", flag.ContinueOnError)
	threshold := fs.Int("threshold", dedupe.DefaultCadenceCommits, "Commit threshold between deduplication sweeps")
	addedLines := fs.Int("added-lines", dedupe.DefaultCadenceAddedLines, "Go source lines added since the last sweep that make a new one due")
	addedFiles := fs.Int("added-files", dedupe.DefaultCadenceAddedFiles, "Go source files added since the last sweep that make a new one due")
	record := fs.Bool("record", false, "Record cadence timestamp/commit upon execution")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}

	dir := "."
	if len(fs.Args()) > 0 {
		dir = fs.Args()[0]
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	limits := dedupe.CadenceLimits{Commits: *threshold, AddedLines: *addedLines, AddedFiles: *addedFiles}
	status, err := dedupe.CheckCadence(ctx, dir, limits)
	if err != nil {
		return fmt.Errorf("cadence check failed: %w", err)
	}

	fmt.Printf("Cadence check: %d commits, %d Go source lines and %d Go source files added since last sweep (thresholds: %d / %d / %d, trigger: %v)\n",
		status.CommitsSince, status.AddedLines, status.AddedFiles, *threshold, *addedLines, *addedFiles, status.Due)

	if status.Due {
		fmt.Printf("Triggering periodic codebase deduplication audit: %s\n", status.Reason)
		// "--" keeps a directory that starts with a dash from being read as a scan flag.
		if err := runDedupeScan([]string{"--", dir}); err != nil {
			return err
		}
		if *record {
			if err := dedupe.RecordCadence(ctx, dir, *threshold); err != nil {
				return fmt.Errorf("failed to record cadence: %w", err)
			}
			fmt.Println("Recorded cadence milestone in .workingdir/cadence.json")
		}
	}
	return nil
}

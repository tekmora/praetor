package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/adopt"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/dedupe"
	"github.com/cordanaLLM/praetor/internal/util"
)

// runDedupe runs the dedupe subcommand that args name, and prints the usage without one.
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
	case "exceptions":
		return runDedupeExceptions(subArgs)
	default:
		if isHelpToken(sub) {
			printDedupeUsage()
			return nil
		}
		return fmt.Errorf("unknown dedupe subcommand: %s", sub)
	}
}

// printDedupeUsage prints the subcommands of dedupe.
func printDedupeUsage() {
	fmt.Println("Usage: praetorctl dedupe <subcommand> [args]")
	fmt.Println("\nSubcommands:")
	fmt.Println("  " + dedupeScanSynopsis)
	fmt.Println("                                     Scan repository for AST clones and utility sprawl")
	fmt.Println("  exceptions write --reason=TEXT --category=C [--expires=DATE] [--apply] [--path=.]\n                                     Write generated foreign HISS-19 exceptions")
	fmt.Println("  cadence [--threshold=20] [--added-lines=1000] [--added-files=10] [--record]")
	fmt.Println("                                     Trigger a sweep every N commits or on Go source growth")
}

// runDedupeExceptions runs the subcommand write, the only one there is.
func runDedupeExceptions(args []string) error {
	opts, err := parseDedupeExceptionWriteArgs(args)
	if err != nil {
		return err
	}
	return writeDedupeExceptions(opts)
}

type dedupeExceptionWriteOptions struct {
	path, reason, category, expires string
	apply                           bool
}

// parseDedupeExceptionWriteArgs reads the options of dedupe exceptions write; reason and category are required.
func parseDedupeExceptionWriteArgs(args []string) (dedupeExceptionWriteOptions, error) {
	if len(args) == 0 || args[0] != "write" {
		return dedupeExceptionWriteOptions{}, fmt.Errorf("dedupe exceptions requires the write subcommand")
	}
	fs := flag.NewFlagSet("dedupe exceptions", flag.ContinueOnError)
	pathFlag := fs.String("path", ".", "Repository root to scan")
	reason := fs.String("reason", "", "Reason why the foreign copy exists")
	category := fs.String("category", "", "Exception category A, B, C or D")
	expires := fs.String("expires", "", "Optional exception expiry date")
	apply := fs.Bool("apply", false, "Write the generated exception file")
	if _, err := parseInterspersed(fs, args[1:]); err != nil {
		return dedupeExceptionWriteOptions{}, err
	}
	if strings.TrimSpace(*reason) == "" || strings.TrimSpace(*category) == "" {
		return dedupeExceptionWriteOptions{}, errors.New("dedupe exceptions requires --reason and --category")
	}
	return dedupeExceptionWriteOptions{path: positionalAt(fs.Args(), 0, *pathFlag), reason: *reason, category: *category, expires: *expires, apply: *apply}, nil
}

// writeDedupeExceptions scans the repository and shows what the generated file would hold; with --apply it writes it.
func writeDedupeExceptions(opts dedupeExceptionWriteOptions) error {
	dir := opts.path
	today := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	report, err := dedupe.ScanRepoWithOptions(ctx, dedupe.ScanOptions{RepoPath: dir, Managed: engineTexts(ctx, dir), Today: today})
	if err != nil {
		return fmt.Errorf("dedupe exceptions scan failed: %w", err)
	}
	if report.ForeignSkipped != "" {
		return fmt.Errorf("dedupe exceptions not written: the foreign clone scan did not run: %s", report.ForeignSkipped)
	}
	existing, err := dedupe.LoadDedupeExceptions(ctx, dir, today)
	if err != nil {
		return err
	}
	entries, change, err := buildDedupeExceptionEntries(report, existing, opts.reason, opts.category, opts.expires, today)
	if err != nil {
		return err
	}
	data, err := dedupe.RenderDedupeExceptions(entries)
	if err != nil {
		return err
	}
	mode := "dry run"
	if opts.apply {
		if err := util.WriteFileConfined(dir, dedupe.DedupeExceptionsFileName, data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", dedupe.DedupeExceptionsFileName, err)
		}
		mode = "applied"
	}
	fmt.Printf("Dedupe exceptions %s: %d entries, %d added, %d stale removed\n", mode, len(entries), change.added, change.stale)
	return nil
}

// dedupeExceptionChange is what a write does to the file.
type dedupeExceptionChange struct{ added, stale int }

// buildDedupeExceptionEntries is the content of the generated file after a scan, and what differs from existing.
func buildDedupeExceptionEntries(report *dedupe.DedupeReport, existing []dedupe.DedupeFileException, reason, category, expires string, today time.Time) ([]dedupe.DedupeFileException, dedupeExceptionChange, error) {
	days, ok := config.ExceptionCategoryDays(category)
	if !ok {
		return nil, dedupeExceptionChange{}, fmt.Errorf("invalid exception category %q", category)
	}
	if expires == "" {
		expires = today.AddDate(0, 0, days).Format(config.ExceptionDateLayout)
	}
	// The options are checked on their own: a run that adds no entry would not notice a wrong one.
	if err := config.ValidateExceptions([]config.Exception{{Rule: config.ExceptionRuleDedupe, Path: "options", Fingerprint: "00000000",
		Reason: reason, Category: category, Entered: today.Format(config.ExceptionDateLayout), Expires: expires}}, today); err != nil {
		return nil, dedupeExceptionChange{}, fmt.Errorf("options of the write: %w", err)
	}
	if expires < today.Format(config.ExceptionDateLayout) {
		return nil, dedupeExceptionChange{}, fmt.Errorf("--expires %s is over", expires)
	}
	present, covered := collectDedupeExceptionCandidates(report)
	return mergeDedupeExceptionEntries(present, covered, existing, reason, category, expires, today)
}

type dedupeExceptionKey struct{ path, group string }

// collectDedupeExceptionCandidates counts the places of each foreign group in each file, and names the files whose places the manifest
// excuses, all of them: those need no generated entry.
func collectDedupeExceptionCandidates(report *dedupe.DedupeReport) (map[dedupeExceptionKey]int, map[dedupeExceptionKey]bool) {
	present := make(map[dedupeExceptionKey]int)
	covered := make(map[dedupeExceptionKey]bool)
	groups := append(append([]dedupe.DuplicateGroup{}, report.ForeignDuplicates...), report.ForeignExcepted...)
	for _, group := range groups {
		open := make(map[string]bool)
		for _, loc := range group.Locations {
			if loc.Root == "" {
				present[dedupeExceptionKey{path: loc.Path, group: group.Hash}]++
				open[loc.Path] = open[loc.Path] || !loc.InManifest
			}
		}
		for path, needs := range open {
			covered[dedupeExceptionKey{path: path, group: group.Hash}] = !needs
		}
	}
	return present, covered
}

// mergeDedupeExceptionEntries keeps the entries that still apply with their reason and dates, and adds one for each file and group without.
func mergeDedupeExceptionEntries(present map[dedupeExceptionKey]int, covered map[dedupeExceptionKey]bool, existing []dedupe.DedupeFileException, reason, category, expires string, today time.Time) ([]dedupe.DedupeFileException, dedupeExceptionChange, error) {
	var change dedupeExceptionChange
	entries := make([]dedupe.DedupeFileException, 0, len(present))
	kept := make(map[dedupeExceptionKey]bool, len(present))
	for _, entry := range existing {
		entryKey := dedupeExceptionKey{path: entry.Path, group: entry.Group}
		places, ok := present[entryKey]
		if !ok || covered[entryKey] {
			continue
		}
		entry.Places = places
		entries = append(entries, entry)
		kept[entryKey] = true
	}
	for entryKey, places := range present {
		if kept[entryKey] || covered[entryKey] {
			continue
		}
		entries = append(entries, dedupe.DedupeFileException{
			Path: entryKey.path, Group: entryKey.group, Places: places,
			Reason: reason, Category: category, Entered: today.Format(config.ExceptionDateLayout), Expires: expires,
		})
		change.added++
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Path != entries[j].Path {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Group < entries[j].Group
	})
	change.stale = len(existing) - len(kept)
	return entries, change, dedupe.ValidateDedupeExceptions(entries, today)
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
		Managed:     engineTexts(ctx, dir),
	})
	if err != nil {
		return fmt.Errorf("dedupe scan failed: %w", err)
	}
	if *asJSON {
		return printDedupeJSON(report)
	}
	return printDedupeReport(dir, report)
}

// engineTexts returns the check for engine texts in the repository (adopt.EngineTexts). When it cannot be resolved the scan goes on without it,
// says so on stderr, and counts those files as the repository's own.
func engineTexts(ctx context.Context, dir string) func(string, []byte) (bool, string, error) {
	check, err := adopt.EngineTexts(ctx, dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[WARN] dedupe scan: the files adoption writes count as the repository's own: %v\n", err)
		return nil
	}
	return check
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
	printExceptedBlocks("Duplicate Function Blocks in Files the Engine Writes, Fixed There", report.Managed)
	printExceptedBlocks("Foreign Duplicate Blocks in Files the Engine Writes, Fixed There", report.ForeignManaged)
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
	printExceptedBlocks("Foreign Duplicate Blocks in Files the Engine Writes, Fixed There", report.ForeignManaged)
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
			location := formatDedupeLocation(loc) + engineNote(loc) + exceptionNote(loc)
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

// exceptionNote is the text a finding shows behind a copy that an exception names without holding for it.
func exceptionNote(loc dedupe.FileLocation) string {
	if loc.ExceptionNote == "" {
		return ""
	}
	return " [" + loc.ExceptionNote + "]"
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
				fmt.Printf("      - %s:%d in %s()%s (its %s exception expired on %s)\n",
					loc.Path, loc.Line, loc.FuncName, engineNote(loc), config.ExceptionRuleDedupe, loc.Expired)
			} else {
				fmt.Printf("      - %s:%d in %s()%s\n", loc.Path, loc.Line, loc.FuncName, engineNote(loc))
			}
		}
	}
}

// engineNote is what a location says about the engine's text in its file (dedupe.FileLocation.EngineNote), bracketed.
func engineNote(loc dedupe.FileLocation) string {
	if loc.EngineNote == "" {
		return ""
	}
	return " [" + loc.EngineNote + "]"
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
				fmt.Printf("      - %s%s\n", formatDedupeLocation(loc), engineNote(loc))
			} else {
				fmt.Printf("      - %s:%d in %s()%s\n", loc.Path, loc.Line, loc.FuncName, engineNote(loc))
			}
		}
		for _, exc := range d.Exceptions {
			fmt.Printf("      excepted until %s by the exceptions entry (rule %s, %s): %s\n",
				exc.Expires, config.ExceptionRuleDedupe, exc.Path, exc.Reason)
			if exc.Note != "" {
				fmt.Printf("      note: %s\n", exc.Note)
			}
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

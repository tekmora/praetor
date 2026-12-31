package state

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// CompactReport describes one STATE.md compaction.
type CompactReport struct {
	// Rewritten counts legacy entries rewritten into the compact template.
	Rewritten int `json:"rewritten"`
	// Kept counts entries left as written: already compact, or not engine-shaped.
	Kept int `json:"kept"`
	// MarkersDropped counts superseded sync markers removed.
	MarkersDropped int  `json:"markers_dropped"`
	BytesBefore    int  `json:"bytes_before"`
	BytesAfter     int  `json:"bytes_after"`
	Changed        bool `json:"changed"`
}

var (
	legacyEntryHeading = regexp.MustCompile("^### \\[([^\\]]+)\\] Commit `([^`]*)` on `(.*)`$")
	legacyActivity     = regexp.MustCompile(`^- \*\*Activity\*\*: (.*)$`)
	legacyCounts       = regexp.MustCompile(`^- (?:\*\*Tasks\*\*: (\d+) open, (\d+) completed \| )?` +
		`\*\*Open Bugs\*\*: (\d+) \| \*\*Pending Questions\*\*: (\d+)$`)
	legacyGit        = regexp.MustCompile(`^- \*\*Git State\*\*: (\S+) \| \*\*Clean\*\*: (true|false) \| \*\*Dirty Paths\*\*: (\d+)$`)
	legacyMarkerLine = regexp.MustCompile(`^<!-- praetor-state:v1 sha256:[a-f0-9]{64} -->$`)
)

// CompactState rewrites legacy STATE.md entries into the compact template once,
// drops superseded sync markers and certifies the result with a fresh sync
// entry in the same write. It refuses a ledger whose last sync no longer
// verifies, so it never certifies changes nobody synchronized. A ledger that is
// already compact is left byte for byte unchanged.
func CompactState(ctx context.Context, rootPath string) (*CompactReport, error) {
	if ctx == nil {
		return nil, errors.New("state compaction requires a context")
	}
	stateFile := filepath.Join(ledgerRoot(ctx, rootPath), WorkingDirName, "STATE.md")
	content, err := contextopt.ReadSnapshot(ctx, stateFile)
	if err != nil {
		return nil, fmt.Errorf("read STATE.md: %w", err)
	}
	if err := verifyStateContent(ctx, rootPath, content); err != nil {
		return nil, fmt.Errorf("state compact refuses an unverified ledger: %w", err)
	}
	body := withoutLegacyMarker(content)
	compacted, report, err := compactStateBody(body)
	if err != nil {
		return nil, err
	}
	report.BytesBefore, report.BytesAfter = len(content), len(content)
	if !report.Changed {
		return &report, nil
	}
	written, err := certifyStateRewrite(ctx, rootPath, content, compacted, &report)
	if err != nil {
		return nil, err
	}
	report.BytesAfter = written
	return &report, VerifyStateSync(ctx, rootPath)
}

// certifyStateRewrite replaces STATE.md with base plus a fresh sync entry.
func certifyStateRewrite(ctx context.Context, rootPath string, expected []byte, base string, report *CompactReport) (int, error) {
	snap, err := InspectState(ctx, rootPath)
	if err != nil {
		return 0, err
	}
	lRoot := ledgerRoot(ctx, rootPath)
	binding, err := bindStateWrite(ctx, lRoot, snap)
	if err != nil {
		return 0, err
	}
	stateFile := filepath.Join(lRoot, WorkingDirName, "STATE.md")
	// The new entry replaces the caller's marker, even when another worktree
	// wrote the last entry. Keep every other retained marker in its own block.
	for _, fields := range worktreeMarker.FindAllStringSubmatch(base, maxScannedLines) {
		if fields[markerAt] == binding.at {
			base = strings.Replace(base, "\n"+fields[0]+"\n", "", 1)
			break
		}
	}
	base, summary, err := binding.fitCertificate(base, snap, report)
	if err != nil {
		return 0, err
	}
	return binding.writeStateEntry(ctx, stateFile, expected, base, snap, summary)
}

// fitCertificate budgets the final log, including the separator, shortened previous marker
// and full certificate. The digest has fixed width. Another drop can widen the decimal count,
// so repeat only while pruning markers from the bounded window.
func (b syncBinding) fitCertificate(base string, snap *StateSnapshot, report *CompactReport) (string, string, error) {
	base = supersedeMarkers(base)
	marker, _ := b.marker("")
	for pass := 0; pass <= stateKeepEntries; pass++ {
		summary := fmt.Sprintf("compact %d entries, %d markers dropped", report.Rewritten, report.MarkersDropped)
		size := len(entryFromSnapshot(snap, summary).render()) + 1 + len(marker) + companionSize
		// The separator belongs to the preceding entry, just as in logEntry.
		projected, cut, err := compactStateWindow(base+"\n", stateKeepEntries-1, stateKeepMarkedBytes-size)
		if err != nil {
			return "", "", err
		}
		if cut.MarkersDropped == 0 {
			return projected, summary, nil
		}
		report.MarkersDropped += cut.MarkersDropped
		base = projected
	}
	return "", "", errors.New("state compaction exceeded the marker window")
}

// compactStateBody detects a needed rewrite without prematurely shedding markers.
// Replacing the caller's entry can free space for another worktree's marker.
func compactStateBody(body string) (string, CompactReport, error) {
	return compactStateWindow(body, stateKeepEntries, len(body))
}

// compactStateWindow keeps the newest markers that fit and normalizes blank lines between entries.
func compactStateWindow(body string, window, budget int) (string, CompactReport, error) {
	var report CompactReport
	if body == "" {
		return "", report, nil
	}
	starts, err := entryOffsets(body)
	if err != nil {
		return "", report, err
	}
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	keep, markedBytes := recentWorktrees(body, starts, window, budget)
	preamble, blocks := stateBlocks(lines, keep, &report)
	parts := make([]string, 0, len(blocks)+1)
	if kept := trimBlankTail(preamble); len(kept) > 0 {
		parts = append(parts, strings.Join(kept, "\n")+"\n")
	}
	for _, block := range blocks {
		parts = append(parts, compactBlock(trimBlankTail(block), &report))
	}
	compacted := strings.Join(parts, "\n")
	report.Changed = compacted != body || markedBytes > stateKeepMarkedBytes
	return compacted, report, nil
}

// stateBlocks splits log lines into the preamble and one block per `### [`
// heading, dropping superseded sync markers wherever they stand.
func stateBlocks(lines []string, keep map[int]bool, report *CompactReport) (preamble []string, blocks [][]string) {
	for _, line := range lines {
		switch {
		case legacyMarkerLine.MatchString(line) || !keep[len(blocks)-1] && worktreeMarker.MatchString(line):
			report.MarkersDropped++
		case isEntryHeading(line):
			blocks = append(blocks, []string{line})
		case len(blocks) == 0:
			preamble = append(preamble, line)
		default:
			blocks[len(blocks)-1] = append(blocks[len(blocks)-1], line)
		}
	}
	return preamble, blocks
}

// isEntryHeading reports whether a STATE.md line opens a log entry. Compaction and history
// rotation both split the log on it, so they always agree on where an entry starts.
func isEntryHeading(line string) bool {
	return strings.HasPrefix(line, "### [")
}

// trimBlankTail removes blank lines after the last nonblank line.
func trimBlankTail(lines []string) []string {
	end := len(lines)
	for end > 0 && strings.TrimSpace(lines[end-1]) == "" {
		end--
	}
	return lines[:end]
}

// compactBlock rewrites one engine-shaped legacy entry; anything else is kept
// line for line, so an entry this parser does not recognise is never lost.
func compactBlock(lines []string, report *CompactReport) string {
	if entry, ok := parseLegacyEntry(lines); ok {
		report.Rewritten++
		return entry.render()
	}
	report.Kept++
	return strings.Join(lines, "\n") + "\n"
}

// parseLegacyEntry reads the labelled-bullet entry that sync wrote before the
// compact template: heading, activity, counts and optionally Git state.
func parseLegacyEntry(lines []string) (stateEntry, bool) {
	if len(lines) < 3 || len(lines) > 4 {
		return stateEntry{}, false
	}
	heading := legacyEntryHeading.FindStringSubmatch(lines[0])
	activity := legacyActivity.FindStringSubmatch(lines[1])
	counts := legacyCounts.FindStringSubmatch(lines[2])
	if heading == nil || activity == nil || counts == nil {
		return stateEntry{}, false
	}
	numbers, ok := parseCounts(counts[1:])
	if !ok {
		return stateEntry{}, false
	}
	entry := stateEntry{Time: heading[1], Head: heading[2], Branch: heading[3], Activity: activity[1],
		Bugs: numbers[2], Questions: numbers[3]}
	if counts[1] != "" {
		entry.Tasks = &[2]int{numbers[0], numbers[1]}
	}
	if len(lines) == 3 {
		return entry, true
	}
	entry.Git, ok = parseLegacyGit(lines[3])
	return entry, ok
}

// parseCounts converts optional decimal fields; an absent field reads as zero.
func parseCounts(fields []string) ([]int, bool) {
	numbers := make([]int, len(fields))
	for i, field := range fields {
		if field == "" {
			continue
		}
		n, err := strconv.Atoi(field)
		if err != nil {
			return nil, false
		}
		numbers[i] = n
	}
	return numbers, true
}

// parseLegacyGit reads the Git bullet. A clean tree with dirty paths is not
// something sync writes, so it stays verbatim rather than lose a count.
func parseLegacyGit(line string) (*stateGitEntry, bool) {
	match := legacyGit.FindStringSubmatch(line)
	if match == nil {
		return nil, false
	}
	dirty, err := strconv.Atoi(match[3])
	clean := match[2] == "true"
	if err != nil || clean && dirty != 0 {
		return nil, false
	}
	return &stateGitEntry{State: match[1], Clean: clean, Dirty: dirty}, true
}

// Package decisions exports repository ADRs as a pinned AsDecided corpus and
// runs the corresponding stdio MCP server.
package decisions

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/adr"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// Version is the pinned AsDecided release used by decisions serve.
	Version = "0.31.2"
	// DecidedMCPHash is the SHA-256 of the pinned Linux x86-64 decided-mcp binary.
	DecidedMCPHash = "ae8cd44eca1730b09a08f497d4988732c918ca0a0f350fe0d1a0b60494bb269a"
	// DecidedHash is the SHA-256 of the pinned Linux x86-64 decided CLI binary.
	DecidedHash = "d915ddcdf41012a50a91f1341d31688948ab2e5a69177511ca2f3af33c30c574"
	// ArchiveHash is the SHA-256 of the pinned Linux x86-64 release archive.
	ArchiveHash = "a61bd78567836a9a60bd03fa291fb2c3b88f4a0ffa634cdfc648863c303b61d1"
	// ReleaseURL identifies the release whose checksums supply these pins.
	ReleaseURL = "https://github.com/asdecided/core/releases/tag/v0.31.2"
	// MaxRecords bounds ADR Markdown files exported in one run.
	MaxRecords = 2000
	// MaxRecordBytes bounds each source ADR file.
	MaxRecordBytes = 1 << 20
	maxScanEntries = 20000
	maxBinaryBytes = 512 << 20
	// exportTimeout bounds one export, the wait for another one included.
	exportTimeout = 2 * time.Minute
)

// decided-mcp 0.31.2 hashes were checked against the release SHA256SUMS on 2026-10-16.
var optionsHeading = regexp.MustCompile(`(?im)^##[ \t]+(?:considered options|options considered|alternatives|options)[ \t]*$`)
var statusSection = regexp.MustCompile(`(?im)^##[ \t]+Status[ \t]*\n+([^\n]+)`)

// Report names source records written to the corpus and scaffold files skipped.
type Report struct {
	Written []string `json:"written"`
	Skipped []string `json:"skipped"`
}

// Transform applies the ADR-to-RAC heading and status-note conversion.
func Transform(text string) string {
	text = optionsHeading.ReplaceAllString(text, "## Alternatives Considered")
	match := statusSection.FindStringSubmatchIndex(text)
	if match == nil {
		return text
	}
	line := text[match[2]:match[3]]
	status := statusValue(line)
	if status == "" || len(line) <= len(status) {
		return text
	}
	updated := status + "\n\n## Status Note\n\n" + line
	return text[:match[2]] + updated + text[match[1]:]
}

// statusValue is the known status that a status line starts with, or nothing.
func statusValue(line string) string {
	values := []string{"Proposed", "Accepted", "Superseded", "Deprecated"}
	for i := 0; i < len(values) && i < 4; i++ {
		value := values[i]
		if len(line) >= len(value) && strings.EqualFold(line[:len(value)], value) {
			return value
		}
	}
	return ""
}

// Export brings outDir/decisions to the ADR records by building a new folder and putting it in the place of the old one. Empty outDir
// selects the repository cache; a nonempty outDir is an explicit caller-selected destination.
func Export(ctx context.Context, repoRoot, outDir string) (Report, error) {
	return exportWith(ctx, repoRoot, outDir, diskOps())
}

// exportWith is Export with the given calls that change the disk.
func exportWith(ctx context.Context, repoRoot, outDir string, ops corpusOps) (Report, error) {
	if ctx == nil {
		return Report{}, errors.New("decision export requires a context")
	}
	ctx, cancel := context.WithTimeout(ctx, exportTimeout)
	defer cancel()
	repo, err := openRepository(ctx, repoRoot)
	if err != nil {
		return Report{}, err
	}
	var records []exportedRecord
	err = withCorpus(ctx, corpusRoot(repo, outDir), func(base *os.Root) (changeErr error) {
		if records, changeErr = readRecords(ctx, repo); changeErr != nil {
			return changeErr
		}
		return replaceExport(ctx, ops, base, records)
	})
	if err != nil {
		return Report{}, fmt.Errorf("export ADR decision corpus: %w", err)
	}
	return reportOf(records), nil
}

// openRepository is the absolute path of an existing repository folder.
func openRepository(ctx context.Context, repoRoot string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	repo, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", fmt.Errorf("resolve repository root: %w", err)
	}
	root, err := contextopt.OpenDirectory(ctx, repo)
	if err != nil {
		return "", fmt.Errorf("open repository root: %w", err)
	}
	if err := root.Close(); err != nil {
		return "", fmt.Errorf("close repository root: %w", err)
	}
	return repo, nil
}

// reportOf names the sources of the records and the scaffold files that are never records.
func reportOf(records []exportedRecord) Report {
	report := Report{Written: []string{}, Skipped: []string{"README.md", "0000-template.md"}}
	for i := 0; i < len(records) && i < MaxRecords; i++ {
		report.Written = append(report.Written, records[i].source)
	}
	return report
}

// exportedRecord is one ADR as the corpus holds it.
type exportedRecord struct {
	source  string // file name below docs/adr
	name    string // file name in the corpus
	content []byte
}

// readExportedRecord reads and transforms one ADR entry if it is a valid decision document.
func readExportedRecord(ctx context.Context, source *os.Root, name string) (*exportedRecord, error) {
	if name == "README.md" || name == "0000-template.md" {
		return nil, nil
	}
	data, readErr := contextopt.ReadRootSnapshot(ctx, source, name)
	if readErr != nil {
		return nil, fmt.Errorf("read %s/%s: %w", adr.RecordDirectory, name, readErr)
	}
	if len(data) > MaxRecordBytes {
		return nil, fmt.Errorf("%s/%s exceeds %d bytes", adr.RecordDirectory, name, MaxRecordBytes)
	}
	corpusName := "adr-" + strings.TrimSuffix(name, ".md") + ".md"
	return &exportedRecord{source: name, name: corpusName, content: []byte(Transform(string(data)))}, nil
}

// readRecords reads the ADR records of repo, sorted by name. A repository without the record folder has none.
func readRecords(ctx context.Context, repo string) (records []exportedRecord, err error) {
	source, err := contextopt.OpenDirectoryIn(ctx, repo, adr.RecordDirectory)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, source.Close()) }()
	names, err := adrNames(source)
	if err != nil {
		return nil, err
	}
	for i := 0; i < len(names) && i < maxScanEntries; i++ {
		record, readErr := readExportedRecord(ctx, source, names[i])
		if readErr != nil {
			return nil, readErr
		}
		if record == nil {
			continue
		}
		if len(records) >= MaxRecords {
			return nil, fmt.Errorf("ADR records exceed %d", MaxRecords)
		}
		records = append(records, *record)
	}
	return records, nil
}

// adrNames lists the Markdown files of root, sorted.
func adrNames(root *os.Root) ([]string, error) {
	entries, err := readEntries(root, ".")
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for i := 0; i < len(entries) && i < maxScanEntries; i++ {
		if !entries[i].IsDir() && strings.HasSuffix(entries[i].Name(), ".md") {
			names = append(names, entries[i].Name())
		}
	}
	sort.Strings(names)
	return names, nil
}

// readEntries lists one folder, up to maxScanEntries.
func readEntries(root *os.Root, name string) (entries []os.DirEntry, err error) {
	dir, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	entries, err = dir.ReadDir(maxScanEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) > maxScanEntries {
		return nil, fmt.Errorf("folder exceeds %d entries", maxScanEntries)
	}
	return entries, nil
}

// PinCheck requires the PATH binary to match the checked release digest.
func PinCheck(ctx context.Context) error {
	_, err := verifiedBinary(ctx)
	return err
}

// verifiedBinary resolves decided-mcp on PATH and returns the resolved file whose digest
// matched the pin, so Serve starts the bytes it checked rather than a second PATH lookup.
func verifiedBinary(ctx context.Context) (string, error) {
	if ctx == nil {
		return "", errors.New("decision pin check requires a context")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	name, err := exec.LookPath("decided-mcp")
	if err != nil {
		return "", fmt.Errorf("decided-mcp %s missing; expected sha256 %s; release: %s", Version, DecidedMCPHash[:12], ReleaseURL)
	}
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil {
		return "", fmt.Errorf("resolve decided-mcp %s at %s: %w", Version, name, err)
	}
	hash, _, err := contextopt.DigestBinarySnapshot(ctx, resolved, maxBinaryBytes)
	if err != nil {
		return "", fmt.Errorf("check decided-mcp %s at %s: %w", Version, resolved, err)
	}
	if hash != DecidedMCPHash {
		return "", fmt.Errorf("decided-mcp %s at %s has sha256 %s; expected %s; release: %s", Version, resolved, hash[:12], DecidedMCPHash[:12], ReleaseURL)
	}
	return resolved, nil
}

// Serve verifies decided-mcp, publishes the current repository corpus, then runs it on that folder with the MCP stdio streams connected
// directly to the terminal client. The server runs for a day at most.
func Serve(ctx context.Context, repoRoot, outDir string) error {
	return serve(ctx, repoRoot, outDir, verifiedBinary, runChild)
}

// serverRunner runs the server binary with its arguments and streams.
type serverRunner func(context.Context, string, []string, io.Reader, io.Writer, io.Writer) error

// serve is Serve with the given pin check and server runner.
func serve(ctx context.Context, repoRoot, outDir string, check func(context.Context) (string, error), runner serverRunner) error {
	if ctx == nil || check == nil || runner == nil {
		return errors.New("decision serve requires a context, pin check and server runner")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// A server that cannot start leaves the folders of the running ones alone.
	binary, err := check(ctx)
	if err != nil {
		return err
	}
	repo, err := openRepository(ctx, repoRoot)
	if err != nil {
		return err
	}
	root, err := serveCorpus(ctx, repo, outDir, diskOps())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, maxServeLifetime)
	defer cancel()
	return runner(ctx, binary, []string{"--root", root}, os.Stdin, os.Stdout, os.Stderr)
}

// corpusRoot is the output directory of a repository: the given one, or the repository cache.
func corpusRoot(repoRoot, outDir string) string {
	if outDir == "" {
		return filepath.Join(repoRoot, ".standards", "cache", "decisions")
	}
	if !filepath.IsAbs(outDir) {
		return filepath.Join(repoRoot, outDir)
	}
	return outDir
}

// noServerCache keeps decided-mcp from its cache in the home directory. The cache knows a record by its content and stores the path it was
// read from, so a server would open the file of another folder that holds, or held, an equal record.
const noServerCache = "DECIDED_NO_CACHE"

// runChild runs the server with the given streams until it ends, and without the server's cache.
func runChild(ctx context.Context, binary string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	ctx, err := util.WithCommandEnvironmentEntry(ctx, noServerCache, "1")
	if err != nil {
		return fmt.Errorf("run decided-mcp: %w", err)
	}
	if err := util.RunCommandPassthrough(ctx, "", binary, stdin, stdout, stderr, args...); err != nil {
		return fmt.Errorf("run decided-mcp: %w", err)
	}
	return nil
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/cifilter"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxSourceBytes       = 16 << 20
	maxAttributeLines    = 32
	maxCommentBlockLines = 256
	maxPythonHeaderLines = 32
	maxPythonScanLines   = 256
)

type docStyle int

const (
	docStyleNone docStyle = iota
	docStyleCommentAbove
	docStylePythonBody
	docStyleShellAbove
)

// gitReadTimeout limits one git read. It is a variable for the tests of a slow remote.
var gitReadTimeout = 15 * time.Second

var languageDocStyles = map[string]docStyle{
	"go":            docStyleCommentAbove,
	"c":             docStyleCommentAbove,
	"cpp":           docStyleCommentAbove,
	"cuda":          docStyleCommentAbove,
	"objective-c++": docStyleCommentAbove,
	"rust":          docStyleCommentAbove,
	"java":          docStyleCommentAbove,
	"javascript":    docStyleCommentAbove,
	"typescript":    docStyleCommentAbove,
	"svelte":        docStyleCommentAbove,
	"kotlin":        docStyleCommentAbove,
	"swift":         docStyleCommentAbove,
	"python":        docStylePythonBody,
	"shell":         docStyleShellAbove,
}

// Options configures a diff-scoped docstring coverage check.
type Options struct {
	RepoDir string
	BaseRef string
	HeadRef string
	// LandedMerge names what the range holds from a merge of the default branch (the function of that name). A function of HeadRef
	// then counts only when its text is the work of the branch (checkLanded), so the branch is not charged for what the merge brought.
	// The changed lines since BaseRef apply when it is nil or returns the zero value, and when the compared files cannot be read, which
	// Report.Note says. Check does not call it when the mode is off.
	LandedMerge       func() Landed
	ThresholdOverride *int
}

// UncoveredFunction identifies a touched function or method lacking a docstring.
type UncoveredFunction struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Name string `json:"name"`
}

// Report summarizes diff-scoped docstring coverage over a repository range.
type Report struct {
	Counted   int                 `json:"counted"`
	Covered   int                 `json:"covered"`
	Coverage  float64             `json:"coverage"`
	Threshold int                 `json:"threshold"`
	Mode      string              `json:"mode"`
	Passed    bool                `json:"passed"`
	Uncovered []UncoveredFunction `json:"uncovered,omitempty"`
	// Note names why the functions of a merge of the default branch count, when the range holds one that could not be compared.
	Note string `json:"note,omitempty"`
	// Declined names the changed files that their scanner declined (hiss.ErrScanDeclined): none of their functions is counted.
	Declined []string `json:"declined,omitempty"`
}

// Check evaluates diff-scoped docstring coverage against the merge base.
func Check(ctx context.Context, opts Options) (*Report, error) {
	if ctx == nil {
		return nil, errors.New("docstrings check requires a context")
	}
	repoDir := opts.RepoDir
	if repoDir == "" {
		repoDir = "."
	}
	cfg, err := resolveEffectiveConfig(repoDir, opts.ThresholdOverride)
	if err != nil {
		return nil, err
	}
	if cfg.Mode == "off" {
		rep := &Report{
			Threshold: cfg.Threshold,
			Mode:      cfg.Mode,
		}
		finalizeReport(rep)
		return rep, nil
	}
	var note string
	if opts.LandedMerge != nil {
		if landed := opts.LandedMerge(); landed.Old != "" {
			rep, err := checkLanded(ctx, repoDir, opts.HeadRef, landed, cfg)
			if err == nil {
				return rep, nil
			}
			note = err.Error() // a context that is done fails the count of changed lines too
		}
	}
	rep, err := checkChangedLines(ctx, repoDir, cfg, opts)
	if err == nil {
		rep.Note = note
	}
	return rep, err
}

// checkChangedLines counts every function that overlaps a line changed since the base of opts.
func checkChangedLines(ctx context.Context, repoDir string, cfg Config, opts Options) (*Report, error) {
	baseRef := opts.BaseRef
	if baseRef == "" {
		resolved, _, err := DefaultBaseRef(ctx, repoDir, defaultRemoteName)
		if err != nil {
			return nil, err
		}
		baseRef = DefaultRef{Name: resolved}.tracking()
	}
	diffHead := opts.HeadRef
	if diffHead == "" {
		diffHead = "WORKTREE"
	}
	ranges, err := cifilter.GetChangedLineRanges(ctx, repoDir, baseRef, diffHead)
	if err != nil {
		return nil, err
	}
	return evaluateChangedFiles(ctx, repoDir, opts.HeadRef, cfg, ranges)
}

// resolveEffectiveConfig loads .coderabbit.yaml and applies any CLI threshold override.
func resolveEffectiveConfig(repoDir string, override *int) (Config, error) {
	cfg, err := LoadConfig(repoDir)
	if err != nil {
		return Config{}, err
	}
	if override != nil {
		if *override < 0 || *override > 100 {
			return Config{}, fmt.Errorf("invalid threshold %d (want 0..100)", *override)
		}
		cfg.Threshold = *override
		if cfg.Mode == "off" {
			cfg.Mode = "error"
		}
	}
	return cfg, nil
}

// evaluateChangedFiles inspects every changed file in deterministic order and computes coverage.
func evaluateChangedFiles(ctx context.Context, repoDir, headRef string, cfg Config, ranges map[string][]cifilter.LineRange) (*Report, error) {
	rep := &Report{
		Threshold: cfg.Threshold,
		Mode:      cfg.Mode,
	}
	if cfg.Mode == "off" {
		finalizeReport(rep)
		return rep, nil
	}
	paths := make([]string, 0, len(ranges))
	for rel := range ranges {
		paths = append(paths, rel)
	}
	slices.Sort(paths)

	for i := 0; i < len(paths); i++ {
		rel := paths[i]
		fileRanges := ranges[rel]
		if len(fileRanges) == 0 {
			continue
		}
		if err := evaluateSingleFile(ctx, repoDir, headRef, rel, fileRanges, rep); err != nil {
			return nil, err
		}
	}
	finalizeReport(rep)
	return rep, nil
}

// evaluateSingleFile extracts functions for rel and records coverage for those overlapping fileRanges.
func evaluateSingleFile(ctx context.Context, repoDir, headRef, rel string, fileRanges []cifilter.LineRange, rep *Report) error {
	if !isSupportedPath(rel) {
		return nil
	}
	data, ok, err := targetFileReader(ctx, repoDir, headRef, rel)
	if err != nil || !ok {
		return err
	}
	if resolveDocStyle(rel, data) == docStyleNone {
		return nil
	}
	functions, err := hiss.ExtractFileFunctions(rel, data)
	if errors.Is(err, hiss.ErrScanDeclined) {
		// A minified bundle or a script the scanner misreads refuses no push, and the report does not pass it off as read.
		rep.Declined = append(rep.Declined, rel)
		return nil
	}
	if err != nil {
		return fmt.Errorf("extract functions from %s: %w", rel, err)
	}
	if len(functions) == 0 {
		return nil
	}
	recordFunctionCoverage(NewSource(rel, data), functions, fileRanges, rep)
	return nil
}

// recordFunctionCoverage updates rep with coverage for functions overlapping fileRanges.
func recordFunctionCoverage(src *Source, functions []hiss.FunctionSpan, fileRanges []cifilter.LineRange, rep *Report) {
	for i := 0; i < len(functions); i++ {
		fn := functions[i]
		if !overlapsRanges(fn, fileRanges) {
			continue
		}
		rep.count(src.rel, fn.Name, fn.Start, src.HasDocstring(fn))
	}
}

// count records one function of the range, as covered when it has a docstring.
func (r *Report) count(path, name string, line int, documented bool) {
	r.Counted++
	if documented {
		r.Covered++
		return
	}
	r.Uncovered = append(r.Uncovered, UncoveredFunction{Path: path, Line: line, Name: name})
}

// finalizeReport computes the final coverage percentage and pass/fail verdict.
func finalizeReport(rep *Report) {
	if rep.Counted == 0 {
		rep.Coverage = 100.0
		rep.Passed = true
		return
	}
	rep.Coverage = float64(rep.Covered) * 100.0 / float64(rep.Counted)
	rep.Passed = rep.Mode == "off" || rep.Mode == "warning" || rep.Covered*100 >= rep.Counted*rep.Threshold
}

// overlapsRanges reports whether fn's line span overlaps any changed line range.
func overlapsRanges(fn hiss.FunctionSpan, ranges []cifilter.LineRange) bool {
	for i := 0; i < len(ranges); i++ {
		if ranges[i].Overlaps(fn.Start, fn.End) {
			return true
		}
	}
	return false
}

// targetFileReader reads rel from worktree or headRef; replaced by tests to count or verify file reads.
var targetFileReader = readTargetFile

// readTargetFile reads rel from the working tree when headRef is empty or from git show headRef:rel.
// It returns ok=false when rel is a non-regular worktree entry or a gitlink/symlink tree entry.
func readTargetFile(ctx context.Context, repoDir, headRef, rel string) ([]byte, bool, error) {
	if headRef != "" && headRef != "WORKTREE" {
		return readGitRevisionFile(ctx, repoDir, headRef, rel)
	}
	fullPath := filepath.Join(repoDir, filepath.FromSlash(rel))
	info, err := os.Lstat(fullPath)
	if err != nil {
		return nil, false, fmt.Errorf("stat %s: %w", rel, err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, nil
	}
	if info.Size() > maxSourceBytes {
		return nil, false, fmt.Errorf("file %s exceeds %d bytes", rel, maxSourceBytes)
	}
	data, err := os.ReadFile(fullPath) // #nosec G304 -- fullPath is confined to repoDir and verified regular above
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", rel, err)
	}
	return data, true, nil
}

// readGitRevisionFile reads rel at headRef via git ls-tree and git show, skipping gitlinks and symlinks.
func readGitRevisionFile(ctx context.Context, repoDir, headRef, rel string) ([]byte, bool, error) {
	gitCtx, cancel := context.WithTimeout(ctx, gitReadTimeout)
	defer cancel()
	treeOut, err := util.RunGit(gitCtx, repoDir, "ls-tree", headRef, "--", rel)
	if err != nil {
		return nil, false, fmt.Errorf("ls-tree %s:%s: %w", headRef, rel, err)
	}
	fields := strings.Fields(treeOut)
	if len(fields) == 0 || fields[0] == "160000" || fields[0] == "120000" {
		return nil, false, nil
	}
	// The bytes as git holds them: RunGit trims them, which moves every function below leading blank lines off the lines of the diff.
	shown, err := util.RunGitBytes(gitCtx, repoDir, util.MaxCommandOutputBytes, "show", fmt.Sprintf("%s:%s", headRef, rel))
	if err != nil {
		return nil, false, fmt.Errorf("read %s at %s: %w: %s", rel, headRef, err, strings.TrimSpace(string(shown.Stderr)))
	}
	return shown.Stdout, true, nil
}

// splitSourceLines splits data into LF-normalized lines.
func splitSourceLines(data []byte) []string {
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	return strings.Split(text, "\n")
}

// isSupportedPath reports whether rel is of a supported source language or needs content to decide.
func isSupportedPath(rel string) bool {
	style, needsContent := resolvePathDocStyle(rel)
	return style != docStyleNone || needsContent
}

// resolvePathDocStyle returns the docStyle determined by rel's path alone,
// and whether the file needs its content read to decide its language.
func resolvePathDocStyle(rel string) (docStyle, bool) {
	lang := util.SourceLanguage(rel)
	if lang != "" {
		return languageDocStyles[lang], false
	}
	if filepath.Ext(rel) == "" {
		return docStyleNone, true
	}
	return docStyleNone, false
}

// resolveDocStyle maps a file path and content to its language docstring family.
func resolveDocStyle(rel string, data []byte) docStyle {
	style, needsContent := resolvePathDocStyle(rel)
	if !needsContent {
		return style
	}
	if hasShellShebang(data) {
		return docStyleShellAbove
	}
	return docStyleNone
}

// hasShellShebang reports whether data starts with a sh or bash shebang line.
func hasShellShebang(data []byte) bool {
	if !bytes.HasPrefix(data, []byte("#!")) {
		return false
	}
	firstLine, _, _ := strings.Cut(string(data), "\n")
	return strings.Contains(firstLine, "sh")
}

// Source is one file under the check. code is read on the first function that needs it.
type Source struct {
	rel   string
	style docStyle
	lines []string
	code  []string
	// literal tells for each line of code whether a literal stands behind the code that is left (hiss.CodeLines).
	literal []bool
}

// NewSource splits data into lines and resolves the docstring convention of rel.
func NewSource(rel string, data []byte) *Source {
	return &Source{rel: rel, style: resolveDocStyle(rel, data), lines: splitSourceLines(data)}
}

// HasDocstring reports whether fn has a docstring under its language family's convention.
func (s *Source) HasDocstring(fn hiss.FunctionSpan) bool {
	switch s.style {
	case docStyleCommentAbove:
		return hasCommentAbove(s.lines, fn.Start) || s.hasCommentAboveSignature(fn.Start)
	case docStylePythonBody:
		return hasPythonDocstring(s.lines, fn.Start, fn.End)
	case docStyleShellAbove:
		return hasShellCommentAbove(s.lines, fn.Start)
	default:
		return false
	}
}

// codeLines returns the lines of the source without literals and comments.
func (s *Source) codeLines() []string {
	if s.code == nil {
		s.code, s.literal = hiss.CodeLines(s.rel, s.lines)
	}
	return s.code
}

// endsOnLiteral tells whether a literal is the last thing on line, counted from 1.
func (s *Source) endsOnLiteral(line int) bool {
	s.codeLines()
	return s.literal[line-1]
}

// hasCommentAbove checks for a //, ///, /* */, or /** */ comment ending directly above startLine,
// skipping intervening attributes and decorators.
func hasCommentAbove(lines []string, startLine int) bool {
	if startLine <= 1 || startLine-1 > len(lines) {
		return false
	}
	idx := startLine - 2
	if strings.TrimSpace(lines[startLine-1]) == "{" && idx >= 1 {
		idx--
	}
	for steps := 0; steps < maxAttributeLines && idx >= 0; steps++ {
		if !isAttributeOrDecorator(strings.TrimSpace(lines[idx])) {
			break
		}
		idx--
	}
	return commentEndsAt(lines, idx)
}

// commentEndsAt reports whether a //, ///, /* */, or /** */ comment ends on the line with index idx.
func commentEndsAt(lines []string, idx int) bool {
	if idx < 0 {
		return false
	}
	above := strings.TrimSpace(lines[idx])
	if strings.HasPrefix(above, "//") {
		return true
	}
	return blockCommentStart(lines, idx) >= 0
}

// isAttributeOrDecorator reports whether a trimmed line is an attribute or decorator annotation.
func isAttributeOrDecorator(trimmed string) bool {
	if trimmed == "" {
		return false
	}
	return strings.HasPrefix(trimmed, "#[") ||
		strings.HasPrefix(trimmed, "@") ||
		strings.HasPrefix(trimmed, "[[") ||
		strings.HasPrefix(trimmed, "__attribute__")
}

// blockCommentStart returns the index of the line that opens the standalone /* or /** comment block ending with */ on the line with index
// endIdx, and -1 when none ends there.
func blockCommentStart(lines []string, endIdx int) int {
	if !strings.HasSuffix(strings.TrimSpace(lines[endIdx]), "*/") {
		return -1
	}
	minIdx := max(0, endIdx-maxCommentBlockLines)
	for i := endIdx; i >= minIdx; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if i < endIdx && strings.Contains(trimmed, "*/") {
			return -1
		}
		if strings.Contains(trimmed, "/*") {
			if strings.HasPrefix(trimmed, "/*") {
				return i
			}
			return -1
		}
	}
	return -1
}

// hasShellCommentAbove checks for a # comment line (excluding shebangs) directly above startLine.
func hasShellCommentAbove(lines []string, startLine int) bool {
	if startLine <= 1 || startLine-1 > len(lines) {
		return false
	}
	idx := startLine - 2
	if strings.TrimSpace(lines[startLine-1]) == "{" && idx >= 1 {
		idx--
	}
	if idx < 0 {
		return false
	}
	above := strings.TrimSpace(lines[idx])
	return strings.HasPrefix(above, "#") && !strings.HasPrefix(above, "#!")
}

// hasPythonDocstring checks whether the first statement of a Python function body is a string literal.
func hasPythonDocstring(lines []string, startLine, endLine int) bool {
	if startLine < 1 || endLine < startLine || startLine > len(lines) {
		return false
	}
	headerEnd, inlineBody := findPythonHeaderEnd(lines, startLine, endLine)
	if headerEnd < 0 {
		return false
	}
	if inlineBody != "" {
		return isPythonStringLiteral(inlineBody)
	}
	limit := min(len(lines)-1, min(endLine-1, headerEnd+maxPythonScanLines))
	for i := headerEnd + 1; i <= limit; i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		return isPythonStringLiteral(trimmed)
	}
	return false
}

// findPythonHeaderEnd locates the 0-based line index where a Python def header closes with ':'.
func findPythonHeaderEnd(lines []string, startLine, endLine int) (int, string) {
	limit := min(len(lines)-1, min(endLine-1, startLine-1+maxPythonHeaderLines))
	depth := 0
	for i := startLine - 1; i <= limit; i++ {
		code := stripPythonLineComment(lines[i])
		depth += countParenDelta(code)
		if depth <= 0 {
			if colonIdx := strings.LastIndexByte(code, ':'); colonIdx >= 0 {
				rest := strings.TrimSpace(code[colonIdx+1:])
				return i, rest
			}
		}
	}
	return -1, ""
}

// stripPythonLineComment removes a trailing # comment outside quotes from one line.
func stripPythonLineComment(line string) string {
	var inQuote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inQuote != 0 {
			switch ch {
			case '\\':
				i++
			case inQuote:
				inQuote = 0
			}
			continue
		}
		switch ch {
		case '"', '\'':
			inQuote = ch
		case '#':
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

// countParenDelta returns the net open minus close delimiter count on a code line.
func countParenDelta(code string) int {
	delta := 0
	for i := 0; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			delta++
		case ')', ']', '}':
			delta--
		}
	}
	return delta
}

// isPythonStringLiteral reports whether a trimmed Python statement starts with a string literal.
func isPythonStringLiteral(stmt string) bool {
	s := stmt
	for i := 0; i < 2 && len(s) > 0; i++ {
		if strings.IndexByte("rRuUbBfF", s[0]) >= 0 {
			s = s[1:]
		} else {
			break
		}
	}
	return len(s) > 0 && (s[0] == '"' || s[0] == '\'')
}

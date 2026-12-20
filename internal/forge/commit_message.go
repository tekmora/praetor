package forge

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The commit message policy (#61). It is the one implementation: the repository's commit-msg hook
// applies it to the message being committed (praetorctl forge check-message), and CI applies it to
// every commit of a pull request (praetorctl forge check-commits), so a commit made with its hooks
// skipped still meets it before it merges.
var (
	// commitSubjectRegex is the Conventional Commits subject the policy requires:
	// type(scope)!: description, with the scope and the breaking marker optional and the type one
	// of commitSubjectTypes. Capture the description separately because a scope may contain a colon.
	commitSubjectRegex = regexp.MustCompile(`^(?:build|chore|ci|docs|feat|fix|perf|refactor|revert|style|test)(?:\([^()\n]+\))?!?: (\S.*)$`)
	// commitSubjectTypes names the types commitSubjectRegex accepts, for the failure message.
	commitSubjectTypes = "build, chore, ci, docs, feat, fix, perf, refactor, revert, style, test"
	// gitGeneratedSubjects are the subject prefixes git itself writes for a merge and a revert,
	// which the policy accepts as they are.
	gitGeneratedSubjects = [...]string{"Merge ", `Revert "`}
)

// commitScissors is the line git's scissors and verbose cleanup modes cut a message at: it and
// everything below it, the diff git commit --verbose shows, never reach the commit.
const commitScissors = "# ------------------------ >8 ------------------------"

// maxCommitMessageLines bounds the line scan of one commit message (HISS-02).
const maxCommitMessageLines = 100000

// maxCommitBodyColumns enforces Fleet rules, Text: commit message bodies wrap at 72 columns.
const maxCommitBodyColumns = 72

// commitTrailerLineRegex recognises Token: value lines, whose values must remain intact.
// It also matches BREAKING CHANGE: footers following Conventional Commits 1.0.0.
var commitTrailerLineRegex = regexp.MustCompile(`^(?:[A-Za-z0-9][A-Za-z0-9-]*|BREAKING CHANGE):[ \t]+\S`)

// isTrailerOrContinuation reports whether line is a trailer or an allowed continuation line.
func isTrailerOrContinuation(line string, allowContinuation bool) bool {
	if commitTrailerLineRegex.MatchString(line) {
		return true
	}
	return allowContinuation && isTrailerContinuation(line)
}

// finalParagraphStart returns the zero-based physical line index where a final paragraph of
// paraLen lines begins within lines, or -1 when lines holds no non-blank line.
func finalParagraphStart(lines []string, paraLen int) int {
	for i := min(len(lines), maxCommitMessageLines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return i - paraLen + 1
		}
	}
	return -1
}

// commitTrailerBlockRange returns the zero-based line range [start, end] of the trailer block
// of message, or -1, -1 when it has none. The trailer block is the final paragraph that
// commitAttributionErrors reads too (commitParagraphs), after the subject paragraph, and only
// when every line of it is a trailer or an indented continuation line.
func commitTrailerBlockRange(message string, lines []string) (int, int) {
	paragraphs := commitParagraphs(message)
	if len(paragraphs) < 2 {
		return -1, -1
	}
	final := paragraphs[len(paragraphs)-1]
	for i := 0; i < len(final) && i < maxCommitMessageLines; i++ {
		if !isTrailerOrContinuation(final[i], i > 0) {
			return -1, -1
		}
	}
	start := finalParagraphStart(lines, len(final))
	if start < 0 {
		return -1, -1
	}
	return start, start + len(final) - 1
}

// commitBodyWidthErrors reports overlong body lines using rune widths and one-based line numbers.
// The first non-empty line is the subject; code fences use the shared Markdown tracker.
func commitBodyWidthErrors(message string) []string {
	if over := textLinesOverBound(message, "commit message", "body width"); over != "" {
		return []string{over}
	}
	lines := strings.Split(message, "\n")
	var errs []string
	var fence util.MarkdownFence
	trailerStart, trailerEnd := commitTrailerBlockRange(message, lines)
	subjectSeen := false
	for i := 0; i < len(lines) && i < maxCommitMessageLines; i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		trimmed := strings.TrimSpace(line)
		if !subjectSeen {
			subjectSeen = trimmed != ""
			continue
		}
		if fence.Inside(trimmed) {
			continue
		}
		inTrailerBlock := i >= trailerStart && i <= trailerEnd
		width := utf8.RuneCountInString(line)
		if width <= maxCommitBodyColumns || commitBodyWidthExempt(line, inTrailerBlock) {
			continue
		}
		errs = append(errs, fmt.Sprintf("commit body line %d is %d columns; maximum %d (fleet rule)",
			i+1, width, maxCommitBodyColumns))
	}
	return errs
}

// commitBodyWidthExempt preserves trailers in the trailer block, quoted lines, and single URLs, paths or commands.
// A whitespace-free token cannot be wrapped without changing its contents.
func commitBodyWidthExempt(line string, inTrailerBlock bool) bool {
	if strings.HasPrefix(line, "> ") || len(strings.Fields(line)) <= 1 {
		return true
	}
	return inTrailerBlock && (commitTrailerLineRegex.MatchString(line) || isTrailerContinuation(line))
}

// CleanCommitMessage returns message as git's default cleanup records it for the policy: without
// the lines that start with '#', git's comment character, and without the scissors line and
// everything after it. The commit-msg hook reads the message file before git cleans it, so
// check-message cleans it first; a message read from a commit is already clean.
//
// A message of more than maxCommitMessageLines lines before the scissors line is refused, not
// cleaned in part: the lines past the bound may hold the footer the policy reads, such as
// BREAKING CHANGE:. A final newline ends the last line and starts no other.
func CleanCommitMessage(message string) (string, error) {
	lines := strings.Split(strings.TrimSuffix(message, "\n"), "\n")
	kept := make([]string, 0, min(len(lines), maxCommitMessageLines))
	for i := 0; i < len(lines) && i <= maxCommitMessageLines; i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		if line == commitScissors {
			break
		}
		if i == maxCommitMessageLines {
			return "", fmt.Errorf("commit message holds more than %d lines before the scissors line; "+
				"the policy refuses it rather than check it in part", maxCommitMessageLines)
		}
		if !strings.HasPrefix(line, "#") {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n"), nil
}

// commitSubjectErrorFor returns the policy failure for subject, the first line of a cleaned
// message, or "" when it is a Conventional Commits subject or one git generated for a merge or a
// revert. When redact is true, the subject itself is omitted so a refused attribution line on line 1
// is never echoed into diagnostics.
func commitSubjectErrorFor(subject string, redact bool) string {
	if commitSubjectRegex.MatchString(subject) {
		return ""
	}
	for _, prefix := range gitGeneratedSubjects {
		if strings.HasPrefix(subject, prefix) {
			return ""
		}
	}
	base := "Commit subject must be 'type(scope): description' (scope optional), with type one of " +
		commitSubjectTypes
	if redact {
		return base
	}
	return base + "; got " + quoteSubject(subject)
}

// firstNonEmptyLineNumber returns the 1-based physical line number of the first non-blank line in text, or 0.
func firstNonEmptyLineNumber(text string) int {
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines) && i < maxCommitMessageLines; i++ {
		if strings.TrimSpace(lines[i]) != "" {
			return i + 1
		}
	}
	return 0
}

// IsRefactorCommit reports whether a valid Conventional Commit subject uses the refactor type.
// The subject policy remains the single parser for both the hook and range gates.
func IsRefactorCommit(message string) bool {
	trimmed := strings.TrimSpace(message)
	subject, _, _ := strings.Cut(trimmed, "\n")
	subject = strings.TrimSuffix(subject, "\r")
	if !commitSubjectRegex.MatchString(subject) {
		return false
	}
	typeToken, _, _ := strings.Cut(subject, ":")
	typeToken = strings.TrimSuffix(typeToken, "!")
	typeToken, _, _ = strings.Cut(typeToken, "(")
	return typeToken == "refactor"
}

// maxQuotedSubjectBytes bounds the subject a failure quotes.
const maxQuotedSubjectBytes = 120

// quoteSubject quotes subject for a failure, cut at maxQuotedSubjectBytes.
func quoteSubject(subject string) string {
	if len(subject) > maxQuotedSubjectBytes {
		subject = subject[:maxQuotedSubjectBytes] + "..."
	}
	return strconv.Quote(subject)
}

// A hyphen starts a word boundary, so each model family also matches versioned IDs.
const attributionTool = `\b(?:claude|anthropic|openai|chatgpt|gpt|codex|gemini|copilot|cursor|opencode|antigravity|agy|windsurf|aider|cline)\b`

// A producer claim starts a sentence or directly describes the change. A client
// named as a lane also counts without a producing verb.
const (
	namedClient   = `(?:(?:an?|the)\s+)?` + attributionTool
	clientLane    = `\b(?:on|by|in|with)\s+` + namedClient + `(?:\s+and\s+` + namedClient + `)*\s+lanes?\b`
	laneCredit    = `\blane(?:\s+(?:round\s+)?[\w.-]+)?\s*\(\s*` + attributionTool + `(?:-[\w.]+)*\s*\)`
	producer      = `(?:implemented|drafted|written|generated|produced|authored)\s+(?:` + clientLane + `|(?:by|in|with)\s+` + namedClient + `)`
	changeSubject = `\b(?:this|the)\s+(?:change|commit|patch|pr|pull\s+request|fix)\s+(?:(?:was|is|has\s+been)\s+)?`
)

var (
	attributionToolRegex = regexp.MustCompile(`(?i)` + attributionTool)
	// Only co-author keys accept a missing colon. Lane-Exemption holds a ledger ID.
	attributionKeyRegex = regexp.MustCompile(`(?i)^(?:(co-?authored-by)(?:\s*:|\s)|(?:lane|assisted-by|generated-by|co-developed-by|produced-by)\s*:)`)
	laneLabelRegex      = regexp.MustCompile(`(?i)^lane\s*:\s*lane-\w+(?:-\w+)*(?:,\s*judged\.?)?$`)

	// Capture the verb after a sentence boundary so the diagnostic skips the
	// preceding sentence's punctuation, even when it ends on another line.
	producerRegex = regexp.MustCompile(`(?i)(?:^|[.!?]\s+)(` + producer + `)|` +
		changeSubject + producer + `|` + clientLane + `|` + laneCredit)

	// generatedFooterRegex matches a footer line opening with generated or created with/by.
	generatedFooterRegex = regexp.MustCompile(`(?i)^(?:<!--\s*|[-*]\s*|[#>\s]*)*(?:generated|created)\s+(?:with|by)\b`)
)

// isToolTrailer checks the unfolded value. Bot identities also fail the co-author rule.
func isToolTrailer(line string) bool {
	key := attributionKeyRegex.FindStringSubmatch(line)
	if key == nil || laneLabelRegex.MatchString(line) {
		return false
	}
	value := line[len(key[0]):]
	if attributionToolRegex.MatchString(value) {
		return true
	}
	return key[1] != "" && strings.Contains(strings.ToLower(value), "[bot]")
}

// unfoldedTrailer pairs an unfolded trailer with the 1-based physical line where it starts.
type unfoldedTrailer struct {
	line int
	text string
}

// attributionDiagnostic formats a location-only attribution refusal without echoing submitted text.
func attributionDiagnostic(where string, line int) string {
	return fmt.Sprintf("no tool attribution (fleet rule): %s line %d; fix: drop or reword the producer line", where, line)
}

// commitParagraphs splits a commit message into paragraphs of non-empty lines (HISS-02 bounded).
func commitParagraphs(message string) [][]string {
	lines := strings.Split(message, "\n")
	var paragraphs [][]string
	var current []string

	for i := 0; i < len(lines) && i < maxCommitMessageLines; i++ {
		line := strings.TrimRight(lines[i], "\r")
		if strings.TrimSpace(line) == "" {
			if len(current) > 0 {
				paragraphs = append(paragraphs, current)
				current = nil
			}
		} else {
			current = append(current, line)
		}
	}
	if len(current) > 0 {
		paragraphs = append(paragraphs, current)
	}
	return paragraphs
}

// isTrailerContinuation reports whether line is an indented continuation line that does not
// begin a new attribution trailer.
func isTrailerContinuation(line string) bool {
	if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
		return false
	}
	trimmed := strings.TrimSpace(line)
	return trimmed != "" && !attributionKeyRegex.MatchString(trimmed)
}

// unfoldTrailerParagraph unfolds continuation lines in the final paragraph by joining each
// indented line onto the preceding line with a single space, retaining each trailer's 1-based start line.
func unfoldTrailerParagraph(para []string, startLine int) []unfoldedTrailer {
	var unfolded []unfoldedTrailer
	for i := 0; i < len(para) && i < maxCommitMessageLines; i++ {
		line := strings.TrimRight(para[i], "\r")
		if len(unfolded) > 0 && isTrailerContinuation(line) {
			last := len(unfolded) - 1
			unfolded[last].text = strings.TrimRight(unfolded[last].text, " \t") + " " + strings.TrimSpace(line)
			continue
		}
		unfolded = append(unfolded, unfoldedTrailer{line: startLine + i, text: line})
	}
	return unfolded
}

// attributionErrors checks prose, footers, and unfolded final-paragraph trailers throughout text,
// returning location-only diagnostics for where and the sorted 1-based refused line numbers.
func attributionErrors(text, where string) ([]string, []int) {
	if over := textLinesOverBound(text, where, "attribution"); over != "" {
		return []string{over}, nil
	}
	lines := attributionRefusedLines(text)
	errs := make([]string, len(lines))
	for i := 0; i < len(lines) && i < maxCommitMessageLines; i++ {
		errs[i] = attributionDiagnostic(where, lines[i])
	}
	return errs, lines
}

// commitAttributionErrors returns location-only attribution diagnostics for a commit message.
func commitAttributionErrors(message string) []string {
	errs, _ := attributionErrors(message, "commit message")
	return errs
}

// textLinesOverBound returns the refusal for text of more than maxCommitMessageLines lines,
// or "". A stored commit reaches scans without CleanCommitMessage, and the scan stops at the
// bound, so content past it would otherwise pass unchecked.
func textLinesOverBound(text, where, check string) string {
	if strings.Count(strings.TrimSuffix(text, "\n"), "\n") < maxCommitMessageLines {
		return ""
	}
	return fmt.Sprintf("%s holds more than %d lines; the policy refuses it rather than "+
		"check its %s in part", where, maxCommitMessageLines, check)
}

// attributionRefusedLines returns the sorted, deduplicated 1-based physical line numbers of
// tool-attribution violations across prose, footer markers, and unfolded final-paragraph trailers.
func attributionRefusedLines(message string) []int {
	lines := strings.Split(message, "\n")
	limit := min(len(lines), maxCommitMessageLines)
	refused := attributionLineMask(lines[:limit])
	paragraphs := commitParagraphs(message)
	if len(paragraphs) > 0 {
		final := paragraphs[len(paragraphs)-1]
		if start := finalParagraphStart(lines[:limit], len(final)); start >= 0 {
			markRefusedTrailers(unfoldTrailerParagraph(final, start+1), refused)
		}
	}
	var out []int
	for i := 0; i < len(refused) && i < maxCommitMessageLines; i++ {
		if refused[i] {
			out = append(out, i+1)
		}
	}
	return out
}

// attributionLineMask marks footer markers on original lines and each producer claim on the
// physical line where it starts.
func attributionLineMask(lines []string) []bool {
	masked := make([]string, len(lines))
	// Whitespace-only lines also end paragraphs for the shared code span reader.
	for i := 0; i < len(lines) && i < maxCommitMessageLines; i++ {
		if strings.TrimSpace(lines[i]) != "" {
			masked[i] = lines[i]
		}
	}
	refused := producerLines(strings.Split(referenceProse(masked), "\n"))
	for i := 0; i < len(lines) && i < maxCommitMessageLines; i++ {
		trimmed := strings.TrimSpace(strings.TrimRight(lines[i], "\r"))
		if strings.HasPrefix(trimmed, "🤖") || generatedFooterRegex.MatchString(trimmed) {
			refused[i] = true
		}
	}
	return refused
}

// markRefusedTrailers marks the 0-based start line of each unfolded trailer naming a tool or bot.
func markRefusedTrailers(trailers []unfoldedTrailer, refused []bool) {
	for i := 0; i < len(trailers) && i < maxCommitMessageLines; i++ {
		if idx := trailers[i].line - 1; idx >= 0 && idx < len(refused) && isToolTrailer(strings.TrimSpace(trailers[i].text)) {
			refused[idx] = true
		}
	}
}

// producerLines joins soft wraps after masking. Blank lines and masked fences
// separate paragraphs. A Conventional Commit description starts a sentence.
func producerLines(prose []string) []bool {
	credits := make([]bool, len(prose))
	start := 0
	for i := 0; i < len(prose) && i < maxCommitMessageLines; i++ {
		prose[i] = strings.TrimSpace(prose[i])
		if prose[i] == "" {
			start = i + 1
			continue
		}
		if i+1 < len(prose) && strings.TrimSpace(prose[i+1]) != "" {
			continue
		}
		if subject := commitSubjectRegex.FindStringSubmatch(prose[start]); subject != nil {
			prose[start] = subject[1]
		}
		markProducerLines(strings.Join(prose[start:i+1], "\n"), credits[start:i+1])
	}
	return credits
}

// markProducerLines keeps soft newlines as whitespace for the matcher and
// counts each newline only once when mapping byte offsets back to lines.
// Both public checks reject text above maxReferenceTextBytes.
func markProducerLines(paragraph string, credits []bool) {
	matches := producerRegex.FindAllStringSubmatchIndex(paragraph, maxReferenceTextBytes)
	line, offset := 0, 0
	for i := 0; i < len(matches) && i < maxReferenceTextBytes; i++ {
		match := matches[i]
		start := max(match[0], match[2])
		line += strings.Count(paragraph[offset:start], "\n")
		credits[line] = true
		offset = start
	}
}

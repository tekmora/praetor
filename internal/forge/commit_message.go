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
// of message, or -1, -1 when it has none. Width exemptions apply only to a final
// paragraph after the subject consisting entirely of trailers and continuations.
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
	// Even when a sentence is left to review, a malformed subject must not
	// leak a client name through the independent subject diagnostic.
	if redact || trailerToolRegex.MatchString(subject) || strings.Contains(subject, "🤖") {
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

// Display names can be ordinary words. Only trailer values use them.
const (
	attributionTool  = `(?:claude(?:\s+code)?|anthropic|openai|chatgpt|gpt|codex|gemini|(?:github\s+)?copilot|cursor|opencode|antigravity|agy|windsurf|aider|cline)`
	modelDisplayName = `(?:opus|sonnet|haiku|fable|grok|llama|qwen|kiro|deepseek|carbon|junie|goose|devin|kimi|ai)(?:[0-9]+)?`
	attributionLabel = `(?:credits?|attribution|(?:ai\s+)?disclosure|provenance|origin|source|agent|tool|model|author|ai|reviewer)`
	// Keep Markdown prefixes anchored to a physical line. A client inside a
	// link destination alone does not turn a generator name into a credit.
	attributionMarkup = `(?:[\s*_\[]|<sub>|🤖\x{fe0f}?)*`
	linePrefix        = `(?i)^(?:>\s*|<!--\s*|(?:[-*+]|[0-9]{1,9}[.)]|#{1,6}|\[[ x]\])\s+|(?:\*\*)?note(?:\*\*)?:(?:\*\*)?\s*)*` + attributionMarkup
)

var (
	trailerToolRegex = regexp.MustCompile(`(?i)\b_*(?:` + attributionTool + `|` + modelDisplayName + `)_*\b`)
	// Only co-author keys accept a missing colon. Lane-Exemption holds a ledger ID.
	attributionKeyRegex = regexp.MustCompile(linePrefix + `(?:(co-?authored-by)[*_]*(?:\s*:|\s)|` +
		`(?:lane|assisted-by|generated-by|co-developed-by|produced-by|co-?authored|` + attributionLabel + `)[*_]*\s*:)`)
	laneLabelRegex = regexp.MustCompile(linePrefix + `lane[*_]*\s*:[*_]*\s*lane-\w+(?:-\w+)*(?:,\s*judged\.?)?$`)
	footerRegex    = regexp.MustCompile(linePrefix + `(?:generated\s+with|co-?authored\s+(?:by|with))[*_]*\s+` + attributionMarkup + attributionTool + `_*\b`)

	// A bare word after "lane" could describe routing or selection. Require
	// an explicit lane- or round marker, or a single-letter, numeric or delimited ID.
	laneCreditRegex = regexp.MustCompile(`(?i)\blane(?:-[\w.-]+|\s+round:?\s+[\w.-]+|\s+(?:[a-z]|\w*[0-9_.-][\w.-]*))\s*\(\s*` +
		attributionTool + `(?:-[\w.]+)*\s*\)`)
)

// isToolTrailer checks the unfolded value. Bot identities also fail the co-author rule.
func isToolTrailer(line string) bool {
	key := attributionKeyRegex.FindStringSubmatch(line)
	if key == nil || laneLabelRegex.MatchString(line) {
		return false
	}
	value := line[len(key[0]):]
	if trailerToolRegex.MatchString(value) {
		return true
	}
	return key[1] != "" && strings.Contains(strings.ToLower(value), "[bot]")
}

// maxAttributionLocations bounds diagnostics per commit message or PR body.
const maxAttributionLocations = 20

const (
	commitMessage   = "commit message"
	pullRequestBody = "pull request body"
)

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

// attributionErrors keeps every location for subject redaction and counts, but
// formats only the first maxAttributionLocations refusals and a total on overflow.
func attributionErrors(text, where string) ([]string, []int) {
	if over := textLinesOverBound(text, where, "attribution"); over != "" {
		return []string{over}, nil
	}
	lines := attributionRefusedLines(text)
	errs := make([]string, min(len(lines), maxAttributionLocations))
	for i := 0; i < len(errs) && i < maxAttributionLocations; i++ {
		errs[i] = attributionDiagnostic(where, lines[i])
	}
	if len(lines) > maxAttributionLocations {
		errs = append(errs, fmt.Sprintf("no tool attribution (fleet rule): %s has %d offending lines in total", where, len(lines)))
	}
	return errs, lines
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

// attributionRefusedLines reports each visible credit once, in physical line order.
// Commit messages and PR bodies use the same check in every paragraph.
func attributionRefusedLines(message string) []int {
	lines := strings.Split(message, "\n")
	prose := attributionProse(lines[:min(len(lines), maxCommitMessageLines)])
	if first := firstNonEmptyLineNumber(message); first > 0 {
		if subject := commitSubjectRegex.FindStringSubmatch(prose[first-1]); subject != nil {
			prose[first-1] = subject[1]
		}
	}
	refused := make([]bool, len(prose))
	markRefusedTrailers(prose, refused)
	var out []int
	for i := 0; i < len(prose) && i < maxCommitMessageLines; i++ {
		line := strings.TrimSpace(prose[i])
		if refused[i] || footerRegex.MatchString(line) || laneCreditRegex.MatchString(line) {
			out = append(out, i+1)
		}
	}
	return out
}

// attributionProse masks examples with the shared Markdown reader. Keep
// placeholders so inline code cannot expose a false start of line.
func attributionProse(lines []string) []string {
	for i := 0; i < len(lines) && i < maxCommitMessageLines; i++ {
		if strings.TrimSpace(lines[i]) == "" {
			lines[i] = ""
		}
	}
	prose := strings.Split(referenceProse(lines), "\n")
	for i := 0; i < len(prose) && i < maxCommitMessageLines; i++ {
		if prose[i] != "" && prose[i] != strings.TrimSuffix(lines[i], "\r") {
			prose[i] = preserveCodePosition(lines[i], prose[i])
		}
		prose[i] = strings.ReplaceAll(prose[i], "\u00a0", " ")
	}
	return prose
}

// preserveCodePosition replaces masked bytes without exposing code or moving newlines.
func preserveCodePosition(original, masked string) string {
	out := []byte(masked)
	for i := 0; i < len(out) && i < maxReferenceTextBytes; i++ {
		if out[i] != original[i] {
			out[i] = '~'
		}
	}
	return string(out)
}

// markRefusedTrailers joins only indented continuations of a visible key.
// Blank lines and masked fences terminate the value.
func markRefusedTrailers(prose []string, refused []bool) {
	for i := 0; i < len(prose) && i < maxCommitMessageLines; i++ {
		line := strings.TrimSpace(prose[i])
		if !attributionKeyRegex.MatchString(line) {
			continue
		}
		var trailer strings.Builder
		trailer.WriteString(line)
		first := i
		for i+1 < len(prose) && i+1 < maxCommitMessageLines && isTrailerContinuation(prose[i+1]) {
			i++
			trailer.WriteByte(' ')
			trailer.WriteString(strings.TrimSpace(prose[i]))
		}
		refused[first] = isToolTrailer(trailer.String())
	}
}

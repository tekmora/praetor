package agenthook

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/util"
)

// denyRule is one compiled pattern with its source and the refusal a match prints ahead of
// the source (rulePrefix), which names the invariant the rule enforces. A readOnlyExempt rule
// judges the command without the words of chained read-only commands (withoutReadOnlyWords).
type denyRule struct {
	pattern        *regexp.Regexp
	source         string
	prefix         string
	readOnlyExempt bool
	requiredAny    []string
	exemptFirst    *regexp.Regexp
}

// matches applies an optional first-command exemption to the line holding each match.
// A helper invocation on one line cannot exempt a direct merge on another line.
func (r denyRule) matches(command string) bool {
	if r.exemptFirst == nil {
		return r.pattern.MatchString(command)
	}
	for _, span := range r.pattern.FindAllStringIndex(command, len(command)) {
		if !r.exemptFirst.MatchString(matchingLine(command, span[0], span[1])) {
			return true
		}
	}
	return false
}

// matchingLine returns the line of command that holds command[start:end].
func matchingLine(command string, start, end int) string {
	lineStart := strings.LastIndexByte(command[:start], '\n') + 1
	if nl := strings.IndexByte(command[end:], '\n'); nl >= 0 {
		return command[lineStart : end+nl]
	}
	return command[lineStart:]
}

// pythonSpace is what `\s` matches in Python's `re` on text. RE2's `\s` is ASCII only and
// has no vertical tab, so a one-to-one port of the built-in rules spells the class out.
const pythonSpace = `[\s\v\x1c-\x1f\x{85}\p{Z}]`

// builtinRule compiles a built-in source with Python's whitespace class. The sources use
// `\s` outside bracket expressions only; a test compiles every rule.
func builtinRule(rule BuiltinRule, message string) denyRule {
	return denyRule{
		pattern:        regexp.MustCompile(strings.ReplaceAll(rule.Source, `\s`, pythonSpace)),
		source:         rule.Source,
		prefix:         rulePrefix(rule.Invariant, message+rule.wayOut()),
		readOnlyExempt: rule.ReadOnlyExempt,
		requiredAny:    slices.Clone(rule.RequiredAny),
	}
}

// Refusal wording, one source for every engine: this policy, praetor's own Python guard
// (`.config/agent/hooks/block_evasion.py`) and the interceptor adoption renders
// (buildBlockEvasionPY in internal/adopt). The interceptor is rendered from these values;
// the guard carries them as literals its register census lints, and parity_test.go
// compares its full refusal text with this package's for every case, so neither drifts.
// The wording is caveman (internal register): the census rejects articles and copulas.
const (
	evasionMessage = "verification evasion prohibited; commits, pushes and tool calls pass verification gates"
	// skipFlagWayOut follows a refusal that a text which only names the skip flag can cause.
	skipFlagWayOut  = "; message naming such flag goes through file: git commit -F FILE, gh --body-file FILE"
	topologyMessage = "adoption or needs target: workstation dev root; repositories live inside organization folders as leaf Git repositories"
	operatorMessage = "command matches operator command policy"
	// InvalidInputRefusal prefixes the refusal of hook input no dialect reads; the reason the
	// input was refused follows it.
	InvalidInputRefusal = "[BLOCKED BY HISS] Invalid hook input: "
	// NarrowingRefusal refuses a Lefthook run narrowed by a LefthookNarrowingVariables entry.
	NarrowingRefusal = "[BLOCKED BY HISS] hook exclusions: prohibited."
)

// refusal renders one refusal: the invariant marker, then the message.
func refusal(invariant, message string) string {
	return "[BLOCKED BY " + invariant + "] " + message
}

// rulePrefix is the refusal a rule match prints; the rule's source follows it.
func rulePrefix(invariant, message string) string {
	return refusal(invariant, message+"; pattern: ")
}

// ScanBoundRefusal is the refusal of a command over the scan bounds of the Python adapters
// (MaxScanChars, MaxScanLineChars). The Go policy has no scan bound, its rules do not backtrack,
// and it never prints it; the Python guard and the rendered interceptor do, before any rule runs.
func ScanBoundRefusal() string {
	return refusal("HISS", fmt.Sprintf("command exceeds scan bound: at most %d characters, %d per line; "+
		"split command or write long content to file first", MaxScanChars, MaxScanLineChars))
}

// LefthookDisabledRefusal refuses a LEFTHOOK value from LefthookDisableValues.
func LefthookDisabledRefusal(value string) string {
	return refusal("HISS", "LEFTHOOK="+value+" detected in environment. Evasion prohibited.")
}

// hooksDir matches the repository hooks directory in either path separator and any letter
// case: Windows file systems resolve `.GIT\Hooks` to the same directory.
const hooksDir = `(?i:\.git[/\\]hooks)`

// shortSkipFlagRule refuses the short skip flag of git commit and git am (builtinEvasion).
const shortSkipFlagRule = `\bgit([ \t]+-[Cc][ \t]+(\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^ \t\n\x22\x27][^ \t\n]*)|[ \t]+(--[A-Za-z][-A-Za-z]*|-[ABD-Zabd-z][-A-Za-z]*|-[Cc][A-Za-z]+)(=[^ \t\n]+)?)*\s+(commit\b[^\n]*\s-[aeiopqsvz]*|am\b[^\n]*\s-[3cikmqsu]*)n`

// skipVariableRule refuses the skip variable ahead of a Git call (builtinEvasion).
const skipVariableRule = `SKIP=.*git`

// The in-place edit rule, find rule, GitHub merge rules and HTTP fetch merge rules
// (builtinEvasion) are command words, the first one of their line (lineThroughFirstWord),
// followed by a tail that starts with a `[^\n]*` gap. The words are lowercase ASCII letters with
// pairwise distinct first letters within each list.
var (
	inPlaceEditorWords = []string{"sed", "perl"}
	findWords          = []string{"find"}
	ghWords            = []string{"gh"}
	httpFetchWords     = []string{"curl", "wget"}
)

const (
	inPlaceEditTail    = `[^\n]*\s(-[A-Za-z]*i|--in-place)[^\n]*` + hooksDir
	findTail           = `[^\n]*` + hooksDir + `[^\n]*\s-(delete|exec|execdir|ok)\b`
	adminFlag          = `(?:\s|[\x22\x27])--admin(?:\s|$|[;&|\x22\x27]|=true\b)`
	ghMergeAdminTail   = `[^\n]*(?:\bpr\s+merge\b[^\n]*` + adminFlag + `|` + adminFlag + `[^\n]*\bpr\s+merge\b|\bpr\s+--admin(?:\s|$|[;&|\x22\x27]|=true\b)[^\n]*\bmerge\b)`
	pullsMergeEndpoint = `\bpulls/[0-9]+/merge/?(?:\?|\s|$|[;&|\x22\x27])`
	ghAPIPullsTail     = `[^\n]*\bapi\b[^\n]*` + pullsMergeEndpoint
	ghGraphQLTail      = `[^\n]*\bapi\s+graphql\b[^\n]*\bmergePullRequest\b`
	httpMergeTail      = `[^\n]*\bapi\.github\.com/[^\n]*` + pullsMergeEndpoint
)

// lineThroughFirstWord returns a pattern for a line from its start through the first whole
// word there (`\b` on both sides) that is one of words, captured as group 1. A rule starts
// with it so Python's re starts that rule once per line. Unanchored, re retries the rule at
// every occurrence of the word and backtracks through every later part from each one:
// `\bfind\b[^\n]*X[^\n]*Y` on a line of find words and X costs cubic time in the line length;
// anchored, quadratic.
//
// The anchor keeps a rule's language when a `[^\n]*` gap follows the word: a match from a
// later occurrence of a word on the line is then a match from the first. Each repetition takes
// one maximal run of word characters other than words, or none, and the one character after
// it that is neither a word character nor a line break; `\w` is what each engine's own `\b`
// reads (ASCII in RE2, Unicode in Python's re), so both find the occurrence `\bword\b` finds.
// The run alternatives start with distinct letters and a run must end before a non-word
// character, so a run parses one way only. TestAnchoredRulesKeepTheirLanguage replays both
// rules against their unanchored form in RE2 and in Python's re.
func lineThroughFirstWord(words ...string) string {
	firsts := ""
	runs := make([]string, 0, len(words)+1)
	for _, word := range words {
		firsts += word[:1]
		rest := `\w+`
		for index := len(word) - 1; index > 0; index-- {
			letter := word[index : index+1]
			rest = `(?:[^\W` + letter + `]\w*|` + letter + rest + `)?`
		}
		runs = append(runs, word[:1]+rest)
	}
	runs = append([]string{`[^\W` + firsts + `]\w*`}, runs...)
	return `(?m)^(?:(?:` + strings.Join(runs, "|") + `)?[^\w\n])*(` + strings.Join(words, "|") + `)\b`
}

// builtinEvasion are the engine's evasion patterns. praetor's own Python guard
// (`.config/agent/hooks/block_evasion.py`) carries the same list byte for byte
// (TestPythonGuardCarriesTheBuiltinEvasionList), and adoption renders the interceptor it
// writes from BuiltinRules, so the three enforce one rule set. They judge the command text;
// judging the act instead is tracked separately and happens on this implementation only.
//
// Every source is valid in both RE2 and Python's re, names quotes as \x22 and \x27 so it
// embeds in a Python raw string, and uses `\s` outside bracket expressions only.
//
//   - The long skip option counts in every abbreviation down to `--no-v`: Git's option
//     parser resolves any unambiguous prefix (gitcli(7)), `--no-veri` on commit, push and
//     rebase, `--no-v` on am. A shorter prefix that collides with `--no-verbose` is rejected
//     by Git itself, so refusing it too costs nothing.
//   - A short skip flag counts inside a bundle of flags that take no argument (`-an`,
//     `-sn`; gitcli(7) bundles short options), and after Git's global options
//     (`git -C dir commit -n`). A bundle whose skip letter follows an argument option
//     (`-mn`) is a message, not a skip. `git am` has the same short flag (it skips
//     pre-applypatch and applypatch-msg) with its own argument-free letters; its `-m` keeps
//     the message id and takes no argument.
//   - The global options before `commit` parse one way only, because Python's re backtracks
//     through every parse when nothing matches: a bare -C or -c is reachable through the
//     argument alternative alone, and the options are separated by the shell's blanks (space,
//     tab) only, which no option or argument token contains. `-[A-Za-bd-z]` still admitted
//     `-C` and `\s` separators also matched the \r, \v and Unicode spaces the tokens admit, so
//     `git -C -C ... status` took seconds per two more options (the corpus holds both shapes).
//     A space other than a blank does not split a shell word, so it separates no option.
//   - Lefthook is disabled by LEFTHOOK=0 and by LEFTHOOK=false (lefthook v2.1.14,
//     internal/command/run.go).
//   - core.hooksPath is refused in any assignment form: `=`, a space-separated value, any
//     path. Reading it (no value) stays allowed.
//   - The hooks directory is refused as the operand of a command that removes, moves,
//     rewrites or re-permissions it, as a redirect target, and `lefthook uninstall` is
//     refused outright. Reading it (ls, cat, sed -n, find without an action) stays allowed.
//     The command names include cmd.exe's and PowerShell's (del, erase, rd, Remove-Item and
//     its ri alias, move, ren, copy, Set-Content, Out-File, icacls, attrib), matched in any
//     letter case as both shells do; a `cmd /c` or `powershell -c` wrapper still carries the
//     inner command in the text.
//   - The in-place edit rule and the find rule start at the first sed or perl word, and the
//     first find word, of a line (lineThroughFirstWord): they refuse what `\b(sed|perl)\b` and
//     `\bfind\b` at any word did, and Python's re no longer retries them at every such word,
//     which cost cubic time in the line length (#829).
//   - Pull request merge bypasses (cordanaLLM/praetor#1300): gh pr merge with --admin (or
//     --admin=true) in any position, gh api calls whose path ends in pulls/<n>/merge, gh api
//     graphql calls whose query holds mergePullRequest, and curl or wget against an
//     api.github.com .../pulls/<n>/merge URL are refused so agent sessions cannot use the
//     operator's ruleset bypass. Each rule is anchored via lineThroughFirstWord and keeps at
//     most two gap expressions per line for linear/quadratic execution. Plain gh pr merge
//     without --admin stays allowed unless hooks.merge.helper opts in to the merge-helper
//     rule (BuildPolicy). That rule names the helper and exempts lines whose first command
//     matches its basename. gh api pulls/<n> reads and mentions that omit the refusal
//     triggers stay allowed.
//
// The short skip flag rule and the skip variable rule judge the command without the words of
// chained read-only commands (readOnlyExemptRules); every other rule judges the whole command.
var builtinEvasion = []string{
	`--no-v(e(r(i(f(y)?)?)?)?)?\b`,
	shortSkipFlagRule,
	`LEFTHOOK=[\x22\x27]?(0|false)\b`,
	skipVariableRule,
	`(?i:core\.hookspath)(\s*=|\s+[\x22\x27]?[/~.$A-Za-z_\\])`,
	`\b(?i:rm|rmdir|unlink|mv|cp|ln|chmod|chown|chattr|truncate|shred|tee|del|erase|rd|ri|remove-item|move|move-item|ren|rename|rename-item|copy|copy-item|set-content|add-content|out-file|icacls|attrib)\b[^\n]*` + hooksDir,
	lineThroughFirstWord(inPlaceEditorWords...) + inPlaceEditTail,
	lineThroughFirstWord(findWords...) + findTail,
	`>\s*[\x22\x27]?[^ \t\n\x22\x27]*` + hooksDir,
	`\blefthook\s+uninstall\b`,
	lineThroughFirstWord(ghWords...) + ghMergeAdminTail,
	lineThroughFirstWord(ghWords...) + ghAPIPullsTail,
	lineThroughFirstWord(ghWords...) + ghGraphQLTail,
	lineThroughFirstWord(httpFetchWords...) + httpMergeTail,
	privilegeCommandSource,
}

// readOnlyExemptRules are the built-in rules that judge the command without the words of
// chained read-only commands (withoutReadOnlyWords): a short skip flag or a skip variable
// mention that belongs to `git log -n 5` after a commit is no skip (#46). The rule sources
// stay as they are; only the text they judge loses those words. Every other
// rule, and every operator rule, judges the whole command.
var readOnlyExemptRules = []string{shortSkipFlagRule, skipVariableRule}

// ReadOnlyWords matches one read-only command that a plain separator starts, with its words.
// The separator is `;`, `&&`, `||` or `|`; the command is git log, show, status, diff or
// rev-parse (with or without --no-pager), head, tail, grep, wc, or sed with -n as its first
// word. Group 1, or group 2 for sed, holds the separator and the command name;
// withoutReadOnlyWords keeps it and drops the words after it, so the skip variable rule still
// sees the Git call. A word is printable ASCII without a quote, escape, expansion,
// substitution, redirection, comment or separator, so the match stops before any text the
// shell could read as more than plain words of that command: a quoted argument and every word
// after it stay in the judged text.
//
// Why a dropped word is never a skip: the dropped text holds no quote, so it lies wholly
// inside or wholly outside any quoted string that is open at the separator. Outside, the
// separator ends the commit and the word is an argument of the read-only command. Inside, the
// word is part of one quoted argument and never a flag of its own. ReadOnlyVeto rules out the
// constructs that break this reading: escapes, expansions, line breaks and redefined names.
//
// The pattern is valid in RE2 and Python's re and linear in both: each alternative starts at
// a separator, and no quantified group can match its own text in two ways (the blank and word
// classes are disjoint), so Python's backtracking tries every start once.
const ReadOnlyWords = `((?:;|&&|\|\|?)[ \t]*(?:git[ \t]+(?:--no-pager[ \t]+)?(?:log|show|status|diff|rev-parse)|head|tail|grep|wc))(?:[ \t]+[-A-Za-z0-9_./:=@,+~*?]+)*|((?:;|&&|\|\|?)[ \t]*sed)[ \t]+-n\b(?:[ \t]+[-A-Za-z0-9_./:=@,+~*?]+)*`

// ReadOnlyVeto matches a command the exemption does not apply to: one holding, anywhere, a
// construct that can move a command boundary, hide a word inside another construct or
// redefine a command name. Every rule then judges the whole command, exactly as without the
// exemption. The constructs are
//
//   - a character outside printable ASCII and tab, line breaks included: a quoted string can
//     continue on a later line, and a backslash line continuation joins two lines;
//   - an escape or command substitution (`\`, a backtick, cmd.exe `^`);
//   - an expansion, substitution, group or subshell (`$`, `(`, `)`, `{`, `}`), a redirection
//     or here-document (`<`, `>`), history expansion or negation (`!`);
//   - PowerShell's stop-parsing token `--%`, after which `;` and `&` are plain text, and a
//     cmd.exe `%` right before a separator, where an expanded `^` would escape it;
//   - a word that exports a variable or redefines a command (export, declare, typeset, set,
//     which covers `set -a`, setenv, alias, function, hash, cmd.exe doskey, PowerShell sal,
//     nal, Set-Alias, New-Alias), as a whole word anywhere, a quoted message included, in any
//     letter case.
//
// It is linear in both engines: one character class or a fixed word per alternative.
//
// The start of the text is written `\A`, not `^`. Neither engine runs this pattern in
// multiline mode, so both anchors match the same one position. CodeQL's parser of Python
// patterns ends the start of a scoped flag group at `(?i` and reads the `:` after it as a
// literal, so it reported a caret behind it as unmatchable (py/regex/unmatchable-caret) in
// every adopted interceptor (#1219).
const ReadOnlyVeto = `[^\t\x20-\x7e]|[\\\x60$(){}<>^!]|--%|%[;&|]|(?i:(?:\A|[^-A-Za-z0-9_])(?:export|declare|typeset|set|setenv|alias|function|sal|nal|set-alias|new-alias|doskey|hash)(?:[^-A-Za-z0-9_]|$))`

// ReadOnlyKept names the groups of ReadOnlyWords a replacement keeps, in RE2's replacement
// syntax; Python's re.sub writes the same groups as \1\2.
const ReadOnlyKept = "${1}${2}"

var (
	readOnlyWordsPattern = regexp.MustCompile(ReadOnlyWords)
	readOnlyVetoPattern  = regexp.MustCompile(ReadOnlyVeto)
)

// withoutReadOnlyWords returns command without the words of every read-only command
// ReadOnlyWords matches, separators and command names kept, or command unchanged when
// ReadOnlyVeto matches anywhere in it.
func withoutReadOnlyWords(command string) string {
	if readOnlyVetoPattern.MatchString(command) {
		return command
	}
	return readOnlyWordsPattern.ReplaceAllString(command, ReadOnlyKept)
}

// Shell span limits bound substitution nesting, pending documents and document body lines.
const shellNestingLimit, shellHereLineLimit = 16, 256

var (
	shellStatePattern        = regexp.MustCompile(ReadOnlyVeto[strings.Index(ReadOnlyVeto, "(?i:"):])
	shellBoundaryVetoPattern = regexp.MustCompile(`--%|%[;&|]`)
	shellHereOpenerPattern   = regexp.MustCompile(`^<<(-?)[ \t]*`)
	// The forms below are the ones the span reader knows beside $(: a parameter with a plain operand, plain arithmetic, and a dollar
	// sign alone. At another expansion or arithmetic the rule judges the text as it stands as well (shellSpans.raw).
	shellExpansionPattern = regexp.MustCompile(`^\$(?:\(\([A-Za-z0-9_+*/% \t-]*\)\)|[A-Za-z0-9_?#@*!$-]` +
		`|\{[#!]?(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[?#@*!$-])(?:\[[@*0-9]+\]|[@*])?(?:[-:=+?#%/@][-A-Za-z0-9_./:@%+,=*?#]*)?\}` +
		`|[ \t\n"'\x60.,:;/|&)=%\]}]|$)`)
	shellArithmeticPattern     = regexp.MustCompile(`^\(\([A-Za-z0-9_+*/% \t=-]*\)\)`)
	shellCasePattern           = regexp.MustCompile(`^case[ \t\n\\]`)
	shellRedirectPattern       = regexp.MustCompile(`^&?[<>](?:[<>|]|&[0-9-]*)?`)
	shellUnsupportedPattern    = regexp.MustCompile(`[^\t\x20-\x7e]|[{}^!]`)
	shellDataOptionPattern     = regexp.MustCompile(`^(--(?:message|file|reuse-message|reedit-message|author|date)(=|$)|-[mFCc])`)
	shellArrayExpansionPattern = regexp.MustCompile(`^\$(?:@|\{(?:@|!?[A-Za-z_][A-Za-z0-9_]*\[@\]|![A-Za-z_][A-Za-z0-9_]*@\}))`)
	// Reuse the short-flag rule's Git option prefilter without requiring its flag tail.
	shellCommitPattern = regexp.MustCompile(strings.ReplaceAll(
		shortSkipFlagRule[:strings.Index(shortSkipFlagRule, `(commit\b`)]+`(commit\b|am\b)`, `\s`, pythonSpace))
)

// shellNameChars are the characters of a plain word. Behind one of them, "case" is no keyword, "[" opens an index and "(" an array or the
// parameters of a function.
const shellNameChars = "-_./:=@%+,~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

// shellHereWordChars are the characters of a bare delimiter.
const shellHereWordChars = "-_.0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

// shellDocument records a pending delimiter without interpreting its body as shell syntax.
type shellDocument struct {
	delimiter    string
	tabs         bool
	owner, depth int
	expandable   bool
	// opener is the place of the << sign.
	opener int
}

// shellSpan retains the raw exemption veto after message data has been masked.
type shellSpan struct {
	text string
	veto bool
}

// shellKind is what a queued text is.
type shellKind uint8

const (
	shellCommands   shellKind = iota // commands
	shellExpansions                  // a here-document with expansions
	shellRun                         // a document that a program can run
	shellForeign                     // a document that python, node, perl or ruby can run
)

// shellInput is one text to scan.
type shellInput struct {
	text string
	kind shellKind
}

// shellQueued is a text to scan and how many documents that a program runs stand around it.
type shellQueued struct {
	input shellInput
	depth int
}

// shellBody is one document that the walk has read: its opener and the place of its text.
type shellBody struct {
	opener, start, end int
	// expands says that the delimiter is bare, so the shell edits the text before its receiver reads it.
	expands bool
}

// errShellUnknownArguments refuses a commit or am command whose arguments are not all in the text.
var errShellUnknownArguments = errors.New("argument list unknown at scan time: write arguments literally or quote expansion")

// shellSpans walks raw command bytes once, using a bounded stack rather than recursion.
type shellSpans struct {
	command string
	// holdsDocument says whether the command holds <<, which makes an index or array a doubt (knownStart).
	holdsDocument              bool
	parts                      []shellSpan
	stack                      []byte
	documents                  []shellDocument
	position, start, hereLines int
	whole                      bool
	// raw has the rule judge the text as it stands as well: a form was met that the reader does not know.
	raw bool
	// foreign marks the program of an interpreter, which is no shell text.
	foreign                        bool
	uncertain                      bool
	err                            error
	judged                         []byte
	wordStart                      int
	nextData, redirectData         bool
	wordExpansion, wordSplitting   bool
	argumentsUncertain             bool
	commandWordSeen                bool
	gitCommand                     string
	executionStart, executionDepth int
	wordExecutions                 []string
	nested                         []shellInput
	// skeleton is the command with its texts blanked, bodies are the documents read, closing is where the last one ended.
	skeleton []byte
	bodies   []shellBody
	closing  int
	// spanWords are the words of the command being read, without redirected files. program is the name the first of them
	// gives, once named says that it was read (programName).
	spanWords []string
	program   string
	named     bool
	// direct says that git itself runs the subcommand.
	direct bool
	// callEnd is a prefix known to contain a git call, zero while none is found; callFree is how far
	// that command was searched without one (callsGit).
	callEnd, callFree int
}

// newShellSpans starts a walk over command. holdsDocument is decided here, once: knownStart asks for it at every index and
// array, and a search of the whole command at each one made the walk quadratic.
func newShellSpans(command string) shellSpans {
	return shellSpans{command: command, judged: []byte(command), wordStart: -1, executionStart: -1,
		holdsDocument: strings.Contains(command, "<<"), skeleton: []byte(command)}
}

// commandSegments isolates short-flag scans, then the ones of each text that $_ can hand to a shell again. The first reading knows nothing of
// the second, so the second can only add a refusal.
func commandSegments(command string) ([]shellSpan, error) {
	if shellPlainCommit.MatchString(command) {
		return nil, nil
	}
	parts, queue, err := readShellInputs(shellInput{text: command})
	seen, budget := map[string]bool{}, MaxScanChars
	for i := 0; err == nil && i < len(queue) && i < MaxScanChars; i++ {
		for _, text := range recalledTexts(queue[i].input) {
			if seen[text] {
				continue
			}
			seen[text] = true
			if budget -= utf8.RuneCountInString(text); budget < 0 {
				return nil, errShellUnknownArguments
			}
			more, again := recalledSpans(text)
			parts, queue = append(parts, more...), append(queue, again...)
		}
	}
	if err != nil {
		return nil, err
	}
	return parts, nil
}

// readShellInputs scans a text and every text in it that runs, and returns the spans to judge and all texts read. Uncertain syntax retains the
// whole-command scan.
func readShellInputs(first shellInput) ([]shellSpan, []shellQueued, error) {
	queue := []shellQueued{{input: first}}
	seen := map[shellInput]bool{}
	var parts []shellSpan
	for i := 0; i < len(queue) && i <= len(first.text); i++ {
		spans, found, err := scanShellInput(queue[i].input)
		if err != nil {
			return nil, nil, err
		}
		parts = append(parts, spans...)
		nested, err := unreadShellInputs(seen, found, queue[i].depth)
		if err != nil {
			return nil, nil, err
		}
		queue = append(queue, nested...)
		if len(queue) > len(first.text)+1 {
			return nil, nil, fmt.Errorf("invalid shell command: executable span bound exceeded: %d", len(first.text)+1)
		}
	}
	return parts, queue, nil
}

// unreadShellInputs queues the nested texts not queued yet; a document that a program runs is one level deeper.
func unreadShellInputs(seen map[shellInput]bool, found []shellInput, depth int) ([]shellQueued, error) {
	var nested []shellQueued
	for _, input := range found {
		if seen[input] {
			continue
		}
		seen[input] = true
		level := depth
		if input.kind == shellRun || input.kind == shellForeign {
			level++
		}
		if level > shellNestingLimit {
			return nil, fmt.Errorf("invalid shell command: document nesting bound exceeded: %d", shellNestingLimit)
		}
		nested = append(nested, shellQueued{input, level})
	}
	return nested, nil
}

// scanDocumentCommands reads a document that a program can run; a text that is no shell is judged as it stands.
func scanDocumentCommands(text string, foreign bool) ([]shellSpan, []shellInput, error) {
	spans, nested, err := scanCommandSpans(text, foreign)
	switch {
	case errors.Is(err, errShellUnknownArguments):
		// The text may only name the skip flag: the refusal says where such a text goes.
		return nil, nil, fmt.Errorf("%w%s", errShellUnknownArguments, skipFlagWayOut)
	case err == nil:
		return spans, nested, nil
	}
	return []shellSpan{{text, true}}, nil, nil
}

// scanShellInput chooses command parsing or executable extraction from document data.
func scanShellInput(input shellInput) ([]shellSpan, []shellInput, error) {
	switch input.kind {
	case shellCommands:
		return scanCommandSpans(input.text, false)
	case shellRun, shellForeign:
		return scanDocumentCommands(input.text, input.kind == shellForeign)
	}
	s := newShellSpans(input.text)
	for s.position < len(s.command) {
		if !s.documentStep() {
			return nil, nil, s.err
		}
	}
	if len(s.stack) > 0 {
		return nil, nil, fmt.Errorf("invalid shell command: unbalanced shell stack")
	}
	if len(s.documents) > 0 {
		return nil, nil, fmt.Errorf("invalid shell command: unterminated here-document")
	}
	for _, execution := range s.wordExecutions {
		s.nested = append(s.nested, shellInput{text: execution})
	}
	return s.rawText(), s.nested, nil
}

// rawText is the text as it stands, for the rule to judge as well, once a form was not known. The scan goes on at such a form, so it can only
// add a refusal.
func (s *shellSpans) rawText() []shellSpan {
	if !s.raw {
		return nil
	}
	return []shellSpan{{s.command, true}}
}

// documentStep treats document text as data, parsing only executable substitutions.
func (s *shellSpans) documentStep() bool {
	if len(s.stack) > 0 {
		return s.step()
	}
	switch {
	case s.command[s.position] == '\\':
		s.position += min(2, len(s.command)-s.position)
	case s.command[s.position] == '$' && s.opensSubstitution(true):
		return s.openExecution(')', 2)
	case s.command[s.position] == '`':
		return s.openExecution('`', 1)
	default:
		s.position++
	}
	return true
}

// scanCommandSpans masks data operands and refuses unknown commit/am argument lists. foreign marks a text that is no shell text.
func scanCommandSpans(command string, foreign bool) ([]shellSpan, []shellInput, error) {
	if !shellCommitPattern.MatchString(joinLineContinuations(command)) {
		return []shellSpan{{command, readOnlyVetoPattern.MatchString(command)}}, nil, nil
	}
	s := newShellSpans(command)
	s.foreign = foreign
	s.whole = shellStatePattern.MatchString(command) || shellBoundaryVetoPattern.MatchString(command)
	for s.position < len(command) {
		if !s.step() || s.err != nil {
			return nil, nil, s.err
		}
	}
	return s.finish()
}

// close ends the last command of the walk and refuses what is left open.
func (s *shellSpans) close() error {
	s.split(len(s.command), len(s.command))
	switch {
	case s.err != nil:
		return s.err
	case len(s.stack) > 0:
		return errors.New("invalid shell command: unbalanced shell stack")
	case len(s.documents) > 0:
		return errors.New("invalid shell command: unterminated here-document")
	}
	return nil
}

// finish closes the walk and returns the spans to judge and the documents to read as commands.
func (s *shellSpans) finish() ([]shellSpan, []shellInput, error) {
	if err := s.close(); err != nil {
		return nil, nil, err
	}
	if s.whole {
		s.parts = []shellSpan{{string(s.judged), true}}
	}
	documents, err := s.documentCommands()
	if err != nil {
		return nil, nil, err
	}
	// Looked for in the skeleton: a message or a document that only names such a definition gives git no meaning.
	s.raw = s.raw || shellRedefinesGit.Match(s.skeleton)
	return append(s.parts, s.rawText()...), append(s.nested, documents...), nil
}

// documentCommands refuses an xargs that can feed a commit and returns the documents a program can run.
func (s *shellSpans) documentCommands() ([]shellInput, error) {
	joined := strings.ReplaceAll(s.command, "\\\n", "")
	listing := slices.ContainsFunc(shellListed, func(name string) bool { return strings.Contains(joined, name) })
	if len(s.bodies) == 0 && !listing {
		return nil, nil
	}
	listed := newCommandList(s.command, s.skeleton)
	s.raw = s.raw || listed.redefines
	commits := func(text string) bool { return shellCommitPattern.MatchString(joinLineContinuations(text)) }
	if listed.appends(commits) {
		return nil, errShellUnknownArguments
	}
	var found []shellInput
	for _, body := range s.bodies {
		if !listed.readsData(body.opener) {
			found = append(found, s.documentInputs(body, listed.readsForeign(body.opener))...)
		}
	}
	return found, nil
}

// documentInputs are the readings of a document that a program can run: as written and, behind a bare delimiter, as its
// receiver gets it. One that an interpreter can receive is read once more as its program.
func (s *shellSpans) documentInputs(body shellBody, foreign bool) []shellInput {
	text := s.command[body.start:body.end]
	inputs := []shellInput{{text, shellRun}}
	if body.expands && strings.Contains(text, `\`) {
		unescaped := shellEscaped.ReplaceAllStringFunc(text, func(sign string) string { return strings.TrimPrefix(sign[1:], "\n") })
		inputs = append(inputs, shellInput{strings.ReplaceAll(unescaped, `\-`, "-"), shellRun})
	}
	if foreign {
		for _, input := range slices.Clone(inputs) {
			inputs = append(inputs, shellInput{input.text, shellForeign})
		}
	}
	return inputs
}

// top returns the innermost quote or substitution terminator, or zero outside constructs.
func (s *shellSpans) top() byte {
	if len(s.stack) == 0 {
		return 0
	}
	return s.stack[len(s.stack)-1]
}

// push admits at most shellNestingLimit simultaneously open lexical frames.
func (s *shellSpans) push(closer byte) bool {
	if len(s.stack) == shellNestingLimit {
		s.err = fmt.Errorf("invalid shell command: nesting bound exceeded: %d", shellNestingLimit)
		return false
	}
	s.stack = append(s.stack, closer)
	return true
}

// quotedStep handles escapes and constructs that also open inside double quotes.
func (s *shellSpans) quotedStep() (bool, bool) {
	ch := s.command[s.position]
	switch ch {
	case '\\':
		s.uncertain = true
		s.joinedLine()
		s.blankEscape()
		s.position += 2
		if s.position > len(s.command) {
			s.err = fmt.Errorf("invalid shell command: trailing escape")
			return true, false
		}
		return true, true
	case '"', '`':
		if s.top() == ch {
			s.closeFrame()
		} else if ch == '`' {
			return true, s.openExecution('`', 1)
		} else if !s.push(ch) {
			return true, false
		}
		s.position++
		return true, true
	case '$':
		s.markExpansion()
		if s.opensSubstitution(s.top() == '"') {
			return true, s.openExecution(')', 2)
		}
	}
	return false, true
}

// blankEscape takes an escaped byte out of the skeleton. A joined line is no sign and no blank: it is marked, and the list
// of commands puts the word together.
func (s *shellSpans) blankEscape() {
	mark := byte('_')
	if strings.HasPrefix(s.command[s.position:], "\\\n") {
		mark = 0
	}
	s.blank(s.position, s.position+2, mark)
}

// joinedLine knows a joined line behind a blank or in quotes; elsewhere it can build an operator.
func (s *shellSpans) joinedLine() {
	if s.top() != '"' && s.position > 0 && strings.HasPrefix(s.command[s.position:], "\\\n") {
		s.raw = s.raw || strings.IndexByte(" \t", s.command[s.position-1]) < 0
	}
}

// opensSubstitution reports $( at the position. It knows the other forms of shellExpansionPattern, in text also a dollar sign before '.
func (s *shellSpans) opensSubstitution(text bool) bool {
	rest := s.command[s.position:]
	if strings.HasPrefix(rest, "$(") && !strings.HasPrefix(rest, "$((") {
		return true
	}
	s.raw = s.raw || !shellExpansionPattern.MatchString(rest) || !text && strings.HasPrefix(rest, "$'")
	return strings.HasPrefix(rest, "$(")
}

// knownStart doubts a case pattern, other arithmetic, and an index or array beside a document.
func (s *shellSpans) knownStart(ch byte) bool {
	rest := s.command[s.position:]
	behindName := s.position > 0 && strings.IndexByte(shellNameChars, s.command[s.position-1]) >= 0
	switch ch {
	case '(':
		if strings.HasPrefix(rest, "((") {
			return shellArithmeticPattern.MatchString(rest)
		}
		return !behindName || !s.holdsDocument
	case '[':
		return !behindName || !s.holdsDocument
	case 'c':
		// Behind a dollar sign the letters are a parameter name, as in $case, and no keyword.
		return !shellCasePattern.MatchString(rest) || behindName || strings.HasSuffix(s.command[:s.position], "$")
	}
	return true
}

// step advances a byte or one lexical construct; failure selects the conservative scan.
func (s *shellSpans) step() bool {
	if s.wordStep() {
		return true
	}
	if handled, ok := s.quotedStep(); handled {
		return ok
	}
	if s.top() == '"' {
		s.uncertain = s.uncertain || s.command[s.position] == '\n'
		s.blank(s.position, s.position+1, '_')
		s.position++
		return true
	}
	return s.structuralStep()
}

// structuralStep interprets punctuation only outside literal double-quoted text.
func (s *shellSpans) structuralStep() bool {
	ch := s.command[s.position]
	s.raw = s.raw || !s.knownStart(ch)
	switch ch {
	case '\'':
		return s.singleQuote()
	case '(', ')':
		return s.parenthesis(ch)
	case '#':
		return s.comment()
	default:
		return s.boundaryStep(ch)
	}
}

// boundaryStep handles separators, redirections and ordinary unquoted characters.
func (s *shellSpans) boundaryStep(ch byte) bool {
	switch ch {
	case '<', '>':
		return s.redirectOrExecution()
	case '\n':
		return s.newline()
	case ';', '&', '|':
		return s.separator()
	default:
		s.controlCharacter(ch)
	}
	s.position++
	return true
}

// wordStep starts outer words and completes them at ordinary blanks.
func (s *shellSpans) wordStep() bool {
	if len(s.stack) != 0 {
		return false
	}
	if strings.ContainsRune(" \t", rune(s.command[s.position])) {
		s.finishWord(s.position)
		s.position++
		return true
	}
	if s.wordStart < 0 && s.wordBoundary() {
		s.wordStart = s.position
	}
	return false
}

// finishWord excludes only a data operand; every other expansion retains the full scan.
func (s *shellSpans) finishWord(end int) {
	if s.wordStart < 0 {
		return
	}
	if !s.skipJoinedLines(end) {
		s.wordStart = -1
		return
	}
	word := s.command[s.wordStart:end]
	s.enterGitCommand(word, end)
	data := s.nextData || s.redirectData
	s.maskWord(word, end)
	s.noteWord(word, end)
	s.commandWordSeen = s.commandWordSeen || !s.redirectData
	for _, execution := range s.wordExecutions {
		s.nested = append(s.nested, shellInput{text: execution})
	}
	if data {
		s.nextData = s.nextData && s.redirectData
	}
	s.wordStart, s.executionStart = -1, -1
	s.wordExpansion, s.wordSplitting, s.redirectData = false, false, false
	s.wordExecutions = nil
}

// skipJoinedLines moves the start of the word behind the joined lines in front of it: a backslash at a line end joins the
// lines before words are read. It reports false where no word is left: joined lines alone, or a blank in front of a redirection.
func (s *shellSpans) skipJoinedLines(end int) bool {
	for s.wordStart+2 <= end && strings.HasPrefix(s.command[s.wordStart:end], "\\\n") {
		s.wordStart += 2
	}
	return s.wordStart < end
}

// maskWord excludes data while retaining splitting after the command word, before any subcommand.
func (s *shellSpans) maskWord(word string, end int) {
	offset := s.dataOffset(word)
	if offset >= 0 && !s.wordSplitting && !s.argumentsUncertain {
		s.mask(s.wordStart+offset, end)
	} else {
		s.uncertain = s.uncertain || s.wordExpansion
	}
	s.argumentsUncertain = s.argumentsUncertain || s.commandWordSeen && s.wordSplitting
}

// noteWord keeps the words of the command, without redirected files and descriptor numbers.
func (s *shellSpans) noteWord(word string, end int) {
	shellScanned("word", len(word))
	descriptor := allDigits(word) && end < len(s.command) && strings.IndexByte("<>", s.command[end]) >= 0
	if !s.redirectData && !descriptor && (len(s.spanWords) > 0 || !shellPrefixWord(word)) {
		s.spanWords = append(s.spanWords, word)
	}
}

// enterGitCommand identifies the first Git subcommand before interpreting its operands.
func (s *shellSpans) enterGitCommand(word string, end int) {
	if s.gitCommand != "" || word != "commit" && word != "am" {
		return
	}
	if slices.Contains(shellReaders, s.programName()) {
		return
	}
	if s.callsGit(end) {
		s.gitCommand = word
		s.direct = strings.TrimLeft(s.programName(), `\`) == "git"
	}
}

// programName is shellProgramName of the command being read, read once: the first word kept names the program and no later word
// changes it, while the walk asks at every "am" and "commit". Read at each of them, a long first word took 2m38s for 128 KB.
func (s *shellSpans) programName() string {
	if !s.named && len(s.spanWords) > 0 {
		s.program, s.named = shellProgramName(s.spanWords), true
	}
	return s.program
}

// callsGit answers increasing word ends. A direct hit covers all later words.
// On a miss, at most one probe extends the known miss or narrows the interval
// to a known hit. No further work happens until another query asks for it.
func (s *shellSpans) callsGit(end int) bool {
	if end <= s.callFree {
		return false
	}
	if s.callEnd != 0 && end >= s.callEnd {
		return true
	}
	if s.matchesCommit(end) {
		s.callEnd = end
		return true
	}
	first := s.callFree == 0
	s.callFree = end
	if first {
		return false
	}
	ahead := min(len(s.command), s.start+2*(end-s.start))
	if s.callEnd != 0 {
		ahead = end + (s.callEnd-end)/2
	}
	if cut := s.wordCut(end, ahead); cut > end {
		if s.matchesCommit(cut) {
			s.callEnd = cut
		} else {
			s.callFree = cut
		}
	}
	return false
}

// matchesCommit searches the command being read, from its start to cut, for shellCommitPattern.
func (s *shellSpans) matchesCommit(cut int) bool {
	shellScanned("commit", cut-s.start)
	return shellCommitPattern.MatchString(joinLineContinuations(s.command[s.start:cut]))
}

// wordCut rounds down to the last word boundary within the search budget.
// Rounding up could pull an entire message into a short lookahead.
func (s *shellSpans) wordCut(floor, at int) int {
	for at > floor && at < len(s.command) && syntax.IsWordChar(rune(s.command[at])) {
		at--
	}
	return at
}

// dataOffset identifies an entire data operand or the value attached to its option.
func (s *shellSpans) dataOffset(word string) int {
	if s.nextData || s.redirectData {
		return 0
	}
	// Behind another program, as eval or a wrapper, the quoted words can be commands.
	if s.gitCommand != "commit" || !s.direct {
		return -1
	}
	option := shellDataOptionPattern.FindString(word)
	if option == "" {
		return -1
	}
	s.nextData = len(option) == len(word) && !strings.HasSuffix(option, "=")
	return len(option)
}

// mask removes data from short-option matching without changing lexical offsets.
func (s *shellSpans) mask(start, end int) {
	for i := start; i < end; i++ {
		s.judged[i] = ' '
	}
}

// blank takes a text that is no shell syntax out of the skeleton.
func (s *shellSpans) blank(start, end int, mark byte) {
	for i := start; i < end && i < len(s.skeleton); i++ {
		s.skeleton[i] = mark
	}
}

// markExpansion retains splitting for array expansions even inside double quotes.
func (s *shellSpans) markExpansion() {
	s.wordExpansion = true
	array := s.executionStart < 0 && shellArrayExpansionPattern.MatchString(s.command[s.position:])
	s.wordSplitting = s.wordSplitting || len(s.stack) == 0 || array
}

// redirectOrExecution recognises process substitutions before ordinary redirections.
func (s *shellSpans) redirectOrExecution() bool {
	rest := s.command[s.position:]
	if strings.HasPrefix(rest, "<(") || strings.HasPrefix(rest, ">(") {
		s.wordSplitting = true
		return s.openExecution(')', 2)
	}
	return s.redirection()
}

// openExecution records the outermost executable body within the current word.
func (s *shellSpans) openExecution(closer byte, width int) bool {
	s.markExpansion()
	if s.executionStart < 0 {
		s.executionStart, s.executionDepth = s.position+width, len(s.stack)+1
	}
	s.position += width
	return s.push(closer)
}

// closeFrame retains executable bodies for independent, iterative command scanning.
func (s *shellSpans) closeFrame() {
	shellScanned("close", 1)
	// The substitution can end before its document starts.
	s.raw = s.raw || slices.ContainsFunc(s.documents, func(document shellDocument) bool { return document.depth == len(s.stack) })
	if len(s.stack) == s.executionDepth {
		s.wordExecutions = append(s.wordExecutions, s.command[s.executionStart:s.position])
		s.executionStart, s.executionDepth = -1, 0
	}
	s.stack = s.stack[:len(s.stack)-1]
}

// parenthesis handles grouping independently from quotes and other structural characters.
func (s *shellSpans) parenthesis(ch byte) bool {
	if ch == '(' {
		s.whole = s.whole || s.top() != ')'
		s.position++
		return s.push(')')
	}
	if s.top() == ')' {
		s.closeFrame()
	} else {
		s.whole = true
	}
	s.position++
	return true
}

// controlCharacter retains conservative handling of unsupported syntax and positional globs.
func (s *shellSpans) controlCharacter(ch byte) {
	if len(s.stack) != 0 {
		return
	}
	glob := strings.ContainsRune("*?[", rune(ch))
	s.wordExpansion = s.wordExpansion || glob
	s.wordSplitting = s.wordSplitting || glob
	s.whole = s.whole || shellUnsupportedPattern.MatchString(s.command[s.position:s.position+1])
}

// wordBoundary rejects escaped blanks and operators as lexical word boundaries.
func (s *shellSpans) wordBoundary() bool {
	if s.position == 0 {
		return true
	}
	if !strings.ContainsRune(" \t\n;|&(<>", rune(s.command[s.position-1])) {
		return false
	}
	escapes := 0
	for i := s.position - 2; i >= 0 && s.command[i] == '\\'; i-- {
		escapes++
	}
	return escapes%2 == 0
}

// comment ignores word-starting shell comments, including quotes and trailing backslashes.
func (s *shellSpans) comment() bool {
	if !s.wordBoundary() {
		s.position++
		return true
	}
	end := len(s.command)
	if newline := strings.IndexByte(s.command[s.position:], '\n'); newline >= 0 {
		end = s.position + newline
	}
	// A backquote can end the substitution around the comment.
	s.raw = s.raw || slices.Contains(s.stack, '`') && strings.Contains(s.command[s.position:end], "`")
	s.mask(s.position, end)
	s.blank(s.position, end, ' ')
	s.uncertain = s.uncertain || len(s.stack) > 0
	s.position = end
	return true
}

// documentData excludes body text while keeping executable expansions available to policy.
func (s *shellSpans) documentData(document shellDocument, start int) {
	body := s.command[start:s.position]
	shellScanned("document", len(body))
	s.mask(start, s.position)
	s.blank(start, s.position, ' ')
	s.bodies = append(s.bodies, shellBody{document.opener, start, s.closing, document.expandable})
	if document.expandable && strings.ContainsAny(body, "$`") {
		s.wordExpansion = true
		s.nested = append(s.nested, shellInput{text: body, kind: shellExpansions})
	}
}

// separator distinguishes Bash's combined-output redirection from command boundaries.
func (s *shellSpans) separator() bool {
	if strings.HasPrefix(s.command[s.position:], "&>") {
		return s.redirection()
	}
	if len(s.stack) == 0 {
		s.split(s.position, s.position+1)
	}
	s.position++
	return true
}

// singleQuote consumes literal text, refusing an unmatched quote as in the prior renderer.
func (s *shellSpans) singleQuote() bool {
	end := strings.IndexByte(s.command[s.position+1:], '\'')
	if end < 0 {
		s.err = fmt.Errorf("invalid shell command: unbalanced quote")
		return false
	}
	shellScanned("quote", end+2)
	s.uncertain = s.uncertain || strings.ContainsAny(s.command[s.position:s.position+end+2], "\r\n")
	s.blank(s.position+1, s.position+end+1, '_')
	s.position += end + 2
	return true
}

// split refuses splitting commit/am arguments before resetting the command context.
func (s *shellSpans) split(end, next int) {
	s.finishWord(end)
	if s.gitCommand != "" && s.argumentsUncertain && len(s.stack) == 0 {
		s.err = errShellUnknownArguments
		return
	}
	part := string(s.judged[s.start:end])
	if !slices.Contains(shellReaders, s.programName()) {
		s.whole = s.whole || s.uncertain && shellCommitPattern.MatchString(joinLineContinuations(part))
	}
	s.parts = append(s.parts, shellSpan{part, readOnlyVetoPattern.MatchString(s.command[s.start:end])})
	s.start = next
	s.uncertain = false
	s.nextData, s.redirectData = false, false
	s.argumentsUncertain = false
	s.commandWordSeen = false
	s.gitCommand = ""
	s.callEnd, s.callFree = 0, 0
	s.spanWords, s.program, s.named = nil, "", false
}

// redirection retains descriptor duplication and document openers in their owning span.
func (s *shellSpans) redirection() bool {
	if len(s.stack) == 0 {
		s.finishWord(s.position)
	}
	rest := s.command[s.position:]
	if strings.HasPrefix(rest, "<<") {
		return s.hereDocument(rest)
	}
	redirect := shellRedirectPattern.FindString(rest)
	s.position += len(redirect)
	// In the program of an interpreter > opens no file, as in () => run(): the word stays.
	s.redirectData = !s.foreign && len(s.stack) == 0 && !strings.ContainsAny(redirect, "0123456789-")
	return true
}

// hereDocument queues a document and refuses a delimiter that is not one known word. The word is read as the lexer of the admission check
// reads it (util.ShellHereDocDelimiter); a bare one holds shellHereWordChars alone.
func (s *shellSpans) hereDocument(rest string) bool {
	opener := shellHereOpenerPattern.FindStringSubmatch(rest)
	line, _, _ := strings.Cut(rest[len(opener[0]):], "\n")
	delimiter, quoted, width, err := util.ShellHereDocDelimiter(line)
	if err != nil ||
		line[0] != '\'' && line[0] != '"' && strings.Trim(delimiter, shellHereWordChars) != "" {
		s.err = fmt.Errorf("invalid shell command: unsupported here-document delimiter")
		return false
	}
	s.raw = s.raw || slices.Contains(s.stack, '`')
	if len(s.documents) == shellNestingLimit {
		s.err = fmt.Errorf("invalid shell command: pending here-document bound exceeded: %d", shellNestingLimit)
		return false
	}
	s.documents = append(s.documents, shellDocument{delimiter, opener[1] == "-", len(s.parts), len(s.stack), !quoted, s.position})
	s.position += len(opener[0]) + width
	return true
}

// newline consumes bounded document bodies before ending an outer command. A document that waits outside the innermost double quotes starts
// behind them. For one that waits at another depth beside this line the shells differ.
func (s *shellSpans) newline() bool {
	depth := len(s.stack)
	waits := s.documentWaits(depth) // on its own: it also notes a doubt
	s.uncertain = s.uncertain || depth > 0 && !waits
	s.position++
	if depth == 0 {
		s.split(s.position-1, s.position)
		if s.err != nil {
			return false
		}
	}
	remaining := make([]shellDocument, 0, len(s.documents))
	for _, document := range s.documents {
		if document.depth != depth {
			remaining = append(remaining, document)
			continue
		}
		bodyStart := s.position
		if !s.documentBody(document) {
			return false
		}
		s.documentData(document, bodyStart)
	}
	s.documents = remaining
	if depth == 0 {
		s.start = s.position
	}
	return true
}

// documentWaits reports a document whose text starts behind this line, and doubts one that waits at another depth beside it.
func (s *shellSpans) documentWaits(depth int) bool {
	waits, quote := false, strings.LastIndexByte(string(s.stack), '"')
	for _, document := range s.documents {
		waits = waits || document.depth == depth
		s.raw = s.raw || document.depth != depth && document.depth > quote
	}
	return waits
}

// documentEnds compares a logical line with the delimiter and doubts an end that not all shells read alike. Behind a bare delimiter Bash joins
// a line that ends in a backslash before it compares; behind a quoted one the joined line is the line itself. Bash also ends a document inside
// a substitution at a line with a parenthesis behind the delimiter.
func (s *shellSpans) documentEnds(line, joined string, document shellDocument) bool {
	if document.tabs {
		line, joined = strings.TrimLeft(line, "\t"), strings.TrimLeft(joined, "\t")
	}
	early := slices.Contains(s.stack, ')') && strings.HasPrefix(joined, document.delimiter) && strings.Contains(joined, ")")
	s.raw = s.raw || early || (line == document.delimiter) != (joined == document.delimiter)
	return joined == document.delimiter
}

// documentBody consumes at most shellHereLineLimit lines, including closing delimiters.
func (s *shellSpans) documentBody(document shellDocument) bool {
	joined, goesOn := "", false
	for s.hereLines < shellHereLineLimit && s.position < len(s.command) {
		s.hereLines++
		if !goesOn { // the closing line starts where its logical line starts
			s.closing = s.position
		}
		rest := s.command[s.position:]
		line, _, found := strings.Cut(rest, "\n")
		s.position += len(line)
		if found {
			s.position++
		}
		joined += line
		if s.documentEnds(line, joined, document) {
			return true
		}
		goesOn = document.expandable && util.EndsWithUnescapedBackslash(line)
		if goesOn {
			joined = joined[:len(joined)-1]
		} else {
			joined = ""
		}
	}
	s.err = fmt.Errorf("invalid shell command: unterminated here-document")
	if s.hereLines == shellHereLineLimit {
		s.err = fmt.Errorf("invalid shell command: here-document body-line bound exceeded: %d", shellHereLineLimit)
	}
	return false
}

// matchesCommand applies segmentation only to the built-in short commit/am flag rule.
func (r denyRule) matchesCommand(text string, segments []shellSpan) bool {
	if r.source != shortSkipFlagRule || !r.readOnlyExempt {
		return r.matches(text)
	}
	for _, segment := range segments {
		text := segment.text
		if !segment.veto {
			// A command starts here, as behind a separator: a read-only one keeps its words.
			text = withoutReadOnlyWords(";" + text)
		}
		if strings.Contains(text, "-") && r.matches(strings.ReplaceAll(joinLineContinuations(text), "\n", " ")) {
			return true
		}
	}
	return false
}

// builtinDevRoot is the generic half of the topology rule: it names no organisation. The dev
// root ends in either path separator, so a Windows path is refused like a POSIX one (#200).
// Organisation containers are operator data and arrive through the operator deny list.
const builtinDevRoot = `(?i)(standardsctl|praetorctl)\s+(adopt|conform|bootstrap|needs\s+(scan|report|migrate|epic))\b.*\bdev[/\\]?(\s|$)`

// BuiltinRule is one built-in command rule as source text: the Python-compatible pattern
// the policy compiles and the invariant a match reports. A ReadOnlyExempt rule judges the
// command without the words of chained read-only commands: those ReadOnlyWords matches,
// unless ReadOnlyVeto matches.
type BuiltinRule struct {
	Source         string
	Invariant      string
	ReadOnlyExempt bool
	// RequiredAny skips the regex unless at least one literal occurs in its input.
	// Empty means no prefilter. Every regex match must contain one listed literal.
	RequiredAny []string
}

// RefusalPrefix is the refusal a match of the rule prints ahead of its Source: the whole
// deny reason is RefusalPrefix() + Source, bounded to MaxReasonBytes. It is empty
// for an invariant without built-in wording.
func (r BuiltinRule) RefusalPrefix() string {
	message, ok := builtinMessages[r.Invariant]
	if !ok {
		return ""
	}
	return rulePrefix(r.Invariant, message+r.wayOut())
}

// SkipFlag reports the rule of the short skip flag, whose refusal names the way out for a text that only names the flag.
func (r BuiltinRule) SkipFlag() bool {
	return r.Source == shortSkipFlagRule
}

// wayOut is what the refusal of the rule adds to the message of its invariant.
func (r BuiltinRule) wayOut() string {
	if r.SkipFlag() {
		return skipFlagWayOut
	}
	return ""
}

// BuiltinRules returns the engine's built-in command rules in evaluation order, evasion
// first and the dev-root rule last. It is a fresh slice on every call.
func BuiltinRules() []BuiltinRule {
	rules := make([]BuiltinRule, 0, len(builtinEvasion)+1)
	for _, source := range builtinEvasion {
		rule := BuiltinRule{Source: source, Invariant: "HISS", ReadOnlyExempt: slices.Contains(readOnlyExemptRules, source)}
		if source == privilegeCommandSource {
			rule.RequiredAny = slices.Clone(privilegeNames)
		}
		rules = append(rules, rule)
	}
	return append(rules, BuiltinRule{Source: builtinDevRoot, Invariant: "DEV-01"})
}

// builtinMessages words a built-in rule's denial by the invariant it enforces.
var builtinMessages = map[string]string{"HISS": evasionMessage, "DEV-01": topologyMessage}

// Policy is the compiled command policy: built-in rules first, operator rules after, then
// the act checks. The git config write guard (git_config.go) is always on: it refuses a
// `git config` write whose value is the name of a Git setting. Two further checks are
// opt-in, configured under hooks.*:
//
//   - hooks.admission.enforce (admission.go): refuses heavy build, test, gate and push
//     commands outside `praetorctl admit` or an admitted systemd-run scope, and caps -j.
//   - hooks.worktrees.enforce (worktrees.go): refuses `git [-C <dir>] worktree add
//     [options] <path> [<commit-ish>]` unless <path>, resolved against -C <dir> or the
//     hook working directory, lies directly under <dev root>/worktrees/<repository folder>-<topic>
//     (non-empty <topic>) or under <repository root>/.claude/worktrees/<name>; unparsable
//     `git worktree add` invocations fail closed with the parse reason.
type Policy struct {
	rules []denyRule
	// admission is the heavy-step check of hooks.admission; nil unless it is enforced.
	admission *admissionCheck
	// worktrees is the git worktree add location check of hooks.worktrees; nil unless it is enforced.
	worktrees *worktreeCheck
	// workDir is the default working directory Command uses when CommandIn is not called directly.
	workDir string
	// settings holds the names of Git's settings for the git config write guard; nil is the cache of the installed git.
	settings *settingNameCache
	// ownPIDNamespace reports whether the hook process already runs inside an unshared PID namespace; nil inspects /proc/self/ns/pid.
	ownPIDNamespace func() bool
}

// WithOwnPIDNamespace overrides PID-namespace detection in tests; nil uses the default /proc/self/ns/pid reader.
func (p *Policy) WithOwnPIDNamespace(inOwn func() bool) *Policy {
	if p != nil {
		p.ownPIDNamespace = inOwn
	}
	return p
}

// WithWorkDir sets the default working directory Policy.Command resolves relative paths against.
func (p *Policy) WithWorkDir(workDir string) *Policy {
	if p != nil {
		p.workDir = workDir
	}
	return p
}

// NewPolicy compiles the built-in rules plus the operator deny patterns (RE2). It fails
// on a pattern that is empty, oversized or does not compile, and on a list over the bound;
// a policy is never built from a partially accepted list. The bound and the per-pattern
// checks are config's (`config.ValidateCommandPolicyDeny`), so this package keeps no copy.
func NewPolicy(operatorDeny []string) (*Policy, error) {
	if err := config.ValidateCommandPolicyDeny(operatorDeny); err != nil {
		return nil, err
	}
	builtins := BuiltinRules()
	rules := make([]denyRule, 0, len(builtins)+len(operatorDeny))
	for _, rule := range builtins {
		rules = append(rules, builtinRule(rule, builtinMessages[rule.Invariant]))
	}
	for index, source := range operatorDeny {
		compiled, err := regexp.Compile(source)
		if err != nil {
			return nil, fmt.Errorf("operator deny pattern %d: %w", index, err)
		}
		rules = append(rules, denyRule{pattern: compiled, source: source, prefix: rulePrefix("operator", operatorMessage)})
	}
	return &Policy{rules: rules}, nil
}

var lineContinuationReplacer = strings.NewReplacer("\\\r\n", " ", "\\\n", " ")

// joinLineContinuations replaces backslash line continuations (a backslash followed by \r\n or
// \n) with a single space for the pattern rules. Admission needs the original shell input.
func joinLineContinuations(command string) string {
	return lineContinuationReplacer.Replace(command)
}

// Command judges one proposed command line using p's default working directory. The first
// matching rule denies; a readOnlyExempt rule judges the command without the words of
// chained read-only commands.
func (p *Policy) Command(command string) Verdict {
	if p == nil {
		return Verdict{Outcome: Deny, Reason: "[BLOCKED BY HISS] no command policy is loaded"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), preToolBudget)
	defer cancel()
	return p.CommandIn(ctx, command, p.workDir)
}

// CommandIn judges one proposed command line with the hook's working directory workDir, which
// also serves the steps that inspect a repository checkout (such as git push target resolution).
// Literal commit SHAs are checked only after the existing command rules allow the command.
func (p *Policy) CommandIn(ctx context.Context, command, workDir string) Verdict {
	return judgeLiteralCommitSHAsAfter(ctx, command, workDir, p.commandRulesIn(ctx, command, workDir))
}

// commandRulesIn evaluates the existing rules before either forge-text or literal SHA checks.
func (p *Policy) commandRulesIn(ctx context.Context, command, workDir string) Verdict {
	if p == nil {
		return Verdict{Outcome: Deny, Reason: "[BLOCKED BY HISS] no command policy is loaded"}
	}
	segments, err := commandSegments(command)
	if err != nil {
		return Verdict{Outcome: Deny, Reason: InvalidInputRefusal + err.Error()}
	}
	joined := joinLineContinuations(command)
	judged := withoutReadOnlyWords(joined)
	for _, rule := range p.rules {
		text := joined
		if rule.readOnlyExempt {
			text = judged
		}
		if containsRequiredLiteral(text, rule.requiredAny) && rule.matchesCommand(text, segments) {
			return Verdict{Outcome: Deny, Reason: boundReason(rule.prefix + rule.source)}
		}
	}
	return p.commandFallback(ctx, command, joined, workDir)
}

// commandFallback applies the unboxed mutant runner guard, git config write guard, admission and worktree checks after the deny rules pass.
func (p *Policy) commandFallback(ctx context.Context, command, joined, workDir string) Verdict {
	if verdict := p.judgeMutrun(command); verdict.Outcome != Allow {
		return verdict
	}
	verdict := p.judgeGitConfig(ctx, command, workDir)
	if verdict.Outcome != Allow {
		return verdict
	}
	if p.admission != nil {
		if verdict = p.admission.judgeInDir(ctx, workDir, command); verdict.Outcome != Allow {
			return verdict
		}
	}
	if p.worktrees != nil {
		if wtVerdict := p.worktrees.judge(ctx, joined, workDir); wtVerdict.Outcome != Allow {
			return wtVerdict
		}
	}
	return verdict
}

// containsRequiredLiteral applies the declared prefilter without interpreting literals as regexes.
func containsRequiredLiteral(text string, literals []string) bool {
	if len(literals) == 0 {
		return true
	}
	for _, literal := range literals {
		if strings.Contains(text, literal) {
			return true
		}
	}
	return false
}

// lefthookDisableValues are the LEFTHOOK values that make Lefthook skip every hook. Lefthook
// compares exactly "0" and "false" (lefthook v2.1.14, internal/command/run.go); only "0" was
// checked before, so LEFTHOOK=false passed.
var lefthookDisableValues = []string{"0", "false"}

// lefthookNarrowingVariables narrow a Lefthook run to fewer jobs when set to anything.
var lefthookNarrowingVariables = []string{"LEFTHOOK_EXCLUDE", "LEFTHOOK_SKIP"}

// LefthookDisableValues returns the LEFTHOOK values the environment check denies.
func LefthookDisableValues() []string { return slices.Clone(lefthookDisableValues) }

// LefthookNarrowingVariables returns the variables whose presence the environment check denies.
func LefthookNarrowingVariables() []string { return slices.Clone(lefthookNarrowingVariables) }

// Environment judges the hook process environment: a disabled or narrowed Lefthook run
// is an evasion whatever the command is. getenv is injected so the check never reads or
// changes process state in tests.
func Environment(getenv func(string) string) Verdict {
	if getenv == nil {
		return Verdict{Outcome: Deny, Reason: "[BLOCKED BY HISS] no environment to inspect"}
	}
	if value := getenv("LEFTHOOK"); slices.Contains(lefthookDisableValues, value) {
		return Verdict{Outcome: Deny, Reason: LefthookDisabledRefusal(value)}
	}
	for _, name := range lefthookNarrowingVariables {
		if getenv(name) != "" {
			return Verdict{Outcome: Deny, Reason: NarrowingRefusal}
		}
	}
	return Verdict{Outcome: Allow}
}

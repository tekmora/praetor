// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxConflictStatements = 256
	maxConflictTokens     = 256
	maxConflictOperands   = 256
	maxConflictAttrBytes  = 64 << 10
	conflictAttrTimeout   = 5 * time.Second
)

// ConflictSideSource is the built-in command rule refusing whole-side conflict resolution.
const ConflictSideSource = `\bgit\s+(checkout|restore|checkout-index|merge|pull|rebase|cherry-pick|revert)\b[^\n]*\s(--ours|--theirs|--stage=[23]|--strategy=ours|-[23]|-s\s*ours)\b`

var conflictStrategySubcommands = []string{
	"merge", "pull", "rebase", "cherry-pick", "revert",
}

var (
	conflictPreludeWords = []string{
		"!", "if", "then", "else", "elif", "while", "until", "do",
		"time", "command", "builtin", "exec", "nohup", "setsid",
	}
	conflictEnvBoolFlags = []string{
		"-i", "--ignore-environment", "-0", "--null", "-v", "--debug",
	}
	conflictAllowedGlobalLong = []string{
		"no-pager", "paginate", "no-optional-locks", "no-lazy-fetch", "no-replace-objects", "no-advice",
	}
	conflictTaintedConfigKeys = []string{
		"core.attributesfile", "core.worktree", "core.bare", "include.path",
	}
	conflictSharedSafeLong = []string{
		"quiet", "no-quiet", "progress", "no-progress",
		"overlay", "no-overlay", "ignore-skip-worktree-bits", "no-ignore-skip-worktree-bits",
	}
	conflictCheckoutSafeLong = []string{
		"force", "no-force", "overwrite-ignore", "no-overwrite-ignore",
		"ignore-other-worktrees", "no-ignore-other-worktrees",
	}
	conflictRestoreSafeLong = []string{
		"worktree", "no-worktree", "ignore-unmerged", "no-ignore-unmerged",
	}
	conflictIndexSafeLong = []string{
		"index", "no-index", "quiet", "no-quiet", "force", "no-force",
		"no-create", "create", "temp", "no-temp",
		"ignore-skip-worktree-bits", "no-ignore-skip-worktree-bits",
	}
	conflictForbiddenDots     = []string{"", ".", ".."}
	conflictForbiddenSuffixes = []string{"/", "/.", "/.."}
)

// conflictTokenizer walks a shell command into static literal statements, failing closed on dynamic syntax.
type conflictTokenizer struct {
	command    string
	pos        int
	quote      byte
	inWord     bool
	word       strings.Builder
	current    []string
	statements [][]string
	changedDir bool
}

// conflictStatements splits command into literal argument lists per statement or fails closed.
func conflictStatements(command string) ([][]string, bool) {
	if len(command) > MaxScanChars {
		return nil, false
	}
	tok := conflictTokenizer{command: command}
	for steps := 0; tok.pos < len(tok.command) && steps <= MaxScanChars; steps++ {
		if !tok.step() {
			return nil, false
		}
	}
	if tok.quote != 0 || !tok.flushStatement() {
		return nil, false
	}
	return tok.statements, true
}

// step advances tok by one lexical byte or escape sequence.
func (t *conflictTokenizer) step() bool {
	switch t.quote {
	case '\'':
		return t.stepSingleQuoted()
	case '"':
		return t.stepDoubleQuoted()
	default:
		return t.stepUnquoted()
	}
}

// stepSingleQuoted consumes literal bytes inside single quotes, refusing embedded newlines.
func (t *conflictTokenizer) stepSingleQuoted() bool {
	ch := t.command[t.pos]
	if strings.ContainsRune("\r\n", rune(ch)) {
		return false
	}
	t.pos++
	if ch == '\'' {
		t.quote = 0
		return true
	}
	t.word.WriteByte(ch)
	return true
}

// stepDoubleQuoted consumes bytes inside double quotes, refusing expansions and embedded newlines.
func (t *conflictTokenizer) stepDoubleQuoted() bool {
	ch := t.command[t.pos]
	if strings.ContainsRune("$\x60\r\n", rune(ch)) {
		return false
	}
	if ch == '"' {
		t.quote = 0
		t.pos++
		return true
	}
	if ch == '\\' {
		return t.stepDoubleQuotedEscape()
	}
	t.word.WriteByte(ch)
	t.pos++
	return true
}

// consumeLineContinuation skips an escaped LF or CRLF line continuation at pos.
func (t *conflictTokenizer) consumeLineContinuation() bool {
	if strings.HasPrefix(t.command[t.pos:], "\\\n") {
		t.pos += 2
		return true
	}
	if strings.HasPrefix(t.command[t.pos:], "\\\r\n") {
		t.pos += 3
		return true
	}
	return false
}

// stepDoubleQuotedEscape resolves one backslash sequence inside double quotes.
func (t *conflictTokenizer) stepDoubleQuotedEscape() bool {
	if t.consumeLineContinuation() {
		return true
	}
	if t.pos+1 >= len(t.command) {
		return false
	}
	next := t.command[t.pos+1]
	if strings.ContainsRune("\x22\\$\x60", rune(next)) {
		t.word.WriteByte(next)
		t.pos += 2
		return true
	}
	t.word.WriteByte('\\')
	t.pos++
	return true
}

// stepUnquoted consumes unquoted shell syntax, splitting statements and refusing expansions or redirections.
func (t *conflictTokenizer) stepUnquoted() bool {
	ch := t.command[t.pos]
	switch ch {
	case ' ', '\t':
		t.pos++
		return t.flushWord()
	case '\'', '"':
		t.inWord, t.quote = true, ch
		t.pos++
		return true
	case '\\':
		return t.stepUnquotedEscape()
	case ';', '\n':
		t.pos++
		return t.flushStatement() && !t.changedDir
	case '&', '|':
		return t.stepOperator()
	case '#':
		return t.stepComment()
	default:
		return t.stepPlainByte(ch)
	}
}

// stepUnquotedEscape consumes an unquoted line continuation or two-byte backslash escape.
func (t *conflictTokenizer) stepUnquotedEscape() bool {
	if t.consumeLineContinuation() {
		return true
	}
	if t.pos+1 >= len(t.command) {
		return false
	}
	t.inWord = true
	t.word.WriteByte(t.command[t.pos+1])
	t.pos += 2
	return true
}

// stepPlainByte appends one ordinary unquoted byte while refusing dynamic shell metacharacters.
func (t *conflictTokenizer) stepPlainByte(ch byte) bool {
	if strings.ContainsRune("$\x60()<>!{}\r", rune(ch)) {
		return false
	}
	t.inWord = true
	t.word.WriteByte(ch)
	t.pos++
	return true
}

// stepOperator follows only success chains. Pipelines, background jobs and failure
// branches cannot safely carry the previous statement's working directory.
func (t *conflictTokenizer) stepOperator() bool {
	if !strings.HasPrefix(t.command[t.pos:], "&&") {
		return false
	}
	t.pos += 2
	return t.flushStatement()
}

// stepComment skips a word-starting comment to the end of the line, or keeps # inside a word.
func (t *conflictTokenizer) stepComment() bool {
	if t.inWord {
		t.word.WriteByte('#')
		t.pos++
		return true
	}
	nl := strings.IndexByte(t.command[t.pos:], '\n')
	if nl < 0 {
		t.pos = len(t.command)
		return true
	}
	t.pos += nl
	return true
}

// flushWord appends the accumulated token to the current statement inside maxConflictTokens.
func (t *conflictTokenizer) flushWord() bool {
	if !t.inWord {
		return true
	}
	if len(t.current) >= maxConflictTokens {
		return false
	}
	t.current = append(t.current, t.word.String())
	t.word.Reset()
	t.inWord = false
	return true
}

// flushStatement finishes any pending token and records a non-empty statement inside maxConflictStatements.
func (t *conflictTokenizer) flushStatement() bool {
	if !t.flushWord() {
		return false
	}
	if len(t.current) == 0 {
		return true
	}
	if len(t.statements) >= maxConflictStatements {
		return false
	}
	// A later list could execute even if the cd or its preceding condition failed.
	t.changedDir = t.changedDir || t.current[0] == "cd"
	t.statements = append(t.statements, t.current)
	t.current = nil
	return true
}

// allowsGeneratedConflictSide reports whether every conflict-side git statement in command targets only linguist-generated files.
func allowsGeneratedConflictSide(ctx context.Context, command, workDir string) bool {
	statements, ok := conflictStatements(command)
	if !ok || len(statements) == 0 {
		return false
	}
	currentDir := resolveInitialConflictDir(workDir)
	exempted := 0
	for i := 0; i < len(statements) && i < maxConflictStatements; i++ {
		nextDir, matched, allowed := evaluateConflictStatement(ctx, statements[i], currentDir)
		if matched && !allowed {
			return false
		}
		if matched {
			exempted++
		}
		currentDir = nextDir
	}
	return exempted > 0
}

// resolveInitialConflictDir resolves the hook payload cwd or falls back to the process working directory.
func resolveInitialConflictDir(workDir string) string {
	base := workDir
	if base == "" {
		wd, err := os.Getwd()
		if err != nil {
			return ""
		}
		base = wd
	}
	abs, err := filepath.Abs(base)
	if err != nil {
		return ""
	}
	return abs
}

// evaluateConflictStatement judges one shell statement, returning updated cwd, whether a conflict-side command ran, and whether it passed.
func evaluateConflictStatement(ctx context.Context, tokens []string, currentDir string) (string, bool, bool) {
	cmd, rest, stmtDir, tainted := unwrapConflictPrelude(tokens, currentDir)
	switch {
	case tainted || conflictGitDeclaration(cmd, rest):
		return currentDir, true, false
	case cmd == "cd" && tokens[0] == "cd":
		return resolveConflictCD(rest, stmtDir), false, true
	case cmd == "cd" || cmd == "pushd" || cmd == "popd":
		return currentDir, true, false
	case !isConflictGitProgram(cmd):
		// An unparsed launcher or nested shell call must not hide a second conflict call after an exempt one.
		hasConflict := argvListMatchesConflict([][]string{tokens}) || slices.ContainsFunc(rest, possibleConflictGit)
		return currentDir, hasConflict, false
	}
	return evaluateGitConflictCall(ctx, rest, currentDir, stmtDir)
}

// conflictGitDeclaration rejects both bare exports and assignments affecting later calls.
func conflictGitDeclaration(cmd string, args []string) bool {
	switch cmd {
	case "export", "declare", "typeset", "readonly":
		for i := 0; i < len(args) && i < maxConflictTokens; i++ {
			if strings.HasPrefix(args[i], "GIT_") {
				return true
			}
		}
	}
	return false
}

// evaluateGitConflictCall evaluates one git invocation after prelude unwrapping.
func evaluateGitConflictCall(ctx context.Context, args []string, currentDir, stmtDir string) (string, bool, bool) {
	sub, subArgs, gitDir, optTainted := parseGitConflictGlobal(args, stmtDir)
	triggered, operands, valid := parseConflictSubcommand(sub, subArgs)
	if !triggered {
		return currentDir, false, true
	}
	if !valid || optTainted || gitDir == "" {
		return currentDir, true, false
	}
	return currentDir, true, allOperandsLinguistGenerated(ctx, gitDir, operands)
}

// An unparsed wrapper may contain an env split string instead of a bare git token.
func possibleConflictGit(token string) bool {
	return isConflictGitProgram(token) || isEnvSplitOptionToken(token)
}

// isConflictGitProgram reports whether token names a git executable.
func isConflictGitProgram(token string) bool {
	base := token
	if idx := strings.LastIndexAny(token, `/\`); idx >= 0 {
		base = token[idx+1:]
	}
	return base == "git" || base == "git.exe"
}

// unwrapConflictPrelude strips leading assignments, shell keywords and env wrappers, tracking directory and GIT_* taints.
func unwrapConflictPrelude(tokens []string, baseDir string) (string, []string, string, bool) {
	dir := baseDir
	tainted := false
	for i := 0; i < len(tokens) && i < maxConflictTokens; i++ {
		tok := tokens[i]
		if name, ok := conflictAssignmentName(tok); ok {
			tainted = tainted || strings.HasPrefix(name, "GIT_")
			continue
		}
		if slices.Contains(conflictPreludeWords, tok) {
			continue
		}
		if tok == "env" {
			nextIdx, nextDir, envTainted := consumeConflictEnv(tokens, i+1, dir)
			dir = nextDir
			tainted = tainted || envTainted
			i = nextIdx - 1
			continue
		}
		return tok, tokens[i+1:], dir, tainted
	}
	return "", nil, dir, tainted
}

// conflictAssignmentName returns the variable name when token is a valid shell NAME=VALUE assignment.
func conflictAssignmentName(token string) (string, bool) {
	name, _, ok := strings.Cut(token, "=")
	if !ok || name == "" || !isShellIdentByte(name[0], false) {
		return "", false
	}
	for i := 1; i < len(name); i++ {
		if !isShellIdentByte(name[i], true) {
			return "", false
		}
	}
	return name, true
}

// isShellIdentByte reports whether ch is valid in an ASCII shell variable identifier.
func isShellIdentByte(ch byte, allowDigit bool) bool {
	if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_' {
		return true
	}
	return allowDigit && ch >= '0' && ch <= '9'
}

// consumeConflictEnv consumes env options and inline assignments up to the wrapped command word.
func consumeConflictEnv(tokens []string, start int, baseDir string) (int, string, bool) {
	dir := baseDir
	tainted := false
	for i := start; i < len(tokens) && i < maxConflictTokens; i++ {
		tok := tokens[i]
		if tok == "--" {
			return i + 1, dir, tainted
		}
		if name, ok := conflictAssignmentName(tok); ok {
			tainted = tainted || strings.HasPrefix(name, "GIT_")
			continue
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			return i, dir, tainted
		}
		nextIdx, nextDir, bad := stepConflictEnvOption(tokens, i, dir)
		dir = nextDir
		tainted = tainted || bad
		i = nextIdx
	}
	return len(tokens), dir, tainted
}

// stepConflictEnvOption consumes one env flag and returns updated index, directory and taint status.
func stepConflictEnvOption(tokens []string, idx int, dir string) (int, string, bool) {
	tok := tokens[idx]
	if slices.Contains(conflictEnvBoolFlags, tok) {
		return idx, dir, false
	}
	if strings.HasPrefix(tok, "--unset=") || (strings.HasPrefix(tok, "-u") && len(tok) > 2) {
		return idx, dir, false
	}
	if nextDir, matched := attachedEnvChdir(tok, dir); matched {
		return idx, nextDir, false
	}
	return separateEnvOption(tokens, idx, dir)
}

// attachedEnvChdir handles --chdir=<dir> and -C<dir> forms on env.
func attachedEnvChdir(tok, dir string) (string, bool) {
	if val, ok := strings.CutPrefix(tok, "--chdir="); ok {
		return joinConflictDir(dir, val), true
	}
	if val, ok := strings.CutPrefix(tok, "-C"); ok && val != "" {
		return joinConflictDir(dir, val), true
	}
	return dir, false
}

// separateEnvOption handles space-separated -C/--chdir and -u/--unset flags on env.
func separateEnvOption(tokens []string, idx int, dir string) (int, string, bool) {
	tok := tokens[idx]
	if tok == "-C" || tok == "--chdir" {
		if idx+1 >= len(tokens) {
			return idx, "", true
		}
		return idx + 1, joinConflictDir(dir, tokens[idx+1]), false
	}
	if tok == "-u" || tok == "--unset" {
		if idx+1 >= len(tokens) {
			return idx, dir, true
		}
		return idx + 1, dir, false
	}
	return idx, dir, true
}

// resolveConflictCD resolves a static cd target directory or returns empty string when unresolved.
func resolveConflictCD(args []string, baseDir string) string {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) != 1 || args[0] == "" || args[0] == "-" {
		return ""
	}
	return joinConflictDir(baseDir, args[0])
}

// joinConflictDir joins target onto baseDir, refusing unresolved shell characters or missing baseDir.
func joinConflictDir(baseDir, target string) string {
	if baseDir == "" || target == "" || strings.HasPrefix(target, "~") {
		return ""
	}
	if strings.ContainsAny(target, "$`*?[]{}\x00\r\n") {
		return ""
	}
	if filepath.IsAbs(target) {
		return filepath.Clean(target)
	}
	return filepath.Join(baseDir, target)
}

// parseGitConflictGlobal consumes git global options, chaining -C paths and flagging unsafe overrides.
func parseGitConflictGlobal(tokens []string, baseDir string) (string, []string, string, bool) {
	dir := baseDir
	tainted := false
	for i := 0; i < len(tokens) && i < maxConflictTokens; i++ {
		tok := tokens[i]
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			return tok, tokens[i+1:], dir, tainted
		}
		if tok == "--" {
			return subcommandAfterSeparator(tokens, i, dir)
		}
		nextIdx, nextDir, bad := stepGitConflictGlobalOption(tokens, i, dir)
		dir = nextDir
		tainted = tainted || bad
		i = nextIdx
	}
	return "", nil, dir, tainted
}

// subcommandAfterSeparator handles git -- <subcommand> with taint set so conflict calls fail closed.
func subcommandAfterSeparator(tokens []string, idx int, dir string) (string, []string, string, bool) {
	if idx+1 < len(tokens) {
		return tokens[idx+1], tokens[idx+2:], dir, true
	}
	return "", nil, dir, true
}

// stepGitConflictGlobalOption processes a single git global option token against gitGlobalSpec.
func stepGitConflictGlobalOption(tokens []string, idx int, dir string) (int, string, bool) {
	tok := tokens[idx]
	if strings.HasPrefix(tok, "--") {
		return stepGitGlobalLong(tokens, idx, dir)
	}
	return stepGitGlobalShort(tokens, idx, dir)
}

// stepGitGlobalLong processes a long git global option against gitGlobalSpec.
func stepGitGlobalLong(tokens []string, idx int, dir string) (int, string, bool) {
	name, _, hasEq := strings.Cut(tokens[idx][2:], "=")
	canonical, kind, _ := resolveLongOption(gitGlobalSpec, name)
	if !hasEq && slices.Contains(conflictAllowedGlobalLong, canonical) {
		return idx, dir, false
	}
	if kind == optReq && !hasEq {
		return min(idx+1, len(tokens)-1), dir, true
	}
	return idx, dir, true
}

// stepGitGlobalShort scans a single-dash git global option bundle (-p, -P, -C, -c).
func stepGitGlobalShort(tokens []string, idx int, dir string) (int, string, bool) {
	tok := tokens[idx]
	tainted := false
	for j := 1; j < len(tok); j++ {
		switch tok[j] {
		case 'C':
			nextIdx, nextDir, bad := consumeGitGlobalBundleValue(tokens, idx, j+1)
			if !bad && nextDir != "" {
				dir = joinConflictDir(dir, nextDir)
			} else if bad {
				dir = ""
			}
			return nextIdx, dir, tainted || bad
		case 'c':
			nextIdx, kv, bad := consumeGitGlobalBundleValue(tokens, idx, j+1)
			return nextIdx, dir, tainted || bad || isTaintedGitConfigPair(kv)
		case 'p', 'P':
		default:
			tainted = true
		}
	}
	return idx, dir, tainted
}

// consumeGitGlobalBundleValue returns the attached or next-token value for git -C or -c.
func consumeGitGlobalBundleValue(tokens []string, idx, pos int) (int, string, bool) {
	if pos < len(tokens[idx]) {
		return idx, tokens[idx][pos:], false
	}
	if idx+1 >= len(tokens) {
		return idx, "", true
	}
	return idx + 1, tokens[idx+1], false
}

// isTaintedGitConfigPair refuses git -c overrides that can redirect attribute or worktree resolution.
func isTaintedGitConfigPair(kv string) bool {
	key, _, ok := strings.Cut(kv, "=")
	if !ok || key == "" {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(key))
	return slices.Contains(conflictTaintedConfigKeys, lower) || strings.HasPrefix(lower, "attr.") || strings.HasPrefix(lower, "includeif.")
}

// parseConflictSubcommand classifies a git subcommand and extracts path operands when conflict-side flags appear.
func parseConflictSubcommand(sub string, args []string) (bool, []string, bool) {
	if slices.Contains(conflictStrategySubcommands, sub) {
		return parseConflictStrategySubcommand(sub, args), nil, false
	}
	switch sub {
	case "checkout", "restore":
		return parseConflictCheckoutOrRestore(sub, args)
	case "checkout-index":
		return parseConflictCheckoutIndex(args)
	default:
		return false, nil, true
	}
}

// parseConflictStrategySubcommand parses merge/pull/rebase/cherry-pick/revert against gitSubcommandSpecs.
func parseConflictStrategySubcommand(sub string, args []string) bool {
	spec := gitSubcommandSpecs[sub]
	for i := 0; i < len(args) && i < maxConflictTokens; i++ {
		tok := args[i]
		if tok == "--" {
			return false
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			continue
		}
		if strings.HasPrefix(tok, "--") {
			if stepStrategyLongOption(spec, args, &i) {
				return true
			}
			continue
		}
		if stepStrategyShortBundle(spec, args, &i) {
			return true
		}
	}
	return false
}

// stepStrategyLongOption resolves one long option on a strategy subcommand, consuming values including --.
func stepStrategyLongOption(spec optionSpec, args []string, idx *int) bool {
	name, val, hasEq := strings.Cut(args[*idx][2:], "=")
	canonical, kind, _ := resolveLongOption(spec, name)
	if canonical == "strategy" {
		if hasEq {
			return val == "ours"
		}
		if *idx+1 < len(args) {
			*idx++
			return args[*idx] == "ours"
		}
		return false
	}
	if kind == optReq && !hasEq {
		*idx++
	}
	return false
}

// stepStrategyShortBundle scans a single-dash bundle letter by letter on a strategy subcommand.
func stepStrategyShortBundle(spec optionSpec, args []string, idx *int) bool {
	tok := args[*idx]
	shortStrategyReq := strings.ContainsRune(spec.shortReq, 's')
	for j := 1; j < len(tok); j++ {
		matched, stop := stepStrategyShortLetter(spec, shortStrategyReq, tok, j, args, idx)
		if stop {
			return matched
		}
	}
	return false
}

// stepStrategyShortLetter inspects one letter at pos inside a strategy subcommand short bundle.
func stepStrategyShortLetter(spec optionSpec, shortStrategyReq bool, tok string, pos int, args []string, idx *int) (bool, bool) {
	ch := tok[pos]
	if ch == 's' {
		if shortStrategyReq {
			return checkRequiredShortStrategy(tok, pos, args, idx), true
		}
		if isSignoffOursTail(tok, pos, args, *idx) {
			return true, true
		}
		return false, false
	}
	if strings.ContainsRune(spec.shortReq, rune(ch)) {
		if pos+1 == len(tok) {
			*idx++
		}
		return false, true
	}
	return false, strings.ContainsRune(spec.shortOpt, rune(ch)) && pos+1 < len(tok)
}

// checkRequiredShortStrategy handles -s when it takes a mandatory strategy value (merge/pull/rebase).
func checkRequiredShortStrategy(tok string, pos int, args []string, idx *int) bool {
	if pos+1 < len(tok) {
		return tok[pos+1:] == "ours"
	}
	if *idx+1 < len(args) {
		*idx++
		return args[*idx] == "ours"
	}
	return false
}

// isSignoffOursTail reports whether a cherry-pick/revert -s letter sits immediately before "ours".
func isSignoffOursTail(tok string, pos int, args []string, idx int) bool {
	if pos+1 < len(tok) {
		return tok[pos+1:] == "ours"
	}
	return idx+1 < len(args) && args[idx+1] == "ours"
}

// allCharsInSet reports whether every byte in s belongs to allowed.
func allCharsInSet(s, allowed string) bool {
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune(allowed, rune(s[i])) {
			return false
		}
	}
	return true
}

// scanConflictPathSubcommand scans options and path operands of a path-scoped Git conflict subcommand.
func scanConflictPathSubcommand(args []string, stepOpt func([]string, *int) (bool, bool)) (bool, []string, bool) {
	afterDashDash, triggered, valid := false, false, true
	var operands []string
	for i := 0; i < len(args) && i < maxConflictTokens; i++ {
		tok := args[i]
		if !afterDashDash && tok == "--" {
			afterDashDash = true
			continue
		}
		if !afterDashDash && strings.HasPrefix(tok, "-") && tok != "-" {
			trig, ok := stepOpt(args, &i)
			triggered = triggered || trig
			valid = valid && ok
			continue
		}
		operands = append(operands, tok)
	}
	return triggered, operands, valid
}

// parseConflictCheckoutOrRestore parses git checkout or git restore for --ours/--theirs and path operands.
func parseConflictCheckoutOrRestore(sub string, args []string) (bool, []string, bool) {
	spec := gitSubcommandSpecs[sub]
	return scanConflictPathSubcommand(args, func(argv []string, idx *int) (bool, bool) {
		return stepCheckoutRestoreOption(sub, spec, argv, idx)
	})
}

// stepCheckoutRestoreOption classifies one long or short option on checkout/restore, consuming values including --.
func stepCheckoutRestoreOption(sub string, spec optionSpec, args []string, idx *int) (bool, bool) {
	tok := args[*idx]
	if strings.HasPrefix(tok, "--") {
		return stepCheckoutRestoreLong(sub, spec, tok, idx)
	}
	return stepCheckoutRestoreShort(sub, spec, tok, idx)
}

// stepCheckoutRestoreLong resolves a long option on git checkout or git restore.
func stepCheckoutRestoreLong(sub string, spec optionSpec, tok string, idx *int) (bool, bool) {
	name, _, hasEq := strings.Cut(tok[2:], "=")
	canonical, kind, _ := resolveLongOption(spec, name)
	if canonical == "ours" || canonical == "theirs" {
		return true, !hasEq
	}
	extra := conflictRestoreSafeLong
	if sub == "checkout" {
		extra = conflictCheckoutSafeLong
	}
	if !hasEq && (slices.Contains(conflictSharedSafeLong, canonical) || slices.Contains(extra, canonical)) {
		return false, true
	}
	if kind == optReq && !hasEq {
		*idx++
	}
	return false, false
}

// stepCheckoutRestoreShort scans a single-dash short option bundle on git checkout or git restore.
func stepCheckoutRestoreShort(sub string, spec optionSpec, tok string, idx *int) (bool, bool) {
	safeShort := "qW23"
	if sub == "checkout" {
		safeShort = "fq23"
	}
	triggered, valid := false, true
	for j := 1; j < len(tok); j++ {
		ch := tok[j]
		if ch == '2' || ch == '3' {
			triggered = true
			continue
		}
		if strings.ContainsRune(spec.shortReq, rune(ch)) {
			if j+1 == len(tok) {
				*idx++
			}
			return triggered, false
		}
		if strings.ContainsRune(spec.shortOpt, rune(ch)) {
			return triggered, false
		}
		if !strings.ContainsRune(safeShort, rune(ch)) {
			valid = false
		}
	}
	return triggered, valid
}

// parseConflictCheckoutIndex parses git checkout-index for --stage=2/3 and path operands.
func parseConflictCheckoutIndex(args []string) (bool, []string, bool) {
	return scanConflictPathSubcommand(args, classifyCheckoutIndexFlag)
}

// classifyCheckoutIndexFlag inspects one git checkout-index option token against gitSubcommandSpecs.
func classifyCheckoutIndexFlag(args []string, idx *int) (bool, bool) {
	tok := args[*idx]
	if !strings.HasPrefix(tok, "--") {
		return false, len(tok) > 1 && allCharsInSet(tok[1:], "uqfn")
	}
	spec := gitSubcommandSpecs["checkout-index"]
	name, val, hasEq := strings.Cut(tok[2:], "=")
	canonical, kind, _ := resolveLongOption(spec, name)
	if canonical == "stage" {
		if hasEq {
			return classifyStageValue(val)
		}
		if *idx+1 >= len(args) {
			return true, false
		}
		*idx++
		return classifyStageValue(args[*idx])
	}
	if !hasEq && slices.Contains(conflictIndexSafeLong, canonical) {
		return false, true
	}
	if kind == optReq && !hasEq {
		*idx++
	}
	return false, false
}

// classifyStageValue reports whether a checkout-index --stage value triggers stage 2/3 and whether it is valid.
func classifyStageValue(val string) (bool, bool) {
	if val == "2" || val == "3" {
		return true, true
	}
	return false, val == "1" || val == "all"
}

// validConflictOperand rejects missing, dot, directory, glob, magic, backslash and dynamic path operands.
func validConflictOperand(dir, op string) bool {
	if slices.Contains(conflictForbiddenDots, op) || hasConflictDirectorySuffix(op) {
		return false
	}
	if op[0] == ':' || op[0] == '~' || strings.ContainsAny(op, "*?[]{}$`\\\x00\r\n") {
		return false
	}
	info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(op)))
	return err != nil || !info.IsDir()
}

// hasConflictDirectorySuffix reports whether op ends with /, /. or /.. naming a directory.
func hasConflictDirectorySuffix(op string) bool {
	for i := 0; i < len(conflictForbiddenSuffixes); i++ {
		if strings.HasSuffix(op, conflictForbiddenSuffixes[i]) {
			return true
		}
	}
	return false
}

// allOperandsLinguistGenerated verifies every operand resolves to linguist-generated set or true in dir.
func allOperandsLinguistGenerated(ctx context.Context, dir string, operands []string) bool {
	if !validConflictOperandsInDir(dir, operands) {
		return false
	}
	argv := append([]string{"check-attr", "-z", "linguist-generated", "--"}, operands...)
	res, err := util.RunGitProbeWithin(ctx, dir, maxConflictAttrBytes, conflictAttrTimeout, argv...)
	if err != nil {
		return false
	}
	return verifyLinguistAttrRecords(res.Stdout, operands)
}

// validConflictOperandsInDir validates dir and every path operand before invoking git check-attr.
func validConflictOperandsInDir(dir string, operands []string) bool {
	if len(operands) == 0 || len(operands) > maxConflictOperands {
		return false
	}
	dirInfo, err := os.Stat(dir)
	if err != nil || !dirInfo.IsDir() {
		return false
	}
	for i := 0; i < len(operands) && i < maxConflictOperands; i++ {
		if !validConflictOperand(dir, operands[i]) {
			return false
		}
	}
	return true
}

// verifyLinguistAttrRecords verifies git check-attr -z output marks every operand set or true.
func verifyLinguistAttrRecords(stdout []byte, operands []string) bool {
	records, err := util.ParseCheckAttrRecords(stdout)
	if err != nil || len(records) != len(operands) {
		return false
	}
	for i := 0; i < len(records) && i < maxConflictOperands; i++ {
		if records[i].Path != operands[i] || records[i].Attr != "linguist-generated" {
			return false
		}
		if !util.LinguistGeneratedAttrValue(records[i].Value) {
			return false
		}
	}
	return true
}

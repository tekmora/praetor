// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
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
	conflictExhaustedSub  = "\x00exhausted"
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
	conflictShellReads   = []string{":", "true", "false", "echo", "pwd", "export"}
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
	if tok.pos < len(tok.command) || tok.quote != 0 || !tok.flushStatement() {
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

// allowsGeneratedConflictSide checks one generated side take against the pre-command index and attributes.
func allowsGeneratedConflictSide(ctx context.Context, command, workDir string) bool {
	statements, ok := conflictStatements(command)
	if !ok || len(statements) == 0 {
		return false
	}
	currentDir := resolveInitialConflictDir(ctx, workDir)
	exempted := false
	for i := 0; i < len(statements) && i < maxConflictStatements; i++ {
		nextDir, matched, allowed := evaluateConflictStatement(ctx, statements[i], currentDir, exempted)
		if !allowed {
			return false
		}
		exempted = exempted || matched
		currentDir = nextDir
	}
	return exempted
}

// resolveInitialConflictDir resolves the hook payload cwd physically or falls back to the process working directory.
func resolveInitialConflictDir(ctx context.Context, workDir string) string {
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
	return resolvePhysicalDir(ctx, abs)
}

// resolvePhysicalDir limits the wait for symlink and directory checks that cannot take a context.
func resolvePhysicalDir(ctx context.Context, candidate string) string {
	ctx, cancel := context.WithTimeout(ctx, preToolBudget)
	defer cancel()
	if ctx.Err() != nil {
		return ""
	}
	result := make(chan string, 1)
	go func() { result <- physicalDirectory(candidate) }()
	select {
	case <-ctx.Done():
		return ""
	case physical := <-result:
		if ctx.Err() != nil {
			return ""
		}
		return physical
	}
}

// physicalDirectory resolves symlinks and verifies the result names an existing directory.
func physicalDirectory(candidate string) string {
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return ""
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return ""
	}
	return resolved
}

// evaluateConflictStatement judges one shell statement, returning updated cwd, whether a conflict-side command ran, and whether it passed.
func evaluateConflictStatement(ctx context.Context, tokens []string, currentDir string, exempted bool) (string, bool, bool) {
	cmd, rest, stmtDir, tainted := unwrapConflictPrelude(ctx, tokens, currentDir)
	switch {
	case tainted || conflictGitDeclaration(cmd, rest):
		return currentDir, true, false
	case cmd == "cd" && tokens[0] == "cd":
		return resolveConflictCD(ctx, rest, stmtDir), false, true
	case isConflictGitProgram(cmd):
		return evaluateGitConflictCall(ctx, rest, currentDir, stmtDir, exempted)
	case slices.Contains(conflictShellReads, cmd):
		hasConflict := argvListMatchesConflict(ctx, [][]string{tokens}) || slices.ContainsFunc(rest, possibleConflictGit)
		return currentDir, false, !hasConflict
	}
	return currentDir, false, false
}

// conflictGitDeclaration rejects both bare exports and assignments affecting later calls.
func conflictGitDeclaration(cmd string, args []string) bool {
	switch cmd {
	case "export", "declare", "typeset", "readonly":
		if len(args) > maxConflictTokens {
			return true
		}
		for i := 0; i < len(args); i++ {
			if strings.HasPrefix(args[i], "GIT_") {
				return true
			}
		}
	}
	return false
}

// evaluateGitConflictCall permits only known reads before the side take. Later writes cannot
// invalidate that decision, but no nested command may inherit it.
func evaluateGitConflictCall(ctx context.Context, args []string, currentDir, stmtDir string, exempted bool) (string, bool, bool) {
	sub, subArgs, gitDir, optTainted := parseGitConflictGlobal(ctx, args, stmtDir)
	if optTainted || gitDir == "" {
		return currentDir, false, false
	}
	triggered, operands, valid := parseConflictSubcommand(sub, subArgs)
	if !triggered {
		return currentDir, false, conflictCompanionAllowed(sub, subArgs, exempted)
	}
	if exempted || !valid {
		return currentDir, true, false
	}
	return currentDir, true, allOperandsLinguistGenerated(ctx, gitDir, operands)
}

// conflictCompanionAllowed excludes shell carriers such as rebase --exec and submodule foreach.
func conflictCompanionAllowed(sub string, args []string, exempted bool) bool {
	switch sub {
	case "status", "ls-files", "check-attr", "rev-parse":
		return true
	case "config":
		return conflictConfigQuery(args)
	case "add", "merge":
		return exempted
	default:
		return false
	}
}

// conflictConfigQuery recognizes explicit queries and the legacy single-key read.
// Consume option values before testing for a query action or counting operands.
func conflictConfigQuery(args []string) bool {
	for i := 0; i < len(args) && i < maxConflictTokens; i++ {
		arg := args[i]
		switch arg {
		case "get", "list":
			return i == 0
		case "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--get-color", "--get-colorbool", "--list", "-l":
			return true
		case "--local", "--global", "--system", "--worktree", "--includes", "--no-includes",
			"--show-origin", "--show-scope", "--show-names", "--fixed-value", "--name-only", "--null", "-z",
			"--bool", "--bool-or-int", "--bool-or-str", "--expiry-date", "--int", "--path":
			continue
		case "--file", "-f", "--blob", "--type", "-t", "--default":
			i++
		default:
			if conflictConfigInlineValue(arg) {
				continue
			}
			return i == len(args)-1 && literalConflictConfigKey(arg)
		}
	}
	return false
}

// literalConflictConfigKey excludes option spellings and globs that could expand into a write.
func literalConflictConfigKey(arg string) bool {
	return !strings.HasPrefix(arg, "-") && strings.Contains(arg, ".") && !strings.ContainsAny(arg, "*?[]")
}

// conflictConfigInlineValue recognizes attached values of supported config options.
func conflictConfigInlineValue(arg string) bool {
	if strings.HasPrefix(arg, "-f") || strings.HasPrefix(arg, "-t") {
		return len(arg) > 2
	}
	name, _, attached := strings.Cut(arg, "=")
	return attached && (name == "--file" || name == "--blob" || name == "--type" || name == "--default")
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
func unwrapConflictPrelude(ctx context.Context, tokens []string, baseDir string) (string, []string, string, bool) {
	dir := baseDir
	tainted := false
	steps := 0
	for i := 0; i < len(tokens); i++ {
		if steps >= maxConflictTokens {
			return "", nil, "", true
		}
		steps++
		tok := tokens[i]
		if name, ok := conflictAssignmentName(tok); ok {
			tainted = tainted || strings.HasPrefix(name, "GIT_")
			continue
		}
		if slices.Contains(conflictPreludeWords, tok) {
			continue
		}
		if tok == "env" {
			nextIdx, nextDir, envTainted := consumeConflictEnv(ctx, tokens, i+1, dir)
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

// consumeConflictEnv resolves only the last chdir operand, relative to this env invocation.
func consumeConflictEnv(ctx context.Context, tokens []string, start int, baseDir string) (int, string, bool) {
	target := "."
	tainted := false
	i := start
	for ; i < len(tokens) && i < maxConflictTokens; i++ {
		tok := tokens[i]
		if tok == "--" {
			i++
			break
		}
		if name, ok := conflictAssignmentName(tok); ok {
			tainted = tainted || strings.HasPrefix(name, "GIT_")
			continue
		}
		if !isDashOptionToken(tok) {
			break
		}
		var bad bool
		i, target, bad = stepConflictEnvOption(tokens, i, target)
		tainted = tainted || bad
	}
	return i, joinConflictDir(ctx, baseDir, target), tainted
}

// stepConflictEnvOption records a pending chdir without resolving superseded operands.
func stepConflictEnvOption(tokens []string, idx int, target string) (int, string, bool) {
	tok := tokens[idx]
	if slices.Contains(conflictEnvBoolFlags, tok) || (strings.HasPrefix(tok, "-u") && len(tok) > 2) {
		return idx, target, false
	}
	option, value, next := directoryOption(tokens, idx)
	switch option {
	case "-C", "--chdir":
		return next, value, false
	case "-u", "--unset":
		return next, target, next == idx && !strings.Contains(tok, "=")
	default:
		return idx, target, true
	}
}

// resolveConflictCD resolves a static cd target directory when lexical and physical paths agree.
func resolveConflictCD(ctx context.Context, args []string, baseDir string) string {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) != 1 || args[0] == "" || args[0] == "-" {
		return ""
	}
	physical := joinConflictDir(ctx, baseDir, args[0])
	if physical == "" {
		return ""
	}
	lexical := filepath.Clean(filepath.FromSlash(args[0]))
	if !filepath.IsAbs(lexical) {
		lexical = filepath.Join(baseDir, lexical)
	}
	if !equalResolvedPath(physical, lexical) {
		return ""
	}
	return physical
}

// equalResolvedPath compares two cleaned filesystem paths using platform case sensitivity.
func equalResolvedPath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// joinConflictDir resolves target physically from baseDir, refusing unresolved hops or metacharacters.
func joinConflictDir(ctx context.Context, baseDir, target string) string {
	if baseDir == "" || target == "" || strings.HasPrefix(target, "~") {
		return ""
	}
	if strings.ContainsAny(target, "$`*?[]{}\x00\r\n") {
		return ""
	}
	candidate := filepath.FromSlash(target)
	if !filepath.IsAbs(candidate) {
		candidate = baseDir + string(os.PathSeparator) + candidate
	}
	return resolvePhysicalDir(ctx, candidate)
}

// parseGitConflictGlobal consumes git global options, chaining physical -C hops and failing closed on budget exhaustion.
func parseGitConflictGlobal(ctx context.Context, tokens []string, baseDir string) (string, []string, string, bool) {
	dir := baseDir
	tainted := false
	steps := 0
	for i := 0; i < len(tokens); i++ {
		if steps >= maxConflictTokens {
			return conflictExhaustedSub, nil, "", true
		}
		steps++
		tok := tokens[i]
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			return tok, tokens[i+1:], dir, tainted
		}
		if tok == "--" {
			return subcommandAfterSeparator(tokens, i, dir)
		}
		nextIdx, nextDir, bad := stepGitConflictGlobalOption(ctx, tokens, i, dir)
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
func stepGitConflictGlobalOption(ctx context.Context, tokens []string, idx int, dir string) (int, string, bool) {
	tok := tokens[idx]
	if strings.HasPrefix(tok, "--") {
		return stepGitGlobalLong(tokens, idx, dir)
	}
	return stepGitGlobalShort(ctx, tokens, idx, dir)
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
func stepGitGlobalShort(ctx context.Context, tokens []string, idx int, dir string) (int, string, bool) {
	tok := tokens[idx]
	tainted := false
	for j := 1; j < len(tok); j++ {
		switch tok[j] {
		case 'C':
			nextIdx, nextDir, bad := consumeGitGlobalBundleValue(tokens, idx, j+1)
			if !bad && nextDir != "" {
				dir = joinConflictDir(ctx, dir, nextDir)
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

// isTaintedGitConfigPair refuses git -c overrides that redirect attributes, worktree roots, aliases or merge strategy.
func isTaintedGitConfigPair(kv string) bool {
	key, _, ok := strings.Cut(kv, "=")
	if !ok || key == "" {
		return true
	}
	return isConflictGitConfigKey(key)
}

// isConflictGitConfigKey reports whether a Git config key affects conflict strategy, aliases or attribute resolution.
func isConflictGitConfigKey(rawKey string) bool {
	lower := strings.ToLower(strings.TrimSpace(rawKey))
	if lower == "" || lower == "pull.twohead" || strings.HasPrefix(lower, "alias.") {
		return true
	}
	return slices.Contains(conflictTaintedConfigKeys, lower) || strings.HasPrefix(lower, "attr.") || strings.HasPrefix(lower, "includeif.")
}

// wordMetaAt returns the metadata byte for index i or 0 when out of bounds.
func wordMetaAt(meta []uint8, i int) uint8 {
	if i >= 0 && i < len(meta) {
		return meta[i]
	}
	return 0
}

// parseConflictSubcommand classifies a git subcommand and extracts path operands when conflict-side flags appear.
func parseConflictSubcommand(sub string, args []string) (bool, []string, bool) {
	return parseConflictSubcommandMeta(sub, args, nil)
}

// parseConflictSubcommandMeta classifies a git subcommand using per-word brace and dynamic metadata.
func parseConflictSubcommandMeta(sub string, args []string, meta []uint8) (bool, []string, bool) {
	if sub == conflictExhaustedSub {
		return true, nil, false
	}
	if slices.Contains(conflictStrategySubcommands, sub) {
		return parseConflictStrategySubcommandMeta(sub, args, meta), nil, false
	}
	switch sub {
	case "checkout", "restore":
		return parseConflictCheckoutOrRestoreMeta(sub, args, meta)
	case "checkout-index":
		return parseConflictCheckoutIndexMeta(args, meta)
	default:
		return false, nil, true
	}
}

// parseConflictStrategySubcommandMeta parses merge/pull/rebase/cherry-pick/revert with brace and dynamic checks.
func parseConflictStrategySubcommandMeta(sub string, args []string, meta []uint8) bool {
	spec := gitSubcommandSpecs[sub]
	steps := 0
	for i := 0; i < len(args); i++ {
		if steps >= maxConflictTokens {
			return true
		}
		steps++
		tok := args[i]
		if tok == "--" {
			return false
		}
		if wordMetaAt(meta, i)&wordMetaBrace != 0 {
			return true
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			continue
		}
		if stepStrategyOptionMeta(spec, args, meta, &i) {
			return true
		}
	}
	return false
}

// stepStrategyOptionMeta dispatches one long or short option on a strategy subcommand.
func stepStrategyOptionMeta(spec optionSpec, args []string, meta []uint8, idx *int) bool {
	if strings.HasPrefix(args[*idx], "--") {
		return stepStrategyLongOptionMeta(spec, args, meta, idx)
	}
	return stepStrategyShortBundleMeta(spec, args, meta, idx)
}

// stepStrategyLongOptionMeta resolves one long option on a strategy subcommand, refusing ours or dynamic strategy values.
func stepStrategyLongOptionMeta(spec optionSpec, args []string, meta []uint8, idx *int) bool {
	name, val, hasEq := strings.Cut(args[*idx][2:], "=")
	canonical, kind, _ := resolveLongOption(spec, name)
	if canonical == "strategy" {
		if hasEq {
			return val == "ours" || wordMetaAt(meta, *idx)&wordMetaDynamic != 0
		}
		if *idx+1 < len(args) {
			*idx++
			return args[*idx] == "ours" || wordMetaAt(meta, *idx)&wordMetaDynamic != 0
		}
		return false
	}
	if kind == optReq && !hasEq {
		*idx++
	}
	return false
}

// stepStrategyShortBundleMeta scans a single-dash bundle letter by letter on a strategy subcommand.
func stepStrategyShortBundleMeta(spec optionSpec, args []string, meta []uint8, idx *int) bool {
	tok := args[*idx]
	shortStrategyReq := strings.ContainsRune(spec.shortReq, 's')
	for j := 1; j < len(tok); j++ {
		matched, stop := stepStrategyShortLetterMeta(spec, shortStrategyReq, tok, j, args, meta, idx)
		if stop {
			return matched
		}
	}
	return false
}

// stepStrategyShortLetterMeta inspects one letter at pos inside a strategy subcommand short bundle.
func stepStrategyShortLetterMeta(spec optionSpec, shortStrategyReq bool, tok string, pos int, args []string, meta []uint8, idx *int) (bool, bool) {
	ch := tok[pos]
	if ch == 's' {
		if shortStrategyReq {
			return checkRequiredShortStrategyMeta(tok, pos, args, meta, idx), true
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

// checkRequiredShortStrategyMeta handles -s when it takes a mandatory strategy value (merge/pull/rebase).
func checkRequiredShortStrategyMeta(tok string, pos int, args []string, meta []uint8, idx *int) bool {
	if pos+1 < len(tok) {
		return tok[pos+1:] == "ours" || wordMetaAt(meta, *idx)&wordMetaDynamic != 0
	}
	if *idx+1 < len(args) {
		*idx++
		return args[*idx] == "ours" || wordMetaAt(meta, *idx)&wordMetaDynamic != 0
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

// scanConflictPathSubcommandMeta scans options and path operands, failing closed on brace options or budget exhaustion.
func scanConflictPathSubcommandMeta(args []string, meta []uint8, stepOpt func([]string, []uint8, *int) (bool, bool)) (bool, []string, bool) {
	afterDashDash, triggered, valid := false, false, true
	var operands []string
	steps := 0
	for i := 0; i < len(args); i++ {
		if steps >= maxConflictTokens {
			return true, nil, false
		}
		steps++
		if !afterDashDash {
			if args[i] == "--" {
				afterDashDash = true
				continue
			}
			if wordMetaAt(meta, i)&wordMetaBrace != 0 {
				return true, nil, false
			}
			if isDashOptionToken(args[i]) {
				trig, ok := stepOpt(args, meta, &i)
				triggered, valid = triggered || trig, valid && ok
				continue
			}
		}
		operands = append(operands, args[i])
	}
	return triggered, operands, valid
}

// isDashOptionToken reports whether tok is a non-stdin option beginning with '-'.
func isDashOptionToken(tok string) bool {
	return len(tok) > 1 && tok[0] == '-'
}

// parseConflictCheckoutOrRestoreMeta parses git checkout or git restore with brace-expansion refusal.
func parseConflictCheckoutOrRestoreMeta(sub string, args []string, meta []uint8) (bool, []string, bool) {
	spec := gitSubcommandSpecs[sub]
	return scanConflictPathSubcommandMeta(args, meta, func(argv []string, _ []uint8, idx *int) (bool, bool) {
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

// parseConflictCheckoutIndexMeta parses git checkout-index for --stage=2/3 and dynamic stage values.
func parseConflictCheckoutIndexMeta(args []string, meta []uint8) (bool, []string, bool) {
	return scanConflictPathSubcommandMeta(args, meta, classifyCheckoutIndexFlagMeta)
}

// classifyCheckoutIndexFlagMeta inspects one git checkout-index option token against gitSubcommandSpecs.
func classifyCheckoutIndexFlagMeta(args []string, meta []uint8, idx *int) (bool, bool) {
	tok := args[*idx]
	if !strings.HasPrefix(tok, "--") {
		return false, len(tok) > 1 && allCharsInSet(tok[1:], "uqfn")
	}
	spec := gitSubcommandSpecs["checkout-index"]
	name, val, hasEq := strings.Cut(tok[2:], "=")
	canonical, kind, _ := resolveLongOption(spec, name)
	if canonical == "stage" {
		return resolveCheckoutIndexStageMeta(args, meta, idx, val, hasEq)
	}
	if !hasEq && slices.Contains(conflictIndexSafeLong, canonical) {
		return false, true
	}
	if kind == optReq && !hasEq {
		*idx++
	}
	return false, false
}

// resolveCheckoutIndexStageMeta resolves --stage=<n> or --stage <n> on git checkout-index, failing closed on dynamic values.
func resolveCheckoutIndexStageMeta(args []string, meta []uint8, idx *int, val string, hasEq bool) (bool, bool) {
	if !hasEq {
		if *idx+1 >= len(args) {
			return true, false
		}
		*idx++
		val = args[*idx]
	}
	if wordMetaAt(meta, *idx)&wordMetaDynamic != 0 {
		return true, false
	}
	return classifyStageValue(val)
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

// allOperandsLinguistGenerated verifies every operand matches its exact index entry and resolves to linguist-generated.
func allOperandsLinguistGenerated(ctx context.Context, dir string, operands []string) bool {
	if !validConflictOperandsInDir(dir, operands) || !operandsMatchGitIndex(ctx, dir, operands) {
		return false
	}
	argv := append([]string{"check-attr", "-z", "linguist-generated", "--"}, operands...)
	res, err := util.RunGitProbeWithin(ctx, dir, maxConflictAttrBytes, conflictAttrTimeout, argv...)
	if err != nil {
		return false
	}
	return verifyLinguistAttrRecords(res.Stdout, operands)
}

// operandsMatchGitIndex verifies git ls-files resolves operands solely to the operands themselves.
func operandsMatchGitIndex(ctx context.Context, dir string, operands []string) bool {
	argv := append([]string{"ls-files", "-z", "--cached", "--deduplicate", "--error-unmatch", "--"}, operands...)
	res, err := util.RunGitProbeWithin(ctx, dir, maxConflictAttrBytes, conflictAttrTimeout, argv...)
	if err != nil {
		return false
	}
	return verifyExactIndexOperandSet(res.Stdout, operands)
}

// verifyExactIndexOperandSet checks NUL-terminated ls-files paths equal the unique set of operands.
func verifyExactIndexOperandSet(stdout []byte, operands []string) bool {
	if len(stdout) == 0 || stdout[len(stdout)-1] != 0 {
		return false
	}
	want := make(map[string]bool, len(operands))
	for i := 0; i < len(operands) && i < maxConflictOperands; i++ {
		want[operands[i]] = true
	}
	entries := strings.Split(string(stdout[:len(stdout)-1]), "\x00")
	if len(entries) > maxConflictOperands {
		return false
	}
	got := make(map[string]bool, len(want))
	for i := 0; i < len(entries); i++ {
		if !want[entries[i]] {
			return false
		}
		got[entries[i]] = true
	}
	return len(got) == len(want)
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

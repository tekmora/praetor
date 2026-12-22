// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type shellRuleMode uint8

const (
	ruleConflict shellRuleMode = iota
	rulePrivilege
)

const maxShellWorkItems = 512

var (
	shellPreludeKeywords = []string{
		"!", "{", "if", "then", "else", "elif", "while", "until", "do",
	}
	directPrivilegePrograms = []string{
		"sudo", "doas", "pkexec", "run0",
	}
	shellDeclBuiltins = []string{
		"export", "declare", "typeset", "readonly",
	}
	findExecPredicates = []string{
		"-exec", "-execdir", "-ok", "-okdir",
	}
	quoteStripReplacer = strings.NewReplacer(
		"\\\r\n", "",
		"\\\n", "",
		"'", "",
		"\"", "",
		"\\", "",
	)
	quotePathReplacer = strings.NewReplacer(
		"\\\r\n", "",
		"\\\n", "",
		"'", "",
		"\"", "",
		"\\", "/",
	)
	shellScriptSuffixes = []string{".sh", ".bash", ".zsh", ".ksh", ".fish", ".csh"}
	shellLinkOption     = regexp.MustCompile(`^(?:--symbolic|-[^-]*s.*)$`)
	shellVersion        = regexp.MustCompile(`-[0-9]+(?:\.[0-9]+)*$`)
	shellStartup        = []string{"BASH_ENV", "ENV", "PS4", "SHELLOPTS", "PROMPT_COMMAND"}
	findPredicateStart  = regexp.MustCompile(`(?:^|[{},])-`)
	nestWordPattern     = regexp.MustCompile(`(?:sh|ksh93|\b(?:eval|coproc|flock|busybox))\b`)
	conflictWordPattern = regexp.MustCompile(`\b(?:checkout|restore|merge|pull|rebase|cherry|revert|submodule|bisect|config)\b`)
	privWordPattern     = regexp.MustCompile(`\b(?:sudo|doas|pkexec|run0|su)\b`)
	gitWordPattern      = regexp.MustCompile(`\bgit\b`)
	envWordPattern      = regexp.MustCompile(`\benv\b`)
)

type shellWorkItem struct {
	dir   string
	argv  []string
	meta  []uint8
	raw   string
	stdin shellStdin
	depth int
	isRaw bool
}

type shellWorklist struct {
	dir        string
	startup    bool
	sawShell   bool
	mode       shellRuleMode
	items      []shellWorkItem
	matched    string
	cdPath     bool
	changesDir bool
}

// conflictRefusal names the rejected shell shape or the whole-side Git rule.
func conflictRefusal(ctx context.Context, rawCommand, workDir string) string {
	if !mayMatchConflictSide(rawCommand) {
		return ""
	}
	wl := shellWorklist{
		mode:  ruleConflict,
		items: []shellWorkItem{{raw: rawCommand, isRaw: true, dir: resolveInitialConflictDir(ctx, workDir)}},
	}
	if !wl.run(ctx) {
		return ""
	}
	if strings.HasPrefix(wl.matched, "shell-") || wl.matched == "find-brace-predicate" {
		return wl.matched
	}
	return ConflictSideSource
}

// matchesPrivilegeCommand reports whether rawCommand invokes a privilege escalation command.
func matchesPrivilegeCommand(ctx context.Context, rawCommand, workDir string) bool {
	return matchedPrivilegeProgram(ctx, rawCommand, workDir) != ""
}

// matchedPrivilegeProgram returns the privilege escalator name matched in rawCommand, or "".
func matchedPrivilegeProgram(ctx context.Context, rawCommand, workDir string) string {
	if !mayMatchPrivilegeCommand(rawCommand) {
		return ""
	}
	wl := shellWorklist{
		mode:  rulePrivilege,
		items: []shellWorkItem{{raw: rawCommand, isRaw: true, dir: resolveInitialConflictDir(ctx, workDir)}},
	}
	if wl.run(ctx) {
		return wl.matched
	}
	return ""
}

// argvListMatchesConflict evaluates pre-split argv commands for conflict-side Git invocations.
func argvListMatchesConflict(ctx context.Context, cmds [][]string) bool {
	wl := shellWorklist{mode: ruleConflict}
	for i := 0; i < len(cmds); i++ {
		if !wl.enqueueArgv(cmds[i], 0) {
			return true
		}
	}
	return wl.run(ctx)
}

// mayMatchConflictSide applies a fast word-bounded prefilter before invoking the shell parser.
func mayMatchConflictSide(raw string) bool {
	flat := quoteStripReplacer.Replace(raw)
	pathFlat := quotePathReplacer.Replace(raw)
	if hasShellNestTrigger(raw, flat, pathFlat) || strings.Contains(flat, "GIT_CONFIG") {
		return true
	}
	if !matchesAnyView(flat, pathFlat, gitWordPattern) {
		return false
	}
	return matchesAnyView(flat, pathFlat, conflictWordPattern) || strings.Contains(flat, "alias.")
}

// mayMatchPrivilegeCommand also admits rebase to the lexer. In -ixsudo
// the exec operand has no leading word boundary after the short option.
func mayMatchPrivilegeCommand(raw string) bool {
	flat := quoteStripReplacer.Replace(raw)
	pathFlat := quotePathReplacer.Replace(raw)
	if hasShellNestTrigger(raw, flat, pathFlat) || matchesAnyView(flat, pathFlat, privWordPattern) {
		return true
	}
	return matchesAnyView(flat, pathFlat, gitWordPattern) &&
		(strings.Contains(flat, "rebase") || (strings.Contains(flat, "config") && strings.Contains(flat, "alias.")))
}

// matchesAnyView reports whether re matches either the escape-collapsed or path-normalized text view.
func matchesAnyView(flat, pathFlat string, re *regexp.Regexp) bool {
	return re.MatchString(flat) || (pathFlat != flat && re.MatchString(pathFlat))
}

// hasShellNestTrigger reports whether raw or normalized text views may invoke nested command lexing.
func hasShellNestTrigger(raw, flat, pathFlat string) bool {
	if strings.IndexByte(raw, 0) >= 0 || strings.Contains(flat, "CDPATH") {
		return true
	}
	if strings.Contains(raw, "$'") || mayExpandBraces(raw, flat) {
		return true
	}
	// A leading Git push names a subcommand, even when later operands fail to parse.
	if strings.HasPrefix(raw, "git push ") {
		flat = strings.TrimPrefix(flat, "git push ")
		pathFlat = strings.TrimPrefix(pathFlat, "git push ")
	}
	if matchesAnyView(flat, pathFlat, nestWordPattern) {
		return true
	}
	return matchesAnyView(flat, pathFlat, envWordPattern) && (strings.Contains(flat, "S") || strings.Contains(flat, "--s"))
}

// mayExpandBraces leaves substitution bodies to the lexer. They start a fresh
// quote context even inside double quotes, including after line continuations.
func mayExpandBraces(raw, flat string) bool {
	if !hasBraceCandidateMarkers(raw) {
		return false
	}
	return strings.Contains(flat, "$(") || strings.Contains(raw, "`") || hasUnquotedBraceCandidate(raw)
}

// hasUnquotedBraceCandidate looks for an unquoted opening brace outside ${...}.
func hasUnquotedBraceCandidate(raw string) bool {
	var quote byte
	for i := 0; i < len(raw); i++ {
		if quote != 0 {
			i, quote = stepQuotedBraceScan(raw, i, quote)
			continue
		}
		ch := raw[i]
		if ch == '\'' || ch == '"' {
			quote = ch
		} else if ch == '\\' {
			i++
		} else if ch == '{' && (i == 0 || raw[i-1] != '$') {
			return true
		}
	}
	return false
}

// hasBraceCandidateMarkers checks whether raw contains '{', '}' and either ',' or '..'.
func hasBraceCandidateMarkers(raw string) bool {
	return strings.Contains(raw, "{") && strings.Contains(raw, "}") &&
		(strings.Contains(raw, ",") || strings.Contains(raw, ".."))
}

// stepQuotedBraceScan advances one index inside single or double quotes while respecting \" and \\.
func stepQuotedBraceScan(raw string, idx int, quote byte) (int, byte) {
	ch := raw[idx]
	if ch == '\\' && quote == '"' {
		return idx + 1, quote
	}
	if ch == quote {
		return idx, 0
	}
	return idx, quote
}

// run processes the bounded iterative worklist without recursion (HISS-01).
func (w *shellWorklist) run(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, preToolBudget)
	defer cancel()
	head := 0
	for ; head < len(w.items) && head < maxShellWorkItems; head++ {
		item := w.items[head]
		w.dir = item.dir
		if item.depth > MaxShellNestDepth {
			w.matched = "nested-shell-depth"
			return true
		}
		if item.isRaw {
			if !w.expandRawItem(ctx, item) {
				w.matched = "worklist-bound"
				return true
			}
			continue
		}
		if w.inspectArgv(ctx, item.argv, item.meta, item.stdin, item.depth) {
			return true
		}
	}
	return w.finishScan(head)
}

// finishScan combines facts across the whole command, independent of worklist order.
func (w *shellWorklist) finishScan(head int) bool {
	if w.startup && w.sawShell {
		w.matched = "shell-startup"
		return true
	}
	if w.cdPath && w.changesDir {
		w.matched = "cdpath"
		return true
	}
	if head < len(w.items) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// expandRawItem lexes item.raw and enqueues its extracted simple commands, failing closed when incomplete.
func (w *shellWorklist) expandRawItem(ctx context.Context, item shellWorkItem) bool {
	stmts, complete := lexShellStatements(item.raw)
	if !complete {
		return false
	}
	conditionalDir := false
	for i := range min(len(stmts), maxLexStmts) {
		stmt := stmts[i]
		if !w.enqueueStmtMeta(stmt.argv, stmt.meta, stmt.stdin, item.depth) {
			return false
		}
		idx := shellBuiltinIndex(stmt.argv)
		words := stmt.argv[idx:]
		if len(words) > 0 && commandName(words[0]) == "cd" {
			conditionalDir = stmt.flow.conditional
		}
		w.dir = nextShellDirectory(ctx, words, w.dir)
		if conditionalDir && !stmt.flow.andNext {
			w.dir = ""
			conditionalDir = false
		}
	}
	return len(stmts) <= maxLexStmts
}

// shellBuiltinIndex skips assignments and wrappers that can run a builtin in this shell.
func shellBuiltinIndex(words []string) int {
	idx := skipShellCommandPrelude(words)
	for idx < len(words) && idx < maxLexWords && (words[idx] == "command" || words[idx] == "builtin") {
		idx = skipDashFlags(words, idx+1, true)
	}
	return idx
}

// trackBuiltin collects directory and startup effects across the whole command line.
func (w *shellWorklist) trackBuiltin(prog string, args []string) {
	w.changesDir = w.changesDir || prog == "cd"
	if prog != "set" && !slices.Contains(shellDeclBuiltins, prog) {
		return
	}
	w.startup = w.startup || prog == "set" && enablesAllexport(args)
	for i := range min(len(args), maxLexWords) {
		name, assigned := shellAssignmentName(args[i])
		if !assigned {
			name = args[i]
		}
		if slices.Contains(shellStartup, name) {
			w.startup = true
			return
		}
	}
}

// enablesAllexport checks every option bundle, including those after a named option.
func enablesAllexport(args []string) bool {
	for i := range min(len(args), maxLexWords) {
		opt := args[i]
		if opt == "--" {
			break
		}
		if !strings.HasPrefix(opt, "-") {
			continue
		}
		if strings.Contains(opt, "a") || strings.Contains(opt, "o") && i+1 < len(args) && args[i+1] == "allexport" {
			return true
		}
	}
	return false
}

// nextShellDirectory invalidates locations affected by opaque commands or link creation.
func nextShellDirectory(ctx context.Context, words []string, dir string) string {
	if len(words) == 0 {
		return dir
	}
	switch commandName(words[0]) {
	case "cd":
		return resolveConflictCD(ctx, words[1:], dir)
	case "pushd", "popd", "eval", "source", ".", "time":
		return ""
	case "ln":
		if slices.ContainsFunc(words[1:], shellLinkOption.MatchString) {
			return ""
		}
	}
	return dir
}

// enqueueArgv appends a non-empty argv item without stdin metadata or returns false on bound overflow.
func (w *shellWorklist) enqueueArgv(argv []string, depth int) bool {
	return w.enqueueStmtMeta(argv, nil, shellStdin{}, depth)
}

// enqueueStmtMeta appends a non-empty argv item with word metadata and stdin or returns false on overflow.
func (w *shellWorklist) enqueueStmtMeta(argv []string, meta []uint8, in shellStdin, depth int) bool {
	if len(argv) == 0 {
		return true
	}
	if len(argv) > maxLexWords || len(w.items) >= maxShellWorkItems {
		return false
	}
	w.items = append(w.items, shellWorkItem{dir: w.dir, argv: argv, meta: meta, stdin: in, depth: depth})
	return true
}

// sliceMeta returns meta[start:] when start is in range, or nil otherwise.
func sliceMeta(meta []uint8, start int) []uint8 {
	if start >= 0 && start < len(meta) {
		return meta[start:]
	}
	return nil
}

// sliceMetaRange returns meta[start:end] clamped safely to meta's length.
func sliceMetaRange(meta []uint8, start, end int) []uint8 {
	if start < 0 || start >= len(meta) || end <= start {
		return nil
	}
	return meta[start:min(end, len(meta))]
}

// hasBraceMeta reports whether any element in meta carries wordMetaBrace.
func hasBraceMeta(meta []uint8) bool {
	for i := 0; i < len(meta) && i < maxLexWords; i++ {
		if meta[i]&wordMetaBrace != 0 {
			return true
		}
	}
	return false
}

// enqueueRaw appends a nested raw shell string at depth or returns false on worklist overflow.
func (w *shellWorklist) enqueueRaw(raw string, depth int) bool {
	if len(w.items) >= maxShellWorkItems {
		return false
	}
	w.items = append(w.items, shellWorkItem{dir: w.dir, raw: raw, depth: depth, isRaw: true})
	return true
}

// inspectArgv strips leading assignments/keywords and evaluates one simple command argv.
func (w *shellWorklist) inspectArgv(ctx context.Context, words []string, meta []uint8, in shellStdin, depth int) bool {
	idx := skipShellCommandPrelude(words)
	if w.inspectAssignmentTokens(words[:idx], sliceMetaRange(meta, 0, idx), depth) {
		return true
	}
	if idx >= len(words) {
		return false
	}
	if strings.Contains(words[idx], envSplitDollarMarker) || wordMetaAt(meta, idx)&wordMetaBrace != 0 {
		w.matched = "dynamic-command"
		return true
	}
	prog := commandName(words[idx])
	args := words[idx+1:]
	argMeta := sliceMeta(meta, idx+1)
	w.trackBuiltin(prog, args)
	if slices.Contains(shellDeclBuiltins, prog) {
		w.cdPath = w.cdPath || slices.Contains(args, "CDPATH")
		return w.inspectAssignmentTokens(args, argMeta, depth)
	}
	if slices.Contains(directPrivilegePrograms, prog) && w.mode == rulePrivilege {
		w.matched = prog
		return true
	}
	return w.dispatchProgram(ctx, prog, args, argMeta, in, depth)
}

// dispatchProgram routes prog to nested shell, su, git, env, flock, find, busybox or wrapper handlers.
func (w *shellWorklist) dispatchProgram(ctx context.Context, prog string, args []string, meta []uint8, in shellStdin, depth int) bool {
	if spec := shellOptions(prog); spec != nil {
		return w.handlePosixShell(spec, args, meta, in, depth)
	}
	switch {
	case prog == "eval":
		return w.handleEval(args, depth)
	case prog == "su":
		return w.handleSu(args, meta, depth)
	case isConflictGitProgram(prog):
		return w.handleGit(args, meta, depth)
	case prog == "env":
		return w.handleEnv(ctx, args, meta, in, depth)
	case prog == "flock":
		return w.handleFlock(args, meta, in, depth)
	default:
		return w.dispatchAuxLauncher(prog, args, meta, in, depth)
	}
}

// dispatchAuxLauncher routes find, busybox, and generic option-table wrappers.
func (w *shellWorklist) dispatchAuxLauncher(prog string, args []string, meta []uint8, in shellStdin, depth int) bool {
	switch prog {
	case "coproc":
		w.matched = "shell-coproc"
		return true
	case "find":
		return w.handleFind(args, meta, depth)
	case "busybox":
		return w.handleBusybox(args, meta, in, depth)
	}
	spec, ok := wrapperSpecs[prog]
	if !ok {
		return false
	}
	return w.handleGenericWrapper(prog, spec, args, meta, in, depth)
}

// inspectAssignmentTokens tracks shell startup state and checks Git config overrides.
func (w *shellWorklist) inspectAssignmentTokens(tokens []string, meta []uint8, depth int) bool {
	sawCount, sawKey := false, false
	for i := range min(len(tokens), maxLexWords) {
		name, ok := shellAssignmentName(tokens[i])
		if !ok {
			continue
		}
		w.cdPath = w.cdPath || name == "CDPATH"
		w.startup = w.startup || slices.Contains(shellStartup, name)
		_, val, _ := strings.Cut(tokens[i], "=")
		dyn := wordMetaAt(meta, i)&wordMetaDynamic != 0 || strings.Contains(tokens[i], envSplitDollarMarker)
		if w.inspectSingleGitConfigAssign(name, val, dyn, &sawCount, &sawKey, depth) {
			return true
		}
	}
	if w.mode == ruleConflict && sawCount && !sawKey {
		w.matched = "git-config-count"
		return true
	}
	return false
}

// inspectSingleGitConfigAssign checks one NAME=VAL assignment against GIT_CONFIG_* override rules.
func (w *shellWorklist) inspectSingleGitConfigAssign(name, val string, dyn bool, sawCount, sawKey *bool, depth int) bool {
	if strings.HasPrefix(name, "GIT_CONFIG_VALUE_") && strings.HasPrefix(val, "!") {
		if !w.enqueueRaw(val[1:], depth+1) {
			w.matched = "worklist-bound"
			return true
		}
	}
	if w.mode != ruleConflict {
		return false
	}
	switch {
	case name == "GIT_CONFIG_COUNT":
		*sawCount = true
		return dyn
	case name == "GIT_CONFIG_PARAMETERS":
		return dyn || gitConfigParametersTainted(val)
	case strings.HasPrefix(name, "GIT_CONFIG_KEY_"):
		*sawKey = true
		return dyn || isConflictGitConfigKey(val)
	}
	return false
}

// gitConfigParametersTainted reports whether a GIT_CONFIG_PARAMETERS string names conflict or alias keys.
func gitConfigParametersTainted(raw string) bool {
	lower := strings.ToLower(raw)
	for _, needle := range []string{"alias.", "pull.twohead", "attr.", "includeif.", "include.path", "core.attributesfile", "core.worktree", "core.bare"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// hasEnvSplitExpansion reports whether any token holds an unescaped env -S dollar expansion.
func hasEnvSplitExpansion(tokens []string) bool {
	for i := 0; i < len(tokens) && i < maxLexWords; i++ {
		if strings.Contains(tokens[i], envSplitDollarMarker) {
			return true
		}
	}
	return false
}

// skipShellCommandPrelude skips leading NAME=VALUE/NAME+=VALUE assignments and shell prelude words.
func skipShellCommandPrelude(words []string) int {
	i := 0
	for i < len(words) && i < maxLexWords {
		if _, ok := shellAssignmentName(words[i]); ok || slices.Contains(shellPreludeKeywords, words[i]) {
			i++
			continue
		}
		break
	}
	return i
}

// shellAssignmentName extracts NAME from NAME=VAL or NAME+=VAL when NAME is a valid shell identifier.
func shellAssignmentName(token string) (string, bool) {
	name, _, ok := strings.Cut(token, "=")
	if !ok {
		return "", false
	}
	name = strings.TrimSuffix(name, "+")
	if name == "" || !isShellIdentByte(name[0], false) {
		return "", false
	}
	for i := 1; i < len(name); i++ {
		if !isShellIdentByte(name[i], true) {
			return "", false
		}
	}
	return name, true
}

// handleEval re-lexes joined eval operands at depth+1.
func (w *shellWorklist) handleEval(args []string, depth int) bool {
	if hasEnvSplitExpansion(args) {
		w.matched = "eval-env-split"
		return true
	}
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return false
	}
	if !w.enqueueRaw(strings.Join(args, " "), depth+1) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// handlePosixShell accepts one script source and queues literal code for the same policy.
func (w *shellWorklist) handlePosixShell(spec *optionSpec, args []string, meta []uint8, in shellStdin, depth int) bool {
	w.sawShell = true
	if w.startup {
		w.matched = "shell-startup"
		return true
	}
	script, scan, reason := shellScript(spec, args, meta, in, w.dir)
	if reason != "" {
		w.matched = reason
		return true
	}
	if scan && !w.enqueueRaw(script, depth+1) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// shellScript separates literal -c, plain script files and local literal input.
func shellScript(spec *optionSpec, args []string, meta []uint8, in shellStdin, dir string) (string, bool, string) {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "--help") {
		return "", false, ""
	}
	idx, mode, reason := shellOperand(spec, args, meta)
	if reason != "" {
		return "", false, reason
	}
	if mode == 's' || idx == len(args) {
		return stdinShellScript(in)
	}
	if mode != 'c' && !plainShellPath(args[idx], dir) {
		return "", false, "shell-script-path"
	}
	return args[idx], mode == 'c', ""
}

// stdinShellScript enforces redirect ownership only when stdin supplies the script.
func stdinShellScript(in shellStdin) (string, bool, string) {
	switch in.kind {
	case stdinScript:
		return in.script, true, ""
	case stdinNone:
		return "", false, "shell-stdin-unknown"
	default:
		return "", false, "shell-redirection"
	}
}

// plainShellPath checks the literal POSIX spelling without opening the script.
func plainShellPath(name, dir string) bool {
	if name == "" || name == "-" || strings.HasSuffix(name, "/") {
		return false
	}
	clean := path.Clean(name)
	if clean == "." || clean == ".." {
		return false
	}
	if !path.IsAbs(clean) {
		if dir == "" {
			return slices.Contains(shellScriptSuffixes, path.Ext(name))
		}
		if strings.HasPrefix(clean, "../") && !ordinaryShellRoot(path.Clean("/"+clean)) {
			return false
		}
		clean = path.Join(filepath.ToSlash(dir), clean)
	}
	return ordinaryShellRoot(clean)
}

// ordinaryShellRoot excludes device and process trees, including descriptor aliases.
func ordinaryShellRoot(clean string) bool {
	root, _, _ := strings.Cut(strings.TrimPrefix(clean, "/"), "/")
	return root != "dev" && root != "proc"
}

// shellOperand consumes only known options and literal values before the script.
func shellOperand(spec *optionSpec, args []string, meta []uint8) (int, byte, string) {
	var mode byte
	idx := 0
	for idx < len(args) && idx < maxLexWords {
		tok := args[idx]
		if singleShellOperand(spec) && mode != 0 {
			break
		}
		if tok == "--" || tok == "-" {
			idx++
			break
		}
		if len(tok) < 2 || !strings.ContainsRune("-+", rune(tok[0])) {
			break
		}
		step, next := shellOption(spec, args, idx, mode)
		if step == 0 {
			return 0, 0, "shell-option"
		}
		idx, mode = idx+step, next
	}
	return checkShellOperand(spec, args, meta, idx, mode)
}

// checkShellOperand excludes expansions that could change the selected source.
func checkShellOperand(spec *optionSpec, args []string, meta []uint8, idx int, mode byte) (int, byte, string) {
	if hasEnvSplitExpansion(args) || hasBraceMeta(meta) || dynamicShellSource(meta, idx) {
		return 0, 0, "shell-dynamic"
	}
	if invalidShellSelector(spec, args, idx, mode) {
		return 0, 0, "shell-option"
	}
	return idx, mode, ""
}

// singleShellOperand stops option scanning at a selected fish or PowerShell source.
func singleShellOperand(spec *optionSpec) bool {
	return spec == &fishSpec || spec == &pwshSpec
}

// invalidShellSelector rejects missing sources and uninspected command tails.
func invalidShellSelector(spec *optionSpec, args []string, idx int, mode byte) bool {
	if spec == &pwshSpec && mode != 0 && (idx == len(args) || args[idx] == "-") {
		return true
	}
	return mode == 'c' && (idx == len(args) || singleShellOperand(spec) && idx+1 != len(args))
}

// dynamicShellSource rejects expansion in any option, option value or script source.
func dynamicShellSource(meta []uint8, idx int) bool {
	for _, m := range sliceMetaRange(meta, 0, idx+1) {
		if m&wordMetaDynamic != 0 {
			return true
		}
	}
	return false
}

// pwshOption accepts only complete selectors and known argument-free switches.
func pwshOption(tok string) (int, byte) {
	opt := strings.ToLower(tok)
	switch opt {
	case "-c", "-command":
		return 1, 'c'
	case "-f", "-file":
		return 1, 'f'
	}
	if strings.HasPrefix(opt, "-") && slices.Contains(pwshSpec.longFlags, opt[1:]) {
		return 1, 0
	}
	return 0, 0
}

// shellOption returns zero width for unknown, ambiguous or competing source flags.
func shellOption(spec *optionSpec, args []string, idx int, mode byte) (int, byte) {
	tok := args[idx]
	if spec == &pwshSpec {
		return pwshOption(tok)
	}
	if strings.HasPrefix(tok, "--") {
		if slices.Contains(spec.longFlags, tok[2:]) {
			return 1, mode
		}
		return 0, 0
	}
	if len(tok) == 2 && strings.ContainsRune(spec.shortReq, rune(tok[1])) {
		if idx+1 >= len(args) || args[idx+1] == "" || !isShellIdentByte(args[idx+1][0], false) {
			return 0, 0
		}
		return 2, mode
	}
	return shellShortFlags(spec, tok, mode)
}

// shellShortFlags accepts only argument-free flags in bundles, with one source selector.
func shellShortFlags(spec *optionSpec, tok string, mode byte) (int, byte) {
	if spec == &fishSpec && (tok[0] != '-' || strings.Contains(tok[:len(tok)-1], "c")) {
		return 0, 0
	}
	for i := 1; i < len(tok); i++ {
		flag := tok[i]
		if !strings.ContainsRune(spec.shortFlags, rune(flag)) {
			return 0, 0
		}
		if flag == 'c' || flag == 's' {
			if mode != 0 || tok[0] != '-' {
				return 0, 0
			}
			mode = flag
		}
	}
	return 1, mode
}

// handleSu checks su options for -c / --command / --session-command across all argument positions.
func (w *shellWorklist) handleSu(args []string, meta []uint8, depth int) bool {
	if hasEnvSplitExpansion(args) || hasBraceMeta(meta) {
		w.matched = "su-dynamic-option"
		return true
	}
	triggered, cmdStr := parseSuCommandOption(args)
	if !triggered {
		return false
	}
	if w.mode == rulePrivilege {
		w.matched = "su"
		return true
	}
	if cmdStr != "" && !w.enqueueRaw(cmdStr, depth+1) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// parseSuCommandOption parses su arguments (options allowed before and after username up to --).
func parseSuCommandOption(args []string) (bool, string) {
	for i := 0; i < len(args) && i < maxLexWords; i++ {
		tok := args[i]
		if tok == "--" {
			return false, ""
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			continue
		}
		if strings.HasPrefix(tok, "--") {
			matched, cmdStr, nextIdx := stepSuLongOption(args, i)
			if matched {
				return true, cmdStr
			}
			i = nextIdx
			continue
		}
		matched, cmdStr, nextIdx := stepSuShortBundle(args, i)
		if matched {
			return true, cmdStr
		}
		i = nextIdx
	}
	return false, ""
}

// stepSuLongOption resolves one long option on su against suSpec.
func stepSuLongOption(args []string, idx int) (bool, string, int) {
	name, val, hasEq := strings.Cut(args[idx][2:], "=")
	canonical, kind, _ := resolveLongOption(suSpec, name)
	if canonical == "command" || canonical == "session-command" {
		if hasEq {
			return true, val, idx
		}
		if idx+1 < len(args) {
			return true, args[idx+1], idx + 1
		}
		return true, "", idx
	}
	if kind == optReq && !hasEq {
		return false, "", idx + 1
	}
	return false, "", idx
}

// stepSuShortBundle scans a single-dash option bundle on su for -c and value-taking flags.
func stepSuShortBundle(args []string, idx int) (bool, string, int) {
	tok := args[idx]
	for j := 1; j < len(tok); j++ {
		ch := tok[j]
		if ch == 'c' {
			if j+1 < len(tok) {
				return true, tok[j+1:], idx
			}
			if idx+1 < len(args) {
				return true, args[idx+1], idx + 1
			}
			return true, "", idx
		}
		if strings.ContainsRune(suSpec.shortReq, rune(ch)) {
			if j+1 == len(tok) {
				return false, "", idx + 1
			}
			return false, "", idx
		}
	}
	return false, "", idx
}

// handleEnv unwraps GNU env options, ENV=VAL assignments, and -S / --split-string splicing.
func (w *shellWorklist) handleEnv(ctx context.Context, args []string, meta []uint8, in shellStdin, depth int) bool {
	base := w.dir
	for i := 0; i < len(args) && i < maxLexWords; i++ {
		tok := args[i]
		if tok == "--" || tok == "-" {
			return w.enqueueAfterEnvAssignments(args, meta, i+1, in, depth)
		}
		if !strings.HasPrefix(tok, "-") {
			return w.enqueueAfterEnvAssignments(args, meta, i, in, depth)
		}
		if strings.Contains(tok, envSplitDollarMarker) || wordMetaAt(meta, i)&wordMetaBrace != 0 {
			w.matched = "env-option-expansion"
			return true
		}
		handled, bad := w.stepEnvOption(ctx, base, args, meta, &i, in, depth)
		if handled {
			return bad
		}
	}
	return false
}

// enqueueAfterEnvAssignments skips post-option NAME=VAL arguments on env and enqueues the command.
func (w *shellWorklist) enqueueAfterEnvAssignments(args []string, meta []uint8, start int, in shellStdin, depth int) bool {
	idx := start
	for idx < len(args) && idx < maxLexWords && strings.Contains(args[idx], "=") {
		idx++
	}
	if w.inspectAssignmentTokens(args[start:idx], sliceMetaRange(meta, start, idx), depth) {
		return true
	}
	pos := min(idx, len(args))
	if !w.enqueueStmtMeta(args[pos:], sliceMeta(meta, pos), in, depth) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// stepEnvOption processes one env option at *idx, handling -S / --split-string splicing.
func (w *shellWorklist) stepEnvOption(ctx context.Context, base string, args []string, meta []uint8, idx *int, in shellStdin, depth int) (bool, bool) {
	tok := args[*idx]
	if strings.HasPrefix(tok, "--") {
		return w.stepEnvLongOption(ctx, base, args, meta, idx, in, depth)
	}
	for j := 1; j < len(tok); j++ {
		ch := tok[j]
		if ch == 'S' {
			rawSplit, rest, restMeta, ok := sliceAttachedOrNextMeta(args, meta, *idx, j+1)
			if !ok {
				return true, false
			}
			return true, w.spliceEnvSplit(rawSplit, rest, restMeta, in, depth)
		}
		if ch == 'C' {
			target, _, _, _ := sliceAttachedOrNextMeta(args, meta, *idx, j+1)
			w.dir = joinConflictDir(ctx, base, target)
		}
		if strings.ContainsRune(wrapperSpecs["env"].shortReq, rune(ch)) {
			if j+1 == len(tok) {
				*idx++
			}
			return false, false
		}
	}
	return false, false
}

// stepEnvLongOption resolves a long option on env, splicing on --split-string or branching on ambiguity.
func (w *shellWorklist) stepEnvLongOption(ctx context.Context, base string, args []string, meta []uint8, idx *int, in shellStdin, depth int) (bool, bool) {
	name, val, hasEq := strings.Cut(args[*idx][2:], "=")
	canonical, kind, ambigReq := resolveLongOption(wrapperSpecs["env"], name)
	if kind == optReq && !hasEq {
		*idx++
		if *idx >= len(args) {
			return true, false
		}
		val = args[*idx]
	}
	switch canonical {
	case "split-string":
		return true, w.spliceEnvSplit(val, args[*idx+1:], sliceMeta(meta, *idx+1), in, depth)
	case "chdir":
		w.dir = joinConflictDir(ctx, base, val)
	}
	if kind == optAmbiguous && ambigReq && !hasEq {
		return true, w.branchAmbiguousEnv(args, meta, *idx, in, depth)
	}
	return false, false
}

// branchAmbiguousEnv explores both 0-arg and 1-arg interpretations of an ambiguous env prefix.
func (w *shellWorklist) branchAmbiguousEnv(args []string, meta []uint8, idx int, in shellStdin, depth int) bool {
	ok1 := w.enqueueWrapperTail("env", args[idx+1:], sliceMeta(meta, idx+1), in, depth)
	ok2 := true
	if idx+2 <= len(args) {
		ok2 = w.enqueueWrapperTail("env", args[idx+2:], sliceMeta(meta, idx+2), in, depth)
	}
	if !ok1 || !ok2 {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// spliceEnvSplit tokenizes rawSplit with GNU env -S rules and splices before rest at depth+1.
func (w *shellWorklist) spliceEnvSplit(rawSplit string, rest []string, restMeta []uint8, in shellStdin, depth int) bool {
	splitTokens, complete := splitEnvString(rawSplit)
	if !complete {
		w.matched = "env-split-incomplete"
		return true
	}
	spliced := make([]string, 0, 1+len(splitTokens)+len(rest))
	spliced = append(spliced, "env")
	spliced = append(spliced, splitTokens...)
	spliced = append(spliced, rest...)
	splicedMeta := make([]uint8, 1+len(splitTokens)+len(rest))
	copy(splicedMeta[1+len(splitTokens):], restMeta)
	if !w.enqueueStmtMeta(spliced, splicedMeta, in, depth+1) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// sliceAttachedOrNextMeta returns the remainder of args[idx] from pos, or args[idx+1], plus remaining args/meta.
func sliceAttachedOrNextMeta(args []string, meta []uint8, idx, pos int) (string, []string, []uint8, bool) {
	if pos < len(args[idx]) {
		return args[idx][pos:], args[idx+1:], sliceMeta(meta, idx+1), true
	}
	if idx+1 < len(args) {
		return args[idx+1], args[idx+2:], sliceMeta(meta, idx+2), true
	}
	return "", nil, nil, false
}

// handleFlock unwraps util-linux flock options, <file>, and exact post-file -c / --command.
func (w *shellWorklist) handleFlock(args []string, meta []uint8, in shellStdin, depth int) bool {
	spec := wrapperSpecs["flock"]
	afterOpts, branched, overflow := w.consumeWrapperOptions("flock", spec, args, meta, in, depth)
	if branched {
		return overflow
	}
	afterFile := afterOpts + 1
	if afterFile >= len(args) {
		return false
	}
	if args[afterFile] == "-c" || args[afterFile] == "--command" {
		if wordMetaAt(meta, afterFile)&wordMetaBrace != 0 {
			w.matched = "flock-brace-option"
			return true
		}
		if afterFile+1 < len(args) && !w.enqueueRaw(args[afterFile+1], depth+1) {
			w.matched = "worklist-bound"
			return true
		}
		return false
	}
	if !w.enqueueStmtMeta(args[afterFile:], sliceMeta(meta, afterFile), in, depth) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// handleGenericWrapper unwraps a wrapper command using its optionSpec and positional count.
func (w *shellWorklist) handleGenericWrapper(prog string, spec optionSpec, args []string, meta []uint8, in shellStdin, depth int) bool {
	afterOpts, branched, overflow := w.consumeWrapperOptions(prog, spec, args, meta, in, depth)
	if branched {
		return overflow
	}
	cmdIdx := afterOpts + spec.positional
	assignStart := cmdIdx
	for spec.allowAssignments && cmdIdx < len(args) && strings.Contains(args[cmdIdx], "=") {
		cmdIdx++
	}
	if assignStart < cmdIdx && w.inspectAssignmentTokens(args[assignStart:cmdIdx], sliceMetaRange(meta, assignStart, cmdIdx), depth) {
		return true
	}
	if cmdIdx >= len(args) {
		return false
	}
	if !w.enqueueStmtMeta(args[cmdIdx:], sliceMeta(meta, cmdIdx), in, depth) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// consumeWrapperOptions advances past wrapper options until -- or first non-option argument.
func (w *shellWorklist) consumeWrapperOptions(prog string, spec optionSpec, args []string, meta []uint8, in shellStdin, depth int) (int, bool, bool) {
	for i := 0; i < len(args) && i < maxLexWords; i++ {
		tok := args[i]
		if tok == "--" {
			return i + 1, false, false
		}
		if w.isBlockedWrapperOptionToken(tok, wordMetaAt(meta, i)) {
			return i, true, true
		}
		skip, stop := classifyNonDashWrapperToken(spec, tok)
		if skip {
			if w.isBlockedWrapperAssign(args, meta, i, depth) {
				return i, true, true
			}
			continue
		}
		if stop {
			return i, false, false
		}
		if branched, overflow := w.advanceDashWrapperOption(prog, spec, args, meta, &i, in, depth); branched {
			return i, true, overflow
		}
	}
	return len(args), false, false
}

// isBlockedWrapperOptionToken refuses wrapper option tokens carrying brace or env -S expansions.
func (w *shellWorklist) isBlockedWrapperOptionToken(tok string, meta uint8) bool {
	if meta&wordMetaBrace != 0 || strings.Contains(tok, envSplitDollarMarker) {
		w.matched = "wrapper-option-expansion"
		return true
	}
	return false
}

// isBlockedWrapperAssign inspects an inline NAME=VAL wrapper token for GIT_CONFIG_* overrides.
func (w *shellWorklist) isBlockedWrapperAssign(args []string, meta []uint8, idx, depth int) bool {
	return strings.Contains(args[idx], "=") && w.inspectAssignmentTokens(args[idx:idx+1], sliceMetaRange(meta, idx, idx+1), depth)
}

// classifyNonDashWrapperToken checks inline assignments, signed numeric flags, and positional boundaries.
func classifyNonDashWrapperToken(spec optionSpec, tok string) (skip, stop bool) {
	if spec.allowAssignments && !strings.HasPrefix(tok, "-") && strings.Contains(tok, "=") {
		return true, false
	}
	if !strings.HasPrefix(tok, "-") || tok == "-" {
		return false, true
	}
	if spec.allowSignedNum && isSignedDigits(tok) {
		return true, false
	}
	return false, false
}

// advanceDashWrapperOption processes one long or short dash option at *idx on a wrapper.
func (w *shellWorklist) advanceDashWrapperOption(prog string, spec optionSpec, args []string, meta []uint8, idx *int, in shellStdin, depth int) (bool, bool) {
	tok := args[*idx]
	if strings.HasPrefix(tok, "--") {
		return w.stepWrapperLongOption(prog, spec, args, meta, idx, in, depth)
	}
	if w.wrapperShortConsumesNext(prog, spec, args, *idx) {
		*idx++
	}
	return false, false
}

// stepWrapperLongOption advances *idx for one long option, branching on mixed-arity ambiguity.
func (w *shellWorklist) stepWrapperLongOption(prog string, spec optionSpec, args []string, meta []uint8, idx *int, in shellStdin, depth int) (bool, bool) {
	name, value, hasEq := strings.Cut(args[*idx][2:], "=")
	canonical, kind, ambigReq := resolveLongOption(spec, name)
	if prog == "systemd-run" {
		w.trackSystemdOption(canonical, value, hasEq, args, *idx)
	}
	if kind == optReq && !hasEq {
		*idx++
		return false, false
	}
	if kind == optAmbiguous && ambigReq && !hasEq {
		ok1 := w.enqueueWrapperTail(prog, args[*idx+1:], sliceMeta(meta, *idx+1), in, depth)
		ok2 := true
		if *idx+2 <= len(args) {
			ok2 = w.enqueueWrapperTail(prog, args[*idx+2:], sliceMeta(meta, *idx+2), in, depth)
		}
		return true, !ok1 || !ok2
	}
	return false, false
}

// enqueueWrapperTail re-enqueues remaining arguments after an ambiguous wrapper flag.
func (w *shellWorklist) enqueueWrapperTail(prog string, tail []string, tailMeta []uint8, in shellStdin, depth int) bool {
	if prog != "" {
		return w.enqueueStmtMeta(append([]string{prog}, tail...), append([]uint8{0}, tailMeta...), in, depth)
	}
	return w.enqueueStmtMeta(tail, tailMeta, in, depth)
}

// trackSystemdOption handles attached and separate directory and environment options.
func (w *shellWorklist) trackSystemdOption(option, value string, attached bool, args []string, idx int) {
	if !attached && idx+1 < len(args) {
		value = args[idx+1]
	}
	switch option {
	case "same-dir", "working-directory", "d":
		w.dir = ""
	case "property", "p":
		if strings.HasPrefix(value, "WorkingDirectory=") {
			w.dir = ""
		}
	case "setenv", "E":
		w.startup = w.startup || slices.Contains(shellStartup, beforeEquals(value))
	}
}

// wrapperShortConsumesNext tracks wrapper flags up to the first option taking a value.
func (w *shellWorklist) wrapperShortConsumesNext(prog string, spec optionSpec, args []string, idx int) bool {
	tok := args[idx]
	for j := 1; j < len(tok); j++ {
		ch := rune(tok[j])
		if prog == "systemd-run" {
			w.trackSystemdOption(tok[j:j+1], tok[j+1:], j+1 < len(tok), args, idx)
		}
		if strings.ContainsRune(spec.shortReq, ch) {
			return j+1 == len(tok)
		}
		if strings.ContainsRune(spec.shortOpt, ch) {
			return false
		}
	}
	return false
}

// isSignedDigits reports whether tok is a negative integer option like nice -10.
func isSignedDigits(tok string) bool {
	return len(tok) > 1 && tok[0] == '-' && allDigits(tok[1:])
}

// beforeEquals returns the substring before '=' or the entire string if '=' is absent.
func beforeEquals(s string) string {
	head, _, _ := strings.Cut(s, "=")
	return head
}

// handleFind extracts -exec, -execdir, -ok and -okdir command spans up to ; or + for inspection.
func (w *shellWorklist) handleFind(args []string, meta []uint8, depth int) bool {
	for i := 0; i < len(args) && i < maxLexWords; i++ {
		if wordMetaAt(meta, i)&wordMetaBrace != 0 && mayExpandFindPredicate(args[i]) {
			w.matched = "find-brace-predicate"
			return true
		}
		if !slices.Contains(findExecPredicates, args[i]) {
			continue
		}
		start := i + 1
		end := findExecEnd(args, start)
		dir := w.dir
		if args[i] == "-execdir" || args[i] == "-okdir" {
			w.dir = ""
		}
		queued := w.enqueueStmtMeta(args[start:end], sliceMetaRange(meta, start, end), shellStdin{}, depth+1)
		w.dir = dir
		if !queued {
			w.matched = "worklist-bound"
			return true
		}
		i = end
	}
	return false
}

// mayExpandFindPredicate checks simple alternatives exactly. For sequences and
// nested expansions only a compatible literal prefix and suffix can hide a launcher.
func mayExpandFindPredicate(word string) bool {
	before, rest, ok := strings.Cut(word, "{")
	if !ok || !findPredicateStart.MatchString(word) {
		return false
	}
	end := strings.LastIndexByte(rest, '}')
	if end < 0 {
		return false
	}
	inside, after := rest[:end], rest[end+1:]
	compound := strings.ContainsAny(inside, "{}") || strings.Contains(inside, "..")
	alternatives := strings.Split(inside, ",")
	for _, pred := range findExecPredicates {
		middle, prefix := strings.CutPrefix(pred, before)
		middle, suffix := strings.CutSuffix(middle, after)
		if prefix && suffix && (compound || slices.Contains(alternatives, middle)) {
			return true
		}
	}
	return false
}

// findExecEnd locates the terminator after a find command predicate.
func findExecEnd(args []string, start int) int {
	end := start
	for end < len(args) && end < maxLexWords && args[end] != ";" && args[end] != "+" {
		end++
	}
	return end
}

// handleBusybox unwraps busybox <applet> <args...> invocations.
func (w *shellWorklist) handleBusybox(args []string, meta []uint8, in shellStdin, depth int) bool {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return false
	}
	if !w.enqueueStmtMeta(args, meta, in, depth+1) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// handleGit evaluates Git global options (-c alias.*, pull.twohead, --config-env), shell subcommands and conflict flags.
func (w *shellWorklist) handleGit(args []string, meta []uint8, depth int) bool {
	if hasEnvSplitExpansion(args) {
		if w.mode == ruleConflict {
			return true
		}
		w.matched = "git-env-split"
		return true
	}
	subIdx, sub, hit := w.scanGitGlobalForRules(args, meta, depth)
	if hit {
		return true
	}
	if sub == "" {
		return false
	}
	subArgs := args[subIdx:]
	subMeta := sliceMeta(meta, subIdx)
	if w.inspectGitShellSubcommand(sub, subArgs, subMeta, depth) {
		return true
	}
	if w.mode != ruleConflict {
		return false
	}
	triggered, _, _ := parseConflictSubcommandMeta(sub, subArgs, subMeta)
	return triggered
}

// scanGitGlobalForRules walks git global options, checking config overrides, braces and budget limits.
func (w *shellWorklist) scanGitGlobalForRules(args []string, meta []uint8, depth int) (int, string, bool) {
	steps := 0
	for i := 0; i < len(args); i++ {
		if steps >= maxConflictTokens {
			return len(args), conflictExhaustedSub, w.mode == ruleConflict
		}
		steps++
		if wordMetaAt(meta, i)&wordMetaBrace != 0 {
			w.matched = "git-brace-option"
			return len(args), "", true
		}
		tok := args[i]
		if tok == "--" {
			if i+1 < len(args) {
				return i + 2, args[i+1], wordMetaAt(meta, i+1)&wordMetaBrace != 0
			}
			return len(args), "", false
		}
		if !strings.HasPrefix(tok, "-") || tok == "-" {
			return i + 1, tok, false
		}
		nextIdx, hit := w.stepGitGlobalRuleOption(args, meta, i, depth)
		if hit {
			return len(args), "", true
		}
		i = nextIdx
	}
	return len(args), "", false
}

// stepGitGlobalRuleOption advances past one long or short git global option while checking -c and --config-env.
func (w *shellWorklist) stepGitGlobalRuleOption(args []string, meta []uint8, idx, depth int) (int, bool) {
	tok := args[idx]
	if strings.HasPrefix(tok, "--") {
		return w.stepGitGlobalRuleLong(args, meta, idx)
	}
	for j := 1; j < len(tok); j++ {
		switch tok[j] {
		case 'C':
			nextIdx, _, _ := consumeGitGlobalBundleValue(args, idx, j+1)
			return nextIdx, false
		case 'c':
			nextIdx, kv, bad := consumeGitGlobalBundleValue(args, idx, j+1)
			dyn := wordMetaAt(meta, nextIdx)&wordMetaDynamic != 0 || wordMetaAt(meta, nextIdx)&wordMetaBrace != 0
			return nextIdx, (bad && w.mode == ruleConflict) || w.inspectGitConfigPairForRules(kv, dyn, depth)
		}
	}
	return idx, false
}

// stepGitGlobalRuleLong checks long git global options, inspecting --config-env overrides.
func (w *shellWorklist) stepGitGlobalRuleLong(args []string, meta []uint8, idx int) (int, bool) {
	name, val, hasEq := strings.Cut(args[idx][2:], "=")
	canonical, kind, _ := resolveLongOption(gitGlobalSpec, name)
	if canonical == "config-env" {
		if hasEq {
			return idx, w.inspectGitConfigEnvForRules(val, wordMetaAt(meta, idx)&wordMetaDynamic != 0)
		}
		if idx+1 >= len(args) {
			return idx, w.mode == ruleConflict
		}
		dyn := wordMetaAt(meta, idx+1)&wordMetaDynamic != 0 || wordMetaAt(meta, idx+1)&wordMetaBrace != 0
		return idx + 1, w.inspectGitConfigEnvForRules(args[idx+1], dyn)
	}
	if kind == optReq && !hasEq {
		return min(idx+1, len(args)-1), false
	}
	return idx, false
}

// inspectGitConfigPairForRules evaluates a git -c KEY=VAL override for alias commands and pull.twohead=ours.
func (w *shellWorklist) inspectGitConfigPairForRules(kv string, dyn bool, depth int) bool {
	key, val, hasEq := strings.Cut(kv, "=")
	lower := strings.ToLower(strings.TrimSpace(key))
	if strings.HasPrefix(lower, "alias.") {
		if !hasEq || dyn {
			w.matched = "git-alias-dynamic"
			return true
		}
		target := "git " + val
		if strings.HasPrefix(val, "!") {
			target = val[1:]
		}
		if !w.enqueueRaw(target, depth+1) {
			w.matched = "worklist-bound"
			return true
		}
		return false
	}
	if w.mode == ruleConflict && lower == "pull.twohead" {
		return !hasEq || dyn || strings.EqualFold(strings.TrimSpace(val), "ours")
	}
	return false
}

// inspectGitConfigEnvForRules evaluates git --config-env=KEY=ENVVAR overrides.
func (w *shellWorklist) inspectGitConfigEnvForRules(kv string, dyn bool) bool {
	if dyn {
		w.matched = "git-config-env-dynamic"
		return true
	}
	key, _, hasEq := strings.Cut(kv, "=")
	lower := strings.ToLower(strings.TrimSpace(key))
	if strings.HasPrefix(lower, "alias.") {
		w.matched = "git-config-env-alias"
		return true
	}
	return w.mode == ruleConflict && (!hasEq || isConflictGitConfigKey(lower))
}

// inspectGitShellSubcommand enqueues shell commands carried by git rebase -x/--exec, submodule foreach, and bisect run.
func (w *shellWorklist) inspectGitShellSubcommand(sub string, args []string, meta []uint8, depth int) bool {
	switch sub {
	case "rebase":
		return w.enqueueRebaseExecCommands(args, depth)
	case "submodule":
		return w.enqueueSubmoduleForeach(args, meta, depth)
	case "bisect":
		if wordMetaAt(meta, 0)&wordMetaBrace != 0 {
			w.matched = "bisect-brace-command"
			return true
		}
		if len(args) > 1 && args[0] == "run" && !w.enqueueStmtMeta(args[1:], sliceMeta(meta, 1), shellStdin{}, depth+1) {
			w.matched = "worklist-bound"
			return true
		}
	}
	return false
}

// enqueueRebaseExecCommands extracts -x and --exec shell command strings from git rebase arguments.
func (w *shellWorklist) enqueueRebaseExecCommands(args []string, depth int) bool {
	spec := gitSubcommandSpecs["rebase"]
	for i := 0; i < len(args) && i < maxConflictTokens; i++ {
		tok := args[i]
		if tok == "--" {
			return false
		}
		if strings.HasPrefix(tok, "--") {
			if w.stepRebaseLongExec(spec, args, &i, depth) {
				return true
			}
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 && w.stepRebaseShortExec(spec, args, &i, depth) {
			return true
		}
	}
	return false
}

// stepRebaseLongExec inspects one long option on git rebase for --exec.
func (w *shellWorklist) stepRebaseLongExec(spec optionSpec, args []string, idx *int, depth int) bool {
	name, val, hasEq := strings.Cut(args[*idx][2:], "=")
	canonical, kind, _ := resolveLongOption(spec, name)
	if canonical == "exec" {
		cmd := val
		if !hasEq {
			if *idx+1 >= len(args) {
				return false
			}
			*idx++
			cmd = args[*idx]
		}
		if !w.enqueueRaw(cmd, depth+1) {
			w.matched = "worklist-bound"
			return true
		}
		return false
	}
	if kind == optReq && !hasEq {
		*idx++
	}
	return false
}

// stepRebaseShortExec inspects one short option bundle on git rebase for -x.
func (w *shellWorklist) stepRebaseShortExec(spec optionSpec, args []string, idx *int, depth int) bool {
	tok := args[*idx]
	for j := 1; j < len(tok); j++ {
		ch := tok[j]
		if ch == 'x' {
			return w.enqueueAttachedOrNextRaw(args, idx, j+1, depth)
		}
		if strings.ContainsRune(spec.shortReq, rune(ch)) {
			if j+1 == len(tok) {
				*idx++
			}
			return false
		}
	}
	return false
}

// enqueueAttachedOrNextRaw consumes an attached tail or args[*idx+1] and enqueues it as raw shell.
func (w *shellWorklist) enqueueAttachedOrNextRaw(args []string, idx *int, pos, depth int) bool {
	cmd := args[*idx][pos:]
	if cmd == "" {
		if *idx+1 >= len(args) {
			return false
		}
		*idx++
		cmd = args[*idx]
	}
	if !w.enqueueRaw(cmd, depth+1) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// enqueueSubmoduleForeach extracts the shell command passed to git submodule foreach.
func (w *shellWorklist) enqueueSubmoduleForeach(args []string, meta []uint8, depth int) bool {
	idx := skipDashFlags(args, 0, false)
	if hasBraceMeta(sliceMetaRange(meta, 0, idx+1)) {
		w.matched = "submodule-brace-command"
		return true
	}
	if idx >= len(args) || args[idx] != "foreach" {
		return false
	}
	cmdStart := skipDashFlags(args, idx+1, true)
	if cmdStart < len(args) && !w.enqueueRaw(strings.Join(args[cmdStart:], " "), depth+1) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// skipDashFlags advances past leading '-' options up to maxConflictTokens, optionally consuming '--'.
func skipDashFlags(args []string, start int, consumeSep bool) int {
	idx := start
	for idx < len(args) && idx < maxConflictTokens && strings.HasPrefix(args[idx], "-") {
		if consumeSep && args[idx] == "--" {
			return idx + 1
		}
		idx++
	}
	return idx
}

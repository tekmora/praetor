// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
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
		"!", "{", "if", "then", "else", "elif", "while", "until", "do", "coproc",
	}
	posixShellPrograms = []string{
		"sh", "bash", "dash", "ash", "ksh", "zsh", "mksh",
	}
	directPrivilegePrograms = []string{
		"sudo", "doas", "pkexec", "run0",
	}
	conflictSubcommandNames = []string{
		"checkout", "restore", "merge", "pull", "rebase", "cherry-pick", "revert",
	}
	quoteStripReplacer = strings.NewReplacer(
		"\\\r\n", "",
		"\\\n", "",
		"'", "",
		"\"", "",
		"\\", "",
	)
)

type shellWorkItem struct {
	argv  []string
	raw   string
	depth int
	isRaw bool
}

type shellWorklist struct {
	mode    shellRuleMode
	items   []shellWorkItem
	matched string
}

// matchesConflictSide reports whether rawCommand invokes whole-side Git conflict resolution.
func matchesConflictSide(rawCommand string) bool {
	if !mayMatchConflictSide(rawCommand) {
		return false
	}
	wl := shellWorklist{
		mode:  ruleConflict,
		items: []shellWorkItem{{raw: rawCommand, isRaw: true, depth: 0}},
	}
	return wl.run()
}

// matchesPrivilegeCommand reports whether rawCommand invokes a privilege escalation command.
func matchesPrivilegeCommand(rawCommand string) bool {
	return matchedPrivilegeProgram(rawCommand) != ""
}

// matchedPrivilegeProgram returns the privilege escalator name matched in rawCommand, or "".
func matchedPrivilegeProgram(rawCommand string) string {
	if !mayMatchPrivilegeCommand(rawCommand) {
		return ""
	}
	wl := shellWorklist{
		mode:  rulePrivilege,
		items: []shellWorkItem{{raw: rawCommand, isRaw: true, depth: 0}},
	}
	if wl.run() {
		return wl.matched
	}
	return ""
}

// argvListMatchesConflict evaluates pre-split argv commands for conflict-side Git invocations.
func argvListMatchesConflict(cmds [][]string) bool {
	wl := shellWorklist{mode: ruleConflict}
	for i := 0; i < len(cmds) && len(wl.items) < maxShellWorkItems; i++ {
		wl.items = append(wl.items, shellWorkItem{argv: cmds[i], depth: 0})
	}
	return wl.run()
}

// mayMatchConflictSide applies a fast unquoted-substring prefilter before invoking the shell parser.
func mayMatchConflictSide(raw string) bool {
	flat := quoteStripReplacer.Replace(raw)
	if hasShellNestTrigger(raw, flat) {
		return true
	}
	if !strings.Contains(flat, "git") {
		return false
	}
	for _, sub := range conflictSubcommandNames {
		if strings.Contains(flat, sub) {
			return true
		}
	}
	return false
}

// mayMatchPrivilegeCommand applies a fast unquoted-substring prefilter for privilege escalators.
func mayMatchPrivilegeCommand(raw string) bool {
	flat := quoteStripReplacer.Replace(raw)
	if hasShellNestTrigger(raw, flat) {
		return true
	}
	for _, name := range []string{"doas", "pkexec", "run0", "su"} {
		if strings.Contains(flat, name) {
			return true
		}
	}
	return false
}

// hasShellNestTrigger reports whether raw or quote-stripped flat may invoke nested command lexing.
func hasShellNestTrigger(raw, flat string) bool {
	if strings.Contains(raw, "$'") {
		return true
	}
	for _, kw := range []string{"eval", "sh", "flock"} {
		if strings.Contains(flat, kw) {
			return true
		}
	}
	return strings.Contains(flat, "env") && (strings.Contains(flat, "S") || strings.Contains(flat, "--s"))
}

// run processes the bounded iterative worklist without recursion (HISS-01).
func (w *shellWorklist) run() bool {
	for head := 0; head < len(w.items) && head < maxShellWorkItems; head++ {
		item := w.items[head]
		if item.depth > MaxShellNestDepth {
			w.matched = "nested-shell-depth"
			return true
		}
		if item.isRaw {
			if !w.expandRawItem(item) {
				w.matched = "worklist-bound"
				return true
			}
			continue
		}
		if w.inspectArgv(item.argv, item.depth) {
			return true
		}
	}
	return false
}

// expandRawItem lexes item.raw and enqueues its extracted simple commands at item.depth.
func (w *shellWorklist) expandRawItem(item shellWorkItem) bool {
	cmds, _ := LexShellCommands(item.raw)
	for i := 0; i < len(cmds); i++ {
		if !w.enqueueArgv(cmds[i], item.depth) {
			return false
		}
	}
	return true
}

// enqueueArgv appends a non-empty argv item or returns false when the worklist bound is exceeded.
func (w *shellWorklist) enqueueArgv(argv []string, depth int) bool {
	if len(argv) == 0 {
		return true
	}
	if len(w.items) >= maxShellWorkItems {
		return false
	}
	w.items = append(w.items, shellWorkItem{argv: argv, depth: depth})
	return true
}

// enqueueRaw appends a nested raw shell string at depth or returns false on worklist overflow.
func (w *shellWorklist) enqueueRaw(raw string, depth int) bool {
	if len(w.items) >= maxShellWorkItems {
		return false
	}
	w.items = append(w.items, shellWorkItem{raw: raw, depth: depth, isRaw: true})
	return true
}

// inspectArgv strips leading assignments/keywords and evaluates one simple command argv.
func (w *shellWorklist) inspectArgv(words []string, depth int) bool {
	idx := skipShellCommandPrelude(words)
	if idx >= len(words) {
		return false
	}
	prog := commandName(words[idx])
	args := words[idx+1:]
	if slices.Contains(directPrivilegePrograms, prog) {
		if w.mode == rulePrivilege {
			w.matched = prog
			return true
		}
	}
	return w.dispatchProgram(prog, args, depth)
}

// dispatchProgram routes prog to nested shell, su, git, env, flock or generic wrapper handlers.
func (w *shellWorklist) dispatchProgram(prog string, args []string, depth int) bool {
	switch {
	case prog == "eval":
		return w.handleEval(args, depth)
	case slices.Contains(posixShellPrograms, prog):
		return w.handlePosixShell(args, depth)
	case prog == "su":
		return w.handleSu(args, depth)
	case isConflictGitProgram(prog):
		return w.mode == ruleConflict && gitArgvTriggersConflict(args)
	case prog == "env":
		return w.handleEnv(args, depth)
	case prog == "flock":
		return w.handleFlock(args, depth)
	default:
		spec, ok := wrapperSpecs[prog]
		if !ok {
			return false
		}
		return w.handleGenericWrapper(prog, spec, args, depth)
	}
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

// handlePosixShell parses sh/bash options and re-lexes the -c command operand at depth+1.
func (w *shellWorklist) handlePosixShell(args []string, depth int) bool {
	cmdStr, ok := extractShellDashC(args)
	if !ok {
		return false
	}
	if !w.enqueueRaw(cmdStr, depth+1) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// extractShellDashC scans POSIX/Bash shell options and returns the -c command string when present.
func extractShellDashC(args []string) (string, bool) {
	sawC := false
	for i := 0; i < len(args) && i < maxLexWords; {
		tok := args[i]
		if tok == "--" || tok == "-" {
			return pickShellDashCOperand(args, i+1, sawC)
		}
		nextIdx, nextSawC, isOpt := stepShellOptionToken(args, i, sawC)
		if !isOpt {
			return pickShellDashCOperand(args, i, sawC)
		}
		i, sawC = nextIdx, nextSawC
	}
	return "", false
}

// stepShellOptionToken consumes one long or short sh/bash option at idx and updates sawC.
func stepShellOptionToken(args []string, idx int, sawC bool) (int, bool, bool) {
	tok := args[idx]
	if strings.HasPrefix(tok, "--") {
		_, kind, _ := resolveLongOption(shellSpec, beforeEquals(tok[2:]))
		if kind == optReq && !strings.Contains(tok, "=") {
			return idx + 2, sawC, true
		}
		return idx + 1, sawC, true
	}
	if len(tok) > 1 && (tok[0] == '-' || tok[0] == '+') {
		hasC, consumes := scanShellShortBundle(tok)
		nextSawC := sawC || (tok[0] == '-' && hasC)
		if consumes {
			return idx + 2, nextSawC, true
		}
		return idx + 1, nextSawC, true
	}
	return idx, sawC, false
}

// scanShellShortBundle scans a single-dash or single-plus shell option bundle for -c and -o/-O.
func scanShellShortBundle(tok string) (hasC bool, consumesNext bool) {
	for j := 1; j < len(tok); j++ {
		ch := tok[j]
		if ch == 'c' {
			hasC = true
			continue
		}
		if strings.ContainsRune(shellSpec.shortReq, rune(ch)) {
			return hasC, j+1 == len(tok)
		}
	}
	return hasC, false
}

// pickShellDashCOperand returns args[idx] when -c was active and an operand remains.
func pickShellDashCOperand(args []string, idx int, sawC bool) (string, bool) {
	if !sawC || idx >= len(args) {
		return "", false
	}
	return args[idx], true
}

// handleSu checks su options for -c / --command / --session-command across all argument positions.
func (w *shellWorklist) handleSu(args []string, depth int) bool {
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
func (w *shellWorklist) handleEnv(args []string, depth int) bool {
	spec := wrapperSpecs["env"]
	for i := 0; i < len(args) && i < maxLexWords; i++ {
		tok := args[i]
		if tok == "--" || tok == "-" {
			return w.enqueueAfterEnvAssignments(args, i+1, depth)
		}
		if !strings.HasPrefix(tok, "-") {
			return w.enqueueAfterEnvAssignments(args, i, depth)
		}
		handled, bad := w.stepEnvOption(spec, args, &i, depth)
		if handled {
			return bad
		}
	}
	return false
}

// enqueueAfterEnvAssignments skips post-option NAME=VAL arguments on env and enqueues the command.
func (w *shellWorklist) enqueueAfterEnvAssignments(args []string, idx, depth int) bool {
	for idx < len(args) && idx < maxLexWords && strings.Contains(args[idx], "=") {
		idx++
	}
	if !w.enqueueArgv(args[min(idx, len(args)):], depth) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// stepEnvOption processes one env option at *idx, handling -S / --split-string splicing.
func (w *shellWorklist) stepEnvOption(spec optionSpec, args []string, idx *int, depth int) (bool, bool) {
	tok := args[*idx]
	if strings.HasPrefix(tok, "--") {
		return w.stepEnvLongOption(spec, args, idx, depth)
	}
	for j := 1; j < len(tok); j++ {
		ch := tok[j]
		if ch == 'S' {
			rawSplit, rest, ok := sliceAttachedOrNext(args, *idx, j+1)
			if !ok {
				return true, false
			}
			return true, w.spliceEnvSplit(rawSplit, rest, depth)
		}
		if strings.ContainsRune(spec.shortReq, rune(ch)) {
			if j+1 == len(tok) {
				*idx++
			}
			return false, false
		}
	}
	return false, false
}

// stepEnvLongOption resolves a long option on env, splicing on --split-string or branching on ambiguity.
func (w *shellWorklist) stepEnvLongOption(spec optionSpec, args []string, idx *int, depth int) (bool, bool) {
	name, val, hasEq := strings.Cut(args[*idx][2:], "=")
	canonical, kind, ambigReq := resolveLongOption(spec, name)
	if canonical == "split-string" {
		if hasEq {
			return true, w.spliceEnvSplit(val, args[*idx+1:], depth)
		}
		if *idx+1 >= len(args) {
			return true, false
		}
		return true, w.spliceEnvSplit(args[*idx+1], args[*idx+2:], depth)
	}
	if kind == optReq && !hasEq {
		*idx++
		return false, false
	}
	if kind == optAmbiguous && ambigReq && !hasEq {
		return true, w.branchAmbiguousEnv(args, *idx, depth)
	}
	return false, false
}

// branchAmbiguousEnv explores both 0-arg and 1-arg interpretations of an ambiguous env prefix.
func (w *shellWorklist) branchAmbiguousEnv(args []string, idx, depth int) bool {
	ok1 := w.enqueueArgv(append([]string{"env"}, args[idx+1:]...), depth)
	ok2 := true
	if idx+2 <= len(args) {
		ok2 = w.enqueueArgv(append([]string{"env"}, args[idx+2:]...), depth)
	}
	if !ok1 || !ok2 {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// spliceEnvSplit tokenizes rawSplit with GNU env -S rules and splices before rest at depth+1.
func (w *shellWorklist) spliceEnvSplit(rawSplit string, rest []string, depth int) bool {
	splitTokens, _ := splitEnvString(rawSplit)
	spliced := make([]string, 0, len(splitTokens)+len(rest))
	spliced = append(spliced, splitTokens...)
	spliced = append(spliced, rest...)
	if !w.enqueueArgv(append([]string{"env"}, spliced...), depth+1) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// sliceAttachedOrNext returns the remainder of args[idx] from pos, or args[idx+1], plus remaining args.
func sliceAttachedOrNext(args []string, idx, pos int) (string, []string, bool) {
	if pos < len(args[idx]) {
		return args[idx][pos:], args[idx+1:], true
	}
	if idx+1 < len(args) {
		return args[idx+1], args[idx+2:], true
	}
	return "", nil, false
}

// handleFlock unwraps util-linux flock options, <file>, and exact post-file -c / --command.
func (w *shellWorklist) handleFlock(args []string, depth int) bool {
	spec := wrapperSpecs["flock"]
	afterOpts, branched, overflow := w.consumeWrapperOptions("flock", spec, args, depth)
	if branched {
		return overflow
	}
	if afterOpts >= len(args) {
		return false
	}
	afterFile := afterOpts + 1
	if afterFile >= len(args) {
		return false
	}
	if args[afterFile] == "-c" || args[afterFile] == "--command" {
		if afterFile+1 < len(args) && !w.enqueueRaw(args[afterFile+1], depth+1) {
			w.matched = "worklist-bound"
			return true
		}
		return false
	}
	if !w.enqueueArgv(args[afterFile:], depth) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// handleGenericWrapper unwraps a wrapper command using its optionSpec and positional count.
func (w *shellWorklist) handleGenericWrapper(prog string, spec optionSpec, args []string, depth int) bool {
	afterOpts, branched, overflow := w.consumeWrapperOptions(prog, spec, args, depth)
	if branched {
		return overflow
	}
	cmdIdx := afterOpts + spec.positional
	for spec.allowAssignments && cmdIdx < len(args) && strings.Contains(args[cmdIdx], "=") {
		cmdIdx++
	}
	if cmdIdx >= len(args) {
		return false
	}
	if !w.enqueueArgv(args[cmdIdx:], depth) {
		w.matched = "worklist-bound"
		return true
	}
	return false
}

// consumeWrapperOptions advances past wrapper options until -- or first non-option argument.
func (w *shellWorklist) consumeWrapperOptions(prog string, spec optionSpec, args []string, depth int) (int, bool, bool) {
	for i := 0; i < len(args) && i < maxLexWords; i++ {
		tok := args[i]
		if tok == "--" {
			return i + 1, false, false
		}
		skip, stop := classifyNonDashWrapperToken(spec, tok)
		if skip {
			continue
		}
		if stop {
			return i, false, false
		}
		branched, overflow := w.advanceDashWrapperOption(prog, spec, args, &i, depth)
		if branched {
			return i, true, overflow
		}
	}
	return len(args), false, false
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
func (w *shellWorklist) advanceDashWrapperOption(prog string, spec optionSpec, args []string, idx *int, depth int) (bool, bool) {
	tok := args[*idx]
	if strings.HasPrefix(tok, "--") {
		return w.stepWrapperLongOption(prog, spec, args, idx, depth)
	}
	if wrapperShortConsumesNext(spec, tok) {
		*idx++
	}
	return false, false
}

// stepWrapperLongOption advances *idx for one long option, branching on mixed-arity ambiguity.
func (w *shellWorklist) stepWrapperLongOption(prog string, spec optionSpec, args []string, idx *int, depth int) (bool, bool) {
	name, _, hasEq := strings.Cut(args[*idx][2:], "=")
	_, kind, ambigReq := resolveLongOption(spec, name)
	if kind == optReq && !hasEq {
		*idx++
		return false, false
	}
	if kind == optAmbiguous && ambigReq && !hasEq {
		ok1 := w.enqueueWrapperTail(prog, args[*idx+1:], depth)
		ok2 := true
		if *idx+2 <= len(args) {
			ok2 = w.enqueueWrapperTail(prog, args[*idx+2:], depth)
		}
		return true, !ok1 || !ok2
	}
	return false, false
}

// enqueueWrapperTail re-enqueues remaining arguments after an ambiguous wrapper flag.
func (w *shellWorklist) enqueueWrapperTail(prog string, tail []string, depth int) bool {
	if prog != "" {
		return w.enqueueArgv(append([]string{prog}, tail...), depth)
	}
	return w.enqueueArgv(tail, depth)
}

// wrapperShortConsumesNext scans a short option bundle and reports whether it consumes args[i+1].
func wrapperShortConsumesNext(spec optionSpec, tok string) bool {
	for j := 1; j < len(tok); j++ {
		ch := rune(tok[j])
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

// gitArgvTriggersConflict reports whether git args invoke a conflict-side subcommand flag.
func gitArgvTriggersConflict(args []string) bool {
	sub, subArgs, _, _ := parseGitConflictGlobal(args, "")
	triggered, _, _ := parseConflictSubcommand(sub, subArgs)
	return triggered
}

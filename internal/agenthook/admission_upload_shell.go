// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxUploadPathEntries  = 4096
	executablePrefixBytes = 4096
)

var uploadLaunchers = map[string]wrapperSpec{
	"sudo": {values: []string{"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
		"-C", "--close-from", "-D", "--chdir", "-R", "--chroot", "-T", "--command-timeout", "-r", "--role", "-t", "--type"}},
	"doas":   {values: []string{"-u", "-C"}},
	"run0":   {values: []string{"--user", "--group", "--chdir", "--property", "-p", "--unit", "--description", "--slice", "--setenv", "-E"}},
	"pkexec": {values: []string{"--user"}},
}

// inspectShell routes the invoked command to the appropriate nested shell source reader.
func (s *uploadScan) inspectShell(ctx context.Context, step pushJudgement, words []hiss.ShellCodeWord, input uploadInput) string {
	path := effectiveUploadPath(input)
	location := uploadLocation{dir: step.workDir, host: step.apiHost, path: &path}
	args := words[1:]
	switch step.name {
	case "eval":
		return s.inspectEval(location, args)
	case ".", "source":
		return s.inspectSourcedScript(ctx, location, args, input)
	case "env":
		return s.inspectEnvSplit(location, args)
	default:
		if isUploadShell(step.name) {
			return s.inspectShellOperand(ctx, location, args, input)
		}
		return s.inspectExecutable(ctx, location, words, input)
	}
}

// inspectSourcedScript resolves a sourced filename via PATH then cwd when bare, or relative to cwd when slashed.
func (s *uploadScan) inspectSourcedScript(ctx context.Context, location uploadLocation, args []hiss.ShellCodeWord, input uploadInput) string {
	operand, ok := sourcedOperand(args)
	if !ok {
		return ""
	}
	name := operand.Value
	if operand.Expansion {
		return uploadUnreadable(fmt.Sprintf("shell script path %q must be literal and contain no parent component", name))
	}
	if hasPathSeparator(name) {
		return s.inspectScript(ctx, location, name, true, input)
	}
	return s.inspectBareSourcedScript(ctx, location, name, input)
}

// sourcedOperand returns the filename argument passed to "." or "source", skipping an optional "--".
func sourcedOperand(args []hiss.ShellCodeWord) (hiss.ShellCodeWord, bool) {
	if len(args) > 0 && args[0].Value == "--" && !args[0].Expansion {
		args = args[1:]
	}
	if len(args) == 0 {
		return hiss.ShellCodeWord{}, false
	}
	return args[0], true
}

// hasPathSeparator reports whether name contains a forward slash or the host path separator.
func hasPathSeparator(name string) bool {
	return strings.ContainsRune(name, '/') || strings.ContainsRune(name, filepath.Separator)
}

// inspectBareSourcedScript searches the effective PATH and then the working directory for a bare sourced filename.
func (s *uploadScan) inspectBareSourcedScript(ctx context.Context, location uploadLocation, name string, input uploadInput) string {
	if name == "" || name == "." || name == ".." || hasUnresolvedTargetSyntax(name) {
		return uploadUnreadable(fmt.Sprintf("shell script path %q must be literal and contain no parent component", name))
	}
	pathState := effectiveUploadPath(input)
	if !pathState.literal {
		return uploadUnreadable(fmt.Sprintf("resolve shell script %q: PATH is not literal", name))
	}
	resolved, found, err := lookupUploadPathEntry(ctx, location.dir, pathState, name, false)
	if err != nil {
		return uploadUnreadable(fmt.Sprintf("resolve shell script %q: %v", name, err))
	}
	if found {
		return s.inspectScript(ctx, location, resolved, true, input)
	}
	return s.inspectScript(ctx, location, name, true, input)
}

// inspectEval schedules the materialized literal arguments that eval joins with spaces.
func (s *uploadScan) inspectEval(location uploadLocation, args []hiss.ShellCodeWord) string {
	return s.inspectLiteralSource(location, args, strings.Join(uploadValues(args), " "), "eval")
}

// inspectLiteralSource refuses visible uploads with unresolved expansion and schedules literal shell text.
func (s *uploadScan) inspectLiteralSource(location uploadLocation, args []hiss.ShellCodeWord, text, kind string) string {
	if slices.ContainsFunc(args, expandsUploadWord) {
		if mentionsUpload(text) || slices.ContainsFunc(strings.Fields(text), isGitUpload) {
			return uploadUnreadable(kind + " input depends on shell expansion")
		}
		return ""
	}
	return s.enqueue(location, text)
}

// expandsUploadWord reports whether the shared shell reader found a runtime expansion.
func expandsUploadWord(word hiss.ShellCodeWord) bool {
	return word.Expansion
}

// isUploadShell recognizes interpreters whose operands use shell command syntax.
func isUploadShell(name string) bool {
	return slices.Contains([]string{"bash", "sh", "dash", "ash", "zsh", "ksh", "mksh", "fish"}, name)
}

// inspectShellOperand schedules inline text, reads stdin, or opens the script actually passed to the shell.
func (s *uploadScan) inspectShellOperand(ctx context.Context, location uploadLocation, args []hiss.ShellCodeWord, input uploadInput) string {
	index, inline := shellOperand(uploadValues(args))
	switch {
	case inline && index < len(args):
		return s.inspectLiteralSource(location, args[index:index+1], args[index].Value, "shell -c")
	case index >= len(args):
		return s.inspectShellInput(location, input)
	default:
		if args[index].Expansion {
			return uploadUnreadable(fmt.Sprintf("shell script path %q must be literal and contain no parent component", args[index].Value))
		}
		return s.inspectScript(ctx, location, args[index].Value, true, input)
	}
}

// shellOperand locates the command text or a script operand, using len(args) for stdin.
func shellOperand(args []string) (int, bool) {
	stdin := false
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return shellFileIndex(args, i+1, stdin), false
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			return shellFileIndex(args, i, stdin), false
		case slices.Contains([]string{"--rcfile", "--init-file", "-o", "-O"}, arg):
			i++
		case strings.HasPrefix(arg, "--"):
		case strings.ContainsRune(arg[1:], 'c'):
			return i + 1, true
		default:
			stdin = stdin || strings.ContainsRune(arg[1:], 's')
		}
	}
	return len(args), false
}

// shellFileIndex distinguishes named script operands from stdin, including after --.
func shellFileIndex(args []string, index int, stdin bool) int {
	if stdin || index >= len(args) || args[index] == "-" {
		return len(args)
	}
	return index
}

// inspectExecutable checks a command path or a PATH entry, and refuses visible uploads behind opaque launchers.
func (s *uploadScan) inspectExecutable(ctx context.Context, location uploadLocation, words []hiss.ShellCodeWord, input uploadInput) string {
	name := words[0].Value
	if opaqueUploadLauncher(commandName(name), words[1:]) {
		return uploadUnreadable("Git upload behind an unrecognized launcher")
	}
	if hasPathSeparator(name) {
		if words[0].Expansion {
			return uploadUnreadable(fmt.Sprintf("shell script path %q must be literal and contain no parent component", name))
		}
		return s.inspectScript(ctx, location, name, false, input)
	}
	if words[0].Expansion || shellBuiltin(name) || name == "gh" || hasUnresolvedTargetSyntax(name) {
		return ""
	}
	return s.inspectPathExecutable(ctx, location, name, input)
}

// inspectPathExecutable scans a bare command using the effective command PATH, refusing non-literal PATH values.
func (s *uploadScan) inspectPathExecutable(ctx context.Context, location uploadLocation, name string, input uploadInput) string {
	pathState := effectiveUploadPath(input)
	if !pathState.literal {
		return uploadUnreadable(fmt.Sprintf("resolve executable %q: PATH is not literal", name))
	}
	resolved, found, err := lookupUploadPathEntry(ctx, location.dir, pathState, name, true)
	if err != nil {
		return uploadUnreadable(fmt.Sprintf("resolve executable %q: %v", name, err))
	}
	if !found {
		return ""
	}
	return s.inspectScript(ctx, location, resolved, false, input)
}

// opaqueUploadLauncher identifies a non-data command with a literal Git upload argument sequence.
func opaqueUploadLauncher(name string, args []hiss.ShellCodeWord) bool {
	return !shellBuiltin(name) && !uploadDataCommand(name) && containsUploadInvocation(uploadValues(args))
}

// shellBuiltin recognizes command names resolved by the shell before searching PATH.
func shellBuiltin(name string) bool {
	switch name {
	case ":", "alias", "bg", "break", "cd", "continue", "declare", "dirs", "disown", "echo", "enable",
		"exit", "export", "false", "fc", "fg", "getopts", "hash", "help", "history", "jobs", "kill",
		"let", "local", "logout", "mapfile", "popd", "printf", "pushd", "pwd", "read", "readarray",
		"readonly", "return", "set", "shift", "shopt", "test", "times", "trap", "true", "type",
		"typeset", "ulimit", "umask", "unalias", "unset", "wait", "[", "[[":
		return true
	default:
		return false
	}
}

// uploadDataCommand recognizes common commands that take program-shaped text as data.
func uploadDataCommand(name string) bool {
	return slices.Contains([]string{"cat", "grep", "head", "tail", "less", "more", "post"}, name)
}

// containsUploadInvocation recognizes separate Git program and subcommand words in an opaque launcher.
func containsUploadInvocation(args []string) bool {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		program := commandName(args[i])
		if program == "git-push" || program == "git-send-pack" {
			return true
		}
		if program == "git" && slices.ContainsFunc(args[i+1:], isGitUpload) {
			return true
		}
	}
	return false
}

// uploadPathState tracks the effective PATH string, whether PATH is set, and whether its value is literal.
type uploadPathState struct {
	value   string
	set     bool
	literal bool
}

// effectiveUploadPath computes the effective PATH state for input.index, distinguishing unset from
// empty. It starts from the PATH the source's shell inherited (uploadLocation.path), or for the
// command itself from the hook's own PATH.
func effectiveUploadPath(input uploadInput) uploadPathState {
	state := inheritedUploadPath(input.source.uploadLocation)
	state = applyOuterCommandPaths(state, input)
	statements := input.list.Statements
	limit := min(input.index, len(statements))
	for i := 0; i < limit && i < admissionMaxSegments; i++ {
		state = applyPriorStatementPath(state, statements, i)
	}
	if input.index >= 0 && input.index < len(statements) {
		state = applyCurrentCommandPath(state, input.source.uploadLocation, statements[input.index].Command)
	}
	return state
}

// applyOuterCommandPaths applies top-level PATH mutations preceding an enclosing command substitution.
func applyOuterCommandPaths(state uploadPathState, input uploadInput) uploadPathState {
	if input.list.Span == input.parsed.List.Span {
		return state
	}
	outer := input.parsed.List.Statements
	for i := 0; i < len(outer) && i < admissionMaxSegments; i++ {
		if outer[i].Span[1] <= input.list.Span[0] {
			state = applyPriorStatementPath(state, outer, i)
		}
	}
	return state
}

// inheritedUploadPath is the PATH a source starts from: the state recorded when it was queued, or
// the hook's own PATH for the command itself.
func inheritedUploadPath(location uploadLocation) uploadPathState {
	if location.path != nil {
		return *location.path
	}
	val, set := os.LookupEnv("PATH")
	return uploadPathState{value: val, set: set, literal: true}
}

// applyPriorStatementPath applies statement i's PATH changes when the shell must run it in the
// current shell. Behind an && or || guard, in a pipeline or sent to the background with &, it may
// not, so the state after it covers both outcomes: one PATH both share, or a non-literal one that
// makes the lookup refuse (review of PR 2095).
func applyPriorStatementPath(state uploadPathState, statements []hiss.ShellStatement, i int) uploadPathState {
	after := applyPriorCommandPath(state, statements[i].Command)
	if uploadStatementAlwaysRuns(statements, i) || after == state {
		return after
	}
	return uploadPathState{set: true}
}

// uploadStatementAlwaysRuns reports whether statement i runs in the current shell whatever the
// statements before it return: no && or || before it and no pipe before or after it, nor & after.
func uploadStatementAlwaysRuns(statements []hiss.ShellStatement, i int) bool {
	if slices.Contains([]string{"&&", "||", "|", "|&"}, statements[i].Command.Separator) {
		return false
	}
	return i+1 >= len(statements) || !slices.Contains([]string{"|", "|&", "&"}, statements[i+1].Command.Separator)
}

// applyPriorCommandPath updates shell PATH state for persistent assignments, export/declare, and unset.
func applyPriorCommandPath(state uploadPathState, command hiss.ShellCodeCommand) uploadPathState {
	words := trimUploadPrelude(uploadWords(command))
	if len(words) == 0 {
		return state
	}
	assignCount := countLeadingAssignments(words)
	if assignCount == len(words) {
		return applyPathAssignments(state, words)
	}
	rest := unwrapSimpleBuiltin(words[assignCount:])
	if len(rest) == 0 {
		return state
	}
	return applyBuiltinPathMutation(state, words[:assignCount], commandName(rest[0].Value), rest[1:])
}

// trimUploadPrelude skips leading shell control openers such as "!", "if", "then", and "do".
func trimUploadPrelude(words []hiss.ShellCodeWord) []hiss.ShellCodeWord {
	i := 0
	for i < len(words) && i < admissionMaxWords && slices.Contains(admissionPrelude, words[i].Value) {
		i++
	}
	return words[i:]
}

// countLeadingAssignments counts consecutive leading variable assignment words in a command.
func countLeadingAssignments(words []hiss.ShellCodeWord) int {
	i := 0
	for i < len(words) && i < admissionMaxWords && isShellAssignmentWord(words[i].Value) {
		i++
	}
	return i
}

// isShellAssignmentWord recognizes NAME=... and NAME+=... assignment words.
func isShellAssignmentWord(raw string) bool {
	lhs, _, ok := strings.Cut(raw, "=")
	if !ok {
		return false
	}
	return assignmentWord.MatchString(strings.TrimSuffix(lhs, "+") + "=")
}

// unwrapSimpleBuiltin strips a leading "command" or "builtin" wrapper when invoking a shell builtin.
func unwrapSimpleBuiltin(words []hiss.ShellCodeWord) []hiss.ShellCodeWord {
	if len(words) == 0 || !isBuiltinWrapperName(commandName(words[0].Value)) {
		return words
	}
	return stripBuiltinWrapperFlags(words[1:])
}

// isBuiltinWrapperName reports whether name is the "command" or "builtin" shell builtin wrapper.
func isBuiltinWrapperName(name string) bool {
	return name == "command" || name == "builtin"
}

// stripBuiltinWrapperFlags advances past flags of "command" or "builtin", returning nil for lookup-only -v/-V.
func stripBuiltinWrapperFlags(args []hiss.ShellCodeWord) []hiss.ShellCodeWord {
	i := 0
	for i < len(args) && i < admissionMaxWords && strings.HasPrefix(args[i].Value, "-") {
		if args[i].Value == "--" {
			return args[i+1:]
		}
		if args[i].Value == "-v" || args[i].Value == "-V" {
			return nil
		}
		i++
	}
	return args[i:]
}

// applyBuiltinPathMutation updates PATH for export, readonly, declare, typeset, and unset commands.
func applyBuiltinPathMutation(state uploadPathState, prefix []hiss.ShellCodeWord, name string, args []hiss.ShellCodeWord) uploadPathState {
	switch name {
	case "export", "readonly", "declare", "typeset":
		state = applyPathAssignments(state, prefix)
		return applyExportPathArgs(state, args)
	case "unset":
		state = applyPathAssignments(state, prefix)
		return applyUnsetPathArgs(state, args)
	case ":", ".", "source", "eval":
		return applyPathAssignments(state, prefix)
	default:
		return state
	}
}

// applyExportPathArgs processes assignment and variable arguments to export, readonly, declare, or typeset.
func applyExportPathArgs(state uploadPathState, args []hiss.ShellCodeWord) uploadPathState {
	endOpts := false
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		w := args[i]
		if !endOpts && w.Value == "--" {
			endOpts = true
			continue
		}
		if !endOpts && isPathBuiltinOption(w.Value) && !w.Expansion {
			continue
		}
		state = applyExportWord(state, w)
	}
	return state
}

// isPathBuiltinOption reports whether raw is a short or plus option flag to export/declare/unset.
func isPathBuiltinOption(raw string) bool {
	return (strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, "+")) && len(raw) > 1 && !strings.Contains(raw, "=")
}

// applyExportWord updates PATH from one export/declare operand.
func applyExportWord(state uploadPathState, word hiss.ShellCodeWord) uploadPathState {
	if strings.Contains(word.Value, "=") {
		return applyPathAssignment(state, word)
	}
	if word.Expansion {
		return uploadPathState{}
	}
	return state
}

// applyUnsetPathArgs clears PATH if unset targets PATH and marks PATH non-literal if unset expands dynamically.
func applyUnsetPathArgs(state uploadPathState, args []hiss.ShellCodeWord) uploadPathState {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		w := args[i]
		if w.Value == "-f" && !w.Expansion {
			return state
		}
		if w.Expansion {
			return uploadPathState{}
		}
		if w.Value == "PATH" {
			state = uploadPathState{literal: true}
		}
	}
	return state
}

// applyCurrentCommandPath applies command-local assignments and wrapper environment flags on the invoked command.
func applyCurrentCommandPath(state uploadPathState, location uploadLocation, command hiss.ShellCodeCommand) uploadPathState {
	words := uploadWords(command)
	_, argv := uploadInvocation(location, uploadValues(words))
	prefix := words[:len(words)-len(argv)]
	for i := 0; i < len(prefix) && i < admissionMaxWords; i++ {
		var next int
		state, next = stepPrefixPathWord(state, prefix, i)
		i = next
	}
	return state
}

// stepPrefixPathWord updates PATH for one assignment or env/run0 option in a command prefix.
func stepPrefixPathWord(state uploadPathState, prefix []hiss.ShellCodeWord, i int) (uploadPathState, int) {
	w := prefix[i]
	if strings.HasPrefix(w.Value, "-") {
		return stepPrefixEnvOption(state, prefix, i)
	}
	if strings.Contains(w.Value, "=") {
		return applyPathAssignment(state, w), i
	}
	return state, i
}

// stepPrefixEnvOption updates PATH for env or run0 flags such as -i, -u/--unset, --env0-from, and --setenv=.
func stepPrefixEnvOption(state uploadPathState, prefix []hiss.ShellCodeWord, i int) (uploadPathState, int) {
	w := prefix[i]
	switch w.Value {
	case "-", "-i", "--ignore-environment":
		return uploadPathState{literal: true}, i
	case "--env0-from":
		return uploadPathState{}, consumeOptionArgIfExact(prefix, i, "--env0-from")
	case "-u", "--unset":
		return stepUnsetPrefixOption(state, prefix, i)
	}
	return stepPrefixAttachedOption(state, w, i)
}

// stepPrefixAttachedOption handles --env0-from=, --unset=, and --setenv= flags on env/run0 wrappers.
func stepPrefixAttachedOption(state uploadPathState, w hiss.ShellCodeWord, i int) (uploadPathState, int) {
	if strings.HasPrefix(w.Value, "--env0-from=") {
		return uploadPathState{}, i
	}
	if after, ok := strings.CutPrefix(w.Value, "--unset="); ok {
		return applyUnsetName(state, after, w.Expansion), i
	}
	if after, ok := strings.CutPrefix(w.Value, "--setenv="); ok {
		return applyPathAssignment(state, hiss.ShellCodeWord{Value: after, Expansion: w.Expansion}), i
	}
	return state, i
}

// consumeOptionArgIfExact advances past i+1 when prefix[i].Value equals exact.
func consumeOptionArgIfExact(prefix []hiss.ShellCodeWord, i int, exact string) int {
	if prefix[i].Value == exact && i+1 < len(prefix) {
		return i + 1
	}
	return i
}

// stepUnsetPrefixOption applies -u, --unset, or --unset= in an env wrapper prefix.
func stepUnsetPrefixOption(state uploadPathState, prefix []hiss.ShellCodeWord, i int) (uploadPathState, int) {
	w := prefix[i]
	if after, ok := strings.CutPrefix(w.Value, "--unset="); ok {
		return applyUnsetName(state, after, w.Expansion), i
	}
	if i+1 >= len(prefix) {
		return uploadPathState{}, i
	}
	next := prefix[i+1]
	return applyUnsetName(state, next.Value, next.Expansion), i + 1
}

// applyUnsetName updates PATH when an unset flag targets PATH or uses expansion.
func applyUnsetName(state uploadPathState, name string, expanded bool) uploadPathState {
	if expanded {
		return uploadPathState{}
	}
	if name == "PATH" {
		return uploadPathState{literal: true}
	}
	return state
}

// applyPathAssignments applies a slice of assignment words to the tracked PATH state.
func applyPathAssignments(state uploadPathState, words []hiss.ShellCodeWord) uploadPathState {
	for i := 0; i < len(words) && i < admissionMaxWords; i++ {
		state = applyPathAssignment(state, words[i])
	}
	return state
}

// applyPathAssignment updates PATH state for a single NAME=VALUE or NAME+=VALUE word.
func applyPathAssignment(state uploadPathState, word hiss.ShellCodeWord) uploadPathState {
	lhs, rhs, ok := strings.Cut(word.Value, "=")
	if !ok {
		return state
	}
	appendMode := strings.HasSuffix(lhs, "+")
	name := strings.TrimSuffix(lhs, "+")
	if name != "PATH" {
		if word.Expansion && strings.ContainsAny(name, "$`") {
			return uploadPathState{}
		}
		return state
	}
	resolved, rhsLiteral := resolveLiteralPathList(rhs, word.Expansion)
	if !rhsLiteral || (appendMode && !state.literal) {
		return uploadPathState{}
	}
	if appendMode {
		return uploadPathState{value: state.value + resolved, set: true, literal: true}
	}
	return uploadPathState{value: resolved, set: true, literal: true}
}

// resolveLiteralPathList expands leading user tildes on each PATH segment and rejects runtime expansions.
func resolveLiteralPathList(rhs string, expanded bool) (string, bool) {
	if expanded || strings.ContainsAny(rhs, "$`") {
		return "", false
	}
	if rhs == "" {
		return "", true
	}
	parts := strings.Split(rhs, string(os.PathListSeparator))
	if len(parts) > maxUploadPathEntries {
		return "", false
	}
	for i := 0; i < len(parts) && i < maxUploadPathEntries; i++ {
		seg := homeTarget(parts[i])
		if strings.HasPrefix(seg, "~") {
			return "", false
		}
		parts[i] = seg
	}
	return strings.Join(parts, string(os.PathListSeparator)), true
}

// lookupUploadPathEntry searches pathState for name under the manifest read timeout and resolves symlinks.
func lookupUploadPathEntry(ctx context.Context, baseDir string, pathState uploadPathState, name string, executableOnly bool) (string, bool, error) {
	data, err := readPushManifest(ctx, name, func(_ context.Context, _ string) ([]byte, error) {
		return searchUploadPath(baseDir, pathState, name, executableOnly)
	})
	if errors.Is(err, exec.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return string(data), true, nil
}

// searchUploadPath walks bounded PATH entries in order, treating empty components and an empty set PATH as the working directory.
func searchUploadPath(baseDir string, pathState uploadPathState, name string, executableOnly bool) ([]byte, error) {
	if !pathState.set {
		return nil, exec.ErrNotFound
	}
	entries := strings.Split(pathState.value, string(os.PathListSeparator))
	if len(entries) > maxUploadPathEntries {
		return nil, fmt.Errorf("PATH exceeds %d entries", maxUploadPathEntries)
	}
	for i := 0; i < len(entries) && i < maxUploadPathEntries; i++ {
		dir, err := resolvePathSearchDir(baseDir, entries[i])
		if err != nil {
			return nil, err
		}
		candidate, matched := matchUploadPathCandidate(dir, name, executableOnly)
		if !matched {
			continue
		}
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			return nil, fmt.Errorf("resolve symlink %q: %w", candidate, err)
		}
		return []byte(resolved), nil
	}
	return nil, exec.ErrNotFound
}

// resolvePathSearchDir resolves a single PATH directory entry against baseDir when relative.
func resolvePathSearchDir(baseDir, entry string) (string, error) {
	if entry == "" {
		entry = "."
	}
	if filepath.IsAbs(entry) {
		return filepath.Clean(entry), nil
	}
	if baseDir == "" {
		return "", fmt.Errorf("working directory of relative PATH entry %q is ambiguous", entry)
	}
	return filepath.Clean(filepath.Join(baseDir, entry)), nil
}

// matchUploadPathCandidate checks one PATH directory for a regular file, requiring execute permission when executableOnly is set.
func matchUploadPathCandidate(dir, name string, executableOnly bool) (string, bool) {
	candidate := filepath.Join(dir, name)
	info, err := os.Stat(candidate)
	if err == nil && isUploadPathFile(info, executableOnly) {
		return candidate, true
	}
	if executableOnly && runtime.GOOS == "windows" {
		return matchWindowsPathExt(dir, name)
	}
	return "", false
}

// isUploadPathFile reports whether info is a non-directory file satisfying any execute-mode requirement.
func isUploadPathFile(info os.FileInfo, executableOnly bool) bool {
	if info.IsDir() {
		return false
	}
	if !executableOnly {
		return true
	}
	if runtime.GOOS == "windows" {
		return hasWindowsExecutableExt(info.Name())
	}
	return info.Mode()&0o111 != 0
}

// matchWindowsPathExt checks PATHEXT suffixes when looking up a bare executable on Windows.
func matchWindowsPathExt(dir, name string) (string, bool) {
	if filepath.Ext(name) != "" {
		return "", false
	}
	exts := windowsPathExtensions()
	for i := 0; i < len(exts) && i < maxUploadPathEntries; i++ {
		candidate := filepath.Join(dir, name+exts[i])
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() {
			return candidate, true
		}
	}
	return "", false
}

// hasWindowsExecutableExt reports whether filename already carries a PATHEXT executable suffix.
func hasWindowsExecutableExt(filename string) bool {
	ext := filepath.Ext(filename)
	if ext == "" {
		return false
	}
	exts := windowsPathExtensions()
	for i := 0; i < len(exts) && i < maxUploadPathEntries; i++ {
		if strings.EqualFold(ext, exts[i]) {
			return true
		}
	}
	return false
}

// windowsPathExtensions returns the configured or default PATHEXT list on Windows.
func windowsPathExtensions() []string {
	raw := os.Getenv("PATHEXT")
	if raw == "" {
		return []string{".com", ".exe", ".bat", ".cmd"}
	}
	return filepath.SplitList(raw)
}

// inspectScript reads an executed or sourced script and queues its bytes unless the committed guard authorizes them.
func (s *uploadScan) inspectScript(ctx context.Context, location uploadLocation, name string, shellOperand bool, input uploadInput) string {
	dir, path, err := uploadScriptPath(location.dir, name)
	if err != nil {
		return uploadUnreadable(err.Error())
	}
	if !shellOperand {
		native, readErr := isNativeExecutable(ctx, path)
		if native || readErr != nil {
			return uploadReadFailure(name, readErr)
		}
	}
	s.files++
	if s.files > maxUploadSources {
		return uploadUnreadable("too many named shell scripts")
	}
	body, err := readPushManifest(ctx, path, contextopt.ReadBinarySnapshot)
	if err != nil {
		return uploadReadFailure(name, err)
	}
	matched, err := matchPushGuard(ctx, dir, path, body, input)
	if err != nil {
		return uploadUnreadable(err.Error())
	}
	if matched {
		return ""
	}
	return s.enqueue(location, string(body))
}

// uploadReadFailure preserves the behavior of missing operands and refuses inspection errors.
func uploadReadFailure(name string, err error) string {
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return uploadUnreadable(fmt.Sprintf("read shell script %q: %v", name, err))
}

// isNativeExecutable reports whether path starts with the host's native binary magic, is a file
// bash refuses as binary (a NUL in its first line), or declares a non-shell shebang interpreter
// in the first block.
func isNativeExecutable(ctx context.Context, path string) (bool, error) {
	prefix, err := readPushManifest(ctx, path, readExecutablePrefix)
	if err != nil {
		return false, err
	}
	if isNativeBinaryBlock(prefix) {
		return true, nil
	}
	return hasNonShellShebang(prefix), nil
}

// hasNonShellShebang reports whether prefix begins with a complete "#!" header for a non-shell interpreter.
func hasNonShellShebang(prefix []byte) bool {
	if !bytes.HasPrefix(prefix, []byte("#!")) {
		return false
	}
	rest := prefix[2:]
	if nl := bytes.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	} else if len(prefix) >= executablePrefixBytes {
		return false
	}
	interp, ok := shebangInterpreter(strings.TrimSpace(strings.TrimRight(string(rest), "\r")))
	return ok && !isShebangShell(interp)
}

// isShebangShell reports whether name is a shell interpreter, busybox, or a command wrapper.
func isShebangShell(name string) bool {
	if isUploadShell(name) || slices.Contains([]string{"busybox", "rbash", "pdksh", "yash", "posh"}, name) {
		return true
	}
	_, isWrapper := admissionWrappers[name]
	_, isLauncher := uploadLaunchers[name]
	return isWrapper || isLauncher
}

// shebangInterpreter resolves the target interpreter base name from a trimmed shebang line.
func shebangInterpreter(line string) (string, bool) {
	interp, arg := line, ""
	if idx := strings.IndexAny(line, " \t"); idx >= 0 {
		interp, arg = line[:idx], strings.TrimSpace(line[idx+1:])
	}
	name, ok := literalInterpreterName(interp)
	if !ok || name != "env" {
		return name, ok
	}
	return envShebangInterpreter(arg)
}

// literalInterpreterName returns the base command name of raw when raw is a literal path or word.
func literalInterpreterName(raw string) (string, bool) {
	if raw == "" || strings.ContainsAny(raw, " \t") || hasUnresolvedTargetSyntax(raw) {
		return "", false
	}
	name := commandName(raw)
	if slices.Contains([]string{"", ".", "..", "/"}, name) {
		return "", false
	}
	return name, true
}

// envShebangInterpreter parses allow-listed env flags and assignments in a shebang argument tail.
func envShebangInterpreter(arg string) (string, bool) {
	values, ok := parseEnvShebangWords(arg)
	if !ok {
		return "", false
	}
	tail, ok := trimEnvShebangOptions(values)
	if !ok {
		return "", false
	}
	i := 0
	for i < len(tail) && i < admissionMaxWords && strings.ContainsRune(tail[i], '=') {
		i++
	}
	if i >= len(tail) {
		return "", false
	}
	return literalInterpreterName(tail[i])
}

// parseEnvShebangWords tokenizes an env shebang tail when it forms one simple literal statement.
func parseEnvShebangWords(arg string) ([]string, bool) {
	if arg == "" || strings.ContainsAny(arg, "\\$`") {
		return nil, false
	}
	parsed, ok := hiss.ReadShellCommandSource(arg, 1, nil)
	if !ok || len(parsed.List.Statements) != 1 {
		return nil, false
	}
	stmt := parsed.List.Statements[0]
	all := slices.Concat(stmt.Command.Prefix, stmt.Command.Words)
	if stmt.Command.Separator != "" || len(stmt.Substitutions) != 0 || len(uploadWords(stmt.Command)) != len(all) {
		return nil, false
	}
	if slices.ContainsFunc(all, expandsUploadWord) {
		return nil, false
	}
	return uploadValues(all), true
}

// trimEnvShebangOptions advances past allow-listed env flags and returns the remaining words.
func trimEnvShebangOptions(values []string) ([]string, bool) {
	cur := values
	for step := 0; len(cur) > 0 && step < admissionMaxWords; step++ {
		tok := cur[0]
		if tok == "" {
			return nil, false
		}
		if !strings.HasPrefix(tok, "-") {
			return cur, true
		}
		if tok == "--" {
			return cur[1:], true
		}
		next, ok := stepEnvShebangFlag(cur)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return nil, false
}

// stepEnvShebangFlag consumes one allow-listed env option from the head of cur.
func stepEnvShebangFlag(cur []string) ([]string, bool) {
	tok := cur[0]
	switch tok {
	case "-", "--ignore-environment", "--debug", "--split-string":
		return cur[1:], true
	case "--unset":
		if len(cur) < 2 {
			return nil, false
		}
		return cur[2:], true
	}
	if after, ok := strings.CutPrefix(tok, "--split-string="); ok {
		return prependShebangRemainder(after, cur[1:]), true
	}
	if strings.HasPrefix(tok, "--unset=") {
		return cur[1:], true
	}
	if strings.HasPrefix(tok, "--") {
		return nil, false
	}
	return stepEnvShebangShortFlags(tok[1:], cur[1:])
}

// stepEnvShebangShortFlags consumes an allow-listed short option cluster (-i, -v, -u, -S) on env.
func stepEnvShebangShortFlags(flags string, rest []string) ([]string, bool) {
	for i := 0; i < len(flags) && i < admissionMaxWords; i++ {
		switch flags[i] {
		case 'i', 'v':
		case 'S':
			return prependShebangRemainder(flags[i+1:], rest), true
		case 'u':
			return consumeShortUnsetArg(flags[i+1:], rest)
		default:
			return nil, false
		}
	}
	return rest, true
}

// prependShebangRemainder prepends an attached -S/--split-string remainder when non-empty.
func prependShebangRemainder(rem string, rest []string) []string {
	if rem == "" {
		return rest
	}
	return append([]string{rem}, rest...)
}

// consumeShortUnsetArg consumes an attached or separate operand for env -u.
func consumeShortUnsetArg(rem string, rest []string) ([]string, bool) {
	if rem != "" {
		return rest, true
	}
	if len(rest) == 0 {
		return nil, false
	}
	return rest[1:], true
}

// readExecutablePrefix reads the initial 4 KiB block used to classify binary vs text executables.
func readExecutablePrefix(_ context.Context, path string) ([]byte, error) {
	return util.ReadFilePrefix(path, executablePrefixBytes)
}

// isNativeBinaryBlock reports whether a shell starting the file never reads it as a script: the
// host kernel runs its format (nativeMagicFor), or a POSIX shell refuses it as binary.
func isNativeBinaryBlock(prefix []byte) bool {
	return nativeMagicFor(prefix, runtime.GOOS) || shellBinarySample(prefix)
}

// nativeMagicFor reports whether the kernel of goos executes prefix's file format: Mach-O on
// darwin, PE on windows, ELF elsewhere. Another platform's magic is not native: the kernel
// answers ENOEXEC and the shell runs the file as a script, so the file is scanned as shell text
// like any shebangless one (review of PR 2095: Mach-O magic and no NUL before a git push line).
func nativeMagicFor(prefix []byte, goos string) bool {
	switch goos {
	case "darwin", "ios":
		return hasMachOMagic(prefix)
	case "windows":
		return bytes.HasPrefix(prefix, []byte{'M', 'Z'})
	default:
		return bytes.HasPrefix(prefix, []byte{0x7f, 'E', 'L', 'F'})
	}
}

// shellBinarySampleBytes bounds the first-line NUL check to the shortest sample a shell is known
// to read; a NUL past it sends the file to the text scan, the side that refuses more.
const shellBinarySampleBytes = 80

// shellBinarySample reports whether bash refuses the file as binary after the kernel refused it: a
// NUL byte in its first line (first two lines after "#!") within shellBinarySampleBytes. Measured
// with bash 5.3.20 on 2026-12-07: a NUL in the first line stops it ("cannot execute binary file"),
// a NUL on the third line does not, and the lines before it run, so a NUL anywhere in the block no
// longer makes a file binary here (review of PR 2095).
func shellBinarySample(prefix []byte) bool {
	sample := prefix[:min(len(prefix), shellBinarySampleBytes)]
	lines := 1
	if bytes.HasPrefix(sample, []byte("#!")) {
		lines = 2
	}
	for i := 0; i < len(sample); i++ {
		switch sample[i] {
		case '\n':
			lines--
			if lines == 0 {
				return false
			}
		case 0:
			return true
		}
	}
	return false
}

// hasMachOMagic checks 32-bit, 64-bit, and universal Mach-O headers in both byte orders.
func hasMachOMagic(prefix []byte) bool {
	if len(prefix) < 4 {
		return false
	}
	switch binary.BigEndian.Uint32(prefix[:4]) {
	case 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca, 0xcafebabf, 0xbfbafeca:
		return true
	default:
		return false
	}
}

// uploadScriptPath returns the absolute directory and script path, rejecting ambiguity and parent directory components.
func uploadScriptPath(dir, name string) (string, string, error) {
	if hasUnresolvedTargetSyntax(name) || slices.Contains(strings.Split(filepath.ToSlash(name), "/"), "..") {
		return "", "", fmt.Errorf("shell script path %q must be literal and contain no parent component", name)
	}
	if dir == "" {
		if filepath.IsAbs(name) {
			return "", filepath.Clean(name), nil
		}
		return "", "", fmt.Errorf("working directory of the shell script is ambiguous")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", "", fmt.Errorf("resolve shell script directory: %w", err)
	}
	return dir, filepath.Clean(joinRepoDir(dir, name)), nil
}

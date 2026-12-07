// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

const (
	maxUploadSources   = 16
	maxUploadWalkSteps = admissionMaxSegments * 4
)

var unreadableUpload = regexp.MustCompile(
	`(?m)\bgit\b[^\n]*\b(push|send-pack)\b|\bgit-(push|send-pack)\b|\balias\.[^\n=]+=[^\n]*\b(push|send-pack)\b|\bgh\b[^\n]*\bapi\b[^\n]*(git/refs\b|graphql\b)`,
)

// uploadLocation is where a queued shell source runs: its directory, forge host and, for a nested
// source, the PATH its shell inherits (nil for the command itself, which runs under the hook's
// own PATH). A nested scan resolves bare names from path, not from the hook's PATH (review of
// PR 2095).
type uploadLocation struct {
	dir, host string
	path      *uploadPathState
}

type uploadSource struct {
	uploadLocation
	text string
}

type uploadScan struct {
	check               *admissionCheck
	pending             []uploadSource
	sourceGitConfigEnv  [maxUploadSources]bool
	gitConfigEnv        bool
	enqueueGitConfigEnv bool
	gitConfigOpaque     bool
	writtenAliases      []string
	writtenExactAliases []string
	// launchPath is the PATH the command being judged hands to a shell it launches, set before
	// a Git shell alias is read, whose source inspectGitShellAlias queues with it.
	launchPath  uploadPathState
	notice      string
	gitBuiltins []string
	files       int
	enforceHost bool
}

// judgeRefUploads shares the shell reader, wrapper rules and push target resolver with admission.
func (c *admissionCheck) judgeRefUploads(ctx context.Context, dir, command string, enforceHost bool) Verdict {
	ctx, cancel := context.WithTimeout(ctx, pushTargetTimeout)
	defer cancel()
	if dir == "" {
		dir = c.workDir
	}
	if dir == "" {
		dir = "."
	}
	host := os.Getenv("GH_HOST")
	scan := uploadScan{check: c, enforceHost: enforceHost}
	scan.pending = []uploadSource{{uploadLocation{dir: dir, host: host}, command}}
	for i := 0; i < len(scan.pending) && i < maxUploadSources; i++ {
		scan.gitConfigEnv = scan.sourceGitConfigEnv[i]
		scan.enqueueGitConfigEnv = scan.gitConfigEnv
		if reason := scan.inspect(ctx, scan.pending[i]); reason != "" {
			return Verdict{Outcome: Deny, Reason: reason, Notice: scan.notice}
		}
	}
	return Verdict{Outcome: Allow, Notice: scan.notice}
}

// inspect scans a shell source for ref uploads and returns the first refusal, including any required host admission failure.
func (s *uploadScan) inspect(ctx context.Context, source uploadSource) string {
	if len(source.text) > MaxInputBytes {
		return uploadUnreadable("shell source exceeds the byte limit")
	}
	source.text = strings.ReplaceAll(source.text, "\r\n", "\n")
	parsed, ok := hiss.ReadShellCommandSource(source.text, admissionMaxLines, nil)
	if !ok {
		return unreadableUploadReason(source.text, s.enforceHost)
	}
	if s.enforceHost {
		verdict := s.check.judgeHeavySteps(ctx, source.dir, parsed.Code)
		s.notice = appendLaneNotice(s.notice, verdict.Notice)
		if verdict.Outcome == Deny {
			return verdict.Reason
		}
	}
	if len(parsed.Commands) > admissionMaxSegments || len(parsed.List.Statements) > admissionMaxSegments {
		return uploadUnreadable("too many shell commands")
	}
	return s.inspectCommands(ctx, source, parsed)
}

type uploadListFrame struct {
	source       uploadSource
	list         hiss.ShellCommandList
	index        int
	subIndex     int
	gitConfigEnv bool
}

// inspectCommands walks statements and nested substitutions iteratively while carrying parent execution context.
func (s *uploadScan) inspectCommands(ctx context.Context, source uploadSource, parsed hiss.ShellCommandSource) string {
	stack := []uploadListFrame{{source: source, list: parsed.List, gitConfigEnv: s.gitConfigEnv}}
	for steps := 0; len(stack) > 0 && steps < maxUploadWalkSteps; steps++ {
		top := &stack[len(stack)-1]
		if top.index >= len(top.list.Statements) {
			stack = stack[:len(stack)-1]
			continue
		}
		stmt := top.list.Statements[top.index]
		if top.subIndex < len(stmt.Substitutions) {
			sub := stmt.Substitutions[top.subIndex]
			top.subIndex++
			stack = append(stack, uploadListFrame{source: top.source, list: sub, gitConfigEnv: top.gitConfigEnv})
			continue
		}
		if reason := s.stepListStatement(ctx, parsed, top); reason != "" {
			return reason
		}
	}
	if len(stack) > 0 {
		return uploadUnreadable("too many shell commands")
	}
	return ""
}

// unreadableUploadReason returns a refusal for unparseable shell text that appears to upload refs or requires host admission.
func unreadableUploadReason(source string, enforceHost bool) string {
	if enforceHost {
		return refusal("HISS", "heavy-step check: command unreadable (open quote, open here-document "+
			"or over bound); split command or write it to file first")
	}
	if mentionsUpload(source) {
		return uploadUnreadable("upload in unreadable shell text")
	}
	return ""
}

// stepListStatement inspects one simple statement after its nested substitutions have been visited.
func (s *uploadScan) stepListStatement(
	ctx context.Context, parsed hiss.ShellCommandSource, top *uploadListFrame,
) string {
	idx := top.index
	top.index++
	top.subIndex = 0
	command := top.list.Statements[idx].Command
	if len(command.Words)+len(command.Prefix) > admissionMaxWords {
		return uploadUnreadable("too many shell words")
	}
	words := uploadWords(command)
	step, argv := uploadInvocation(top.source.uploadLocation, uploadValues(words))
	if top.gitConfigEnv {
		step.gitConfigEnv = true
	}
	s.enqueueGitConfigEnv = step.gitConfigEnv
	if len(argv) == 0 {
		top.applyAssignmentEffects(step)
		return ""
	}
	input := uploadInput{source: top.source, parsed: parsed, list: top.list, index: idx}
	return s.dispatchListCommand(ctx, top, command, step, words[len(words)-len(argv):], argv, input)
}

// dispatchListCommand updates shell frame state for builtins and inspects executable invocations.
func (s *uploadScan) dispatchListCommand(
	ctx context.Context,
	top *uploadListFrame,
	command hiss.ShellCodeCommand,
	step pushJudgement,
	cmdWords []hiss.ShellCodeWord,
	argv []string,
	input uploadInput,
) string {
	switch step.name {
	case "cd", "pushd", "popd":
		top.source.dir = resolveListCD(top.source, top.list, command, step.name, argv[1:])
		return ""
	case ":":
		top.applyAssignmentEffects(step)
		return ""
	case "export", "declare", "typeset", "readonly", "local":
		top.applyBuiltinEnv(step, argv[1:])
		return ""
	case "eval", ".", "source":
		if step.gitConfigEnv {
			top.gitConfigEnv = true
		}
		top.source.dir = ""
		return s.inspectWords(ctx, step, cmdWords, input)
	default:
		return s.inspectWords(ctx, step, cmdWords, input)
	}
}

// resolveListCD returns the next working directory for a directory builtin in a command list.
// Only an unprefixed cd inside a top-level && chain resolves a new directory; all other forms become ambiguous.
func resolveListCD(source uploadSource, list hiss.ShellCommandList, command hiss.ShellCodeCommand, name string, args []string) string {
	if name == "cd" && len(command.Prefix) == 0 && leadingUploadCD(source.text, list) {
		return uploadDirectory(source.dir, args)
	}
	return ""
}

// applyAssignmentEffects propagates shell-level environment mutations to subsequent commands in the list.
func (f *uploadListFrame) applyAssignmentEffects(step pushJudgement) {
	if step.gitConfigEnv {
		f.gitConfigEnv = true
	}
	if step.workDir == "" {
		f.source.dir = ""
	}
	f.source.host = step.apiHost
}

// applyBuiltinEnv records git-config and checkout environment variables set via shell declaration builtins.
func (f *uploadListFrame) applyBuiltinEnv(step pushJudgement, args []string) {
	f.applyAssignmentEffects(step)
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		if strings.HasPrefix(args[i], "-") {
			continue
		}
		f.recordBuiltinEnvArg(args[i])
	}
}

// recordBuiltinEnvArg updates frame environment state for one declaration builtin operand.
func (f *uploadListFrame) recordBuiltinEnvArg(arg string) {
	name, value, assigned := strings.Cut(arg, "=")
	name = strings.TrimSuffix(name, "+")
	if isGitConfigEnv(name) {
		f.gitConfigEnv = true
	}
	if name == "GIT_DIR" || name == "GIT_COMMON_DIR" || name == "GIT_WORK_TREE" {
		f.source.dir = ""
	}
	if assigned && name == "GH_HOST" {
		f.source.host = value
	}
}

// mentionsUpload checks opaque text for recognizable Git or forge upload syntax.
func mentionsUpload(source string) bool {
	return unreadableUpload.MatchString(strings.NewReplacer("\\\r\n", "", "\\\n", "").Replace(source))
}

// enqueue schedules nonempty shell text for scanning and returns a refusal if the source budget is exhausted.
func (s *uploadScan) enqueue(location uploadLocation, text string) string {
	if text == "" {
		return ""
	}
	if len(s.pending) >= maxUploadSources {
		return uploadUnreadable("too many nested shell sources")
	}
	s.sourceGitConfigEnv[len(s.pending)] = s.enqueueGitConfigEnv
	s.pending = append(s.pending, uploadSource{location, text})
	return ""
}

// uploadUnreadable returns a refusal for a ref upload the scanner cannot verify.
func uploadUnreadable(detail string) string {
	return refusal("HISS", "ref upload check: "+detail+" (docs/guides/admission.md)")
}

// uploadWords returns the shell prefix and command words used for upload detection, excluding redirections and their operands.
func uploadWords(command hiss.ShellCodeCommand) []hiss.ShellCodeWord {
	all := slices.Concat(command.Prefix, command.Words)
	words := make([]hiss.ShellCodeWord, 0, len(all))
	for i := 0; i < len(all) && i < admissionMaxWords; i++ {
		word := all[i]
		if redirect := uploadRedirect.FindString(word.Code); redirect != "" {
			if len(redirect) == len(word.Code) {
				i++ // Redirection operand.
			}
			continue
		}
		words = append(words, word)
	}
	return words
}

// uploadValues returns the argument spelling without shell quotes, preserving runtime expressions.
func uploadValues(words []hiss.ShellCodeWord) []string {
	values := make([]string, 0, len(words))
	for i := 0; i < len(words) && i < admissionMaxWords; i++ {
		values = append(values, words[i].Value)
	}
	return values
}

var uploadRedirect = regexp.MustCompile(`^[0-9]*(?:<<<|<<-?|<&|<>|<|&>>?|>>?|>&|>\|)`)

// leadingUploadCD reports whether the statements form one && chain starting at the beginning of list.
// Any other separator or leading syntax makes the directory ambiguous.
func leadingUploadCD(text string, list hiss.ShellCommandList) bool {
	end := list.Span[0]
	for i := 0; i < len(list.Statements) && i < admissionMaxSegments; i++ {
		span := list.Statements[i].Span
		if span[0] < end || span[1] > list.Span[1] {
			return false
		}
		want := "&&"
		if i == 0 {
			want = ""
		}
		gap := strings.TrimSpace(strings.ReplaceAll(text[end:span[0]], "\\\n", ""))
		if gap != want {
			return false
		}
		end = span[1]
	}
	return true
}

// uploadDirectory resolves a single literal cd destination and returns an empty string when the destination is ambiguous.
func uploadDirectory(dir string, args []string) string {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if dir == "" || len(args) != 1 || hasUnresolvedTargetSyntax(args[0]) || strings.HasPrefix(args[0], "-") {
		return ""
	}
	return joinRepoDir(dir, args[0])
}

// inspectWords judges direct uploads or queues nested shell sources, returning any immediate refusal.
func (s *uploadScan) inspectWords(ctx context.Context, step pushJudgement, words []hiss.ShellCodeWord, input uploadInput) string {
	command := uploadValues(words)
	args := command[1:]
	if words[0].Expansion && slices.ContainsFunc(args, isGitUpload) {
		return uploadUnreadable("runtime command position names a Git upload")
	}
	if step.name == "git" {
		s.launchPath = effectiveUploadPath(input)
		return s.inspectGit(ctx, step, args)
	}
	step.shape, step.args = gitDashedUpload(step.name, args)
	step.api = parseRefAPIWrite(ctx, step, words[1:])
	if step.shape != "" || step.api != nil {
		return s.judgeUpload(ctx, &step)
	}
	return s.inspectShell(ctx, step, words, input)
}

// judgeUpload returns a refusal if admission fails, the target cannot be checked, or a pull request blocks the upload.
func (s *uploadScan) judgeUpload(ctx context.Context, step *pushJudgement) string {
	if step.gitConfigEnv && step.api == nil {
		return uploadUnreadable("Git configuration from environment is ambiguous")
	}
	if step.workDir == "" {
		return uploadUnreadable("working directory of the upload is ambiguous")
	}
	if len(step.args) > admissionMaxWords {
		return uploadUnreadable("too many upload arguments")
	}
	if step.api != nil {
		step.shape = "gh api ref write"
	}
	if s.enforceHost && step.api == nil {
		if reason := s.check.judgePushAdmission(step); reason != "" {
			return reason
		}
	}
	reason := s.check.judgePushHead(ctx, step)
	s.notice = appendLaneNotice(s.notice, step.notice)
	return reason
}

// uploadInvocation unwraps literal commands within the word budget checked by stepListStatement.
// Each wrapper advances past its options and operands to the command it executes.
func uploadInvocation(location uploadLocation, words []string) (pushJudgement, []string) {
	i := skipPrelude(words)
	step := pushJudgement{workDir: location.dir, apiHost: location.host, pushLabel: assignedAdmissionLabel(words[:i])}
	step.applyUploadEnvironment(words[:i])
	for i < len(words) && i < admissionMaxWords {
		step.name = commandName(words[i])
		if next, admitted := admitStep(step.name, words, i); admitted {
			if next < 0 {
				return step, nil
			}
			step.admitted, i = true, next
			continue
		}
		wrapper, ok := uploadWrapper(step.name, words[i+1:])
		if !ok {
			return step, words[i:]
		}
		next := commandAfter(words, i, wrapper)
		options := words[i+1 : min(next, len(words))]
		step.applyUploadWrapper(options)
		i = next
	}
	return step, nil
}

// uploadWrapper selects the wrapper arity or leaves env split-string for nested inspection.
func uploadWrapper(name string, args []string) (wrapperSpec, bool) {
	if name == "env" {
		if _, _, _, found := envSplitOption(args); found {
			return wrapperSpec{}, false
		}
	}
	if spec, ok := admissionWrappers[name]; ok {
		return spec, true
	}
	spec, ok := uploadLaunchers[name]
	return spec, ok
}

// applyUploadEnvironment tracks command-local variables that affect the upload target or Git configuration.
func (s *pushJudgement) applyUploadEnvironment(words []string) {
	for i := 0; i < len(words) && i < admissionMaxWords; i++ {
		name, value, assigned := strings.Cut(words[i], "=")
		if assigned && !strings.HasPrefix(name, "-") {
			s.recordEnvAssignment(name, value)
			continue
		}
		switch name {
		case "-i", "--ignore-environment", "--env0-from":
			s.apiHost = ""
		case "-u", "--unset":
			i = s.applyUnsetEnv(words, i, name, value)
		}
	}
}

// recordEnvAssignment updates the judgement for one NAME=VALUE environment assignment.
func (s *pushJudgement) recordEnvAssignment(name, value string) {
	trimmed := strings.TrimSuffix(name, "+")
	if isGitConfigEnv(trimmed) {
		s.gitConfigEnv = true
	}
	switch trimmed {
	case "GH_HOST":
		s.apiHost = value
	case "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE":
		s.workDir = ""
	}
}

// applyUnsetEnv consumes an env -u/--unset operand and clears GH_HOST when targeted.
func (s *pushJudgement) applyUnsetEnv(words []string, i int, name, value string) int {
	if words[i] == name && i+1 < len(words) {
		i++
		value = words[i]
	}
	if value == "GH_HOST" {
		s.apiHost = ""
	}
	return i
}

// isGitConfigEnv reports whether name belongs to git-config(1)'s runtime configuration environment family.
func isGitConfigEnv(name string) bool {
	switch name {
	case "GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS",
		"GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM":
		return true
	default:
		return strings.HasPrefix(name, "GIT_CONFIG_KEY_") || strings.HasPrefix(name, "GIT_CONFIG_VALUE_")
	}
}

// applyUploadWrapper records the effective directory, wrapper environment, and systemd scope requirements.
func (s *pushJudgement) applyUploadWrapper(options []string) {
	switch s.name {
	case "systemd-run":
		s.sawSystemdRun = true
		s.scopeMissing = missingScopeArgs(options)
		s.workDir = uploadWrapperDir(s.workDir, options, "--working-directory")
		s.applySystemdEnvironment(options)
	case "env":
		s.workDir = uploadWrapperDir(s.workDir, options, "--chdir", "-C")
		s.applyUploadEnvironment(options)
	case "sudo", "run0":
		s.workDir = uploadWrapperDir(s.workDir, options, "--chdir", "-D")
		s.applyUploadEnvironment(options)
	}
}

// applySystemdEnvironment inspects systemd-run -E and --setenv options for upload-relevant variables.
func (s *pushJudgement) applySystemdEnvironment(options []string) {
	for i := 0; i < len(options) && i < admissionMaxWords; i++ {
		arg := options[i]
		if (arg == "-E" || arg == "--setenv") && i+1 < len(options) {
			i++
			s.recordSystemdEnv(options[i])
		} else if rest, ok := strings.CutPrefix(arg, "--setenv="); ok {
			s.recordSystemdEnv(rest)
		} else if rest, ok := strings.CutPrefix(arg, "-E"); ok && rest != "" {
			s.recordSystemdEnv(rest)
		}
	}
}

// recordSystemdEnv updates the judgement for a systemd-run environment specification (NAME or NAME=VALUE).
func (s *pushJudgement) recordSystemdEnv(spec string) {
	name, value, assigned := strings.Cut(spec, "=")
	if assigned {
		s.recordEnvAssignment(name, value)
		return
	}
	if isGitConfigEnv(name) {
		s.gitConfigEnv = true
	}
}

// uploadWrapperDir returns the effective directory after applying the wrapper's recognized directory options in order.
func uploadWrapperDir(dir string, args []string, names ...string) string {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		name, value, end := directoryOption(args, i)
		if slices.Contains(names, name) && args[i] == name && i+1 < len(args) {
			value, end = args[i+1], i+1
		}
		i = end
		if slices.Contains(names, name) && value != "" {
			dir = uploadDirectory(dir, []string{value})
		}
	}
	return dir
}

// isGitUpload reports whether a Git subcommand is push or send-pack.
func isGitUpload(word string) bool {
	return word == "push" || word == "send-pack"
}

// gitDashedUpload normalizes a dashed Git executable to the regular Git upload argument form.
func gitDashedUpload(name string, args []string) (string, []string) {
	if name == "git-push" || name == "git-send-pack" {
		name = strings.TrimPrefix(name, "git-")
		return "git " + name, append([]string{name}, args...)
	}
	return "", nil
}

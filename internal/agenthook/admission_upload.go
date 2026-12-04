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

const maxUploadSources = 16

var unreadableUpload = regexp.MustCompile(
	`(?m)\bgit\b[^\n]*\b(push|send-pack)\b|\bgit-(push|send-pack)\b|\balias\.[^\n=]+=[^\n]*\b(push|send-pack)\b|\bgh\b[^\n]*\bapi\b[^\n]*(git/refs\b|graphql\b)`,
)

type uploadLocation struct {
	dir, host string
}

type uploadSource struct {
	uploadLocation
	text string
}

type uploadScan struct {
	check       *admissionCheck
	pending     []uploadSource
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
	scan.pending = []uploadSource{{uploadLocation{dir, host}, command}}
	for i := 0; i < len(scan.pending) && i < maxUploadSources; i++ {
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
	if len(parsed.Commands) > admissionMaxSegments {
		return uploadUnreadable("too many shell commands")
	}
	return s.inspectCommands(ctx, source, parsed)
}

// inspectCommands carries the effective shell directory through the bounded list of commands.
func (s *uploadScan) inspectCommands(ctx context.Context, source uploadSource, parsed hiss.ShellCommandSource) string {
	for i := 0; i < len(parsed.Commands) && i < admissionMaxSegments; i++ {
		next, reason := s.inspectCommand(ctx, source, parsed, i)
		if reason != "" {
			return reason
		}
		source.dir = next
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

// inspectCommand returns the directory for the next command and any refusal.
// Only a leading literal cd followed solely by && commands can establish a new directory: every
// later command in the chain runs only after the cd succeeded, so it runs in that directory.
func (s *uploadScan) inspectCommand(
	ctx context.Context, source uploadSource, parsed hiss.ShellCommandSource, i int,
) (string, string) {
	command := parsed.Commands[i]
	if len(command.Words)+len(command.Prefix) > admissionMaxWords {
		return source.dir, uploadUnreadable("too many shell words")
	}
	words := uploadWords(command)
	step, argv := uploadInvocation(source.uploadLocation, uploadValues(words))
	if len(argv) == 0 {
		return source.dir, ""
	}
	switch step.name {
	case "cd", "pushd", "popd":
		if i == 0 && step.name == "cd" && leadingUploadCD(source.text, parsed.Commands) {
			return uploadDirectory(source.dir, argv[1:]), ""
		}
		return "", ""
	case "eval", ".", "source":
		return "", s.inspectWords(ctx, step, words[len(words)-len(argv):], uploadInput{source, parsed, i})
	default:
		return source.dir, s.inspectWords(ctx, step, words[len(words)-len(argv):], uploadInput{source, parsed, i})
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

// leadingUploadCD reports whether the commands form one && chain that starts at the beginning of the text.
// Any other separator, text before the chain, or command without words makes the directory ambiguous.
func leadingUploadCD(text string, commands []hiss.ShellCodeCommand) bool {
	end := 0
	for i := 0; i < len(commands) && i < admissionMaxSegments; i++ {
		start, stop, ok := commandSpan(commands[i])
		if !ok || start < end || stop > len(text) {
			return false
		}
		if gap := strings.TrimSpace(text[end:start]); (i == 0 && gap != "") || (i > 0 && gap != "&&") {
			return false
		}
		end = stop
	}
	return true
}

// commandSpan returns the byte range of a command's prefix and words, or false for a command without words.
func commandSpan(command hiss.ShellCodeCommand) (start, stop int, ok bool) {
	if len(command.Words) == 0 {
		return 0, 0, false
	}
	first := command.Words[0]
	if len(command.Prefix) > 0 {
		first = command.Prefix[0]
	}
	return first.Span[0], command.Words[len(command.Words)-1].Span[1], true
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

// uploadInvocation unwraps literal commands within the word budget checked by inspectCommand.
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

// applyUploadEnvironment tracks command-local variables that affect the upload target.
func (s *pushJudgement) applyUploadEnvironment(words []string) {
	for i := 0; i < len(words) && i < admissionMaxWords; i++ {
		name, value, _ := strings.Cut(words[i], "=")
		switch name {
		case "GH_HOST":
			s.apiHost = value
		case "GIT_DIR", "GIT_COMMON_DIR", "GIT_WORK_TREE":
			s.workDir = ""
		case "-i", "--ignore-environment", "--env0-from":
			s.apiHost = ""
		case "-u", "--unset":
			if words[i] == name && i+1 < len(words) {
				i++
				value = words[i]
			}
			if value == "GH_HOST" {
				s.apiHost = ""
			}
		}
	}
}

// applyUploadWrapper records the effective directory and systemd scope requirements for the upload.
func (s *pushJudgement) applyUploadWrapper(options []string) {
	switch s.name {
	case "systemd-run":
		s.sawSystemdRun = true
		s.scopeMissing = missingScopeArgs(options)
		s.workDir = uploadWrapperDir(s.workDir, options, "--working-directory")
	case "env":
		s.workDir = uploadWrapperDir(s.workDir, options, "--chdir", "-C")
		s.applyUploadEnvironment(options)
	case "sudo", "run0":
		s.workDir = uploadWrapperDir(s.workDir, options, "--chdir", "-D")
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

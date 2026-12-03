// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

const maxUploadSources = 16

var unreadableUpload = regexp.MustCompile(
	`(?m)\bgit\b[^\n]*\b(push|send-pack)\b|\bgit-(push|send-pack)\b|\balias\.[^\n=]+=[^\n]*\b(push|send-pack)\b|\bgh\b[^\n]*\bapi\b[^\n]*git/refs\b`,
)

type uploadSource struct {
	dir, text string
}

type uploadScan struct {
	check   *admissionCheck
	pending []uploadSource
	notice  string
	files   int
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
	scan := uploadScan{check: c, pending: []uploadSource{{dir: dir, text: command}}}
	for i := 0; i < len(scan.pending) && i < maxUploadSources; i++ {
		if reason := scan.inspect(ctx, scan.pending[i], enforceHost && i == 0); reason != "" {
			return Verdict{Outcome: Deny, Reason: reason, Notice: scan.notice}
		}
	}
	return Verdict{Outcome: Allow, Notice: scan.notice}
}

// inspect scans a shell source for ref uploads and returns the first refusal, including any required host admission failure.
func (s *uploadScan) inspect(ctx context.Context, source uploadSource, enforceHost bool) string {
	if len(source.text) > MaxInputBytes {
		return uploadUnreadable("shell source exceeds the byte limit")
	}
	parsed, ok := hiss.ReadShellCommandSource(source.text, admissionMaxLines, nil)
	if !ok {
		return unreadableUploadReason(source.text, enforceHost)
	}
	if enforceHost {
		verdict := s.check.judgeHeavySteps(ctx, source.dir, parsed.Code)
		s.notice = appendLaneNotice(s.notice, verdict.Notice)
		if verdict.Outcome == Deny {
			return verdict.Reason
		}
	}
	if len(parsed.Commands) > admissionMaxSegments {
		return uploadUnreadable("too many shell commands")
	}
	dir := source.dir
	for i := 0; i < len(parsed.Commands) && i < admissionMaxSegments; i++ {
		next, reason := s.inspectCommand(ctx, source, parsed.Commands, i, dir, enforceHost)
		if reason != "" {
			return reason
		}
		dir = next
	}
	return s.inspectHereDocument(source, parsed.HereDocumentLines)
}

// unreadableUploadReason returns a refusal for unparseable shell text that appears to upload refs or requires host admission.
func unreadableUploadReason(source string, enforceHost bool) string {
	if unreadableUpload.MatchString(source) {
		return uploadUnreadable("upload in unreadable shell text")
	}
	if enforceHost {
		return refusal("HISS", "heavy-step check: command unreadable (open quote, open here-document "+
			"or over bound); split command or write it to file first")
	}
	return ""
}

// inspectCommand returns the directory for the next command and any refusal.
// Only a leading literal cd joined by && can establish a new directory.
func (s *uploadScan) inspectCommand(
	ctx context.Context, source uploadSource, commands []hiss.ShellCodeCommand, i int, dir string, enforceHost bool,
) (string, string) {
	command := commands[i]
	if len(command.Words)+len(command.Prefix) > admissionMaxWords {
		return dir, uploadUnreadable("too many shell words")
	}
	words := uploadWords(command)
	if len(words) == 0 || !slices.Contains([]string{"cd", "pushd", "popd"}, words[0]) {
		return dir, s.inspectWords(ctx, dir, words, enforceHost)
	}
	if i == 0 && len(commands) == 2 && words[0] == "cd" && leadingUploadCD(source.text, command) {
		return uploadDirectory(dir, words[1:]), ""
	}
	return "", ""
}

// inspectHereDocument checks upload lines in literal shell text written by a tool call.
func (s *uploadScan) inspectHereDocument(source uploadSource, indices []int) string {
	if len(indices) == 0 {
		return ""
	}
	lines := strings.Split(source.text, "\n")
	var body strings.Builder
	for i := 0; i < len(indices) && i < admissionMaxLines; i++ {
		if line := lines[indices[i]]; unreadableUpload.MatchString(line) {
			body.WriteString(line)
			body.WriteByte('\n')
		}
	}
	return s.enqueue(source.dir, body.String())
}

// enqueue schedules nonempty shell text for scanning and returns a refusal if the source budget is exhausted.
func (s *uploadScan) enqueue(dir, text string) string {
	if text == "" {
		return ""
	}
	if len(s.pending) >= maxUploadSources {
		return uploadUnreadable("too many nested shell sources")
	}
	s.pending = append(s.pending, uploadSource{dir: dir, text: text})
	return ""
}

// uploadUnreadable returns a refusal for a ref upload the scanner cannot verify.
func uploadUnreadable(detail string) string {
	return refusal("HISS", "ref upload check: "+detail+" (docs/guides/admission.md)")
}

// uploadWords returns the shell prefix and command words used for upload detection, excluding redirections and their operands.
func uploadWords(command hiss.ShellCodeCommand) []string {
	words := make([]string, 0, len(command.Prefix)+len(command.Words))
	for i := 0; i < len(command.Prefix) && i < admissionMaxWords; i++ {
		words = append(words, command.Prefix[i].Value)
	}
	for i := 0; i < len(command.Words) && i <= admissionMaxWords; i++ {
		word := command.Words[i]
		if redirect := uploadRedirect.FindString(word.Code); redirect != "" {
			if len(redirect) == len(word.Code) {
				i++ // Redirection operand.
			}
			continue
		}
		words = append(words, word.Value)
	}
	return words
}

var uploadRedirect = regexp.MustCompile(`^[0-9]*(?:&?>>?|<>|<<?[-&]?|>&|>\|)`)

// leadingUploadCD identifies the cd in a simple cd && command pair.
func leadingUploadCD(text string, command hiss.ShellCodeCommand) bool {
	start := command.Words[0].Span[0]
	end := command.Words[len(command.Words)-1].Span[1]
	text = strings.ReplaceAll(text, "\r\n", "\n")
	return strings.TrimSpace(text[:start]) == "" && strings.HasPrefix(strings.TrimSpace(text[end:]), "&&")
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
func (s *uploadScan) inspectWords(ctx context.Context, dir string, words []string, enforceHost bool) string {
	step, command, err := uploadInvocation(dir, words)
	if err != nil {
		return uploadUnreadable(err.Error())
	}
	if len(command) == 0 {
		return ""
	}
	step.shape, step.args = gitUploadCommand(step.name, command[1:])
	step.api = parseRefAPIWrite(step.name, command[1:])
	if step.shape != "" || step.api != nil {
		return s.judgeUpload(ctx, &step, enforceHost)
	}
	return s.inspectShell(ctx, step.workDir, command)
}

// judgeUpload returns a refusal if admission fails, the target cannot be checked, or a pull request blocks the upload.
func (s *uploadScan) judgeUpload(ctx context.Context, step *pushJudgement, enforceHost bool) string {
	if step.workDir == "" {
		return uploadUnreadable("working directory of the upload is ambiguous")
	}
	if len(step.args) > admissionMaxWords {
		return uploadUnreadable("too many upload arguments")
	}
	if step.api != nil {
		step.shape = "gh api ref write"
	}
	if enforceHost && step.api == nil {
		if reason := s.check.judgePushAdmission(step); reason != "" {
			return reason
		}
	}
	reason := s.check.judgePushHead(ctx, step)
	s.notice = appendLaneNotice(s.notice, step.notice)
	return reason
}

// uploadInvocation returns the unwrapped command and its admission metadata, or an error if wrappers exceed the scan limit.
func uploadInvocation(dir string, words []string) (pushJudgement, []string, error) {
	i := skipPrelude(words)
	step := pushJudgement{workDir: dir, pushLabel: assignedAdmissionLabel(words[:i])}
	for depth := 0; i < len(words) && depth < admissionMaxWrappers; depth++ {
		step.name = commandName(words[i])
		if next, admitted := admitStep(step.name, words, i); admitted {
			if next < 0 {
				return step, nil, nil
			}
			step.admitted, i = true, next
			continue
		}
		wrapper, ok := admissionWrappers[step.name]
		if !ok {
			return step, words[i:], nil
		}
		next := commandAfter(words, i, wrapper)
		options := words[i+1 : min(next, len(words))]
		step.applyUploadWrapper(options)
		i = next
	}
	if i < len(words) {
		return step, nil, fmt.Errorf("upload wrapper depth exceeds %d", admissionMaxWrappers)
	}
	return step, nil, nil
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
	}
}

// uploadWrapperDir returns the effective directory after applying the wrapper's recognized directory options in order.
func uploadWrapperDir(dir string, args []string, names ...string) string {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		name, value, end := directoryOption(args, i)
		if name == "--working-directory" && args[i] == name && i+1 < len(args) {
			value, end = args[i+1], i+1
		}
		i = end
		if slices.Contains(names, name) && value != "" {
			dir = joinRepoDir(dir, value)
		}
	}
	return dir
}

// isGitUpload reports whether a Git subcommand is push or send-pack.
func isGitUpload(word string) bool {
	return word == "push" || word == "send-pack"
}

// gitUploadCommand returns the normalized Git upload name and arguments, or an empty name for unrelated commands.
func gitUploadCommand(name string, args []string) (string, []string) {
	switch name {
	case "git-push", "git-send-pack":
		name = strings.TrimPrefix(name, "git-")
		return "git " + name, append([]string{name}, args...)
	case "git":
		return gitUploadSubcommand(args)
	default:
		return "", nil
	}
}

// gitUploadSubcommand returns the upload name and arguments from a git invocation, resolving inline aliases.
func gitUploadSubcommand(args []string) (string, []string) {
	aliases := make(map[string]string)
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		option, value, end := directoryOption(args, i)
		if option == "-c" {
			readUploadAlias(aliases, value)
		}
		if !strings.HasPrefix(option, "-") {
			return gitUploadArgs(args, i, aliases[option])
		}
		i = end
	}
	return "", nil
}

// readUploadAlias records an inline Git alias under its lowercase name for upload detection.
func readUploadAlias(aliases map[string]string, value string) {
	key, expansion, _ := strings.Cut(value, "=")
	alias, ok := strings.CutPrefix(strings.ToLower(key), "alias.")
	if ok {
		aliases[alias] = expansion
	}
}

// gitUploadArgs returns the upload name and arguments after expanding a direct upload alias, or an empty name for other commands.
func gitUploadArgs(args []string, index int, alias string) (string, []string) {
	if isGitUpload(args[index]) {
		return "git " + args[index], args
	}
	expansion := strings.Fields(alias)
	if len(expansion) == 0 || !isGitUpload(expansion[0]) {
		return "", nil
	}
	return "git " + expansion[0], append(append(slices.Clone(args[:index]), expansion...), args[index+1:]...)
}

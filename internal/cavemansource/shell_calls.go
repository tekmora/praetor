package cavemansource

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// Which command of a script is an output call, and where its output goes.

type shellCallKind int

const (
	shellCallNone shellCallKind = iota
	// shellCallOutput is echo or printf as the command itself.
	shellCallOutput
	// shellCallArgument is echo or printf named as a word of another command.
	shellCallArgument
	// shellCallPattern is echo or printf as a case pattern or array element.
	shellCallPattern
	// shellCallDeferred is code held in a string that names echo or printf.
	shellCallDeferred
	// shellCallExpansion is echo or printf inside a parameter or arithmetic expansion, whose
	// code the reader does not split into commands.
	shellCallExpansion
)

type shellCall struct {
	kind shellCallKind
	name string
	// args are the words behind the name of an output call.
	args []hiss.ShellScriptWord
}

// shellOutputName matches echo or printf as a word of code held in a string.
var shellOutputName = regexp.MustCompile(`\b(?:echo|printf)\b`)

// shellScriptRunners run a string operand of -c as a script.
var shellScriptRunners = []string{"sh", "bash", "dash", "zsh"}

// isShellOutputName reports the two commands whose arguments are read as output.
func isShellOutputName(name string) bool { return name == "echo" || name == "printf" }

// readShellCall classifies a command by the programs it names.
func readShellCall(command *hiss.ShellScriptCommand) shellCall {
	call := readShellNamedCall(command)
	if call.kind == shellCallNone && slices.ContainsFunc(command.Words, expandsShellOutput) {
		return shellCall{kind: shellCallExpansion}
	}
	return call
}

// expandsShellOutput reports a ${...} or $((...)) whose inner substitution names echo or printf.
func expandsShellOutput(word hiss.ShellScriptWord) bool {
	return slices.ContainsFunc(word.Parts, func(part hiss.ShellWordPart) bool {
		if !part.Expansion || (!strings.HasPrefix(part.Text, "${") && !strings.HasPrefix(part.Text, "$((")) {
			return false
		}
		inner := part.Text[2:]
		return (strings.Contains(inner, "$(") || strings.Contains(inner, "`")) && shellOutputName.MatchString(inner)
	})
}

// readShellNamedCall classifies a command by its words.
func readShellNamedCall(command *hiss.ShellScriptCommand) shellCall {
	start := shellNameIndex(command)
	if start >= len(command.Words) {
		return shellCall{}
	}
	words := command.Words[start:]
	name := ""
	if !words[0].Expanded() {
		name = words[0].Literal()
	}
	switch {
	case command.Data && isShellOutputName(name):
		return shellCall{kind: shellCallPattern, name: name}
	case command.Data:
		return shellCall{}
	case isShellOutputName(name):
		return shellCall{kind: shellCallOutput, name: name, args: words[1:]}
	}
	return readShellIndirectCall(name, words)
}

// readShellIndirectCall finds echo or printf named by a command that is neither.
func readShellIndirectCall(name string, words []hiss.ShellScriptWord) shellCall {
	if base := path.Base(name); isShellOutputName(base) {
		return shellCall{kind: shellCallArgument, name: base}
	}
	for _, word := range words[1:] {
		if isShellOutputName(word.Code) {
			return shellCall{kind: shellCallArgument, name: word.Code}
		}
	}
	if !runsShellString(name, words) {
		return shellCall{}
	}
	for _, word := range words[1:] {
		if shellOutputName.MatchString(word.Literal()) {
			return shellCall{kind: shellCallDeferred}
		}
	}
	return shellCall{}
}

// runsShellString reports trap, eval and a shell given -c.
func runsShellString(name string, words []hiss.ShellScriptWord) bool {
	if name == "trap" || name == "eval" {
		return true
	}
	runner := slices.ContainsFunc(words, func(word hiss.ShellScriptWord) bool {
		return slices.Contains(shellScriptRunners, path.Base(word.Code))
	})
	return runner && slices.ContainsFunc(words, func(word hiss.ShellScriptWord) bool { return word.Code == "-c" })
}

// assigns reports printf -v, which writes a variable and prints nothing.
func (c shellCall) assigns() bool {
	return c.name == "printf" && len(c.args) > 0 && strings.HasPrefix(c.args[0].Literal(), "-v")
}

// Where the standard output of one command goes, as its redirections say.
type shellStream int

const (
	// shellStreamKept is the stdout of the context: the script, a substitution or a pipe.
	shellStreamKept shellStream = iota
	// shellStreamShown is stderr, the terminal or a descriptor the reader cannot place.
	shellStreamShown
	shellStreamFile
	shellStreamProcess
)

// shellShownPaths name the streams of the script.
var shellShownPaths = []string{"/dev/stderr", "/dev/tty", "/dev/fd/2", "/proc/self/fd/2"}

// shellKeptPaths name the stdout of the context.
var shellKeptPaths = []string{"/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"}

// shellStdout follows the redirections of descriptor 1 in order.
func shellStdout(redirects []hiss.ShellScriptRedirect) shellStream {
	stream := shellStreamKept
	for _, redirect := range redirects {
		if next, moves := shellRedirectStream(redirect); moves {
			stream = next
		}
	}
	return stream
}

// shellRedirectStream reports where one redirection sends descriptor 1, if it moves it.
func shellRedirectStream(redirect hiss.ShellScriptRedirect) (shellStream, bool) {
	operator, descriptor := redirect.Operator, redirect.Descriptor
	if strings.HasPrefix(operator, "<") || (descriptor != "" && descriptor != "1") {
		return shellStreamKept, false
	}
	if operator != ">&" {
		return shellTargetStream(redirect.Target)
	}
	switch target := redirect.Target.Literal(); {
	case redirect.Target.Expanded():
		return shellStreamShown, true
	case target == "1":
		return shellStreamKept, false
	case target == "-":
		return shellStreamFile, true
	case target != "" && strings.Trim(target, "0123456789") == "":
		return shellStreamShown, true
	}
	return shellTargetStream(redirect.Target)
}

// shellTargetStream classifies the file word of a redirection.
func shellTargetStream(target hiss.ShellScriptWord) (shellStream, bool) {
	literal := target.Literal()
	switch {
	case strings.HasPrefix(target.Raw, ">("):
		return shellStreamProcess, true
	case target.Raw == "" || slices.Contains(shellShownPaths, literal):
		return shellStreamShown, true
	case slices.Contains(shellKeptPaths, literal):
		return shellStreamKept, false
	}
	return shellStreamFile, true
}

// shellLeakedScopes marks the substitutions in which a group, a subshell or exec sends
// output to stderr: their calls are not captured for sure.
func shellLeakedScopes(script hiss.ShellScript) map[int]bool {
	leaked := map[int]bool{}
	for index := range script.Commands {
		command := &script.Commands[index]
		closes := len(command.Words) == 0 || slices.Contains([]string{"}", "done", "fi", "esac", "exec"}, command.Words[0].Code)
		if command.Scope > 0 && closes && shellStdout(command.Redirects) == shellStreamShown {
			leaked[command.Scope] = true
		}
	}
	return leaked
}

// captured names the substitution that takes the stdout of scope, or returns "". The output
// process substitution >(...) captures nothing: it writes to the stdout around it.
func (s *shellInventory) captured(scope int) string {
	for depth := 0; scope > 0 && depth < len(s.script.Scopes); depth++ {
		current := s.script.Scopes[scope]
		if !s.leaked[scope] {
			switch current.Opener {
			case "$(", "`":
				return "command-substitution"
			case "<(":
				return "process-substitution"
			}
		}
		scope = current.Parent
	}
	return ""
}

// sink returns why the output of the command at index is not agent text, or "" when it is.
// text reports that the command carries text of its own, which a later command could print.
func (s *shellInventory) sink(index int, text bool) string {
	command := &s.script.Commands[index]
	switch shellStdout(command.Redirects) {
	case shellStreamShown:
		return ""
	case shellStreamFile:
		return "redirected-file"
	case shellStreamProcess:
		return shellDataOnly(text)
	}
	if command.Next >= 0 {
		return s.piped(index, text)
	}
	return s.captured(command.Scope)
}

// shellDataOnly names a command that feeds another process and has no text of its own.
func shellDataOnly(text bool) string {
	if text {
		return ""
	}
	return "piped-data"
}

// piped judges a command that feeds a pipe by where the pipeline ends and what reads it.
func (s *shellInventory) piped(index int, text bool) string {
	command := &s.script.Commands[index]
	end, shown := s.pipelineEnd(index)
	if !shown {
		if reason := s.pipelineReason(command.Scope, end); reason != "" {
			return reason
		}
		if shellConsumes(&s.script.Commands[command.Next]) {
			return "piped-consumer"
		}
	}
	return shellDataOnly(text)
}

// pipelineEnd returns the last command of the pipeline behind index, and whether a command
// of it names a stream of the script.
func (s *shellInventory) pipelineEnd(index int) (int, bool) {
	end, shown := index, false
	for count := 0; s.script.Commands[end].Next >= 0 && count < len(s.script.Commands); count++ {
		end = s.script.Commands[end].Next
		shown = shown || shellShowsStream(&s.script.Commands[end])
	}
	return end, shown
}

// pipelineReason names a pipeline whose end writes a file or is captured.
func (s *shellInventory) pipelineReason(scope, end int) string {
	switch shellStdout(s.script.Commands[end].Redirects) {
	case shellStreamFile:
		return "piped-redirected"
	case shellStreamKept:
		return s.captured(scope)
	}
	return ""
}

// shellShowsStream reports a command that writes to stderr or the terminal by redirection,
// by operand or through an output process substitution.
func shellShowsStream(command *hiss.ShellScriptCommand) bool {
	if shellStdout(command.Redirects) == shellStreamShown {
		return true
	}
	return slices.ContainsFunc(command.Words, func(word hiss.ShellScriptWord) bool {
		return slices.Contains(shellShownPaths, word.Literal()) || strings.HasPrefix(word.Raw, ">(")
	})
}

// shellConsumers read their input and never print it.
var shellConsumers = []string{"read", "mapfile", "readarray", "wc", "cksum", "md5sum", "sha1sum", "sha256sum",
	"sha512sum", "sponge", "cmp"}

// shellQuietGrep matches the options that keep grep from printing what it reads.
var shellQuietGrep = regexp.MustCompile(`^(?:-[A-Za-pr-z]*q[A-Za-z]*|--quiet|--silent)$`)

// shellCompounds open a command whose body this reader does not judge as one consumer.
var shellCompounds = []string{"{", "if", "while", "until", "for", "case"}

// shellConsumes reports a plain command that takes its input without showing it. The list
// names what is known to do so; every other command may print what it reads.
func shellConsumes(command *hiss.ShellScriptCommand) bool {
	if command.Grouped || len(command.Words) == 0 || slices.Contains(shellCompounds, command.Words[0].Code) {
		return false
	}
	start := shellNameIndex(command)
	if start >= len(command.Words) {
		return false
	}
	if command.Words[start].Code == "grep" {
		return slices.ContainsFunc(command.Words[start+1:], func(word hiss.ShellScriptWord) bool {
			return shellQuietGrep.MatchString(word.Code)
		})
	}
	return slices.Contains(shellConsumers, command.Words[start].Code)
}

// shellNameIndex returns the index of the word that names the command's program.
func shellNameIndex(command *hiss.ShellScriptCommand) int {
	codes := make([]string, len(command.Words))
	for index := range command.Words {
		codes[index] = command.Words[index].Code
	}
	return hiss.ShellCommandStart(codes)
}

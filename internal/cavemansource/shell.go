package cavemansource

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/hiss"
)

const (
	// maxShellSourceLines and maxShellSourceCommands bound one script (HISS-02); a file of
	// the byte limit cannot hold more lines.
	maxShellSourceLines    = contextopt.MaxSourceBytes + 1
	maxShellSourceCommands = 1 << 18
)

// shellFound is one value of a script with the byte offset that orders it.
type shellFound struct {
	offset int
	source Source
}

// shellInventory collects the agent text and the skipped calls of one script.
type shellInventory struct {
	item   discoveredInput
	script hiss.ShellScript
	// leaked marks the capturing substitutions that send output past the capture.
	leaked map[int]bool
	found  []shellFound
	// failed is the refusal that stands first in the script, at failedAt.
	failed   error
	failedAt int
}

// extractShell reads the text a shell script shows: the static echo and printf output that
// reaches its stdout or stderr, and every here-document. A call whose output goes elsewhere is
// listed as not applicable with its reason; a call that cannot be verified fails the file.
func extractShell(item discoveredInput, text string) ([]Source, error) {
	script, err := hiss.ReadShellScript(normalizeNewlines(text), maxShellSourceLines, maxShellSourceCommands)
	if err != nil {
		return nil, shellReadFailure(item, err)
	}
	inventory := shellInventory{item: item, script: script, leaked: shellLeakedScopes(script)}
	for index := range script.Commands {
		inventory.refuse(script.Commands[index].Offset, inventory.command(index))
	}
	for index := range script.HereDocs {
		inventory.refuse(script.HereDocs[index].Offset, inventory.hereDoc(&script.HereDocs[index]))
	}
	if inventory.failed != nil {
		return nil, inventory.failed
	}
	return inventory.sources(), nil
}

// shellReadFailure reports a script the shell reader cannot follow to its end.
func shellReadFailure(item discoveredInput, err error) error {
	var read *hiss.ShellReadError
	if !errors.As(err, &read) {
		return fmt.Errorf("caveman source %s: shell script unverified: %w", item.path, err)
	}
	what := "shell script"
	if read.HereDoc {
		what = "heredoc output"
	}
	return fmt.Errorf("caveman source %s line %d: %s unverified: %s", item.path, read.Line, what, read.Reason)
}

// refuse keeps the refusal that stands first in the script.
func (s *shellInventory) refuse(offset int, err error) {
	if err != nil && (s.failed == nil || offset < s.failedAt) {
		s.failed, s.failedAt = err, offset
	}
}

// hereDoc takes one here-document as agent text, whatever command reads it.
func (s *shellInventory) hereDoc(here *hiss.ShellHereDoc) error {
	text := strings.Join(here.Body, "\n") + "\n"
	if !here.Quoted && strings.ContainsAny(text, "$`\\") {
		return fmt.Errorf("caveman source %s line %d: heredoc output unverified: interpolated heredoc is unsupported",
			s.item.path, here.BodyLine)
	}
	s.found = append(s.found, shellFound{offset: here.Offset, source: sourceFrom(s.item, text, "heredoc", here.BodyLine+1)})
	return nil
}

// sources orders the values as the script does. Agent text and skipped calls are numbered
// apart, so a skipped call moves no selector of the text behind it.
func (s *shellInventory) sources() []Source {
	sort.SliceStable(s.found, func(i, j int) bool { return s.found[i].offset < s.found[j].offset })
	sources := make([]Source, 0, len(s.found))
	output, skipped := 0, 0
	for _, found := range s.found {
		source := found.source
		if source.NotApplicable == "" {
			source.Selector = fmt.Sprintf("shell-output:%03d", output)
			output++
		} else {
			source.Selector = fmt.Sprintf("shell-skipped:%03d", skipped)
			skipped++
		}
		sources = append(sources, source)
	}
	return sources
}

// skip lists a command whose output is not agent text, bound by the command as written.
func (s *shellInventory) skip(command *hiss.ShellScriptCommand, reason string) {
	words := make([]string, 0, len(command.Words)+len(command.Redirects))
	for _, word := range command.Words {
		words = append(words, word.Raw)
	}
	for _, redirect := range command.Redirects {
		words = append(words, redirect.Descriptor+redirect.Operator+redirect.Target.Raw)
	}
	source := sourceNotApplicable(s.item, strings.Join(words, " "), "shell", command.Line+1, reason)
	s.found = append(s.found, shellFound{offset: command.Offset, source: source})
}

// command judges one command of the script.
func (s *shellInventory) command(index int) error {
	command := &s.script.Commands[index]
	call := readShellCall(command)
	switch call.kind {
	case shellCallPattern:
		s.skip(command, "pattern-or-array-word")
	case shellCallDeferred:
		s.skip(command, "deferred-code")
	case shellCallExpansion:
		s.skip(command, "parameter-expansion")
	case shellCallOutput:
		return s.output(index, call)
	case shellCallArgument:
		return s.argument(index, call)
	default:
		return s.hereString(index)
	}
	return nil
}

// output takes the text of an echo or printf call whose output is agent text.
func (s *shellInventory) output(index int, call shellCall) error {
	command := &s.script.Commands[index]
	if call.assigns() {
		s.skip(command, "variable")
		return nil
	}
	if reason := s.sink(index, call.carriesText()); reason != "" {
		s.skip(command, reason)
		return nil
	}
	value, err := call.render()
	if err != nil {
		return fmt.Errorf("caveman source %s line %d: %s output unverified: %w", s.item.path, command.Line+1, call.name, err)
	}
	source := sourceFrom(s.item, value, call.name, command.Line+1)
	s.found = append(s.found, shellFound{offset: command.Offset, source: source})
	return nil
}

// argument refuses echo or printf run by another program, unless its output is not agent text.
func (s *shellInventory) argument(index int, call shellCall) error {
	command := &s.script.Commands[index]
	if reason := s.sink(index, true); reason != "" {
		s.skip(command, reason)
		return nil
	}
	return fmt.Errorf("caveman source %s line %d: %s output unverified: command position unsupported",
		s.item.path, command.Line+1, call.name)
}

// hereString refuses text of a here-string that a command may print: it is not extracted.
func (s *shellInventory) hereString(index int) error {
	command := &s.script.Commands[index]
	printed := slices.ContainsFunc(command.Redirects, func(redirect hiss.ShellScriptRedirect) bool {
		return redirect.Operator == "<<<" && shellWordCarriesText(redirect.Target)
	})
	if !printed || shellConsumes(command) || s.sink(index, true) != "" {
		return nil
	}
	return fmt.Errorf("caveman source %s line %d: here-string output unverified: use printf or a heredoc",
		s.item.path, command.Line+1)
}

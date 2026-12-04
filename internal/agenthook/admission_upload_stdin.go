// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

type uploadInput struct {
	source uploadSource
	parsed hiss.ShellCommandSource
	index  int
}

// inspectShellInput schedules literal stdin for a shell and refuses a visible upload in opaque stdin.
func (s *uploadScan) inspectShellInput(location uploadLocation, input uploadInput) string {
	text, literal := input.shellText()
	if literal {
		return s.enqueue(location, text)
	}
	if mentionsUpload(text) || mentionsUpload(input.withoutHereDocuments()) {
		return uploadUnreadable("shell stdin containing an upload is not literal")
	}
	return ""
}

// withoutHereDocuments removes data bodies before searching the enclosing shell text for opaque input.
func (in uploadInput) withoutHereDocuments() string {
	var code strings.Builder
	last := 0
	docs := in.parsed.HereDocuments
	for i := 0; i < len(docs) && i < admissionMaxLines; i++ {
		doc := docs[i]
		code.WriteString(in.source.text[last:doc.Start])
		last = doc.End
	}
	code.WriteString(in.source.text[last:])
	return code.String()
}

// shellText finds the shell's last stdin redirection, or its immediate pipeline producer.
func (in uploadInput) shellText() (string, bool) {
	command := in.parsed.Commands[in.index]
	words := slices.Concat(command.Prefix, command.Words)
	for i := len(words) - 1; i >= 0 && len(words)-i <= admissionMaxWords; i-- {
		word := words[i]
		redirect := uploadRedirect.FindString(word.Code)
		if !strings.HasPrefix(redirect, "<") && !strings.HasPrefix(redirect, "0<") {
			continue
		}
		switch strings.TrimPrefix(redirect, "0") {
		case "<<<":
			return hereStringText(words[i:], redirect)
		case "<<", "<<-":
			return in.hereDocument(word.Span[0] + strings.IndexByte(redirect, '<'))
		default:
			return "", false
		}
	}
	return in.pipeText()
}

// hereStringText returns a literal here-string, supporting attached and separate operands.
func hereStringText(words []hiss.ShellCodeWord, redirect string) (string, bool) {
	word := words[0]
	if len(word.Code) > len(redirect) {
		value := strings.TrimPrefix(word.Value, redirect)
		return value + "\n", !word.Expansion
	}
	if len(words) < 2 {
		return "", false
	}
	return words[1].Value + "\n", !words[1].Expansion
}

// hereDocument returns the body associated with the selected stdin operator.
func (in uploadInput) hereDocument(operator int) (string, bool) {
	docs := in.parsed.HereDocuments
	for i := 0; i < len(docs) && i < admissionMaxLines; i++ {
		doc := docs[i]
		if doc.Operator != operator {
			continue
		}
		body := in.source.text[doc.Start:doc.End]
		if !doc.Quoted && strings.ContainsAny(body, "$`\\") {
			return body, false
		}
		if doc.StripTabs {
			body = stripUploadHereTabs(body)
		}
		return body, true
	}
	return "", false
}

// stripUploadHereTabs applies the shell's <<- handling to each physical body line.
func stripUploadHereTabs(body string) string {
	lines := strings.Split(body, "\n")
	for i := 0; i < len(lines) && i <= admissionMaxLines; i++ {
		lines[i] = strings.TrimLeft(lines[i], "\t")
	}
	return strings.Join(lines, "\n")
}

// pipeText reads a literal echo or printf immediately upstream of the shell.
func (in uploadInput) pipeText() (string, bool) {
	if in.index == 0 {
		return "", false
	}
	prev, current := in.parsed.Commands[in.index-1], in.parsed.Commands[in.index]
	end := prev.Words[len(prev.Words)-1].Span[1]
	start := current.Words[0].Span[0]
	if len(current.Prefix) > 0 {
		start = current.Prefix[0].Span[0]
	}
	if end > start || !literalUploadPipe(in.source.text[end:start]) {
		return "", false
	}
	words := uploadWords(prev)
	if len(words) == 0 || slices.ContainsFunc(words, expandsUploadWord) {
		return "", false
	}
	switch words[0].Value {
	case "echo":
		return uploadEcho(uploadValues(words[1:]))
	case "printf":
		return uploadPrintf(uploadValues(words[1:]))
	default:
		return "", false
	}
}

// uploadEcho accounts for echo's literal options and leaves escape interpretation opaque.
func uploadEcho(args []string) (string, bool) {
	i := 0
	for i < len(args) && i < admissionMaxWords && echoUploadOption(args[i]) {
		i++
	}
	text := strings.Join(args[i:], " ")
	return text + "\n", !strings.ContainsRune(text, '\\')
}

// echoUploadOption recognizes the short flags consumed by common shell echo builtins.
func echoUploadOption(word string) bool {
	return len(word) > 1 && word[0] == '-' && strings.Trim(word[1:], "neE") == ""
}

// literalUploadPipe accepts a pipe token with optional whitespace or line continuation.
func literalUploadPipe(gap string) bool {
	gap = strings.TrimSpace(strings.ReplaceAll(gap, "\\\n", ""))
	return gap == "|" || gap == "|&"
}

// uploadPrintf handles literal format text and the common percent-s formats used to pipe script lines.
func uploadPrintf(args []string) (string, bool) {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return "", false
	}
	switch args[0] {
	case "%s":
		return strings.Join(args[1:], ""), true
	case `%s\n`:
		return strings.Join(args[1:], "\n") + "\n", true
	default:
		if strings.ContainsAny(strings.ReplaceAll(args[0], `\n`, ""), "%\\") {
			return "", false
		}
		return strings.ReplaceAll(args[0], `\n`, "\n"), true
	}
}

// envSplitOption locates env's split-string option before the program operand.
func envSplitOption(args []string) (start, end int, value string, found bool) {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		if args[i] == "--" || !strings.HasPrefix(args[i], "-") {
			break
		}
		if strings.HasPrefix(args[i], "-S") && len(args[i]) > 2 {
			return i, i, args[i][2:], true
		}
		name, value, end := directoryOption(args, i)
		if name == "-S" || name == "--split-string" {
			return i, end, value, true
		}
		i = end
	}
	return 0, 0, "", false
}

// inspectEnvSplit reads a literal env split-string using the shared shell reader.
func (s *uploadScan) inspectEnvSplit(location uploadLocation, args []hiss.ShellCodeWord) string {
	values := uploadValues(args)
	start, end, value, found := envSplitOption(values)
	if !found {
		return ""
	}
	if slices.ContainsFunc(args, expandsUploadWord) || strings.ContainsAny(value, "$\\#;&|<>()`") {
		if mentionsUpload(value) || containsUploadInvocation(values[end+1:]) {
			return uploadUnreadable("env split-string containing an upload is not literal")
		}
		return ""
	}
	text := "env " + quoteUploadArguments(values[:start]) + " " + value + " " + quoteUploadArguments(values[end+1:])
	return s.enqueue(location, text)
}

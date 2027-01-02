// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// $_ holds the last argument of the command before, so a text that was only a message can run behind it. A command that reads $_ has the
// quoted texts and last words of the other commands judged as commands of their own, behind the reading that knows nothing of it
// (commandSegments), so this can only add a refusal. The Python readers do the same in recalled_texts of shell_words.py.

var (
	// shellWordPart is one quoted part, one escaped sign or one quote without an end.
	shellWordPart = regexp.MustCompile(`(?s)\$'(?:[^'\\]|\\.)*'|'[^']*'|"(?:[^"\\]|\\.)*"|\\.|['"\\]`)
	// shellQuotedSign is an escape inside double quotes, shellANSI one inside $'...'.
	shellQuotedSign = regexp.MustCompile("\\\\([$`\"\\\\])")
	shellANSI       = regexp.MustCompile(`\\(?:[0-7]{1,3}|x[[:xdigit:]]{1,2}|u[[:xdigit:]]{1,4}|U[[:xdigit:]]{1,8}|c[ -~]|[^\x00-\x1f])`)
)

// shellRecalls tells whether a command text reads $_, also over a line break that the shell takes out.
func shellRecalls(command string) bool {
	return shellLastArgument.MatchString(strings.ReplaceAll(command, "\\\n", ""))
}

// shellANSIValue is what one escape in $'...' stands for; one that bash does not know stays as it is written.
func shellANSIValue(escape string) string {
	code := escape[1:]
	if i := strings.IndexByte("abefnrtvE\\'\"?", code[0]); i >= 0 {
		return "\a\b\x1b\f\n\r\t\v\x1b\\'\"?"[i : i+1]
	}
	if code[0] == 'c' && len(code) == 2 {
		if code[1] == '?' {
			return "\x7f"
		}
		return string(code[1] & 31)
	}
	base, digits := 8, code
	if strings.ContainsRune("xuU", rune(code[0])) {
		base, digits = 16, code[1:]
	}
	value, err := strconv.ParseUint(digits, base, 32)
	switch {
	case err != nil:
		return escape
	case code[0] != 'u' && code[0] != 'U':
		return string([]byte{byte(value & 255)})
	case value > utf8.MaxRune || !utf8.ValidRune(rune(value)):
		return string(utf8.RuneError)
	}
	return string(rune(value))
}

// shellDecodedPart takes one layer of quoting off a part of a word and keeps the quotes inside for the next reading.
func shellDecodedPart(part string) string {
	switch {
	case strings.HasPrefix(part, "$'"):
		text, _, _ := strings.Cut(shellANSI.ReplaceAllStringFunc(part[2:len(part)-1], shellANSIValue), "\x00") // bash ends it at a NUL
		return strings.ToValidUTF8(text, string(utf8.RuneError))
	case len(part) == 1:
		return part
	case part[0] == '"':
		return shellQuotedSign.ReplaceAllString(part[1:len(part)-1], "$1")
	case part[0] == '\\':
		return part[1:]
	}
	return part[1 : len(part)-1]
}

// shellScriptText is a word as the program gets it, without one layer of quotes.
func shellScriptText(word string) string {
	return shellWordPart.ReplaceAllStringFunc(word, shellDecodedPart)
}

// shellQuotedText is what stands in a word from its first open quote on, as the program gets it, or nothing.
func shellQuotedText(word string) string {
	for _, at := range shellWordPart.FindAllStringIndex(word, -1) {
		if word[at[0]] != '\\' {
			return shellScriptText(word[at[0]:])
		}
	}
	return ""
}

// recallReaders are the commands that read $_ in a word, in a redirection or in a here-document.
func (l *commandList) recallReaders(command string, bodies []shellBody) map[int]bool {
	readers := map[int]bool{}
	note := func(reader int, text string) {
		if shellLastArgument.MatchString(text) {
			readers[reader] = true
		}
	}
	for _, body := range bodies {
		note(l.documents[body.opener], command[body.start:body.end])
	}
	for i, simple := range l.all {
		for _, word := range simple.words {
			note(i, shellScriptText(word))
		}
		for _, target := range simple.into {
			note(i, target.word)
		}
	}
	return readers
}

// recalledTexts are the texts of one command text that its $_ can run. One that is no shell text has none.
func recalledTexts(input shellInput) []string {
	if input.kind == shellExpansions || !shellRecalls(input.text) {
		return nil
	}
	s := newShellSpans(input.text)
	if !s.readable() {
		return nil
	}
	return newCommandList(s.command, s.skeleton).recalledInputs(s.command, s.bodies)
}

// recalledSpans reads a text that $_ can run as commands. A text that cannot be read so, such as a message with an open argument list, is judged
// as it stands: only the skip flag itself refuses it. Its quotes can go once more before a shell reads it, so it is judged without them too.
func recalledSpans(text string) ([]shellSpan, []shellQueued) {
	spans, again, err := readShellInputs(shellInput{text, shellRun})
	if err != nil {
		spans, again = []shellSpan{{text, true}}, nil
	}
	for _, span := range slices.Clone(spans) {
		spans = append(spans, shellSpan{shellUnquoted.Replace(span.text), span.veto})
	}
	return spans, again
}

// readable walks to the end of the text and tells whether it is a whole shell text.
func (s *shellSpans) readable() bool {
	for s.position < len(s.command) {
		if !s.step() {
			return false
		}
	}
	return s.close() == nil
}

// recalledInputs are the quoted texts and the last word of every command beside one that reads $_, wherever that one stands: a loop or a
// function can run it later.
func (l *commandList) recalledInputs(command string, bodies []shellBody) []string {
	readers := l.recallReaders(command, bodies)
	var found []string
	for i, simple := range l.all {
		if len(simple.words) == 0 || len(readers) == 0 || len(readers) == 1 && readers[i] {
			continue
		}
		for _, word := range simple.words {
			if text := shellQuotedText(word); text != "" {
				found = append(found, text)
			}
		}
		if last := shellScriptText(simple.words[len(simple.words)-1]); last != "" {
			found = append(found, last)
		}
	}
	return found
}

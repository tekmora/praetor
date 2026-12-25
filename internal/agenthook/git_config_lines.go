// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// The reading of a command the shell reader cannot follow, for the git config write guard
// (git_config.go): line by line, and in plain words where a line cannot be read either. Only
// a line that spells a refused write refuses the command.

// plainSigns end or open a command.
const plainSigns = ";&|(){`"

var (
	// splicedLines takes out backslash line breaks, as the shell does, also inside a word.
	splicedLines = strings.NewReplacer("\\\r\n", "", "\\\n", "")
	// shellMarks takes out of a line what the shell takes out of a word: con""fig and c\d are config and cd.
	shellMarks = strings.NewReplacer(`"`, "", "'", "", `\`, "", "$", "")
	// folderCommands are the words a line must hold to matter: the call, and the changes of folder in front of it.
	folderCommands = []string{"config", "cd", "pushd", "popd"}
)

// lines reads each line of a command the reader cannot follow, in turn, and returns the refusal of a line that cannot be read whole.
func (g *configGuard) lines(command string) string {
	for line := range strings.SplitSeq(splicedLines.Replace(command), "\n") {
		// A $'…' word may spell any of them in numbers, so the reader decodes such a line whatever it seems to hold.
		if !strings.Contains(line, "$'") && !containsRequiredLiteral(shellMarks.Replace(line), folderCommands) {
			continue
		}
		segments, ok := commandParts(line)
		if !ok {
			segments = plainSegments(line)
		}
		if reason := g.collect(segments); reason != "" {
			return reason
		}
	}
	return ""
}

// plainLine is the state of the plain reading of one line.
type plainLine struct {
	segments [][]hiss.ShellArgument
	words    []hiss.ShellArgument
	word     strings.Builder
	open     bool // a word is open, also an empty one in quotes
	target   bool // the next word is the file of a redirection
	outer    bool // a substitution opened inside double quotes, whose closing quote is still to come
	quote    byte
}

// plainSegments splits a line into commands and words: at blanks and at the signs of a command outside quotes, without the quotes, the
// escapes, the comment and the redirections. A quote without a partner on the line groups nothing.
func plainSegments(line string) [][]hiss.ShellArgument {
	var read plainLine
	for i := 0; i < len(line); i++ {
		if read.quote != 0 {
			read.quoted(line, i)
		} else {
			i = read.unquoted(line, i)
		}
	}
	read.endCommand()
	return read.segments
}

// quoted reads the byte at i inside quotes: the partner closes them, and in double quotes a substitution still opens a command.
func (p *plainLine) quoted(line string, i int) {
	switch c := line[i]; {
	case c == p.quote:
		p.quote = 0
	case p.quote == '"' && (c == '`' || strings.HasPrefix(line[i:], "$(")):
		p.quote, p.outer = 0, true
		p.endCommand()
	default:
		p.word.WriteByte(c)
	}
}

// unquoted reads the byte at i outside quotes and returns the last index it used.
func (p *plainLine) unquoted(line string, i int) int {
	switch c := line[i]; {
	case c == ' ' || c == '\t' || c == '\r':
		p.endWord()
	case c == '#' && !p.open:
		return len(line)
	case strings.IndexByte(plainSigns, c) >= 0:
		p.endCommand()
	case c == '<' || c == '>':
		return p.redirection(line, i)
	default:
		return p.letter(line, i)
	}
	return i
}

// letter adds the byte at i to the open word: a quote opens a group when its partner follows, a backslash takes the next byte as it is.
func (p *plainLine) letter(line string, i int) int {
	p.open = true
	c := line[i]
	if c == '"' && p.outer {
		p.outer = false
		return i
	}
	if c == '"' || c == '\'' {
		if strings.IndexByte(line[i+1:], c) >= 0 {
			p.quote = c
		}
		return i
	}
	if c == '\\' && i+1 < len(line) {
		i++
	}
	p.word.WriteByte(line[i])
	return i
}

// redirection leaves out the redirection at i: the descriptor in front, its signs and, as the next word, its file.
func (p *plainLine) redirection(line string, i int) int {
	if strings.Trim(p.word.String(), "0123456789") == "" {
		p.word.Reset()
		p.open = false
	}
	p.endWord()
	for i+1 < len(line) && strings.IndexByte("<>&|", line[i+1]) >= 0 {
		i++
	}
	p.target = true
	return i
}

// endWord closes the open word; the file of a redirection is no word of the command.
func (p *plainLine) endWord() {
	if !p.open {
		return
	}
	if !p.target {
		word := p.word.String()
		p.words = append(p.words, hiss.ShellArgument{Code: word, Text: word})
	}
	p.open, p.target = false, false
	p.word.Reset()
}

// endCommand closes the open command. A command without a word is none, so it does not count against the commands read in a line.
func (p *plainLine) endCommand() {
	p.endWord()
	if len(p.words) > 0 {
		p.segments = append(p.segments, p.words)
	}
	p.words = nil
}

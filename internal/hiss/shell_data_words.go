// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"regexp"
	"strconv"
	"strings"
)

// shellArrayName is a word behind which an open parenthesis starts the elements of an array.
var shellArrayName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\+?=$`)

// shellDataWords follows the words of a command context that name no command although they stand where one could: the patterns of a case
// statement and the elements of an array.
type shellDataWords struct {
	cases shellCases
	// elements counts the open parentheses of an array, and named reports that the command before ends in the name of one.
	elements int
	named    bool
}

// next consumes one command and reports whether its words are data.
func (d *shellDataWords) next(cmd shellCmd) bool {
	switch {
	case cmd.sep == "(" && (d.elements > 0 || d.named):
		d.elements++
	case cmd.sep == ")" && d.elements > 0:
		d.elements--
	}
	d.named = false
	if d.elements > 0 {
		return true
	}
	if last := len(cmd.words) - 1; last >= 0 {
		d.named = shellArrayName.MatchString(cmd.words[last])
	}
	return d.cases.skip(cmd)
}

// shellANSIEscape is one escape in a $'...' quote.
var shellANSIEscape = regexp.MustCompile(`(?s)\\(?:x\{[0-9A-Fa-f]{1,4}\}|x[0-9A-Fa-f]{1,2}|u[0-9A-Fa-f]{1,4}|U[0-9A-Fa-f]{1,8}|[0-7]{1,3}|c.|.)`)

// shellANSILetters are the escapes of one letter or sign.
var shellANSILetters = map[byte]string{'a': "\a", 'b': "\b", 'e': "\x1b", 'E': "\x1b", 'f': "\f", 'n': "\n", 'r': "\r", 't': "\t", 'v': "\v",
	'\\': `\`, '\'': "'", '"': `"`, '?': "?"}

// decodeANSIQuote reads the escapes of the text in a $'...' quote. A NUL ends the text, and an unknown escape keeps its backslash, as in bash.
func decodeANSIQuote(text string) string {
	decoded := shellANSIEscape.ReplaceAllStringFunc(text, func(escape string) string {
		switch kind := escape[1]; {
		case kind >= '0' && kind <= '7':
			return shellEscapeByte(escape[1:], 8)
		case len(escape) > 2 && kind == 'x':
			return shellEscapeByte(strings.Trim(escape[2:], "{}"), 16) // \x{6d} since bash 5.3
		case len(escape) > 2 && kind == 'c':
			return string([]byte{escape[2] & 0x1f})
		case len(escape) > 2:
			return shellCodePoint(escape[2:])
		}
		if sign, known := shellANSILetters[escape[1]]; known {
			return sign
		}
		return escape
	})
	before, _, _ := strings.Cut(decoded, "\x00")
	return before
}

// shellEscapeByte returns the byte of an octal or hexadecimal escape, the lower eight bits of a larger number as in bash. The pattern above lets
// digits through alone.
func shellEscapeByte(digits string, base int) string {
	n, err := strconv.ParseUint(digits, base, 16)
	if err != nil {
		return ""
	}
	return string([]byte{byte(n & 0xff)})
}

// shellCodePoint returns the character of a \u or \U escape; a number out of range is the replacement sign.
func shellCodePoint(digits string) string {
	n, err := strconv.ParseInt(digits, 16, 32)
	if err != nil {
		return "\uFFFD"
	}
	return string(rune(n))
}

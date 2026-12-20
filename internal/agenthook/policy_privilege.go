// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

const (
	shellBlank = `[ \t]+`
	// Tokens exclude command boundaries; quoted option values may contain blanks.
	privilegeWord = `(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^ \t\n;&|()\x60\x22\x27]+)`
	// Positional operands must never consume the next flag. Otherwise nested
	// timeout and flock commands have exponentially many parses in Python.
	privilegePositional = `(?:\x22[^\x22\n]*\x22|\x27[^\x27\n]*\x27|[^- \t\n;&|()\x60\x22\x27][^ \t\n;&|()\x60\x22\x27]*)`
	// Separate option values may also be negative integers.
	privilegeValue      = `(?:` + privilegePositional + `|-[0-9]+)`
	privilegeOptionChar = ` \t\n;&|()\x60\x22\x27`
	privilegeEnd        = `(?:[ \t\r\n;&|()\x60]|$)`
	// Consume quoted data as complete atoms before looking for command position.
	// A separate double-quote branch reaches substitutions that actually execute.
	privilegeDoubleText = `(?:[^\x22\\]|\\(?s:.))*`
	privilegeData       = `(?:[^\x22\x27\\]|\\(?s:.)|\x27[^\x27]*\x27|\x22` + privilegeDoubleText + `\x22)*`
)

// privilegeNames also declares the text rule's necessary-literal prefilter. su
// needs a command option; the other names refuse any invocation.
var privilegeNames = []string{"sudo", "doas", "pkexec", "run0", "su"}

// su without a command remains an interactive invocation, outside this rule.
var privilegeInvocation = `(?:(?:` + strings.Join(privilegeNames[:4], `|`) + `)` + privilegeEnd +
	`|su(?:` + shellBlank + privilegeWord + `)*` + shellBlank + `(?:-c[^ \t\n;&|()\x60]*|--command(?:=[^ \t\n;&|()\x60]*)?)` + privilegeEnd + `)`

const envSplitShort = `-[0iv]*S`

var envSplitNames = getoptValues([]string{"--split-string"}, envValues...)

var envSplitLong = `(?:` + strings.Join(envSplitNames, "|") + `)`

var envSplitOption = regexp.MustCompile(`^(?:` + envSplitShort + `|` + envSplitLong + `(?:=|$))`)

var privilegeSplit = envSplitTarget(strings.Join(privilegeNames, `|`))

var privilegeCommandSource = privilegeCommandRule()

var privilegeInvocationPattern = regexp.MustCompile(`^(?:` + privilegeInvocation + `|` + privilegeSplit + `)`)

// shellProgram matches a command name, optionally reached through a filesystem path.
func shellProgram(name string) string {
	return `(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:` + name + `)`
}

// privilegeCommandRule requires command position, unlike lineThroughFirstWord,
// whose whole-word search intentionally includes data. Launcher option arities
// come from admissionWrappers, so the text and act policies share that knowledge.
func privilegeCommandRule() string {
	return shellCommandPrefix("", privilegeOptions) + `(?:` + shellProgram(privilegeInvocation) + `|` + privilegeSplit + `)`
}

// Repeated launchers must be disjoint from assignments (X=/bin/env) and
// options (--arg=/bin/env). Only the first path component can start either.
const launcherPath = `(?:(?:[^-=/` + privilegeOptionChar + `][^=/` + privilegeOptionChar +
	`]*)?/(?:[^` + privilegeOptionChar + `]*/)?)?`

// shellCommandPrefix shares command positions, assignments and launchers across command rules.
// Extra shell keywords and option arities vary by rule.
func shellCommandPrefix(keywords string, options func(string, []string) string) string {
	names := make([]string, 0, len(admissionWrappers))
	for name := range admissionWrappers {
		names = append(names, name)
	}
	slices.Sort(names)
	launchers := make([]string, 0, len(names))
	for _, name := range names {
		spec := admissionWrappers[name]
		option := options(name, spec.values)
		launcher := name + `(?:` + shellBlank + `(?:` + option + `))*` + shellBlank
		if spec.positional > 0 {
			launcher += privilegePositional + shellBlank
		}
		launchers = append(launchers, launcher)
	}
	assignment := `[A-Za-z_][A-Za-z0-9_]*=(?:` + privilegeWord + `)?` + shellBlank
	position := `(?:\A|[\n;&|(\x60]|\x22` + privilegeDoubleText + `(?:\$\(|\x60))`
	return `\A` + privilegeData + position + `[ \t]*(?:` + assignment + `|` + keywords + launcherPath + `(?:` + strings.Join(launchers, `|`) + `))*`
}

// env -S can splice a command into an option, including inside quoted text.
// Refuse protected targets without trying to interpret env's second grammar.
// Keep this terminal branch outside the repeated launcher alternatives.
func envSplitTarget(target string) string {
	options := shellOptions(admissionWrappers["env"].values, "0iv")
	flag := `(?:` + envSplitShort + `|` + envSplitLong + `[= \t])`
	// A quoted option can itself contain the split string. Keep its opening
	// quote paired so the closing quote cannot hide a later command boundary.
	single := `\x27(?:` + flag + `[^\x27]*(?:\x27` + envSplitSegment + `)?|` + envSplitLong + `\x27` + envSplitSegment + `)`
	double := `\x22(?:` + flag + privilegeDoubleText + `(?:\x22` + envSplitSegment + `)?|` + envSplitLong + `\x22` + envSplitSegment + `)`
	return shellProgram("env") + `(?:` + shellBlank + `(?:` + options + `))*` + shellBlank +
		`(?:` + flag + envSplitSegment + `|` + single + `|` + double + `)(?:` + target + `)[\x22\x27]?` + privilegeEnd
}

// Consume disjoint shell atoms up to a target, possibly inside a quoted
// operand. Bare list operators end this env command. The empty prefix covers -Sgit.
const envSplitSegment = `(?:(?:[^\n;&|()\x60\x22\x27\\]|\\(?s:.)|\x27[^\x27]*\x27|\x22` + privilegeDoubleText +
	`\x22)*(?:\x27[^\x27]*|\x22` + privilegeDoubleText + `)?\b)?`

// privilegeOptions separates flags with a value from all other option tokens.
func privilegeOptions(name string, values []string) string {
	if name == "env" {
		return shellOptions(values, "0iv")
	}
	return shellOptions(values, "")
}

// shellOptions permits a run of argument-free letters before a value flag (env -iu NAME).
func shellOptions(values []string, bundle string) string {
	other := privilegeFlagExcept(values, bundle)
	if len(values) == 0 {
		return other
	}
	flags := strings.Join(values, `|`)
	if bundle != "" {
		flags = `-[` + bundle + `]*(?:` + strings.ReplaceAll(flags[1:], `|-`, `|`) + `)`
	}
	return `(?:` + flags + `)` + shellBlank + privilegeValue + `|` + other
}

// privilegeFlagExcept matches an option token except the exact flags taking a
// separate value. A trie keeps those alternatives disjoint without lookahead
// (unsupported by RE2). Otherwise `env -u env -u ...` has exponentially many
// parses as nested launchers versus option values in Python's re.
func privilegeFlagExcept(values []string, bundle string) string {
	edges := []map[byte]int{{}}
	terminal := []bool{false}
	for _, value := range values {
		node := 0
		for i := 1; i < len(value); i++ {
			next, found := edges[node][value[i]]
			if !found {
				next = len(edges)
				edges[node][value[i]] = next
				edges = append(edges, map[byte]int{})
				terminal = append(terminal, false)
			}
			node = next
		}
		terminal[node] = true
	}
	other := privilegeFlagTrie(edges, terminal, bundle)
	if bundle != "" {
		return `-[` + bundle + `]*` + other + `?`
	}
	return `-` + other
}

// privilegeFlagTrie renders leaves before parents: no recursive traversal.
func privilegeFlagTrie(edges []map[byte]int, terminal []bool, bundle string) string {
	patterns := make([]string, len(edges))
	for node := len(edges) - 1; node >= 0; node-- {
		letters := make([]byte, 0, len(edges[node]))
		for letter := range edges[node] {
			letters = append(letters, letter)
		}
		slices.Sort(letters)
		excluded := privilegeOptionChar
		if node == 0 {
			excluded += bundle
		}
		parts := make([]string, 0, len(letters)+1)
		for _, letter := range letters {
			literal := fmt.Sprintf(`\x%02x`, letter)
			excluded += literal
			parts = append(parts, literal+patterns[edges[node][letter]])
		}
		parts = append(parts, `[^`+excluded+`][^`+privilegeOptionChar+`]*`)
		patterns[node] = `(?:` + strings.Join(parts, `|`) + `)`
		if node > 0 && !terminal[node] {
			patterns[node] += `?`
		}
	}
	return patterns[0]
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"regexp"
	"slices"
	"strings"
)

// scopeForms holds each property a scope may set and still be read through, with the only forms of its value
// that are taken. systemd-run can refuse another form, so the wrapper then stays and decides.
var scopeForms = map[string]*regexp.Regexp{
	"MemoryHigh":    regexp.MustCompile(`^([1-9][0-9]{0,5}[KMGT]|infinity)$`),
	"MemoryMax":     regexp.MustCompile(`^([1-9][0-9]{0,5}[KMGT]|infinity)$`),
	"MemorySwapMax": regexp.MustCompile(`^(0|[1-9][0-9]{0,5}[KMGT]|infinity)$`),
	"TasksMax":      regexp.MustCompile(`^([1-9][0-9]{0,9}|infinity)$`),
	"CPUQuota":      regexp.MustCompile(`^[1-9][0-9]{0,4}%$`),
	"CPUWeight":     regexp.MustCompile(`^([1-9][0-9]{0,3}|10000|idle)$`),
	"IOWeight":      regexp.MustCompile(`^([1-9][0-9]{0,3}|10000)$`),
}

// scopeFlags are the options without a value that a read-through scope takes.
var scopeFlags = []string{"--user", "--scope", "--quiet", "-q", "--collect", "-G", "--expand-environment=no"}

// scopeWord is the form of the other options of one word: a unit name without a suffix of its own, and a
// priority an unprivileged caller can set. A slice is not on the list, since it has limits of its own.
var scopeWord = regexp.MustCompile(`^--(unit=[A-Za-z0-9_-]{1,200}|nice=1?[0-9])$`)

// UnscopedStep returns the step behind `systemd-run --user --scope` when that scope does nothing but
// limit it. On an executor the pod is the limit and no user manager runs. Any other option, such as
// a variable, a working directory or another user, changes the step: then argv comes back unchanged.
// So does a step with a dollar sign when systemd-run would expand it.
func UnscopedStep(argv []string) []string {
	if _, step, ok := splitScope(argv); ok {
		return step
	}
	return argv
}

// UnenforcedScopeLimit returns the first property of the scope UnscopedStep reads through that an executor
// would not hold the step to, or "". podBytes is the MemoryMax its pod enforces. Such a step stays on the
// workstation, since an executor would give it more than its caller allowed.
func UnenforcedScopeLimit(argv []string, podBytes uint64) string {
	options, _, ok := splitScope(argv)
	if !ok {
		return ""
	}
	for i := 0; i < len(options); i++ {
		property, sets := attachedProperty(options[i])
		if options[i] == "-p" || options[i] == "--property" {
			i++ // scopeWords took the option with its value
			property, sets = options[i], true
		}
		if sets && !executorKeeps(property, podBytes) {
			return property
		}
	}
	return ""
}

// executorKeeps reports a property an executor holds the step to as tightly or tighter. MemoryHigh throttles
// and caps nothing, and a weight only shares a busy host. The pod holds a MemoryMax of podBytes. It has no
// known bound on swap, tasks or CPU time, so of those only MemorySwapMax=infinity, which bounds nothing, is kept.
func executorKeeps(property string, podBytes uint64) bool {
	name, value, _ := strings.Cut(property, "=")
	switch name {
	case "MemoryHigh", "CPUWeight", "IOWeight":
		return true
	case "MemoryMax":
		bytes, err := LimitsMemoryMaxBytes(Limits{MemoryHigh: value, MemoryMax: value, MemorySwapMax: "0"})
		return value == "infinity" || err == nil && bytes >= podBytes
	case "MemorySwapMax":
		return value == "infinity"
	}
	return false
}

// splitScope reads argv as `systemd-run OPTIONS STEP` for a scope of this user that does nothing but limit
// or name the step.
func splitScope(argv []string) (options, step []string, ok bool) {
	if len(argv) == 0 || argv[0] != "systemd-run" {
		return nil, nil, false
	}
	at := 1
	for at < len(argv) {
		n := scopeWords(argv[at:])
		if n == 0 {
			break
		}
		at += n
	}
	options, step = argv[1:at], argv[at:]
	if len(step) > 0 && step[0] == "--" {
		step = step[1:]
	}
	if len(step) == 0 || !programWord(step[0]) || !limitsOnly(options, step) {
		return nil, nil, false
	}
	return options, step, true
}

// limitsOnly reports whether options start a scope of this user that leaves the words of step alone.
func limitsOnly(options, step []string) bool {
	if !slices.Contains(options, "--user") || !slices.Contains(options, "--scope") {
		return false
	}
	return slices.Contains(options, "--expand-environment=no") || !slices.ContainsFunc(step, expands)
}

// expands reports a word systemd-run may change: it replaces variables in the words of a scope.
func expands(word string) bool {
	return strings.Contains(word, "$")
}

// programWord reports a word that can name a program: no option and no variable assignment.
func programWord(word string) bool {
	return !strings.HasPrefix(word, "-") && !strings.Contains(word, "=")
}

// scopeWords counts the words of one option that changes neither the step nor its surroundings, or
// returns 0 for the first other word.
func scopeWords(argv []string) int {
	word := argv[0]
	switch {
	case slices.Contains(scopeFlags, word) || scopeWord.MatchString(word):
		return 1
	case word == "-p" || word == "--property":
		if len(argv) > 1 && scopeProperty(argv[1]) {
			return 2
		}
		return 0
	}
	if property, sets := attachedProperty(word); sets && scopeProperty(property) {
		return 1
	}
	return 0
}

// attachedProperty reads the property of an option written in one word.
func attachedProperty(word string) (string, bool) {
	if property, long := strings.CutPrefix(word, "--property="); long {
		return property, true
	}
	return strings.CutPrefix(word, "-p")
}

// scopeProperty reports a property of the list with a value of its form.
func scopeProperty(property string) bool {
	name, value, _ := strings.Cut(property, "=")
	form, listed := scopeForms[name]
	return listed && form.MatchString(value)
}

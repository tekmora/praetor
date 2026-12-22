// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"slices"
	"strings"
)

const privilegeEnd = `(?:[ \t\r\n;&|()\x60]|$)`

// privilegeNames declares the rule's necessary-literal list and protected privilege programs.
var privilegeNames = []string{"sudo", "doas", "pkexec", "run0", "su"}

const privilegeCommandSource = `\b(sudo|doas|pkexec|run0)\b|\bsu\b[^\n]*\s(-c|--command|--session-command)\b`

// PrivilegeCommandSource returns the canonical built-in privilege escalation rule pattern.
func PrivilegeCommandSource() string {
	return privilegeCommandSource
}

// privilegeCommandRule returns the built-in privilege escalation rule source.
func privilegeCommandRule() string {
	return privilegeCommandSource
}

// shellProgram matches a command name, optionally reached through a filesystem path.
func shellProgram(name string) string {
	return `(?:[^ \t\n;&|()\x60\x22\x27]*/)?(?:` + name + `)`
}

// isPrivilegeArgv reports whether command base name and args invoke a privilege escalator.
func isPrivilegeArgv(name string, args []string) bool {
	if slices.Contains(directPrivilegePrograms, name) {
		return true
	}
	if name == "su" {
		triggered, _ := parseSuCommandOption(args)
		return triggered
	}
	return false
}

// isEnvSplitOptionToken reports whether token is env -S or an unambiguous --split-string prefix.
func isEnvSplitOptionToken(token string) bool {
	if strings.HasPrefix(token, "--") {
		canonical, _, _ := resolveLongOption(wrapperSpecs["env"], beforeEquals(token[2:]))
		return canonical == "split-string"
	}
	if len(token) <= 1 || token[0] != '-' {
		return false
	}
	spec := wrapperSpecs["env"]
	for j := 1; j < len(token); j++ {
		if token[j] == 'S' {
			return true
		}
		if strings.ContainsRune(spec.shortReq, rune(token[j])) {
			return false
		}
	}
	return false
}

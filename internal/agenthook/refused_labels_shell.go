// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"regexp"
	"strings"
)

// Unreadable scripts only matter when they can add a label.
var forgeWriteMention = regexp.MustCompile(`(?s)\bgh\b.*?\b(?:(?:pr|issue)\b.*?\b(?:new|create|edit)\b.*?-(?:-add-label|-label|[defwh]*l)|label\b.*?\bcreate\b|api\b.*?(?:/labels\b|addLabelsToLabelable|labelIds|labels|--input))`)

// definition skips description, colour and repository operands before the label name.
func (w *forgeWrite) definition(args []string) {
	for i := 0; i < len(args) && i < maxForgeTextWords; i++ {
		word := unquoteShellWord(args[i])
		switch word {
		case "-d", "--description", "-c", "--color", "-R", "--repo", "--hostname":
			i++
		default:
			if !strings.HasPrefix(word, "-") {
				w.names = []string{word}
				if unresolvedPRTitleArgument(args[i]) {
					w.opaque = "dynamic name"
				}
				return
			}
		}
	}
}

// options uses the same value flags and short clusters as the PR title reader.
func (w *forgeWrite) options(args []string, action string) {
	short, long := "-l", "--label"
	if action == "edit" {
		short, long = "", "--add-label"
	}
	for i := 0; i < len(args) && i < maxForgeTextWords; i++ {
		word := unquoteShellWord(args[i])
		if word == "--" {
			return
		}
		if value, raw, next, ok := ghDecodedFlag(args, i, short, long); ok {
			if unresolvedPRTitleArgument(raw) {
				w.opaque = "dynamic label"
				return
			}
			w.addList(value)
			i = next
		} else if ghPRValueFlag(word) {
			i++
		}
	}
}

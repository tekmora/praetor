// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// Unreadable scripts only matter when they can add a label.
var labelWriteMention = regexp.MustCompile(`(?s)\bgh\b.*?\b(?:(?:pr|issue)\b.*?\b(?:new|create|edit)\b.*?-(?:-add-label|-label|[defwh]*l)|label\b.*?\bcreate\b|api\b.*?(?:/labels\b|addLabelsToLabelable))`)

// commandLabelWrites shares the title guard's literal reader and structured fallback.
func commandLabelWrites(command, dir string) []labelWrite {
	if !ghWordPattern.MatchString(command) {
		return nil
	}
	prefix, argv, err := literalGHCommand(command)
	if err == nil {
		if len(argv) == 0 {
			return nil
		}
		prefix.dir = dir
		return appendLabelWrite(nil, prefix, argv[1:])
	}
	return segmentLabelWrites(command, dir)
}

// segmentLabelWrites keeps operands from different commands separate.
func segmentLabelWrites(command, dir string) []labelWrite {
	segments, ok := hiss.ShellCodeCommands(command, maxForgeTextSegments, nil)
	if !ok || len(segments) > maxForgeTextSegments {
		return indirectLabelWrite(command)
	}
	var writes []labelWrite
	for i := 0; i < len(segments) && i < maxForgeTextSegments; i++ {
		words := segments[i].Words
		if len(words) > maxForgeTextWords {
			return indirectLabelWrite(command)
		}
		switch commandName(words[0].Value) {
		case "gh":
			args := ghSourceArgs(words[1:])
			writes = appendLabelWrite(writes, ghPRTitleCall{dir: dir, prefixUnknown: true}, args)
		case "bash", "sh", "zsh", "fish", "eval", "dash", "ksh", "ssh", "alias":
			writes = append(writes, indirectLabelWrite(strings.Join(ghSourceArgs(words), " "))...)
		}
	}
	return writes
}

// indirectLabelWrite refuses an opaque launch only when a label write is present.
func indirectLabelWrite(command string) []labelWrite {
	if labelWriteMention.MatchString(prTitleSpelling.Replace(command)) {
		return []labelWrite{{opaque: true, target: ghPRTitleCall{nodeTarget: true}}}
	}
	return nil
}

// appendLabelWrite keeps reads and removal flags out of settings lookup.
func appendLabelWrite(writes []labelWrite, prefix ghPRTitleCall, args []string) []labelWrite {
	sub, next, _ := nextGHPositional(args, 0)
	action, after, _ := nextGHPositional(args, next)
	var w labelWrite
	switch {
	case sub == "api":
		w = apiLabelWrite(scanGHAPIArgs(args[next:]))
	case sub == "label" && action == "create":
		w.target = ghPRTitleOptions(prefix, args)
		w.definition(args[after:])
	case (sub == "pr" || sub == "issue") && titleAction(action):
		w.target = ghPRTitleOptions(prefix, args)
		w.options(args[after:], action)
	}
	if w.opaque || len(w.names) > 0 {
		return append(writes, w)
	}
	return writes
}

// definition skips description, colour and repository operands before the label name.
func (w *labelWrite) definition(args []string) {
	for i := 0; i < len(args) && i < maxForgeTextWords; i++ {
		word := unquoteShellWord(args[i])
		switch word {
		case "-d", "--description", "-c", "--color", "-R", "--repo", "--hostname":
			i++
		default:
			if !strings.HasPrefix(word, "-") {
				w.names = []string{word}
				w.opaque = unresolvedPRTitleArgument(args[i])
				return
			}
		}
	}
}

// options uses the same value flags and short clusters as the PR title reader.
func (w *labelWrite) options(args []string, action string) {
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
				w.opaque = true
				return
			}
			w.addList(value)
			i = next
		} else if ghPRValueFlag(word) {
			i++
		}
	}
}

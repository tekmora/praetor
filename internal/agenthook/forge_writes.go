// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"net/url"
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// decodeForgeWrites is the single pre-tool decoder. No forge command is executed.
func decodeForgeWrites(ctx context.Context, c Canonical, dir string) []forgeWrite {
	if len(c.ToolInput) > 0 {
		return toolForgeWrites(c)
	}
	dir = commandBase(c, dir)
	prefix, argv, err := literalGHCommand(c.Command)
	if err != nil {
		return shellForgeWrites(ctx, c.Command, dir, err.Error())
	}
	if len(argv) == 0 {
		return nil
	}
	prefix.dir = dir
	return ghWrites(ctx, prefix, argv[1:], "")
}

// shellForgeWrites follows executable substitutions and resolved launchers, never ordinary data words.
func shellForgeWrites(ctx context.Context, command, dir, reason string) []forgeWrite {
	segments, ok := forgeSegments(command)
	if !ok {
		return indirectWrites(command, reason)
	}
	var writes []forgeWrite
	for i := 0; i < len(segments) && i < maxForgeTextSegments; i++ {
		words := segments[i].Words
		prefix := segments[i].Prefix
		if len(prefix) > 0 && commandName(prefix[0].Value) == "env" {
			words = append(prefix, words...)
		}
		if len(words) > maxForgeTextWords {
			return indirectWrites(command, reason)
		}
		batch := segmentWrites(ctx, words, command, dir, reason)
		if len(writes)+len(batch) > maxForgeTextSegments {
			return opaqueWrites("shell write bound")
		}
		writes = append(writes, batch...)
	}
	return writes
}

// forgeSegments adds only substitutions from expandable documents masked by ShellCodeCommands.
func forgeSegments(command string) ([]hiss.ShellCodeCommand, bool) {
	segments, ok := hiss.ShellCodeCommands(command, maxForgeTextSegments, nil)
	if !ok || len(segments) > maxForgeTextSegments {
		return nil, false
	}
	if !strings.Contains(command, "<<") {
		return segments, true
	}
	_, nested, err := readCommandSpans(command)
	if err != nil || len(nested) > maxForgeTextSegments {
		return nil, false
	}
	for i := 0; i < len(nested) && i < maxForgeTextSegments; i++ {
		if !nested[i].document {
			continue
		}
		segments, ok = appendDocumentCommands(segments, nested[i])
		if !ok {
			return nil, false
		}
	}
	return segments, true
}

// appendDocumentCommands uses the existing document scanner to exclude escaped and inert data.
func appendDocumentCommands(segments []hiss.ShellCodeCommand, input shellInput) ([]hiss.ShellCodeCommand, bool) {
	_, execs, err := scanShellInput(input)
	if err != nil || len(execs) > maxForgeTextSegments {
		return nil, false
	}
	for j := 0; j < len(execs) && j < maxForgeTextSegments; j++ {
		parts, ok := hiss.ShellCodeCommands(execs[j].text, maxForgeTextSegments, nil)
		if !ok || len(segments)+len(parts) > maxForgeTextSegments {
			return nil, false
		}
		segments = append(segments, parts...)
	}
	return segments, true
}

// segmentWrites also resolves path-qualified wrappers through the directory walker.
func segmentWrites(ctx context.Context, words []hiss.ShellCodeWord, command, dir, reason string) []forgeWrite {
	program, args, base, _, wrapped := walkCommandWords(ghSourceArgs(words), dir)
	switch commandName(program) {
	case "gh":
		return ghWrites(ctx, ghPRTitleCall{dir: base, prefixUnknown: true}, args, reason)
	case "function", "alias", "eval", "source", ".", "parallel", "ssh", "sh", "bash", "rbash", "csh", "tcsh", "fish", "zsh", "su", "busybox", "dash", "ash", "ksh", "mksh", "find", "docker", "podman":
		return indirectWrites(command, reason)
	}
	if unresolvedPRTitleArgument(words[0].Text) && len(words) > 1 && words[1].Value == "pr" {
		return []forgeWrite{{target: ghPRTitleCall{titleOpaque: reason, indirectTarget: true}}}
	}
	if wrapped && program == "" || strings.Contains(program, "gh ") {
		return indirectWrites(shellWordsText(ghSourceArgs(words)), reason)
	}
	return nil
}

// indirectWrites confines text matching to unreadable calls and code launchers.
func indirectWrites(command, reason string) []forgeWrite {
	w := forgeWrite{kind: "shell", target: ghPRTitleCall{indirectTarget: true}}
	if mentionsPRTitleWrite(command) {
		w.target.titleOpaque = reason
	}
	if forgeWriteMention.MatchString(prTitleSpelling.Replace(command)) {
		w.opaque = reason
	}
	if !w.hasLabels() && !w.target.hasTitle() {
		return nil
	}
	return []forgeWrite{w}
}

// opaqueWrites records a form whose payload may change either protected field.
func opaqueWrites(reason string) []forgeWrite {
	return []forgeWrite{{kind: "forge write", opaque: reason, target: ghPRTitleCall{indirectTarget: true, titleOpaque: reason}}}
}

// ghWrites selects the command and action before decoding any of their operands.
func ghWrites(ctx context.Context, prefix ghPRTitleCall, args []string, indirect string) []forgeWrite {
	sub, next, _ := nextGHPositional(args, 0)
	if sub == "api" {
		return apiForgeWrites(ctx, prefix.dir, scanGHAPIArgs(args[next:]), indirect)
	}
	if sub == "alias" {
		return indirectWrites("gh "+shellWordsText(args), "gh alias")
	}
	action, after, _ := nextGHPositional(args, next)
	if dynamicAction(args, sub, next, after) {
		return opaqueWrites("unresolved shell syntax in gh action")
	}
	if sub == "label" {
		return labelDefinition(prefix, action, args, after)
	}
	if (sub != "pr" && sub != "issue") || !titleAction(action) {
		return unknownGHWrite(prefix, args)
	}
	return issueOrPullWrite(prefix, args, sub, action, after, indirect)
}

// unknownGHWrite keeps explicit write methods on unsupported gh forms subject to repository scope.
func unknownGHWrite(prefix ghPRTitleCall, args []string) []forgeWrite {
	request := scanGHAPIArgs(args)
	if request.method == "" || request.method == "DELETE" || !request.writes() {
		return nil
	}
	target := ghPRTitleOptions(prefix, args)
	target.titleOpaque = "unknown gh write method"
	return []forgeWrite{{kind: "gh", target: target, opaque: "unknown write method"}}
}

// issueOrPullWrite retains the target even when only one protected field is opaque.
func issueOrPullWrite(prefix ghPRTitleCall, args []string, sub, action string, after int, indirect string) []forgeWrite {
	w := forgeWrite{kind: "gh " + sub + " " + action, target: ghPRTitleOptions(prefix, args)}
	if action == "edit" {
		w.editTarget(args[after:])
	}
	w.options(args[after:], action)
	if sub == "issue" {
		w.target.explicit, w.target.unknown = false, ""
	} else if indirect != "" && (action != "edit" || w.target.hasTitle() || indirect != wrapperReason) {
		w.target.titleOpaque = indirect
		w.target.indirectTarget = indirect != wrapperReason
	}
	return []forgeWrite{w}
}

// dynamicAction checks expansions only while the command remains undecided.
func dynamicAction(args []string, sub string, next, after int) bool {
	if sub == "pr" || sub == "issue" || sub == "label" {
		next = after
	}
	for i := 0; i < next && i < maxForgeTextWords; i++ {
		if unresolvedPRTitleArgument(args[i]) {
			return true
		}
	}
	return false
}

// labelDefinition covers new definitions, renames and an uninspectable remote clone.
func labelDefinition(prefix ghPRTitleCall, action string, args []string, after int) []forgeWrite {
	w := forgeWrite{kind: "gh label", target: ghPRTitleOptions(prefix, args)}
	w.target.explicit, w.target.unknown = false, ""
	switch action {
	case "create":
		w.definition(args[after:])
	case "edit":
		w.rename(args[after:])
	case "clone":
		w.opaque = "label clone"
	default:
		return nil
	}
	return []forgeWrite{w}
}

// rename skips non-name flag operands while selecting the final rename.
func (w *forgeWrite) rename(args []string) {
	for i := 0; i < len(args) && i < maxForgeTextWords; i++ {
		switch unquoteShellWord(args[i]) {
		case "--":
			return
		case "-d", "--description", "-c", "--color", "-R", "--repo", "--hostname":
			i++
			continue
		}
		if name, raw, next, ok := ghDecodedFlag(args, i, "-n", "--name"); ok {
			i = next
			w.names = []string{name}
			if unresolvedPRTitleArgument(raw) {
				w.opaque = "dynamic rename"
			}
		}
	}
}

var editURLPath = regexp.MustCompile("^/([^/]+/[^/]+)/(?:pull|issues)/[0-9]+")

// editTarget gives a positional URL precedence over -R, skipping every flag operand.
func (w *forgeWrite) editTarget(args []string) {
	options := true
	for i := 0; i < len(args) && i < maxForgeTextWords; i++ {
		word := unquoteShellWord(args[i])
		if options && strings.HasPrefix(word, "-") {
			if word == "--" {
				options = false
			}
			if ghPRValueFlag(word) {
				i++
			}
			continue
		}
		u, err := url.Parse(word)
		if err != nil || u.Host == "" {
			continue
		}
		if m := editURLPath.FindStringSubmatch(u.Path); m != nil {
			w.target.repo, w.target.repoRaw = m[1], word
			return
		}
	}
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

var (
	prTitleActions        = map[string]bool{"create": true, "new": true, "edit": true}
	prTitleShells         = map[string]bool{"sh": true, "bash": true, "dash": true, "ash": true, "zsh": true, "ksh": true, "mksh": true}
	prEnvironmentCommands = map[string]bool{"export": true, "declare": true, "typeset": true, "readonly": true, "local": true, "unset": true}
	rawPRTitleWrite       = regexp.MustCompile(`\bgh\b[^;&|]*\bpr\b[^;&|]*\b(create|new|edit)\b[^;&|]*[\s'"](--title\b|-[defwh]*t)`)
	prTargetVariable      = regexp.MustCompile(`^(GH_REPO|GH_HOST)(\+?=|$)`)
	prRemoteSetting       = regexp.MustCompile(`(?i)^(remote\..+\.(url|gh-resolved)|url\..+\.insteadof)$`)
)

// prTitleTargetChange records changes made before the next call, never later statements.
func prTitleTargetChange(word string, args, words []string) string {
	if slices.Contains(admissionPrelude, word) {
		words = args
		word, args, _, _, _ = walkCommandWords(words, "")
	}
	switch {
	case word == "":
		args = words // An assignment-only statement changes the shell environment.
	case commandName(word) == "git":
		if changesPRRemote(args) {
			return "earlier Git statement may change the repository remote URL"
		}
		return ""
	case !prEnvironmentCommands[word]:
		return ""
	}
	for i := 0; i < len(args) && i < maxForgeTextWords; i++ {
		if match := prTargetVariable.FindStringSubmatch(unquoteShellWord(args[i])); match != nil {
			return "earlier statement may change " + match[1]
		}
	}
	return ""
}

// changesPRRemote recognises remote selection and URL rewrites after Git global flags.
func changesPRRemote(args []string) bool {
	args, _ = gitSHAArguments(args, "")
	if len(args) < 2 {
		return false
	}
	switch unquoteShellWord(args[0]) {
	case "remote":
		switch unquoteShellWord(args[1]) {
		case "set-url", "add", "remove", "rm", "rename":
			return true
		}
	case "config":
		return changesPRRemoteConfig(args[1:])
	}
	return false
}

// changesPRRemoteConfig distinguishes inspection from setting or removing a key.
func changesPRRemoteConfig(args []string) bool {
	remove := false
	for i := 0; i < len(args) && i < maxForgeTextWords; i++ {
		word := unquoteShellWord(args[i])
		switch word {
		case "get", "list", "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l":
			return false
		case "unset", "--unset", "--unset-all":
			remove = true
		}
		if prRemoteSetting.MatchString(word) {
			return remove || i+1 < len(args)
		}
	}
	return false
}

// collectPRTitleCalls keeps the shared walker's directory and target information.
// A second, source-aware view exposes executable commands inside compound statements
// and substitutions while excluding comments, quoted examples and here-document data.
func collectPRTitleCalls(command, dir string) ([]ghPRTitleCall, error) {
	scan := prTitleScan{scripts: []string{command}}
	text, err := scan.commandText(command)
	if err != nil {
		return nil, err
	}
	calls, err := collectGHWriteCalls(text, dir)
	if err != nil {
		return nil, err
	}
	scan.calls = explicitPRTitleCalls(calls)
	scan.seen = make(map[string]int, len(scan.calls))
	for i := 0; i < len(scan.calls) && i < maxForgeTextSegments; i++ {
		scan.seen[strings.Join(scan.calls[i].call.args, "\x00")]++
	}
	for i := 0; i < len(scan.scripts) && i < maxForgeTextSegments; i++ {
		if err := scan.inspect(scan.scripts[i]); err != nil {
			return nil, err
		}
	}
	return scan.calls, nil
}

// commandText masks document data and queues shell input and executable substitutions.
func (scan *prTitleScan) commandText(command string) (string, error) {
	if !strings.Contains(command, "<<") {
		return command, nil
	}
	s := shellSpans{command: command, judged: []byte(command), wordStart: -1, executionStart: -1}
	for s.position < len(command) {
		start := s.position
		if !s.step() || s.err != nil {
			return "", s.err
		}
		if command[start] == '\n' && s.position > start+1 && len(s.parts) > 0 {
			owner, _, _ := strings.Cut(s.parts[len(s.parts)-1].text, "<<")
			word, _, _, _, _ := walkCommandWords(strings.Fields(owner), "")
			if prTitleShells[commandName(word)] {
				scan.scripts = append(scan.scripts, command[start+1:s.position])
			}
		}
	}
	return string(s.judged), scan.documentExpansions(s.nested)
}

// documentExpansions reads executable spans only in expandable here-documents.
func (s *prTitleScan) documentExpansions(inputs []shellInput) error {
	for i := 0; i < len(inputs); i++ {
		if !inputs[i].document || !ghWordPattern.MatchString(inputs[i].text) {
			continue
		}
		_, nested, err := scanShellInput(inputs[i])
		if err != nil {
			return err
		}
		if len(s.scripts)+len(nested) > maxForgeTextSegments {
			return fmt.Errorf("document substitutions exceed %d segments", maxForgeTextSegments)
		}
		for j := 0; j < len(nested) && j < maxForgeTextSegments; j++ {
			s.scripts = append(s.scripts, nested[j].text)
		}
	}
	return nil
}

// prTitleScan counts occurrences so a judged call cannot hide an identical nested call.
type prTitleScan struct {
	calls   []ghPRTitleCall
	seen    map[string]int
	scripts []string
}

// inspect queues literal shell programs without evaluating them or recursing.
func (s *prTitleScan) inspect(script string) error {
	commands, ok := hiss.ShellCodeCommands(script, admissionMaxLines, nil)
	if !ok && rawPRTitleWrite.MatchString(script) {
		return fmt.Errorf("cannot inspect shell syntax around a pull request title")
	}
	if len(commands) > maxForgeTextSegments {
		return fmt.Errorf("shell command exceeds %d segments", maxForgeTextSegments)
	}
	for i := 0; i < len(commands) && i < maxForgeTextSegments; i++ {
		words := commands[i].Words
		if len(words) > maxForgeTextWords {
			return fmt.Errorf("shell command exceeds %d words", maxForgeTextWords)
		}
		s.inspectWords(words)
		if len(s.calls) > maxForgeTextSegments || len(s.scripts) > maxForgeTextSegments {
			return fmt.Errorf("nested shell commands exceed %d segments", maxForgeTextSegments)
		}
	}
	return nil
}

// prTitleProgram strips Bash's named function opener before walking the command.
func prTitleProgram(words []hiss.ShellCodeWord) (string, []string) {
	if len(words) >= 3 && words[0].Code == "function" && words[2].Code == "{" {
		words = words[3:]
	}
	raw := make([]string, len(words))
	for i := 0; i < len(words) && i < maxForgeTextWords; i++ {
		raw[i] = words[i].Text
	}
	word, args, _, _, _ := walkCommandWords(raw, "")
	return commandName(unquoteShellWord(word)), args
}

// inspectWords uses the same gh action and flag grammar for direct and hidden calls.
func (s *prTitleScan) inspectWords(words []hiss.ShellCodeWord) {
	name, args := prTitleProgram(words)
	if name != "gh" {
		if script := prTitleShellScript(name, args); ghWordPattern.MatchString(script) {
			s.scripts = append(s.scripts, script)
		}
		return
	}
	key := strings.Join(args, "\x00")
	if s.seen[key] > 0 {
		s.seen[key]--
		return
	}
	subcmd, rest, ok := classifyGHCall(args)
	if !ok || !isPRTitleAction(subcmd, args, rest) {
		return
	}
	candidate := ghPRTitleOptions(args)
	if candidate.explicit || candidate.unknown != "" {
		candidate.call.uncertain = "shell syntax hides the gh invocation from the direct command reader"
		s.calls = append(s.calls, candidate)
	}
}

// prTitleShellScript returns only the executable argument, excluding shell positional data.
func prTitleShellScript(name string, args []string) string {
	switch {
	case name == "eval":
		return shellWordsText(args)
	case prTitleShells[name]:
		for i := 0; i+1 < len(args) && i < maxForgeTextWords; i++ {
			flag := unquoteShellWord(args[i])
			switch flag {
			case "-o", "-O", "--init-file", "--rcfile":
				i++
				continue
			}
			if !strings.HasPrefix(flag, "-") || flag == "--" {
				break
			}
			if !strings.HasPrefix(flag, "--") && strings.Contains(flag, "c") {
				return unquoteShellWord(args[i+1])
			}
		}
	}
	return ""
}

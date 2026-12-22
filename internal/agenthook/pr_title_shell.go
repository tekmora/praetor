// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

const wrapperReason = "wrapper or indirect command"

// Only unreadable input and indirect launches need a text fallback.
var (
	prTitleMention  = regexp.MustCompile(`(?s)\bgh\b.*?(?:\bpr\b.*?(?:\b(create|new|edit)\b|\$)|\bapi\b.*?\b(pulls|issues|graphql)\b)`)
	prTitleSpelling = strings.NewReplacer("\\\r\n", "", "\\\n", "", "'", "", "\"", "", "\\", "")
	prTitleRedirect = regexp.MustCompile(`^(?:&>>?|[0-9]*(?:<<<|<<-?|>>|<>|[<>]&|>\||[<>]))`)
)

// mentionsPRTitleWrite also recognises quoted fragments and escapes in unreadable input.
func mentionsPRTitleWrite(command string) bool {
	return prTitleMention.MatchString(command) || prTitleMention.MatchString(prTitleSpelling.Replace(command))
}

// ghSourceArgs retains raw spelling for flag and expansion checks in one segment.
func ghSourceArgs(words []hiss.ShellCodeWord) []string {
	args := make([]string, len(words))
	for i := 0; i < len(words) && i < maxForgeTextWords; i++ {
		args[i] = words[i].Text
	}
	return args
}

// titleAction names the PR actions that accept a title.
func titleAction(action string) bool {
	return action == "create" || action == "new" || action == "edit"
}

// literalGHCommand returns the literal gh argv or no call for inert data.
// A pipeline or substitution fails before a data command can be exempted.
func literalGHCommand(command string) (ghPRTitleCall, []string, error) {
	words, err := literalCommandWords(command)
	if err != nil {
		return ghPRTitleCall{}, nil, err
	}
	prefix, argv := ghCommandRepository(words)
	if len(argv) == 0 {
		return prefix, nil, nil
	}
	switch unquoteShellWord(argv[0]) {
	case "echo", "printf", "cat":
		return prefix, nil, nil
	case "git":
		if len(argv) > 1 && argv[1] == "commit" {
			return prefix, nil, nil
		}
	case "gh":
		argv[0] = "gh"
		return prefix, argv, nil
	}
	return prefix, nil, errors.New(wrapperReason)
}

// literalCommandWords reads only literal argv, retaining raw spelling for flagValue.
// Redirections may occur between any two words or directly against another word.
func literalCommandWords(command string) ([]string, error) {
	s := shellSpans{command: strings.ReplaceAll(command, "\r\n", "\n")}
	var words []string
	for steps := 0; steps <= maxForgeTextWords; steps++ {
		s.position = skipTitleBlanks(s.command, s.position)
		if s.position == len(s.command) || s.command[s.position] == '\n' || s.command[s.position] == '#' {
			return words, finishPRTitleCommand(&s)
		}
		if op := prTitleRedirect.FindString(s.command[s.position:]); op != "" {
			if err := skipPRTitleRedirect(&s, op); err != nil {
				return nil, err
			}
			continue
		}
		word, err := literalPRTitleWord(&s)
		if err != nil {
			return nil, err
		}
		words = append(words, word)
	}
	return nil, fmt.Errorf("command exceeds %d words", maxForgeTextWords)
}

// skipTitleBlanks skips unquoted blanks and line continuations between words.
func skipTitleBlanks(command string, at int) int {
	for at < len(command) {
		switch {
		case command[at] == ' ' || command[at] == '\t':
			at++
		case strings.HasPrefix(command[at:], "\\\n"):
			at += 2
		default:
			return at
		}
	}
	return at
}

// literalPRTitleWord stops at shell metacharacters outside quotes. Unsupported
// operations cannot silently become part of a title, option or redirect operand.
func literalPRTitleWord(s *shellSpans) (string, error) {
	var quote hiss.QuoteStepper
	start := s.position
	for s.position < len(s.command) {
		ch := s.command[s.position]
		if !quote.Open() && strings.IndexByte(" \t\n;&|<>()", ch) >= 0 {
			break
		}
		if quote.OpenQuote() != '\'' && strings.HasPrefix(s.command[s.position:], "\\\n") {
			return "", fmt.Errorf("line continuation inside word")
		}
		s.position = quote.Step(s.command, s.position) + 1
	}
	if quote.Open() || quote.ExceededLimit() {
		return "", fmt.Errorf("unreadable shell word")
	}
	if start == s.position {
		return "", fmt.Errorf("shell structure or missing redirect operand")
	}
	word := s.command[start:s.position]
	if unresolvedPRTitleArgument(word) {
		return "", fmt.Errorf("unresolved shell syntax in argument")
	}
	return word, nil
}

// skipPRTitleRedirect consumes exactly one operand. Only << and <<- queue a body.
func skipPRTitleRedirect(s *shellSpans, op string) error {
	s.position = skipTitleBlanks(s.command, s.position+len(op))
	operator := strings.TrimLeft(op, "0123456789")
	if operator != "<<" && operator != "<<-" {
		_, err := literalPRTitleWord(s)
		return err
	}
	if len(s.documents) >= shellNestingLimit {
		return fmt.Errorf("too many here-documents")
	}
	line, _, _ := strings.Cut(s.command[s.position:], "\n")
	delimiter, quoted, width, err := util.ShellHereDocDelimiter(line)
	if err != nil {
		return err
	}
	s.documents = append(s.documents, shellDocument{delimiter: delimiter, tabs: operator == "<<-", expandable: !quoted})
	s.position += width
	return nil
}

// finishPRTitleCommand consumes document data with the shared bounded reader.
// Substitutions in expandable documents can execute another program.
func finishPRTitleCommand(s *shellSpans) error {
	line, _, _ := strings.Cut(s.command[s.position:], "\n")
	s.position = min(len(s.command), s.position+len(line)+1)
	for i := 0; i < len(s.documents) && i < shellNestingLimit; i++ {
		doc, start := s.documents[i], s.position
		if !s.documentBody(doc) {
			return s.err
		}
		body := s.command[start:s.position]
		if doc.expandable && (strings.Contains(body, "$(") || strings.Contains(body, "`") || strings.Contains(body, "\\\n")) {
			return fmt.Errorf("executable or continued here-document")
		}
	}
	if strings.Trim(s.command[s.position:], " \t\n") != "" {
		return fmt.Errorf("additional shell command")
	}
	return nil
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import "github.com/cordanaLLM/praetor/internal/util"

// CodeLines returns lines without literals and comments, so a caller can judge the shape of a declaration without a lexer of its own. It uses the
// stripper of the language scanners, with the text blocks of Java, Kotlin and Swift beside it, and reads every line of a Svelte file.
func CodeLines(rel string, lines []string) []string {
	strip := literalStripper{syn: cLikeSyntax}
	switch util.SourceLanguage(rel) {
	case "javascript", "typescript", "svelte":
		strip.syn = scriptSyntax
	case "java", "kotlin", "swift":
		strip.syn.tripleQuotes = true // a text block may hold any parenthesis
	}
	code := make([]string, len(lines))
	for i := range lines {
		code[i] = strip.strip(lines[i])
	}
	return code
}

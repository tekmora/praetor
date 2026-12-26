// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import "github.com/cordanaLLM/praetor/internal/util"

// CodeLines returns lines without literals and comments, so a caller can judge the shape of a declaration without a lexer of its own. It uses the
// stripper of the language scanners, with the text blocks of Java, Kotlin and Swift beside it, and reads every line of a Svelte file. The second
// result tells for each line whether a literal closes at its end, which its code no longer shows: const a = 'b' reads as const a =.
func CodeLines(rel string, lines []string) ([]string, []bool) {
	strip := literalStripper{syn: cLikeSyntax}
	switch util.SourceLanguage(rel) {
	case "javascript", "typescript", "svelte":
		strip.syn = scriptSyntax
	case "python":
		strip.syn = pythonSyntax // '...' is a string, # starts a comment and // divides
	case "java", "kotlin", "swift":
		strip.syn.tripleQuotes = true // a text block may hold any parenthesis
	}
	code, literal := make([]string, len(lines)), make([]bool, len(lines))
	for i := range lines {
		code[i] = strip.strip(lines[i])
		literal[i] = strip.literalLast
	}
	return code, literal
}

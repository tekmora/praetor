// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings

import (
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// maxWrappedLines bounds the lines of a wrapped parameter list that are read (HISS-02).
const maxWrappedLines = 64

// parameterList says, for a language, whether the text in front of a parenthesis at its place on the line declares a function whose parameter list
// the parenthesis opens. The line has to hold the whole declaration up to there. A call, a property, an annotation and a clause inside another
// declaration have a parenthesis too, and the comment above them is theirs.
var parameterList = map[string]func(before string) bool{
	"c":             typedFunction,
	"cpp":           typedFunction,
	"cuda":          typedFunction,
	"objective-c++": typedFunction,
	"java":          typedFunction,
	"rust":          regexp.MustCompile(`^\s*(?:pub(?:\([^()]*\))?\s+|default\s+|const\s+|async\s+|unsafe\s+|extern\s+(?:"[^"]*"\s+)?)*fn\s+(?:r#)?\w+\s*(?:<.*>)?\s*$`).MatchString,
	"kotlin":        regexp.MustCompile("^\\s*(?:\\w+\\s+)*(?:fun\\b[^=(]*[\\w`>]|constructor)\\s*$").MatchString,
	"swift":         regexp.MustCompile(`^\s*(?:\w+(?:\(\w+\))?\s+)*(?:func\s+[^\s(]+(?:<.*>)?|init[?!]?(?:<.*>)?)\s*$`).MatchString,
	"javascript":    scriptFunction,
	"typescript":    scriptFunction,
	"svelte":        scriptFunction,
}

var (
	// typedLine is a line of types, modifiers and a name, with no sign that belongs to an expression or a clause.
	typedLine = regexp.MustCompile(`^\s*(?:::)?[A-Za-z_~][\w:*&<>,.?\[\]~\s]*$`)
	// notTyped are words that make the line a statement or a clause, wherever they stand in front of the parenthesis.
	notTyped = []string{
		"return", "throw", "new", "else", "case", "goto", "using", "typedef", "co_return", "co_await", "co_yield",
		"if", "for", "while", "switch", "catch", "noexcept", "requires", "decltype", "alignas", "sizeof", "static_assert",
	}
	// scriptLine is a function, a method, or a name that a function expression or an arrow function is bound to.
	scriptLine = regexp.MustCompile(`^\s*(?:(?:export|default|public|private|protected|static|override|async|get|set|declare|abstract)\s+)*` +
		`(?:function\b\s*\*?\s*[\w$]*|\*?\s*#?[\w$]+|(?:(?:const|let|var|readonly)\s+)?#?[\w$]+\s*(?::[^=()]*)?[=:]\s*(?:async\s*)?(?:function\b\s*\*?\s*[\w$]*)?)\s*(?:<[^()]*>)?\s*$`)
	// scriptStatement is a line whose parenthesis belongs to a statement.
	scriptStatement = regexp.MustCompile(`^\s*(?:if|for|while|switch|catch|with|return|new|await|yield|typeof)\s*$`)
	// attributes are the attributes, decorators and annotations of a line, each with its arguments.
	attributes = regexp.MustCompile(`(?:@[\w.:]+|__attribute__)\s*(?:\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\))?|#!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]|\[\[(?:[^\[\]]|\[[^\[\]]*\])*\]\]`)
	// templateArguments, as in std::map<K, V>, are part of the name in front of them. The innermost are taken first.
	templateArguments = regexp.MustCompile(`<[^<>]*>`)
	// operatorSign is the sign that names an operator.
	operatorSign = regexp.MustCompile(`\boperator\s*[^\w\s]+\s*$`)
	// typedWords is all that a return type and a name may be made of: words, qualified or with a dot, and the brackets of an array.
	typedWords = regexp.MustCompile(`^(?:[\w.~\[\]\s]|::)+$`)
	// noName are the words and signs of a line that stand for neither a type nor a name.
	noName = regexp.MustCompile(`\b(?:const|volatile|override|final|mutable)\b|[&*]`)
	// directive is a line of the preprocessor, or of the compiler in Swift. It may stand between the parts of a declaration, so it ends none. Kotlin
	// and the scripts have none: #error is a private field there.
	directive = regexp.MustCompile(`^#\s*(?:if|ifdef|ifndef|elif|elseif|else|endif|include|include_next|import|define|undef|pragma|error|warning|line|sourceLocation)\b`)
	// completeLine is a line that ends with a sign and is complete all the same: an import of everything, a count up or down, an optional type.
	completeLine = regexp.MustCompile(`^import\b|(?:\+\+|--|[\w>\])]\?)$`)
	// openWord ends a line of a script that goes on.
	openWord = regexp.MustCompile(`\b(?:extends|implements)$`)
	// accessLabel is the one line in a class that ends with a colon and is complete.
	accessLabel = regexp.MustCompile(`^(?:public|private|protected|signals|Q_SIGNALS)(?:\s+(?:slots|Q_SLOTS))?\s*:$`)
)

const (
	// maxTemplateDepth bounds how deep template arguments are read inside each other (HISS-02).
	maxTemplateDepth = 8
	// maxLinesAbove bounds the search for the code above a comment (HISS-02).
	maxLinesAbove = 256
	// maxEqualsSigns bounds the search for the equals sign that ends the code of a line (HISS-02).
	maxEqualsSigns = 64
)

// typedFunction reads the C family and Java: a return type and a name, or a name qualified by its own class, which is a constructor or a
// destructor. A name alone may as well be a call, a macro or an initializer, so it does not count. Neither does a line with any sign that a type and
// a name do not have, such as the comma of a list or the colon of a label.
func typedFunction(before string) bool {
	if !typedLine.MatchString(before) || strings.Contains(before, "&&") {
		return false
	}
	before = operatorSign.ReplaceAllString(before, "operator")
	for range maxTemplateDepth {
		before = templateArguments.ReplaceAllString(before, "")
	}
	before = noName.ReplaceAllString(before, " ")
	words := strings.Fields(before)
	if len(words) == 0 || !typedWords.MatchString(before) || slices.ContainsFunc(words, func(word string) bool { return slices.Contains(notTyped, word) }) {
		return false
	}
	if len(words) > 1 {
		return true
	}
	owner, member, qualified := strings.CutLast(words[0], "::")
	if _, class, nested := strings.CutLast(owner, "::"); nested {
		owner = class
	}
	return qualified && strings.TrimPrefix(member, "~") == owner
}

// scriptFunction reads JavaScript, TypeScript and Svelte.
func scriptFunction(before string) bool {
	return scriptLine.MatchString(before) && !scriptStatement.MatchString(before)
}

// hasCommentAboveSignature looks above the line on which the wrapped parameter list opens that closes in front of the body on line start. Only
// lines that hold attributes and nothing else may stand between: one that declares something itself takes the comment above for itself. The comment
// has to stand on lines of its own, and behind code that is complete: one inside a declaration, such as above an initializer, describes that part. It
// only adds to what hasCommentAbove finds at the line of the body.
func (s *Source) hasCommentAboveSignature(language string, start int) bool {
	if parameterList[language] == nil {
		return false
	}
	code := s.codeLines()
	line := attributesStart(language, code, signatureStart(language, code, start))
	return line > 1 && commentEndsAt(s.lines, line-2) && startsDeclaration(language, s.rel, code[:line-2], s.lines)
}

// attributesStart returns the first of the lines directly above line that hold attributes and nothing else, and line itself when none does.
func attributesStart(language string, code []string, line int) int {
	for steps := 0; steps < maxAttributeLines && line > 1; steps++ {
		above := strings.TrimSpace(code[line-2])
		if above == "" || strings.TrimSpace(attributes.ReplaceAllString(above, "")) != "" {
			break
		}
		if language == "objective-c++" && above[0] == '@' || strings.HasPrefix(above, "#!") {
			break // @end and its like are directives, and #![allow(x)] is an attribute of the file or the module around it
		}
		line--
	}
	return line
}

// startsDeclaration tells whether a declaration may start behind the lines above, which hold neither literals nor comments: at the start of the file,
// or when their last line of code is complete. Directives and attributes are passed over. The languages in which a statement ends with a sign say so
// by that sign, a brace or an access label. In the others only a line that cannot be the end of anything tells that the declaration goes on. raw
// holds the lines of the file rel as they stand.
func startsDeclaration(language, rel string, above, raw []string) bool {
	script := slices.Contains([]string{"kotlin", "javascript", "typescript", "svelte"}, language)
	for steps := 0; steps < maxLinesAbove; steps++ {
		if len(above) == 0 {
			return true
		}
		at := len(above) - 1
		last := strings.TrimSpace(attributes.ReplaceAllString(above[at], ""))
		if last == "" || !script && directive.MatchString(last) {
			above = above[:at]
			continue
		}
		if script || language == "swift" {
			return scriptLineEnds(last) || strings.HasSuffix(last, "=") && literalAssigned(rel, above[at], raw[at])
		}
		return strings.ContainsAny(last[len(last)-1:], ";{}") || accessLabel.MatchString(last)
	}
	return false
}

// scriptLineEnds tells whether a line of a language without a sign at the end of a statement is complete. code is the line without literals and
// comments.
func scriptLineEnds(code string) bool {
	if completeLine.MatchString(code) {
		return true
	}
	return !strings.HasSuffix(code, "=>") && !strings.ContainsAny(code[len(code)-1:], "([?:&|+-*/<.=") && !openWord.MatchString(code)
}

// literalAssigned tells whether a literal stands in raw, a line of the file rel, behind the equals sign that ends code, which is the same line
// without literals and comments. Another equals sign may stand in a literal or a comment, so the sign is the first one up to which raw has the same
// code.
func literalAssigned(rel, code, raw string) bool {
	code = strings.TrimSpace(code)
	for end, signs := 0, 0; signs < maxEqualsSigns; signs++ {
		next := strings.IndexByte(raw[end:], '=')
		if next < 0 {
			return false
		}
		end += next + 1
		if strings.TrimSpace(hiss.CodeLines(rel, []string{raw[:end]})[0]) == code {
			value := strings.TrimSpace(raw[end:])
			return value != "" && !strings.HasPrefix(value, "//") && !strings.HasPrefix(value, "/*")
		}
	}
	return false
}

// signatureStart returns the line, counted from 1, on which the parameter list opens that closes in front of the body on line start, and 0 when the
// list stands on one line or the text in front of it declares no function. code holds the lines without literals and comments.
//
// The open parenthesis alone connects the lines. Whether one line goes on with the one above it is never guessed: five attempts to list the forms that
// do each let the comment above another declaration count for the function below it (#1872).
func signatureStart(language string, code []string, start int) int {
	declares := parameterList[language]
	if declares == nil || start < 2 || start > len(code) {
		return 0
	}
	last := listEnd(code, start)
	open := closedAbove(code[last-1])
	for line := last - 1; open > 0 && line >= 1 && last-line <= maxWrappedLines; line-- {
		var at int
		if at, open = listOpens(code[line-1], open); open > 0 {
			continue
		}
		if declares(attributes.ReplaceAllString(code[line-1][:at], " ")) {
			return line
		}
	}
	return 0
}

// listEnd returns the line on which the list in front of the body on line start closes: the line above when the brace stands on one of its own.
func listEnd(code []string, start int) int {
	if strings.HasPrefix(strings.TrimSpace(code[start-1]), "{") && closedAbove(code[start-1]) == 0 {
		return start - 1
	}
	return start
}

// listOpens reads text from its end and returns where the last of open parentheses opens, and how many are still open at the start of text.
func listOpens(text string, open int) (at, left int) {
	for i := len(text) - 1; i >= 0; i-- {
		switch text[i] {
		case ')':
			open++
		case '(':
			open--
		}
		if open == 0 {
			return i, 0
		}
	}
	return 0, open
}

// arrayType is the text between brackets, where a semicolon belongs to a type.
var arrayType = regexp.MustCompile(`\[[^\[\]]*\]`)

// closedAbove returns how many parentheses that opened on lines above close on line, in front of the brace that opens a body. It is 0 when a statement
// or another block ends behind them: the body then belongs to something else.
func closedAbove(line string) int {
	depth, closed := 0, 0
	for _, c := range arrayType.ReplaceAllString(line, "") {
		switch c {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			} else {
				closed++
			}
		case '{', ';', '}':
			if closed == 0 || depth > 0 {
				continue
			}
			if c != '{' {
				return 0
			}
			return closed
		}
	}
	return closed
}

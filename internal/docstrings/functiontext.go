// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package docstrings

import (
	"regexp"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

// maxHeaderLines bounds the walk from the body of a function to the top of the comment above it (HISS-02).
const maxHeaderLines = maxCommentBlockLines + maxAttributeLines + maxWrappedLines

// terminatedLanguages end a statement with a sign, so a line without one goes on in the line below.
var terminatedLanguages = map[string]bool{"c": true, "cpp": true, "cuda": true, "objective-c++": true, "rust": true, "java": true}

// identityOf returns the text fn is compared by: from the comment above its declaration to the end of its body, without the
// indentation of the line its span starts on and without white space at line ends. The walk up from the body stops short of some
// declaring lines (headerStart); what stands above that point, a name included, is not compared.
func (s *Source) identityOf(fn hiss.FunctionSpan) string {
	start := min(max(fn.Start, 1), len(s.lines))
	end := min(max(fn.End, start), len(s.lines))
	first := s.lines[start-1]
	indent := first[:len(first)-len(strings.TrimLeft(first, " \t"))]
	var text strings.Builder
	for i := s.textStart(start) - 1; i < end; i++ {
		text.WriteByte('\n')
		text.WriteString(strings.TrimRight(strings.TrimPrefix(s.lines[i], indent), " \t\r"))
	}
	return text.String()
}

// textStart returns the first line, counted from 1, of the comment, the decorators and the signature of the function whose span starts
// on line start.
func (s *Source) textStart(start int) int {
	switch s.style {
	case docStylePythonBody:
		return s.pythonTop(start)
	case docStyleShellAbove:
		return s.shellTop(start)
	default:
		return s.commentStart(s.headerStart(start))
	}
}

// pythonTop returns the first line of the comments and decorators above the def on line start. The lines of a bracket group, blank ones
// included, belong only when the first line of the group starts with @. Brackets in strings and comments are not counted.
func (s *Source) pythonTop(start int) int {
	code := s.codeLines()
	top, depth := start, 0
	for line := start - 1; line >= 1 && start-line <= maxHeaderLines; line-- {
		if depth += countParenDelta(code[line-1]); depth < 0 {
			continue // inside a group that closes further down
		}
		if text := strings.TrimSpace(s.lines[line-1]); !strings.HasPrefix(text, "#") && !strings.HasPrefix(text, "@") {
			break
		}
		top = line
	}
	return top
}

// shellTop returns the first line of the comments above a shell function. A brace on a line of its own opens the body of the header
// above it, with blank lines and comments at most between the two.
func (s *Source) shellTop(start int) int {
	top := start
	if strings.HasPrefix(strings.TrimSpace(s.lines[start-1]), "{") {
		for line := start - 1; line >= 1 && start-line <= maxHeaderLines; line-- {
			if text := strings.TrimSpace(s.lines[line-1]); text != "" && !strings.HasPrefix(text, "#") {
				top = line
				break
			}
		}
	}
	for steps := 0; steps < maxHeaderLines && top > 1; steps++ {
		above := strings.TrimSpace(s.lines[top-2])
		if !strings.HasPrefix(above, "#") || strings.HasPrefix(above, "#!") {
			break
		}
		top--
	}
	return top
}

// headerStart returns the first line of the declaration whose body opens on line start. A Go function starts there. In the other
// languages the walks of HasDocstring end at a blank line, a directive or an initializer in braces; while the code found so far cannot
// be a declaration of its own, the code above belongs to it too. That takes a naming line apart from its brace into the text.
func (s *Source) headerStart(start int) int {
	language := util.SourceLanguage(s.rel)
	if language == "go" {
		return start
	}
	decl := s.declarationStart(start, start)
	for steps := 0; steps < maxHeaderLines && !s.opensDeclaration(language, decl, start); steps++ {
		above := s.listOpening(decl, start)
		if above == 0 {
			above = s.codeAbove(decl)
		}
		if above == 0 || start-above > maxHeaderLines {
			break
		}
		decl = s.declarationStart(above, start)
	}
	return decl
}

// continued begins a line that goes on with the declaration above it: a sign or the word of a clause. The scripts have no such clause,
// and name methods like one.
var continued = regexp.MustCompile(`^(?:[{):?.,=&|]|->|(?:where|throws|requires|noexcept)\b)`)

// opensDeclaration tells whether the code from line decl to the body that opens on line start can be a declaration of its own. It closes
// no parenthesis that opened above. Outside the scripts, whose arrow functions may have neither, its first line also goes on with none
// above and it has a parameter list in front of the body.
func (s *Source) opensDeclaration(language string, decl, start int) bool {
	lines := s.inFrontOfBody(decl, start)
	if closesMore(lines) {
		return false
	}
	if slices.Contains([]string{"javascript", "typescript", "svelte"}, language) {
		return true
	}
	return !continued.MatchString(strings.TrimSpace(s.codeLines()[decl-1])) &&
		slices.ContainsFunc(lines, func(line string) bool { return strings.Contains(line, "(") })
}

// inFrontOfBody returns the code from line decl to the body that opens on line start, without that body.
func (s *Source) inFrontOfBody(decl, start int) []string {
	lines := slices.Clone(s.codeLines()[decl-1 : start])
	last := len(lines) - 1
	if brace := strings.LastIndexByte(lines[last], '{'); brace >= 0 {
		lines[last] = lines[last][:brace]
	}
	return lines
}

// listOpening returns the line above decl on which the list opens that the code from there to the body closes, and 0 when it closes none
// or the opening is not found. What stands inside the list, a statement of a type or a blank line, ends nothing.
func (s *Source) listOpening(decl, start int) int {
	open := 0
	for _, line := range s.inFrontOfBody(decl, start) {
		open += strings.Count(line, ")") - strings.Count(line, "(")
	}
	code := s.codeLines()
	for line := decl - 1; open > 0 && line >= 1 && decl-line <= maxWrappedLines; line-- {
		if _, open = listOpens(code[line-1], open); open == 0 {
			return line
		}
	}
	return 0
}

// codeAbove returns the nearest line above line decl that holds code, and 0 when that code ends a statement or a block or when there is
// none. Blank lines and comments are passed over, and so is the preprocessor unless line decl belongs to a macro itself.
func (s *Source) codeAbove(decl int) int {
	code := s.codeLines()
	carried := s.inMacro(decl)
	for line := decl - 1; line >= 1 && decl-line <= maxHeaderLines; line-- {
		text := strings.TrimSpace(code[line-1])
		if text == "" || !carried && (directive.MatchString(text) || s.inMacro(line)) {
			continue
		}
		if strings.HasSuffix(text, ";") || text == "}" {
			return 0
		}
		return line
	}
	return 0
}

// declarationStart returns the first of the lines directly above line from that go on into it, in the declaration whose body opens on
// line start: a signature may stand over several lines. Go is not read here.
func (s *Source) declarationStart(from, start int) int {
	language := util.SourceLanguage(s.rel)
	code := s.codeLines()
	decl := from
	for line := from - 1; line >= 1 && start-line <= maxHeaderLines && strings.TrimSpace(s.lines[line-1]) != ""; line-- {
		if strings.TrimSpace(code[line-1]) == "" && (terminatedLanguages[language] || !s.endsOnLiteral(line)) {
			continue // a comment, inside the declaration or above it
		}
		if !s.continuesBelow(language, line, decl, start) {
			break
		}
		decl = line
	}
	return decl
}

// continuesBelow tells whether the code on line goes on in the declaration that reaches from line decl to line start.
func (s *Source) continuesBelow(language string, line, decl, start int) bool {
	code := s.codeLines()
	above := strings.TrimSpace(code[line-1])
	if endsBlockOrStatement(above) || s.inMacro(line) {
		return false
	}
	if terminatedLanguages[language] {
		return !completeWithoutSign(language, above)
	}
	return reachesAbove(code[decl-1:start], above) || endsOpen(above) && !s.endsOnLiteral(line)
}

// completeWithoutSign tells whether a line of a language that ends its statements with a sign is complete without one: a directive, an
// access label, or a directive of Objective-C++.
func completeWithoutSign(language, code string) bool {
	return directive.MatchString(code) || accessLabel.MatchString(code) || language == "objective-c++" && strings.HasPrefix(code, "@")
}

// reachesAbove tells, for a language without such a sign, whether the line above belongs to the lines of declaration: they show that they
// started further up, or above annotates them.
func reachesAbove(declaration []string, above string) bool {
	top := strings.TrimSpace(declaration[0])
	goesOn := top != "" && strings.IndexByte("{):?.", top[0]) >= 0 || strings.HasPrefix(top, "->") || strings.HasPrefix(top, "where")
	return goesOn || closesMore(declaration) || annotates(above)
}

// endsBlockOrStatement tells whether nothing below a line of code belongs to it.
func endsBlockOrStatement(code string) bool {
	code = strings.TrimSuffix(code, ",")
	return code != "" && strings.IndexByte(";{}", code[len(code)-1]) >= 0
}

// endsOpen tells whether a line of a language without a sign at the end of a statement ends on one that asks for more. code holds no
// literals, so the sign may stand in front of one (endsOnLiteral).
func endsOpen(code string) bool {
	return strings.HasSuffix(code, "=>") || strings.HasSuffix(code, "->") || code != "" && strings.IndexByte("=:<&|", code[len(code)-1]) >= 0
}

// closesMore tells whether lines close more parentheses than they open: the list they end started above them.
func closesMore(lines []string) bool {
	depth := 0
	for _, line := range lines {
		depth += strings.Count(line, "(") - strings.Count(line, ")")
	}
	return depth < 0
}

// inMacro tells whether line belongs to a macro of the preprocessor that a backslash carries over lines.
func (s *Source) inMacro(line int) bool {
	carries := func(i int) bool { return i >= 1 && strings.HasSuffix(strings.TrimRight(s.lines[i-1], " \t"), `\`) }
	return carries(line) || carries(line-1)
}

// annotates tells whether a line of code holds attributes, annotations or decorators and nothing else. One that declares something
// behind them belongs to that declaration, such as a method or a field on one line.
func annotates(code string) bool {
	code = strings.TrimSpace(code)
	return isAttributeOrDecorator(code) && attributesOnly(code)
}

// commentStart returns the first line of the comments and attributes that stand directly above line decl, and decl when there are none.
func (s *Source) commentStart(decl int) int {
	top := decl
	for steps := 0; steps < maxHeaderLines && top > 1; steps++ {
		above := strings.TrimSpace(s.lines[top-2])
		if strings.HasPrefix(above, "//") || annotates(s.codeLines()[top-2]) {
			top--
			continue
		}
		first := blockCommentStart(s.lines, top-2)
		if first < 0 {
			break
		}
		top = first + 1
	}
	return top
}

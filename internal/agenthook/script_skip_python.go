package agenthook

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The Python reading of the hook skip check (script_skip.go). Python sets an environment by
// writing a key: os.environ["SKIP"] = ..., a dict entry "SKIP": ... (an env= mapping), a
// keyword SKIP=... inside a call (os.environ.update, dict), or os.putenv("SKIP", ...) and
// setdefault. Each such write of a hook skip variable must hold one string literal inside the
// allow-list (skipValueAllowed) as its whole value, the token after it ending the entry, call
// or statement; a value an expression decides ("" + "ruff", adjacent literals "" "ruff", a
// call) is refused. Reads (get, in, pop, a tuple of names) write nothing. A string literal that
// is a whole git skip argument, the verify-skipping flag or an abbreviation git accepts, or a
// core.hooksPath= setting, is refused unless the file names another repository (a "-C",
// "--git-dir" or "--work-tree" literal) or the argument belongs to a subprocess launch
// with a literal absolute cwd outside the current worktree. Keys held in variables are
// not followed.

const (
	// maxPythonTokens bounds the tokens read from one Python file.
	maxPythonTokens = 1 << 20
	// noVerifyFlag is git's verify-skipping option; git accepts any prefix of it down to
	// minNoVerifyPrefix characters.
	noVerifyFlag      = "--no-verify"
	minNoVerifyPrefix = len("--no-v")
)

// pythonPrefixLetters are the letters a Python string prefix is made of.
const pythonPrefixLetters = "rRbBuUfF"

// pyToken is one token the reader keeps: a string literal (str, with its value when known), a
// name, or an operator. lineStart is a token a newline precedes (no line continuation).
type pyToken struct {
	text, value           string
	str, known, lineStart bool
}

// pyWrite is one write of a hook skip variable: its name, its value token and whether that
// token is the whole value.
type pyWrite struct {
	name  string
	value pyToken
	whole bool
}

// literal reports whether the write's value is known: one string literal, the whole value.
func (w pyWrite) literal() bool {
	return w.value.str && w.value.known && w.whole
}

// pythonSkipRefusal judges one Python file, "" when it sets no hook skip form.
func pythonSkipRefusal(path, text, cwd string) string {
	tokens, ok := pythonTokens(text)
	if !ok {
		return fmt.Sprintf("hook skip check: the Python reader cannot read %s before it runs (open string or over %d tokens)", path, maxPythonTokens)
	}
	scopes := pythonScopes(tokens)
	launches := pythonLaunches{tokens: tokens, scopes: scopes, workDir: cwd, outside: map[int]bool{}}
	otherRepo := slices.ContainsFunc(tokens, pythonRepositoryLiteral)
	depth := 0
	for i := 0; i < len(tokens) && i < maxPythonTokens; i++ {
		depth = pythonDepth(depth, tokens[i].text)
		if !otherRepo && pythonSkipToken(tokens[i]) && !launches.exempts(i) {
			return skipRefusal(path, tokens[i].value)
		}
		write, found := pythonSkipWrite(tokens, i, depth, scopes[i].parameter)
		if found && !skipValueAllowed(write.name, write.value.value, write.literal()) {
			return skipRefusal(path, write.name+"="+write.value.text)
		}
	}
	return ""
}

// pythonDepth is the bracket depth after one token.
func pythonDepth(depth int, text string) int {
	switch text {
	case "(", "[", "{":
		return depth + 1
	case ")", "]", "}":
		return max(depth-1, 0)
	}
	return depth
}

// pythonSkipToken matches a known literal with a git hook-skip argument.
func pythonSkipToken(token pyToken) bool {
	return token.str && token.known && pythonGitSkipArgument(token.value)
}

// pythonScope records a token's enclosing bracket, matching close if it opens a bracket,
// and whether it is a parameter binding. A top-level token has parent -1.
type pythonScope struct {
	parent, close int
	parameter     bool
}

// pythonParams is one open def or lambda signature: its bracket depth and the token that ends it.
type pythonParams struct {
	depth int
	end   string
}

// pythonScopes indexes bracket pairs and default parameter assignments in one token walk.
func pythonScopes(tokens []pyToken) []pythonScope {
	scopes := make([]pythonScope, len(tokens))
	params := []pythonParams{}
	depth, parent := 0, -1
	for i := 0; i < len(tokens) && i < maxPythonTokens; i++ {
		token := tokens[i].text
		switch {
		case token == "(" && pyAt(tokens, i-2).text == "def":
			params = append(params, pythonParams{depth: depth + 1, end: ")"})
		case token == "lambda":
			params = append(params, pythonParams{depth: depth, end: ":"})
		}
		if n := len(params); n > 0 && params[n-1].depth == depth {
			if token == params[n-1].end {
				params = params[:n-1]
			} else {
				scopes[i].parameter = pyAt(tokens, i+1).text == "="
			}
		}
		depth = pythonDepth(depth, token)
		scopes[i].parent = parent
		parent = pythonBracket(tokens, scopes, i, parent)
	}
	return scopes
}

// pythonBracket tracks the enclosing bracket and records its close when the pair matches.
func pythonBracket(tokens []pyToken, scopes []pythonScope, i, parent int) int {
	switch token := tokens[i].text; token {
	case "(", "[", "{":
		return i
	case ")", "]", "}":
		if parent >= 0 && pythonClosers[tokens[parent].text] == token {
			scopes[parent].close = i
			return scopes[parent].parent
		}
		return -1
	}
	return parent
}

// pythonClosers pairs each opening bracket with its closer.
var pythonClosers = map[string]string{"(": ")", "[": "]", "{": "}"}

// pythonRepositoryLiteral matches a git option literal naming another repository.
func pythonRepositoryLiteral(token pyToken) bool {
	return token.str && (token.value == "-C" || token.value == "--git-dir" || token.value == "--work-tree")
}

// pythonLaunches caches directory checks for argv literals that contain a git skip argument.
type pythonLaunches struct {
	tokens        []pyToken
	scopes        []pythonScope
	workDir, root string
	rootChecked   bool
	outside       map[int]bool
}

// exempts checks the argv literal containing i and caches its launch's cwd verdict.
func (p *pythonLaunches) exempts(i int) bool {
	argv := p.scopes[i].parent
	if argv < 0 || p.tokens[i-1].text != "," || !p.argEnds(i) {
		return false
	}
	if outside, checked := p.outside[argv]; checked {
		return outside
	}
	call := p.scopes[argv].parent
	if !p.gitArgv(argv, call) {
		return false
	}
	if len(p.outside) >= maxWorkspaces {
		return false
	}
	outside := p.outsideWorktree(p.launchCwd(call, argv))
	p.outside[argv] = outside
	return outside
}

// argEnds reports whether the token at i ends an argument or an argv element.
func (p *pythonLaunches) argEnds(i int) bool {
	switch pyAt(p.tokens, i+1).text {
	case ",", ")", "]":
		return true
	}
	return false
}

// pythonSubprocessCalls lists subprocess functions that accept an argv and cwd.
var pythonSubprocessCalls = map[string]bool{"run": true, "Popen": true, "call": true, "check_call": true, "check_output": true}

// gitArgv recognizes a literal git argv supplied as a subprocess call's first argument.
func (p *pythonLaunches) gitArgv(argv, call int) bool {
	close := p.scopes[argv].close
	first := pyAt(p.tokens, argv+1)
	return p.isSubprocessCall(call) && p.argvPosition(argv, call) &&
		(p.tokens[argv].text == "[" || p.tokens[argv].text == "(") &&
		close > argv && p.argEnds(close) &&
		first.str && first.known && first.value == "git" && pyAt(p.tokens, argv+2).text == ","
}

// isSubprocessCall reports whether the bracket starts a supported subprocess launch.
func (p *pythonLaunches) isSubprocessCall(call int) bool {
	return call >= 3 && p.tokens[call].text == "(" && p.scopes[call].close > call &&
		pythonSubprocessCalls[p.tokens[call-1].text] &&
		p.tokens[call-2].text == "." && p.tokens[call-3].text == "subprocess" &&
		pyAt(p.tokens, call-4).text != "."
}

// argvPosition accepts a first positional argument or its named args= spelling.
func (p *pythonLaunches) argvPosition(argv, call int) bool {
	return argv == call+1 || argv == call+3 && p.tokens[call+1].text == "args" && p.tokens[call+2].text == "="
}

// launchCwd reads cwd among a launch's own keywords and skips nested expressions.
func (p *pythonLaunches) launchCwd(call, argv int) string {
	cwd := ""
	end := p.scopes[call].close
	for i := p.scopes[argv].close + 1; i+1 < end && i < maxPythonTokens; i++ {
		if close := p.scopes[i].close; close > i {
			i = close
			continue
		}
		if p.tokens[i].text != "," {
			continue
		}
		switch p.launchKeyword(i + 1) {
		case "", "args", "executable", "shell":
			return ""
		case "cwd":
			value := pyAt(p.tokens, i+3)
			if !value.str || !value.known || !p.argEnds(i+3) {
				return ""
			}
			cwd = value.value
		}
	}
	return cwd
}

// launchKeyword reads the name of a keyword argument, excluding lambda parameters.
func (p *pythonLaunches) launchKeyword(i int) string {
	if p.tokens[i].str || p.scopes[i].parameter || pyAt(p.tokens, i+1).text != "=" {
		return ""
	}
	return p.tokens[i].text
}

// outsideWorktree compares physical directories. Relative cwd values can depend on chdir in
// the Python script, so only absolute literals can establish an exemption.
func (p *pythonLaunches) outsideWorktree(cwd string) bool {
	if !filepath.IsAbs(cwd) {
		return false
	}
	if !p.rootChecked {
		p.root, p.rootChecked = pythonWorktree(p.workDir), true
	}
	if p.root == "" {
		return false
	}
	dir, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return false
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	rel, err := filepath.Rel(p.root, dir)
	return err == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// pythonWorktree finds the closest repository marker above the physical launch directory.
func pythonWorktree(dir string) string {
	if !filepath.IsAbs(dir) {
		return ""
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return ""
	}
	root, _ := repositoryTop(resolved)
	return root
}

// pythonGitSkipArgument reports whether a whole literal is a git skip argument.
func pythonGitSkipArgument(value string) bool {
	if len(value) >= minNoVerifyPrefix && strings.HasPrefix(noVerifyFlag, value) {
		return true
	}
	return strings.HasPrefix(strings.ToLower(value), "core.hookspath=")
}

// pythonSkipWrite reports whether the token at i writes a hook skip variable into a mapping,
// with the name, the value token and whether that token is the whole value.
func pythonSkipWrite(tokens []pyToken, i, depth int, parameter bool) (pyWrite, bool) {
	token := tokens[i]
	if !token.str {
		if !parameter && skipVariable(token.text) && depth > 0 && pyAt(tokens, i+1).text == "=" {
			return pyWrite{name: token.text, value: pyAt(tokens, i+2), whole: pythonWholeValue(tokens, i+2, depth)}, true
		}
		return pyWrite{}, false
	}
	if !token.known || !skipVariable(token.value) {
		return pyWrite{}, false
	}
	if j, valueDepth, write := pythonWriteValue(tokens, i, depth); write {
		return pyWrite{name: token.value, value: pyAt(tokens, j), whole: pythonWholeValue(tokens, j, valueDepth)}, true
	}
	return pyWrite{}, false
}

// pythonWholeValue reports whether the value token at j is the whole value: inside brackets
// the next token ends the entry or call ("," or a closing bracket); outside them it ends the
// statement (a new line, ";", the end of the file). Anything else ("" + "ruff", an adjacent
// literal, a call or subscript of the value) makes the value an expression.
func pythonWholeValue(tokens []pyToken, j, depth int) bool {
	next := pyAt(tokens, j+1)
	if depth > 0 {
		return next.text == "," || next.text == ")" || next.text == "]" || next.text == "}"
	}
	return next.text == "" || next.lineStart || next.text == ";"
}

// pythonEnvWriters are the calls whose first argument names the variable they set.
var pythonEnvWriters = map[string]bool{"putenv": true, "setdefault": true}

// pythonWriteValue is the index and bracket depth of the value a skip-name literal at i
// writes, when it stands where a mapping write takes its key: env["NAME"] = value (outside the
// subscript), {"NAME": value}, putenv("NAME", value).
func pythonWriteValue(tokens []pyToken, i, depth int) (int, int, bool) {
	next := pyAt(tokens, i+1).text
	switch {
	case next == "]" && pyAt(tokens, i+2).text == "=":
		return i + 3, max(depth-1, 0), true
	case next == ":" && depth > 0:
		return i + 2, depth, true
	case next == "," && pyAt(tokens, i-1).text == "(" && pythonEnvWriters[pyAt(tokens, i-2).text]:
		return i + 2, depth, true
	}
	return 0, 0, false
}

// pyAt is the token at j, or the empty token outside the list.
func pyAt(tokens []pyToken, j int) pyToken {
	if j >= 0 && j < len(tokens) {
		return tokens[j]
	}
	return pyToken{}
}

// pythonTokens reads the tokens of a Python file; false for an unterminated string or over
// maxPythonTokens tokens.
func pythonTokens(src string) ([]pyToken, bool) {
	var tokens []pyToken
	newline := false
	for i, steps := 0, 0; i < len(src); steps++ {
		if steps > len(src) || len(tokens) > maxPythonTokens {
			return nil, false
		}
		newline = newline || src[i] == '\n'
		next, token, ok := pythonToken(src, i)
		if !ok {
			return nil, false
		}
		if token.text != "" {
			token.lineStart, newline = newline, false
			tokens = append(tokens, token)
		}
		i = next
	}
	return tokens, true
}

// pythonToken reads the token at i and returns the index after it; an empty token for
// blanks, a line continuation (the backslash and its newline), a comment and a number.
func pythonToken(src string, i int) (int, pyToken, bool) {
	c := src[i]
	switch {
	case c == '#':
		return pythonLineEnd(src, i), pyToken{}, true
	case c == '\'' || c == '"':
		return pythonString(src, i, "")
	case isNameStart(c):
		return pythonNameOrString(src, i)
	case c >= '0' && c <= '9':
		return pythonNumberEnd(src, i), pyToken{}, true
	case strings.IndexByte(" \t\n\r\f\\", c) >= 0:
		return pythonBlankEnd(src, i), pyToken{}, true
	}
	return pythonOperator(src, i)
}

// pythonBlankEnd is the index after the blank at i: a line continuation (a backslash and its
// newline) is read whole, so its newline starts no line.
func pythonBlankEnd(src string, i int) int {
	switch {
	case src[i] == '\\' && strings.HasPrefix(src[i+1:], "\r\n"):
		return i + 3
	case src[i] == '\\' && strings.HasPrefix(src[i+1:], "\n"):
		return i + 2
	}
	return i + 1
}

// pythonLineEnd is the index of the newline that ends the comment at i, or the end of src.
func pythonLineEnd(src string, i int) int {
	if end := strings.IndexByte(src[i:], '\n'); end >= 0 {
		return i + end
	}
	return len(src)
}

// pythonNumberEnd is the index after the number literal at i.
func pythonNumberEnd(src string, i int) int {
	j := i + 1
	for j < len(src) && (isNamePart(src[j]) || src[j] == '.') {
		j++
	}
	return j
}

// pythonOperator reads one operator; a two-byte form ending in = (==, :=, +=) stays whole, so
// an assignment's = is told apart from a comparison.
func pythonOperator(src string, i int) (int, pyToken, bool) {
	if i+1 < len(src) && src[i+1] == '=' && strings.IndexByte("=!<>:+-*/%&|^@", src[i]) >= 0 {
		return i + 2, pyToken{text: src[i : i+2]}, true
	}
	return i + 1, pyToken{text: src[i : i+1]}, true
}

// pythonNameOrString reads a name, or a string literal when the name is a string prefix.
func pythonNameOrString(src string, i int) (int, pyToken, bool) {
	j := i + 1
	for j < len(src) && isNamePart(src[j]) {
		j++
	}
	name := src[i:j]
	if j < len(src) && (src[j] == '\'' || src[j] == '"') && len(name) <= 2 && strings.Trim(name, pythonPrefixLetters) == "" {
		return pythonString(src, j, name)
	}
	return j, pyToken{text: name}, true
}

// pythonString reads the string literal whose quote is at i, with its prefix letters. The
// value is known unless an escape (outside a raw string) or an f-string field decides it.
func pythonString(src string, i int, prefix string) (int, pyToken, bool) {
	quote := src[i : i+1]
	if strings.HasPrefix(src[i:], strings.Repeat(quote, 3)) {
		quote = strings.Repeat(quote, 3)
	}
	start := i + len(quote)
	for j := start; j < len(src); j++ {
		switch {
		case src[j] == '\\':
			j++
		case src[j] == '\n' && len(quote) == 1:
			return 0, pyToken{}, false
		case strings.HasPrefix(src[j:], quote):
			value := src[start:j]
			raw, formatted := strings.ContainsAny(prefix, "rR"), strings.ContainsAny(prefix, "fF")
			known := (raw || !strings.Contains(value, `\`)) && (!formatted || !strings.Contains(value, "{"))
			end := j + len(quote)
			return end, pyToken{text: src[i-len(prefix) : end], value: value, str: true, known: known}, true
		}
	}
	return 0, pyToken{}, false
}

// isNameStart and isNamePart read ASCII identifiers; other letters fall through as operators,
// which no rule here reads.
func isNameStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isNamePart(c byte) bool {
	return isNameStart(c) || c >= '0' && c <= '9'
}

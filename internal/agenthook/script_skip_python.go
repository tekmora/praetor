package agenthook

import (
	"fmt"
	"slices"
	"strings"
)

// The Python reading of the hook skip check (script_skip.go). Python sets an environment by
// writing a key: os.environ["SKIP"] = ..., a dict entry "SKIP": ... (an env= mapping), a
// keyword SKIP=... inside a call (os.environ.update, dict), or os.putenv("SKIP", ...) and
// setdefault. Each such write of a hook skip variable must hold a string literal inside the
// allow-list (skipValueAllowed); a value an expression decides is refused. Reads (get, in,
// pop, a tuple of names) write nothing. A string literal that is a whole git skip argument,
// the verify-skipping flag or an abbreviation git accepts, or a core.hooksPath= setting, is
// refused unless the file names another repository (a "-C", "--git-dir" or "--work-tree"
// literal, or a cwd= keyword): test files build fixture repositories that way. A key a
// variable holds (for k, v in pairs: env[k] = v) is not followed.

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
// name, or an operator.
type pyToken struct {
	text, value string
	str, known  bool
}

// pythonSkipRefusal judges one Python file, "" when it sets no hook skip form.
func pythonSkipRefusal(path, text string) string {
	tokens, ok := pythonTokens(text)
	if !ok {
		return fmt.Sprintf("hook skip check: the Python reader cannot read %s before it runs (open string or over %d tokens)", path, maxPythonTokens)
	}
	otherRepo := slices.ContainsFunc(tokens, pythonOtherRepository(tokens))
	depth := 0
	for i := 0; i < len(tokens) && i < maxPythonTokens; i++ {
		depth = pythonDepth(depth, tokens[i].text)
		if tokens[i].str && tokens[i].known && !otherRepo && pythonGitSkipArgument(tokens[i].value) {
			return skipRefusal(path, tokens[i].value)
		}
		if name, value, write := pythonSkipWrite(tokens, i, depth); write && !skipValueAllowed(name, value.value, value.str && value.known) {
			return skipRefusal(path, name+"="+value.text)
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

// pythonOtherRepository matches a token naming another repository for git.
func pythonOtherRepository(tokens []pyToken) func(pyToken) bool {
	return func(token pyToken) bool {
		if token.str {
			return token.value == "-C" || token.value == "--git-dir" || token.value == "--work-tree"
		}
		return token.text == "cwd"
	}
}

// pythonGitSkipArgument reports whether a whole literal is a git skip argument.
func pythonGitSkipArgument(value string) bool {
	if len(value) >= minNoVerifyPrefix && strings.HasPrefix(noVerifyFlag, value) {
		return true
	}
	return strings.HasPrefix(strings.ToLower(value), "core.hookspath=")
}

// pythonSkipWrite reports whether the token at i writes a hook skip variable into a mapping,
// with the name and the value token.
func pythonSkipWrite(tokens []pyToken, i, depth int) (string, pyToken, bool) {
	token := tokens[i]
	if !token.str {
		if skipVariable(token.text) && depth > 0 && pyAt(tokens, i+1).text == "=" {
			return token.text, pyAt(tokens, i+2), true
		}
		return "", pyToken{}, false
	}
	if !token.known || !skipVariable(token.value) {
		return "", pyToken{}, false
	}
	if j, write := pythonWriteValue(tokens, i, depth); write {
		return token.value, pyAt(tokens, j), true
	}
	return "", pyToken{}, false
}

// pythonEnvWriters are the calls whose first argument names the variable they set.
var pythonEnvWriters = map[string]bool{"putenv": true, "setdefault": true}

// pythonWriteValue is the index of the value a skip-name literal at i writes, when it stands
// where a mapping write takes its key: env["NAME"] = value, {"NAME": value}, putenv("NAME", value).
func pythonWriteValue(tokens []pyToken, i, depth int) (int, bool) {
	next := pyAt(tokens, i+1).text
	switch {
	case next == "]" && pyAt(tokens, i+2).text == "=":
		return i + 3, true
	case next == ":" && depth > 0:
		return i + 2, true
	case next == "," && pyAt(tokens, i-1).text == "(" && pythonEnvWriters[pyAt(tokens, i-2).text]:
		return i + 2, true
	}
	return 0, false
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
	for i, steps := 0, 0; i < len(src); steps++ {
		if steps > len(src) || len(tokens) > maxPythonTokens {
			return nil, false
		}
		next, token, ok := pythonToken(src, i)
		if !ok {
			return nil, false
		}
		if token.text != "" {
			tokens = append(tokens, token)
		}
		i = next
	}
	return tokens, true
}

// pythonToken reads the token at i and returns the index after it; an empty token for
// blanks, a line continuation, a comment and a number.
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
		return i + 1, pyToken{}, true
	}
	return pythonOperator(src, i)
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

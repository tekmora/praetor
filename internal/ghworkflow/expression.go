// SPDX-FileCopyrightText: 2027 lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"cmp"
	"errors"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What an expression of GitHub Actions says without a run: each literal and each operator as actions/runner evaluates them
// (src/Sdk/DTExpressions2, EvaluationResult.cs and ExpressionUtility.cs), and an open value for each context and function. So "false &&
// github.actor" is known to be false, and "!cancelled()" is not known.

// truth is whether a value counts as true in a condition.
type truth int

const (
	undecided truth = iota
	falsy
	truthy
)

// openValue is a value that only a run decides; counts is what is known of it all the same. A value is one of these, nil, a bool, a float64 or
// a string.
type openValue struct{ counts truth }

// maxExpressionTokens bounds the words and signs read of one expression (HISS-02). GitHub takes 21000 characters.
const maxExpressionTokens = 1 << 15

// expressionToken is a blank, a text, a number, a name or a sign, the two-character signs first.
var expressionToken = regexp.MustCompile(`\s+|'(?:[^']|'')*'|[-+]?(?:0x[0-9a-fA-F]+|0o[0-7]+|(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)|` +
	`[A-Za-z_][\w-]*|&&|\|\||[=!<>]=|[()!<>\[\].,*]`)

// plainASCII is a text without any other character.
var plainASCII = regexp.MustCompile(`^[\x00-\x7F]*$`)

// decimalNumber is a number as Double.TryParse of the runner takes it.
var decimalNumber = regexp.MustCompile(`^[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?$`)

// signBinding says how strongly each operator binds, and is 0 for everything else.
var signBinding = map[string]int{"||": 1, "&&": 2, "==": 3, "!=": 3, "<": 4, "<=": 4, ">": 4, ">=": 4, "!": 5}

// expressionTruth returns whether the expression counts as true on every run or on none. It is undecided where a run decides, and for a text that
// is no expression.
func expressionTruth(expression string) truth {
	tokens, ok := expressionTokens(expression)
	if !ok {
		return undecided
	}
	r := expressionReader{tokens: tokens}
	for len(r.tokens) > 0 {
		if !r.step() {
			return undecided
		}
	}
	if !r.reduce(1) || len(r.values) != 1 || len(r.signs) != 0 {
		return undecided
	}
	return truthOf(r.values[0])
}

// expressionTokens splits the expression, blanks left out. ok is false where a part of it is no token.
func expressionTokens(expression string) (tokens []string, ok bool) {
	end := 0
	for _, at := range expressionToken.FindAllStringIndex(expression, maxExpressionTokens) {
		if at[0] != end {
			return nil, false
		}
		end = at[1]
		if token := expression[at[0]:at[1]]; strings.TrimSpace(token) != "" {
			tokens = append(tokens, token)
		}
	}
	return tokens, end == len(expression)
}

// expressionReader evaluates from left to right: values waits for the signs that bind less than what follows. operand says that the token before
// ended a value.
type expressionReader struct {
	tokens, signs []string
	values        []any
	operand       bool
}

// step reads one token, or one context or function with all that belongs to it. false means that the token cannot stand here.
func (r *expressionReader) step() bool {
	token := r.tokens[0]
	r.tokens = r.tokens[1:]
	switch {
	case token == ")":
		return r.closeGroup()
	case signBinding[token] > 0:
		return r.readSign(token)
	case r.operand && (token == "." || token == "["):
		r.values[len(r.values)-1] = openValue{}
		return r.skipIndex(token)
	case r.operand:
		return false
	case token == "(":
		r.signs = append(r.signs, token)
		return true
	}
	return r.readValue(token)
}

// readSign takes an operator: "!" in front of a value, and every other one behind one.
func (r *expressionReader) readSign(sign string) bool {
	if r.operand == (sign == "!") || r.operand && !r.reduce(signBinding[sign]) {
		return false
	}
	r.signs, r.operand = append(r.signs, sign), false
	return true
}

// closeGroup evaluates what stands behind the last open parenthesis.
func (r *expressionReader) closeGroup() bool {
	if !r.operand || !r.reduce(1) || len(r.signs) == 0 {
		return false
	}
	r.signs = r.signs[:len(r.signs)-1] // the parenthesis, where reduce stopped
	return true
}

// readValue takes a literal, a context or a function call.
func (r *expressionReader) readValue(token string) bool {
	value, ok := literalValue(token)
	if !ok {
		return false
	}
	r.values, r.operand = append(r.values, value), true
	if _, open := value.(openValue); open && len(r.tokens) > 0 && r.tokens[0] == "(" {
		r.tokens = r.tokens[1:]
		return r.skipIndex("(")
	}
	return true
}

// skipIndex leaves out what stands behind a dot, or up to the sign that closes opener: no part of it says anything without a run.
func (r *expressionReader) skipIndex(opener string) bool {
	if opener == "." {
		if len(r.tokens) == 0 {
			return false
		}
		r.tokens = r.tokens[1:]
		return true
	}
	depth := 1
	for i, token := range r.tokens {
		switch token {
		case "(", "[":
			depth++
		case ")", "]":
			depth--
		}
		if depth == 0 {
			r.tokens = r.tokens[i+1:]
			return true
		}
	}
	return false
}

// reduce applies the waiting signs that bind at least as strongly as binding, back to an open parenthesis.
func (r *expressionReader) reduce(binding int) bool {
	for len(r.signs) > 0 {
		sign := r.signs[len(r.signs)-1]
		if signBinding[sign] < binding {
			return true
		}
		operands := 2
		if sign == "!" {
			operands = 1
		}
		at := len(r.values) - operands
		if at < 0 || !r.operand {
			return false
		}
		r.signs = r.signs[:len(r.signs)-1]
		r.values = append(r.values[:at], applySign(sign, r.values[at], r.values[len(r.values)-1]))
	}
	return true
}

// literalWords are the words with a value of their own, and nameToken is how every other word begins.
var (
	literalWords = map[string]any{"true": true, "false": false, "null": nil, "nan": math.NaN(), "infinity": math.Inf(1)}
	nameToken    = regexp.MustCompile(`^[A-Za-z_]`)
)

// literalValue returns the value of a literal, and an open one for another name. ok is false for a sign. GitHub knows the literal words in this
// case alone, and YAML reads another case of true and false as the same word.
func literalValue(token string) (value any, ok bool) {
	if text, quoted := strings.CutPrefix(token, "'"); quoted {
		return strings.ReplaceAll(strings.TrimSuffix(text, "'"), "''", "'"), true
	}
	if word, known := literalWords[strings.ToLower(token)]; known {
		return word, true
	}
	if nameToken.MatchString(token) {
		return openValue{}, true
	}
	if strings.ContainsAny(token, "0123456789") {
		return numberOf(token), true
	}
	return nil, false
}

// truthOf returns what a value counts as: false, null, 0, NaN and an empty text count as false, and everything else as true.
func truthOf(value any) truth {
	empty := false
	switch value := value.(type) {
	case openValue:
		return value.counts
	case nil:
		empty = true
	case bool:
		empty = !value
	case float64:
		empty = value == 0 || math.IsNaN(value)
	case string:
		empty = value == ""
	}
	if empty {
		return falsy
	}
	return truthy
}

// applySign returns what the operator makes of left and right; "!" takes right alone. "&&" and "||" return one of their operands.
func applySign(sign string, left, right any) any {
	counts := truthOf(left)
	switch sign {
	case "!":
		if counts == undecided {
			return openValue{}
		}
		return counts == falsy
	case "&&":
		return chosen(left, right, falsy)
	case "||":
		return chosen(left, right, truthy)
	}
	for _, value := range []any{left, right} {
		if _, open := value.(openValue); open {
			return openValue{}
		}
	}
	return compareValues(sign, left, right)
}

// chosen returns left where it counts as ends, and right where it counts as the other. Where that is open, the result still counts as ends when
// right does.
func chosen(left, right any, ends truth) any {
	switch truthOf(left) {
	case ends:
		return left
	case undecided:
		if truthOf(right) == ends {
			return openValue{counts: ends}
		}
		return openValue{}
	}
	return right
}

// compareValues compares two texts without their case and any other two values as numbers. NaN equals nothing and is neither more nor less. Two
// texts that differ stay open where one is more than ASCII, since .NET folds the case of some letters in another way.
func compareValues(sign string, left, right any) any {
	var order int
	comparable := true
	leftText, isText := left.(string)
	if rightText, both := right.(string); isText && both {
		if leftText != rightText && !plainASCII.MatchString(leftText+rightText) {
			return openValue{}
		}
		order = cmp.Compare(strings.ToUpper(leftText), strings.ToUpper(rightText))
	} else {
		a, b := numberOf(left), numberOf(right)
		order, comparable = cmp.Compare(a, b), !math.IsNaN(a) && !math.IsNaN(b)
	}
	if !comparable {
		return sign == "!="
	}
	holds := map[string][]int{"==": {0}, "!=": {-1, 1}, "<": {-1}, "<=": {-1, 0}, ">": {1}, ">=": {0, 1}}
	return slices.Contains(holds[sign], order)
}

// numberOf converts a value to a number as the runner does: null and an empty text are 0, and a text that is no number is NaN.
func numberOf(value any) float64 {
	switch value := value.(type) {
	case nil:
		return 0
	case bool:
		if value {
			return 1
		}
		return 0
	case float64:
		return value
	case string:
		return textNumber(strings.TrimSpace(value))
	}
	return math.NaN()
}

// textNumber reads a decimal number, 0x and 0o with the 32 bits that the runner gives them, and the words for infinity in any case.
func textNumber(text string) float64 {
	switch { // EqualFold, since ToLower makes an i of the Turkish capital with a dot, and .NET does not
	case text == "":
		return 0
	case strings.EqualFold(text, "infinity"), strings.EqualFold(text, "+infinity"):
		return math.Inf(1)
	case strings.EqualFold(text, "-infinity"):
		return math.Inf(-1)
	}
	if decimalNumber.MatchString(text) {
		number, err := strconv.ParseFloat(text, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) { // a number beyond the range is infinite there too
			return math.NaN()
		}
		return number
	}
	for prefix, base := range map[string]int{"0x": 16, "0o": 8} {
		if digits, ok := strings.CutPrefix(text, prefix); ok {
			if number, err := strconv.ParseUint(digits, base, 32); err == nil {
				if number > math.MaxInt32 { // the runner reads the 32 bits as a signed number
					return float64(number) - (1 << 32)
				}
				return float64(number)
			}
		}
	}
	return math.NaN()
}

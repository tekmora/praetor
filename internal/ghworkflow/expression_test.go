// SPDX-FileCopyrightText: 2027 lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"strings"
	"testing"
)

// Positive: expressions whose value no run changes, with the conversions and the precedence of actions/runner.
func TestExpressionTruth_Decided(t *testing.T) {
	for want, expressions := range map[truth][]string{
		truthy: {
			"true", "!false", "!!true", "1", "-1", ".5", "0xff", "0o17", "'false'", "'0'", "' '", "Infinity", "!NaN", "!''", "!null",
			"true || github.actor", "github.actor || true", "always() || 1", "(false || true) && 'x'", "!(github.actor && false)", "!false && 2",
			"1 == 1", "1 == '1'", "1 == '0x1'", "true == 1", "null == ''", "null == 0", "'A' == 'a'", "'b' > 'A'", "1 < 2", "2 >= 2", "1 != 2",
			"NaN != NaN", "'x' != 0", "-1 < 0", "1e3 == 1000", "0xffffffff == -1", "'1e999' == Infinity", "'infinity' > 0", "'+INFINITY' == Infinity", "'-infinity' < 0", "'ä' == 'ä'", "!('\u0130nfinity' > 0)", "'\u0130nfinity' != Infinity", "1 < 2 == true", "!1 == false", "'it''s' == 'IT''S'",
			"false && false || true", "true || true && false", "fromJSON('[1]')[0] || true", "contains(github.ref, ')') || true",
		},
		falsy: {
			"false", "!true", "0", "-0", "0x0", "0.0", "null", "''", "NaN", "!1", "!'x'", "false && github.actor", "github.actor && false",
			"false && (always() || failure())", "(always() || failure()) && 0", "github.actor && '' && success()", "1 == 2", "1 != 1", "'a' == 'b'",
			"NaN == NaN", "NaN < 1", "'x' > 0", "'x' <= 0", "false || 0 || ''", "!(true || github.actor)", "true && (false)", "'1' == '1.0'",
			"null > null", "github.event['x'].y[0] && false", "github.event.*.name && false", "startsWith('a', 'a') && false", "0x1ffffffff == 1",
		},
		undecided: {
			"github.actor", "github.ref == 'x'", "!cancelled()", "always()", "fromJSON('false')", "github.actor && true", "github.actor || false",
			"(github.actor && false) == ''", "false || github.actor", "true && github.actor", "github.event['true']", "steps.a.outputs.false",
			"github.actor && true || false", "!github.actor", "contains('a', 'b')", "env.X > 1", "'\u017f' != 's'", "'\u0131' == 'i'", "'Ä' == 'ä'",
		},
	} {
		for _, expression := range expressions {
			if got := expressionTruth(expression); got != want {
				t.Errorf("%s: %d, want %d", expression, got, want)
			}
		}
	}
}

// Negative: a text that is no expression is undecided, also one that is false as far as it can be read.
func TestExpressionTruth_Unreadable(t *testing.T) {
	for _, expression := range []string{
		"", " ", "false &&", "&& false", "false false", "(false", "false)", "()", "!", "false !true", "1 2", "false == ", "\"false\"", "'open", "false; x", "false & false",
		"github.", "github[", "github.actor(", ". false", "[false]", "false,", "*", "false || ()", "f(", "-", "== 1", "false ! && true", "(&& false)",
	} {
		if got := expressionTruth(expression); got != undecided {
			t.Errorf("%q: %d, want undecided", expression, got)
		}
	}
}

// Boundary: an expression of the size GitHub takes is read, one beyond the bound of tokens is undecided, and deep nesting needs no stack.
func TestExpressionTruth_Bounds(t *testing.T) {
	deep := strings.Repeat("(", 9000) + "false" + strings.Repeat(")", 9000)
	if got := expressionTruth(deep); got != falsy {
		t.Errorf("9000 groups: %d", got)
	}
	long := strings.Repeat("!", maxExpressionTokens-1) + "false"
	if got := expressionTruth(long); got != truthy {
		t.Errorf("%d tokens: %d", maxExpressionTokens, got)
	}
	if got := expressionTruth("!" + long); got != undecided {
		t.Errorf("one token more: %d", got)
	}
}

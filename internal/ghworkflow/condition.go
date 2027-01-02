// SPDX-FileCopyrightText: 2026 lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

package ghworkflow

import (
	"regexp"
	"strings"
)

// Two questions about the if: condition of a job or step. NeverRuns is for what must not be overlooked, such as a job that could publish: it
// takes the literal false alone. CanRun is for what earns credit, such as a step that signs: it evaluates the condition, and one that is false
// on every run earns none. Between them lie the conditions that only the second one decides.

// ConditionExpression returns the expression an if: condition holds, bare or as one ${{ }} around the whole of it. ok is false for
// a text with an expression in it, which is never empty and so holds always. Blanks and line breaks count as GitHub counts them
// (actions/runner, ConvertToIfCondition and TemplateReader.ParseScalar): around a bare condition and inside ${{ }} they say
// nothing, and outside ${{ }} they make a text of the whole.
func ConditionExpression(condition string) (expression string, ok bool) {
	if !strings.Contains(condition, expressionOpen) {
		return strings.TrimSpace(condition), true
	}
	inner, opens := strings.CutPrefix(condition, expressionOpen)
	inner, closes := strings.CutSuffix(inner, "}}")
	if !opens || !closes || strings.Contains(inner, expressionOpen) {
		return condition, false
	}
	return strings.TrimSpace(inner), true
}

// NeverRuns reports whether the condition is the literal false: GitHub then skips the job or step on every run. Any other condition
// may hold, so it is read as running.
func NeverRuns(condition string) bool {
	expression, ok := ConditionExpression(condition)
	return ok && expression == "false"
}

// CanRun reports whether the condition can hold on some run: everything but an expression that counts as false whatever the run is
// (expressionTruth), such as False, !true, 0, null, 1 == 2 or false joined with && to a context. A condition that no expression can be read from
// counts as one that can.
func CanRun(condition string) bool {
	expression, ok := ConditionExpression(condition)
	if text := quotedText.FindStringSubmatch(expression); ok && text != nil && strings.Contains(condition, expressionOpen) {
		expression = strings.TrimSpace(strings.ReplaceAll(text[1], "''", "'"))
	}
	return !ok || expression == "" || expressionTruth(expression) != falsy
}

// quotedText is an expression that is one text. Inside ${{ }} the runner takes the quotes off and reads what is left as the condition, an empty
// one as success() (TemplateReader.ParseScalar and ConvertToIfCondition of actions/runner), so ${{ 'false' }} is false. A bare 'false' stays a text.
var quotedText = regexp.MustCompile(`^'((?:[^']|'')*)'$`)

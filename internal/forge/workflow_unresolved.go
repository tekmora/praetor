// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package forge

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Some jobs report checks whose names the workflow file does not show: a name read from another
// context than the matrix, legs from a matrix an earlier job computes, or a matrix value with no
// printed form the file settles. A required context
// spelled by guess is never reported and blocks the branch, so the repository-wide selections
// leave such a job out and name it (OnUnresolvedCheck). A broken matrix, a job name with an
// unclosed expression and one with a context or function the key does not get (rejectedName) are
// still refused; no other fault of an expression is looked for (#2250).

// maxExpressionScanNodes bounds the search of one matrix value for an expression (HISS-02).
const maxExpressionScanNodes = 1 << 14

// unshownName marks the error of a job whose check names the file cannot show.
type unshownName struct{ cause error }

// Error keeps the refusal's own text, so a strict selection reads as it did.
func (e unshownName) Error() string { return e.cause.Error() }

// Unwrap exposes the refusal to errors.Is and errors.As.
func (e unshownName) Unwrap() error { return e.cause }

// isUnshownName reports whether err says only that the file cannot show a job's check names.
func isUnshownName(err error) bool {
	var unshown unshownName
	return errors.As(err, &unshown)
}

// holdsExpression reports whether node, or a node below it or aliased by it, holds a ${{ }}
// expression. The walk is a work list (HISS-01).
func holdsExpression(node *yaml.Node) bool {
	pending := []*yaml.Node{node}
	for visited := 0; visited < maxExpressionScanNodes && len(pending) > 0; visited++ {
		next := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if next == nil {
			continue
		}
		if next.Kind == yaml.ScalarNode && strings.Contains(next.Value, expressionOpen) {
			return true
		}
		pending = append(append(pending, next.Content...), next.Alias)
	}
	return false
}

// jobNameContexts are the contexts GitHub gives jobs.<job_id>.name, and the literals an
// expression spells like one; specialFunctions are the functions that key may not call
// (docs.github.com, Contexts reference, "Context availability", read 2026-12-24).
var (
	jobNameContexts  = []string{"github", "needs", "strategy", "matrix", "vars", "inputs", "true", "false", "null", "nan", "infinity"}
	specialFunctions = []string{"always", "cancelled", "success", "failure", "hashfiles"}
)

// expressionWords splits an expression body into what can hold a name: a string, a property, a
// number, and a named value or, with its parenthesis, a function.
var expressionWords = regexp.MustCompile(`'[^']*'|\.\s*[A-Za-z_*][\w-]*|\d[\w.+-]*|([A-Za-z_][\w-]*)(\s*\()?`)

// rejectedName returns why GitHub rejects a workflow for one job's name: an expression or a string
// in it that is not closed, a context the key does not get, or a function it may not call. It is
// nil for every other name, one with another faulty expression included.
func rejectedName(name string) error {
	rest := name
	for i := 0; i < len(name); i++ {
		_, expression, found := strings.Cut(rest, expressionOpen)
		if !found {
			return nil
		}
		end := expressionEnd(expression)
		if end < 0 {
			return errors.New("GitHub rejects the workflow: an expression or a string in it is not closed")
		}
		if word := unavailableWord(expression[:end]); word != "" {
			return fmt.Errorf("GitHub rejects the workflow: jobs.<job_id>.name has no context or function %q", word)
		}
		rest = expression[end+len(expressionClose):]
	}
	return nil
}

// unavailableWord returns the first named value or function of an expression body that a job name
// does not get, or "".
func unavailableWord(body string) string {
	words := expressionWords.FindAllStringSubmatch(body, -1)
	for i := 0; i < len(words) && i < len(body); i++ {
		word, call := strings.ToLower(words[i][1]), words[i][2] != ""
		if word == "" {
			continue
		}
		if (call && slices.Contains(specialFunctions, word)) || (!call && !slices.Contains(jobNameContexts, word)) {
			return words[i][1]
		}
	}
	return ""
}

// UnresolvedCheck is a required job left out of the required status checks because the workflow
// file cannot show the names its checks report under.
type UnresolvedCheck struct {
	// Workflow is the repository-relative slash path of the workflow that declares the job (for one
	// of another repository, "<owner>/<repo>/<path>@<commit>"), Job the job's id there.
	Workflow string
	Job      string
	// Caller and CallerJob name, for a job of a reusable workflow, the workflow the selection read
	// and its job that leads there; both are empty for a job of that workflow itself.
	Caller    string
	CallerJob string
	// Reason is the refusal that names what only a run knows.
	Reason error
}

// String says what is left out, why, and how to require it.
func (c UnresolvedCheck) String() string {
	under := ""
	if c.CallerJob != "" {
		under = fmt.Sprintf(" under job %q of %s", c.CallerJob, c.Caller)
	}
	return fmt.Sprintf("%s: job %q is not a required status check%s, because the workflow file does not show its check name (%v). "+
		"To require it, give the job a literal name, report it through an aggregate job, or declare the reported names in "+
		"overrides.branch_protection.status_contexts", c.Workflow, c.Job, under, c.Reason)
}

// OnUnresolvedCheck calls report for every job a selection leaves out because its check names
// cannot be read from the file, once per job and calling job however many calls lead there. The
// selection leaves it out with or without report.
func OnUnresolvedCheck(report func(UnresolvedCheck)) ContextOption {
	return func(o *contextOptions) {
		reported := make(map[UnresolvedCheck]bool)
		o.unresolved = func(check UnresolvedCheck) {
			key := check
			key.Reason = nil
			if report != nil && !reported[key] {
				reported[key] = true
				report(check)
			}
		}
	}
}

// leftOut adapts report to the selection of one workflow file: it fills in that file for its own
// job, or as the caller of a reusable workflow's job. A nil report selects strictly, so the error
// of an unnamed job fails the selection.
func leftOut(report func(UnresolvedCheck), workflow string) func(UnresolvedCheck) {
	if report == nil {
		return nil
	}
	return func(check UnresolvedCheck) {
		if check.CallerJob == "" {
			check.Workflow = plannedWorkflowDir + workflow
		} else {
			check.Caller = plannedWorkflowDir + workflow
		}
		report(check)
	}
}

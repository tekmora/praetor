// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/forge"
	"github.com/cordanaLLM/praetor/internal/util"
)

// growthGuardScript returns the script of the ci.yml step that runs the growth guards.
func growthGuardScript(t *testing.T) string {
	t.Helper()
	workflow, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	runs, err := forge.WorkflowRuns(workflow)
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range runs {
		if strings.Contains(run.Script, "standardsctl audit --base=") {
			return run.Script
		}
	}
	t.Fatal("ci.yml runs no standardsctl audit --base")
	return ""
}

// judgedRules runs the step in the fixture and returns the base it hands to audit and the rules in the tree it audits. The function in
// front of the script stands in for the Go command, so nothing is built.
func judgedRules(t *testing.T, f refactorFixture, baseSHA string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), fixtureGitBound)
	defer cancel()
	envCtx, err := util.WithCommandEnvironment(ctx, append(slices.Clone(f.env), "BASE_SHA="+baseSHA, "RUNNER_TEMP="+t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	const stand = "go() { all=$*; echo; echo \"JUDGED ${all##*--base=}\" $(cat rules); }\n"
	out, err := util.RunCommand(envCtx, f.dir, "bash", "-e", "-c", stand+growthGuardScript(t))
	_, judged, _ := strings.Cut(out, "JUDGED ")
	return strings.TrimSpace(judged), err
}

// The rules file stands for a baseline. Main drops the rule r after the branch was made. Positive: a branch that still holds it is judged
// without it, since the merge drops it. Negative: a branch that has moved the rule brings it back with the merge, so it is judged with it,
// and a branch that conflicts with main or shares no commit with it fails the step. Boundary: a branch that holds the tip of main.
func TestCIGrowthGuardJudgesTheMerge(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the step runs on the Linux runner only")
	}
	f := newRefactorFixture(t)
	const held, dropped = "a\nb\nr\nc\nd\ne\nf\n", "a\nb\nc\nd\ne\nf\n"
	writeFixtureFile(t, f.dir, "rules", held)
	fork := commitRefactorFixture(t, f, "chore: rules")
	writeFixtureFile(t, f.dir, "rules", dropped)
	tip := commitRefactorFixture(t, f, "chore: main drops a rule")
	for name, tc := range map[string]struct{ from, rules, want string }{
		"untouched":    {fork, held, "a b c d e f"},
		"moved":        {fork, "a\nb\nc\nd\ne\nf\nr\n", "a b c d e f r"},
		"copied":       {fork, held + "r\n", "a b c d e f r"},
		"holds main":   {tip, dropped, "a b c d e f"},
		"added by one": {tip, dropped + "g\n", "a b c d e f g"},
		"conflict":     {fork, "a\nb\nR\nc\nd\ne\nf\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			runFixtureGitOutput(t, f.dir, f.env, "checkout", "-q", "--detach", tc.from)
			writeFixtureFile(t, f.dir, "rules", tc.rules)
			writeFixtureFile(t, f.dir, "feature.txt", name+"\n")
			commitRefactorFixture(t, f, "chore: feature")
			got, err := judgedRules(t, f, tip)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("a branch that conflicts with main is judged as %q", got)
				}
				return
			}
			if want := tip + " " + tc.want; err != nil || got != want {
				t.Fatalf("judged %q, %v; want %q", got, err, want)
			}
		})
	}
	runFixtureGitOutput(t, f.dir, f.env, "checkout", "-q", "--orphan", "stranger")
	commitRefactorFixture(t, f, "chore: no common commit")
	if got, err := judgedRules(t, f, tip); err == nil {
		t.Fatalf("a branch without a commit of main is judged as %q", got)
	}
}

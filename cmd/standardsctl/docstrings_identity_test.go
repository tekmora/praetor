// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package main

import (
	"strings"
	"testing"
)

// identityStep is one commit on the way to the pushed head: on origin's main, which topic merges next, or on topic itself.
type identityStep struct {
	onMain bool
	body   string
}

// identityCase is a history of one file behind a first push of topic, and what the second push is charged for.
type identityCase struct {
	name, path, fork, pushed string
	steps                    []identityStep
	code                     int
	texts                    []string
}

// replay builds the history of tc, merging main after each commit on it, and checks the push of what results.
func (tc identityCase) replay(t *testing.T) {
	t.Helper()
	c := newOriginClone(t, map[string]string{tc.path: tc.fork})
	c.git("checkout", "-q", "-b", "topic")
	pushed := c.commit(tc.path, tc.pushed)
	c.git("push", "-q", "origin", "topic")
	head := pushed
	for _, step := range tc.steps {
		if step.onMain {
			head = tc.landAndMerge(c, step.body)
			continue
		}
		head = c.commit(tc.path, step.body)
	}
	c.expect(tc.name, pushed, head, tc.code, tc.texts...)
}

// landAndMerge commits body on main, merges main into topic and returns the new head. The message differs from that of every commit on
// topic, since two commits that differ in nothing else would be one.
func (tc identityCase) landAndMerge(c *originClone, body string) string {
	c.t.Helper()
	c.git("checkout", "-q", "main")
	writeDocstringsFixtureFile(c.t, c.dir, tc.path, body)
	c.git("add", "-A")
	c.git("commit", "-q", "-m", "landed on main")
	c.git("push", "-q", "origin", "main")
	c.git("checkout", "-q", "topic")
	return c.mergeMain()
}

// mainStep commits body on main and merges it into topic.
func mainStep(body string) identityStep { return identityStep{onMain: true, body: body} }

// ownStep commits body on topic.
func ownStep(body string) identityStep { return identityStep{body: body} }

// rustImpl renders one impl block that holds the given functions.
func rustImpl(owner string, functions ...string) string {
	return "impl " + owner + " {\n" + strings.Join(functions, "\n") + "\n}\n\n"
}

// hiddenByLinesCase is the push that the comparison of lines let pass: git showed the own bare method as lines of another one.
func hiddenByLinesCase() identityCase {
	bare := "    fn close(&self) {\n        x();\n    }\n"
	f0, p1, h1 := rustImpl("F0", bare), rustImpl("P1", bare), rustImpl("H1", bare)
	m1 := rustImpl("M1", "    fn setup(&self) {\n        y();\n    }\n")
	f1 := rustImpl("F1", "    /// close is documented.\n    fn close(&self) {\n        log();\n    }\n",
		"    /// run is documented.\n    fn run(&self) {\n        x();\n    }\n")
	return identityCase{name: "own method that git aligns with another", path: "src/f.rs", fork: f0 + f1, pushed: f0 + p1 + f1,
		steps: []identityStep{mainStep(m1 + f0 + f1), ownStep(f1 + f0 + p1), ownStep(f1 + f0 + p1 + h1)},
		code:  1, texts: []string{"counted: 1, covered: 0", " close\n"}}
}

// pickCases are pushes in which main holds the pushed change already and then moves on.
func pickCases() []identityCase {
	pick := func(value string) string { return "package pkg\n\nfunc Pick() int {\n\treturn " + value + "\n}\n" }
	shared := "package pkg\n\nfunc Kept() {}\n\n// Shared is documented.\nfunc Shared() {}\n"
	none := []string{"counted: 0,"}
	return []identityCase{
		{name: "squashed, then changed on main", path: "pkg/a.go", fork: pick("1"), pushed: pick("2"),
			steps: []identityStep{mainStep(pick("2")), mainStep(pick("3"))}, texts: none},
		{name: "squashed, then others add a function", path: "pkg/a.go", fork: "package pkg\n\nfunc Kept() {}\n", pushed: shared,
			steps: []identityStep{mainStep(shared), mainStep(shared + "\nfunc LandedByOthers() {}\n")}, texts: none},
		{name: "own commit undoes the pushed change", path: "pkg/a.go", fork: pick("1"), pushed: pick("2"),
			steps: []identityStep{ownStep(pick("1")), mainStep(pick("3"))}, texts: none},
	}
}

// cleanMergeCase is a Go file that three clean merges of main reorder and trim. F0 of the head is the one of main; F1 holds what the branch
// added and what main trimmed, so it is the work of both.
func cleanMergeCase() identityCase {
	f0 := func(body string) string { return "func F0() {\n" + body + "}\n" }
	f1 := func(body string) string { return "func F1() {\n\tif a {\n\t\tx++\n\t}\n" + body + "}\n" }
	long := f1("\n\tlog()\n")
	short := f1("\tlog()\n")
	file := func(first, second string) string { return "package pkg\n\n" + first + "\n" + second }
	return identityCase{name: "three clean merges", path: "pkg/f.go", fork: file(f0("\tlog()\n\ty++\n"), long),
		pushed: file(f0("\tlog()\n\ty++\n"), f1("\n\tlog()\n\tif a {\n\t\tx++\n\t}\n\n\tlog()\n")),
		steps: []identityStep{mainStep(file(long, f0("\tlog()\n\ty++\n"))), mainStep(file(short, f0("\tlog()\n"))),
			mainStep(file(short, f0("\tlog()\n\tlog()\n")))},
		code: 1, texts: []string{"counted: 1, covered: 0", " F1\n"}}
}

// shellRechargeCase is a pushed bare shell function, unchanged since, in a file that main reorders, grows and trims.
func shellRechargeCase() identityCase {
	f0 := "# F0 is documented.\nF0() {\n\techo x\n\n}\n\n"
	f1 := "# F1 is documented.\nF1() {\n\t:\n\techo x\n\techo x\n}\n\n"
	f2 := "# F2 is documented.\nF2() {\n\n\n}\n\n"
	trimmed := "# F2 is documented.\nF2() {\n\n}\n\n"
	p1, m1 := "P1() {\n\n\n}\n\n", "# M1 is documented.\nM1() {\n\n\n}\n\n"
	head := "#!/bin/sh\n\n"
	return identityCase{name: "pushed function, unchanged since", path: "f.sh", fork: head + f0 + f1 + f2, pushed: head + f0 + f1 + f2 + p1,
		steps: []identityStep{mainStep(head + f1 + f0 + f2), mainStep(head + f1 + m1 + f0 + f2), mainStep(head + f1 + m1 + f0 + trimmed)},
		texts: []string{"counted: 0,"}}
}

// TestRunDocstrings_IdentityReviewCases replays the pushes on which the comparison of lines failed: an own function that passed, and
// functions equal to the default branch or to the old head that were charged.
func TestRunDocstrings_IdentityReviewCases(t *testing.T) {
	cases := append(pickCases(), hiddenByLinesCase(), cleanMergeCase(), shellRechargeCase())
	for _, tc := range cases {
		t.Run(tc.name, tc.replay)
	}
}

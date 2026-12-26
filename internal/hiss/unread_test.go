// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package hiss

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/ghworkflow"
)

// unreadOf scans the planted files and returns the units no shell rule ran over, as the scan records them: the tests name their
// paths with slashes, so on Windows they fail on a scan that records a separator of the platform.
func unreadOf(t *testing.T, files map[string]string) []UnreadUnit {
	t.Helper()
	root := t.TempDir()
	for rel, source := range files {
		writeFixture(t, root, rel, source)
	}
	return scanFixture(t, root, ScanOptions{}).Unread
}

// declinedForm is the cause of a script the lexer gives up on.
const declinedForm = "here-document form, or nesting deeper than 32, that the shell reader does not follow"

// unreadSteps is a workflow with a readable run: block, one the reader cannot follow and one of a shell it does not read.
const unreadSteps = `on: push
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - shell: bash
        run: echo ok
      - shell: bash
        run: |
          cat <<EOF<(x)
          EOF<(x)
      - shell: pwsh
        run: Write-Output 'x
`

// A script and a run: block the reader cannot follow are listed, each with the line of its file where the cause starts.
func TestScan_Positive_UnreadUnitsListed(t *testing.T) {
	got := unreadOf(t, map[string]string{
		".github/workflows/ci.yml": unreadSteps,
		"run.sh":                   "#!/bin/sh\nset -eu\ncat <<EOF<(x)\nEOF<(x)\n",
	})
	want := []UnreadUnit{{Path: ".github/workflows/ci.yml", Line: 10, Cause: declinedForm}, {Path: "run.sh", Line: 3, Cause: declinedForm}}
	if !slices.Equal(got, want) {
		t.Errorf("unread %+v, want %+v", got, want)
	}
}

// A script the reader follows, and one of a shell it does not read, are not listed.
func TestScan_Negative_ReadAndUnsupportedScriptsNotListed(t *testing.T) {
	got := unreadOf(t, map[string]string{
		"run.sh":   "#!/bin/sh\nset -eu\ncat <<EOF>\\out\nEOF\n",
		"other.sh": "#!/usr/bin/env zsh\n# \x00\necho 'x\n",
	})
	if len(got) != 0 {
		t.Errorf("unread %+v, want none", got)
	}
}

// Each cause a script can end with is named with the line it starts on.
func TestScan_Negative_UnreadCauses(t *testing.T) {
	const open = " still open at the end of the script"
	deep := "echo " + strings.Repeat("$(", maxShellNesting+1) + strings.Repeat(")", maxShellNesting+1) + "\n"
	for _, tc := range []struct {
		name, body, cause string
		line              int
	}{
		{"single quote", "echo a\necho 'x\necho b\n", "single quote" + open, 2},
		{"double quote", "echo \"x\n", "double quote" + open, 1},
		{"ANSI quote", "echo $'x\n", "$' quote" + open, 1},
		{"parameter", "echo ${x:-\necho a\n", "${ expansion" + open, 1},
		{"outer span first", "echo \"$(echo 'x\n", "double quote" + open, 1},
		{"outer span on an earlier line", "echo a\necho \"b\n$(echo c\n", "double quote" + open, 2},
		{"substitution", "echo a\nx=$(echo a\necho b\n", "substitution" + open, 2},
		{"backquote", "x=`echo a\n", "backquote" + open, 1},
		{"arithmetic command", "echo a\n(( 1 +\n", "(( arithmetic" + open, 2},
		{"arithmetic expansion", "echo $(( 1 +\n", "$(( arithmetic" + open, 1},
		{"here-document", "echo a\ncat <<EOF\nx\n", `here-document without a closing line "EOF"`, 2},
		{"document inside a substitution", "x=$(cat <<EOF\nx\n", `here-document without a closing line "EOF"`, 1},
		{"document that waits", "cat <<EOF \\", "here-document still waits for its text at the end of the script", 1},
		{"stray brace", "echo a\n}\necho b\n", "'}' closes no brace group", 2},
		{"open group", "echo a\n{\n echo b\n", "brace group still open at the end of the script", 2},
		{"group inside an open group", "echo a\n{\n {\n  echo b\n", "brace group still open at the end of the script", 2},
		{"group around an open quote", "f() {\n echo a\n echo 'x\n}\n", "single quote" + open, 3},
		{"declined delimiter", "echo a\ncat <<E'OF'\nEOF\n", declinedForm, 2},
		{"deep substitutions", deep, declinedForm, 1},
		{"substitution over a waiting document", "x=$(cat <<EOF)\nEOF\n", declinedForm, 1},
		{"quote behind one that closed", "echo 'a\nb'; echo 'c\n", "single quote" + open, 2},
		{"substitution behind one that closed", "x=$(echo a\n); y=$(echo b\n", "substitution" + open, 2},
		{"group behind one that closed", "{ echo a\n}; { echo b\n", "brace group still open at the end of the script", 2},
		{"document behind a quote that closed", "echo 'a\nb'; cat <<EOF\nx\n", `here-document without a closing line "EOF"`, 2},
		{"document later in a substitution", "x=$(echo a\ncat <<EOF\nb\n", `here-document without a closing line "EOF"`, 2},
		{"waiting document behind a quote", "echo 'a\nb'; cat <<EOF \\", "here-document still waits for its text at the end of the script", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := unreadOf(t, map[string]string{"x.sh": tc.body})
			want := []UnreadUnit{{Path: "x.sh", Line: tc.line, Cause: tc.cause}}
			if !slices.Equal(got, want) {
				t.Errorf("unread %+v, want %+v", got, want)
			}
		})
	}
}

// workflowOfJobs is a valid workflow of count jobs.
func workflowOfJobs(count int) string {
	var workflow strings.Builder
	workflow.WriteString("on: push\njobs:\n")
	for i := range count {
		fmt.Fprintf(&workflow, "  j%d:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n", i)
	}
	return workflow.String()
}

// A valid workflow at the job bound is read; the reason of one that is not read stays on one bounded line.
func TestWorkflowCause_Boundary_JobBoundAndOneLine(t *testing.T) {
	if got := unreadOf(t, map[string]string{".github/workflows/ci.yml": workflowOfJobs(ghworkflow.MaxJobsPerFile)}); len(got) != 0 {
		t.Errorf("at the bound: %+v", got)
	}
	got := workflowCause(errors.New("first\n  second " + strings.Repeat("x", 2*maxWorkflowReasonBytes)))
	if strings.ContainsRune(got, '\n') || !strings.Contains(got, "(first second x") || len(got) > len(causeWorkflow)+maxWorkflowReasonBytes+32 {
		t.Errorf("cause %q", got)
	}
}

// A unit that a bound of the scan keeps out is listed at the line of its run: key or of its NUL byte.
func TestScan_Boundary_UnreadByBound(t *testing.T) {
	const head = "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - shell: bash\n"
	long := head + "        run: |\n" + strings.Repeat("          echo padding\n", maxRunBlockBytes/12)
	for _, tc := range []struct {
		name, rel, source, cause string
		line                     int
	}{
		{"NUL byte", "x.sh", "#!/bin/sh\n# \x00\n", causeNUL, 2},
		{"NUL byte in a run: block", ".github/workflows/ci.yml", head + "        run: \"echo \\0\"\n", causeNUL, 7},
		{"unclosed expression", ".github/workflows/ci.yml", head + "        run: echo '${{ x\n", causeExpression, 7},
		// The line of the run: value, not the one the expression opens on.
		{"unclosed expression later in a block", ".github/workflows/ci.yml",
			head + "        run: |\n          echo a\n          echo ${{ x\n", causeExpression, 7},
		{"long block", ".github/workflows/ci.yml", long, "run: block over 65536 bytes", 7},
		{"workflow that does not parse", ".github/workflows/ci.yml", "on: [\n",
			fmt.Sprintf(causeWorkflow, "parse workflow: yaml: line 1: did not find expected node content"), 0},
		{"one job past the bound", ".github/workflows/ci.yml", workflowOfJobs(ghworkflow.MaxJobsPerFile + 1),
			fmt.Sprintf(causeWorkflow, "workflow exceeds 64 jobs"), 0},
		{"one step past the bound", ".github/workflows/ci.yml",
			head + strings.Repeat("      - run: echo ok\n", ghworkflow.MaxStepsPerJob),
			fmt.Sprintf(causeWorkflow, "workflow job j exceeds 128 steps"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := unreadOf(t, map[string]string{tc.rel: tc.source})
			want := []UnreadUnit{{Path: tc.rel, Line: tc.line, Cause: tc.cause}}
			if !slices.Equal(got, want) {
				t.Errorf("unread %+v, want %+v", got, want)
			}
		})
	}
}

// A shell block past the number of run: blocks one workflow is scanned for is listed, one of another shell is not.
func TestScan_Boundary_RunBlockCount(t *testing.T) {
	var workflow strings.Builder
	workflow.WriteString("on: push\njobs:\n")
	steps := 0
	for job := 0; steps <= maxWorkflowRunBlocks; job++ {
		fmt.Fprintf(&workflow, "  j%d:\n    runs-on: ubuntu-latest\n    steps:\n", job)
		for i := 0; i < ghworkflow.MaxStepsPerJob && steps < maxWorkflowRunBlocks+2; i++ {
			shell := "bash"
			if steps == maxWorkflowRunBlocks+1 {
				shell = "pwsh"
			}
			fmt.Fprintf(&workflow, "      - {shell: %s, run: echo ok}\n", shell)
			steps++
		}
	}
	got := unreadOf(t, map[string]string{".github/workflows/ci.yml": workflow.String()})
	if len(got) != 1 || got[0].Cause != causeBlockCount {
		t.Errorf("unread %+v, want the one bash block past the bound", got)
	}
}

// A quote that opens behind one that closed is named at its own line of a literal run: block.
func TestScan_Positive_UnreadLineInsideRunBlock(t *testing.T) {
	const workflow = "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - shell: bash\n" +
		"        run: |\n          echo 'a\n          b'; echo 'c\n"
	got := unreadOf(t, map[string]string{".github/workflows/ci.yml": workflow})
	want := []UnreadUnit{{Path: ".github/workflows/ci.yml", Line: 9, Cause: "single quote still open at the end of the script"}}
	if !slices.Equal(got, want) {
		t.Errorf("unread %+v, want %+v", got, want)
	}
}

// The bound of 512 run: blocks counts job by job in job ID order, not in file order: a block at the top of the file is past it when
// the jobs that sort ahead of its job hold the 512.
func TestScan_Boundary_RunBlockCountOrder(t *testing.T) {
	var workflow strings.Builder
	workflow.WriteString("on: push\njobs:\n  z:\n    runs-on: ubuntu-latest\n    steps:\n      - {shell: bash, run: echo top}\n")
	for job, steps := 0, 0; steps < maxWorkflowRunBlocks; job++ {
		fmt.Fprintf(&workflow, "  a%02d:\n    runs-on: ubuntu-latest\n    steps:\n", job)
		for i := 0; i < ghworkflow.MaxStepsPerJob && steps < maxWorkflowRunBlocks; i++ {
			workflow.WriteString("      - {shell: pwsh, run: echo ok}\n")
			steps++
		}
	}
	got := unreadOf(t, map[string]string{".github/workflows/ci.yml": workflow.String()})
	want := []UnreadUnit{{Path: ".github/workflows/ci.yml", Line: 6, Cause: causeBlockCount}}
	if !slices.Equal(got, want) {
		t.Errorf("unread %+v, want %+v", got, want)
	}
}

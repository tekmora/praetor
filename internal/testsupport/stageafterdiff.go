// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
)

// stageAfterDiffSource runs the real git and, after every diff that lists a change set, stages one file of one repository.
const stageAfterDiffSource = `package main

import (
	"errors"
	"os"
	"os/exec"
	"slices"
)

const (
	realGit = %s
	repo    = %s
	file    = %s
)

func run(args ...string) int {
	cmd := exec.Command(realGit, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.ExitCode()
	}
	return 127
}

func main() {
	code := run(os.Args[1:]...)
	// --no-relative is what the diff of a change set passes and no other git call of an audit does.
	if slices.Contains(os.Args[1:], "--no-relative") && run("-C", repo, "add", "--", file) != 0 {
		code = 126
	}
	os.Exit(code)
}
`

// StageAfterDiff puts a git first on PATH that stages file, slash-separated below repo, right after git has listed a change set:
// the moment between that list and whatever a gate reads about the index next. It changes PATH for the rest of the test, so the
// test cannot run in parallel.
func StageAfterDiff(t testing.TB, repo, file string) {
	t.Helper()
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("testsupport: staging after a diff needs git on PATH: %v", err)
	}
	if git, err = filepath.Abs(git); err != nil {
		t.Fatalf("testsupport: resolve git: %v", err)
	}
	dir := t.TempDir()
	BuildExecutable(t, dir, "git", fmt.Sprintf(stageAfterDiffSource, strconv.Quote(git), strconv.Quote(repo), strconv.Quote(file)))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

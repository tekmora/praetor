// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

// Package lightcommit tells the commits whose hooks start no compiler, no test and no container from all others, for the lane of light
// commits of praetorctl admit. It reads what would run and compares it with a list; whatever it does not know makes the step a builder.
package lightcommit

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	// judgeTimeout bounds one judgement: a few reads of Git and Lefthook.
	judgeTimeout = 60 * time.Second
	maxOutput    = 4 << 20
	maxWords     = 4096
)

// omittedHook is the only section and executable left out of both judgements.
const omittedHook = "pre-push"

// step is what a command line says about the hooks it starts.
type step struct {
	dir    string   // the folder the command runs in
	root   string   // the checkout root, where Lefthook resolves scripts
	files  []string // the files Lefthook is given and the staged ones
	staged []string // the staged ones alone
}

// Judge returns "" when argv is a commit, or a run of the pre-commit hook by Lefthook, whose hooks start only commands of the list
// (adopt.LightHookCommand), and otherwise the first reason why it is a builder. A read that fails is such a reason.
func Judge(ctx context.Context, argv []string) string {
	ctx, cancel := context.WithTimeout(ctx, judgeTimeout)
	defer cancel()
	called, why := readStep(argv)
	if why == "" {
		why = environmentReason(os.Environ())
	}
	if why != "" {
		return why
	}
	config, why := readLefthook(ctx, called.dir)
	if why == "" {
		why = hookFilesReason(ctx, called.dir, config)
	}
	if why != "" {
		return why
	}
	top, err := util.RunGitBytes(ctx, called.dir, maxOutput, "rev-parse", "--show-toplevel")
	if err != nil {
		return "the top folder of the checkout is not known: " + util.FailureText(err)
	}
	called.root = strings.TrimRight(string(top.Stdout), "\r\n")
	staged, why := stagedFiles(ctx, called.dir)
	if why != "" {
		return why
	}
	called.staged, called.files = staged, append(called.files, staged...)
	return config.jobsReason(ctx, called)
}

// Candidate reports whether argv starts either kind of commit step, even in a scope or with options that require a builder.
func Candidate(argv []string) bool {
	if len(argv) > 0 && argv[0] == scopeProgram {
		inner := slices.IndexFunc(argv, func(word string) bool { return word == "git" || word == "lefthook" })
		argv = argv[max(inner, 0):]
	}
	called, _ := readStep(argv)
	return called.dir != "" || len(argv) > 1 && argv[0] == "git" && gitCommand(argv[1:]) == "commit"
}

// scopeProgram starts a step in a scope of its own. Admission takes away only a scope whose options it knows.
const scopeProgram = "systemd-run"

// gitValues are the options in front of the command of git that take the next word as their value.
var gitValues = []string{"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--exec-path"}

// gitCommand is the first of the words behind git that is no option and no value of one.
func gitCommand(words []string) string {
	for i := 0; i < len(words); i++ {
		if slices.Contains(gitValues, words[i]) {
			i++
		} else if !strings.HasPrefix(words[i], "-") {
			return words[i]
		}
	}
	return ""
}

// The options of the two commands that change nothing about which commands the hooks run; the second list of each takes a value.
var (
	commitFlags    = []string{"-q", "--quiet", "-s", "--signoff", "-S", "--gpg-sign", "--amend", "--no-edit", "--allow-empty"}
	commitValues   = []string{"-F", "--file", "-m", "--message"}
	lefthookFlags  = []string{"--no-tty", "--no-auto-install"}
	lefthookValues = []string{"--file"}
)

// readStep reads the command line, or says what it does not know in it.
func readStep(argv []string) (step, string) {
	switch {
	case len(argv) > maxWords:
		return step{}, "the command has too many words"
	case len(argv) > 0 && argv[0] == scopeProgram:
		return step{}, "its scope has options that are not on the list"
	case len(argv) > 1 && argv[0] == "git":
		return readCommit(argv[1:])
	case len(argv) > 2 && argv[0] == "lefthook" && argv[1] == "run" && argv[2] == "pre-commit":
		values, why := readOptions(argv[3:], lefthookFlags, lefthookValues)
		var files []string
		for _, value := range values { // Lefthook cuts one value into several files at each comma
			files = append(files, strings.Split(value, ",")...)
		}
		return step{dir: ".", files: files}, why
	}
	return step{}, "the command is no git commit and no pre-commit run of lefthook"
}

// readCommit reads the words behind git: an optional -C with its folder, then commit with its options.
func readCommit(words []string) (step, string) {
	called := step{dir: "."}
	if len(words) > 2 && words[0] == "-C" {
		called.dir, words = words[1], words[2:]
	}
	if strings.HasPrefix(words[0], "-") {
		return step{}, fmt.Sprintf("the word %q is not on the list", words[0])
	}
	if words[0] != "commit" {
		return step{}, "the command is no git commit"
	}
	values, why := readOptions(words[1:], commitFlags, commitValues)
	if why == "" && len(values) == 0 && !slices.Contains(words, "--no-edit") {
		why = "the commit would open an editor"
	}
	return called, why
}

// readOptions returns the values of the options in valued, or names the first word that is neither one of them nor in plain.
func readOptions(words, plain, valued []string) ([]string, string) {
	var values []string
	for i := 0; i < len(words); i++ {
		name, value, joined := strings.Cut(words[i], "=")
		switch {
		case slices.Contains(plain, words[i]):
		case joined && strings.HasPrefix(name, "--") && slices.Contains(valued, name):
			values = append(values, value)
		case slices.Contains(valued, words[i]) && i+1 < len(words):
			i++
			values = append(values, words[i])
		default:
			return nil, fmt.Sprintf("the word %q is not on the list", words[i])
		}
	}
	return values, ""
}

// harmlessGitVariables are the variables of Git that change neither the repository nor the configuration or hooks in use.
var harmlessGitVariables = []string{
	"GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_PAGER", "GIT_TERMINAL_PROMPT", "GIT_ASKPASS", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_OPTIONAL_LOCKS",
	"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_AUTHOR_DATE", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "GIT_COMMITTER_DATE",
}

// startupVariables give a program of a hook more to run than its command says: a start file of bash, other modules for Python, a library
// that each program loads, and another duplicate scanner for the engine.
var startupVariables = []string{"BASH_ENV", "PYTHONPATH", "PYTHONHOME", "PYTHONUSERBASE", "LD_PRELOAD", "PRAETOR_JSCPD_BIN"}

// startsMore reports a variable of startupVariables, or an exported shell function, which can take the name of a command.
func startsMore(name string) bool {
	return slices.Contains(startupVariables, name) || strings.HasPrefix(name, "BASH_FUNC_")
}

// environmentReason names a variable by which Git, Lefthook or a program of a hook would run something else than what is read here.
func environmentReason(environ []string) string {
	for _, entry := range environ {
		name, _, _ := strings.Cut(entry, "=")
		if startsMore(name) || strings.HasPrefix(name, "LEFTHOOK") || strings.HasPrefix(name, "GIT_") && !slices.Contains(harmlessGitVariables, name) {
			return "the variable " + name + " is set"
		}
	}
	return ""
}

// stagedFiles lists the files the commit changes, which is what Lefthook compares with the glob of a job.
func stagedFiles(ctx context.Context, dir string) ([]string, string) {
	listed, err := util.RunGitBytes(ctx, dir, maxOutput, "diff", "--cached", "--name-only", "--no-renames", "--no-relative", "-z")
	if err != nil {
		return nil, "the staged files cannot be listed: " + util.FailureText(err)
	}
	return strings.FieldsFunc(string(listed.Stdout), func(r rune) bool { return r == 0 }), ""
}

// withEntries sets NAME=VALUE entries for the commands of ctx.
func withEntries(ctx context.Context, entries ...string) (context.Context, error) {
	for _, entry := range entries {
		name, value, _ := strings.Cut(entry, "=")
		var err error
		if ctx, err = util.WithCommandEnvironmentEntry(ctx, name, value); err != nil {
			return nil, err
		}
	}
	return ctx, nil
}

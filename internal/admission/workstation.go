// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

type stepRule struct {
	program, action, switches, values string
}

var automaticSteps = [...]stepRule{
	{"go", "test", "-race -short -v -failfast -json -benchmem", "-count -run -skip -timeout -p -parallel -tags -shuffle -bench -benchtime"},
	{"go", "vet", "", "-tags"}, {"go", "list", "-deps", "-tags"}, // -json and -f print folders of the host they run on
	{"golangci-lint", "run", "", ""},
	{"gofmt", "-l", "", ""},
	{"cargo", "check", "", ""}, {"cargo", "clippy", "", ""}, {"cargo", "test", "", ""},
	{"npm", "test", "", ""}, {"npm", "run", "", ""}, {"pnpm", "test", "", ""}, {"pnpm", "run", "", ""},
	{"make", "", "", ""}, {"python3", "", "", ""},
}

// matchStep compares whole words so a path, wrapper or combined word never matches.
func matchStep(argv []string) (stepRule, []string) {
	for _, rule := range automaticSteps {
		if len(argv) == 0 || argv[0] != rule.program {
			continue
		}
		if rule.action == "" {
			return rule, argv[1:]
		}
		if len(argv) > 1 && argv[1] == rule.action {
			return rule, argv[2:]
		}
	}
	return stepRule{}, nil
}

// StepName returns only a program basename and a recognized action for admission messages.
func StepName(argv []string) string {
	if len(argv) == 0 || strings.HasPrefix(argv[0], "-") {
		return "command"
	}
	if strings.Contains(argv[0], "=") {
		return "assignment"
	}
	rule, _ := matchStep(argv)
	if rule.action != "" && rule.program != "gofmt" {
		return rule.program + " " + rule.action
	}
	return filepath.Base(strings.ReplaceAll(argv[0], `\`, "/"))
}

// AutomaticRemote reports whether a step may leave the workstation without being asked: its words are
// on the list, and the checkout holds exactly the staged tree. One unstaged edit, one untracked file
// or one submodule keeps it here, whatever the program is: what a step reads cannot be told from its
// words, and the executor would judge another state without a word. A variable that sets up a tool
// keeps it here too, since the executor does not get it. So does a HEAD or an index that moves while
// the checkout is compared, and Git state outside the snapshot. why names the variable or that state.
func AutomaticRemote(ctx context.Context, argv []string) (send bool, why string) {
	_, why, send = automaticSnapshot(ctx, argv)
	return send, why
}

// automaticSnapshot returns the HEAD and staged tree the answer of AutomaticRemote holds for. HEAD and
// the index have to be the same ones before they are read and after the last comparison.
func automaticSnapshot(ctx context.Context, argv []string) (gitSnapshot, string, bool) {
	rule, args := matchStep(argv)
	if rule.program == "" || len(argv) > maxRemoteArgs {
		return gitSnapshot{}, "", false
	}
	paths, ok := rule.operands(args)
	if !ok {
		return gitSnapshot{}, "", false
	}
	if name := toolVariable(os.Environ()); name != "" {
		return gitSnapshot{}, "the variable " + name + " is set here, which an executor does not get", false
	}
	ctx, cancel := context.WithTimeout(ctx, snapshotTimeout)
	defer cancel()
	index, before, err := indexStamp(ctx)
	if err != nil {
		return gitSnapshot{}, "", false
	}
	snapshot, err := readSnapshot(ctx)
	if err != nil {
		return gitSnapshot{}, "", false
	}
	if why, holds := snapshot.holdsInputs(ctx, rule.program, paths); !holds {
		return gitSnapshot{}, why, false
	}
	head, err := util.ResolveGitCommit(ctx, "", "HEAD")
	return snapshot, "", err == nil && head == snapshot.head && sameSnapshotIndex(index, before)
}

// holdsInputs reports whether the checkout is what the snapshot holds and the step finds its inputs there.
// When state outside the snapshot keeps the step here, why names it. The tracked files are compared last, so
// that no other check runs between their comparison and the answer.
func (snapshot gitSnapshot) holdsInputs(ctx context.Context, program string, paths []string) (why string, holds bool) {
	entries, err := treeEntries(ctx, snapshot.tree)
	if err != nil {
		return "", false
	}
	if why = outsideState(ctx, entries, snapshot.prefix); why != "" {
		return why, false
	}
	tree := stagedPaths(entries, snapshot.prefix)
	return "", tree != nil && omittedCount(ctx, "--others") == "0" &&
		tree.programInputs(program, snapshot.prefix) && tree.holds(paths, program) && checkoutHolds(ctx, snapshot.tree)
}

// checkoutHolds reports whether each tracked file is what the index holds and the index still is tree. The
// index comes second: the comparison of the files read the live one, which may have been written since.
func checkoutHolds(ctx context.Context, tree string) bool {
	return unstagedCount(ctx) == "0" && indexHolds(ctx, tree)
}

// indexHolds reports whether the live index records tree. It compares entries alone and writes nothing.
func indexHolds(ctx context.Context, tree string) bool {
	out, err := util.RunGitTreeProbe(ctx, "", util.MaxCommandOutputBytes, util.GitTreeProbeTimeout,
		"diff-index", "--cached", "--name-only", "-z", "--no-renames", "--ignore-submodules=none", tree, "--")
	return err == nil && len(out.Stdout) == 0
}

// programInputs checks the files a program reads although no word of the step names them.
func (tree stagedTree) programInputs(program, prefix string) bool {
	switch program {
	case "make":
		return prefix == "" && tree.defaultMakefile()
	case "npm", "pnpm":
		return tree.nodeInputs(program)
	}
	return true
}

// operands admits only the argument grammar for the selected command.
func (rule stepRule) operands(args []string) ([]string, bool) {
	switch rule.program {
	case "make":
		return nil, makeWords(args)
	case "cargo":
		return nil, len(args) == 0
	case "npm", "pnpm":
		return nil, nodeScript(append([]string{rule.action}, args...)) != ""
	case "python3":
		return pythonWords(args)
	case "gofmt":
		return args, len(args) > 0
	}
	return rule.packages(args)
}

// packages accepts only literal directories and a single trailing recursive wildcard.
func (rule stepRule) packages(args []string) ([]string, bool) {
	var paths []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "./") {
			dir := strings.TrimSuffix(args[i], "/...")
			if strings.Contains(dir, "...") {
				return nil, false
			}
			paths = append(paths, dir)
			continue
		}
		n := rule.flagWords(args[i:])
		if n == 0 {
			return nil, false
		}
		i += n - 1
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	return paths, true
}

// flagWords counts a known switch or value flag, returning zero for an unknown or incomplete word.
func (rule stepRule) flagWords(args []string) int {
	if slices.Contains(strings.Fields(rule.switches), args[0]) {
		return 1
	}
	name, value, attached := strings.Cut(args[0], "=")
	if attached && strings.HasPrefix(name, "--") {
		name = name[1:]
	}
	if !slices.Contains(strings.Fields(rule.values), name) {
		return 0
	}
	if attached {
		if value == "" {
			return 0
		}
		return 1
	}
	if len(args) > 1 && args[1] != "" && !strings.HasPrefix(args[1], "-") {
		return 2
	}
	return 0
}

var makeFlag = regexp.MustCompile(`^-(s|k|j([1-9][0-9]*)?)$`)

// makeWords requires an explicit target even when every flag is known.
func makeWords(args []string) bool {
	target := false
	for _, word := range args {
		switch word {
		case "test", "lint", "vet", "check", "unit", "fmt-check":
			target = true
		default:
			if !makeFlag.MatchString(word) {
				return false
			}
		}
	}
	return target
}

type stagedTree map[string]util.GitTreeEntry

// treeEntries lists every entry of the tree sent to the executor, folders included. Intent-to-add entries
// are not in it.
func treeEntries(ctx context.Context, tree string) ([]util.GitTreeEntry, error) {
	list, err := util.RunGitProbe(ctx, "", util.MaxCommandOutputBytes, "ls-tree", "-rtz", "--full-tree", tree)
	if err != nil {
		return nil, err
	}
	return util.ParseGitTreeListing(list.Stdout, false, util.MaxCommandOutputBytes/util.MinGitTreeRecordBytes)
}

// stagedPaths maps the entries to their paths seen from the current directory, which prefix names. A tree
// with a submodule gives nil, since the executor gets only the name of its commit, and so does a current
// directory the tree does not hold.
func stagedPaths(entries []util.GitTreeEntry, prefix string) stagedTree {
	tree := stagedTree{}
	if prefix == "" {
		tree["."] = util.GitTreeEntry{Type: "tree"}
	}
	for _, entry := range entries {
		if entry.Type == "commit" {
			return nil
		}
		if entry.Path+"/" == prefix {
			tree["."] = entry
		} else if name, below := strings.CutPrefix(entry.Path, prefix); below {
			tree[name] = entry
		}
	}
	if tree["."].Type != "tree" {
		return nil
	}
	return tree
}

// defaultMakefile requires the first candidate in both checkouts to be the same regular file.
func (tree stagedTree) defaultMakefile() bool {
	for _, name := range []string{"GNUmakefile", "makefile", "Makefile"} {
		info, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) && tree[name].Type == "" {
			continue
		}
		return err == nil && info.Mode().IsRegular() && tree[name].RegularBlob()
	}
	return false
}

// holds checks that every literal operand is in the staged tree. Only gofmt and python3 take files.
func (tree stagedTree) holds(paths []string, program string) bool {
	return !slices.ContainsFunc(paths, func(word string) bool {
		return !tree.tracked(operandPath(word), program == "gofmt" || program == "python3")
	})
}

// operandPath cuts a leading ./ and one final slash. What is left of / or an empty word is no path.
func operandPath(word string) string {
	if word == "./" {
		return "."
	}
	return strings.TrimSuffix(strings.TrimPrefix(word, "./"), "/")
}

// tracked rejects traversal, symbolic links and paths of the wrong kind.
func (tree stagedTree) tracked(name string, files bool) bool {
	if !fs.ValidPath(name) || strings.ContainsAny(name, `\:`) || strings.HasPrefix(name, "-") {
		return false
	}
	resolved, err := filepath.EvalSymlinks(name)
	if err != nil || filepath.ToSlash(resolved) != name {
		return false
	}
	info, err := os.Lstat(name)
	if err != nil {
		return false
	}
	if files && info.Mode().IsRegular() {
		return tree[name].RegularBlob()
	}
	return info.IsDir() && tree[name].Type == "tree"
}

// RemoteSummary counts omitted files across the checkout without exposing names or Git diagnostics.
func RemoteSummary(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, util.GitTreeProbeTimeout)
	defer cancel()
	return "remote receives HEAD and the staged index; " + unstagedCount(ctx) + " unstaged and " + omittedCount(ctx, "--others") + " untracked files not sent"
}

// unstagedCount refuses comparisons that would execute a filter or skip a tracked path. A filter of the
// user's own Git configuration counts as well, where Git LFS writes its own, and so does one that only
// smudges: the file here is not what the index holds, and an executor would get what the index holds.
func unstagedCount(ctx context.Context) string {
	if filtered(ctx) {
		return "unknown"
	}
	index, err := util.RunGitProbe(ctx, "", util.MaxCommandOutputBytes, "ls-files", "-v", "-z", "--", ":/")
	if err != nil {
		return "unknown"
	}
	for _, entry := range bytes.Split(index.Stdout, []byte{0}) {
		if len(entry) > 0 && util.GitHiddenIndexReason(entry[0]) != "" {
			return "unknown"
		}
	}
	return omittedCount(ctx, "--modified")
}

// filtered reports a filter that a tracked file selects, or that this cannot be ruled out.
func filtered(ctx context.Context) bool {
	smudge := util.WithSmudgeFilters()
	return util.RefuseGitStatusFilters(ctx, "", smudge) != nil || util.RefuseGitStatusFilters(ctx, "", smudge, util.WithEffectiveGitConfig()) != nil
}

// omittedCount counts NUL-delimited paths, never treating a failed or truncated listing as complete.
func omittedCount(ctx context.Context, kind string) string {
	out, err := omittedPaths(ctx, kind, ":/")
	if err != nil {
		return "unknown"
	}
	return fmt.Sprint(bytes.Count(out.Stdout, []byte{0}))
}

// omittedPaths lists one bounded set of paths absent from the executor's staged view. The user's global
// excludes hide a file as they do from git status.
func omittedPaths(ctx context.Context, kind string, scope ...string) (util.CommandBytes, error) {
	args := append(util.GitGlobalExcludesArgs(ctx, ""), asCheckedOut()...)
	args = append(args, "ls-files", "-z", kind, "--deduplicate", "--exclude-standard", "--")
	return util.RunGitTreeProbe(ctx, "", util.MaxCommandOutputBytes, util.GitTreeProbeTimeout, append(args, scope...)...)
}

// asCheckedOut makes Git compare what an executor checks out from the index, also where the repository
// turns it off: the executable bit (core.fileMode) and the symbolic link (core.symlinks). Windows stores
// neither as Git records them and Git would report each such path, so its own settings stand there.
func asCheckedOut() []string {
	if runtime.GOOS == "windows" {
		return nil
	}
	return []string{"-c", "core.fileMode=true", "-c", "core.symlinks=true"}
}

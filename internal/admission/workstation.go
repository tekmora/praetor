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

// StepName returns only a program basename and a recognized action for admission messages: those of the
// command that wrappers and a folder in front run.
func StepName(argv []string) string {
	argv = readThrough(argv)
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
// the checkout is compared, and Git state outside the snapshot. why says which of these keeps it here.
func AutomaticRemote(ctx context.Context, argv []string) (send bool, why string) {
	_, why, send = automaticSnapshot(ctx, argv)
	return send, why
}

// automaticSnapshot returns the HEAD and staged tree the answer of AutomaticRemote holds for. HEAD and
// the index have to be the same ones before they are read and after the last comparison.
func automaticSnapshot(ctx context.Context, argv []string) (gitSnapshot, string, bool) {
	ctx, cancel := context.WithTimeout(ctx, snapshotTimeout)
	defer cancel()
	words, why := readWords(argv)
	if why == leavesCheckout {
		why = pathReason(ctx, "a path of it", words.dir, words.paths)
	}
	if why != "" {
		return gitSnapshot{}, why, false
	}
	if name := toolVariable(os.Environ()); name != "" {
		return gitSnapshot{}, "the variable " + name + " is set here, which an executor does not get", false
	}
	index, before, err := indexStamp(ctx)
	if err != nil {
		return gitSnapshot{}, "no Git checkout can be read here", false
	}
	snapshot, err := readSnapshot(ctx)
	if err != nil {
		return gitSnapshot{}, "Git gives no snapshot of HEAD and the index", false
	}
	if missing := snapshot.holdsInputs(ctx, words); missing != "" {
		return gitSnapshot{}, missing, false
	}
	head, err := util.ResolveGitCommit(ctx, "", "HEAD")
	if err != nil || head != snapshot.head || !sameSnapshotIndex(index, before) {
		return gitSnapshot{}, "HEAD or the index was written while the checkout was compared", false
	}
	return snapshot, "", true
}

// holdsInputs says why the checkout is not what the snapshot holds or the step misses an input there, or returns "".
// The tracked files are compared last, so that no other check runs between their comparison and the answer.
func (snapshot gitSnapshot) holdsInputs(ctx context.Context, words stepWords) string {
	entries, err := treeEntries(ctx, snapshot.tree)
	if err != nil {
		return "the staged tree cannot be listed"
	}
	if why := outsideState(ctx, entries, snapshot.prefix); why != "" {
		return why
	}
	tree := stagedPaths(entries, snapshot.prefix)
	if tree == nil {
		return noTree(entries)
	}
	if others := omittedCount(ctx, "--others"); others != "0" {
		return differs(ctx, unstagedCount(ctx), others)
	}
	if why := tree.inputs(ctx, words, snapshot.prefix); why != "" {
		return why
	}
	return checkoutDiffers(ctx, snapshot.tree)
}

// checkoutDiffers says how a tracked file or the index differs from tree, or returns "". The index comes second:
// the comparison of the files read the live one, which may have been written since.
func checkoutDiffers(ctx context.Context, tree string) string {
	if unstaged := unstagedCount(ctx); unstaged != "0" {
		return differs(ctx, unstaged, "0")
	}
	if !indexHolds(ctx, tree) {
		return "the index was written while the checkout was compared"
	}
	return ""
}

// differs says that the checkout is not the staged tree: it names the index flags where they can hide an edit, else
// counts the files an executor would not get.
func differs(ctx context.Context, unstaged, others string) string {
	if unstaged == "unknown" {
		if flagged, err := indexFlags(ctx); err == nil && flagged {
			return "an index flag (assume-unchanged or skip-worktree) can hide an edit"
		}
	}
	if unstaged == "unknown" || others == "unknown" {
		return "the unstaged and untracked files cannot be counted"
	}
	return unstaged + " unstaged and " + others + " untracked files differ from the staged tree"
}

// indexHolds reports whether the live index records tree. It compares entries alone and writes nothing.
func indexHolds(ctx context.Context, tree string) bool {
	out, err := util.RunGitTreeProbe(ctx, "", util.MaxCommandOutputBytes, util.GitTreeProbeTimeout,
		"diff-index", "--cached", "--name-only", "-z", "--no-renames", "--ignore-submodules=none", tree, "--")
	return err == nil && len(out.Stdout) == 0
}

// inputs says why the step would miss a folder or a file it reads in the staged tree, or returns "".
func (tree stagedTree) inputs(ctx context.Context, words stepWords, prefix string) string {
	if why := tree.folderInput(ctx, words.dir); why != "" {
		return why
	}
	if why := tree.programInputs(words, prefix); why != "" {
		return why
	}
	return tree.pathInputs(ctx, words)
}

// folderInput says why an executor has no folder of -C to change into, or returns "".
func (tree stagedTree) folderInput(ctx context.Context, dir string) string {
	switch {
	case dir == "":
	case outsideWord(dir):
		return pathReason(ctx, "the folder of -C", "", []string{dir})
	case !tree.tracked(operandPath(dir), false):
		return "the folder of -C is no folder of the staged tree"
	}
	return ""
}

// programInputs checks the files a program reads although no word of the step names them.
func (tree stagedTree) programInputs(words stepWords, prefix string) string {
	switch words.rule.program {
	case "make":
		if prefix != "" {
			return "make runs by itself only from the checkout root"
		}
		if !tree.defaultMakefile(operandPath(words.dir)) {
			return "the first makefile make finds is no tracked regular file"
		}
	case "npm", "pnpm":
		if !tree.nodeInputs(words.rule.program) {
			return "package.json and a lockfile of " + words.rule.program + " are not both tracked in this folder"
		}
	}
	return ""
}

// pathInputs says why a path the step names is none it can read in the staged tree, or returns "".
func (tree stagedTree) pathInputs(ctx context.Context, words stepWords) string {
	file := func(word string) bool {
		return tree[joinBelow(operandPath(words.dir), operandPath(word))].RegularBlob()
	}
	switch {
	case tree.holds(words):
		return ""
	case slices.ContainsFunc(words.paths, outsideWord):
		return pathReason(ctx, "a path of it", words.dir, words.paths)
	case !words.takesFiles() && slices.ContainsFunc(words.paths, file):
		return "a path of it is a file, and only a folder is taken there"
	}
	return "a path of it is no file or folder of the staged tree"
}

// pathReason says why a step with a word that is absolute or has ".." stays. The first such word of words is seen from dir below the current
// folder, and only one that names a place outside the checkout is said to leave it. what names it in the reason.
func pathReason(ctx context.Context, what, dir string, words []string) string {
	word := words[slices.IndexFunc(words, outsideWord)]
	out, err := util.RunGitProbe(ctx, "", 8192, "rev-parse", "--show-toplevel", "--show-prefix")
	if err != nil {
		return unlistedWords // no checkout to judge it in
	}
	root, prefix, _ := strings.Cut(strings.TrimSuffix(string(out.Stdout), "\n"), "\n")
	place := filepath.Join(prefix, dir, word)
	if strings.HasPrefix(word, "/") {
		if resolved, err := filepath.EvalSymlinks(word); err == nil {
			word = resolved // Git names the root without symbolic links
		}
		if place, err = filepath.Rel(root, word); err != nil {
			place = word
		}
	}
	if !filepath.IsLocal(place) {
		return what + " leaves the checkout"
	}
	return what + " is written with .. or as an absolute path, which no rule takes"
}

// outsideWord reports a word that is not written from the folder it is seen from downwards: an absolute path or one with "..".
func outsideWord(word string) bool {
	return strings.HasPrefix(word, "/") || slices.Contains(strings.Split(word, "/"), "..")
}

// noTree says why stagedPaths gives no tree.
func noTree(entries []util.GitTreeEntry) string {
	if slices.ContainsFunc(entries, func(entry util.GitTreeEntry) bool { return entry.Type == "commit" }) {
		return "a submodule is in the staged tree, and an executor gets none of its files"
	}
	return "this folder is not in the staged tree"
}

const (
	unlistedWords  = "its words are not all on the list"
	leavesCheckout = "a path of it leaves the checkout"
)

// refusal says why words are not taken. leavesCheckout stands for a word that is absolute or has "..": pathReason judges where it leads.
func refusal(words []string) string {
	if slices.ContainsFunc(words, outsideWord) {
		return leavesCheckout
	}
	return unlistedWords
}

// operands admits only the argument grammar for the selected command, or says why the words are not in it. paths then holds the words refused.
func (rule stepRule) operands(args []string) (paths []string, why string) {
	var listed bool
	switch rule.program {
	case "make":
		listed = makeWords(args)
	case "cargo":
		listed = len(args) == 0
	case "npm", "pnpm":
		listed = nodeScript(append([]string{rule.action}, args...)) != ""
	case "python3":
		paths, listed = pythonWords(args)
	case "gofmt":
		paths, listed = args, len(args) > 0
	default:
		return rule.packages(args)
	}
	if !listed {
		return args, refusal(args)
	}
	return paths, ""
}

// packages accepts only literal directories and a single trailing recursive wildcard.
func (rule stepRule) packages(args []string) (paths []string, why string) {
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "./") {
			dir := strings.TrimSuffix(args[i], "/...")
			if strings.Contains(dir, "...") {
				return args[i : i+1], refusal(args[i : i+1])
			}
			paths = append(paths, dir)
			continue
		}
		n := rule.flagWords(args[i:])
		if n == 0 {
			return args[i : i+1], refusal(args[i : i+1])
		}
		i += n - 1
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}
	return paths, ""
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

// defaultMakefile requires the first candidate in dir, in both checkouts, to be the same regular file.
func (tree stagedTree) defaultMakefile(dir string) bool {
	for _, base := range []string{"GNUmakefile", "makefile", "Makefile"} {
		name := joinBelow(dir, base)
		info, err := os.Lstat(name)
		if errors.Is(err, os.ErrNotExist) && tree[name].Type == "" {
			continue
		}
		return err == nil && info.Mode().IsRegular() && tree[name].RegularBlob()
	}
	return false
}

// holds checks that every literal operand, seen from the folder of -C, is in the staged tree.
func (tree stagedTree) holds(words stepWords) bool {
	files := words.takesFiles()
	return !slices.ContainsFunc(words.paths, func(word string) bool {
		name := operandPath(word)
		return !fs.ValidPath(name) || !tree.tracked(joinBelow(operandPath(words.dir), name), files)
	})
}

// takesFiles reports a command whose paths can be files.
func (words stepWords) takesFiles() bool {
	return words.rule.program == "gofmt" || words.rule.program == "python3"
}

// joinBelow puts name, a path seen from dir, behind dir. It cleans nothing.
func joinBelow(dir, name string) string {
	switch {
	case dir == "" || dir == ".":
		return name
	case name == ".":
		return dir
	}
	return dir + "/" + name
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
	if flagged, err := indexFlags(ctx); flagged || err != nil {
		return "unknown"
	}
	return omittedCount(ctx, "--modified")
}

// indexFlags reports a path that an index flag hides from a comparison of the files.
func indexFlags(ctx context.Context) (bool, error) {
	index, err := util.RunGitProbe(ctx, "", util.MaxCommandOutputBytes, "ls-files", "-v", "-z", "--", ":/")
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(bytes.Split(index.Stdout, []byte{0}), func(entry []byte) bool {
		return len(entry) > 0 && util.GitHiddenIndexReason(entry[0]) != ""
	}), nil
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

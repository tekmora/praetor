// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// Git config write guard (order fleet-recurrence-prevention-20261031). `git config a.b c.d`
// stores c.d as the value of a.b, although it looks like a read of two keys. One such call,
// `git config commit.gpgsign gpg.format`, made every commit of a repository and of its linked
// worktrees fail. The command policy refuses a git config write whose value is the name of a
// Git setting (git_setting_names.go). The command is read as the admission check reads it
// (hiss.ShellArguments and the same wrappers), so a commit message or a here-document that
// quotes such a call is none. git_config_folders.go follows the folder a -f file is named
// from, and git_config_lines.go reads what the shell reader cannot.

// configOption is what an option of git config means for the reading of a call.
type configOption uint8

const (
	configFlag   configOption = iota // takes no word and leaves the call as it is
	configValue                      // takes a value, which is no key and no value of a setting
	configMode                       // the call stores no value
	configFile                       // takes the configuration file the call works on
	configBlob                       // takes a blob to read, so the call stores no value
	configNoFile                     // takes the file back
	configNoBlob                     // takes the blob back
)

var (
	// gitConfigCommands are the verbs of git config that store no value; set is the one that does.
	gitConfigCommands = []string{"get", "list", "unset", "rename-section", "remove-section", "edit"}
	// gitConfigLongOptions are the long options of git config and of its verbs (builtin/config.c, git 2.98.0), with the negations that change
	// what a call writes. --no-fixed-value is listed because it shares its start with --no-file.
	gitConfigLongOptions = map[string]configOption{
		"--add": configFlag, "--all": configFlag, "--append": configFlag, "--bool": configFlag, "--bool-or-int": configFlag,
		"--bool-or-str": configFlag, "--expiry-date": configFlag, "--fixed-value": configFlag, "--global": configFlag,
		"--includes": configFlag, "--int": configFlag, "--local": configFlag, "--name-only": configFlag, "--null": configFlag,
		"--path": configFlag, "--regexp": configFlag, "--replace-all": configFlag, "--show-names": configFlag,
		"--show-origin": configFlag, "--show-scope": configFlag, "--system": configFlag, "--worktree": configFlag,
		"--comment": configValue, "--default": configValue, "--type": configValue, "--url": configValue, "--value": configValue,
		"--blob": configBlob, "--edit": configMode, "--get": configMode, "--get-all": configMode, "--get-color": configMode,
		"--get-colorbool": configMode, "--get-regexp": configMode, "--get-urlmatch": configMode, "--list": configMode,
		"--remove-section": configMode, "--rename-section": configMode, "--unset": configMode, "--unset-all": configMode,
		"--file": configFile, "--no-file": configNoFile, "--no-blob": configNoBlob, "--no-fixed-value": configFlag,
	}
)

// configGuard reads one command line before anything is judged: the folder each cd, pushd and popd of it names, "" for one that cannot be
// told, and its git commands. The shell reader lists the commands of a substitution in front of the line it stands in, so the order of the
// list is not the order in which they run, and each git command is judged from every folder all the changes can lead to.
type configGuard struct {
	changes []string
	calls   []gitCall
}

// gitCall is one git command: the words of its simple command, and the index of the word git.
type gitCall struct {
	words []hiss.ShellArgument
	at    int
}

// judgeGitConfig refuses command, run in workDir, when one of its simple commands writes a Git setting whose value is the name of a Git
// setting. Where the shell reader gives up on the command, each of its lines is read by itself.
func (p *Policy) judgeGitConfig(ctx context.Context, command, workDir string) Verdict {
	var guard configGuard
	var reason string
	if segments, ok := commandParts(command); ok {
		reason = guard.collect(segments)
	} else {
		reason = guard.lines(command)
	}
	if reason == "" && len(guard.calls) > 0 {
		reason = p.judgeConfigCalls(ctx, guard.calls, startFolders(workDir).after(guard.changes))
	}
	if reason != "" {
		return Verdict{Outcome: Deny, Reason: boundReason(refusal("HISS", reason))}
	}
	return Verdict{Outcome: Allow}
}

// judgeConfigCalls returns the refusal of the first of these git commands that makes a refused config write from one of folders, or "".
func (p *Policy) judgeConfigCalls(ctx context.Context, calls []gitCall, folders commandFolders) string {
	for i := 0; i < len(calls); i++ {
		call := calls[i]
		key, value, writes := gitConfigWrite(call.words[call.at+1:], folders.wrapped(call.words[:call.at]))
		if !writes {
			continue
		}
		if reason := p.settingValueRefusal(ctx, key, value); reason != "" {
			return reason
		}
	}
	return ""
}

// commandParts reads command into its simple commands as the admission check does; false when the reader cannot follow it.
func commandParts(command string) ([][]hiss.ShellArgument, bool) {
	segments, ok := hiss.ShellArguments(command, admissionMaxLines, admissionMaxSegments)
	if !ok {
		return nil, false
	}
	return splitAtBraces(segments)
}

// collect keeps the changes of folder and the git commands of these simple commands. It returns the refusal of more commands than the check
// reads, because the rest would pass unread; only a line that is read by itself can hold so many.
func (g *configGuard) collect(segments [][]hiss.ShellArgument) string {
	if len(segments) > admissionMaxSegments {
		return fmt.Sprintf("git config write check: over %d commands in one line; split line", admissionMaxSegments)
	}
	for i := 0; i < len(segments) && i < admissionMaxSegments; i++ {
		g.command(readAdmissionSegment(segments[i]))
	}
	return ""
}

// command follows one simple command through its wrappers and keeps each change of folder and each git command.
func (g *configGuard) command(segment admissionSegment) {
	first := admissionPath{at: skipPrelude(segment.source)}
	walkCommandPaths(segment, first, func(path admissionPath, name string) ([]admissionPath, string, string) {
		switch name {
		case "git":
			g.calls = append(g.calls, gitCall{words: segment.source, at: path.at})
		case "cd", "pushd":
			g.changes = append(g.changes, slashed(changeTarget(segment.source[path.at+1:])))
		case "popd":
			g.changes = append(g.changes, "")
		default:
			return wrappedPaths(segment, path, name), "", ""
		}
		return nil, "", ""
	})
}

// configCall is what git config reads from its arguments: the operands, the file of the last -f or --file, and whether it reads a blob.
type configCall struct {
	operands []string
	file     string
	hasFile  bool
	blob     bool
}

// gitConfigWrite reads the arguments of a git command run from one of folders, and returns key and value when it is a config call that
// stores one in a file Git may read by itself.
func gitConfigWrite(args []hiss.ShellArgument, folders commandFolders) (key, value string, writes bool) {
	operands, folders, ok := gitConfigArguments(args, folders)
	if !ok {
		return "", "", false
	}
	call, ok := readConfigCall(operands)
	if !ok || len(call.operands) < 2 || call.hasFile && !folders.mayBeOwnConfig(call.file) {
		return "", "", false
	}
	return call.operands[0], call.operands[1], true
}

// gitConfigArguments skips the global options of git, and words the shell may drop, and returns the arguments behind config and the folders
// behind every -C; false for another subcommand.
func gitConfigArguments(args []hiss.ShellArgument, folders commandFolders) ([]hiss.ShellArgument, commandFolders, bool) {
	words := make([]string, len(args))
	for i := range args {
		words[i] = slashed(args[i].Text)
	}
	rest, moved := words, slices.Clone(folders)
	for range min(len(words), admissionMaxWords) {
		after := rest
		for i := range moved {
			after, moved[i] = gitSubcommand(rest, moved[i])
		}
		if len(after) == 0 {
			break
		}
		if at := len(words) - len(after); !args[at].Vanishes {
			return args[at+1:], moved, after[0] == "config"
		}
		rest = after[1:]
	}
	return nil, nil, false
}

// readConfigCall reads the arguments behind config the way Git does (builtin/config.c, git 2.98.0): options stand in front of the first
// operand only, and every word behind it is an operand, also one that looks like an option. The verb set reads its own options up to the
// key. False for a call that stores no value. A word the shell may drop counts as none: `git config $SCOPE core.editor` reads.
func readConfigCall(args []hiss.ShellArgument) (configCall, bool) {
	var call configCall
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		word := args[i].Text
		switch {
		case args[i].Vanishes:
		case len(call.operands) > 0:
			call.operands = append(call.operands, word)
		case len(word) > 1 && word[0] == '-':
			used, writes := call.option(args, i)
			if !writes {
				return call, false
			}
			i += used
		case slices.Contains(gitConfigCommands, word):
			return call, false
		case word != "set": // set is the verb; its options and the key follow
			call.operands = append(call.operands, word)
		}
	}
	return call, !call.blob
}

// option reads the option at args[i] into the call: how many words behind it are its value, and false when the call stores no value. A
// negated --file or --blob takes back what an earlier one named, as Git's option parser does.
func (c *configCall) option(args []hiss.ShellArgument, i int) (used int, writes bool) {
	kind, value, attached := gitConfigOption(args[i].Text)
	switch kind {
	case configMode:
		return 0, false
	case configFlag:
		return 0, true
	case configNoFile:
		c.file, c.hasFile = "", false
		return 0, true
	case configNoBlob:
		c.blob = false
		return 0, true
	}
	if !attached {
		used = 1
		if i+1 < len(args) {
			value = args[i+1].Text
		}
	}
	switch kind {
	case configFile:
		c.file, c.hasFile = value, true
	case configBlob:
		c.blob = true
	}
	return used, true
}

// gitConfigOption reads one option word the way Git's option parser does (gitcli(7)): a long option may be abbreviated, short ones may be
// bundled, and a value may be attached to either. The short -e opens an editor and -l lists, so neither stores a value; behind -f or -t
// the same letters are part of its value.
func gitConfigOption(word string) (kind configOption, value string, attached bool) {
	if strings.HasPrefix(word, "--") {
		name, value, attached := strings.Cut(word, "=")
		return gitConfigLongOption(name), value, attached
	}
	for i := 1; i < len(word); i++ {
		switch word[i] {
		case 'e', 'l':
			return configMode, "", false
		case 't':
			return configValue, word[i+1:], i+1 < len(word)
		case 'f':
			return configFile, word[i+1:], i+1 < len(word)
		}
	}
	return configFlag, "", false
}

// gitConfigLongOption returns what the option called name does: that option, or what every option it abbreviates does. A name that stands
// for options of two kinds is one Git refuses as ambiguous.
func gitConfigLongOption(name string) configOption {
	if kind, listed := gitConfigLongOptions[name]; listed {
		return kind
	}
	kind, found := configFlag, false
	for option, candidate := range gitConfigLongOptions {
		if !strings.HasPrefix(option, name) {
			continue
		}
		if found && candidate != kind {
			return configFlag
		}
		kind, found = candidate, true
	}
	return kind
}

// settingValueRefusal refuses to store value under key when value is the name of a Git setting, and also when the names cannot be read.
// Git is asked only for a value that has the form of a setting name.
func (p *Policy) settingValueRefusal(ctx context.Context, key, value string) string {
	if !settingShaped(value) {
		return ""
	}
	cache := p.settings
	if cache == nil {
		cache = installedSettings
	}
	names, err := cache.get(ctx)
	if err != nil {
		return fmt.Sprintf("git config write check: cannot read setting names of Git: %v", err)
	}
	if !names.has(value) {
		return ""
	}
	key = strings.ReplaceAll(key, hiss.ShellExpansion, "(variable)")
	value = strings.ReplaceAll(value, hiss.ShellExpansion, "(variable)")
	return fmt.Sprintf("git config write refused: value %[2]s reads as setting name, stored under key %[1]s by this call; "+
		"to read both, one key per call: git config --get %[1]s, then git config --get %[2]s; "+
		"file, program or host of this name: give full path, URL or host:port (docs/guides/agent-hooks.md)", key, value)
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/hiss"
)

// The folders a git config -f file may be named from, for the git config write guard
// (git_config.go). The guard does not run the shell: it keeps every folder a command may
// stand in, and treats one it cannot tell as one that holds a configuration.

// maxCommandFolders bounds the folders followed; past it the folder cannot be told.
const maxCommandFolders = 32

// maxFolderBytes bounds the length of a followed folder, the PATH_MAX of Linux; a longer one cannot be told. Each change of folder costs
// the length of the folders it is applied to.
const maxFolderBytes = 4096

// gitConfigFileEnds end the names of the files Git reads as configuration by itself: a repository's, a linked worktree's, the user's and
// the system's.
var gitConfigFileEnds = []string{".git/config", "config.worktree", ".gitconfig", ".config/git/config", "etc/gitconfig"}

// commandFolders are the folders a command may stand in, and "" for one that cannot be told.
type commandFolders []string

// folderOption is an option with which a wrapper runs its command in another folder.
type folderOption struct {
	wrapper string
	keeps   bool // the folder from before is judged too, on the safe side
}

// folderOptions are those options of the wrappers. A unit property of systemd-run reads as the option of its name.
var folderOptions = map[string]folderOption{
	"-C":                  {wrapper: "env"},
	"--chdir":             {wrapper: "env"},
	"--working-directory": {wrapper: "systemd-run", keeps: true},
	"WorkingDirectory":    {wrapper: "systemd-run", keeps: true},
}

// slashed reads a backslash in a path as the separator it is on Windows. The reader has already taken the shell's escapes out of the word, and
// shaRepositoryDirectory would read one a second time.
func slashed(path string) string { return strings.ReplaceAll(path, `\`, "/") }

// startFolders returns the folder a command starts in: workDir, or the folder of this process without one.
func startFolders(workDir string) commandFolders {
	if workDir == "" {
		if current, err := os.Getwd(); err == nil {
			workDir = current
		}
	}
	return commandFolders{bounded(workDir)}
}

// bounded returns folder, or "" for one over maxFolderBytes.
func bounded(folder string) string {
	if len(folder) > maxFolderBytes {
		return ""
	}
	return folder
}

// after returns f and every folder the changes of folder to these targets can lead to from one of f, in whichever order they run. The folders
// from before stay, because a subshell ends a change and a change can fail. Each round moves the folders found last by every target, and
// there is at most one round for each change. With the folder that cannot be told among them every relative file is judged already.
func (f commandFolders) after(targets []string) commandFolders {
	if slices.Contains(f, "") {
		return f
	}
	distinct := slices.Compact(slices.Sorted(slices.Values(targets)))
	reached, from := f, []string(f)
	var told bool
	for round := 0; round < min(len(targets), maxCommandFolders) && len(from) > 0; round++ {
		if reached, from, told = reached.round(from, distinct); !told {
			return reached.unknown()
		}
	}
	return reached
}

// round adds the folder each target names from each folder of from, and returns the added ones too; false when one cannot be told or is one
// more than maxCommandFolders.
func (f commandFolders) round(from, targets []string) (commandFolders, []string, bool) {
	reached := slices.Clone(f)
	var added []string
	for _, folder := range from {
		for _, target := range targets {
			next := shaRepositoryDirectory(target, folder)
			if slices.Contains(reached, next) {
				continue
			}
			if untold(next) || len(next) > maxFolderBytes || len(reached) >= maxCommandFolders {
				return reached, nil, false
			}
			reached, added = append(reached, next), append(added, next)
		}
	}
	return reached, added, true
}

// untold reports whether a path cannot be told: it is empty, or the shell has yet to fill a part of it.
func untold(path string) bool {
	return path == "" || strings.Contains(path, hiss.ShellExpansion) || hasUnresolvedTargetSyntax(path)
}

// unknown adds the folder that cannot be told, once: each folder more is another look at every later command.
func (f commandFolders) unknown() commandFolders {
	if slices.Contains(f, "") {
		return f
	}
	return append(f, "")
}

// changeTarget returns the folder the arguments of cd or pushd name: the home folder without one, and "" for the previous folder and for a
// place in the folder stack.
func changeTarget(args []hiss.ShellArgument) string {
	for _, arg := range args {
		switch word := arg.Text; {
		case word == "-" || strings.HasPrefix(word, "+"):
			return ""
		case !strings.HasPrefix(word, "-"):
			return word
		}
	}
	return "~"
}

// wrapped returns the folders of a command behind these words: an option of folderOptions behind the name of its wrapper moves it.
func (f commandFolders) wrapped(before []hiss.ShellArgument) commandFolders {
	words, names := make([]string, len(before)), make([]string, len(before))
	for i := range before {
		words[i] = before[i].Text
		names[i] = commandName(words[i])
	}
	moved := slices.Clone(f)
	for i := 0; i < len(words) && i < admissionMaxWords; i++ {
		option, value, next := wrapperOptionAt(words, i)
		if spec, listed := folderOptions[option]; listed && slices.Contains(names[:i], spec.wrapper) {
			moved = moved.into(slashed(value), spec.keeps)
		}
		i = next
	}
	return moved
}

// wrapperOptionAt reads the word at i as directoryOption does. A unit property of systemd-run, behind -p or --property or attached to
// either, reads as the option of its name.
func wrapperOptionAt(words []string, i int) (option, value string, next int) {
	option, value, next = directoryOption(words, i)
	if option == "--property" {
		option, value, _ = strings.Cut(value, "=")
	}
	return strings.TrimPrefix(option, "-p"), value, next
}

// into returns the folders a wrapper leads to with target; with keeps the folders from before stay among them.
func (f commandFolders) into(target string, keeps bool) commandFolders {
	if keeps {
		return f.after([]string{target})
	}
	for i := range f {
		f[i] = bounded(shaRepositoryDirectory(target, f[i]))
	}
	return f
}

// mayBeOwnConfig reports whether file, named from one of these folders, may be a configuration Git reads by itself: its place ends as one
// does, or cannot be told.
func (f commandFolders) mayBeOwnConfig(file string) bool {
	return slices.ContainsFunc(f, func(folder string) bool {
		place := filepath.ToSlash(shaRepositoryDirectory(slashed(file), folder))
		return untold(place) || slices.ContainsFunc(gitConfigFileEnds, func(end string) bool { return strings.HasSuffix(place, end) })
	})
}

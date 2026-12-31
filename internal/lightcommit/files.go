// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package lightcommit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// maxHookFile bounds one hook file.
const maxHookFile = 1 << 20

// hookName restricts the names written into the temporary YAML to plain hook identifiers.
var hookName = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// hookFilesReason says why git would run something else than Lefthook: a hook in the configuration, or a file in the hook folder that is not
// the one this Lefthook writes.
func hookFilesReason(ctx context.Context, dir string, config lefthookConfig) string {
	if _, err := util.RunGitBytes(ctx, dir, maxOutput, "config", "--name-only", "--get-regexp", `^hook\.`); err == nil {
		return "the Git configuration holds a hook"
	} else if !util.GitAnsweredUnset(ctx, err) {
		return "the Git configuration cannot be read: " + util.FailureText(err)
	}
	where, err := util.RunGitBytes(ctx, dir, maxOutput, "rev-parse", "--path-format=absolute", "--git-path", "hooks")
	if err != nil {
		return "the hook folder is not known: " + util.FailureText(err)
	}
	folder := strings.TrimRight(string(where.Stdout), "\r\n")
	entries, err := os.ReadDir(folder)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "the hook folder cannot be read: " + err.Error()
	}
	why, err := compareInstalled(ctx, config, folder, entries)
	if err != nil {
		return "the hook files of this lefthook are not known: " + util.FailureText(err)
	}
	return why
}

// hookFileReason compares each executable with its counterpart in the temporary installation. Git runs no sample, and the samples of a
// checkout stay those of the Git that made it.
func hookFileReason(folder, name, reference string) string {
	if name == omittedHook || strings.HasSuffix(name, ".sample") {
		return ""
	}
	path := filepath.Join(folder, name)
	info, err := os.Stat(path) // Git follows a link here
	if err != nil {
		return "hook " + name + ": " + err.Error()
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		return ""
	}
	data, err := util.ReadFileLimited(path, maxHookFile)
	written, readErr := util.ReadFileLimited(filepath.Join(reference, name), maxHookFile)
	if err != nil || readErr != nil || len(data) == 0 || !bytes.Equal(data, written) {
		return "hook " + name + " is not the file that this lefthook installs"
	}
	return ""
}

// compareInstalled generates reference files in a temporary repository using the same Lefthook binary.
func compareInstalled(ctx context.Context, config lefthookConfig, actual string, entries []os.DirEntry) (why string, resultErr error) {
	text, err := hookConfigText(config, entries)
	if err != nil {
		return "", err
	}
	folder, err := os.MkdirTemp("", "praetor-light-hooks-")
	if err != nil {
		return "", err
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(folder)) }()
	if err := os.WriteFile(filepath.Join(folder, "lefthook.yml"), text, 0o600); err != nil {
		return "", err
	}
	alone, err := withEntries(ctx, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_SYSTEM="+os.DevNull)
	if err != nil {
		return "", err
	}
	for _, command := range [][]string{{"git", "init", "--quiet"}, {"lefthook", "install"}} {
		if _, err := util.RunCommandBytes(alone, folder, command[0], maxOutput, command[1:]...); err != nil {
			return "", fmt.Errorf("%s in an empty repository: %w", strings.Join(command, " "), err)
		}
	}
	reference := filepath.Join(folder, ".git", "hooks")
	for _, entry := range entries {
		if why := hookFileReason(actual, entry.Name(), reference); why != "" {
			return why, nil
		}
	}
	return "", nil
}

// hookConfigText is a configuration with one job for each commit hook and the setting of config that Lefthook writes into the hook files.
func hookConfigText(config lefthookConfig, entries []os.DirEntry) ([]byte, error) {
	var text bytes.Buffer
	const section = "%s:\n  commands:\n    a:\n      run: \"true\"\n"
	fmt.Fprintf(&text, section, "pre-commit")
	if raw, ok := config[assertInstalled]; ok {
		asserted, err := strconv.ParseBool(strings.TrimSpace(string(raw)))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", assertInstalled, err)
		}
		fmt.Fprintf(&text, "%s: %v\n", assertInstalled, asserted)
	}
	for _, entry := range entries {
		hook := entry.Name()
		if hook == "pre-commit" || hook == omittedHook || !hookName.MatchString(hook) {
			continue
		}
		fmt.Fprintf(&text, section, hook)
	}
	return text.Bytes(), nil
}

// linkMode are the kinds of file that can lead to another place: a link, and a junction of Windows.
const linkMode = fs.ModeSymlink | fs.ModeIrregular

// linkReason names the first of the paths below root that is reached through a link, or holds one as a folder. Git tells of a change to the
// link then, and not to the file behind it, which Lefthook can restore as well.
func linkReason(root string, paths ...string) string {
	for _, rel := range paths {
		if behindLink(root, rel) {
			return "a hook file or workflow is behind a link: " + rel
		}
		entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			continue // a file, or nothing
		}
		for _, entry := range entries {
			if entry.Type()&linkMode != 0 {
				return "a hook file or workflow is behind a link: " + rel + "/" + entry.Name()
			}
		}
	}
	return ""
}

// behindLink reports whether a part of rel below root is a link or cannot be read. A part that is not there ends the way.
func behindLink(root, rel string) bool {
	at := root
	for _, part := range strings.Split(rel, "/") {
		at = filepath.Join(at, part)
		info, err := os.Lstat(at)
		if errors.Is(err, fs.ErrNotExist) {
			return false
		}
		if err != nil || info.Mode()&linkMode != 0 {
			return true
		}
	}
	return false
}

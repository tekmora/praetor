// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/hiss"
	"github.com/cordanaLLM/praetor/internal/util"
)

var uploadLaunchers = map[string]wrapperSpec{
	"sudo": {values: []string{"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
		"-C", "--close-from", "-D", "--chdir", "-R", "--chroot", "-T", "--command-timeout", "-r", "--role", "-t", "--type"}},
	"doas":   {values: []string{"-u", "-C"}},
	"run0":   {values: []string{"--user", "--group", "--chdir", "--property", "-p", "--unit", "--description", "--slice", "--setenv", "-E"}},
	"pkexec": {values: []string{"--user"}},
}

// inspectShell routes the invoked command to the appropriate nested shell source reader.
func (s *uploadScan) inspectShell(ctx context.Context, step pushJudgement, words []hiss.ShellCodeWord, input uploadInput) string {
	location := uploadLocation{step.workDir, step.apiHost}
	args := words[1:]
	switch step.name {
	case "eval":
		return s.inspectEval(location, args)
	case ".", "source":
		if len(args) > 0 {
			return s.inspectScript(ctx, location, args[0].Value, true)
		}
	case "env":
		return s.inspectEnvSplit(location, args)
	default:
		if isUploadShell(step.name) {
			return s.inspectShellOperand(ctx, location, args, input)
		}
		return s.inspectExecutable(ctx, location, words)
	}
	return ""
}

// inspectEval schedules the materialized literal arguments that eval joins with spaces.
func (s *uploadScan) inspectEval(location uploadLocation, args []hiss.ShellCodeWord) string {
	return s.inspectLiteralSource(location, args, strings.Join(uploadValues(args), " "), "eval")
}

// inspectLiteralSource refuses visible uploads with unresolved expansion and schedules literal shell text.
func (s *uploadScan) inspectLiteralSource(location uploadLocation, args []hiss.ShellCodeWord, text, kind string) string {
	if slices.ContainsFunc(args, expandsUploadWord) {
		if mentionsUpload(text) || slices.ContainsFunc(strings.Fields(text), isGitUpload) {
			return uploadUnreadable(kind + " input depends on shell expansion")
		}
		return ""
	}
	return s.enqueue(location, text)
}

// expandsUploadWord reports whether the shared shell reader found a runtime expansion.
func expandsUploadWord(word hiss.ShellCodeWord) bool {
	return word.Expansion
}

// isUploadShell recognizes interpreters whose operands use shell command syntax.
func isUploadShell(name string) bool {
	return slices.Contains([]string{"bash", "sh", "dash", "ash", "zsh", "ksh", "mksh", "fish"}, name)
}

// inspectShellOperand schedules inline text, reads stdin, or opens the script actually passed to the shell.
func (s *uploadScan) inspectShellOperand(ctx context.Context, location uploadLocation, args []hiss.ShellCodeWord, input uploadInput) string {
	index, inline := shellOperand(uploadValues(args))
	switch {
	case inline && index < len(args):
		return s.inspectLiteralSource(location, args[index:index+1], args[index].Value, "shell -c")
	case index >= len(args):
		return s.inspectShellInput(location, input)
	default:
		return s.inspectScript(ctx, location, args[index].Value, true)
	}
}

// shellOperand locates the command text or a script operand, using len(args) for stdin.
func shellOperand(args []string) (int, bool) {
	stdin := false
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return shellFileIndex(args, i+1, stdin), false
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			return shellFileIndex(args, i, stdin), false
		case slices.Contains([]string{"--rcfile", "--init-file", "-o", "-O"}, arg):
			i++
		case strings.HasPrefix(arg, "--"):
		case strings.ContainsRune(arg[1:], 'c'):
			return i + 1, true
		default:
			stdin = stdin || strings.ContainsRune(arg[1:], 's')
		}
	}
	return len(args), false
}

// shellFileIndex distinguishes named script operands from stdin, including after --.
func shellFileIndex(args []string, index int, stdin bool) int {
	if stdin || index >= len(args) || args[index] == "-" {
		return len(args)
	}
	return index
}

// inspectExecutable checks a command path or a PATH entry, and refuses visible uploads behind opaque launchers.
func (s *uploadScan) inspectExecutable(ctx context.Context, location uploadLocation, words []hiss.ShellCodeWord) string {
	name := words[0].Value
	if opaqueUploadLauncher(commandName(name), words[1:]) {
		return uploadUnreadable("Git upload behind an unrecognized launcher")
	}
	if strings.ContainsRune(name, filepath.Separator) {
		return s.inspectScript(ctx, location, name, false)
	}
	if words[0].Expansion || shellBuiltin(name) || name == "gh" || hasUnresolvedTargetSyntax(name) {
		return ""
	}
	return s.inspectPathExecutable(ctx, location, name)
}

// inspectPathExecutable scans a bare command if PATH resolves it to a shell script.
func (s *uploadScan) inspectPathExecutable(ctx context.Context, location uploadLocation, name string) string {
	path, err := readPushManifest(ctx, name, resolveUploadExecutable)
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, exec.ErrDot) {
		return ""
	}
	if err != nil {
		return uploadUnreadable(fmt.Sprintf("resolve executable %q: %v", name, err))
	}
	return s.inspectScript(ctx, location, string(path), false)
}

// opaqueUploadLauncher identifies a non-data command with a literal Git upload argument sequence.
func opaqueUploadLauncher(name string, args []hiss.ShellCodeWord) bool {
	return !shellBuiltin(name) && !uploadDataCommand(name) && containsUploadInvocation(uploadValues(args))
}

// shellBuiltin recognizes command names resolved by the shell before searching PATH.
func shellBuiltin(name string) bool {
	switch name {
	case ":", "alias", "bg", "break", "cd", "continue", "declare", "dirs", "disown", "echo", "enable",
		"exit", "export", "false", "fc", "fg", "getopts", "hash", "help", "history", "jobs", "kill",
		"let", "local", "logout", "mapfile", "popd", "printf", "pushd", "pwd", "read", "readarray",
		"readonly", "return", "set", "shift", "shopt", "test", "times", "trap", "true", "type",
		"typeset", "ulimit", "umask", "unalias", "unset", "wait", "[", "[[":
		return true
	default:
		return false
	}
}

// uploadDataCommand recognizes common commands that take program-shaped text as data.
func uploadDataCommand(name string) bool {
	return slices.Contains([]string{"cat", "grep", "head", "tail", "less", "more", "post"}, name)
}

// containsUploadInvocation recognizes separate Git program and subcommand words in an opaque launcher.
func containsUploadInvocation(args []string) bool {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		program := commandName(args[i])
		if program == "git-push" || program == "git-send-pack" {
			return true
		}
		if program == "git" && slices.ContainsFunc(args[i+1:], isGitUpload) {
			return true
		}
	}
	return false
}

// resolveUploadExecutable locates a bare executable like exec.LookPath and resolves the resulting symlink chain.
func resolveUploadExecutable(_ context.Context, name string) ([]byte, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, err
	}
	path, err = filepath.EvalSymlinks(path)
	return []byte(path), err
}

// inspectScript reads only an executed script and queues its bytes unless the committed guard authorizes them.
func (s *uploadScan) inspectScript(ctx context.Context, location uploadLocation, name string, shellOperand bool) string {
	dir, path, err := uploadScriptPath(location.dir, name)
	if err != nil {
		return uploadUnreadable(err.Error())
	}
	if !shellOperand {
		match, readErr := hasUploadShebang(ctx, path)
		if !match || readErr != nil {
			return uploadReadFailure(name, readErr)
		}
	}
	s.files++
	if s.files > maxUploadSources {
		return uploadUnreadable("too many named shell scripts")
	}
	body, err := readPushManifest(ctx, path, contextopt.ReadBinarySnapshot)
	if err != nil {
		return uploadReadFailure(name, err)
	}
	matched, err := matchPushGuard(ctx, dir, path, body)
	if err != nil {
		return uploadUnreadable(err.Error())
	}
	if matched {
		return ""
	}
	return s.enqueue(location, string(body))
}

// uploadReadFailure preserves the behavior of missing operands and refuses inspection errors.
func uploadReadFailure(name string, err error) string {
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return uploadUnreadable(fmt.Sprintf("read shell script %q: %v", name, err))
}

// hasUploadShebang checks the bounded interpreter line of an executable without loading binary programs.
func hasUploadShebang(ctx context.Context, path string) (bool, error) {
	prefix, err := readPushManifest(ctx, path, readUploadShebang)
	if err != nil || !strings.HasPrefix(string(prefix), "#!") {
		return false, err
	}
	line, _, _ := strings.Cut(string(prefix[2:]), "\n")
	words := strings.Fields(line)
	if len(words) == 0 {
		return false, nil
	}
	if commandName(words[0]) == "env" {
		_, command := uploadInvocation(uploadLocation{}, words)
		return len(command) > 0 && isUploadShell(commandName(command[0])) ||
			len(words) > 2 && words[1] == "-S" && isUploadShell(commandName(words[2])), nil
	}
	return isUploadShell(commandName(words[0])), nil
}

// readUploadShebang reads up to the kernel's 256-byte interpreter-line buffer.
func readUploadShebang(_ context.Context, path string) ([]byte, error) {
	return util.ReadFilePrefix(path, 256)
}

// uploadScriptPath returns the absolute directory and script path, rejecting ambiguity and parent directory components.
func uploadScriptPath(dir, name string) (string, string, error) {
	if hasUnresolvedTargetSyntax(name) || slices.Contains(strings.Split(filepath.ToSlash(name), "/"), "..") {
		return "", "", fmt.Errorf("shell script path %q must be literal and contain no parent component", name)
	}
	if dir == "" {
		if filepath.IsAbs(name) {
			return "", filepath.Clean(name), nil
		}
		return "", "", fmt.Errorf("working directory of the shell script is ambiguous")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", "", fmt.Errorf("resolve shell script directory: %w", err)
	}
	return dir, filepath.Clean(joinRepoDir(dir, name)), nil
}

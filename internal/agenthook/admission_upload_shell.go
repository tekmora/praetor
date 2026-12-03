// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package agenthook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// inspectShell queues shell command text and inspects named scripts, returning the first refusal.
func (s *uploadScan) inspectShell(ctx context.Context, dir string, command []string) string {
	index, invoked, reason := s.shellScriptOperand(dir, command)
	if reason != "" {
		return reason
	}
	for i := 0; i < len(command) && i < admissionMaxWords; i++ {
		if reason := s.inspectScript(ctx, dir, command[i], invoked && i == index); reason != "" {
			return reason
		}
	}
	return ""
}

// shellScriptOperand identifies the executable script operand or queues inline shell text and returns any queue refusal.
func (s *uploadScan) shellScriptOperand(dir string, command []string) (int, bool, string) {
	switch commandName(command[0]) {
	case "bash", "sh", "dash", "zsh", "fish":
		index, commandText := shellOperand(command[1:])
		if commandText && index+1 < len(command) {
			return -1, false, s.enqueue(dir, command[1+index])
		}
		return index + 1, true, ""
	default:
		return 0, strings.ContainsRune(command[0], filepath.Separator), ""
	}
}

// shellOperand returns the text following -c or the named script after shell options.
func shellOperand(args []string) (int, bool) {
	for i := 0; i < len(args) && i < admissionMaxWords; i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return i + 1, false
		case arg == "-":
			return len(args), false
		case !strings.HasPrefix(arg, "-"):
			return i, false
		case slices.Contains([]string{"--rcfile", "--init-file", "-o", "-O"}, arg):
			i++
		case strings.HasPrefix(arg, "--"):
		case strings.ContainsRune(arg[1:], 'c'):
			return i + 1, true
		}
	}
	return len(args), false
}

// inspectScript queues a named shell file for inspection, exempting a verified guard only when invoked.
// It returns a refusal if the file or guard cannot be safely inspected.
func (s *uploadScan) inspectScript(ctx context.Context, dir, name string, invoked bool) string {
	switch filepath.Ext(name) {
	case ".sh", ".bash":
	default:
		return ""
	}
	s.files++
	if s.files > maxUploadSources {
		return uploadUnreadable("too many named shell scripts")
	}
	dir, path, err := uploadScriptPath(dir, name)
	if err != nil {
		return uploadUnreadable(err.Error())
	}
	body, err := readPushManifest(ctx, path, contextopt.ReadBinarySnapshot)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		return uploadUnreadable(fmt.Sprintf("read shell script %q: %v", name, err))
	}
	if invoked {
		matched, err := matchPushGuard(ctx, dir, path, body)
		if err != nil {
			return uploadUnreadable(err.Error())
		}
		if matched {
			return ""
		}
	}
	return s.enqueue(dir, string(body))
}

// uploadScriptPath returns the absolute directory and script path, rejecting ambiguity and parent directory components.
func uploadScriptPath(dir, name string) (string, string, error) {
	if dir == "" {
		return "", "", fmt.Errorf("working directory of the shell script is ambiguous")
	}
	if hasUnresolvedTargetSyntax(name) || slices.Contains(strings.Split(filepath.ToSlash(name), "/"), "..") {
		return "", "", fmt.Errorf("shell script path %q must be literal and contain no parent component", name)
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", "", fmt.Errorf("resolve shell script directory: %w", err)
	}
	return dir, filepath.Clean(joinRepoDir(dir, name)), nil
}

// matchPushGuard reports whether the script matches the declared guard path and SHA-256, with an error on verification failure.
func matchPushGuard(ctx context.Context, dir, path string, body []byte) (bool, error) {
	root, err := repositoryRoot(ctx, dir)
	if err != nil || root == "" {
		return false, err
	}
	manifestPath := filepath.Join(root, config.ManifestFileName)
	data, err := readPushManifest(ctx, manifestPath, contextopt.ReadSnapshot)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read push guard declaration %q: %w", manifestPath, err)
	}
	manifest, err := config.DecodeManifest(data)
	if err != nil {
		return false, fmt.Errorf("decode push guard declaration %q: %w", manifestPath, err)
	}
	if manifest.Adoption == nil || manifest.Adoption.PushGuard == nil {
		return false, nil
	}
	guard := manifest.Adoption.PushGuard
	if filepath.Clean(joinRepoDir(root, guard.Path)) != path {
		return false, nil
	}
	digest := sha256.Sum256(body)
	if !strings.EqualFold(guard.SHA256, hex.EncodeToString(digest[:])) {
		return false, fmt.Errorf("declared push guard %q: SHA-256 mismatch", path)
	}
	return true, nil
}

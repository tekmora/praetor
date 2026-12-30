// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"

	"github.com/cordanaLLM/praetor/internal/flavor"
	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/govuln"
	"github.com/cordanaLLM/praetor/internal/util"
)

// gosecScanner is the name of the Go AST scanner, on PATH and as a Go tool.
const gosecScanner = "gosec"

// resolveScanner returns the program that starts the Go scanner binary for repoDir. Where the
// repository names it as a tool of tools/go/go.mod, that is the version pinned there, built by
// the go command: the first one on PATH is another release on a workstation that serves several
// repositories, and its verdict differs from the one CI reaches. Nothing replaces a pinned
// scanner the go command cannot give. Every other repository takes the one on PATH.
func resolveScanner(ctx context.Context, run commandRunner, lookPath func(string) (string, error), repoDir, binary, installHint string) (string, error) {
	toolsDir := filepath.Join(repoDir, filepath.Dir(gomanifest.ToolModuleFile))
	toolCtx, err := hostToolContext(ctx)
	if err != nil {
		return "", fmt.Errorf("prepare the pinned %s: %w", binary, err)
	}
	pinned, err := pinsScanner(toolCtx, run, toolsDir, binary)
	if err != nil {
		return "", fmt.Errorf("%w: whether %s pins %s is unread: %w", ErrMissingScanner, gomanifest.ToolModuleFile, binary, err)
	}
	if !pinned {
		if _, err := lookPath(binary); err != nil {
			installHint = flavor.ScannerInstallGuide(repoDir, binary, installHint)
			return "", fmt.Errorf("%w: %s not found on PATH (%s): %w", ErrMissingScanner, binary, installHint, err)
		}
		return binary, nil
	}
	out, err := run(toolCtx, toolsDir, "go", "tool", "-n", binary)
	if err != nil {
		return "", fmt.Errorf("%w: %s pins %s, and the go command cannot build it: %w", ErrMissingScanner, gomanifest.ToolModuleFile, binary, err)
	}
	path := strings.TrimSpace(out)
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("%w: go tool -n %s names no program: %q", ErrMissingScanner, binary, path)
	}
	if _, err := lookPath(path); err != nil {
		return "", fmt.Errorf("%w: the pinned %s is not usable: %w", ErrMissingScanner, binary, err)
	}
	return path, nil
}

// hostToolContext has the go command read and build the tools module for the machine it runs on: the module is no member
// of a workspace the repository may have, and a scan for another platform still needs a scanner that starts here.
func hostToolContext(ctx context.Context) (context.Context, error) {
	for _, entry := range [][2]string{{"GOWORK", "off"}, {"GOOS", runtime.GOOS}, {"GOARCH", runtime.GOARCH}} {
		var err error
		if ctx, err = util.WithCommandEnvironmentEntry(ctx, entry[0], entry[1]); err != nil {
			return nil, err
		}
	}
	return ctx, nil
}

// pinsScanner reports whether the module in toolsDir requires the module of the scanner, which selects a version, and
// names its package as a tool. The go command reads the file, so every spelling it takes counts, and a file it cannot
// read is an error: a scanner of another release would judge otherwise. A repository without the file pins nothing.
func pinsScanner(ctx context.Context, run commandRunner, toolsDir, binary string) (bool, error) {
	_, err := os.Lstat(filepath.Join(toolsDir, "go.mod"))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Without its name the go command would read the go.mod of a folder above where this one is a broken link.
	out, err := run(ctx, toolsDir, "go", "mod", "edit", "-json", "go.mod")
	if err != nil {
		return false, err
	}
	type named struct{ Path string }
	var manifest struct{ Require, Tool []named }
	if err := json.Unmarshal([]byte(out), &manifest); err != nil {
		return false, fmt.Errorf("go mod edit -json: %w", err)
	}
	module, pkg := flavor.ScannerTool(binary)
	return slices.Contains(manifest.Require, named{module}) && slices.Contains(manifest.Tool, named{pkg}), nil
}

// scanner returns the program resolveGoScanners found for binary, or the name itself before that.
func (cfg *stageConfig) scanner(binary string) string {
	if path := cfg.scanners[binary]; path != "" {
		return path
	}
	return binary
}

// programPath returns the file that starts for program, which is a name where the one on PATH runs.
func (cfg *stageConfig) programPath(program string) string {
	if path, err := cfg.lookPath(program); err == nil {
		return path
	}
	return program
}

// resolveGoScanners finds both Go scanners before the first one starts, so a missing one fails
// the stage in a second.
func (cfg *stageConfig) resolveGoScanners(ctx context.Context) error {
	vuln, err := requireScanner(ctx, cfg, govuln.DefaultScanner, flavor.GovulnInstallGuide)
	if err != nil {
		return err
	}
	gosec, err := requireScanner(ctx, cfg, gosecScanner, flavor.GosecInstallGuide)
	if err != nil {
		return err
	}
	cfg.scanners = map[string]string{govuln.DefaultScanner: vuln, gosecScanner: gosec}
	_, err = fmt.Fprintf(cfg.admissionLogWriter(), "Security stage runs %s and %s\n", cfg.programPath(vuln), cfg.programPath(gosec))
	return err
}

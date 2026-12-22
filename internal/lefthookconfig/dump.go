// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package lefthookconfig

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Binary resolves the same executable for preview, installation and inspection.
// An explicit override must work. Never substitute another version for it.
func Binary(ctx context.Context, root string) (string, error) {
	if name := os.Getenv("LEFTHOOK_BIN"); name != "" {
		return exec.LookPath(name)
	}
	if path, err := exec.LookPath("lefthook"); err == nil {
		return path, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	path, err := util.RunCommand(ctx, root, "mise", "which", "lefthook")
	if err != nil {
		return "", fmt.Errorf("lefthook missing from PATH, mise which lefthook: %w", err)
	}
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\r\n") {
		return "", errors.New("mise which lefthook returned an invalid executable path")
	}
	return exec.LookPath(path)
}

// DumpHook asks Lefthook to merge an isolated export. Pass nil for the initial
// dump and the proposed root for the second, keeping every other blob fixed.
func (in *Inspection) DumpHook(ctx context.Context, bin string, edited []byte, hook string) (jobs []Job, found bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dir, err := os.MkdirTemp("", "praetor-lefthook-")
	if err != nil {
		return nil, false, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	if err := in.export(ctx, dir, edited); err != nil {
		return nil, false, fmt.Errorf("export Lefthook index: %w", err)
	}
	ctx, err = util.WithCommandEnvironmentEntry(ctx, "LEFTHOOK_CONFIG", "lefthook.yml")
	if err != nil {
		return nil, false, err
	}
	result, err := util.RunCommandBytes(ctx, dir, bin, contextopt.MaxSourceBytes, "dump", "--format=json")
	if err != nil {
		return nil, false, fmt.Errorf("lefthook dump --format=json: %w", util.CommandDiagnostic(err, result.Stderr))
	}
	return dumpJobs(result.Stdout, hook)
}

// export materializes only the inspected configuration tree. Lefthook requires
// Git discovery even for dump, so give it a separate repository with no hooks.
func (in *Inspection) export(ctx context.Context, dir string, edited []byte) error {
	if _, ok := in.files["lefthook.yml"]; !ok {
		return errors.New("missing indexed lefthook.yml")
	}
	if _, err := util.RunGit(ctx, dir, "init", "--quiet", "--template="); err != nil {
		return err
	}
	for path, data := range in.files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == "lefthook.yml" && edited != nil {
			data = edited
		}
		rel := filepath.FromSlash(path)
		if parent := filepath.Dir(rel); parent != "." {
			if err := util.MkdirConfined(dir, parent, util.SecureDirPerm); err != nil {
				return err
			}
		}
		if err := util.WriteFileConfinedExclusive(dir, rel, data, util.SecureFilePerm); err != nil {
			return err
		}
	}
	return nil
}

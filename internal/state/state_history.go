// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package state

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/contextopt"
)

const maxHistoryDirectoryEntries = 10_000

// ListStateHistory returns published archive paths relative to the working directory.
// Both layouts are inspected independently, so each copy remains discoverable even
// when two files have the same timestamp.
func ListStateHistory(ctx context.Context, rootPath string) ([]string, error) {
	if ctx == nil {
		return nil, errors.New("state history requires a context")
	}
	ctx, cancel := context.WithTimeout(ctx, contextopt.MaxDuration)
	defer cancel()
	rootPath = ledgerRoot(ctx, rootPath)
	legacy, err := stateHistoryPaths(ctx, rootPath, "")
	if err != nil {
		return nil, err
	}
	current, err := stateHistoryPaths(ctx, rootPath, stateHistoryDir)
	if errors.Is(err, os.ErrNotExist) {
		return legacy, nil
	}
	if err != nil {
		return nil, err
	}
	return append(legacy, current...), nil
}

// stateHistoryPaths filters one bounded directory listing for regular files with canonical archive names.
func stateHistoryPaths(ctx context.Context, rootPath, subdir string) ([]string, error) {
	dir := filepath.Join(WorkingDirName, subdir)
	entries, err := contextopt.ReadDirectoryIn(ctx, rootPath, dir, maxHistoryDirectoryEntries)
	if err != nil {
		return nil, fmt.Errorf("list STATE.md history in %s: %w", dir, err)
	}
	if len(entries) > maxHistoryDirectoryEntries {
		return nil, fmt.Errorf("list STATE.md history in %s: directory exceeds %d entries", dir, maxHistoryDirectoryEntries)
	}
	var archives []string
	for i := 0; i < len(entries) && i < maxHistoryDirectoryEntries; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry := entries[i]
		if entry.Type().IsRegular() && isStateHistoryName(entry.Name()) {
			archives = append(archives, path.Join(subdir, entry.Name()))
		}
	}
	return archives, ctx.Err()
}

// isStateHistoryName accepts only filenames that round-trip through the UTC rotation timestamp format.
func isStateHistoryName(name string) bool {
	stamp, prefixed := strings.CutPrefix(name, stateHistoryPrefix)
	stamp, suffixed := strings.CutSuffix(stamp, ".md")
	if !prefixed || !suffixed {
		return false
	}
	parsed, err := time.Parse(stateHistoryStamp, stamp)
	return err == nil && parsed.Format(stateHistoryStamp) == stamp
}

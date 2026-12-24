// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build windows

package decisions

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// corpusLockName is the file below the output directory that an export holds open while it runs.
const corpusLockName = ".decisions.lock"

// lockCorpus takes the export lock of the output directory dir: it opens the lock file and shares it with nobody. Windows closes the
// handles of a process that ends in any way, so the file that a killed export leaves stops nobody. contextopt.LockDirectory is not used
// here: its claim file stays after such an end and refuses every later writer.
func lockCorpus(ctx context.Context, dir string, _ *os.Root) (func() error, error) {
	path, err := syscall.UTF16PtrFromString(extendedPath(filepath.Join(dir, corpusLockName)))
	if err != nil {
		return nil, fmt.Errorf("name the export lock in %s: %w", dir, err)
	}
	ctx, cancel := context.WithTimeout(ctx, contextopt.DirectoryLockBudget)
	defer cancel()
	for range int(contextopt.DirectoryLockBudget/readerPause) + 1 {
		handle, err := syscall.CreateFile(path, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
		if err == nil {
			return func() error { return syscall.CloseHandle(handle) }, nil
		}
		if !util.WindowsFileInUse(err, runtime.GOOS) {
			return nil, fmt.Errorf("open the export lock in %s: %w", dir, err)
		}
		if waitErr := admission.SleepContext(ctx, readerPause); waitErr != nil {
			return nil, fmt.Errorf("another export holds %s in %s: %w", corpusLockName, dir, errors.Join(err, waitErr))
		}
	}
	return nil, fmt.Errorf("another export holds %s in %s past %s", corpusLockName, dir, contextopt.DirectoryLockBudget)
}

// extendedPath lets CreateFile take a path longer than MAX_PATH, which the os package does on its own.
func extendedPath(path string) string {
	switch {
	case len(path) < 248 || strings.HasPrefix(path, `\\?\`):
		return path
	case strings.HasPrefix(path, `\\`):
		return `\\?\UNC\` + path[2:]
	}
	return `\\?\` + path
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package testsupport

import (
	"context"
	"fmt"
	"os"
	"sync"
	"testing"
)

var (
	pinnedGosecBuiltMu sync.Mutex
	pinnedGosecBuilt   string
)

var cachedPinnedGosecDir = sync.OnceValues(func() (string, error) {
	binDir, err := os.MkdirTemp("", "praetor-pinned-gosec-*")
	if err != nil {
		return "", fmt.Errorf("create gosec directory: %w", err)
	}
	pinnedGosecBuiltMu.Lock()
	pinnedGosecBuilt = binDir
	pinnedGosecBuiltMu.Unlock()

	if _, err := buildPinnedTool(context.Background(), binDir, "gosec", "github.com/securego/gosec/v2/cmd/gosec"); err != nil {
		return "", err
	}
	return binDir, nil
})

// PinnedGosecDir returns the directory containing the built pinned gosec binary,
// building it once if not already cached.
func PinnedGosecDir(t testing.TB) string {
	t.Helper()
	dir, err := cachedPinnedGosecDir()
	if err != nil {
		t.Fatalf("pinned gosec unavailable: %v", err)
	}
	return dir
}

// CleanupPinnedGosec removes the temporary directory containing the built pinned gosec, if any.
func CleanupPinnedGosec() error {
	pinnedGosecBuiltMu.Lock()
	dir := pinnedGosecBuilt
	pinnedGosecBuilt = ""
	pinnedGosecBuiltMu.Unlock()
	if dir != "" {
		return os.RemoveAll(dir)
	}
	return nil
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"syscall"
	"testing"
)

// TestRemoteProbe_FreeSpaceInBytes holds the free space the probe reads against statfs of the same folder: the figure is
// in bytes, what a user may still write. Other processes write meanwhile, so the two may differ by a GiB.
func TestRemoteProbe_FreeSpaceInBytes(t *testing.T) {
	_, root := plantWorkFolder(t)
	got := probedWorkspace(t, root)
	var disk syscall.Statfs_t
	if err := syscall.Statfs(root, &disk); err != nil {
		t.Fatal(err)
	}
	want := disk.Bavail * uint64(disk.Frsize) // #nosec G115 -- a fragment size is positive
	if got.freeErr != nil || got.free+gib < want || got.free > want+gib {
		t.Errorf("free %d, statfs says %d (%v)", got.free, want, got.freeErr)
	}
}

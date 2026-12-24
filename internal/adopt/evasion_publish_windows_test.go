// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

//go:build windows

package adopt

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cordanaLLM/praetor/internal/util"
)

// everyone is the well-known SID of the Everyone group, in the form icacls takes.
const everyone = "*S-1-1-0"

// icacls changes an access list with the system's tool; a change it refuses fails the test.
func icacls(ctx context.Context, t *testing.T, args ...string) {
	t.Helper()
	if out, err := util.RunCommand(ctx, "", "icacls", args...); err != nil {
		t.Fatalf("icacls %v: %v\n%s", args, err, out)
	}
}

// requireOwnerOnlyAccess fails unless the access list of path is owner-only exactly when want says so.
func requireOwnerOnlyAccess(t *testing.T, path string, want bool) {
	t.Helper()
	private, other, err := util.OwnerOnlyAccess(path)
	if err != nil {
		t.Fatal(err)
	}
	if private != want {
		t.Fatalf("%s: owner-only %v (other trustee %q), want %v", filepath.Base(path), private, other, want)
	}
}

// An interceptor whose owner closed it to everyone else stays closed: the refresh does not hand it the list of its folder, which
// lets Everyone write what is created there.
func TestRefreshInterceptor_Positive_WindowsAccessListKept(t *testing.T) {
	repo, full := plantInterceptor(t)
	icacls(t.Context(), t, filepath.Dir(full), "/grant", everyone+":(OI)(CI)F")
	if err := util.WriteFileSecure(full, []byte(earlierInterceptor(t)), util.SecureFilePerm); err != nil {
		t.Fatal(err)
	}
	requireOwnerOnlyAccess(t, full, true)
	// The control: a file created in that folder is open to Everyone.
	probe := filepath.Join(filepath.Dir(full), "probe")
	mustWrite(t, probe, "x")
	requireOwnerOnlyAccess(t, probe, false)

	if _, err := refreshStep(repo); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if mustRead(t, full) != buildBlockEvasionPY() {
		t.Error("interceptor does not hold the current rendering")
	}
	requireOwnerOnlyAccess(t, full, true)
}

// A folder that takes no new file holds no lock file either: the interceptor is refreshed all the same, without one.
func TestRefreshInterceptor_Boundary_WindowsDirectoryTakesNoNewFile(t *testing.T) {
	repo, full := plantInterceptor(t)
	hooks := filepath.Dir(full)
	icacls(t.Context(), t, hooks, "/deny", everyone+":(WD)")
	// The test's context has ended when the cleanup runs, so the entry is removed without its cancellation.
	ctx := context.WithoutCancel(t.Context())
	t.Cleanup(func() { icacls(ctx, t, hooks, "/remove:d", everyone) })
	if err := os.WriteFile(filepath.Join(hooks, "probe"), nil, 0o600); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("the folder still takes a new file, so this test proves nothing: %v", err)
	}

	s, err := refreshStep(repo)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if mustRead(t, full) != buildBlockEvasionPY() {
		t.Error("interceptor does not hold the current rendering")
	}
	if got := strings.Join(s.report.Warnings, "\n"); !strings.Contains(got, "rewritten in place") {
		t.Errorf("the report does not name the write in place: %q", got)
	}
}

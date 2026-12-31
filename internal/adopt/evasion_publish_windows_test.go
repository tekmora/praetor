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
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/cordanaLLM/praetor/internal/util"
)

// everyone is the well-known SID of the Everyone group, in the form icacls takes.
const everyone = "*S-1-1-0"

// disableMaxPrivilege makes CreateRestrictedToken drop every privilege but the right to pass through folders.
const disableMaxPrivilege = 0x1

var (
	advapi32                    = syscall.NewLazyDLL("advapi32.dll")
	procCreateRestrictedToken   = advapi32.NewProc("CreateRestrictedToken")
	procImpersonateLoggedOnUser = advapi32.NewProc("ImpersonateLoggedOnUser")
	procRevertToSelf            = advapi32.NewProc("RevertToSelf")
)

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

// restrictedToken is a restricted token of the account the test runs as. The account itself, SYSTEM and the administrators, the
// three trustees an owner-only list names, count for denials alone. Its other groups stay, such as Users, Authenticated Users, the
// logon session and Everyone, and Windows grants the token what it grants those.
func restrictedToken(t *testing.T) syscall.Token {
	t.Helper()
	process, err := syscall.GetCurrentProcess()
	if err != nil {
		t.Fatal(err)
	}
	var own, restricted syscall.Token
	if err := syscall.OpenProcessToken(process, syscall.TOKEN_DUPLICATE|syscall.TOKEN_IMPERSONATE|syscall.TOKEN_QUERY, &own); err != nil {
		t.Fatal(err)
	}
	defer own.Close() //nolint:errcheck // read-only token handle
	user, err := own.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	denyOnly := []syscall.SIDAndAttributes{{Sid: user.User.Sid}}
	for _, text := range []string{"S-1-5-18", "S-1-5-32-544"} {
		sid, err := syscall.StringToSid(text)
		if err != nil {
			t.Fatal(err)
		}
		denyOnly = append(denyOnly, syscall.SIDAndAttributes{Sid: sid})
	}
	// SAFETY: denyOnly and restricted are locals converted inside the call expression, so they stay valid for the whole system call
	// (unsafe.Pointer rule 4).
	if ok, _, callErr := procCreateRestrictedToken.Call(uintptr(own), disableMaxPrivilege, uintptr(len(denyOnly)),
		uintptr(unsafe.Pointer(&denyOnly[0])), 0, 0, 0, 0, uintptr(unsafe.Pointer(&restricted))); ok == 0 {
		t.Fatalf("CreateRestrictedToken: %v", callErr)
	}
	return restricted
}

// writableByRestrictedToken reports whether path opens for writing under restrictedToken. Windows itself decides. Any refusal but
// a denied access fails the test.
func writableByRestrictedToken(t *testing.T, path string) bool {
	t.Helper()
	token := restrictedToken(t)
	defer token.Close() //nolint:errcheck // the token is only impersonated
	// The other identity belongs to the thread. When it cannot be given back, the thread stays locked and ends with the test.
	runtime.LockOSThread()
	if ok, _, callErr := procImpersonateLoggedOnUser.Call(uintptr(token)); ok == 0 {
		t.Fatalf("ImpersonateLoggedOnUser: %v", callErr)
	}
	file, openErr := os.OpenFile(path, os.O_WRONLY, 0)
	if ok, _, callErr := procRevertToSelf.Call(); ok == 0 {
		t.Fatalf("RevertToSelf: %v", callErr)
	}
	runtime.UnlockOSThread()
	if openErr == nil {
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		return true
	}
	if !errors.Is(openErr, fs.ErrPermission) {
		t.Fatalf("open %s under the restricted token: %v", filepath.Base(path), openErr)
	}
	return false
}

// An interceptor whose owner closed it to everyone else stays closed: the refresh does not hand it the list of its folder, which
// lets Everyone write what is created there. A restricted token of the same account tries to open the existing file for writing,
// and the list is read. Rights on the folder that let it delete the file and create another one are outside what this test claims.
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
	if !writableByRestrictedToken(t, probe) || writableByRestrictedToken(t, full) {
		t.Fatal("before the refresh the restricted token has to write the control and not the interceptor, so this test proves nothing")
	}

	if _, err := refreshStep(repo); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if mustRead(t, full) != buildBlockEvasionPY() {
		t.Error("interceptor does not hold the current rendering")
	}
	// The effective access comes first: the list check below ends the test where it fails. The control again shows that the token
	// still writes an open file, so a refusal of the interceptor comes from its list.
	if !writableByRestrictedToken(t, probe) {
		t.Fatal("after the refresh the restricted token no longer writes the control, so this test proves nothing")
	}
	if writableByRestrictedToken(t, full) {
		t.Error("the refresh lets the restricted token write the interceptor")
	}
	requireOwnerOnlyAccess(t, full, true)
}

// denyNewFiles closes hooks to new files until the test ends.
func denyNewFiles(t *testing.T, hooks string) {
	t.Helper()
	icacls(t.Context(), t, hooks, "/deny", everyone+":(WD)")
	// The context of the test has ended when the cleanup runs, so the entry is removed without its cancellation.
	ctx := context.WithoutCancel(t.Context())
	t.Cleanup(func() { icacls(ctx, t, hooks, "/remove:d", everyone) })
	if err := os.WriteFile(filepath.Join(hooks, "probe"), nil, 0o600); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("the folder still takes a new file, so this test proves nothing: %v", err)
	}
}

// A folder that takes no new file cannot get the part the interceptor loads: the refresh fails, and the earlier interceptor, which
// needs no part, stays at work.
func TestRefreshInterceptor_Negative_WindowsNoRoomForThePart(t *testing.T) {
	repo, full := plantInterceptor(t)
	denyNewFiles(t, filepath.Dir(full))
	if _, err := refreshStep(repo); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("want a permission refusal, got %v", err)
	}
	if mustRead(t, full) != earlierInterceptor(t) {
		t.Error("the interceptor was refreshed without its part")
	}
}

// A folder that takes no new file holds no lock file either: the interceptor is refreshed all the same, without one.
func TestRefreshInterceptor_Boundary_WindowsDirectoryTakesNoNewFile(t *testing.T) {
	repo, full := plantInterceptor(t)
	mustWrite(t, wordsBeside(full), evasionShellWords)
	denyNewFiles(t, filepath.Dir(full))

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

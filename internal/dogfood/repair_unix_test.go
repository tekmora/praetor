//go:build unix

package dogfood

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRepairReportFIFORejectedWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := LoadRepairReport(ctx, path); err == nil {
		t.Fatal("FIFO accepted")
	}
	if ctx.Err() != nil {
		t.Fatal("FIFO blocked until deadline")
	}
}

// The walk of the object folder refuses every entry that is no folder and no regular file, not links alone: a named pipe is one.
func TestRepairObjectWalkRefusesAPipe(t *testing.T) {
	objects := t.TempDir()
	pipe := filepath.Join(objects, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	err := requireOwnObjects(t.Context(), objects, 3)
	if err == nil || !strings.Contains(err.Error(), "neither a folder nor a regular file") ||
		!strings.Contains(err.Error(), strconv.Quote(pipe)) {
		t.Errorf("a named pipe: %v", err)
	}
}

// The checkout itself has to be a directory: a Windows junction passes the resolution of links and is refused by this, as a link
// given here is.
func TestRepairRefusesALinkedCheckoutFolder(t *testing.T) {
	root := t.TempDir()
	checkout, link := filepath.Join(root, "checkout"), filepath.Join(root, "link")
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a fixture directory needs the owner search bit; 0o700 is least privilege
	if err := os.MkdirAll(filepath.Join(checkout, ".git", "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(checkout, link); err != nil {
		t.Fatal(err)
	}
	if err := requireOwnGitData(t.Context(), checkout); err != nil {
		t.Errorf("a directory: %v", err)
	}
	err := requireOwnGitData(t.Context(), link)
	if err == nil || !strings.Contains(err.Error(), strconv.Quote(link)+" is no directory of the checkout itself") {
		t.Errorf("a link to it: %v", err)
	}
}

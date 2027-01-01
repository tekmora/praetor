package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxUnixSocketBytes = 1 << 20
	maxUnixSocketLines = 16384
	maxSocketMasks     = 256
)

// discoverSocketMasks lists the host Unix sockets in /proc/net/unix that a host-read-only box has to mask, and refuses input or a list
// beyond its bounds. Another spec gets none.
func discoverSocketMasks(spec Spec) ([]SocketMask, error) {
	if !spec.HostReadOnly {
		return nil, nil
	}
	workspace, err := filepath.EvalSymlinks(spec.Workspace)
	if err != nil {
		return nil, fmt.Errorf("resolve mutant workspace for socket masks: %w", err)
	}
	data, err := util.ReadFileLimited("/proc/net/unix", maxUnixSocketBytes)
	if err != nil {
		return nil, fmt.Errorf("read /proc/net/unix for socket masks: %w", err)
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > maxUnixSocketLines {
		return nil, fmt.Errorf("/proc/net/unix has more than %d lines", maxUnixSocketLines)
	}
	seen := make(map[string]bool)
	masks := make([]SocketMask, 0, min(len(lines), maxSocketMasks))
	for i := 1; i < len(lines) && i < maxUnixSocketLines; i++ { // the first line names the fields
		resolved, ok, resolveErr := socketMaskCandidate(unixSocketName(lines[i]), workspace, seen)
		if resolveErr != nil {
			return nil, resolveErr
		}
		if !ok {
			continue
		}
		if len(masks) >= maxSocketMasks {
			return nil, fmt.Errorf("more than %d host Unix sockets require masks", maxSocketMasks)
		}
		seen[resolved] = true
		masks = append(masks, SocketMask(resolved))
	}
	return masks, nil
}

// socketMaskCandidate returns the resolved path of candidate and whether it needs a mask: an unseen, reachable socket outside /proc, /tmp,
// /var/tmp, /run and the workspace.
func socketMaskCandidate(candidate, workspace string, seen map[string]bool) (string, bool, error) {
	// A name below /proc means another folder in each process, so it leads this one nowhere. A relative one gives no folder: the guide
	// names both as outside this inventory. One with @ in front belongs to the network namespace, and the box has its own.
	if !strings.HasPrefix(candidate, "/") || strings.HasPrefix(candidate, "/proc/") {
		return "", false, nil
	}
	resolved, ok, err := resolveSocket(candidate)
	if !ok || excludedSocketPath(resolved) || util.WithinRoot(workspace, resolved) || seen[resolved] {
		return "", false, err
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("inspect Unix socket %q: %w", resolved, err)
	}
	return resolved, info.Mode()&os.ModeSocket != 0, nil
}

// resolveSocket returns the path behind the links of candidate, and false for one that nobody in the box can reach.
func resolveSocket(candidate string) (string, bool, error) {
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		// The box runs as the same user, so a socket below a folder that user cannot enter stays out of reach there too.
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.ENOTDIR) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("resolve Unix socket %q: %w", candidate, err)
	}
	return filepath.Clean(resolved), true, nil
}

// unixSocketName is the name in one line of /proc/net/unix: all that follows the seven fields in front of it, blanks included.
func unixSocketName(line string) string {
	rest := strings.TrimLeft(line, " ")
	for field := 0; field < 7; field++ {
		at := strings.IndexByte(rest, ' ')
		if at < 0 {
			return ""
		}
		rest = strings.TrimLeft(rest[at:], " ")
	}
	return rest
}

// excludedSocketPath reports whether the path lies in /tmp, /var/tmp or /run, which the box covers with empty mounts of its own.
func excludedSocketPath(candidate string) bool {
	clean := filepath.Clean(candidate)
	for _, root := range []string{"/tmp", "/var/tmp", "/run"} {
		if clean == root || strings.HasPrefix(clean, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

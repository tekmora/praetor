// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package admission

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cordanaLLM/praetor/internal/util"
)

// recordMain runs inside the new scope. After stripping through the last ") ",
// field 22 of proc_pid_stat(5) is argument 20. exec preserves both PID and tick.
// Only the opt-in path passes an ownership marker (read-only descriptor 9).
const recordMain = `
record() (
    set -efuC
    umask 077
    file=$1
    IFS= read -r stat < "/proc/$$/stat"
    IFS= read -r group < "/proc/$$/cgroup"
    set -- ${stat##*) }
    printf '%s %s\n%s\n' "$$" "${20}" "$group" > "$file"
)
record "$1" || exit 125
if [ -n "$2" ]; then exec 9< "$2"; fi
shift 2
exec "$@"
`

// scopedCommand adds the identity publisher only for the owner of a local reservation.
func (s *Step) scopedCommand() []string {
	if s.mainPath == "" {
		return s.Argv
	}
	markerPath := ""
	if s.StopLeftovers {
		path := strings.TrimSuffix(s.mainPath, mainSuffix) + ".lock"
		info, err := os.Lstat(path)
		if err == nil && info.Mode().IsRegular() {
			markerPath, s.marker = path, info
		}
	}
	return append([]string{"/bin/sh", "-c", recordMain, "admit", s.mainPath, markerPath}, s.Argv...)
}

// scopeCgroupRoot is the unified hierarchy. Tests substitute a private fixture.
var scopeCgroupRoot = "/sys/fs/cgroup"

// reportScope checks only this step's recorded unified cgroup, even on cancellation.
// A disappeared cgroup is the ordinary successful case.
func (s Step) reportScope(parent context.Context, unit string, started time.Time) {
	if s.mainPath == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), time.Second)
	defer cancel()
	data, err := util.ReadFileLimited(s.mainPath, maxMainRecord)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	_, line, _ := strings.Cut(string(data), "\n")
	group := strings.TrimSuffix(line, "\n")
	path, ok := strings.CutPrefix(group, "0::")
	if err != nil || !ok || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Base(path) != unit {
		s.scopeStatus(unit, started, "cannot verify scope membership")
		return
	}
	file := filepath.Join(scopeCgroupRoot, path, "cgroup.procs")
	if _, err := os.Stat(file); errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := SleepContext(ctx, 150*time.Millisecond); err != nil {
		s.scopeStatus(unit, started, "inspection timed out")
		return
	}
	s.reportMembers(ctx, unit, started, group, file)
}

// scopeStatus keeps diagnostics independent of the command's exit code.
func (s Step) scopeStatus(unit string, started time.Time, message string) {
	if _, err := fmt.Fprintf(s.Stderr, "admission %s age=%s: %s\n", unit, time.Since(started).Round(time.Millisecond), message); err != nil {
		slog.Warn("admission: scope status write failed", "error", err)
	}
}

// reportMembers reads a bounded snapshot after the grace period, ignoring exits during inspection.
func (s Step) reportMembers(ctx context.Context, unit string, started time.Time, group, file string) {
	data, err := util.ReadFileLimited(file, 65536)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		s.scopeStatus(unit, started, "cannot read cgroup.procs")
		return
	}
	pids := strings.Fields(string(data))
	const limit = 256
	seen := make(map[int]bool)
	for i := 0; i < len(pids) && i < limit; i++ {
		if ctx.Err() != nil {
			s.scopeStatus(unit, started, "inspection timed out")
			return
		}
		pid, valid := localLeaseOwnerPID(pids[i])
		if !valid || seen[pid] {
			continue
		}
		seen[pid] = true
		if message := s.inspectMember(ctx, group, pid); message != "" {
			s.scopeStatus(unit, started, message)
		}
	}
	if len(pids) > limit {
		s.scopeStatus(unit, started, "remaining process list truncated")
	}
}

// inspectMember binds the name to a start tick before deciding whether cleanup is safe.
func (s Step) inspectMember(ctx context.Context, group string, pid int) string {
	identity, err := localProcessIdentity(ctx, pid)
	if processGone(err) {
		return ""
	}
	dir := filepath.Join(localProcRoot, strconv.Itoa(pid))
	raw, readErr := util.ReadFileLimited(filepath.Join(dir, "comm"), 256)
	if processGone(readErr) {
		return ""
	}
	if err != nil || readErr != nil {
		return fmt.Sprintf("leftover pid=%d (cannot verify identity)", pid)
	}
	name := strings.TrimSuffix(string(raw), "\n")
	message := fmt.Sprintf("leftover pid=%d name=%q", pid, name)
	if !s.StopLeftovers || pid <= 1 || pid == os.Getpid() {
		return message
	}
	switch name {
	case "keyboxd", "gpg-agent", "dirmngr":
		return message + " (daemon preserved)"
	}
	if err := s.stopMember(ctx, pid, identity, group); err != nil {
		return message + " (not stopped: " + strconv.Quote(err.Error()) + ")"
	}
	return message + " (sent SIGTERM)"
}

// stopMember requires a pidfd, the inherited marker, the same process start tick and
// current membership in this exact unit. There is no numeric-PID or unit-wide fallback.
func (s Step) stopMember(ctx context.Context, pid int, identity, group string) (resultErr error) {
	if s.marker == nil {
		return errors.New("no lease marker")
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, proc.Release()) }()
	if err := proc.WithHandle(func(uintptr) {}); err != nil {
		return err
	}
	dir := filepath.Join(localProcRoot, strconv.Itoa(pid))
	fd, err := os.Stat(filepath.Join(dir, "fd", "9"))
	if err != nil || !os.SameFile(s.marker, fd) {
		return errors.New("no inherited marker")
	}
	current, err := localProcessIdentity(ctx, pid)
	if err != nil || current != identity {
		return errors.New("process changed")
	}
	if !stillInScope(ctx, dir, group) {
		return errors.New("scope unverified")
	}
	return proc.Signal(syscall.SIGTERM)
}

// stillInScope rechecks the unified hierarchy after pinning the process handle.
func stillInScope(ctx context.Context, dir, group string) bool {
	actual, err := util.ReadFileLimited(filepath.Join(dir, "cgroup"), maxMainRecord)
	return err == nil && string(actual) == group+"\n" && ctx.Err() == nil
}

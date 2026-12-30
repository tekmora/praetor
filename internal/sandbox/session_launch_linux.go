// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cordanaLLM/praetor/internal/admission"
	"github.com/cordanaLLM/praetor/internal/util"
)

const fifoOpener = `exec 3>"$1" 4<"$2"; shift 2; exec "$@"`

// sessionInvocation wraps the sandbox invocation with FIFO descriptors and adds the pasta PID file when needed to identify the host process.
func sessionInvocation(inv Invocation, sh, info, block, pidfile string, command []string) (Invocation, bool, error) {
	args := slices.Clone(inv.Args)
	end := len(args) - len(command) - 1
	if end < 0 || args[end] != "--" {
		return Invocation{}, false, errors.New("invalid test-exec invocation")
	}
	args = slices.Insert(args, end, "--info-fd", "3", "--block-fd", "4")
	script := slices.Index(args, namespaceRangeScript)
	if script < 0 {
		return Invocation{Path: sh, Args: append([]string{"-c", fifoOpener, "praetor-test-exec", info, block, inv.Path}, args...)}, false, nil
	}
	args[script] = strings.Replace(namespaceRangeScript, `shift 2; exec "$@"`, `shift 2; `+fifoOpener, 1)
	args = slices.Insert(args, script+4, info, block)
	separator := slices.Index(args, "--")
	if separator < 0 {
		return Invocation{}, false, errors.New("missing pasta separator")
	}
	args = slices.Insert(args, separator, "--pid", pidfile)
	return Invocation{Path: inv.Path, Args: args}, true, nil
}

type sessionFiles struct {
	dir, registry, pid string
	info, block        *os.File
}

// newSessionFiles creates private handshake FIFOs and registry paths, cleaning up partial setup on failure.
func newSessionFiles() (result *sessionFiles, resultErr error) {
	root := os.Getenv("XDG_RUNTIME_DIR")
	if root == "" {
		var err error
		root, err = privateSessionRoot(os.TempDir())
		if err != nil {
			return nil, err
		}
	}
	dir, err := os.MkdirTemp(root, fmt.Sprintf("praetor-testexec-%d-", os.Getuid()))
	if err != nil {
		return nil, err
	}
	s := &sessionFiles{dir: dir, registry: filepath.Join(root, fmt.Sprintf("praetor-testexec-%d.registry", os.Getuid())), pid: filepath.Join(dir, "pasta.pid")}
	rootDir, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.Join(err, removeSessionDir(dir))
	}
	defer func() {
		if closeErr := rootDir.Close(); closeErr != nil {
			resultErr = errors.Join(resultErr, closeErr)
		}
	}()
	var files [2]*os.File
	for i, name := range []string{"info", "block"} {
		path := filepath.Join(dir, name)
		if err = syscall.Mkfifo(path, 0600); err == nil {
			files[i], err = rootDir.OpenFile(name, os.O_RDWR|syscall.O_NONBLOCK, 0600)
		}
		if err != nil {
			err = errors.Join(err, closeSessionFiles(files), removeSessionDir(dir))
			return nil, err
		}
	}
	s.info, s.block = files[0], files[1]
	return s, nil
}

// privateSessionRoot creates and validates the user's registry directory in the shared temporary root.
func privateSessionRoot(temp string) (string, error) {
	path := filepath.Join(temp, fmt.Sprintf("praetor-testexec-%d", os.Getuid()))
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- the private directory needs the owner search bit
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("private session directory: %w", err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("private session directory: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm() != 0700 || int64(stat.Uid) != int64(os.Getuid()) {
		return "", errors.New("invalid private session directory")
	}
	return path, nil
}

// closeSessionFiles closes any opened handshake files and combines errors so partial setup can be cleaned up.
func closeSessionFiles(files [2]*os.File) error {
	var result error
	for _, file := range files {
		if file != nil {
			result = errors.Join(result, file.Close())
		}
	}
	return result
}

// close closes the handshake files and removes their directory so each launch releases its resources.
func (s *sessionFiles) close() error {
	return errors.Join(s.info.Close(), s.block.Close(), removeSessionDir(s.dir))
}

// removeSessionDir removes the known session files and directory without recursively deleting unrelated paths.
func removeSessionDir(dir string) (resultErr error) {
	root, err := os.OpenRoot(filepath.Dir(dir))
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, root.Close()) }()
	base := filepath.Base(dir)
	for _, name := range []string{"info", "block", "pasta.pid"} {
		err := root.Remove(filepath.Join(base, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			resultErr = errors.Join(resultErr, err)
		}
	}
	return errors.Join(resultErr, root.Remove(base))
}

const sessionAttempts = 16

// runSession launches a session with bounded retries so start-tick collisions cannot reuse an identity.
func runSession(ctx context.Context, inv Invocation, sh string, command []string, stdin io.Reader, stdout, stderr io.Writer) error {
	return retrySession(ctx, func() (bool, error) { return runSessionAttempt(ctx, inv, sh, command, stdin, stdout, stderr) }, admission.SleepContext)
}

type sessionGatedReader struct {
	ctx     context.Context
	release <-chan struct{}
	input   io.Reader
}

// Read waits for the successful attempt's release before consuming streaming input.
func (r *sessionGatedReader) Read(p []byte) (int, error) {
	select {
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	case <-r.release:
		return r.input.Read(p)
	}
}

// sessionInput gates non-file input while leaving file descriptors unchanged.
func sessionInput(ctx context.Context, input io.Reader, release <-chan struct{}) io.Reader {
	if input == nil {
		return nil
	}
	if _, ok := input.(*os.File); ok {
		return input
	}
	return &sessionGatedReader{ctx: ctx, release: release, input: input}
}

// retrySession retries collisions up to sixteen attempts with jitter and stops on cancellation or other errors.
func retrySession(ctx context.Context, attempt func() (bool, error), wait func(context.Context, time.Duration) error) error {
	for i := 0; i < sessionAttempts; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		collision, err := attempt()
		if err != nil {
			return err
		}
		if !collision {
			return nil
		}
		if i+1 < sessionAttempts {
			value, err := rand.Int(rand.Reader, big.NewInt(31))
			if err != nil {
				return fmt.Errorf("session collision jitter: %w", err)
			}
			delay := time.Duration(10+value.Int64()) * time.Millisecond
			if err := wait(ctx, delay); err != nil {
				return fmt.Errorf("session collision retry: %w", err)
			}
		}
	}
	return fmt.Errorf("session identity collision: %d attempts exhausted", sessionAttempts)
}

// runSessionAttempt reserves the sandbox start tick before releasing its handshake and marks it released after the process exits.
func runSessionAttempt(ctx context.Context, inv Invocation, sh string, command []string, stdin io.Reader, stdout, stderr io.Writer) (collision bool, resultErr error) {
	files, err := newSessionFiles()
	if err != nil {
		return false, err
	}
	defer func() { resultErr = errors.Join(resultErr, files.close()) }()
	wrapped, container, err := sessionInvocation(inv, sh, filepath.Join(files.dir, "info"), filepath.Join(files.dir, "block"), files.pid, command)
	if err != nil {
		return false, err
	}
	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	started := time.Now()
	released := make(chan struct{})
	done := startSessionChild(childCtx, wrapped, sessionInput(childCtx, stdin, released), stdout, stderr)
	handshake, stop := context.WithDeadline(childCtx, started.Add(sessionHandshakeTimeout))
	defer stop()
	tick, collision, err := sessionHandshake(handshake, files, container, done, cancel)
	if err != nil || collision {
		return collision, handshakeError(ctx, handshake, err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), sessionLockTimeout)
		defer stop()
		_, err := updateSessionRegistry(cleanup, files.registry, tick, os.Getpid(), true)
		resultErr = errors.Join(resultErr, err)
	}()
	return false, releaseSessionChild(files.block, done, cancel, released)
}

// handshakeError names the limit where it, not the caller's own time, ended the handshake.
func handshakeError(ctx, handshake context.Context, err error) error {
	if err == nil || ctx.Err() != nil || !errors.Is(handshake.Err(), context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("sandbox not ready within its limit of %s: %w", sessionHandshakeTimeout, err)
}

// startSessionChild launches the wrapped sandbox and reports its exit through a buffered channel.
func startSessionChild(ctx context.Context, inv Invocation, stdin io.Reader, stdout, stderr io.Writer) chan error {
	done := make(chan error, 1)
	go func() { done <- util.RunCommandPassthrough(ctx, "", inv.Path, stdin, stdout, stderr, inv.Args...) }()
	return done
}

// sessionHandshake obtains and reserves the child identity, stopping the child on failure or collision.
func sessionHandshake(ctx context.Context, files *sessionFiles, container bool, done chan error, cancel context.CancelFunc) (uint64, bool, error) {
	tick, err := sessionTick(ctx, files, container, done)
	if err == nil {
		var reserved bool
		reserved, err = reserveFreshSessionTickWithClock(ctx, files.registry, tick, os.Getpid(), currentSessionTick)
		if err == nil && reserved {
			return tick, false, nil
		}
	}
	cancel()
	childErr := <-done
	if err != nil {
		return 0, false, errors.Join(err, childErr)
	}
	return 0, true, nil
}

// releaseSessionChild releases the blocked sandbox and collects its exit status.
func releaseSessionChild(block *os.File, done chan error, cancel context.CancelFunc, released chan struct{}) error {
	if _, err := block.Write([]byte{1}); err != nil {
		cancel()
		childErr := <-done
		return errors.Join(fmt.Errorf("release session sandbox: %w", err), childErr)
	}
	close(released)
	return <-done
}

// sessionTick resolves the sandbox child to a host PID when needed and reads its start tick for reservation.
func sessionTick(ctx context.Context, files *sessionFiles, container bool, done chan error) (uint64, error) {
	child, err := readSessionInfo(ctx, files.info, done)
	if err != nil {
		return 0, err
	}
	if container {
		child, err = hostSessionPID(ctx, files.pid, child, done)
		if err != nil {
			return 0, err
		}
	}
	return sessionRead(ctx, func() (uint64, error) { return procStartTick("/proc", child) })
}

// readSessionInfo reads bounded handshake data and waits at most sessionHandshakePolls times for a valid child PID.
func readSessionInfo(ctx context.Context, file *os.File, done chan error) (int, error) {
	data := make([]byte, 0, 4096)
	buf := make([]byte, 4096)
	for i := 0; i < sessionHandshakePolls; i++ {
		fd := int(file.Fd())
		if err := syscall.SetNonblock(fd, true); err != nil {
			return 0, err
		}
		n, err := syscall.Read(fd, buf[len(data):])
		if n > 0 {
			data = append(data, buf[len(data):len(data)+n]...)
		}
		var info struct {
			ChildPID int `json:"child-pid"`
		}
		if json.Unmarshal(data, &info) == nil && info.ChildPID > 0 {
			return info.ChildPID, nil
		}
		if len(data) == cap(data) {
			return 0, errors.New("bwrap session info exceeds limit")
		}
		if err != nil && !errors.Is(err, syscall.EAGAIN) {
			return 0, err
		}
		if err = waitSandbox(ctx, done, "session info"); err != nil {
			return 0, err
		}
	}
	return 0, errors.New("bwrap session info: wait limit exceeded")
}

// waitSandbox waits one poll for what the sandbox still has to give, and reports the end of the wait or of the sandbox.
func waitSandbox(ctx context.Context, done chan error, what string) error {
	select {
	case <-ctx.Done():
		return fmt.Errorf("wait for %s: %w", what, ctx.Err())
	case err := <-done:
		done <- err
		if err == nil {
			return errors.New("the sandbox ended before its " + what)
		}
		return fmt.Errorf("the sandbox ended before its %s: %w", what, err)
	case <-time.After(sessionPoll):
		return nil
	}
}

// hostSessionPID waits for the pasta PID file with a bounded retry count and resolves the namespace child to a host PID. A sandbox that
// ends first is reported at once.
func hostSessionPID(ctx context.Context, pidfile string, target int, done chan error) (int, error) {
	for i := 0; i < sessionHandshakePolls; i++ {
		data, err := sessionRead(ctx, func() ([]byte, error) { return util.ReadFileLimited(pidfile, 64) })
		if err == nil {
			pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
			if err != nil || pid < 1 {
				return 0, fmt.Errorf("invalid pasta pid: %q", data)
			}
			return sessionRead(ctx, func() (int, error) { return findSessionInit("/proc", pid, target) })
		}
		if !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		if err = waitSandbox(ctx, done, "pasta pid"); err != nil {
			return 0, err
		}
	}
	return 0, errors.New("pasta pid: wait limit exceeded")
}

// findSessionInit walks at most three process-tree levels to find the init matching the reported namespace PID. The tree
// changes while it is read: a listed process that has ended by the time it is read is not the init and is skipped. Only
// parent has to be there.
func findSessionInit(root string, parent, target int) (int, error) {
	current := []int{parent}
	for depth := 0; depth < 3; depth++ {
		next, err := sessionChildrenLevel(root, current, depth > 0)
		if err != nil {
			return 0, fmt.Errorf("session children walk: %w", err)
		}
		for _, pid := range next {
			match, err := sessionPIDMatches(root, pid, target)
			if util.ProcessGone(err) {
				continue
			}
			if err != nil {
				return 0, fmt.Errorf("session children walk: %w", err)
			}
			if match {
				return pid, nil
			}
		}
		current = next
	}
	return 0, fmt.Errorf("session children walk: no NSpid match for %d", target)
}

// sessionChildrenLevel collects one process-tree level and rejects more than 64 children to bound the walk. With listed,
// current came from an earlier listing and a process of it that has ended has no children.
func sessionChildrenLevel(root string, current []int, listed bool) ([]int, error) {
	next := []int{}
	for _, pid := range current {
		children, err := procChildren(root, pid)
		if listed && util.ProcessGone(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		next = append(next, children...)
		if len(next) > 64 {
			return nil, errors.New("child limit exceeded")
		}
	}
	return next, nil
}

// sessionPIDMatches checks namespace PID fields for the reported child and its init without accepting unrelated processes.
func sessionPIDMatches(root string, pid, target int) (bool, error) {
	data, err := util.ReadFileLimited(filepath.Join(root, strconv.Itoa(pid), "status"), 65536)
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		value, ok := strings.CutPrefix(line, "NSpid:")
		if !ok {
			continue
		}
		fields := strings.Fields(value)
		return len(fields) >= 2 && fields[len(fields)-1] == "1" && fields[len(fields)-2] == strconv.Itoa(target), nil
	}
	return false, nil
}

// procChildren reads task children with limits on tasks, input size, and child count to bound process discovery.
func procChildren(root string, pid int) ([]int, error) {
	task := filepath.Join(root, strconv.Itoa(pid), "task")
	dirs, err := os.ReadDir(task)
	if err != nil {
		return nil, err
	}
	if len(dirs) > 64 {
		return nil, errors.New("task limit exceeded")
	}
	return threadChildren(task, dirs)
}

// threadChildren reads the children of the listed threads of one process. A thread that ended after the listing is skipped. When no
// thread named a child and one had ended, the process has to be there still, so its own end is never read as "no children".
func threadChildren(task string, dirs []os.DirEntry) ([]int, error) {
	var children []int
	ended := false
	for _, dir := range dirs {
		data, err := util.ReadFileLimited(filepath.Join(task, dir.Name(), "children"), 4096)
		if util.ProcessGone(err) {
			ended = true
			continue
		}
		if err != nil {
			return nil, err
		}
		if children, err = appendChildren(children, string(data)); err != nil {
			return nil, err
		}
	}
	if !ended || len(children) > 0 {
		return children, nil
	}
	_, err := os.Stat(task)
	return nil, err
}

// appendChildren adds the process numbers of one children file and refuses an invalid number and more than 64 in all.
func appendChildren(children []int, data string) ([]int, error) {
	for _, field := range strings.Fields(data) {
		child, err := strconv.Atoi(field)
		if err != nil || child < 1 {
			return nil, fmt.Errorf("invalid child pid %q", field)
		}
		children = append(children, child)
		if len(children) > 64 {
			return nil, errors.New("child limit exceeded")
		}
	}
	return children, nil
}

// procStartTick reads the Linux process identity used by sandbox reservations.
func procStartTick(root string, pid int) (uint64, error) {
	return util.ProcStartTick(root, pid)
}

package util

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"
)

// CommandBytes retains exact bounded stdout and stderr, including partial failure output.
type CommandBytes struct{ Stdout, Stderr []byte }

// OutputLimitError says a stream of a command passed its capture cap: the command was stopped, and what followed
// was never read.
type OutputLimitError struct{ Limit int }

// Error names the cap the stream passed.
func (e *OutputLimitError) Error() string {
	return fmt.Sprintf("command output exceeds %d bytes per stream", e.Limit)
}

type commandBuffer struct {
	buffer   bytes.Buffer
	limit    int
	cancel   context.CancelFunc
	overflow bool
}

func (b *commandBuffer) Write(p []byte) (int, error) {
	remaining := b.limit - b.buffer.Len()
	if len(p) <= remaining {
		return b.buffer.Write(p)
	}
	n, err := b.buffer.Write(p[:remaining])
	b.overflow = true
	b.cancel()
	return n, errors.Join(err, fmt.Errorf("command output exceeds %d bytes", b.limit))
}

// commandStdinKey scopes child standard input to one operation tree.
type commandStdinKey struct{}

type commandContextCancelKey struct{}

type commandKillDelayKey struct{}

// WithCommandKillDelay makes a command of the returned context be killed delay after its
// context asked it to stop, instead of CommandWaitDelay after. It only shortens: delay is
// above zero and at most CommandWaitDelay.
func WithCommandKillDelay(ctx context.Context, delay time.Duration) (context.Context, error) {
	if ctx == nil {
		return nil, errors.New("command kill delay requires a context")
	}
	if delay <= 0 || delay > CommandWaitDelay {
		return nil, fmt.Errorf("command kill delay %s is not above 0 and at most %s", delay, CommandWaitDelay)
	}
	return context.WithValue(ctx, commandKillDelayKey{}, delay), nil
}

// WithCommandContextCancellation makes bounded commands skip immediate signal forwarding by
// CancelCommandsOnSignal on Unix. Their own context still terminates their process groups,
// allowing a caller to finish a cancellation protocol before cancelling the command.
func WithCommandContextCancellation(ctx context.Context) context.Context {
	return context.WithValue(ctx, commandContextCancelKey{}, true)
}

// MaxCommandOutputBytes is the largest per-stream cap a bounded command accepts, and the cap
// RunCommand applies to each of standard output and standard error.
const MaxCommandOutputBytes = 16 << 20

// MaxCommandStdinBytes bounds the input WithCommandStdin accepts: the cap of an output stream.
const MaxCommandStdinBytes = MaxCommandOutputBytes

// WithCommandStdin makes RunCommandBytes and RunCommand feed exactly input to the child's
// standard input. It copies the input. Without it the child reads an empty stream, as before.
// RunCommandStream ignores it: its caller already supplies an explicit stdin reader.
func WithCommandStdin(ctx context.Context, input []byte) (context.Context, error) {
	if ctx == nil {
		return nil, errors.New("command stdin requires a context")
	}
	if len(input) > MaxCommandStdinBytes {
		return nil, fmt.Errorf("command stdin exceeds %d bytes", MaxCommandStdinBytes)
	}
	return context.WithValue(ctx, commandStdinKey{}, bytes.Clone(input)), nil
}

// commandStreams attaches caller streams to a bounded command. A nil stdout selects the
// bounded buffer returned in CommandBytes.Stdout; a nil stdin falls back to WithCommandStdin's
// context-supplied bytes, then to the null device.
type commandStreams struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

// RunCommandBytes executes fixed argv with a deadline and a 1..16 MiB cap per stream.
// It respects WithCommandEnvironment and WithCommandStdin, cancels on overflow, and
// preserves whitespace. Without WithCommandEnvironment the child inherits the ambient
// environment minus the variables that bind git to a repository (commandEnvironment).
// On Windows a name that resolves to a batch file (.bat, .cmd), such as the npm shim
// pnpm.cmd, runs through cmd.exe with a command line quoted for cmd.exe (prepareBatchFile),
// so every argument reaches the batch file as given; one that cannot is refused with
// ErrBatchFileArgument before anything starts.
func RunCommandBytes(ctx context.Context, dir, name string, maxBytes int, args ...string) (CommandBytes, error) {
	return runBoundedCommand(ctx, dir, name, maxBytes, commandStreams{}, args)
}

// RunCommandStream executes fixed argv with stdin and stdout attached to caller streams, for
// transfers too large to buffer. Stderr is retained up to maxStderr (1..16 MiB) bytes for
// diagnostics. It shares RunCommandBytes' deadline, environment and process-group cleanup, and
// a failure to copy stdin is reported even when the command itself exits zero.
func RunCommandStream(ctx context.Context, dir, name string, stdin io.Reader, stdout io.Writer, maxStderr int, args ...string) ([]byte, error) {
	if stdout == nil {
		stdout = io.Discard
	}
	result, err := runBoundedCommand(ctx, dir, name, maxStderr, commandStreams{stdin: stdin, stdout: stdout}, args)
	return result.Stderr, err
}

// RunCommandPassthrough runs fixed argv with all three process streams attached to callers.
// It shares RunCommandBytes' deadline, environment and process-group cleanup boundary.
func RunCommandPassthrough(ctx context.Context, dir, name string, stdin io.Reader, stdout, stderr io.Writer, args ...string) error {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	_, err := runBoundedCommand(ctx, dir, name, MaxCommandOutputBytes,
		commandStreams{stdin: stdin, stdout: stdout, stderr: stderr}, args)
	return err
}

// validateBoundedCommandInputs checks context presence and bounds on output bytes cap.
func validateBoundedCommandInputs(ctx context.Context, maxBytes int) error {
	if ctx == nil {
		return errors.New("command bytes requires a context")
	}
	if maxBytes < 1 || maxBytes > MaxCommandOutputBytes {
		return fmt.Errorf("command byte cap must be 1..%d", MaxCommandOutputBytes)
	}
	return nil
}

// attachCommandStreams assigns default buffers or supplied stream overrides to cmd.
func attachCommandStreams(cmd *exec.Cmd, streams commandStreams, out, diagnostic *commandBuffer) {
	cmd.Stdout, cmd.Stderr = out, diagnostic
	if streams.stdout != nil {
		cmd.Stdout = streams.stdout
	}
	if streams.stderr != nil {
		cmd.Stderr = streams.stderr
	}
}

// runBoundedCommand runs name with args in dir and captures each stream up to maxBytes. A stream past that cap stops the
// command and adds an OutputLimitError to the returned error.
func runBoundedCommand(ctx context.Context, dir, name string, maxBytes int, streams commandStreams, args []string) (result CommandBytes, resultErr error) {
	if err := validateBoundedCommandInputs(ctx, maxBytes); err != nil {
		return CommandBytes{}, err
	}
	ctx, deadlineCancel := ensureDeadline(ctx, DefaultCommandTimeout)
	defer deadlineCancel()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd, err := boundedCommand(ctx, dir, name, streams.stdin, args)
	if err != nil {
		return CommandBytes{}, err
	}
	start, cleanup := commandBytesCleanup(cmd, ctx.Value(commandContextCancelKey{}) == true)
	defer func() { resultErr = errors.Join(resultErr, cleanup()) }()
	out := commandBuffer{limit: maxBytes, cancel: cancel}
	diagnostic := commandBuffer{limit: maxBytes, cancel: cancel}
	attachCommandStreams(cmd, streams, &out, &diagnostic)
	err = start()
	if err == nil {
		err = cmd.Wait()
	}
	if out.overflow || diagnostic.overflow {
		err = errors.Join(err, &OutputLimitError{Limit: maxBytes})
	}
	if ctx.Err() != nil {
		err = errors.Join(err, ctx.Err())
	}
	return CommandBytes{Stdout: out.buffer.Bytes(), Stderr: diagnostic.buffer.Bytes()}, err
}

// boundedCommand builds the command runBoundedCommand starts: name with args in dir, a batch
// file routed through cmd.exe (prepareBatchFile), the environment commandEnvironment selects,
// and stdin, or else the input WithCommandStdin put in ctx.
func boundedCommand(ctx context.Context, dir, name string, stdin io.Reader, args []string) (*exec.Cmd, error) {
	// #nosec G204 -- audited execution boundary; internal callers supply validated executable/argv without a shell.
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	if err := prepareBatchFile(cmd); err != nil {
		return nil, err
	}
	cmd.WaitDelay = CommandWaitDelay
	if delay, ok := ctx.Value(commandKillDelayKey{}).(time.Duration); ok {
		cmd.WaitDelay = delay
	}
	cmd.Env = commandEnvironment(ctx, cmd)
	cmd.Stdin = stdin
	if cmd.Stdin == nil {
		if input, ok := ctx.Value(commandStdinKey{}).([]byte); ok {
			cmd.Stdin = bytes.NewReader(input)
		}
	}
	return cmd, nil
}

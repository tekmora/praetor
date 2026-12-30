// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package admission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"

	"github.com/cordanaLLM/praetor/internal/util"
)

// ErrExecutorLost is raised when the executor drops an SSH session before reporting the step status: the machine went
// away, and nothing about the step was judged.
var ErrExecutorLost = errors.New("lost the step mid-run")

// ExitMachineLost is the status of a remote step whose machine was lost: EX_IOERR of sysexits.h. The step may have run
// in part or whole. A step that never started ends with 75, EX_TEMPFAIL, so the status tells a caller the two apart; a
// step that ends with either on its own gets a line that says so.
const ExitMachineLost = 74

const remoteStepExitPrefix = "praetor-admit-step-complete "

// localOutput passes output of a remote step on to a writer of the caller and keeps the first error of that writer: the
// status the step reported says nothing about it.
type localOutput struct {
	stream string
	inner  io.Writer // nil discards
	err    error
}

// Write forwards p to the writer of the caller.
func (o *localOutput) Write(p []byte) (int, error) {
	if o.inner == nil {
		return len(p), nil
	}
	n, err := o.inner.Write(p)
	if o.err == nil {
		o.err = err
	}
	return n, err
}

// stepStdout is the standard output of an SSH run: a file, which SSH writes itself, as it is, any other writer behind
// failed, which keeps its error.
func stepStdout(stdout io.Writer) (out io.Writer, failed *localOutput) {
	failed = &localOutput{stream: "standard output", inner: stdout}
	if _, direct := stdout.(*os.File); direct || stdout == nil {
		return stdout, failed
	}
	return failed, failed
}

// outputFailure names output of the step that a writer of the caller did not take. known already holds the error of an
// SSH run that ended by it.
func outputFailure(name string, known error, outputs ...*localOutput) error {
	var failures []error
	for _, output := range outputs {
		if output.err != nil && !errors.Is(known, output.err) {
			failures = append(failures, fmt.Errorf("executor %s: %s of the step is cut here: %w", name, output.stream, output.err))
		}
	}
	return errors.Join(failures...)
}

// sessionCut tells whether the SSH session itself failed, and not a writer of the caller alone.
func sessionCut(sshErr error, outputs ...*localOutput) bool {
	return sshErr != nil && !slices.ContainsFunc(outputs, func(output *localOutput) bool {
		return output.err != nil && errors.Is(sshErr, output.err)
	})
}

// remoteStepStderr passes the standard error of a remote step on and reads the end line of the workspace script from it.
type remoteStepStderr struct {
	out          localOutput
	marker       string // the end line of this run up to its status: the prefix and the word of this run
	tail         []byte
	stepFinished bool
	status       int // what the end line names, once stepFinished
}

// newRemoteStepStderr reads the end line of the run whose input began with word: neither the bare prefix nor the line of
// another run counts, one the step itself started at the same commit included.
func newRemoteStepStderr(inner io.Writer, word string) *remoteStepStderr {
	return &remoteStepStderr{out: localOutput{stream: "standard error", inner: inner}, marker: remoteStepExitPrefix + word + " "}
}

// Write scans standard error output for the end line and forwards bytes to the inner writer.
func (w *remoteStepStderr) Write(p []byte) (int, error) {
	combined := append(append([]byte(nil), w.tail...), p...)
	if status, ok := stepExitStatus(combined, w.marker); ok {
		w.stepFinished, w.status = true, status
	}
	keep := len(w.marker) + 8 // the line with its status and newline
	w.tail = append(w.tail[:0], combined[max(0, len(combined)-keep):]...)
	return w.out.Write(p)
}

// stepExitStatus reads the status of the last end line in buf. A line cut before its newline names none.
func stepExitStatus(buf []byte, marker string) (int, bool) {
	idx := bytes.LastIndex(buf, []byte(marker))
	if idx < 0 {
		return 0, false
	}
	number, _, whole := bytes.Cut(buf[idx+len(marker):], []byte("\n"))
	code, err := strconv.Atoi(string(number))
	return code, whole && err == nil && code >= 0
}

// isRemoteWrapperLossCode reports whether an exit status without a completion marker comes from
// an SSH transport disconnect (255) or the remote wrapper's SIGHUP, SIGINT, or SIGTERM traps (129, 130, 143).
func isRemoteWrapperLossCode(code int) bool {
	switch code {
	case 129, 130, 143, 255:
		return true
	default:
		return false
	}
}

// remoteRunFailure turns the end of an SSH run into the status of the step. The end line of the workspace script decides
// once it arrived, with one exception: the script can still end red after a green line, as when it cannot remove its
// working folder, and then that status of SSH counts. Without a line a lost connection or a stopped wrapper says that
// the machine was lost, and any other status of SSH is the step's.
func remoteRunFailure(ctx context.Context, name string, end *remoteStepStderr, err error) (int, error) {
	var child *exec.ExitError
	exited := errors.As(err, &child) && child.ExitCode() > 0
	ended := exited && !isRemoteWrapperLossCode(child.ExitCode()) // the script itself ended with that status
	if end.stepFinished && (end.status != 0 || !ended) {
		return remoteStepStatus(name, end.status)
	}
	switch {
	case err == nil:
		return 0, nil
	case ctx.Err() != nil || !exited:
		return 0, fmt.Errorf("executor %s: SSH run: %w", name, err)
	case ended:
		return remoteStepStatus(name, child.ExitCode())
	}
	return ExitMachineLost, fmt.Errorf("executor %s %w (evicted or unreachable): machine lost, nothing about the step was judged",
		name, ErrExecutorLost)
}

// remoteStepStatus passes a status of the step on. The two that admission uses too get a line of their own.
func remoteStepStatus(name string, code int) (int, error) {
	switch code {
	case ExitMachineLost:
		return code, fmt.Errorf("executor %s: status %d is the step's own: the machine was not lost", name, code)
	case util.TempFailExit:
		return code, fmt.Errorf("executor %s: status %d is the step's own: admission did not refuse", name, code)
	}
	return code, nil
}

// noteUnlisted says that the note on what a green step sent with --remote wrote into the checkout may be missing: the
// status of such a step arrives before the listing, so a connection that ends in between takes the note with it. cut
// says that the SSH session failed and the step is still green.
func noteUnlisted(step Step, name string, cut bool) error {
	if !cut || step.Automatic || step.Stderr == nil {
		return nil
	}
	_, err := fmt.Fprintf(step.Stderr, "executor %s: the connection ended after the step ended green, perhaps before it said "+
		"what the step wrote into the checkout; nothing written there comes back\n", name)
	return err
}

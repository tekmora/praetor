// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package mutantrun

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/sandbox"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxBoxProcesses = 10
	probeTimeout    = 15 * time.Second
	maxProbeLines   = 16
)

const boxProbeScript = `export PATH="${PATH:-/usr/bin:/bin}"
out_file=$1
ro_dir=$2
set -- /proc/[0-9]*
if [ ! -e "$1" ]; then
	printf 'procs=0\n'
	exit 0
fi
procs=$#
ns=$(readlink /proc/self/ns/pid 2>/dev/null || true)
outside=refused
if ( : > "$out_file" ) 2>/dev/null || [ -w "$ro_dir" ]; then
	outside=writable
fi
printf 'procs=%s\nns=%s\noutside=%s\n' "$procs" "$ns" "$outside"
`

// ErrNoBox identifies an unavailable or non-isolating mutant sandbox (exit code 97).
var ErrNoBox = errors.New("mutant box unavailable")

// NoBoxError names why the mutant box could not be verified before executing cases.
type NoBoxError struct {
	Reason string
	Cause  error
}

// Error returns the reason why the box is unavailable, followed by the cause when one exists.
func (e *NoBoxError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("mutant box unavailable: %s: %v", e.Reason, e.Cause)
	}
	return fmt.Sprintf("mutant box unavailable: %s", e.Reason)
}

// Unwrap returns the cause, so that errors.Is and errors.As reach it.
func (e *NoBoxError) Unwrap() error { return e.Cause }

// Is makes every NoBoxError match ErrNoBox under errors.Is.
func (e *NoBoxError) Is(target error) bool { return target == ErrNoBox }

// probeBox runs a probe script in a box before any case and refuses a box that shows too many processes, shares the host PID namespace or
// can write outside its workspace.
func (r Runner) probeBox(ctx context.Context, scratchBase string) (resultErr error) {
	probeWS := filepath.Join(scratchBase, "probe-ws")
	homeReader := r.ProbeHome
	if homeReader == nil {
		homeReader = userHomeDirectory
	}
	home, err := homeReader()
	if err != nil {
		return &NoBoxError{Reason: "resolve HOME for probe folder", Cause: err}
	}
	probeHostDir, err := os.MkdirTemp(home, ".praetor-mutant-probe-*")
	if err != nil {
		return &NoBoxError{Reason: "prepare probe folder below HOME", Cause: err}
	}
	defer func() { resultErr = errors.Join(resultErr, removeScratchPath(probeHostDir)) }()
	outsideDir := filepath.Join(probeHostDir, "outside")
	roDir := filepath.Join(probeHostDir, "read-only")
	for _, dir := range []string{probeWS, outsideDir, roDir} {
		if err := util.MkdirSecure(dir, 0); err != nil {
			return &NoBoxError{Reason: "prepare probe workspace", Cause: err}
		}
	}
	outsideFile := filepath.Join(outsideDir, "probe-write")
	spec, err := sandbox.LaneProfile("mutant", nil)
	if err != nil {
		return &NoBoxError{Reason: "mutant sandbox profile", Cause: err}
	}
	spec.Workspace = probeWS
	spec.Command = []string{"/bin/sh", "-c", boxProbeScript, "mutant-box-probe", outsideFile, roDir}

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	if err := r.execBox(probeCtx, spec, &stdout, &stderr); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("mutant box probe cancelled: %w", ctx.Err())
		}
		return &NoBoxError{Reason: probeFailureReason(err, stderr.String()), Cause: err}
	}
	if _, statErr := os.Lstat(outsideFile); statErr == nil {
		return &NoBoxError{Reason: "write outside workspace reached host"}
	}
	hostNS, err := r.readHostPIDNamespace()
	if err != nil {
		return &NoBoxError{Reason: "read host PID namespace", Cause: err}
	}
	return verifyProbeOutput(stdout.String(), hostNS)
}

// probeFailureReason words why a box did not start: the missing sandbox facility, else a short excerpt of its standard error.
func probeFailureReason(err error, stderr string) string {
	var unavailable *sandbox.UnavailableError
	if errors.As(err, &unavailable) {
		return unavailable.Facility + " unavailable"
	}
	trimmed := singleLine(stderr)
	if trimmed != "" {
		return "start probe failed: " + util.TruncateExcerpt(trimmed, 160)
	}
	return "start probe failed"
}

// readHostPIDNamespace returns the PID namespace link of this process, from HostPIDNamespace when that is set, and refuses an empty link.
func (r Runner) readHostPIDNamespace() (string, error) {
	reader := r.HostPIDNamespace
	if reader == nil {
		reader = func() (string, error) { return os.Readlink("/proc/self/ns/pid") }
	}
	ns, err := reader()
	if err != nil {
		return "", err
	}
	ns = strings.TrimSpace(ns)
	if ns == "" {
		return "", errors.New("empty host PID namespace link")
	}
	return ns, nil
}

// verifyProbeOutput refuses probe output that shows no process or more than maxBoxProcesses, no PID namespace or that of the host, or no
// refused write outside the workspace.
func verifyProbeOutput(output, hostPIDNS string) error {
	procs, ns, outside := parseProbeFields(output)
	if procs < 1 || procs > maxBoxProcesses {
		return &NoBoxError{Reason: fmt.Sprintf("/proc reports %d visible processes (want 1..%d)", procs, maxBoxProcesses)}
	}
	if ns == "" || ns == hostPIDNS {
		return &NoBoxError{Reason: fmt.Sprintf("box PID namespace %q does not differ from host %q", ns, hostPIDNS)}
	}
	if outside != "refused" {
		return &NoBoxError{Reason: "write outside workspace was not refused"}
	}
	return nil
}

// parseProbeFields reads the procs, ns and outside values from the first maxProbeLines lines. A missing or unreadable value stays zero or
// empty.
func parseProbeFields(output string) (procs int, ns, outside string) {
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines) && i < maxProbeLines; i++ {
		key, val, ok := strings.Cut(strings.TrimSpace(lines[i]), "=")
		if !ok {
			continue
		}
		switch key {
		case "procs":
			if parsed, err := strconv.Atoi(val); err == nil {
				procs = parsed
			}
		case "ns":
			ns = val
		case "outside":
			outside = val
		}
	}
	return procs, ns, outside
}

// userHomeDirectory returns the home directory of the user and refuses one that is not absolute.
func userHomeDirectory() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		if err == nil {
			err = errors.New("HOME is not absolute")
		}
		return "", err
	}
	return home, nil
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilityverify

import (
	"errors"
	"fmt"
	"io"

	"github.com/cordanaLLM/praetor/internal/gomanifest"
)

// Import paths of the two REQUIRED packages. They are fixed here, not
// supplied by the caller, so the caller cannot choose what is verified. The
// module path must match the module whose tests the runner executes.
const (
	RepairPackage  = gomanifest.EngineModulePath + "/internal/repairrun"
	SandboxPackage = gomanifest.EngineModulePath + "/internal/sandbox"
)

// ChildExit is the raw exit result of one child `go test -json` process.
// The zero value means "no exit result reported" and is always rejected, so
// a forgotten or unset field can never count as success. Only a normal exit
// with Code 0 is accepted. A child killed by a signal has no ChildExit.
type ChildExit struct {
	Exited bool // The child terminated by exiting, as opposed to a signal or no result.
	Code   int  // The exit code; meaningful only when Exited is true.
}

// Child is the evidence collected from one child process: its complete
// test2json stdout and its exit result. There is deliberately no path,
// flag, environment, or "passed" field.
type Child struct {
	Events io.Reader // The child's complete test2json stream. Must not be nil.
	Exit   ChildExit // The child's exit result, as observed by the runner.
}

// VerifyFacility checks both named package streams and their independently observed exits,
// returning errors from both children.
func VerifyFacility(repairRun, sandbox Child) error {
	return errors.Join(
		verifyChild("repairrun slot", RepairPackage, repairRun),
		verifyChild("sandbox slot", SandboxPackage, sandbox),
	)
}

// verifyChild accepts a child only if it exited normally with code 0, has a non-nil event
// stream, and that stream passes Verify for pkg, with errors prefixed by slot.
func verifyChild(slot, pkg string, c Child) error {
	if !c.Exit.Exited {
		return fmt.Errorf("%s: child exit result missing or child did not exit normally", slot)
	}
	if c.Exit.Code != 0 {
		return fmt.Errorf("%s: child exited with code %d", slot, c.Exit.Code)
	}
	if c.Events == nil {
		return fmt.Errorf("%s: missing test2json stream", slot)
	}
	if err := Verify(pkg, c.Events); err != nil {
		return fmt.Errorf("%s: %w", slot, err)
	}
	return nil
}

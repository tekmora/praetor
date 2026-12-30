//go:build !unix && !windows

package util

import "os/exec"

// commandBytesCleanup keeps exec.CommandContext's direct-child cancellation and WaitDelay on a
// system with neither process groups nor job objects.
func commandBytesCleanup(cmd *exec.Cmd, _ bool) (start func() error, cleanup func() error) {
	return cmd.Start, func() error { return nil }
}

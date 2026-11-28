// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/facilityverify"
	"github.com/cordanaLLM/praetor/internal/util"
)

const (
	maxFacilityLog = 4 << 20
	maxExitFile    = 32
)

func checkOrdinary(ctx context.Context, goExe, wrap string, stderr io.Writer) error {
	if strings.TrimSpace(wrap) == "" {
		return fmt.Errorf("ordinary proof requires a test wrapper")
	}
	out, err := util.RunCommandBytes(ctx, "", goExe, maxFacilityLog, "test", "-exec", wrap, "-race", "-count=1", "-json", "-run", "^"+facilityverify.OrdinaryTest+"$", facilityverify.OrdinaryPackage)
	if _, werr := stderr.Write(out.Stderr); werr != nil {
		return werr
	}
	if err != nil {
		tail := out.Stdout[max(0, len(out.Stdout)-4096):]
		if _, werr := fmt.Fprintf(stderr, "ordinary loopback control %s failed: %v\n%s\n", facilityverify.OrdinaryTest, err, tail); werr != nil {
			return werr
		}
		return fmt.Errorf("ordinary loopback control %s: %w", facilityverify.OrdinaryTest, err)
	}
	return facilityverify.Verify(facilityverify.OrdinaryPackage, bytes.NewReader(out.Stdout))
}

func checkFacility(output string) error {
	if output == "" {
		return fmt.Errorf("missing facility output directory")
	}
	repair, err := readFacilityChild(output, "repairrun")
	if err != nil {
		return err
	}
	sandbox, err := readFacilityChild(output, "sandbox")
	if err != nil {
		return err
	}
	// VerifyFacility owns the fixture checks for the repairrun and sandbox
	// children. Exit status alone is not fixture evidence.
	if err := facilityverify.VerifyFacility(repair, sandbox); err != nil {
		return fmt.Errorf("verify facility: %w", err)
	}
	return nil
}

func readFacilityChild(dir, name string) (facilityverify.Child, error) {
	var child facilityverify.Child
	exitPath := filepath.Join(dir, name+".exit")
	exit, err := readProofFile(exitPath, maxExitFile)
	if err != nil {
		return child, err
	}
	text := strings.TrimSuffix(string(exit), "\n")
	code, err := strconv.Atoi(text)
	if err != nil || code < 0 || code > 255 || strconv.Itoa(code) != text {
		return child, fmt.Errorf("%s: expected one integer and an optional newline", exitPath)
	}
	events, err := readProofFile(filepath.Join(dir, name+".events"), maxFacilityLog)
	if err != nil {
		return child, err
	}
	return facilityverify.Child{
		Events: bytes.NewReader(events),
		Exit:   facilityverify.ChildExit{Exited: true, Code: code},
	}, nil
}

// readProofFile reads one regular file that is a direct child of path's
// directory. The directory is a trusted caller-supplied location; the file is
// opened through an os.Root so the open cannot escape that directory.
func readProofFile(path string, limit int64) (data []byte, err error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() {
		closeProofHandle(root, "proof directory", &err)
		if err != nil {
			data = nil
		}
	}()
	return readProofRootFile(root, path, filepath.Base(path), limit)
}

func closeProofHandle(handle io.Closer, what string, err *error) {
	if cerr := handle.Close(); cerr != nil {
		*err = errors.Join(*err, fmt.Errorf("close %s: %w", what, cerr))
	}
}

func readProofRootFile(root *os.Root, path, name string, limit int64) (data []byte, err error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s: expected a regular file of at most %d bytes", path, limit)
	}
	// The root confines link resolution. SameFile verifies the identity of the
	// opened file, and NONBLOCK prevents a swapped-in FIFO from stalling.
	file, err := root.OpenFile(name, proofOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	defer closeProofHandle(file, "proof file", &err)
	return readOpenedProof(file, info, path, limit)
}

func readOpenedProof(file *os.File, info os.FileInfo, path string, limit int64) ([]byte, error) {
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || opened.Size() > limit || !os.SameFile(info, opened) {
		return nil, fmt.Errorf("%s: file changed or exceeded %d bytes", path, limit)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: file exceeds %d bytes", path, limit)
	}
	return data, nil
}

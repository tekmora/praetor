// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const header = "mode: atomic\n"

// stitchProfiles writes a combined coverage profile from the target and optional ordinary
// profiles to a temporary stage and renames it over profile only on success, removing the
// stage on failure.
func stitchProfiles(profile, targetProfile, ordinaryProfile string) error {
	out, err := os.CreateTemp(filepath.Dir(profile), ".coverage-*")
	if err != nil {
		return err
	}
	stage := out.Name()
	err = stitchProfilesWrite(out, targetProfile, ordinaryProfile)
	if err == nil {
		err = os.Rename(stage, profile)
	}
	if err != nil {
		return stitchProfilesDiscard(stage, err)
	}
	return nil
}

// stitchProfilesWrite fills the stage and closes it exactly once, retaining
// both the fill and the close error.
func stitchProfilesWrite(out *os.File, targetProfile, ordinaryProfile string) error {
	err := stitchProfilesFill(out, targetProfile, ordinaryProfile)
	cerr := out.Close()
	if cerr != nil {
		cerr = fmt.Errorf("closing coverage stage: %w", cerr)
	}
	return errors.Join(err, cerr)
}

// stitchProfilesFill writes the atomic header, then the target profile's blocks, requiring
// blocks from both repairrun and sandbox, then any ordinary profile's blocks, and flushes.
func stitchProfilesFill(out *os.File, targetProfile, ordinaryProfile string) error {
	w := bufio.NewWriter(out)
	if _, err := w.WriteString(header); err != nil {
		return err
	}
	var seen uint8
	if err := copyBlocks(w, &seen, targetProfile, true); err != nil {
		return err
	}
	if seen != 3 {
		return fmt.Errorf("%s: expected blocks from both repairrun and sandbox", targetProfile)
	}
	if ordinaryProfile != "" {
		if err := copyBlocks(w, &seen, ordinaryProfile, false); err != nil {
			return err
		}
	}
	return w.Flush()
}

// stitchProfilesDiscard removes an unpublished stage after a failure and keeps
// the original error. A stage that is already gone is not an error.
func stitchProfilesDiscard(stage string, cause error) error {
	rerr := os.Remove(stage)
	if rerr == nil || errors.Is(rerr, os.ErrNotExist) {
		return cause
	}
	return errors.Join(cause, fmt.Errorf("discarding coverage stage: %w", rerr))
}

// copyBlocks validates an atomic coverage profile and copies its block lines to w,
// requiring each line's source package to match the target or ordinary role and recording
// the repairrun and sandbox packages seen in target profiles.
func copyBlocks(w *bufio.Writer, seen *uint8, name string, target bool) (err error) {
	f, err := os.OpenInRoot(filepath.Dir(name), filepath.Base(name))
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("%s: closing coverage profile: %w", name, cerr))
		}
	}()
	r := bufio.NewReaderSize(f, 64*1024)
	if err = copyBlocksHeader(r, name); err != nil {
		return err
	}
	for n := 2; n < 1000002; n++ {
		line, rerr := r.ReadSlice('\n')
		if errors.Is(rerr, io.EOF) && len(line) == 0 {
			return nil
		}
		if rerr != nil {
			return fmt.Errorf("%s:%d: reading coverage block: %w", name, n, rerr)
		}
		pkg, cerr := copyBlocksClassify(line, name, n, target)
		if cerr != nil {
			return cerr
		}
		if target {
			*seen |= pkg
		}
		if _, werr := w.Write(line); werr != nil {
			return werr
		}
	}
	return fmt.Errorf("too many coverage blocks in %q", name)
}

// copyBlocksHeader requires the profile's first line to be the atomic coverage header.
func copyBlocksHeader(r *bufio.Reader, name string) error {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return fmt.Errorf("%s: expected atomic coverage header: %w", name, err)
	}
	if string(line) != header {
		return fmt.Errorf("%s: expected atomic coverage header", name)
	}
	return nil
}

// copyBlocksClassify validates one newline-terminated block line and returns
// the package bit of its source file.
func copyBlocksClassify(line []byte, name string, n int, target bool) (uint8, error) {
	body := string(line[:len(line)-1])
	m := blockLine.FindStringSubmatch(body)
	if len(m) < 3 {
		return 0, fmt.Errorf("%s:%d: invalid coverage block", name, n)
	}
	colon := strings.LastIndexByte(m[1], ':')
	if colon <= 0 {
		return 0, fmt.Errorf("%s:%d: missing coverage source path", name, n)
	}
	file := m[1][:colon]
	pkg := copyBlocksPackage(file)
	// A literal source path has only one immediate directory, so
	// these complementary checks make the source sets disjoint.
	if target != (pkg != 0) {
		return 0, fmt.Errorf("%s:%d: source %q belongs in the other profile", name, n, file)
	}
	return pkg, nil
}

// copyBlocksPackage returns 1 for a source file in the repairrun package, 2 for one in the
// sandbox package, and 0 otherwise.
func copyBlocksPackage(file string) uint8 {
	slash := strings.LastIndexByte(file, '/')
	if slash < 0 || slash >= len(file)-1 {
		return 0
	}
	switch file[:slash] {
	case dispatchRepairPkg:
		return 1
	case dispatchSandboxPkg:
		return 2
	}
	return 0
}

// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"bufio"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

// maxMergedProfiles bounds the profiles one merge reads (HISS-02).
const maxMergedProfiles = 256

// MergeProfiles writes the sum of the atomic coverage profiles inputs to out, one line per
// block. A block that several inputs hold gets the sum of their counts. An input that is missing,
// holds no block or is no atomic profile fails the merge, and out is then not written.
func MergeProfiles(out string, inputs []string) error {
	if len(inputs) == 0 || len(inputs) > maxMergedProfiles {
		return fmt.Errorf("merge of %d coverage profiles: want 1 to %d", len(inputs), maxMergedProfiles)
	}
	counts := make(map[string]uint64)
	for i := 0; i < len(inputs) && i < maxMergedProfiles; i++ {
		if err := addProfile(inputs[i], counts); err != nil {
			return fmt.Errorf("coverage profile %s: %w", inputs[i], err)
		}
	}
	return writeProfile(out, counts)
}

// addProfile adds the block counts of the atomic profile name into counts.
func addProfile(name string, counts map[string]uint64) (err error) {
	root, err := os.OpenRoot(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return readCoverageIn(root, filepath.Base(name), counts)
}

// writeProfile writes counts as an atomic profile at out, in block order, through a stage file
// that replaces out only when complete.
func writeProfile(out string, counts map[string]uint64) error {
	stage, err := os.CreateTemp(filepath.Dir(out), ".coverage-*")
	if err != nil {
		return err
	}
	w := bufio.NewWriter(stage)
	_, err = w.WriteString(header)
	keys := slices.Sorted(maps.Keys(counts))
	for i := 0; err == nil && i < len(keys); i++ {
		_, err = fmt.Fprintf(w, "%s %d\n", keys[i], counts[keys[i]])
	}
	err = errors.Join(err, w.Flush(), stage.Close())
	if err == nil {
		err = os.Rename(stage.Name(), out)
	}
	if err != nil {
		return stitchProfilesDiscard(stage.Name(), err)
	}
	return nil
}

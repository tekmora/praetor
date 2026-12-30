// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"debug/buildinfo"
	"fmt"
	"os/exec"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/flavor"
)

// gosecLoadError is one entry of a gosec report's "Golang errors": a source position whose
// package gosec could not parse, type-check or import.
type gosecLoadError struct {
	Line   int    `json:"line"`
	Column int    `json:"column"`
	Error  string `json:"error"`
}

// incompleteScan returns an error when gosec could not load every file it was given. Such a
// report says nothing about the files it lists, so neither zero findings nor findings within the
// baseline are a verdict, and a baseline recorded from it would miss their findings. The error
// names the first file, the scanner and the Go release that built it, and, where the scanner is
// too old to read the toolchain's export data, the command that installs the pinned one.
func (r gosecJSONReport) incompleteScan(scanner string) error {
	files := make([]string, 0, len(r.LoadErrors))
	for file, problems := range r.LoadErrors {
		if len(problems) > 0 {
			files = append(files, file)
		}
	}
	if len(files) == 0 {
		return nil
	}
	slices.Sort(files)
	first := r.LoadErrors[files[0]][0]
	advice := ""
	if strings.Contains(first.Error, "export data version") {
		advice = "; this scanner is older than the Go toolchain, install the pinned one: " + flavor.GosecInstallGuide
	}
	return fmt.Errorf("gosec could not load %d file(s), so its scan is incomplete and no verdict (a scanner error, not a finding): %s:%d:%d: %s; scanner: %s%s",
		len(files), files[0], first.Line, first.Column, first.Error, scanner, advice)
}

// describeGosec names the program of scanner, its version and the Go release that built it.
func describeGosec(scanner string) string {
	path, err := exec.LookPath(scanner)
	if err != nil {
		return fmt.Sprintf("unknown (%v)", err)
	}
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("%s (build unknown: %v)", path, err)
	}
	return fmt.Sprintf("%s %s built with %s", path, info.Main.Version, info.GoVersion)
}

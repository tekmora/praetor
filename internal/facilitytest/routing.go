// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/util"
)

const routingModule = gomanifest.EngineModulePath

// planPackages resolves selectors into ordinary packages and reports whether both facility
// packages are targeted, returning an error for listing failures or an invalid facility
// selection.
func planPackages(ctx context.Context, goExe string, selectors []string, full bool, stderr io.Writer) ([]string, bool, error) {
	// Exact import paths are already resolved. Ambient Go build tags may be necessary
	// to load one of these ordinary packages, so let the ordinary command load it.
	if !full && routingExactOrdinary(selectors) {
		return selectors, false, nil
	}
	targets, err := listCleanTargets(ctx, goExe, selectors, stderr)
	if err != nil {
		return nil, false, err
	}
	ordinary, err := listAmbientPackages(ctx, goExe, selectors, targets, full, stderr)
	if err != nil {
		return nil, false, err
	}
	if err := checkTargetSelection(targets, full); err != nil {
		return nil, false, err
	}
	return ordinary, targets == 3, nil
}

// goListPackageArgs builds go list arguments that pin one-ImportPath-per-line package output
// regardless of ambient GOFLAGS or GOENV settings.
func goListPackageArgs(find, tolerateErrors bool, selectors []string) []string {
	args := []string{
		"list",
		"-f={{.ImportPath}}",
		"-json=false",
		"-m=false",
		"-deps=false",
		"-test=false",
		"-export=false",
		"-compiled=false",
		"-u=false",
		"-versions=false",
		"-retracted=false",
		"-reuse=",
		fmt.Sprintf("-find=%t", find),
		fmt.Sprintf("-e=%t", tolerateErrors),
		"--",
	}
	return append(args, selectors...)
}

// listCleanTargets identifies which facility packages selectors match when GOFLAGS is cleared
// and GOENV is disabled, without requiring build-tag-gated ordinary packages to load.
func listCleanTargets(ctx context.Context, goExe string, selectors []string, stderr io.Writer) (uint8, error) {
	clean := util.FilterEnvironment(ChildEnvironment(), func(name string) bool { return name == "GOFLAGS" || name == "GOENV" })
	cleanCtx, err := util.WithCommandEnvironment(ctx, append(clean, "GOFLAGS=", "GOENV=off"))
	if err != nil {
		return 0, err
	}
	var out, errBuf bytes.Buffer
	if err := dispatchCommand(cleanCtx, goExe, goListPackageArgs(true, true, selectors), &out, &errBuf); err != nil {
		if _, werr := stderr.Write(errBuf.Bytes()); werr != nil {
			return 0, errors.Join(err, werr)
		}
		return 0, err
	}
	_, targets := routingSplit(splitCleanLines(out.String()))
	return targets, nil
}

// splitCleanLines splits newline-delimited go list output into trimmed lines, returning nil
// for blank output.
func splitCleanLines(raw string) []string {
	text := strings.TrimSpace(raw)
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	return lines
}

// listAmbientPackages lists packages under ambient Go settings and errors if they change
// facility package membership from the clean listing.
func listAmbientPackages(ctx context.Context, goExe string, selectors []string, targets uint8, full bool, stderr io.Writer) ([]string, error) {
	if targets != 0 || full {
		if err := checkDispatchGoFlags(ctx, goExe, stderr); err != nil {
			return nil, err
		}
	}
	ambient, err := listDispatchPackages(ctx, goExe, selectors, stderr)
	if err != nil {
		return nil, err
	}
	ordinary, ambientTargets := routingSplit(ambient)
	if targets != ambientTargets {
		return nil, fmt.Errorf("ambient Go settings change fixture package membership")
	}
	return ordinary, nil
}

// checkTargetSelection returns an error unless both facility packages are selected or
// neither, and rejects a full gate with neither.
func checkTargetSelection(targets uint8, full bool) error {
	if targets == 1 || targets == 2 || (full && targets == 0) {
		return fmt.Errorf("selection must include both facility packages or neither; full gate requires both")
	}
	return nil
}

// routingSplit separates the repair and sandbox facility packages, returned as a bitmask,
// from the ordinary packages.
func routingSplit(pkgs []string) (ordinary []string, targets uint8) {
	for _, pkg := range pkgs {
		switch pkg {
		case dispatchRepairPkg:
			targets |= 1
		case dispatchSandboxPkg:
			targets |= 2
		default:
			ordinary = append(ordinary, pkg)
		}
	}
	return ordinary, targets
}

// routingExactOrdinary reports whether selectors is a non-empty list of unique, clean,
// non-facility module import paths without wildcards.
func routingExactOrdinary(selectors []string) bool {
	if len(selectors) == 0 {
		return false
	}
	seen := make(map[string]bool, len(selectors))
	for _, s := range selectors {
		if seen[s] || !isExactOrdinaryImport(s) {
			return false
		}
		seen[s] = true
	}
	return true
}

// isExactOrdinaryImport reports whether s is a canonical non-facility package import path
// within routingModule.
func isExactOrdinaryImport(s string) bool {
	if s == "" || path.Clean(s) != s || strings.Contains(s, "...") {
		return false
	}
	if s != routingModule && !strings.HasPrefix(s, routingModule+"/") {
		return false
	}
	return s != dispatchRepairPkg && s != dispatchSandboxPkg
}

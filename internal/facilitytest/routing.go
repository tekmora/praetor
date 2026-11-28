// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

package facilitytest

import (
	"context"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/util"
)

const routingModule = gomanifest.EngineModulePath

func planPackages(ctx context.Context, goExe string, selectors []string, full bool, stderr io.Writer) ([]string, bool, error) {
	// Exact import paths are already resolved. Ambient Go build tags may be necessary
	// to load one of these ordinary packages, so let the ordinary command load it.
	if !full && routingExactOrdinary(selectors, selectors) {
		return selectors, false, nil
	}
	pkgs, err := listCleanPackages(ctx, goExe, selectors, stderr)
	if err != nil {
		return nil, false, err
	}
	ordinary, targets := routingSplit(pkgs)
	if !full && targets == 0 && routingExactOrdinary(selectors, pkgs) {
		return ordinary, false, nil
	}
	ordinary, err = listAmbientPackages(ctx, goExe, selectors, targets, full, stderr)
	if err != nil {
		return nil, false, err
	}
	if err := checkTargetSelection(targets, full); err != nil {
		return nil, false, err
	}
	return ordinary, targets == 3, nil
}

func listCleanPackages(ctx context.Context, goExe string, selectors []string, stderr io.Writer) ([]string, error) {
	clean := util.FilterEnvironment(ChildEnvironment(), func(name string) bool { return name == "GOFLAGS" || name == "GOENV" })
	cleanCtx, err := util.WithCommandEnvironment(ctx, append(clean, "GOFLAGS=", "GOENV=off"))
	if err != nil {
		return nil, err
	}
	return listDispatchPackages(cleanCtx, goExe, selectors, stderr)
}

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

func checkTargetSelection(targets uint8, full bool) error {
	if targets == 1 || targets == 2 || (full && targets == 0) {
		return fmt.Errorf("selection must include both facility packages or neither; full gate requires both")
	}
	return nil
}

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

func routingExactOrdinary(selectors, pkgs []string) bool {
	if len(selectors) == 0 {
		return false
	}
	listed := make(map[string]bool, len(pkgs))
	for _, pkg := range pkgs {
		listed[pkg] = true
	}
	for _, s := range selectors {
		if !listed[s] || path.Clean(s) != s || strings.Contains(s, "...") ||
			(s != routingModule && !strings.HasPrefix(s, routingModule+"/")) ||
			s == dispatchRepairPkg || s == dispatchSandboxPkg {
			return false
		}
		delete(listed, s)
	}
	return len(listed) == 0
}

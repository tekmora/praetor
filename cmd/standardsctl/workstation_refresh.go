package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/workstation"
)

// runWorkstationRefresh is `workstation install --if-stale`: it refreshes an existing install
// from --source only when workstation.Refresh finds it lagging on the update branch, and
// otherwise prints why it installed nothing. A post-merge hook or a scheduler runs it after
// every change (BUG-1004). Whenever the run reached the operator settings (an install
// manifest exists and --source is the engine's checkout), it also reconciles the declared
// controller checkout into the clients' user-level settings, refreshed or not: the step is
// idempotent, so a run changes a client's settings only when they lag the declaration. The
// declaration is read from the settings documents the manifest recorded, each pinned by its
// digest: after an edit, a run that relies on the manifest stops at config.ErrSettingsChanged
// before the step and names the repair, `workstation install --source <engine checkout>
// --workstation-config <document>`, which records the edited document and applies it.
func runWorkstationRefresh(ctx context.Context, settings operatorSettingsFlags, sourceFlag, binDirFlag, homeFlag string) error {
	if sourceFlag == "" {
		return errors.New("workstation install: --source is required")
	}
	checkout, err := filepath.Abs(sourceFlag)
	if err != nil {
		return fmt.Errorf("workstation install: resolve --source: %w", err)
	}
	binDir, err := absOrEmpty(binDirFlag)
	if err != nil {
		return fmt.Errorf("workstation install: resolve --bin-dir: %w", err)
	}
	manifestPath, err := refreshManifestPath(settings.manifest)
	if err != nil {
		return err
	}
	var loaded *config.OperatorSettings
	result, err := workstation.Refresh(ctx, workstation.RefreshOptions{
		Install: workstation.Options{Checkout: checkout, BinDir: binDir, ManifestPath: manifestPath},
		Module:  engineBuild().Module,
		Select:  refreshSelector(settings, &loaded),
	})
	if err != nil {
		return err
	}
	report := workstationRefreshReport{RefreshResult: result}
	var reconcileErr error
	if loaded != nil {
		report.ControllerEnv, reconcileErr = reconcileControllerEnv(ctx, *loaded, homeFlag, manifestPath, time.Now())
	}
	return errors.Join(printJSON(report), reconcileErr)
}

// workstationRefreshReport is a refresh result with the controller-environment step appended.
type workstationRefreshReport struct {
	workstation.RefreshResult
	ControllerEnv *controllerEnvReport `json:"controller_env,omitempty"`
}

// refreshManifestPath absolutizes an explicit --manifest, or selects the default install
// manifest through installManifestPath, which tests replace.
func refreshManifestPath(flagValue string) (string, error) {
	if flagValue != "" {
		path, err := filepath.Abs(flagValue)
		if err != nil {
			return "", fmt.Errorf("workstation install: resolve --manifest: %w", err)
		}
		return path, nil
	}
	path, err := installManifestPath()
	if err != nil {
		return "", fmt.Errorf("workstation install: resolve default manifest path: %w", err)
	}
	return path, nil
}

// refreshSelector selects a refresh's update branch and settings documents: an explicit
// --fleet-config or --workstation-config, else the document the install manifest recorded
// (loadWorkstationSettings). A refresh reinstalls what was installed, so it records the same
// documents again unless a flag names another. When loaded is not nil it receives the settings
// the selector read, so the caller can reconcile them.
func refreshSelector(flags operatorSettingsFlags, loaded **config.OperatorSettings) workstation.SettingsSelector {
	return func(ctx context.Context, manifestPath string) (workstation.RefreshSettings, error) {
		selection, settings, err := loadWorkstationSettings(ctx, flags, manifestPath)
		if err != nil {
			return workstation.RefreshSettings{}, err
		}
		if loaded != nil {
			*loaded = &settings
		}
		return workstation.RefreshSettings{Branch: settings.Update.Branch,
			Fleet: selection.Fleet, Workstation: selection.Workstation}, nil
	}
}

// loadWorkstationSettings selects the settings documents of a workstation run (the explicit
// flags, else the install manifest, config.SelectOperatorSettings without the environment) and
// loads the operator settings they carry.
func loadWorkstationSettings(ctx context.Context, flags operatorSettingsFlags, manifestPath string) (config.SettingsSelection, config.OperatorSettings, error) {
	fleet, err := absOrEmpty(flags.fleet)
	if err != nil {
		return config.SettingsSelection{}, config.OperatorSettings{}, fmt.Errorf("resolve --fleet-config: %w", err)
	}
	workstationDoc, err := absOrEmpty(flags.workstation)
	if err != nil {
		return config.SettingsSelection{}, config.OperatorSettings{}, fmt.Errorf("resolve --workstation-config: %w", err)
	}
	selection, err := config.SelectOperatorSettings(ctx, config.SettingsRequest{
		FleetFlag: fleet, WorkstationFlag: workstationDoc, ManifestPath: manifestPath,
	})
	if err != nil {
		return config.SettingsSelection{}, config.OperatorSettings{}, err
	}
	settings, err := config.LoadOperatorSettings(ctx, selection)
	return selection, settings, err
}

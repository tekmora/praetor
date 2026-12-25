package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/cordanaLLM/praetor/internal/clientsetup"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/workstation"
)

const workstationUsage = "usage: workstation install --source PATH [--bin-dir PATH] [--manifest PATH] [--if-stale] " +
	"[--fleet-config PATH] [--workstation-config PATH] [--home PATH] | " +
	"workstation status [--source PATH] [--bin-dir PATH] [--manifest PATH] [--home PATH]"

// workstationTimeout bounds a workstation install or status run, including the build.
const workstationTimeout = 5 * time.Minute

func runWorkstation(args []string) error {
	if len(args) < 1 {
		return errors.New(workstationUsage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), workstationTimeout)
	defer cancel()
	switch args[0] {
	case "install":
		return runWorkstationInstall(ctx, args[1:])
	case "status":
		return runWorkstationStatus(ctx, args[1:])
	case "help", "-h", "--help":
		fmt.Println(workstationUsage)
		return nil
	default:
		return fmt.Errorf("unknown workstation subcommand %q\n%s", args[0], workstationUsage)
	}
}

func runWorkstationInstall(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("workstation install", flag.ContinueOnError)
	source := fs.String("source", "", "Checkout to build the engine binaries and tribunusctl from (required)")
	binDir := fs.String("bin-dir", "", "Destination directory (default: update.bin_dir, else the per-OS default)")
	manifest := fs.String("manifest", "", "Install manifest path (default: the per-user configuration directory)")
	fleetConfig := fs.String("fleet-config", "", "Fleet settings document; recorded into the install manifest")
	workstationConfig := fs.String("workstation-config", "", "Workstation settings document; recorded into the install manifest")
	ifStale := fs.Bool("if-stale", false, "Refresh only an existing install that lags --source on the update branch; otherwise report why not")
	home := fs.String("home", "", "Home directory the clients' user-level settings are resolved under for hooks.controller_checkout (default: $HOME)")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("workstation install accepts no positional arguments")
	}
	if *ifStale {
		return runWorkstationRefresh(ctx, operatorSettingsFlags{fleet: *fleetConfig, workstation: *workstationConfig, manifest: *manifest}, *source, *binDir, *home)
	}
	opts, err := resolveInstallOptions(ctx, *source, *binDir, *manifest, *fleetConfig, *workstationConfig)
	if err != nil {
		return err
	}
	result, err := workstation.Install(ctx, opts)
	if err != nil {
		return err
	}
	return reportWorkstationInstall(ctx, result, operatorSettingsFlags{fleet: *fleetConfig, workstation: *workstationConfig}, *home)
}

// workstationInstallReport is an install result with the controller-environment step appended.
type workstationInstallReport struct {
	workstation.Result
	ControllerEnv *controllerEnvReport `json:"controller_env,omitempty"`
}

// reportWorkstationInstall reconciles the declared controller checkout into the clients'
// user-level settings (hooks.controller_checkout, reconcileControllerEnv) from the settings
// the install just recorded, then prints the install result with that step's report. A
// failed step prints its rows and returns the error, so the install never reads as clean. The
// step runs under its own bound, not what the build left of the install's (controllerEnvStepContext):
// the binaries are in place by then, and an expired install deadline must not turn the step into
// a failure that touched nothing.
func reportWorkstationInstall(ctx context.Context, result workstation.Result, flags operatorSettingsFlags, homeFlag string) error {
	loadCtx, cancel := controllerEnvStepContext(ctx)
	defer cancel()
	_, settings, err := loadWorkstationSettings(loadCtx, flags, result.ManifestPath)
	if err != nil {
		return errors.Join(printJSON(result), fmt.Errorf("workstation install: load settings for the controller environment: %w", err))
	}
	report := workstationInstallReport{Result: result}
	var reconcileErr error
	report.ControllerEnv, reconcileErr = reconcileControllerEnv(ctx, settings, homeFlag, result.ManifestPath, time.Now())
	return errors.Join(printJSON(report), reconcileErr)
}

func resolveInstallOptions(ctx context.Context, sourceFlag, binDirFlag, manifestFlag, fleetFlag, workstationFlag string) (workstation.Options, error) {
	if sourceFlag == "" {
		return workstation.Options{}, errors.New("workstation install: --source is required")
	}
	checkout, err := filepath.Abs(sourceFlag)
	if err != nil {
		return workstation.Options{}, fmt.Errorf("workstation install: resolve --source: %w", err)
	}
	settings, err := loadInstallSettings(ctx, checkout, fleetFlag, workstationFlag)
	if err != nil {
		return workstation.Options{}, err
	}
	binDir, err := resolveInstallBinDir(binDirFlag, settings)
	if err != nil {
		return workstation.Options{}, err
	}
	manifestPath, err := absOrEmpty(manifestFlag)
	if err != nil {
		return workstation.Options{}, fmt.Errorf("workstation install: resolve --manifest: %w", err)
	}
	return workstation.Options{
		Checkout: checkout, BinDir: binDir, ManifestPath: manifestPath,
		FleetSettings:       settingsDocumentFlag(fleetFlag),
		WorkstationSettings: settingsDocumentFlag(workstationFlag),
	}, nil
}

// absOrEmpty absolutizes a possibly-relative flag value, and leaves an unset flag ("")
// alone so the callee's own default (the per-user configuration directory) still applies.
func absOrEmpty(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	return filepath.Abs(path)
}

// loadInstallSettings resolves the fleet/workstation layered policy documents (section 6.1)
// only when at least one is named: a plain `workstation install --source .` with neither
// flag needs no settings document and no manifest at Root/.standards.yaml.
func loadInstallSettings(ctx context.Context, root, fleetFlag, workstationFlag string) (config.OperatorSettings, error) {
	if fleetFlag == "" && workstationFlag == "" {
		return config.DefaultOperatorSettings(), nil
	}
	policy, err := config.LoadEffectivePolicyContext(ctx, config.EffectiveOptions{
		Root: root, FleetPath: fleetFlag, WorkstationPath: workstationFlag,
	})
	if err != nil {
		return config.OperatorSettings{}, fmt.Errorf("workstation install: load settings: %w", err)
	}
	return policy.OperatorSettings(), nil
}

// resolveInstallBinDir follows section 6.1's order for the one host path install itself
// resolves: the explicit flag, then the loaded update.bin_dir setting, then the per-OS
// default (C1, internal/clientsetup/roots.go).
func resolveInstallBinDir(explicit string, settings config.OperatorSettings) (string, error) {
	if explicit != "" {
		return filepath.Abs(explicit)
	}
	if settings.Update.BinDir != "" {
		return settings.Update.BinDir, nil
	}
	home, err := resolveHomeSubdir("", "--bin-dir")
	if err != nil {
		return "", fmt.Errorf("workstation install: %w", err)
	}
	return clientsetup.Locate(clientsetup.LocationBinDir, hostClientEnv(home, false))
}

func settingsDocumentFlag(path string) config.SettingsDocument {
	abs, err := absOrEmpty(path)
	if abs == "" || err != nil {
		return config.SettingsDocument{Origin: config.SettingsNotConfigured}
	}
	return config.SettingsDocument{Path: abs, Origin: config.SettingsFromFlag}
}

func runWorkstationStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("workstation status", flag.ContinueOnError)
	source := fs.String("source", "", "Checkout to compare the installed commit against (optional)")
	binDir := fs.String("bin-dir", "", "Bin directory to check for an installation lock (default: the manifest's own bin_dir)")
	manifest := fs.String("manifest", "", "Install manifest path (default: the per-user configuration directory)")
	homeFlag := fs.String("home", "", "Workstation home directory for per-client root resolution (default: $HOME)")
	if _, err := parseInterspersed(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("workstation status accepts no positional arguments")
	}
	opts, err := resolveStatusOptions(*source, *binDir, *manifest, *homeFlag)
	if err != nil {
		return err
	}
	report, err := workstation.Status(ctx, opts)
	if err != nil {
		return err
	}
	return printJSON(report)
}

func resolveStatusOptions(sourceFlag, binDirFlag, manifestFlag, homeFlag string) (workstation.StatusOptions, error) {
	var opts workstation.StatusOptions
	var err error
	if opts.Checkout, err = absOrEmpty(sourceFlag); err != nil {
		return workstation.StatusOptions{}, fmt.Errorf("workstation status: resolve --source: %w", err)
	}
	if opts.BinDir, err = absOrEmpty(binDirFlag); err != nil {
		return workstation.StatusOptions{}, fmt.Errorf("workstation status: resolve --bin-dir: %w", err)
	}
	if opts.ManifestPath, err = absOrEmpty(manifestFlag); err != nil {
		return workstation.StatusOptions{}, fmt.Errorf("workstation status: resolve --manifest: %w", err)
	}
	home, err := resolveHomeSubdir(homeFlag, "--home")
	if err != nil {
		return workstation.StatusOptions{}, fmt.Errorf("workstation status: %w", err)
	}
	opts.ClientEnv = hostClientEnv(home, homeFlag != "")
	return opts, nil
}

// printJSON writes value as one line of JSON to stdout, the convention
// cmd/standardsctl/clients_capabilities.go and cmd/standardsctl/operational.go both use for
// a machine-readable report.
func printJSON(value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode workstation report: %w", err)
	}
	data = append(data, '\n')
	_, err = os.Stdout.Write(data)
	return err
}

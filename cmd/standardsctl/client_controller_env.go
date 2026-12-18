package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/cordanaLLM/praetor/internal/clientsetup"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
)

// Statuses of one client row and of the whole report. A client without a documented
// user-level environment setting is always listed, as controllerEnvUnsupported with its
// finding and source, never skipped.
const (
	controllerEnvUndeclared  = "undeclared"
	controllerEnvConfigured  = "configured"
	controllerEnvUnchanged   = "unchanged"
	controllerEnvPlanned     = "planned"
	controllerEnvDrifted     = "drifted"
	controllerEnvUnsupported = "unsupported"
	controllerEnvFailed      = "failed"

	controllerEnvPlan   = "plan"
	controllerEnvApply  = "apply"
	controllerEnvVerify = "verify"

	// controllerEnvTimeout bounds one projection run over every supported client.
	controllerEnvTimeout = 30 * time.Second
)

// controllerEnvRow is the outcome for one known client.
type controllerEnvRow struct {
	Client string `json:"client"`
	Status string `json:"status"`
	Target string `json:"target,omitempty"`
	Backup string `json:"backup,omitempty"`
	Detail string `json:"detail,omitempty"`
	Source string `json:"source,omitempty"`
}

// controllerEnvReport is the machine-readable result of one projection run.
type controllerEnvReport struct {
	Version  int                `json:"version"`
	Variable string             `json:"variable"`
	Status   string             `json:"status"`
	Clients  []controllerEnvRow `json:"clients,omitempty"`
}

// controllerEnvRun is one projection run: what to do, the declared checkout, the host the
// user-level settings are resolved on, and where each client's retained plan and backup go.
type controllerEnvRun struct {
	action   string
	checkout string
	env      clientsetup.Env
	outDir   func(clientsetup.Client) (string, error)
}

// report projects the declared checkout into every supported client's user-level settings
// and lists the unsupported clients with their finding. It never writes for an undeclared
// checkout. The error joins every client failure; the report still lists each row.
func (r controllerEnvRun) report(ctx context.Context) (controllerEnvReport, error) {
	report := controllerEnvReport{Version: 1, Variable: clientsetup.ControllerEnvName, Status: controllerEnvUndeclared}
	if r.checkout == "" {
		return report, nil
	}
	var failures []error
	drifted := 0
	for _, support := range clientsetup.ControllerEnvSupports() {
		row, err := r.row(ctx, support)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", support.Client, err))
			if row.Status == controllerEnvDrifted {
				drifted++
			} else {
				row.Status = controllerEnvFailed
			}
			row.Detail = err.Error()
		}
		report.Clients = append(report.Clients, row)
	}
	report.Status = controllerEnvConfigured
	switch {
	case len(failures) > drifted:
		report.Status = controllerEnvFailed
	case drifted > 0:
		report.Status = controllerEnvDrifted
	case r.action == controllerEnvPlan:
		report.Status = controllerEnvPlanned
	}
	return report, errors.Join(failures...)
}

// row handles one client: an unsupported one is listed, a supported one is planned against
// its current file and then planned, applied or verified.
func (r controllerEnvRun) row(ctx context.Context, support clientsetup.EnvSupport) (controllerEnvRow, error) {
	row := controllerEnvRow{Client: string(support.Client), Source: support.Source}
	if !support.Supported {
		row.Status, row.Detail = controllerEnvUnsupported, support.Detail
		return row, nil
	}
	root, err := clientsetup.Root(support.Client, clientsetup.ScopeGlobal, r.env)
	if err != nil {
		return row, fmt.Errorf("resolve settings root: %w", err)
	}
	row.Target = filepath.Join(root, support.File)
	before, exists, err := contextopt.ObserveSnapshot(ctx, row.Target)
	if err != nil {
		return row, fmt.Errorf("observe settings: %w", err)
	}
	plan, err := clientsetup.PlanControllerEnv(ctx, support.Client, before, r.checkout)
	if err != nil {
		return row, err
	}
	plan.Target = row.Target
	return r.act(ctx, row, plan, before, exists)
}

// act carries out the run's action for one planned client. A verify that finds drift, and an
// apply that cannot publish, return an error after the row says why.
func (r controllerEnvRun) act(ctx context.Context, row controllerEnvRow, plan *clientsetup.Plan, before []byte, exists bool) (controllerEnvRow, error) {
	if r.action == controllerEnvVerify {
		row.Status = controllerEnvConfigured
		if plan.Changed {
			row.Status = controllerEnvDrifted
			return row, errors.New("user-level settings do not carry " + clientsetup.ControllerEnvName)
		}
		return row, nil
	}
	if r.action == controllerEnvApply && !plan.Changed {
		row.Status = controllerEnvUnchanged
		return row, nil
	}
	out, err := r.outDir(plan.Client)
	if err != nil {
		return row, err
	}
	row.Backup = out
	if r.action == controllerEnvPlan {
		row.Status = controllerEnvPlanned
		return row, writeClientPlanTo(ctx, io.Discard, out, plan)
	}
	row.Status = controllerEnvConfigured
	return row, publishClientPlanTo(ctx, io.Discard, plan, row.Target, out, before, exists)
}

// lazyControllerEnvOut returns the per-client directory below base, creating base (a new
// private directory; with parents set also its missing parents) on first use, so a run that
// changes nothing leaves nothing behind.
func lazyControllerEnvOut(ctx context.Context, base string, parents bool) func(clientsetup.Client) (string, error) {
	created := false
	return func(client clientsetup.Client) (string, error) {
		if !created {
			if err := createControllerEnvBase(ctx, base, parents); err != nil {
				return "", err
			}
			created = true
		}
		return filepath.Join(base, string(client)), nil
	}
}

// createControllerEnvBase makes base as a new directory the owner alone can use; an existing
// one is refused, so a run never mixes its backups with another's.
func createControllerEnvBase(ctx context.Context, base string, parents bool) error {
	if parents {
		if err := contextopt.EnsureDirectory(ctx, filepath.Dir(base), 0o700); err != nil {
			return fmt.Errorf("create controller environment backup parent: %w", err)
		}
	}
	// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission -- a private backup directory needs the owner search bit; 0o700 is least privilege
	if err := os.Mkdir(base, 0o700); err != nil {
		return fmt.Errorf("create controller environment backup directory: %w", err)
	}
	return nil
}

type controllerEnvOptions struct {
	action, home, out string
	settings          *operatorSettingsFlags
}

const controllerEnvUsage = "usage: praetorctl clients controller-env <plan|apply|verify> [--fleet-config=<path>] [--workstation-config=<path>] [--manifest=<path>] [--home=<path>] [--out=<new-directory>]"

func parseControllerEnvOptions(args []string) (controllerEnvOptions, error) {
	if len(args) == 0 || args[0] != controllerEnvPlan && args[0] != controllerEnvApply && args[0] != controllerEnvVerify {
		return controllerEnvOptions{}, errors.New(controllerEnvUsage)
	}
	opts := controllerEnvOptions{action: args[0]}
	flags := flag.NewFlagSet("clients controller-env "+opts.action, flag.ContinueOnError)
	opts.settings = registerOperatorSettingsFlags(flags)
	flags.StringVar(&opts.home, "home", "", "Home directory the clients' user-level settings are resolved under (default: $HOME)")
	flags.StringVar(&opts.out, "out", "", "New private plan and backup directory")
	if _, err := parseInterspersed(flags, args[1:]); err != nil {
		return controllerEnvOptions{}, err
	}
	switch {
	case flags.NArg() != 0:
		return controllerEnvOptions{}, errors.New("clients controller-env accepts no positional arguments")
	case opts.action != controllerEnvVerify && opts.out == "":
		return controllerEnvOptions{}, errors.New("plan and apply require --out")
	case opts.action == controllerEnvVerify && opts.out != "":
		return controllerEnvOptions{}, errors.New("verify does not accept --out")
	}
	return opts, nil
}

// runClientControllerEnv is `clients controller-env`: it renders hooks.controller_checkout
// into the user-level settings of each client that documents an environment setting, through
// the same snapshot, backup, compare-and-swap and readback path as the other client settings.
func runClientControllerEnv(args []string) error {
	opts, err := parseControllerEnvOptions(args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), controllerEnvTimeout)
	defer cancel()
	settings, err := opts.settings.load(ctx)
	if err != nil {
		return err
	}
	home, err := resolveHomeSubdir(opts.home, "--home")
	if err != nil {
		return fmt.Errorf("clients controller-env: %w", err)
	}
	run := controllerEnvRun{action: opts.action, checkout: settings.Hooks.ControllerCheckout, env: hostClientEnv(home, opts.home != "")}
	if opts.action != controllerEnvVerify {
		out, err := filepath.Abs(opts.out)
		if err != nil {
			return fmt.Errorf("clients controller-env: resolve --out: %w", err)
		}
		run.outDir = lazyControllerEnvOut(ctx, out, false)
	}
	report, runErr := run.report(ctx)
	return errors.Join(printJSON(report), runErr)
}

// reconcileControllerEnv is the workstation install and refresh step: it applies the declared
// checkout to every supported client's user-level settings, retaining a backup below
// <manifest directory>/controller-env/<UTC time> only when a file changes. An undeclared
// checkout returns a nil report.
func reconcileControllerEnv(ctx context.Context, settings config.OperatorSettings, homeFlag, manifestPath string, now time.Time) (*controllerEnvReport, error) {
	if settings.Hooks.ControllerCheckout == "" {
		return nil, nil
	}
	home, err := resolveHomeSubdir(homeFlag, "--home")
	if err != nil {
		return nil, fmt.Errorf("controller environment: %w", err)
	}
	base := filepath.Join(filepath.Dir(manifestPath), "controller-env", now.UTC().Format("20060102T150405Z"))
	run := controllerEnvRun{action: controllerEnvApply, checkout: settings.Hooks.ControllerCheckout,
		env: hostClientEnv(home, homeFlag != ""), outDir: lazyControllerEnvOut(ctx, base, true)}
	report, err := run.report(ctx)
	return &report, err
}

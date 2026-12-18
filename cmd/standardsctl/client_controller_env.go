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

	"github.com/cordanaLLM/praetor/internal/agenthook"
	"github.com/cordanaLLM/praetor/internal/clientsetup"
	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// Statuses of one client row and of the whole report. A client without a documented
// user-level environment setting is always listed, as controllerEnvUnsupported with its
// finding and source, never skipped. A settings file or folder that is a symlink is never
// written through: a workstation run lists it as controllerEnvRefused with the manual step and
// keeps its exit code, `clients controller-env` reports it as controllerEnvFailed.
const (
	controllerEnvUndeclared  = "undeclared"
	controllerEnvConfigured  = "configured"
	controllerEnvUnchanged   = "unchanged"
	controllerEnvPlanned     = "planned"
	controllerEnvDrifted     = "drifted"
	controllerEnvUnsupported = "unsupported"
	controllerEnvFailed      = "failed"
	controllerEnvRefused     = "refused"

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
	Version  int    `json:"version"`
	Variable string `json:"variable"`
	Status   string `json:"status"`
	// Notice names why the declared checkout can never match a session's repository root
	// (agenthook.DeclarationNotice); the run still projects it.
	Notice  string             `json:"notice,omitempty"`
	Clients []controllerEnvRow `json:"clients,omitempty"`
}

// controllerEnvRun is one projection run: what to do, the declared checkout, the host the
// user-level settings are resolved on, and where each client's retained plan and backup go
// (outDir takes the client and its settings file, and refuses a directory that overlaps it).
type controllerEnvRun struct {
	action   string
	checkout string
	env      clientsetup.Env
	outDir   func(client clientsetup.Client, settingsFile string) (string, error)
	// statedRefusal makes a settings path the engine refuses to write through (a symlink) a
	// listed controllerEnvRefused row that leaves the run's error nil, so a workstation install
	// keeps its exit code; unset, the refusal is an error like any other failed row.
	statedRefusal bool
}

// report projects the declared checkout into every supported client's user-level settings
// and lists the unsupported clients with their finding. It never writes for an undeclared
// checkout. The error joins every client failure; the report still lists each row.
func (r controllerEnvRun) report(ctx context.Context) (controllerEnvReport, error) {
	report := controllerEnvReport{Version: 1, Variable: clientsetup.ControllerEnvName, Status: controllerEnvUndeclared}
	if r.checkout == "" {
		return report, nil
	}
	report.Notice = agenthook.DeclarationNotice(ctx, r.checkout)
	var failures []error
	for _, support := range clientsetup.ControllerEnvSupports() {
		row, err := r.row(ctx, support)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", support.Client, err))
			if row.Status != controllerEnvDrifted {
				row.Status = controllerEnvFailed
			}
			row.Detail = err.Error()
		}
		report.Clients = append(report.Clients, row)
	}
	report.Status = r.reportStatus(report.Clients, len(failures))
	return report, errors.Join(failures...)
}

// reportStatus is the status of a whole run: failed when a row failed for any reason but drift,
// else drifted, else refused, else planned or configured by the action.
func (r controllerEnvRun) reportStatus(rows []controllerEnvRow, failures int) string {
	drifted, refused := 0, 0
	for _, row := range rows {
		switch row.Status {
		case controllerEnvDrifted:
			drifted++
		case controllerEnvRefused:
			refused++
		}
	}
	switch {
	case failures > drifted:
		return controllerEnvFailed
	case drifted > 0:
		return controllerEnvDrifted
	case refused > 0:
		return controllerEnvRefused
	case r.action == controllerEnvPlan:
		return controllerEnvPlanned
	}
	return controllerEnvConfigured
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
	link, err := symlinkedSettings(ctx, row.Target)
	if err != nil {
		return row, fmt.Errorf("observe settings: %w", err)
	}
	if link != "" {
		return r.refuseSymlink(row, link)
	}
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

// symlinkedSettings returns the symlink among a settings file and the folder that holds it, ""
// when neither is one. The engine's read and replace refuse both (a symlink as the leaf or as
// the confinement root), so the refusal is named here before either is tried.
func symlinkedSettings(ctx context.Context, target string) (string, error) {
	for _, path := range [...]string{target, filepath.Dir(target)} {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		info, err := os.Lstat(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			return "", err
		case info.Mode()&os.ModeSymlink != 0:
			return path, nil
		}
	}
	return "", nil
}

// replaceFileLink and replaceFolderLink are the replacement step the refusal names for a
// symlinked settings file and for a symlinked folder that holds it. The controller-checkout
// guide carries both texts: a regular file in the place of a symlinked folder would leave no
// settings.json behind, so the two cases are not one step.
const (
	replaceFileLink   = "replace the symlink with a regular file holding that content"
	replaceFolderLink = "replace the symlink with a regular folder holding settings.json"
)

// symlinkRecovery names the manual step for the symlink at link of the settings file target:
// the file case edits the file the link points to, the folder case edits settings.json inside
// the folder it points to.
func symlinkRecovery(target, link, checkout string) string {
	setting := clientsetup.ControllerEnvName + "=" + checkout
	if link == target {
		return fmt.Sprintf("set %s in the env member of the file it points to by hand, or %s", setting, replaceFileLink)
	}
	return fmt.Sprintf("set %s in the env member of settings.json inside the folder it points to by hand, or %s", setting, replaceFolderLink)
}

// refuseSymlink answers a settings path that is a symlink, the settings file or the folder that
// holds it (symlinkedSettings tests those two paths and no component above them): nothing is
// written, and the row states why and the manual step of that case. A run with statedRefusal
// lists the row as refused and returns no error; any other run returns the same text as an error.
func (r controllerEnvRun) refuseSymlink(row controllerEnvRow, link string) (controllerEnvRow, error) {
	row.Detail = fmt.Sprintf("%s is a symlink and the engine never writes through one; %s", link, symlinkRecovery(row.Target, link, r.checkout))
	if r.statedRefusal {
		row.Status = controllerEnvRefused
		return row, nil
	}
	return row, errors.New(row.Detail)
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
	out, err := r.outDir(plan.Client, row.Target)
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
// changes nothing leaves nothing behind. Each ask names the client's settings file and is
// refused, before anything is created, when base and that file overlap: the one overlap
// judgement of every client publication (separatedClientPublicationPaths). Creating base would
// otherwise make a folder at the settings path (a plan written below it reports success while
// the real file never changes) or mix a run's plan and backups with the client's own files. A
// separate new directory, also one inside the settings folder, is valid.
func lazyControllerEnvOut(ctx context.Context, base string, parents bool) func(clientsetup.Client, string) (string, error) {
	created := false
	return func(client clientsetup.Client, settingsFile string) (string, error) {
		if _, _, err := separatedClientPublicationPaths(ctx, settingsFile, base); err != nil {
			return "", fmt.Errorf("controller environment output directory %s and settings file %s: %w; give a new directory that neither holds nor lies inside it", base, settingsFile, err)
		}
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
		if err := contextopt.EnsureDirectory(ctx, filepath.Dir(base), util.SecureDirPerm); err != nil {
			return fmt.Errorf("create controller environment backup parent: %w", err)
		}
	}
	if err := os.Mkdir(base, util.SecureDirPerm); err != nil {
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
	if len(args) == 0 || !knownControllerEnvAction(args[0]) {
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
	if err := checkControllerEnvOptions(opts, flags.NArg()); err != nil {
		return controllerEnvOptions{}, err
	}
	return opts, nil
}

// knownControllerEnvAction reports whether action is one `clients controller-env` runs.
func knownControllerEnvAction(action string) bool {
	return action == controllerEnvPlan || action == controllerEnvApply || action == controllerEnvVerify
}

// checkControllerEnvOptions refuses the flag combinations the action does not take: a
// positional argument, plan or apply without --out, verify with it. positional is the count
// of arguments left after flag parsing.
func checkControllerEnvOptions(opts controllerEnvOptions, positional int) error {
	switch {
	case positional != 0:
		return errors.New("clients controller-env accepts no positional arguments")
	case opts.action != controllerEnvVerify && opts.out == "":
		return errors.New("plan and apply require --out")
	case opts.action == controllerEnvVerify && opts.out != "":
		return errors.New("verify does not accept --out")
	}
	return nil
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

// controllerEnvStepContext bounds the controller-environment step of a workstation install or
// refresh by controllerEnvTimeout on its own, as `clients controller-env` is: a parent whose
// deadline the build already used must not fail a step that has touched nothing yet, so only
// the parent's values carry over, not its deadline.
func controllerEnvStepContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), controllerEnvTimeout)
}

// reconcileControllerEnv is the workstation install and refresh step: it applies the declared
// checkout to every supported client's user-level settings, retaining a backup below
// <manifest directory>/controller-env/<UTC time> only when a file changes, under its own
// bound (controllerEnvStepContext). A settings symlink is a stated refused row, not an error.
// An undeclared checkout returns a nil report.
func reconcileControllerEnv(ctx context.Context, settings config.OperatorSettings, homeFlag, manifestPath string, now time.Time) (*controllerEnvReport, error) {
	if settings.Hooks.ControllerCheckout == "" {
		return nil, nil
	}
	ctx, cancel := controllerEnvStepContext(ctx)
	defer cancel()
	home, err := resolveHomeSubdir(homeFlag, "--home")
	if err != nil {
		return nil, fmt.Errorf("controller environment: %w", err)
	}
	base := filepath.Join(filepath.Dir(manifestPath), "controller-env", now.UTC().Format("20060102T150405Z"))
	run := controllerEnvRun{action: controllerEnvApply, checkout: settings.Hooks.ControllerCheckout,
		env: hostClientEnv(home, homeFlag != ""), outDir: lazyControllerEnvOut(ctx, base, true), statedRefusal: true}
	report, err := run.report(ctx)
	return &report, err
}

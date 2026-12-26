// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package workstation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/config"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/util"
)

// BuildFunc builds one binary from checkout into destination (a full file path). checkout is
// the tree prepareBuildSource chose: a clean clone of HEAD, or the checkout itself when a
// tracked file is modified. The real implementation (goBuild) runs `go build -trimpath
// -buildvcs=true`; tests substitute a fake that writes fixture bytes instead, so Install's
// lock, backup, swap and manifest logic is exercised without paying for a real compiler
// invocation on every run.
type BuildFunc func(ctx context.Context, checkout, name, destination string) error

// Options configures Install. Checkout and BinDir must be clean absolute paths.
// ManifestPath defaults to config.DefaultInstallManifestPath. Now, Build and GOOS are
// injected seams: they default to time.Now, the real `go build` invocation, and
// runtime.GOOS.
type Options struct {
	Checkout            string
	BinDir              string
	ManifestPath        string
	FleetSettings       config.SettingsDocument
	WorkstationSettings config.SettingsDocument
	Now                 func() time.Time
	Build               BuildFunc
	GOOS                string
}

func (o Options) resolved() Options {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Build == nil {
		o.Build = goBuild
	}
	if o.GOOS == "" {
		o.GOOS = runtime.GOOS
	}
	return o
}

// Result is what Install reports.
type Result struct {
	Manifest     config.InstallManifest `json:"manifest"`
	ManifestPath string                 `json:"manifest_path"`
	// RemovedBackups counts the older backup folders this install removed.
	RemovedBackups int `json:"removed_backups,omitempty"`
	// BackupProblem says why backup folders could not be read or removed. The install is complete.
	BackupProblem string `json:"backup_problem,omitempty"`
	// CleanupProblem says why the scratch clone or the installation lock stayed. The install is complete.
	CleanupProblem string `json:"cleanup_problem,omitempty"`
}

// Install builds every binary in binaryNames from Checkout and places them atomically in
// BinDir, then writes the install manifest. It holds the exclusive bin-directory lock for
// its whole run: a concurrent install or update is refused (ErrLockHeld), never merged. Any
// failure restores every target this run already touched from a backup taken before anything
// was written, and marks that backup as one of a failed install (undoInstall). What fails to
// be cleaned up after a complete install is reported in the result, not as an error.
func Install(ctx context.Context, opts Options) (result Result, err error) {
	if ctx == nil {
		return Result{}, errors.New("workstation: install requires a context")
	}
	opts, err = validateInstallOptions(opts)
	if err != nil {
		return Result{}, err
	}
	// #nosec G301 -- BinDir is the operator's PATH bin directory; 0755 keeps it listable
	// and its binaries executable by other processes, matching standard bin-directory
	// permissions (e.g. ~/.local/bin).
	if mkErr := os.MkdirAll(opts.BinDir, 0o755); mkErr != nil {
		return Result{}, fmt.Errorf("workstation: create bin directory %s: %w", opts.BinDir, mkErr)
	}
	release, err := acquireLock(opts.BinDir)
	if err != nil {
		return Result{}, err
	}
	defer func() { lateProblem(&result, &err, release()) }()
	return install(ctx, opts)
}

// lateProblem files the error of a step that runs after the install. After a complete install it is reported
// beside the result and the install counts; after a failed one it is part of the error.
func lateProblem(result *Result, err *error, late error) {
	switch {
	case late == nil:
	case *err != nil:
		*err = errors.Join(*err, late)
	default:
		result.CleanupProblem = strings.TrimPrefix(result.CleanupProblem+"\n"+late.Error(), "\n")
	}
}

func validateInstallOptions(opts Options) (Options, error) {
	opts = opts.resolved()
	if !filepath.IsAbs(opts.Checkout) {
		return opts, errors.New("workstation: checkout must be an absolute path")
	}
	if !filepath.IsAbs(opts.BinDir) {
		return opts, errors.New("workstation: bin directory must be an absolute path")
	}
	path, err := manifestPathOrDefault(opts.ManifestPath)
	opts.ManifestPath = path
	return opts, err
}

// install builds from a prepared source and places the binaries. A scratch clone that cannot
// be removed afterwards is filed by lateProblem.
func install(ctx context.Context, opts Options) (result Result, err error) {
	states, err := inspectTargets(opts.GOOS, opts.BinDir)
	if err != nil {
		return Result{}, err
	}
	source, err := prepareBuildSource(ctx, opts.Checkout)
	if err != nil {
		return Result{}, err
	}
	defer func() { lateProblem(&result, &err, source.cleanup()) }()
	var backupDir string
	var done []string
	// The one exit of a failed install, whatever failed from here on.
	defer func() {
		if err != nil {
			err = undoInstall(opts, backupDir, states, done, err)
		}
	}()
	if !allAbsent(states) {
		if backupDir, err = backupTargets(opts.GOOS, opts.BinDir, states); err != nil {
			return Result{}, err
		}
	}
	digests, err := placeAll(ctx, opts, source.dir, states, &done)
	if err != nil {
		return Result{}, err
	}
	manifest, err := writeManifest(ctx, opts, source.commit, digests, backupDir, states)
	if err != nil {
		return Result{}, err
	}
	result = Result{Manifest: manifest, ManifestPath: opts.ManifestPath}
	backups, pruneErr := pruneBackups(ctx, opts.BinDir, backupDir)
	result.RemovedBackups = backupReport(opts.BinDir, backups).Removed
	if pruneErr != nil {
		result.BackupProblem = pruneErr.Error()
	}
	return result, nil
}

// placeAll builds each binary from source into a scratch directory, then swaps it and its
// alias into binDir in turn. Every target it changed is added to done, for a rollback.
func placeAll(ctx context.Context, opts Options, source string, states map[string]targetState, done *[]string) (map[string]string, error) {
	buildDir, err := os.MkdirTemp("", "praetor-workstation-build-")
	if err != nil {
		return nil, fmt.Errorf("workstation: create build directory: %w", err)
	}
	defer os.RemoveAll(buildDir) //nolint:errcheck // best-effort scratch cleanup; the binaries are already placed by the time this runs

	digests := make(map[string]string, len(binaryNames))
	for _, name := range binaryNames {
		digest, placeErr := placeOne(ctx, opts, source, name, buildDir, states, done)
		if placeErr != nil {
			return nil, placeErr
		}
		digests[name] = digest
	}
	return digests, nil
}

// placeOne builds one binary from source, hashes it and swaps it in plus its alias when it
// has one: a symlink to the binary, or on Windows a copy of it, since Windows creates a
// symlink only with Developer Mode or elevation (#208). Each target it changed is added to done (swapTarget), so
// a rollback restores a binary whose alias then fails as well.
func placeOne(ctx context.Context, opts Options, source, name, buildDir string, states map[string]targetState, done *[]string) (string, error) {
	built := filepath.Join(buildDir, targetFileName(opts.GOOS, name))
	if err := opts.Build(ctx, source, name, built); err != nil {
		return "", fmt.Errorf("workstation: build %s: %w", name, err)
	}
	digest, builtMode, err := hashFile(built)
	if err != nil {
		return "", err
	}
	mode, err := installMode(builtMode, name, states)
	if err != nil {
		return "", err
	}
	if err := swapTarget(opts, name, done, func(path string) error {
		return copyFileMode(built, path, mode)
	}); err != nil {
		return "", err
	}
	alias, ok := binaryAliases[name]
	if !ok {
		return digest, nil
	}
	if err := swapTarget(opts, alias, done, func(path string) error {
		if opts.GOOS == goosWindows {
			return copyFileMode(built, path, mode)
		}
		return os.Symlink(name, path)
	}); err != nil {
		return "", err
	}
	return digest, nil
}

// swapTarget places one target and adds it to done when it changed. A swap that fails leaves the old target in
// place, and a rollback that would write it again could fail for the same reason, such as a full disk. Only on
// Windows may the old file be moved aside by then: a target that is gone has changed.
func swapTarget(opts Options, name string, done *[]string, write func(path string) error) error {
	err := stageAndSwap(opts.GOOS, opts.BinDir, name, write)
	if err != nil {
		if _, gone := os.Lstat(filepath.Join(opts.BinDir, targetFileName(opts.GOOS, name))); !errors.Is(gone, os.ErrNotExist) {
			return err
		}
	}
	*done = append(*done, name)
	return err
}

// installMode computes the permission ceiling for name: the built binary's own mode
// (capped at 0755), narrowed by any existing regular file at name or its alias, exactly as
// scripts/dev_install.py did. A host that had chmod'd an installed binary down to
// non-executable keeps meaning that: the new build inherits the same restriction rather
// than silently widening it back.
//
// On Windows this whole computation is skipped: os.FileInfo.Mode() there is synthesised
// from the read-only attribute alone, so built.Perm() for an ordinary freshly built binary
// already comes back 0o666 -- no execute bit for os.Stat to report, whether or not anything
// pre-existing narrows it further. Every install refused itself as "existing permissions
// prevent an executable installation" on the Windows leg of the portability matrix (#135),
// not because any operator restricted anything, but because Windows never reports an
// execute bit through Mode() to begin with; executability there comes from the .exe
// extension. This reads runtime.GOOS rather than the caller-supplied Options.GOOS: the
// latter is a simulated label the test suite also sets to "linux" while actually running on
// the real Windows filesystem (it drives path-formatting choices like symlink vs. copy, not
// what os.Stat can report), so it does not answer what this check needs to know.
func installMode(built os.FileMode, name string, states map[string]targetState) (os.FileMode, error) {
	if runtime.GOOS == goosWindows {
		return built.Perm() & 0o755, nil
	}
	mode := built.Perm() & 0o755
	for _, target := range targetsOf(name) {
		if state := states[target]; state.kind == targetFile {
			mode &= state.mode
		}
	}
	if mode&0o111 == 0 {
		return 0, fmt.Errorf("workstation: existing permissions on %s prevent an executable installation", name)
	}
	return mode, nil
}

// undoInstall restores what a failed install placed and marks its backup with how that ended, so that the folder
// does not count among the newest. backupDir is "" for an install that had nothing to back up.
func undoInstall(opts Options, backupDir string, states map[string]targetState, done []string, cause error) error {
	marker, outcome := rolledBackMarker, "rolled back"
	if failures := restoreFromBackup(opts.GOOS, opts.BinDir, backupDir, states, done); len(failures) > 0 {
		marker, outcome = rollbackFailedMarker, fmt.Sprintf("rollback also failed: %v", failures)
	}
	if backupDir == "" {
		return fmt.Errorf("workstation: install failed: %w; %s", cause, outcome)
	}
	err := fmt.Errorf("workstation: install failed: %w; %s; backup kept at %s", cause, outcome, backupDir)
	if markErr := os.WriteFile(filepath.Join(backupDir, marker), nil, 0o600); markErr != nil {
		return errors.Join(err, fmt.Errorf("workstation: mark the backup of the failed install: %w", markErr))
	}
	return err
}

// engineCommit reads checkout's exact HEAD commit; config.WriteInstallManifest's own
// validation is the final check that it is a well-formed 40-character id.
func engineCommit(ctx context.Context, checkout string) (string, error) {
	out, err := util.RunGit(ctx, checkout, "rev-parse", "HEAD")
	if err != nil {
		return "", fmt.Errorf("workstation: resolve checkout HEAD in %s: %w", checkout, err)
	}
	return out, nil
}

func writeManifest(ctx context.Context, opts Options, commit string, digests map[string]string,
	backupDir string, states map[string]targetState) (config.InstallManifest, error) {
	fleet, err := describeSettingsDocument(ctx, opts.FleetSettings)
	if err != nil {
		return config.InstallManifest{}, err
	}
	workstationDoc, err := describeSettingsDocument(ctx, opts.WorkstationSettings)
	if err != nil {
		return config.InstallManifest{}, err
	}
	previous := previousInstall(ctx, opts, backupDir, states)
	manifest := buildManifest(opts.Now(), commit, opts.BinDir, digests, previous, fleet, workstationDoc)
	if err := config.WriteInstallManifest(opts.ManifestPath, manifest); err != nil {
		return config.InstallManifest{}, fmt.Errorf("workstation: write install manifest: %w", err)
	}
	return manifest, nil
}

func describeSettingsDocument(ctx context.Context, doc config.SettingsDocument) (*config.InstalledDocument, error) {
	if doc.Path == "" {
		return nil, nil
	}
	data, err := contextopt.ReadSnapshot(ctx, doc.Path)
	if err != nil {
		return nil, fmt.Errorf("workstation: read %s settings %s: %w", doc.Origin, doc.Path, err)
	}
	return settingsDocument(doc, data), nil
}

// previousInstall names the install this run replaces, for a later rollback (W2). It is
// nil on a genuinely first install (every target was absent) and also when a target
// existed but no valid prior manifest could be read: there is a backup on disk either way,
// but only a readable manifest gives a commit worth recording.
func previousInstall(ctx context.Context, opts Options, backupDir string, states map[string]targetState) *config.InstalledPrevious {
	if allAbsent(states) {
		return nil
	}
	prior, err := config.ReadInstallManifest(ctx, opts.ManifestPath)
	if err != nil {
		return nil
	}
	return &config.InstalledPrevious{EngineCommit: prior.EngineCommit, Backup: backupDir}
}

// goBuild is the real BuildFunc: `go build -trimpath -buildvcs=true`. -trimpath strips source
// paths from the binary, not the module's recorded VCS metadata, so `praetorctl version`
// still reports the built commit. -buildvcs=true overrides a GOFLAGS=-buildvcs=false in the
// environment: CheckBuildCurrent does not judge an unstamped build, so an install without a
// stamp would escape the engine-build check.
func goBuild(ctx context.Context, checkout, name, destination string) error {
	pkg, ok := buildPackages[name]
	if !ok {
		return fmt.Errorf("workstation: no build package recorded for %s", name)
	}
	out, err := util.RunCommand(ctx, checkout, "go", "build", "-trimpath", "-buildvcs=true", "-o", destination, pkg)
	if err != nil {
		return fmt.Errorf("workstation: go build %s: %w: %s", pkg, err, out)
	}
	return nil
}

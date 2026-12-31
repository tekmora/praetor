// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/cordanaLLM/praetor/internal/topology"
	"github.com/cordanaLLM/praetor/internal/util"
)

// The Cargo parts of the toolchain stages. Each runs only where a Cargo.lock is present
// (withOtherLanguages), through the stage's command runner and lookPath seams like the Go commands, and
// none runs in a dry run: cargo fetch and cargo audit write caches and reach the network, and the
// test commands execute repository code.

const (
	// CargoLockFile marks a Cargo workspace whose dependency graph is committed. The gate runs
	// the Cargo toolchain only where it is present: every Cargo command below is held to it with
	// --locked, and without it there is nothing to hold the build to.
	CargoLockFile = "Cargo.lock"
	// CargoAuditTimeout bounds cargo audit, which fetches the RustSec advisory database before
	// it scans Cargo.lock.
	CargoAuditTimeout = 3 * time.Minute
	// cargoInstallHint says where the Cargo toolchain comes from when cargo is not on PATH.
	cargoInstallHint = "install the Rust toolchain from https://rustup.rs"
	// cargoAuditInstallHint installs the cargo audit subcommand.
	cargoAuditInstallHint = "cargo install cargo-audit --locked"
	// maxCargoOutputBytes bounds how much of a failed cargo command's standard output a stage
	// message carries; its standard error is bounded by util.RunCommand already.
	maxCargoOutputBytes = util.MaxErrorBodyBytes
	// cargoTargetDirRel is where the test stage keeps its Cargo build output, relative to the
	// repository's git common directory (cargoTargetDir).
	cargoTargetDirRel = "praetor/cargo-target"
	// cargoGateDirName is the gate's own folder below an absolute CARGO_TARGET_DIR.
	cargoGateDirName = "praetor-gate"
	// cargoTargetDirEnv is Cargo's own target-directory variable. An absolute value names the
	// operator's persistent disk, and the gate builds into its own folder below it. Test binaries
	// of workspace members get the same file name in every tree and embed CARGO_MANIFEST_DIR, so a
	// shared folder hands the checkout a stale binary that reads the removed gate worktree.
	cargoTargetDirEnv = "CARGO_TARGET_DIR"
)

// cargoClippyCommand is the test stage's clippy run, with warnings denied.
var cargoClippyCommand = []string{"clippy", "--workspace", "--all-targets", "--", "-D", "warnings"}

// cargoTestCommands are the test stage's Cargo commands, run in order in the isolated worktree.
var cargoTestCommands = [...][]string{
	{"test", "--workspace", "--locked"},
	cargoClippyCommand,
}

// CargoClippyArgs returns a copy of the cargo arguments of the test stage's clippy run, warnings
// denied, so a generated hook runs the lint the gate runs (the pre-commit clippy job of the
// lefthook.yml adoption writes for a Cargo repository).
func CargoClippyArgs() []string {
	return slices.Clone(cargoClippyCommand)
}

// requireCargo reports the Cargo part of a stage as not run when cargo is not on PATH. A runner
// without the Rust toolchain is reported, never passed (HISS-21).
func requireCargo(cfg *stageConfig) error {
	if _, err := cfg.lookPath("cargo"); err != nil {
		return skipped(fmt.Sprintf("not run: cargo is not on PATH (%s)", cargoInstallHint))
	}
	return nil
}

// commandFailure describes a toolchain command that failed under a bound of its own. When that bound
// fired while the stage's context was still live, it says so rather than reporting a finding;
// a cut by the run's deadline is named by attributeRunCut instead.
func commandFailure(ctx, cmdCtx context.Context, what string, bound time.Duration, out string, maxBytes int, err error) error {
	excerpt := util.TruncateOutput(out, maxBytes)
	if boundRanOut(ctx, cmdCtx) {
		return boundCutError{fmt.Errorf("%s did not finish within its %s bound, so this is not a finding: %w: %s",
			what, bound, err, excerpt)}
	}
	return fmt.Errorf("%s failed: %w: %s", what, err, excerpt)
}

// runCargoPrefetch is the prefetch stage's Cargo part: cargo fetch --locked downloads the
// crates Cargo.lock pins and fails when the lockfile no longer matches the manifests. A transient
// kill gets a second run (retryPrefetch).
func runCargoPrefetch(ctx context.Context, cfg *stageConfig) (string, error) {
	if cfg.dryRun {
		return "", skipped("dry run: cargo fetch --locked not run")
	}
	if err := requireCargo(cfg); err != nil {
		return "", err
	}
	note, err := retryPrefetch(ctx, func() error {
		pCtx, cancel := context.WithTimeout(ctx, DefaultPrefetchTimeout)
		defer cancel()
		if out, err := cfg.run(pCtx, cfg.repoDir, "cargo", "fetch", "--locked"); err != nil {
			return commandFailure(ctx, pCtx, "cargo fetch --locked", DefaultPrefetchTimeout, out, maxCargoOutputBytes, err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return "cargo fetch --locked passed" + note, nil
}

// runCargoSecurity is the security stage's Cargo part: cargo audit checks Cargo.lock against the
// RustSec advisory database. Unlike the Go scanners it is optional: where cargo-audit is not
// installed the part is reported as not run, with the command that installs it, and the stage is
// never recorded as passed on its account (combineParts).
func runCargoSecurity(ctx context.Context, cfg *stageConfig) (string, error) {
	if cfg.dryRun {
		return "", skipped("dry run: cargo audit not run")
	}
	if err := requireCargo(cfg); err != nil {
		return "", err
	}
	if _, err := cfg.lookPath("cargo-audit"); err != nil {
		return "", skipped(fmt.Sprintf("cargo audit not run: cargo-audit is not installed (%s)", cargoAuditInstallHint))
	}
	aCtx, cancel := context.WithTimeout(ctx, CargoAuditTimeout)
	defer cancel()
	if out, err := cfg.run(aCtx, cfg.repoDir, "cargo", "audit"); err != nil {
		return "", commandFailure(ctx, aCtx, "cargo audit", CargoAuditTimeout, out, maxCargoOutputBytes, err)
	}
	return "cargo audit passed", nil
}

// runCargoTests is the test stage's Cargo part: cargo test and cargo clippy with warnings denied,
// against HEAD in an isolated worktree under a race-stage bound of its own (inStageWorktree), so a
// raised PRAETOR_TEST_STAGE_TIMEOUT applies to it too and the run deadline reserves it beside the
// Go suite's (ResolveRepoRunBudget). Both commands build into the persistent target directory
// cargoTargetDir names, so only the first run in a clone compiles the dependencies.
func runCargoTests(ctx context.Context, cfg *stageConfig) (string, error) {
	policy, err := cfg.loadTestStagePolicy(ctx)
	if err != nil {
		return "", err
	}
	if cfg.dryRun {
		return "", skipped("dry run: cargo test and cargo clippy not run")
	}
	if err := requireCargo(cfg); err != nil {
		return "", err
	}
	budget, err := stageBudget(ctx, cfg.repoDir)
	if err != nil {
		return "", err
	}
	bound := budget.StageBound
	targetArgs, targetNote := cargoTargetDir(ctx, cfg.repoDir)
	err = inStageWorktree(ctx, cfg, bound, "", func(tCtx context.Context, dir string) error {
		return runCargoWorktree(tCtx, cfg, policy, bound, dir, targetArgs)
	})
	if err != nil {
		return "", err
	}
	const suiteOKMsg = "cargo test --workspace --locked and cargo clippy --workspace --all-targets -- -D warnings passed"
	return joinTestNotes(suiteOKMsg, policy.note(), targetNote, budget.Note), nil
}

// runCargoWorktree runs any declared test_prepare commands and the Cargo suite commands in dir.
func runCargoWorktree(tCtx context.Context, cfg *stageConfig, policy testStagePolicy, bound time.Duration, dir string, targetArgs []string) error {
	if prepErr := runWorktreeTestPrepare(tCtx, cfg.hostToolchain(), policy, bound, dir); prepErr != nil {
		return prepErr
	}
	for i := 0; i < len(cargoTestCommands); i++ {
		if runErr := runCargoSuite(tCtx, cfg, bound, dir, policy.wrapper, cargoTestCommands[i], targetArgs); runErr != nil {
			return runErr
		}
	}
	return nil
}

// cargoTargetDir returns the arguments that point a test-stage cargo command at a target directory
// that outlives the isolated worktree, or a note saying why this run builds cold.
//
// The worktree is created for one run and removed after it, and Cargo builds into target/ beside
// the manifest by default, so every run used to compile every dependency twice (cargo test and
// cargo clippy) inside the stage bound. The directory is <git common dir>/praetor/cargo-target:
// shared by every linked worktree of the clone and outside every working tree, so it neither
// dirties the tree the receipt certifies nor competes with the developer's own target/. Cargo
// reuses a dependency's build there whatever path the worktree has. An absolute CARGO_TARGET_DIR
// names the operator's persistent disk, and the gate builds into its own folder below it. Test
// binaries of workspace members get the same file name in every tree and embed CARGO_MANIFEST_DIR,
// so a shared folder hands the checkout a stale binary that reads the removed gate worktree.
func cargoTargetDir(ctx context.Context, repoDir string) (args []string, note string) {
	cold := "no persistent Cargo target directory (%v), so this run compiled every dependency"
	if v := os.Getenv(cargoTargetDirEnv); filepath.IsAbs(v) {
		dir, err := util.ConfinePath(v, cargoGateDirName)
		if err != nil {
			return nil, fmt.Sprintf(cold, err)
		}
		return []string{"--target-dir", dir}, ""
	}
	gitCtx, cancel := context.WithTimeout(ctx, GitQueryTimeout)
	defer cancel()
	common, err := topology.GitCommonDir(gitCtx, repoDir)
	if err != nil {
		return nil, fmt.Sprintf(cold, err)
	}
	dir, err := util.ConfinePath(common, cargoTargetDirRel)
	if err != nil {
		return nil, fmt.Sprintf(cold, err)
	}
	return []string{"--target-dir", dir}, ""
}

// runCargoSuite runs one cargo command of the test stage in the worktree dir, with targetArgs
// after its subcommand and wrapper prefixed when declared. A cut by the stage bound or the run
// deadline is reported as the cut, as the race stage reports one (cutError).
func runCargoSuite(tCtx context.Context, cfg *stageConfig, bound time.Duration, dir string, wrapper, args, targetArgs []string) error {
	cargoArgv := slices.Concat([]string{"cargo"}, args[:1], targetArgs, args[1:])
	execArgv := slices.Concat(wrapper, cargoArgv)
	out, err := cfg.run(tCtx, dir, execArgv[0], execArgv[1:]...)
	if err == nil {
		return nil
	}
	what := "cargo " + strings.Join(args, " ")
	if len(wrapper) > 0 {
		what = strings.Join(wrapper, " ") + " " + what
	}
	excerpt := util.TruncateOutput(out, maxCargoOutputBytes)
	if cutErr := cutError(tCtx, what, bound, "", dir, fmt.Sprintf("%s [%v]", excerpt, err)); cutErr != nil {
		return cutErr
	}
	return fmt.Errorf("%s failed in %s: %s (%w)", what, dir, excerpt, err)
}

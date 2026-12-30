// SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
//
// SPDX-License-Identifier: EUPL-1.2

package gating

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cordanaLLM/praetor/internal/util"
)

// The languages whose own toolchain the prefetch, security and test stages run. Go counts as
// present when git tracks a go.mod the gate discovers anywhere in the repository (goModules,
// apiassets.TrackedModuleFiles), the root's own or only nested ones; Cargo when a Cargo.lock is
// at the repository root, which is also what its commands hold the build to (--locked).
const (
	languageGo    = "go"
	languageCargo = "cargo"
	languageNode  = "node"
	// supportedLanguages names them with their markers for the refusal message.
	supportedLanguages = "Go (go.mod), Cargo (Cargo.lock) and Node (package.json with package-lock.json, pnpm-lock.yaml or yarn.lock)"
	// AdmitUnsupportedFlag names the `gate run` flag (RunOptions.AdmitUnsupported) the pre-push
	// hook adoption renders passes (internal/adopt/hooks.go), so a rename changes both.
	AdmitUnsupportedFlag = "admit-unsupported"
	// RequireDeclaredVerifyFlag names the `gate run` flag (RunOptions.RequireDeclaredVerify) a hook passes that has no other
	// job for the repository's own verification.
	RequireDeclaredVerifyFlag = "require-declared-verify"
	// admittedUnsupportedNote ends the receipt stage's reason when admitUnsupported applies.
	admittedUnsupportedNote = "admitted without a receipt (--" + AdmitUnsupportedFlag +
		"): verify these languages with the repository's own entry point, such as make verify-all"
)

// RunOptions selects how RunGatedPipeline runs.
type RunOptions struct {
	// DryRun runs only the read-only stages and mints no receipt.
	DryRun bool
	// AdmitUnsupported admits, without a receipt, a run in which no toolchain stage ran because
	// git tracks no go.mod the gate discovers and the root holds no Cargo.lock
	// (holdsToolchainMarker): the receipt stage is recorded as not applicable and names the
	// languages the gate runs no toolchain for, instead of rejecting the run. A repository
	// holding either marker is refused as before when nothing ran for it, so a Go or Cargo
	// repository whose toolchain stages could not run still fails. The
	// pre-push hook adoption renders passes it, so a repository in a language the gate has no
	// runner for (Meson, CMake, npm, Python) is not refused on every push (#648); a caller that
	// needs a receipt, such as CI or the gatekeeper, leaves it unset.
	AdmitUnsupported bool
	// RequireDeclaredVerify refuses the run unless the declared-verification stage ran the repository's own verify-all on this
	// HEAD and it passed: a stage that was skipped or not applicable fails, whatever the reason. A hook that passes it needs no
	// second job for the same command. Unset, a run in which that command did not run is judged as before.
	RequireDeclaredVerify bool
	// RacePackages limits the root Go module to exact packages supplied by the hook.
	// Nil keeps the full suite in every module; nonnil empty means no affected Go package.
	RacePackages []string
}

// ErrNothingVerified reports a run in which no toolchain stage ran its checks for any language.
// The receipt stage refuses to sign such a run: a receipt certifying prefetch, security scans
// and tests that were each not applicable or skipped attests to nothing but the HISS scan.
var ErrNothingVerified = errors.New("no verification stage ran for any language")

// unsupportedMarkers are the root files that identify a language the gate runs no toolchain
// for. They are named when a receipt is refused, so the refusal says what the repository holds
// rather than only what the gate lacks. Cargo.toml counts here only without a Cargo.lock.
//
// Adoption's verification planner reads a similar set of markers to choose build commands
// (internal/adopt/verification_inputs.go), but it imports this package, so the gate cannot call
// it; this table only names languages in a refusal and selects no command.
var unsupportedMarkers = [...]struct{ file, language string }{
	{"Cargo.toml", "cargo without a committed Cargo.lock"},
	{"package.json", "node"},
	{"pyproject.toml", "python"},
	{"requirements.txt", "python"},
	{"setup.py", "python"},
	{"pom.xml", "java"},
	{"build.gradle", "java"},
	{"build.gradle.kts", "kotlin"},
	{"Gemfile", "ruby"},
	{"composer.json", "php"},
	{"mix.exs", "elixir"},
	{"Package.swift", "swift"},
	{"pubspec.yaml", "dart"},
	{"meson.build", "meson"},
	{"CMakeLists.txt", "cmake"},
}

// languagePart is one language's share of a toolchain stage, carried the way a stage carries
// its outcome: a nil err passed, a *stageSkip was skipped or not applicable, and any other
// error failed.
type languagePart struct {
	language string
	msg      string
	err      error
}

// isFailure reports whether err fails a stage rather than recording a skip.
func isFailure(err error) bool {
	return partStatus(err) == StageFailed
}

// partStatus is the verdict a part's err records.
func partStatus(err error) StageStatus {
	if err == nil {
		return StagePassed
	}
	if skip, ok := errors.AsType[*stageSkip](err); ok {
		return skip.status
	}
	return StageFailed
}

// noteVerified records that part's language ran a toolchain stage and passed it.
func (c *stageConfig) noteVerified(part languagePart) {
	if part.err == nil && !slices.Contains(c.verified, part.language) {
		c.verified = append(c.verified, part.language)
	}
}

// unverifyLanguage removes language from verified so an unverified test stage earns no receipt.
func (c *stageConfig) unverifyLanguage(language string) {
	c.verified = slices.DeleteFunc(c.verified, func(l string) bool { return l == language })
}

// nonGoPart is one non-Go language's share of a toolchain stage.
type nonGoPart struct {
	language string
	present  func(repoDir string) bool
	run      func(context.Context, *stageConfig) (string, error)
}

// hasCargo reports whether the repository root holds a committed Cargo.lock.
func hasCargo(repoDir string) bool {
	return util.FileExists(filepath.Join(repoDir, CargoLockFile))
}

// withOtherLanguages completes a toolchain stage whose Go part has already run, by running each
// present non-Go language part in order (Cargo, then Node).
//
// When no non-Go language is present it returns the Go part exactly as the stage returned it before
// multi-language support, message and verdict alike, so a Go repository's stage lines and signed output
// are unchanged. A Go part that failed stops the stage before other languages run, as any failure
// stops the pipeline. Otherwise each present language contributes a "language: outcome" clause to the
// stage's reason (combineParts), which is how the signed stage output records what ran for which
// language.
func withOtherLanguages(ctx context.Context, cfg *stageConfig, goPart languagePart, parts ...nonGoPart) (string, error) {
	cfg.noteVerified(goPart)
	if isFailure(goPart.err) {
		return goPart.msg, goPart.err
	}
	modules, err := cfg.goModules(ctx)
	if err != nil {
		return "", err
	}

	ranParts := make([]languagePart, 0, len(parts)+1)
	if len(modules) > 0 || explicitNoGoPart(goPart) {
		ranParts = append(ranParts, goPart)
	}

	nonGoRan := 0
	for i := 0; i < len(parts); i++ {
		part := parts[i]
		if !part.present(cfg.repoDir) {
			continue
		}
		msg, runErr := part.run(ctx, cfg)
		if isFailure(runErr) {
			return "", fmt.Errorf("%s: %w", part.language, runErr)
		}
		p := languagePart{language: part.language, msg: msg, err: runErr}
		cfg.noteVerified(p)
		ranParts = append(ranParts, p)
		nonGoRan++
	}

	if nonGoRan == 0 {
		return goPart.msg, goPart.err
	}
	return combineParts(ranParts...)
}

// combineParts folds the parts of the languages a repository holds into one stage verdict, none
// of them failed. The stage passed only when every part passed. When some ran and some did not,
// it is recorded as skipped, never as passed: a Cargo audit that did not run must not read as a
// pass because the Go scanners beside it did. The reason names each language's outcome.
func combineParts(parts ...languagePart) (string, error) {
	clauses := make([]string, 0, len(parts))
	passed, skippedAny := 0, false
	for i := 0; i < len(parts); i++ {
		part := parts[i]
		outcome := part.msg
		switch partStatus(part.err) {
		case StagePassed:
			passed++
			if outcome == "" {
				outcome = "passed"
			}
		case StageSkipped:
			skippedAny = true
			outcome = part.err.Error()
		default:
			outcome = part.err.Error()
		}
		clauses = append(clauses, part.language+": "+outcome)
	}
	reason := strings.Join(clauses, "; ")
	switch {
	case passed == len(parts):
		return reason, nil
	case passed > 0 || skippedAny:
		return "", skipped(reason)
	default:
		return "", notApplicable(reason)
	}
}

// requireVerification refuses a receipt for a run in which no toolchain stage ran for any
// language: the prefetch, security and test stages were each not applicable or skipped. Under
// RunOptions.AdmitUnsupported a root holding no toolchain marker is not applicable instead: the
// same reason, ending in admittedUnsupportedNote, and cfg.rep.AdmittedUnverified set.
func requireVerification(ctx context.Context, cfg *stageConfig) error {
	if len(cfg.verified) > 0 {
		return nil
	}
	refusal := nothingVerifiedError(cfg)
	holdsMarker, err := holdsToolchainMarker(ctx, cfg)
	if err != nil {
		return err
	}
	if !cfg.admitUnsupported || holdsMarker {
		return refusal
	}
	cfg.rep.AdmittedUnverified = true
	if cfg.declaredVerified {
		return notApplicable(refusal.Error() + "; " + declaredVerifyCommand + " ran and passed, but signs no receipt; " + admittedUnsupportedNote)
	}
	return notApplicable(refusal.Error() + "; " + admittedUnsupportedNote)
}

// toolchainMarkers returns the names of the toolchain markers present at the repository, in fixed order:
// go.mod, Cargo.lock, package.json with one lockfile.
func toolchainMarkers(ctx context.Context, cfg *stageConfig) ([]string, error) {
	if ctx == nil && !cfg.modulesDiscovered {
		return nil, fmt.Errorf("%w: marker check has no discovery context", ErrModuleDiscoveryMissing)
	}
	modules, err := cfg.goModules(ctx)
	if err != nil {
		return nil, err
	}
	markers := make([]string, 0, 3)
	if len(modules) > 0 {
		markers = append(markers, "go.mod")
	}
	if util.FileExists(filepath.Join(cfg.repoDir, CargoLockFile)) {
		markers = append(markers, CargoLockFile)
	}
	if hasSingleNodeLockfile(cfg.repoDir) {
		markers = append(markers, "package.json with one lockfile")
	}
	return markers, nil
}

// holdsToolchainMarker reports whether the repository root holds the marker of a language whose
// toolchain the gate runs: go.mod for Go, Cargo.lock for Cargo, package.json with exactly one lockfile for Node.
func holdsToolchainMarker(ctx context.Context, cfg *stageConfig) (bool, error) {
	markers, err := toolchainMarkers(ctx, cfg)
	if err != nil {
		return false, err
	}
	return len(markers) > 0, nil
}

// nothingVerifiedError names why nothing ran: a Cargo.lock whose stages could not run here, the
// languages at the repository root the gate runs no toolchain for, or that it recognises none.
func nothingVerifiedError(cfg *stageConfig) error {
	repoDir := cfg.repoDir
	notes := make([]string, 0, 3)
	if util.FileExists(filepath.Join(repoDir, CargoLockFile)) {
		notes = append(notes, "Cargo.lock is present, but no Cargo stage ran here; each stage's reason says why")
	}
	if hasSingleNodeLockfile(repoDir) {
		notes = append(notes, "package.json and its lockfile are present, but no Node stage ran here; each stage's reason says why")
	}
	if unsupported := unsupportedLanguages(repoDir); len(unsupported) > 0 {
		notes = append(notes, "unsupported languages at the repository root: "+strings.Join(unsupported, ", "))
	}
	if len(notes) == 0 {
		notes = append(notes, "no language marker the gate recognises is at the repository root")
	}
	return fmt.Errorf("%w: %s, %s and %s each ran nothing, so no Exit-0 receipt is signed; "+
		"the gate runs the toolchains of %s; %s",
		ErrNothingVerified, stagePrefetch, stageSecurity, stageTests, supportedLanguages, strings.Join(notes, "; "))
}

// unsupportedLanguages lists the languages unsupportedMarkers finds at the repository root, each
// once and with the files that identified it, in the table's order.
func unsupportedLanguages(repoDir string) []string {
	hasLock := util.FileExists(filepath.Join(repoDir, CargoLockFile))
	hasSingleNode := hasSingleNodeLockfile(repoDir)
	order := make([]string, 0, len(unsupportedMarkers))
	files := make(map[string][]string, len(unsupportedMarkers))
	for i := 0; i < len(unsupportedMarkers); i++ {
		marker := unsupportedMarkers[i]
		if (hasLock && marker.file == "Cargo.toml") || (hasSingleNode && marker.file == "package.json") || !util.FileExists(filepath.Join(repoDir, marker.file)) {
			continue
		}
		if _, seen := files[marker.language]; !seen {
			order = append(order, marker.language)
		}
		files[marker.language] = append(files[marker.language], marker.file)
	}
	named := make([]string, 0, len(order))
	for i := 0; i < len(order); i++ {
		named = append(named, fmt.Sprintf("%s (%s)", order[i], strings.Join(files[order[i]], ", ")))
	}
	return named
}

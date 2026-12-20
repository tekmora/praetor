package adopt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/agenthook"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/gating"
	"github.com/cordanaLLM/praetor/internal/gomanifest"
	"github.com/cordanaLLM/praetor/internal/govuln"
	"github.com/cordanaLLM/praetor/internal/hisscatalog"
	"github.com/cordanaLLM/praetor/internal/lefthookconfig"
	"github.com/cordanaLLM/praetor/internal/supplychain"
	"github.com/cordanaLLM/praetor/internal/toolpins"
	"github.com/cordanaLLM/praetor/internal/util"
	"go.yaml.in/yaml/v3"
)

const (
	lefthookFile    = "lefthook.yml"
	evasionHookFile = ".config/agent/hooks/block_evasion.py"
	preCommitHook   = "pre-commit"
	hookBackupExt   = ".bak"
	// fallbackPreCommitMarker identifies a pre-commit hook written by praetor.
	fallbackPreCommitMarker = "# praetor-managed pre-commit hook"
	// preCommitAuditArgs is the audit every generated pre-commit hook runs. It passes --offline,
	// so no commit waits on the forge or fails on live Actions drift: the live checks
	// (cmd/standardsctl/audit_forge.go) ask the GitHub API up to about 130 times, each request
	// bounded at 15 seconds and the whole read at three minutes. The pre-push audit and CI run
	// the audit online, since a push needs the network anyway (docs/guides/actions-live-checks.md).
	preCommitAuditArgs = "audit --offline"
	// prePushAuditArgs is the audit the generated pre-push hook runs: online, the live checks
	// included.
	prePushAuditArgs = "audit"
	// prePushGateArgs is the gate the generated pre-push hook runs. It passes
	// gating.AdmitUnsupportedFlag, so a root with neither go.mod nor Cargo.lock (Meson, CMake,
	// npm, Python) is admitted without a receipt, its unverified languages named, instead of every
	// push being refused (#648); a Go or Cargo root is refused as before when its stages did not run.
	prePushGateArgs = "gate run --path=. --" + gating.AdmitUnsupportedFlag
	// govulnGateArgs is the Go vulnerability gate the generated pre-push security job runs where
	// govulncheck is installed: govulncheck at symbol level, judged against the repository's
	// OpenVEX document (internal/govuln), the check the gate run's security stage makes. The job
	// ran `govulncheck ./...` before, which failed on a called symbol only (#778).
	govulnGateArgs = "security govuln"
	// toolGoModFile is the repository-relative path to the Go tool module that pins CLI tools.
	toolGoModFile = gomanifest.ToolModuleFile
	// govulnToolScanner is the scanner command that runs govulncheck through the repository's
	// tool module.
	govulnToolScanner = "go tool -modfile=" + toolGoModFile + " govulncheck"
	// govulnInstallHint is the instruction printed when a declared tool is missing on PATH.
	govulnInstallHint = "go install golang.org/x/vuln/cmd/govulncheck@latest"
	// govulnModule is the module path of the Go vulnerability scanner.
	govulnModule = "golang.org/x/vuln"
	// govulnToolPackage is the package path run with go tool.
	govulnToolPackage = "golang.org/x/vuln/cmd/govulncheck"
)

// gitleaksInstallHint follows "install it with": the pinned mise install the ops checkout uses
// (order engine-adopt-gitleaks-hint-20261113) or the stamped release binary, and a warning that a
// Go-built gitleaks carries no version stamp and shadows the pin when it comes earlier on PATH.
// The text sits unquoted in a shell echo and a Makefile recipe, so it holds no shell syntax.
var gitleaksInstallHint = "mise use --global gitleaks@" + strings.TrimPrefix(toolpins.GitleaksVersion, "v") +
	" or the gitleaks " + toolpins.GitleaksVersion + " release archive binary - a Go-built gitleaks lacks the version stamp" +
	" and shadows the pinned binary when earlier on PATH e.g. ~/go/bin"

// ErrHooksDirEscapesRepo is returned when git discovers a different top-level directory
// than the adoption target, which happens when the target's .git is not a repository
// and discovery walks up into an enclosing checkout.
var ErrHooksDirEscapesRepo = errors.New("adopt: git hooks directory belongs to a different repository")

// ResolveGitHooksDir returns the directory git consults for hooks of repoPath. It
// honours core.hooksPath, linked worktrees and submodule gitlinks by asking git itself,
// and refuses to answer when git resolves repoPath to another repository's top level.
func ResolveGitHooksDir(ctx context.Context, repoPath string) (string, error) {
	top, err := util.RunGit(ctx, repoPath, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("git rev-parse --show-toplevel in %s: %w", repoPath, err)
	}
	if !util.SameDirectory(top, repoPath) {
		return "", fmt.Errorf("%w: %s resolves to top-level %s", ErrHooksDirEscapesRepo, repoPath, top)
	}
	out, err := util.RunGit(ctx, repoPath, "rev-parse", "--git-path", "hooks")
	if err != nil {
		return "", fmt.Errorf("git rev-parse --git-path hooks in %s: %w", repoPath, err)
	}
	hooksDir := strings.TrimSpace(out)
	if !filepath.IsAbs(hooksDir) {
		hooksDir = filepath.Join(repoPath, hooksDir)
	}
	return filepath.Clean(hooksDir), nil
}

// lefthookGovernedCommand renders a lefthook run line or make variable value that executes
// a praetor subcommand through the engine launcher (engineLauncherFile), which fails closed:
// a failing command blocks, and so does an engine that cannot be resolved. The launcher runs the
// engine the repository pins and, only where it pins none, the binary on PATH under either installed
// name (util.ShellCLIResolution, BUG-805), so a newer binary on PATH never judges a repository
// pinned to an older engine (#906). Like lefthookPythonCommand, the line holds a path to a script
// and plain arguments: no quote and no expansion, which lefthook's Windows executor cannot split
// wrongly.
func lefthookGovernedCommand(args string) string {
	if args == "" {
		return "sh " + engineLauncherFile
	}
	return "sh " + engineLauncherFile + " " + args
}

// lefthookPythonCommand renders a lefthook run line that starts a Python hook script through
// the launcher adoption writes with the checkpoint scripts (checkpointLauncher). Which
// interpreter runs is the launcher's decision alone: it tries fixed candidates and proves one
// before it starts it, and no variable selects another (#339).
//
// The line holds no quote and no expansion. Lefthook's Windows executor hands a run line to sh
// without preserving its inner quotes, so a rule stated inline, with a quoted variable, split an
// interpreter path that held a space there; a path to a script and plain arguments cannot be
// split that way.
func lefthookPythonCommand(args string) string {
	return "sh " + checkpointLauncher + " " + args
}

// optionalToolCommand renders a lefthook run line for a third-party tool that is skipped
// when absent but blocks when it fails.
func optionalToolCommand(tool, args string) string {
	return optionalToolGuard(tool, tool+" "+args)
}

// optionalToolGuard renders a lefthook run line that runs command only where the third-party
// tool it needs is installed, and otherwise skips with the reason. A failing command blocks.
func optionalToolGuard(tool, command string) string {
	return "if command -v " + tool + " >/dev/null 2>&1; then " + command +
		"; else echo " + tool + " is not installed, skipping >&2; fi"
}

// requiredToolGuard renders a lefthook run line that runs command only where the tool it needs
// is installed, and otherwise fails closed naming how to install it.
func requiredToolGuard(tool, installHint, command string) string {
	return "if command -v " + tool + " >/dev/null 2>&1; then " + command +
		"; else echo " + tool + " is not installed, install it with " + installHint + " >&2; exit 1; fi"
}

// repoRequiresToolGovuln reports whether the repository at repoPath pins govulncheck in its
// tool module (tools/go/go.mod).
func repoRequiresToolGovuln(ctx context.Context, repoPath string) (bool, error) {
	data, exists, err := contextopt.ObserveSnapshotIn(ctx, repoPath, filepath.FromSlash(toolGoModFile))
	if err != nil {
		return false, fmt.Errorf("read %s: %w", toolGoModFile, err)
	}
	if !exists {
		return false, nil
	}
	return toolModuleRequiresGovuln(data), nil
}

// toolModuleRequiresGovuln reports whether tool module data declares golang.org/x/vuln
// as a requirement or as a tool directive.
func toolModuleRequiresGovuln(data []byte) bool {
	return gomanifest.DeclaresTool(data, govulnModule, govulnToolPackage)
}

// rootMarkerCommand renders a lefthook run line for a language tool. It runs command only where
// the repository root holds marker (go.mod, Cargo.toml) and otherwise skips with the reason, as
// the gate's own security and test stages already do (internal/gating/pipeline.go). Without the
// guard a repository with no root module failed every push on govulncheck and every commit
// touching a .go file on go vet (#242). The reason avoids ": " so the line stays one plain YAML
// scalar.
func rootMarkerCommand(marker, skipped, command string) string {
	return rootGuardCommand("[ -f "+marker+" ]", marker, skipped, command)
}

// rootGuardCommand renders a lefthook run line that runs command only where test, a shell test of
// the repository root, holds, and otherwise skips naming markers, what the root lacks, and
// skipped, what it does not run. rootMarkerCommand and reuseLintCommand share it.
func rootGuardCommand(test, markers, skipped, command string) string {
	return "if " + test + "; then " + command +
		"; else echo no " + markers + " at the repository root, skipping " + skipped + " >&2; fi"
}

// goModuleCommand is rootMarkerCommand for a Go module tool.
func goModuleCommand(skipped, command string) string {
	return rootMarkerCommand("go.mod", skipped, command)
}

// cargoCommand is rootMarkerCommand for a Cargo tool.
func cargoCommand(skipped, command string) string {
	return rootMarkerCommand("Cargo.toml", skipped, command)
}

// lefthookJobLanguages are the languages lefthook.yml carries jobs for: Go (gofmt and go vet
// before a commit, govulncheck before a push) and Rust (cargo fmt and cargo clippy before a
// commit). Every other language gets the governance jobs alone.
const lefthookJobLanguages = hisscatalog.LanguageGo | hisscatalog.LanguageRust

// lefthookLanguages returns the languages whose jobs lefthook.yml carries for a repository whose
// verification plan is plan: Go is always present so a later tracked module needs no re-adoption;
// Rust follows the detected language set. An unknown set, nothing detected, keeps every language's
// jobs, as it keeps every HISS clause and check (hisscatalog.Rule.AdoptedFor).
func lefthookLanguages(plan *VerificationPlan) hisscatalog.Language {
	languages := planLanguages(plan)
	if languages == 0 {
		return lefthookJobLanguages
	}
	return (languages & lefthookJobLanguages) | hisscatalog.LanguageGo
}

// lefthookLanguageNames names languages for the rendering's header, in a fixed order.
func lefthookLanguageNames(languages hisscatalog.Language) string {
	names := make([]string, 0, 2)
	if languages&hisscatalog.LanguageGo != 0 {
		names = append(names, "Go")
	}
	if languages&hisscatalog.LanguageRust != 0 {
		names = append(names, "Rust")
	}
	return strings.Join(names, ", ")
}

// lefthookPreCommitJobs renders the pre-commit jobs of languages. The Rust clippy job runs the
// gate's own clippy command (gating.CargoClippyArgs), so a commit and a push lint alike.
func lefthookPreCommitJobs(languages hisscatalog.Language) string {
	jobs := ""
	if languages&hisscatalog.LanguageGo != 0 {
		jobs += "    gofmt:\n      glob: \"*.go\"\n" + lefthookRun("gofmt -w {staged_files}") + "      stage_fixed: true\n" +
			"    govet:\n      glob: \"*.go\"\n" + lefthookRun(lefthookGovernedCommand("go vet"))
	}
	if languages&hisscatalog.LanguageRust != 0 {
		clippy := "cargo " + strings.Join(gating.CargoClippyArgs(), " ")
		jobs += "    rustfmt:\n      glob: \"*.rs\"\n" + lefthookRun(cargoCommand("cargo fmt", "cargo fmt --all --check")) +
			"    clippy:\n      glob: \"*.rs\"\n" + lefthookRun(cargoCommand("cargo clippy", clippy))
	}
	return jobs
}

// lefthookPrePushJobs renders the pre-push jobs of languages: the Go vulnerability gate for Go
// (govulnGateArgs), the HISS-12 secrets scan, and the diff-scoped docstring coverage check for every language.
func lefthookPrePushJobs(shape lefthookShape) string {
	jobs := ""
	if shape.languages&hisscatalog.LanguageGo != 0 {
		var command string
		if shape.toolGovuln {
			command = lefthookGovernedCommand(govulnGateArgs + " -- " + govulnToolScanner)
		} else {
			command = requiredToolGuard(govuln.DefaultScanner, govulnInstallHint, lefthookGovernedCommand(govulnGateArgs))
		}
		jobs += "    security:\n" + lefthookRun(command)
	}
	secretsCmd := requiredToolGuard("gitleaks", gitleaksInstallHint, lefthookGovernedCommand("security secrets"))
	docstringsCmd := lefthookGovernedCommand("docstrings check --pre-push")
	return jobs + "    secrets:\n" + lefthookRun(secretsCmd) + "    docstrings:\n      use_stdin: true\n" + lefthookRun(docstringsCmd)
}

// reuseLintCommand renders the run line of the reuse-lint job: reuse lint at the release line
// praetor pins for REUSE (supplychain.ReuseActionVersion), the one the step of the emitted
// workflow runs (reuseWorkflow). It runs only where the root still carries REUSE.toml or
// LICENSES/ (rootGuardCommand), is skipped with the reason where reuse is not installed, as every
// third-party tool is (optionalToolGuard), and fails, naming the pin, on another reuse major. The
// line holds no quote (lefthookPythonCommand) and no ": ": the version reads as its digits and
// dots alone, so the comparison needs neither.
func reuseLintCommand() string {
	major := supplychain.ReuseMajor()
	pinned := "if [ x$(reuse --version | head -n 1 | tr -dc 0-9. | cut -d . -f 1) = x" + major +
		" ]; then reuse lint; else echo reuse " + major + ".x is required, the release line " +
		supplychain.ReuseActionRef() + " runs in CI >&2; exit 1; fi"
	return rootGuardCommand("[ -f "+supplychain.ReuseFile+" ] || [ -d "+supplychain.LicensesDir+" ]",
		supplychain.ReuseFile+" or "+supplychain.LicensesDir+"/", "reuse lint", optionalToolGuard("reuse", pinned))
}

// lefthookReuseJob renders the reuse-lint pre-commit job when shape carries it.
func lefthookReuseJob(shape lefthookShape) string {
	if !shape.reuse {
		return ""
	}
	return "    " + reuseLintJob + ":\n" + lefthookRun(reuseLintCommand())
}

// reuseLintJob is the name of the pre-commit job that runs reuse lint.
const reuseLintJob = "reuse-lint"

// lefthookReuseNote is the header lines of a rendering carrying the reuse-lint job.
func lefthookReuseNote(shape lefthookShape) string {
	if !shape.reuse {
		return ""
	}
	return "# REUSE.toml or LICENSES/ was present at adoption: the reuse-lint job runs\n" +
		"# reuse lint at the release line " + supplychain.ReuseActionRef() + " runs in CI.\n" +
		"# It skips where reuse is not installed and fails on another reuse major.\n"
}

// lefthookHeader is the rendering's leading comment, naming the languages it carries jobs for.
func lefthookHeader(shape lefthookShape) string {
	scope := "HISS Governance"
	if names := lefthookLanguageNames(shape.languages); names != "" {
		scope = names + " & " + scope
	}
	return "# Lefthook Configuration (" + scope + ")\n" +
		"# Go jobs are always present so later tracked modules need no re-adoption;\n" +
		"# Rust follows the detected languages.\n" +
		"# Governance commands fail closed: a failing or missing praetorctl blocks the\n" +
		"# commit or push. The pre-commit audit runs --offline; the pre-push audit\n" +
		"# reads the forge's live Actions state when a token and a github.com origin\n" +
		"# are present. The pre-push gate job signs a receipt only after a Go\n" +
		"# (go.mod) or Cargo (Cargo.lock) toolchain stage ran. A root with neither\n" +
		"# gets no receipt: the job names the languages it could not verify and\n" +
		"# admits the push; a root with either fails when its stages did not run.\n" +
		lefthookReuseNote(shape)
}

// lefthookShape is what one lefthook.yml rendering carries jobs for: the languages
// (lefthookLanguages), with reuse set, the reuse-lint pre-commit job of a repository that
// declares its licensing the REUSE way (supplychain.ReuseDeclared), and with toolGovuln set,
// the go tool pre-push security job for a repository that pins govulncheck in its tool module.
type lefthookShape struct {
	languages  hisscatalog.Language
	reuse      bool
	toolGovuln bool
}

// otherReuse is shape with the reuse-lint job switched: the rendering adoption wrote while the
// repository did, or did not, declare REUSE. It is Praetor's own text, which adoption migrates
// like an earlier rendering (classifyLefthookConfig).
func (shape lefthookShape) otherReuse() lefthookShape {
	return lefthookShape{languages: shape.languages, reuse: !shape.reuse, toolGovuln: shape.toolGovuln}
}

// otherToolGovuln is shape with the tool module govulncheck switch inverted: the rendering adoption
// wrote while the repository did, or did not, declare govulncheck in tools/go/go.mod.
func (shape lefthookShape) otherToolGovuln() lefthookShape {
	return lefthookShape{languages: shape.languages, reuse: shape.reuse, toolGovuln: !shape.toolGovuln}
}

// buildLefthookYAMLFor renders lefthook.yml with the jobs of shape (the languages, and the
// reuse-lint job for a REUSE repository), and with the checkpoint lifecycle jobs when checkpoint
// is set. It opens with a document start and folds every run line longer than yamllint's default
// limit (lefthookRun), so an adopter whose hooks lint the whole tree with yamllint's defaults
// accepts it (BUG-782). The pre-push merge-check job refuses merge commits dropping first-parent
// work (Order: engine-dropped-hunk-gate-20261027).
func buildLefthookYAMLFor(shape lefthookShape, checkpoint bool) string {
	governed := lefthookGovernedCommand
	checkpointJobs := ""
	if checkpoint {
		checkpointJobs = "agent-checkpoint-tool:\n  commands:\n    checkpoint:\n" +
			lefthookRun(lefthookPythonCommand("-B "+checkpointScript+" --event tool --json --marker")) +
			"agent-checkpoint-stop:\n  commands:\n    checkpoint:\n" +
			lefthookRun(lefthookPythonCommand("-B "+checkpointScript+" --event stop --json --marker"))
	}
	return lefthookHeader(shape) +
		"---\n" +
		checkpointJobs + "pre-commit:\n" +
		"  parallel: true\n" +
		"  commands:\n" +
		lefthookPreCommitJobs(shape.languages) + lefthookReuseJob(shape) +
		"    context-check:\n" + lefthookRun(governed("compile-context --verify")) +
		"    hiss-audit:\n" + lefthookRun(governed(preCommitAuditArgs)) +
		"\n" +
		"post-commit:\n" +
		"  commands:\n" +
		"    state-sync:\n" + lefthookRun(governed("state sync .")) +
		"    dedupe-cadence:\n" + lefthookRun(governed("dedupe cadence --threshold=20 --record .")) +
		"\n" +
		"pre-push:\n" +
		"  parallel: false\n" +
		"  commands:\n" +
		lefthookPrePushJobs(shape) +
		"    merge-check:\n" +
		"      use_stdin: true\n" +
		lefthookRun(mergeCheckPrePushCommand()) +
		"    flavor-audit:\n" + lefthookRun(governed("flavor audit .")) +
		"    audit:\n" + lefthookRun(governed(prePushAuditArgs)) +
		"    gate:\n" + lefthookRun(governed(prePushGateArgs))
}

// maxPrePushRefs bounds the ref updates pre-push merge-check inspects from stdin (HISS-02).
const maxPrePushRefs = 64

// mergeCheckPrePushCommand reads git pre-push ref lines (<local-ref> <local-oid> <remote-ref>
// <remote-oid>) from stdin and runs merge-check over each pushed range whose local and remote
// OIDs are both non-zero; when no pushed range exists on stdin (ref deletion, new branch with
// all-zero remote OID, or empty stdin), it prints a stated skip reason to stderr. It counts
// ref lines and fails closed past maxPrePushRefs.
func mergeCheckPrePushCommand() string {
	limit := strconv.Itoa(maxPrePushRefs)
	return "count=0; ran=0; while read -r _ loid _ roid; do " +
		"count=$((count + 1)); " +
		"if [ $count -gt " + limit + " ]; then " +
		"echo merge-check: pushed refs exceed limit " + limit + " >&2; exit 1; fi; " +
		"if [ x$(echo $loid | tr -d 0) != x ] && [ x$(echo $roid | tr -d 0) != x ]; then " +
		"ran=1; " + lefthookGovernedCommand("merge-check --range=$roid..$loid") + " || exit $?; " +
		"fi; done; " +
		"if [ $ran = 0 ]; then echo no pushed commit range on stdin, skipping merge-check >&2; fi"
}

// blockEvasionTemplate is the agent PreToolUse interceptor adoption writes. It is not a git
// hook: git skips hooks entirely on --no-verify, so only the agent harness can observe the
// command. buildBlockEvasionPY fills the placeholders from internal/agenthook.
//
// It used to carry its own copy of the rules, older and weaker than the engine's, and it
// allowed what it could not read: an empty or non-JSON stdin, a payload without
// tool_input.command, and it crashed with exit 1 (not blocking) on a JSON array. It now reads
// a bounded stdin and refuses, with the blocking exit 2, any input that is not one JSON object
// carrying a nonempty tool_input.command, and any command over the Python scan bounds.
// Native payloads of other clients are agenthook's dialects, reached through
// `praetorctl hook`; this script does not guess at them.
//
// The rendering passes black and flake8 at 100 columns with their defaults (BUG-782): the
// generated values go through the layouts in emitted_layout.go, and every function stays
// within the 35 lines the strictest public dogfood policy allows (checkpoint_loc_test.go).
const blockEvasionTemplate = `#!/usr/bin/env python3
# SPDX-License-Identifier: EUPL-1.2
"""Agent PreToolUse evasion interceptor (HISS), written by praetorctl adopt.

Wire this script as a PreToolUse hook of the agent harness's shell tool. The harness passes
the pending tool call as one JSON object on stdin with the shell command at
tool_input.command; a command may instead be passed as arguments. Exit code 2 blocks the
call and returns the reason to the agent. Input of any other shape is refused, not allowed.

The rules and their refusals are the engine's built-in command policy (internal/agenthook),
rendered at adoption; operator rules belong in hooks.command_policy.deny of .standards.yaml.

A git hook cannot observe --no-verify because git skips hooks entirely, so this script
is deliberately not part of lefthook.yml.
"""

import json
import os
import re
import subprocess
import sys

MAX_INPUT_BYTES = {{MAX_INPUT_BYTES}}
MAX_SCAN_CHARS = {{MAX_SCAN_CHARS}}
MAX_SCAN_LINE_CHARS = {{MAX_SCAN_LINE_CHARS}}
MAX_REASON_BYTES = {{MAX_REASON_BYTES}}
BLOCK_EXIT = 2

{{REFUSALS}}
{{CONFLICT_SIDE_PATTERN}}
RULES = [
{{RULES}}]


def check_rule_binding():
    """Refuse when RULES lost the conflict-side rule the generated-file exemption binds."""
    if not any(pattern == CONFLICT_SIDE_PATTERN for pattern, _ in RULES):
        raise Blocked("[BLOCKED BY HISS] missing conflict-side rule")


{{RULE_PREFILTERS}}

# The RULES judged without the words of read-only commands chained after a commit. Each
# pattern has a name of its own: wrapped inside the list, it would read as two items with
# the comma between them forgotten.
{{READ_ONLY_EXEMPT_PATTERNS}}READ_ONLY_EXEMPT = [
{{READ_ONLY_EXEMPT}}]
{{READ_ONLY_WORDS}}{{READ_ONLY_VETO}}
LEFTHOOK_DISABLED = [
{{LEFTHOOK_DISABLED}}]
LEFTHOOK_NARROWING = {{LEFTHOOK_NARROWING}}


class Blocked(Exception):
    pass


def read_payload(stream):
    """Read one bounded tool-call payload and return (command, cwd)."""
    raw = stream.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("hook input exceeds " + str(MAX_INPUT_BYTES) + " bytes")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("hook input must be one JSON object")
    cwd = payload.get("cwd")
    if cwd is None:
        cwd = ""
    elif not isinstance(cwd, str):
        raise ValueError("cwd must be text")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        raise ValueError("tool_input must be an object")
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        raise ValueError("tool_input.command must be nonempty text")
    return command, cwd


def read_payload_command(stream):
    """Read one bounded tool-call payload and require a shell command."""
    return read_payload(stream)[0]


def pending_call():
    """Select the pending (command, cwd) from arguments or standard input."""
    if len(sys.argv) > 1:
        return " ".join(sys.argv[1:]), ""
    if sys.stdin.isatty():
        raise Blocked(NO_INPUT_REFUSAL)
    try:
        return read_payload(sys.stdin.buffer)
    except (ValueError, OSError, RecursionError) as error:
        raise Blocked(INVALID_INPUT_REFUSAL + str(error)) from error


def pending_command():
    """Select the pending command from arguments or standard input."""
    return pending_call()[0]


def check_environment(environ):
    """Reject environment settings that bypass the configured checks."""
    value = environ.get("LEFTHOOK")
    for disabled, refusal in LEFTHOOK_DISABLED:
        if value == disabled:
            raise Blocked(refusal)
    for name in LEFTHOOK_NARROWING:
        if environ.get(name):
            raise Blocked(NARROWING_REFUSAL)


def without_read_only_words(command):
    """Remove read-only command words before judging exempt policy rules."""
    # The words of git log, head, sed -n and the other read-only commands READ_ONLY_WORDS
    # names, chained after ;, &&, || or |, belong to that command and are dropped, its name
    # kept. A command holding a construct READ_ONLY_VETO names keeps every word.
    if re.search(READ_ONLY_VETO, command):
        return command
    return re.sub(READ_ONLY_WORDS, r"\1\2", command)


def join_line_continuations(command):
    """Normalize shell line continuations before matching policy rules."""
    # A backslash followed by a newline (LF or CRLF) joins lines without regex backtracking.
    return re.sub(r"\\\r?\n", " ", command)


{{COMMAND_SEGMENTS}}# The git rule with an option run (the short skip flag rule) is searched once per run (#1283).
# re retries a rule at every git it finds, and a git inside an option token (-git, --x=git,
# -C dir/git) starts at a boundary of the run an earlier git already walked: each retry walked
# the rest of that run again, quadratic in the line. A start at a walked boundary reaches the
# same end, and only a run's end can be followed by the rest of the rule (every option starts
# with a blank and a dash), so skipping it keeps re.search's answer. The adopter interceptor
# carries this code byte for byte (TestEmittedInterceptorSearchesLikeTheEngineGuard).
GIT_OPTION_RUN_HEAD = r"\bgit("
GIT_OPTION_RUN_JOIN = r")*\s+("


def search(pattern, text):
    """re.search(pattern, text) is not None, with the git option-run rule in linear time."""
    literals = RULE_PREFILTERS.get(pattern, ())
    if literals and not any(literal in text for literal in literals):
        return False
    head, join, tail = pattern.partition(GIT_OPTION_RUN_JOIN)
    if not join or not head.startswith(GIT_OPTION_RUN_HEAD):
        return re.search(pattern, text) is not None
    first = len(GIT_OPTION_RUN_HEAD)
    option = re.compile(head[first:])
    rest = re.compile(r"\s+(" + tail)
    walked = set()
    for found in re.finditer(r"\bgit", text):
        position = found.end()
        if position in walked:
            continue
        while position not in walked:
            walked.add(position)
            step = option.match(text, position)
            if step is None or step.end() == position:
                break
            position = step.end()
        if rest.match(text, position):
            return True
    return False


def check_command(command, cwd=""):
    """Reject oversized commands and commands matching the evasion policy."""
    raw_command = command
    command = join_line_continuations(command)
    # re backtracks, so a longer command or line could stall this script past the harness's
    # hook timeout. Such a command is refused, never truncated.
    if len(command) > MAX_SCAN_CHARS:
        raise Blocked(SCAN_BOUND_REFUSAL)
    if max(len(line) for line in command.split("\n")) > MAX_SCAN_LINE_CHARS:
        raise Blocked(SCAN_BOUND_REFUSAL)
    try:
        segments = command_segments(raw_command, READ_ONLY_EXEMPT_1)
    except ValueError as error:
        raise Blocked(INVALID_INPUT_REFUSAL + str(error)) from error
    judged = without_read_only_words(command)
    for pattern, refusal in RULES:
        text = judged if pattern in READ_ONLY_EXEMPT else command
        if search_command(pattern, text, segments, READ_ONLY_EXEMPT_1):
            if pattern == CONFLICT_SIDE_PATTERN and allows_generated_conflict_side(
                raw_command, cwd
            ):
                continue
            reason = (refusal + pattern).encode()[:MAX_REASON_BYTES]
            raise Blocked(reason.decode(errors="ignore"))


def main():
    """Validate the pending tool call and exit with the harness refusal status."""
    try:
        check_rule_binding()
        check_environment(os.environ)
        command, cwd = pending_call()
        check_command(command, cwd)
    except Blocked as blocked:
        sys.stderr.write(str(blocked) + "\n")
        sys.exit(BLOCK_EXIT)
    sys.exit(0)


if __name__ == "__main__":
    main()
`

// evasionCommandSegments preserves quoted words while bounding the short-flag rule to one command.
const evasionCommandSegments = `def commit_command(command, short_pattern):
    """Reuse the short-flag rule's Git option prefilter without its flag tail."""
    head, _, _ = short_pattern.partition(GIT_OPTION_RUN_JOIN)
    domain = head + GIT_OPTION_RUN_JOIN + r"commit\b|am\b)"
    return search(domain, join_line_continuations(command))


def command_segments(command, short_pattern):
    """Scan executable message bodies iteratively, with no recursive parser calls."""
    queue, parts = [(command, False)], []
    for index in range(len(command) + 1):
        if index >= len(queue):
            break
        spans, nested = scan_shell_input(queue[index], short_pattern)
        parts.extend(spans)
        queue.extend(nested)
        if len(queue) > len(command) + 1:
            raise ValueError(
                f"invalid shell command: executable span bound exceeded: {len(command) + 1}"
            )
    return parts


def scan_shell_input(source, short_pattern):
    """Choose command parsing or executable extraction from document data."""
    command, document = source
    if not document:
        return scan_command_spans(command, short_pattern)
    spans = CommandSpans(command, short_pattern)
    for _ in range(len(command)):
        if spans.position >= len(command):
            break
        spans.document_step()
    if spans.stack:
        raise ValueError("invalid shell command: unbalanced shell stack")
    if spans.documents:
        raise ValueError("invalid shell command: unterminated here-document")
    spans.nested.extend((execution, False) for execution in spans.word_executions)
    return [], spans.nested


def scan_command_spans(command, short_pattern):
    """Mask data operands while collecting executable message substitutions."""
    if not commit_command(command, short_pattern):
        return [(command, bool(re.search(READ_ONLY_VETO, command)))], []
    spans = CommandSpans(command, short_pattern)
    for _ in range(len(command)):
        if spans.position >= len(command):
            break
        spans.step()
    spans.split(len(command), len(command))
    if spans.stack:
        raise ValueError("invalid shell command: unbalanced shell stack")
    if spans.documents:
        raise ValueError("invalid shell command: unterminated here-document")
    if spans.whole:
        return [("".join(spans.judged), True)], spans.nested
    return spans.parts, spans.nested


class CommandSpans:
    """Walk raw shell spans with bounded frames and here-document body lines."""

    nesting_limit = 16
    here_line_limit = 256
    state_start = READ_ONLY_VETO.index("(?i:")
    state_pattern = READ_ONLY_VETO[state_start:]
    here_pattern = r"^<<(-?)[ \t]*(\"[^\"]*\"|'[^']*'|[-A-Za-z0-9_]+)"
    redirect_pattern = r"^&?[<>](?:[<>|]|&[0-9-]*)?"
    data_option_pattern = re.compile(
        r"^(--(?:message|file|reuse-message|reedit-message|author|date)(=|$)|-[mFCc])"
    )
    array_expansion_pattern = re.compile(
        r"\$(?:@|\{(?:@|!?[A-Za-z_][A-Za-z0-9_]*\[@\]|![A-Za-z_][A-Za-z0-9_]*@\}))"
    )
    literal_pattern = re.compile(r'[^"\\$\x60\n]+')

    def __init__(self, command, short_pattern):
        """Initialize raw offsets, data masking and the shell-state veto."""
        self.command, self.judged = command, list(command)
        self.short_pattern, self.uncertain = short_pattern, False
        self.parts, self.stack, self.documents = [], [], []
        self.position = self.start = self.here_lines = 0
        self.whole = bool(re.search(self.state_pattern, command))
        self.whole |= bool(re.search(r"--%|%[;&|]", command))
        self.word_start = self.execution_start = -1
        self.execution_depth = 0
        self.next_data = self.redirect_data = self.word_expansion = False
        self.word_splitting = False
        self.arguments_uncertain = False
        self.command_word_seen = False
        self.git_command = ""
        self.word_executions, self.nested = [], []

    def top(self):
        """Return the innermost quote or substitution terminator."""
        return self.stack[-1] if self.stack else ""

    def push(self, closer):
        """Bound simultaneously open lexical frames; fail closed at the limit."""
        if len(self.stack) == self.nesting_limit:
            raise ValueError("invalid shell command: nesting bound exceeded: 16")
        self.stack.append(closer)
        return True

    def quoted_step(self):
        """Handle escapes and constructs also active inside double quotes."""
        ch = self.command[self.position]
        if ch == "\\":
            self.uncertain = True
            self.position += 2
            if self.position > len(self.command):
                raise ValueError("invalid shell command: trailing escape")
            return True, True
        if ch in ('"', "\x60"):
            if self.top() == ch:
                self.close_frame()
            elif ch == "\x60":
                return True, self.open_execution("\x60", 1)
            else:
                self.push(ch)
            self.position += 1
            return True, True
        if ch == "$":
            self.mark_expansion()
            if self.command.startswith("$(", self.position):
                return True, self.open_execution(")", 2)
        return False, True

    def step(self):
        """Advance a word or construct, retaining double-quoted punctuation."""
        if self.word_step():
            return True
        handled, ok = self.quoted_step()
        if handled:
            return ok
        if self.top() == '"':
            literal = self.literal_pattern.match(self.command, self.position)
            if literal:
                self.position = literal.end()
                return True
            self.uncertain |= self.command[self.position] == "\n"
            self.position += 1
            return True
        return self.structural_step()

    def structural_step(self):
        """Interpret punctuation only outside literal double-quoted text."""
        ch = self.command[self.position]
        if ch == "'":
            return self.single_quote()
        if ch in "()":
            return self.parenthesis(ch)
        if ch == "#":
            return self.comment()
        return self.boundary_step(ch)

    def boundary_step(self, ch):
        """Handle boundaries, redirections and ordinary unquoted characters."""
        if ch in "<>":
            return self.redirect_or_execution()
        if ch == "\n":
            return self.newline()
        if ch in ";&|":
            return self.separator()
        self.control_character(ch)
        self.position += 1
        return True

    def word_step(self):
        """Start outer words and complete them at ordinary blanks."""
        if self.stack:
            return False
        if self.command[self.position] in " \t":
            self.finish_word(self.position)
            self.position += 1
            return True
        if self.word_start < 0 and self.word_boundary():
            self.word_start = self.position
        return False

    def finish_word(self, end):
        """Exclude only a data operand; other expansions retain the full scan."""
        if self.word_start < 0:
            return
        start = self.word_start
        word = self.command[start:end]
        self.enter_git_command(word, end)
        data = self.next_data or self.redirect_data
        self.mask_word(word, end)
        self.command_word_seen |= not self.redirect_data
        self.nested.extend((execution, False) for execution in self.word_executions)
        if data:
            self.next_data = self.next_data and self.redirect_data
        self.word_start = self.execution_start = -1
        self.word_expansion = self.word_splitting = self.redirect_data = False
        self.word_executions = []

    def mask_word(self, word, end):
        """Exclude data; retain splitting after the command word, before subcommands."""
        offset = self.data_offset(word)
        if offset >= 0 and not self.word_splitting and not self.arguments_uncertain:
            self.mask(self.word_start + offset, end)
        else:
            self.uncertain |= self.word_expansion
        self.arguments_uncertain |= self.command_word_seen and self.word_splitting

    def enter_git_command(self, word, end):
        """Identify the Git subcommand before interpreting its operands."""
        if self.git_command or word not in ("commit", "am"):
            return
        start = self.start
        if commit_command(self.command[start:end], self.short_pattern):
            self.git_command = word

    def data_offset(self, word):
        """Identify a full data operand or an option's attached value."""
        if self.next_data or self.redirect_data:
            return 0
        if self.git_command != "commit":
            return -1
        option = self.data_option_pattern.match(word)
        if option is None:
            return -1
        self.next_data = option.end() == len(word) and not option[0].endswith("=")
        return option.end()

    def mask(self, start, end):
        """Remove data from short-option matching without changing offsets."""
        self.judged[start:end] = " " * (end - start)

    def mark_expansion(self):
        """Retain splitting for array expansions even inside double quotes."""
        self.word_expansion = True
        self.word_splitting |= not self.stack or (
            self.execution_start < 0
            and self.array_expansion_pattern.match(self.command, self.position)
            is not None
        )

    def redirect_or_execution(self):
        """Recognise process substitutions before ordinary redirections."""
        if self.command.startswith(("<(", ">("), self.position):
            self.word_splitting = True
            return self.open_execution(")", 2)
        return self.redirection()

    def open_execution(self, closer, width):
        """Record the outermost executable body within the current word."""
        self.mark_expansion()
        if self.execution_start < 0:
            self.execution_start = self.position + width
            self.execution_depth = len(self.stack) + 1
        self.position += width
        return self.push(closer)

    def close_frame(self):
        """Retain executable bodies for independent iterative command scans."""
        if len(self.stack) == self.execution_depth:
            start, end = self.execution_start, self.position
            self.word_executions.append(self.command[start:end])
            self.execution_start, self.execution_depth = -1, 0
        self.stack.pop()

    def parenthesis(self, ch):
        """Handle grouping independently from other structural characters."""
        if ch == "(":
            self.whole |= self.top() != ")"
            self.position += 1
            return self.push(")")
        if self.top() == ")":
            self.close_frame()
        else:
            self.whole = True
        self.position += 1
        return True

    def control_character(self, ch):
        """Keep unsupported syntax and positional globs conservative."""
        if self.stack:
            return
        glob = ch in "*?["
        self.word_expansion |= glob
        self.word_splitting |= glob
        if ch in "{}^!" or ord(ch) > 126 or ord(ch) < 32 and ch != "\t":
            self.whole = True

    def word_boundary(self):
        """Reject escaped blanks and operators as lexical word boundaries."""
        if self.position == 0:
            return True
        if self.command[self.position - 1] not in " \t\n;|&(<>":
            return False
        escapes = 0
        for index in range(self.position - 2, -1, -1):
            if self.command[index] != "\\":
                break
            escapes += 1
        return escapes % 2 == 0

    def comment(self):
        """Ignore word-starting comments, including quotes and backslashes."""
        if not self.word_boundary():
            self.position += 1
            return True
        end = self.command.find("\n", self.position)
        if end < 0:
            end = len(self.command)
        self.mask(self.position, end)
        self.uncertain |= bool(self.stack)
        self.position = end
        return True

    def document_data(self, document, start):
        """Exclude body text while keeping executable expansions available."""
        position = self.position
        body = self.command[start:position]
        self.mask(start, self.position)
        if document[4] and any(ch in body for ch in "$\x60"):
            self.word_expansion = True
            self.nested.append((body, True))

    def document_step(self):
        """Treat document text as data; parse only executable substitutions."""
        if self.stack:
            return self.step()
        ch = self.command[self.position]
        if ch == "\\":
            self.position += min(2, len(self.command) - self.position)
        elif self.command.startswith("$(", self.position):
            return self.open_execution(")", 2)
        elif ch == "\x60":
            return self.open_execution("\x60", 1)
        else:
            self.position += 1
        return True

    def separator(self):
        """Distinguish combined-output redirection from command boundaries."""
        if self.command.startswith("&>", self.position):
            return self.redirection()
        if not self.stack:
            self.split(self.position, self.position + 1)
        self.position += 1
        return True

    def single_quote(self):
        """Consume literal text; refuse an unmatched quote."""
        end = self.command.find("'", self.position + 1)
        if end < 0:
            raise ValueError("invalid shell command: unbalanced quote")
        end += 1
        start = self.position
        literal = self.command[start:end]
        self.uncertain |= "\n" in literal or "\r" in literal
        self.position = end
        return True

    def split(self, end, next_position):
        """Refuse splitting commit/am arguments before resetting command context."""
        self.finish_word(end)
        if self.git_command and self.arguments_uncertain and not self.stack:
            raise ValueError(
                "argument list unknown at scan time: write arguments literally or quote expansion"
            )
        start = self.start
        part = "".join(self.judged[start:end])
        self.whole |= self.uncertain and commit_command(part, self.short_pattern)
        self.parts.append(
            (part, bool(re.search(READ_ONLY_VETO, self.command[start:end])))
        )
        self.start = next_position
        self.uncertain = False
        self.next_data = self.redirect_data = False
        self.arguments_uncertain = False
        self.command_word_seen = False
        self.git_command = ""

    def redirection(self):
        """Keep descriptor duplication and document openers in their span."""
        if not self.stack:
            self.finish_word(self.position)
        position = self.position
        rest = self.command[position:]
        if rest.startswith("<<"):
            match = re.match(self.here_pattern, rest)
            if match is None:
                raise ValueError(
                    "invalid shell command: unsupported here-document delimiter"
                )
            if len(self.documents) == self.nesting_limit:
                raise ValueError(
                    "invalid shell command: pending here-document bound exceeded: 16"
                )
            delimiter = match[2].strip("\"'")
            self.documents.append(
                (
                    delimiter,
                    match[1] == "-",
                    len(self.parts),
                    len(self.stack),
                    delimiter == match[2],
                )
            )
            self.position += match.end()
            return True
        redirect = re.match(self.redirect_pattern, rest)[0]
        self.position += len(redirect)
        self.redirect_data = not self.stack and not any(
            ch in redirect for ch in "0123456789-"
        )
        return True

    def newline(self):
        """Consume bounded document bodies before ending an outer command."""
        depth = len(self.stack)
        has_document = any(doc[3] == depth for doc in self.documents)
        self.uncertain |= depth > 0 and not has_document
        self.position += 1
        if depth == 0:
            self.split(self.position - 1, self.position)
        remaining = []
        for document in self.documents:
            if document[3] != depth:
                remaining.append(document)
                continue
            body_start = self.position
            self.document_body(document[0], document[1])
            self.document_data(document, body_start)
        self.documents = remaining
        if depth == 0:
            self.start = self.position
        return True

    def document_body(self, delimiter, tabs):
        """Consume bounded body lines; refuse unterminated or over-bound input."""
        while self.here_lines < self.here_line_limit:
            if self.position >= len(self.command):
                break
            self.here_lines += 1
            position = self.position
            line, found, _ = self.command[position:].partition("\n")
            self.position += len(line) + bool(found)
            if tabs:
                line = line.lstrip("\t")
            if line == delimiter:
                return True
        if self.here_lines == self.here_line_limit:
            raise ValueError(
                "invalid shell command: here-document body-line bound exceeded: 256"
            )
        raise ValueError("invalid shell command: unterminated here-document")


def search_command(pattern, text, segments, short_pattern):
    """Search short commit/am flags after each span's read-only exemption."""
    if pattern != short_pattern:
        return search(pattern, text)
    for segment in segments:
        text, veto = segment
        if not veto:
            text = without_read_only_words(text)
        if "-" in text and search(
            pattern, join_line_continuations(text).replace("\n", " ")
        ):
            return True
    return False


CONFLICT_STRATEGY_VALUES = {
    "merge": "sXmFS",
    "pull": "sXSjro",
    "rebase": "sXxCS",
    "cherry-pick": "mXS",
    "revert": "mXS",
}
CONFLICT_LIMIT = 256
CONFLICT_ATTR_BYTES = 65536
CONFLICT_PRELUDE = (
    "!",
    "if",
    "then",
    "else",
    "elif",
    "while",
    "until",
    "do",
    "time",
    "command",
    "builtin",
    "exec",
    "nohup",
    "setsid",
)
CONFLICT_ENV_BOOL = ("-i", "--ignore-environment", "-0", "--null", "-v", "--debug")
CONFLICT_GIT_BOOL = (
    "--no-pager",
    "-p",
    "--paginate",
    "-P",
    "--no-optional-locks",
    "--no-lazy-fetch",
    "--no-replace-objects",
    "--no-advice",
)
CONFLICT_GIT_VAL = (
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
    "--attr-source",
)
CONFLICT_TAINTED_CFG = (
    "core.attributesfile",
    "core.worktree",
    "core.bare",
    "include.path",
)
CONFLICT_SHARED_SAFE = (
    "-q",
    "--quiet",
    "--no-quiet",
    "--progress",
    "--no-progress",
    "--overlay",
    "--no-overlay",
    "--ignore-skip-worktree-bits",
    "--no-ignore-skip-worktree-bits",
)
CONFLICT_CHECKOUT_SAFE = (
    "-f",
    "--force",
    "--no-force",
    "--overwrite-ignore",
    "--no-overwrite-ignore",
    "--ignore-other-worktrees",
    "--no-ignore-other-worktrees",
)
CONFLICT_RESTORE_SAFE = (
    "-W",
    "--worktree",
    "--no-worktree",
    "--ignore-unmerged",
    "--no-ignore-unmerged",
)
CONFLICT_INDEX_SAFE = (
    "-u",
    "--index",
    "--no-index",
    "-q",
    "--quiet",
    "--no-quiet",
    "-f",
    "--force",
    "--no-force",
    "-n",
    "--no-create",
    "--create",
    "--temp",
    "--no-temp",
    "--ignore-skip-worktree-bits",
    "--no-ignore-skip-worktree-bits",
)


class ConflictTokens:
    """Split a shell command into static literal statements, failing closed."""

    def __init__(self, command):
        """Initialize lexical state for bounded conflict-side statement splitting."""
        self.command = command
        self.pos = 0
        self.quote = ""
        self.in_word = False
        self.word = []
        self.current = []
        self.statements = []
        self.changed_dir = False

    def parse(self):
        """Return literal token lists per statement, or None on dynamic syntax."""
        if len(self.command) > MAX_SCAN_CHARS:
            return None
        for _ in range(len(self.command) + 1):
            if self.pos >= len(self.command):
                break
            if not self.step():
                return None
        if self.quote or not self.flush_statement():
            return None
        return self.statements

    def step(self):
        """Advance one byte or escape sequence under the active quote mode."""
        if self.quote == "'":
            return self.single_step()
        if self.quote == '"':
            return self.double_step()
        return self.unquoted_step()

    def single_step(self):
        """Consume literal single-quoted bytes while refusing embedded newlines."""
        ch = self.command[self.pos]
        if ch in "\r\n":
            return False
        self.pos += 1
        if ch == "'":
            self.quote = ""
            return True
        self.word.append(ch)
        return True

    def double_step(self):
        """Consume double-quoted bytes while refusing expansions and newlines."""
        ch = self.command[self.pos]
        if ch in "$\x60\r\n":
            return False
        if ch == '"':
            self.quote = ""
            self.pos += 1
            return True
        if ch == "\\":
            return self.double_escape()
        self.word.append(ch)
        self.pos += 1
        return True

    def consume_continuation(self):
        """Skip an unquoted or double-quoted backslash-newline continuation."""
        if self.command.startswith("\\\n", self.pos):
            self.pos += 2
            return True
        if self.command.startswith("\\\r\n", self.pos):
            self.pos += 3
            return True
        return False

    def double_escape(self):
        """Resolve one backslash sequence inside double quotes."""
        if self.consume_continuation():
            return True
        if self.pos + 1 >= len(self.command):
            return False
        nxt = self.command[self.pos + 1]
        if nxt in '"\\$\x60':
            self.word.append(nxt)
            self.pos += 2
            return True
        self.word.append("\\")
        self.pos += 1
        return True

    def unquoted_step(self):
        """Consume unquoted syntax, splitting statements and refusing expansions."""
        ch = self.command[self.pos]
        if ch in " \t":
            self.pos += 1
            return self.flush_word()
        if ch in ('"', "'"):
            self.in_word = True
            self.quote = ch
            self.pos += 1
            return True
        if ch == "\\":
            return self.unquoted_escape()
        if ch in ";\n":
            self.pos += 1
            return self.flush_statement() and not self.changed_dir
        if ch in "&|":
            return self.operator_step()
        return self.comment_step() if ch == "#" else self.plain_step(ch)

    def unquoted_escape(self):
        """Consume an unquoted line continuation or two-character backslash escape."""
        if self.consume_continuation():
            return True
        if self.pos + 1 >= len(self.command):
            return False
        self.in_word = True
        self.word.append(self.command[self.pos + 1])
        self.pos += 2
        return True

    def plain_step(self, ch):
        """Append one ordinary byte while refusing dynamic shell metacharacters."""
        if ch in "$\x60()<>!{}\r":
            return False
        self.in_word = True
        self.word.append(ch)
        self.pos += 1
        return True

    def operator_step(self):
        """Carry the working directory only across success chains."""
        if not self.command.startswith("&&", self.pos):
            return False
        self.pos += 2
        return self.flush_statement()

    def comment_step(self):
        """Skip a word-starting comment to end of line or keep # inside a word."""
        if self.in_word:
            self.word.append("#")
            self.pos += 1
            return True
        end = self.command.find("\n", self.pos)
        self.pos = len(self.command) if end < 0 else end
        return True

    def flush_word(self):
        """Append the accumulated token to the current statement within bounds."""
        if not self.in_word:
            return True
        if len(self.current) >= CONFLICT_LIMIT:
            return False
        self.current.append("".join(self.word))
        self.word = []
        self.in_word = False
        return True

    def flush_statement(self):
        """Finish any pending token and record a non-empty statement."""
        if not self.flush_word():
            return False
        if not self.current:
            return True
        if len(self.statements) >= CONFLICT_LIMIT:
            return False
        self.changed_dir |= self.current[0] == "cd"
        self.statements.append(self.current)
        self.current = []
        return True


def allows_generated_conflict_side(command, cwd=""):
    """Allow conflict-side git commands only when every path is linguist-generated."""
    statements = ConflictTokens(command).parse()
    if not statements:
        return False
    current_dir = resolve_initial_conflict_dir(cwd)
    exempted = 0
    for statement in statements[:CONFLICT_LIMIT]:
        current_dir, matched, allowed = evaluate_conflict_statement(
            statement, current_dir
        )
        if matched and not allowed:
            return False
        if matched:
            exempted += 1
    return exempted > 0


def resolve_initial_conflict_dir(cwd):
    """Resolve the hook input cwd or fall back to the process working directory."""
    try:
        return os.path.abspath(cwd if cwd else os.getcwd())
    except OSError:
        return ""


def evaluate_conflict_statement(tokens, current_dir):
    """Judge one statement, returning (next_dir, matched_conflict, allowed)."""
    cmd, rest, stmt_dir, tainted = unwrap_conflict_prelude(tokens, current_dir)
    if tainted or conflict_git_declaration(cmd, rest):
        return current_dir, True, False
    if cmd == "cd" and tokens[0] == "cd":
        return resolve_conflict_cd(rest, stmt_dir), False, True
    if cmd in ("cd", "pushd", "popd"):
        return current_dir, True, False
    if not is_conflict_git_program(cmd):
        has_git = any(
            is_conflict_git_program(tok)
            or re.match(r"^-[0iv]*S", tok)
            or (
                tok.startswith("--s")
                and "--split-string".startswith(tok.partition("=")[0])
            )
            for tok in rest[:CONFLICT_LIMIT]
        )
        return current_dir, has_git, False
    return evaluate_git_conflict_call(rest, current_dir, stmt_dir)


def conflict_git_declaration(cmd, args):
    """Refuse bare exports and assignments affecting later calls."""
    return cmd in ("export", "declare", "typeset", "readonly") and any(
        arg.startswith("GIT_") for arg in args[:CONFLICT_LIMIT]
    )


def evaluate_git_conflict_call(args, current_dir, stmt_dir):
    """Evaluate one git command after prelude unwrapping."""
    sub, sub_args, git_dir, opt_tainted = parse_git_conflict_global(args, stmt_dir)
    triggered, operands, valid = parse_conflict_subcommand(sub, sub_args)
    if not triggered:
        return current_dir, False, True
    if not valid or opt_tainted or not git_dir:
        return current_dir, True, False
    return current_dir, True, all_operands_linguist_generated(git_dir, operands)


def is_conflict_git_program(token):
    """Report whether token names a git executable."""
    base = token.replace("\\", "/").rsplit("/", 1)[-1]
    return base in ("git", "git.exe")


def unwrap_conflict_prelude(tokens, base_dir):
    """Strip leading assignments, shell keywords and env wrappers."""
    directory = base_dir
    tainted = False
    idx = 0
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(tokens):
            break
        tok = tokens[idx]
        name = conflict_assignment_name(tok)
        if name:
            tainted |= name.startswith("GIT_")
            idx += 1
            continue
        if tok in CONFLICT_PRELUDE:
            idx += 1
            continue
        if tok == "env":
            idx, directory, env_bad = consume_conflict_env(tokens, idx + 1, directory)
            tainted |= env_bad
            continue
        nxt = idx + 1
        return tok, tokens[nxt:], directory, tainted
    return "", [], directory, tainted


def conflict_assignment_name(token):
    """Return the variable name when token is a shell NAME=VALUE assignment."""
    name, sep, _ = token.partition("=")
    if not sep or not name:
        return ""
    if not (name[0].isalpha() or name[0] == "_"):
        return ""
    for ch in name[1:CONFLICT_LIMIT]:
        if not (ch.isalnum() or ch == "_"):
            return ""
    return name


def consume_conflict_env(tokens, start, base_dir):
    """Consume env options and inline assignments up to the wrapped command."""
    directory = base_dir
    tainted = False
    idx = start
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(tokens):
            break
        tok = tokens[idx]
        if tok == "--":
            return idx + 1, directory, tainted
        name = conflict_assignment_name(tok)
        if name:
            tainted |= name.startswith("GIT_")
            idx += 1
            continue
        if not tok.startswith("-") or tok == "-":
            return idx, directory, tainted
        idx, directory, bad = step_conflict_env_option(tokens, idx, directory)
        tainted |= bad
    return len(tokens), directory, tainted


def step_conflict_env_option(tokens, idx, directory):
    """Consume one env option and return (next_index, directory, tainted)."""
    tok = tokens[idx]
    if tok in CONFLICT_ENV_BOOL:
        return idx + 1, directory, False
    if tok.startswith("--unset=") or (tok.startswith("-u") and len(tok) > 2):
        return idx + 1, directory, False
    if tok.startswith("--chdir="):
        return idx + 1, join_conflict_dir(directory, tok[8:]), False
    if tok.startswith("-C") and len(tok) > 2:
        return idx + 1, join_conflict_dir(directory, tok[2:]), False
    return separate_conflict_env_option(tokens, idx, directory)


def separate_conflict_env_option(tokens, idx, directory):
    """Consume space-separated -C/--chdir and -u/--unset flags on env."""
    tok = tokens[idx]
    if tok in ("-C", "--chdir"):
        if idx + 1 >= len(tokens):
            return idx + 1, "", True
        return idx + 2, join_conflict_dir(directory, tokens[idx + 1]), False
    if tok in ("-u", "--unset"):
        if idx + 1 >= len(tokens):
            return idx + 1, directory, True
        return idx + 2, directory, False
    return idx + 1, directory, True


def resolve_conflict_cd(args, base_dir):
    """Resolve a static cd destination or return empty string when unresolved."""
    items = args[1:] if args and args[0] == "--" else args
    if len(items) != 1 or items[0] in ("", "-"):
        return ""
    return join_conflict_dir(base_dir, items[0])


def join_conflict_dir(base_dir, target):
    """Join target onto base_dir, refusing unresolved shell characters."""
    if not base_dir or not target or target.startswith("~"):
        return ""
    if any(ch in "$\x60*?[]{}\x00\r\n" for ch in target):
        return ""
    if os.path.isabs(target):
        return os.path.normpath(target)
    return os.path.normpath(os.path.join(base_dir, target))


def parse_git_conflict_global(tokens, base_dir):
    """Consume git global options, chaining -C paths and marking unsafe flags."""
    directory = base_dir
    tainted = False
    idx = 0
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(tokens):
            break
        tok = tokens[idx]
        if not tok.startswith("-") or tok == "-":
            nxt = idx + 1
            return tok, tokens[nxt:], directory, tainted
        if tok == "--":
            after = idx + 2
            sub = tokens[idx + 1] if idx + 1 < len(tokens) else ""
            return sub, tokens[after:], directory, True
        idx, directory, bad = step_git_conflict_global(tokens, idx, directory)
        tainted |= bad
    return "", [], directory, tainted


def step_git_conflict_global(tokens, idx, directory):
    """Process one git global option token and return (next_idx, dir, tainted)."""
    tok = tokens[idx]
    if tok in CONFLICT_GIT_BOOL:
        return idx + 1, directory, False
    if tok.startswith("-C"):
        return consume_git_global_dir(tokens, idx, directory)
    if tok.startswith("-c"):
        return consume_git_global_cfg(tokens, idx, directory)
    if tok in CONFLICT_GIT_VAL:
        return min(idx + 2, len(tokens)), directory, True
    return idx + 1, directory, True


def consume_git_global_dir(tokens, idx, directory):
    """Resolve git -C <dir> and -C<dir>, preserving directory on empty -C."""
    tok = tokens[idx]
    if len(tok) > 2:
        return idx + 1, join_conflict_dir(directory, tok[2:]), False
    if idx + 1 >= len(tokens):
        return idx + 1, "", True
    val = tokens[idx + 1]
    next_dir = join_conflict_dir(directory, val) if val else directory
    return idx + 2, next_dir, False


def consume_git_global_cfg(tokens, idx, directory):
    """Validate git -c <key=val> and -c<key=val> against attribute overrides."""
    tok = tokens[idx]
    if len(tok) > 2:
        return idx + 1, directory, is_tainted_git_config(tok[2:])
    if idx + 1 >= len(tokens):
        return idx + 1, directory, True
    return idx + 2, directory, is_tainted_git_config(tokens[idx + 1])


def is_tainted_git_config(pair):
    """Refuse git -c overrides that redirect attributes or working tree roots."""
    key, sep, _ = pair.partition("=")
    if not sep or not key:
        return True
    lower = key.strip().lower()
    return lower in CONFLICT_TAINTED_CFG or lower.startswith(("attr.", "includeif."))


def parse_conflict_subcommand(sub, args):
    """Classify a git subcommand and extract path operands on conflict flags."""
    if sub in CONFLICT_STRATEGY_VALUES:
        return parse_conflict_merge(args, CONFLICT_STRATEGY_VALUES[sub]), [], False
    if sub in ("checkout", "restore"):
        return parse_conflict_checkout_restore(sub, args)
    if sub == "checkout-index":
        return parse_conflict_checkout_index(args)
    return False, [], True


def parse_conflict_merge(args, values):
    """Report whether the arguments select the ours merge strategy."""
    for idx, tok in enumerate(args[:CONFLICT_LIMIT]):
        if tok == "--":
            return False
        if tok == "--strategy=ours" or is_short_strategy_flag(tok, values, "sours"):
            return True
        if (
            idx + 1 < len(args)
            and args[idx + 1] == "ours"
            and (tok == "--strategy" or is_short_strategy_flag(tok, values, "s"))
        ):
            return True
    return False


def is_short_strategy_flag(token, values, suffix):
    """Scan up to the strategy suffix, stopping at the first value option."""
    if len(token) <= 1 or not token.startswith("-") or token.startswith("--"):
        return False
    if not token.endswith(suffix):
        return False
    end = len(token) - len(suffix)
    return not any(ch in values for ch in token[1:end])


def parse_conflict_checkout_restore(sub, args):
    """Parse git checkout or restore for --ours/--theirs and path operands."""
    after_sep = False
    triggered = False
    valid = True
    operands = []
    for tok in args[:CONFLICT_LIMIT]:
        if not after_sep and tok == "--":
            after_sep = True
            continue
        if not after_sep and tok.startswith("-"):
            trig, ok = classify_checkout_restore_flag(sub, tok)
            triggered = triggered or trig
            valid = valid and ok
            continue
        operands.append(tok)
    return triggered, operands, valid


def classify_checkout_restore_flag(sub, flag):
    """Classify one checkout or restore option for side trigger and safety."""
    if len(flag) >= 4 and ("--ours".startswith(flag) or "--theirs".startswith(flag)):
        return True, True
    if flag in CONFLICT_SHARED_SAFE:
        return False, True
    extra = CONFLICT_CHECKOUT_SAFE if sub == "checkout" else CONFLICT_RESTORE_SAFE
    short_ok = "fq23" if sub == "checkout" else "qW23"
    if flag in extra:
        return False, True
    return classify_checkout_restore_short(flag, short_ok)


def classify_checkout_restore_short(flag, short_ok):
    """Classify a single-dash option bundle on git checkout or restore."""
    if len(flag) <= 1 or not flag.startswith("-") or flag.startswith("--"):
        return False, False
    body = flag[1:]
    has_side = "2" in body or "3" in body
    if all(ch in short_ok for ch in body):
        return has_side, True
    if has_side and all(ch in "dfmpltqSW23" for ch in body):
        return True, False
    return False, False


def parse_conflict_checkout_index(args):
    """Parse git checkout-index for --stage=2/3 and path operands."""
    after_sep = False
    triggered = False
    valid = True
    operands = []
    idx = 0
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(args):
            break
        tok = args[idx]
        if not after_sep and tok == "--":
            after_sep = True
            idx += 1
            continue
        if not after_sep and tok.startswith("-"):
            idx, trig, ok = classify_checkout_index_flag(args, idx)
            triggered = triggered or trig
            valid = valid and ok
            continue
        operands.append(tok)
        idx += 1
    return triggered, operands, valid


def classify_checkout_index_flag(args, idx):
    """Inspect one git checkout-index option token."""
    tok = args[idx]
    if tok in CONFLICT_INDEX_SAFE:
        return idx + 1, False, True
    if len(tok) > 1 and tok.startswith("-") and not tok.startswith("--"):
        if all(ch in "uqfn" for ch in tok[1:]):
            return idx + 1, False, True
    return classify_checkout_index_stage(args, idx)


def classify_checkout_index_stage(args, idx):
    """Parse --stage=<n> and --stage <n> on git checkout-index."""
    tok = args[idx]
    opt, sep, val = tok.partition("=")
    if sep and len(opt) >= 5 and "--stage".startswith(opt):
        trig, ok = classify_stage_value(val)
        return idx + 1, trig, ok
    if not sep and len(tok) >= 5 and "--stage".startswith(tok):
        if idx + 1 >= len(args):
            return idx + 1, True, False
        trig, ok = classify_stage_value(args[idx + 1])
        return idx + 2, trig, ok
    return idx + 1, False, False


def classify_stage_value(value):
    """Classify a checkout-index --stage value for stage 2/3 trigger and validity."""
    if value in ("2", "3"):
        return True, True
    return False, value in ("1", "all")


def valid_conflict_operand(directory, operand):
    """Reject missing, dot, directory, glob, magic, backslash and dynamic paths."""
    if operand in ("", ".", "..") or operand.endswith(("/", "/.", "/..")):
        return False
    if operand[0] in (":", "~") or any(ch in "*?[]{}$\x60\\\x00\r\n" for ch in operand):
        return False
    return not os.path.isdir(os.path.join(directory, operand))


def all_operands_linguist_generated(directory, operands):
    """Verify every operand resolves to linguist-generated set or true in directory."""
    if not operands or len(operands) > CONFLICT_LIMIT or not os.path.isdir(directory):
        return False
    if not all(
        valid_conflict_operand(directory, op) for op in operands[:CONFLICT_LIMIT]
    ):
        return False
    stdout = run_conflict_check_attr(directory, operands)
    if not stdout:
        return False
    fields = stdout.decode("utf-8", errors="replace").split("\x00")
    if len(fields) != 3 * len(operands) + 1 or fields[-1] != "":
        return False
    for index, operand in enumerate(operands[:CONFLICT_LIMIT]):
        base = 3 * index
        if (
            fields[base] != operand
            or fields[base + 1] != "linguist-generated"
            or fields[base + 2] not in ("set", "true")
        ):
            return False
    return True


def conflict_probe_environment():
    """Match util.WithGitProbeEnvironment: PATH alone from the host, Git's own sources off."""
    return {
        "PATH": os.environ.get("PATH", ""),
        "LANG": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
    }


def run_conflict_check_attr(directory, operands):
    """Match util.GitProbeArgs for this read, in conflict_probe_environment."""
    environment = conflict_probe_environment()
    try:
        result = subprocess.run(
            [
                "git",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=" + os.devnull,
                "check-attr",
                "-z",
                "linguist-generated",
                "--",
                *operands,
            ],
            cwd=directory,
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return b""
    if result.returncode:
        return b""
    if max(len(result.stdout), len(result.stderr)) > CONFLICT_ATTR_BYTES:
        return b""
    return result.stdout


`

// noInputRefusal is the refusal of a call with neither arguments nor piped input. It is the
// interceptor's own: the Go engine always reads the payload its client pipes in.
const noInputRefusal = "[BLOCKED BY HISS] input: PreToolUse JSON on stdin or command arguments required"

// interceptorRefusal is one refusal text the interceptor prints, under its Python name.
type interceptorRefusal struct {
	name string
	text string
}

// interceptorRefusals returns the refusal texts the interceptor declares, one module
// constant each, in the order they are rendered. Every text but noInputRefusal is
// agenthook's wording, so the interceptor refuses in the engine's words (BUG-1014).
func interceptorRefusals() []interceptorRefusal {
	refusals := []interceptorRefusal{
		{"NO_INPUT_REFUSAL", noInputRefusal},
		{"INVALID_INPUT_REFUSAL", agenthook.InvalidInputRefusal},
		{"NARROWING_REFUSAL", agenthook.NarrowingRefusal},
		{"SCAN_BOUND_REFUSAL", agenthook.ScanBoundRefusal()},
	}
	seen := map[string]bool{}
	for _, rule := range agenthook.BuiltinRules() {
		if name := ruleRefusalName(rule.Invariant); !seen[name] {
			seen[name] = true
			refusals = append(refusals, interceptorRefusal{name, rule.RefusalPrefix()})
		}
	}
	return refusals
}

// ruleRefusalName is the Python name of the refusal a rule of invariant prints ahead of its
// pattern: HISS_REFUSAL, DEV_01_REFUSAL.
func ruleRefusalName(invariant string) string {
	return strings.ToUpper(strings.ReplaceAll(invariant, "-", "_")) + "_REFUSAL"
}

// buildBlockEvasionPY renders the interceptor from the engine's command policy: the built-in
// rules (agenthook.BuiltinRules), the read-only exemption of the rules that carry it
// (agenthook.ReadOnlyWords, ReadOnlyVeto), the Lefthook environment checks, the input bound,
// the scan bounds of the Python adapters (agenthook.MaxScanChars, MaxScanLineChars) and the
// refusal texts. It never includes operator rules; those are repository configuration
// (ADR-0011).
//
// Each exempt rule's pattern is assigned to a name of its own (READ_ONLY_EXEMPT_1, ...) and
// READ_ONLY_EXEMPT lists the names. A pattern too long for one line is laid out as adjacent
// literals, and directly inside the list those read as two items with the comma between them
// forgotten: CodeQL reported it in every adopter (py/implicit-string-concatenation-in-list,
// #1219).
func buildBlockEvasionPY() string {
	var refusals, rules, exemptPatterns, exempt, disabled strings.Builder
	for _, refusal := range interceptorRefusals() {
		refusals.WriteString(pythonAssignment(refusal.name, pyToken{refusal.text, pyString}))
	}
	exemptCount := 0
	for _, rule := range agenthook.BuiltinRules() {
		pattern := pyToken{rule.Source, pyRaw}
		if rule.Source == agenthook.ConflictSideSource {
			pattern = pyToken{"CONFLICT_SIDE_PATTERN", pyName}
		}
		rules.WriteString(pythonPairEntry(pattern, pyToken{ruleRefusalName(rule.Invariant), pyName}))
		if rule.ReadOnlyExempt {
			exemptCount++
			name := "READ_ONLY_EXEMPT_" + strconv.Itoa(exemptCount)
			exemptPatterns.WriteString(pythonAssignment(name, pyToken{rule.Source, pyRaw}))
			exempt.WriteString(pythonItemLines("    ", pyToken{name, pyName}, ","))
		}
	}
	for _, value := range agenthook.LefthookDisableValues() {
		refusal := pyToken{agenthook.LefthookDisabledRefusal(value), pyString}
		disabled.WriteString(pythonPairEntry(pyToken{value, pyString}, refusal))
	}
	return strings.NewReplacer(
		"{{COMMAND_SEGMENTS}}", evasionCommandSegments,
		"{{MAX_INPUT_BYTES}}", strconv.Itoa(agenthook.MaxInputBytes),
		"{{MAX_SCAN_CHARS}}", strconv.Itoa(agenthook.MaxScanChars),
		"{{MAX_SCAN_LINE_CHARS}}", strconv.Itoa(agenthook.MaxScanLineChars),
		"{{MAX_REASON_BYTES}}", strconv.Itoa(agenthook.MaxReasonBytes),
		"{{REFUSALS}}", refusals.String(),
		"{{RULES}}", rules.String(),
		"{{RULE_PREFILTERS}}", interceptorPrefilters(),
		"{{CONFLICT_SIDE_PATTERN}}", pythonAssignment("CONFLICT_SIDE_PATTERN", pyToken{agenthook.ConflictSideSource, pyRaw}),
		"{{READ_ONLY_EXEMPT_PATTERNS}}", exemptPatterns.String(),
		"{{READ_ONLY_EXEMPT}}", exempt.String(),
		"{{READ_ONLY_WORDS}}", pythonAssignment("READ_ONLY_WORDS", pyToken{agenthook.ReadOnlyWords, pyRaw}),
		"{{READ_ONLY_VETO}}", pythonAssignment("READ_ONLY_VETO", pyToken{agenthook.ReadOnlyVeto, pyRaw}),
		"{{LEFTHOOK_DISABLED}}", disabled.String(),
		"{{LEFTHOOK_NARROWING}}", pythonStringTuple(agenthook.LefthookNarrowingVariables()),
	).Replace(blockEvasionTemplate)
}

// interceptorPrefilters renders the Go policy's necessary literal lists, keyed
// by the same pattern objects RULES judges, without repeating their source text.
func interceptorPrefilters() string {
	var entries strings.Builder
	for index, rule := range agenthook.BuiltinRules() {
		if len(rule.RequiredAny) > 0 {
			entries.WriteString("    RULES[" + strconv.Itoa(index) + "][0]: " + pythonStringTuple(rule.RequiredAny) + ",\n")
		}
	}
	return "RULE_PREFILTERS = {\n" + entries.String() + "}\n"
}

// pythonStringTuple renders plain ASCII names as a Python tuple literal of strings, laid out
// as black leaves it: no trailing comma unless the tuple holds one element.
func pythonStringTuple(values []string) string {
	quoted := make([]string, 0, len(values))
	for _, value := range values {
		quoted = append(quoted, `"`+value+`"`)
	}
	if len(quoted) == 1 {
		return "(" + quoted[0] + ",)"
	}
	return "(" + strings.Join(quoted, ", ") + ")"
}

// buildFallbackPreCommitScript renders the hook installed when lefthook is unavailable.
// It runs the same engine launcher as the lefthook jobs (engineLauncherFile) and fails closed
// when the launcher is absent or cannot resolve an engine.
func buildFallbackPreCommitScript() string {
	missing := "'[HISS] " + engineLauncherFile + " is missing; refusing to commit unverified changes. " +
		"Run praetorctl adopt to restore it'"
	return "#!/usr/bin/env bash\n" +
		fallbackPreCommitMarker + " (installed because lefthook is not available)\n" +
		"set -euo pipefail\n" +
		"if [ ! -f " + engineLauncherFile + " ]; then echo " + missing + " >&2; exit 1; fi\n" +
		lefthookGovernedCommand("compile-context --verify") + "\n" +
		lefthookGovernedCommand(preCommitAuditArgs) + "\n"
}

// reconcileGitHooks classifies an existing lefthook.yml before it installs anything
// (classifyLefthookConfig). A configuration that is neither a current nor an earlier Praetor
// rendering is kept, --force included, and not activated (keepLefthookConfig). Otherwise the
// checkpoint bundle is installed, lefthook.yml is written, migrated or verified, and local git
// hooks are activated for the rendering praetor wrote. The engine launcher is reconciled
// independently of whether lefthook.yml is written (#1172).
func reconcileGitHooks(ctx context.Context, s *adoptSession) error {
	existing, exists, err := s.readExistingLefthook()
	if err != nil {
		return err
	}
	shape, err := s.lefthookShape(ctx)
	if err != nil {
		return err
	}
	if err := reconcilePlannedEngineLauncher(ctx, s); err != nil {
		return err
	}
	var identity lefthookIdentity
	if exists {
		identity = classifyLefthookConfig(existing, shape)
	}
	if identity.reason != "" {
		return keepLefthookConfig(ctx, s, identity, existing)
	}
	checkpointReady, err := reconcileCheckpointLifecycle(ctx, s, false)
	if err != nil {
		return err
	}
	lefthookWritten, err := s.renderLefthook(ctx, lefthookTarget{shape: shape, checkpoint: checkpointReady}, existing, identity.prior)
	if err != nil {
		return err
	}
	warnPreservedCheckpoint(s, checkpointReady, lefthookWritten)
	if err := reconcileEvasionHook(ctx, s, false); err != nil {
		return err
	}
	if s.opts.SkipHookActivation {
		return nil
	}
	return s.activateGitHooks(ctx, lefthookWritten)
}

// reconcilePlannedEngineLauncher reconciles the hook engine launcher when it is planned or
// installed (#1172).
func reconcilePlannedEngineLauncher(ctx context.Context, s *adoptSession) error {
	if !launcherInstalledOrPlanned(s) {
		return nil
	}
	return reconcileEngineLauncher(ctx, s)
}

// renderLefthook writes lefthook.yml for target and reports whether it did: the configuration an
// earlier adoption wrote under the other REUSE switch is migrated (migrateReuseSwitch), and any
// other is rendered as writeLefthookConfig decides, prior marking an exact earlier rendering.
func (s *adoptSession) renderLefthook(ctx context.Context, target lefthookTarget, existing []byte, prior bool) (bool, error) {
	written, err := s.migrateReuseSwitch(target, existing)
	if err != nil || written {
		return written, err
	}
	return s.writeLefthookConfig(ctx, target, existing, prior)
}

// keepLefthookConfig records why adoption keeps lefthook.yml and reconciles beside it what
// Praetor owns: the checkpoint files, and the interceptor, refreshed from an unedited earlier
// rendering only when the configuration does not extend the canonical policy, whose vendored
// bundle owns both (BUG-858). Outside that policy the checkpoint bundle is refreshed as one unit
// while every file is absent, current or an earlier Praetor text, the copies AuditCheckpointBundle
// reports; once the kept configuration runs a copy of its own (keptConfigOwnsCheckpoint), each
// file stays as it is and only absent ones are installed. When the kept configuration does not
// call the launcher yet, adoption reports the prefix to use (#1172).
func keepLefthookConfig(ctx context.Context, s *adoptSession, identity lefthookIdentity, existing []byte) error {
	vendored := identity.canonical || keptConfigOwnsCheckpoint(ctx, s)
	if _, err := reconcileCheckpointLifecycle(ctx, s, vendored); err != nil {
		return err
	}
	detail := identity.reason
	if !lefthookCallsEngineLauncher(existing) {
		detail += "; " + keptLefthookLauncherNote()
	}
	s.report.recordSkipped(lefthookFile, detail)
	return reconcileEvasionHook(ctx, s, identity.canonical)
}

func keptLefthookLauncherNote() string {
	return "existing lefthook.yml does not call the engine launcher yet; run hooks through sh " + engineLauncherFile + " <args>"
}

func lefthookCallsEngineLauncher(existing []byte) bool {
	var parsed map[string]any
	if err := yaml.Unmarshal(existing, &parsed); err != nil {
		return false
	}
	jobs := lefthookconfig.Jobs(parsed)
	for i := 0; i < len(jobs) && i < maxLefthookJobs; i++ {
		if strings.Contains(jobs[i].Run, engineLauncherFile) {
			return true
		}
	}
	return false
}

// lefthookTarget is the rendering this run writes: the jobs of shape, and the checkpoint
// lifecycle jobs when checkpoint is set.
type lefthookTarget struct {
	shape      lefthookShape
	checkpoint bool
}

// writeLefthookConfig writes target's rendering over an earlier Praetor rendering, and otherwise
// scaffolds it. It reports whether it wrote. classifyLefthookConfig has kept every other
// configuration, so existing is absent, prior, or a current rendering for target's shape, line
// endings aside:
//
//   - A migration writes the rendering's own LF bytes even over a CRLF checkout of an earlier
//     one: activation trusts only those exact bytes (lefthookConfigIsPraetor), and git stores the
//     working-tree LF text unchanged under core.autocrlf.
//   - The rendering for the other REUSE switch is migrated before this runs (migrateReuseSwitch),
//     so a prior existing here is an earlier template.
//   - The current rendering without checkpoint jobs gains them once the lifecycle is installed.
//     The one with them is kept when this run did not install the lifecycle, so a run without
//     --lock-source-root does not strip them.
//   - Under --force, a CRLF checkout of the current rendering is rewritten with its LF bytes:
//     the scaffold verifies such a copy, so it would stay bytes activation refuses.
//
// The scaffold reads lefthook.yml only as a regular file, so a symlinked one is kept and
// reported unverified, --force included.
func (s *adoptSession) writeLefthookConfig(ctx context.Context, target lefthookTarget, existing []byte, prior bool) (bool, error) {
	current := buildLefthookYAMLFor(target.shape, target.checkpoint)
	match := matchCurrentLefthook(existing, target.shape)
	if prior {
		return true, s.migrateLefthookConfig(current, "Migrated an earlier Praetor-generated Lefthook configuration to the current template")
	}
	if handled, written, err := s.handleLefthookMatch(current, match, target.checkpoint); handled {
		return written, err
	}
	state, err := s.scaffoldFile(ctx, scaffold{
		rel:      lefthookFile,
		perm:     filePerm,
		content:  []byte(current),
		created:  "Scaffolded Lefthook configuration for local pre-commit and pre-push enforcement",
		verified: "Existing Lefthook configuration verified present",
	})
	return state == scaffoldWritten, err
}

// handleLefthookMatch processes existing Lefthook configuration matching target shape.
func (s *adoptSession) handleLefthookMatch(current string, match lefthookMatch, targetCheckpoint bool) (handled bool, written bool, err error) {
	if !match.found {
		return false, false, nil
	}
	if !match.checkpoint && targetCheckpoint {
		return true, true, s.migrateLefthookConfig(current, "Added the checkpoint lifecycle jobs to the Praetor-generated Lefthook configuration")
	}
	if match.checkpoint && !targetCheckpoint {
		s.report.recordReconciled(lefthookFile, "Existing Praetor-generated Lefthook configuration kept with its checkpoint "+
			"lifecycle jobs; this run did not install the checkpoint lifecycle")
		return true, false, nil
	}
	if !match.exact && s.opts.Force {
		return true, true, s.migrateLefthookConfig(current, "Rewrote a line-ending checkout of the current Praetor-generated "+
			"Lefthook configuration with its LF bytes, the only bytes hook activation trusts")
	}
	return false, false, nil
}

// migrateLefthookConfig writes current, the rendering's own LF bytes, over a Praetor text at
// lefthook.yml and records detail. A dry run records the rewrite it would make.
func (s *adoptSession) migrateLefthookConfig(current, detail string) error {
	full, err := repoFile(s.repoPath, lefthookFile)
	if err != nil {
		return err
	}
	if err := s.write(full, []byte(current), filePerm); err != nil {
		return err
	}
	s.report.recordReconciled(lefthookFile, detail)
	return nil
}

// isLineEndingCheckout reports whether existing holds current's text in another consistent
// line-ending style: equal to it once line endings are normalised (util.CanonicalTextEquivalent),
// but not byte for byte. Mixed line endings are no checkout.
func isLineEndingCheckout(existing []byte, current string) bool {
	if bytes.Equal(existing, []byte(current)) {
		return false
	}
	equivalent, err := util.CanonicalTextEquivalent(existing, []byte(current))
	return err == nil && equivalent
}

// reconcileCheckpointLifecycle installs the checkpoint bundle. With vendored set, the
// repository carries the canonical hook policy, whose checkpoint scripts belong to that
// vendored bundle (reconcileCheckpointBundle).
func reconcileCheckpointLifecycle(ctx context.Context, s *adoptSession, vendored bool) (bool, error) {
	ready, err := reconcileCheckpointBundle(ctx, s, vendored)
	if err == nil {
		return ready, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	s.report.addWarning("checkpoint lifecycle unavailable: %v", err)
	return false, nil
}

func warnPreservedCheckpoint(s *adoptSession, ready, written bool) {
	if !ready || written {
		return
	}
	full, err := repoFile(s.repoPath, lefthookFile)
	if err != nil {
		return
	}
	data, err := readRepoFile(full)
	if err == nil && !bytes.Contains(data, []byte("agent-checkpoint-tool:")) {
		s.report.addWarning("existing lefthook.yml was preserved without checkpoint lifecycle jobs")
	}
}

// priorEvasionHookDigests are the digests (priorRendering) of every interceptor rendering a
// Praetor release wrote at evasionHookFile, keyed to what produced them; the current rendering
// is one of them. Audit does not read the interceptor, so --force keeps an edited copy: these
// texts are what adoption refreshes to the current rendering without --force, in the file's own
// consistent line-ending style. testdata/evasion reproduces each digest, and
// TestPriorEvasionHookDigests_Boundary_CurrentRenderingRecorded fails until a changed rendering
// is recorded here, so the next release still refreshes it (evasion_prior_test.go).
var priorEvasionHookDigests = map[string]string{
	"efd684e3c5df8832aa0776b2c0d65b136bd810cca43ab0abc5d423555578a14e": "refuse whole-side conflict resolution on non-generated paths",
	"6c6f93592ceb1781566f9862c45fc645c59bf8d232074797c1f27ffd3d67691c": "refuse commit/am argument lists with runtime splitting",
	"07b82432098bf77cfbaa590d926183831786af235b577a2a8ca9f9d1e68056aa": "splitting Git option values retain uncertainty before the subcommand",
	"48e31ba22b03e31c38f447d2f31bedb0cc7b38e65913a50d4530c9d183ac8c51": "quoted array expansions retain splitting inside data operands",
	"804a1a23108279ab7651d1e10e0a98190a63b291e3d261c482c19f478fa75ffc": "bounded command spans with redirection, substitution and here-document ownership",
	"3f2ab8c180c95fc84bcbafa58b563586126b689d2251424bf433f0f0206b6333": "complete emitted function docstrings",
	"b43f0818ef78cf285434e865abd9f78529e6064ebb9f4e8ab6ce97ed49637a59": "privilege refusal with shared necessary-literal prefilter",
	"64fa5045ca8d31b1917383b878a9549960cac8c8b684013369af171f9f2fcd3e": "HISS-16 labels, own pattern list",
	"15f46f44fcb492f59a63c186196d5be80250af02ac64b51087890094a0087cb5": "HISS labels, own pattern list",
	"3c0553691766524d3d7c22454e6acb4d6525295aa79f300a783121f329bad800": "engine rules, bounded JSON input",
	"eb5beb82cfcc85f4f398c504696750d889ffe49171e61956446adbcd0927dbde": "black-clean layout, engine refusal texts",
	"fed57187eef4b43b8d4810bcad13c1da8339d333ea74b675c0371cf6c93b309b": "abbreviated skip options, Windows hook removal",
	"93c213517c41de42c3a44b9f950b205a94d43d9c1ea7a202266912c793ae68cb": "read-only chained command exemption",
	"332845d1088325c24cd747bfc4e8c5e415132a46f06204fffcc267bc8af5d8f7": "find and in-place edit rules start at the first command word",
	"9db442d72dc16b74ce88250c1dbf1a0b05830bdc6716ab4b705c5aa1c7531a02": "named exempt patterns and a start-of-text veto anchor, clean under CodeQL (#1219)",
	"74a3c9cb08bd3afeaf4c0e0e3b05f0b9ad7518beee1173465477270ed71f569d": "raise from error in pending_command under adopter ruff B904",
	"e69d49af323fcd3b1d23394bc6736afa115629ff7925ffec664404bd048ec169": "refuse admin and API merges that bypass rulesets (#1300)",
	"6b9ba7a53a4c2c3a28da48031983ff879aed3f925974fd84bba58be1da19bf0c": "git option run searched once per run, linear in the line (#1283)",
	"526ccd7bd6ec2070ed8dc8dfb97a9f9857de99e9c49ae6359c15b5a88fc47273": "dev root ends in either path separator (#200)",
	"b8937e971450935197b92af4ff3b05adba551939fd90212b142030c8ba85ee06": "SPDX-License-Identifier line behind the shebang (#1281)",
	"682a8ed3eea87a45a9d6f4b9b5ddc68a1363a2cbeec0dca407cc50a6bee647dd": "current rendering after main changes and SPDX header",
	"d3dcb48d31aed45db876298e355fe4a815c688d1cac59ff4ec90b7d5b42cd669": "privilege escalation refusal and bounded diagnostics",
	"1adce72984aa3c355370298290876e99f536007ee486663eef61634659d0e55a": "whole-word literal boundary without codespell split",
}

// reconcileEvasionHook scaffolds the interceptor. It is generated, not audit-verified, so an
// edited copy is kept, --force included, and an unedited earlier rendering is refreshed
// (priorEvasionHookDigests). With vendored set, the repository carries the canonical hook
// policy, whose interceptor belongs to that vendored bundle: an existing copy is never
// refreshed, so the policy and its interceptor stay one version.
func reconcileEvasionHook(ctx context.Context, s *adoptSession, vendored bool) error {
	sc := scaffold{
		rel:       evasionHookFile,
		perm:      execPerm,
		content:   []byte(buildBlockEvasionPY()),
		created:   "Scaffolded standalone agent PreToolUse anti-evasion interceptor; the agent-hooks step registers the engine call",
		verified:  "Existing agent anti-evasion interceptor verified present",
		refreshed: "Refreshed an unedited earlier Praetor agent anti-evasion interceptor to the current rendering",
	}
	if !vendored {
		sc.prior = priorEvasionHookDigests
	}
	_, err := s.scaffoldFile(ctx, sc)
	return err
}

// activateGitHooks installs hooks through lefthook, or the fallback hook when lefthook
// is unavailable. It never activates a lefthook.yml that praetor did not write: hook
// commands are shell executed at the adopter's next commit. A dry run installs nothing and
// records the hook the run would install (planHookActivation).
func (s *adoptSession) activateGitHooks(ctx context.Context, lefthookWritten bool) error {
	if !lefthookWritten && !s.lefthookConfigIsPraetor(ctx) {
		s.report.recordSkipped(lefthookFile, "existing lefthook.yml is not byte for byte a Praetor rendering adoption can activate; "+
			"hooks were not activated. Review its run: commands and run 'lefthook install' yourself, or "+lefthookRegenerateHint)
		return nil
	}
	hooksDir, err := s.resolveHooksDirForInstall(ctx)
	if err != nil {
		s.report.addError("git hooks: %v", err)
		return nil
	}
	hookPath := filepath.Join(hooksDir, preCommitHook)
	if s.opts.DryRun {
		return s.planHookActivation(hookPath)
	}
	installed := fileExists(hookPath)
	if _, err := util.RunCommand(ctx, s.repoPath, "lefthook", "install"); err == nil {
		if !fileExists(hookPath) {
			s.report.addError("git hooks: lefthook install completed but %s was not created", hookPath)
			return nil
		}
		s.recordLefthookInstall(hookPath, installed)
		return nil
	}
	return s.installFallbackHook(hookPath)
}

// planHookActivation records, in a dry run, the pre-commit hook activateGitHooks installs at
// hookPath, and installs nothing: lefthook install when lefthook is on PATH, else the fallback
// hook, which installFallbackHook plans without writing. Only running lefthook install shows
// whether it succeeds; one that fails installs the fallback hook at the same path, so the planned
// path and whether it is created or reconciled hold either way. The dry run used to skip hook
// activation, so the hook the real run installs under .git/hooks was never previewed (#366).
func (s *adoptSession) planHookActivation(hookPath string) error {
	if _, err := exec.LookPath("lefthook"); err != nil {
		return s.installFallbackHook(hookPath)
	}
	s.recordLefthookInstall(hookPath, fileExists(hookPath))
	return nil
}

// recordLefthookInstall records the pre-commit hook lefthook install leaves at hookPath: created,
// or reconciled over the hook installed beforehand.
func (s *adoptSession) recordLefthookInstall(hookPath string, installed bool) {
	display := displayHookPath(s.repoPath, hookPath)
	if installed {
		s.report.recordReconciled(display, "Re-activated local Git hooks via lefthook install over the existing hook")
		return
	}
	s.report.recordCreated(display, "Activated local Git hooks via lefthook install")
}

// lefthookConfigIsPraetor reports whether the existing lefthook.yml is byte-identical to a
// configuration praetor scaffolds for this repository's shape, i.e. safe to activate without
// review. A shape it cannot read activates nothing.
func (s *adoptSession) lefthookConfigIsPraetor(ctx context.Context) bool {
	data, exists, err := s.readExistingLefthook()
	if err != nil || !exists {
		return false
	}
	shape, err := s.lefthookShape(ctx)
	if err != nil {
		return false
	}
	match := matchCurrentLefthook(data, shape)
	return match.exact && (!match.checkpoint || checkpointFilesPresent(s.repoPath))
}

// resolveHooksDirForInstall asks git for the hooks directory. Without git on PATH it
// falls back to <repo>/.git/hooks for plain checkouts and refuses gitlink checkouts.
//
// A core.hooksPath that leaves the managed hooks directory is refused with the audit's own
// finding (auditHooksPath), fix included: adoption used to install the hook in the directory it
// names, report success, and leave the next praetorctl audit to fail on it (#61). A failure to
// read the configuration is returned as it is, without the claim that a value is set.
func (s *adoptSession) resolveHooksDirForInstall(ctx context.Context) (string, error) {
	if _, err := exec.LookPath("git"); err != nil {
		gitDir := filepath.Join(s.repoPath, ".git")
		if !util.DirExists(gitDir) {
			return "", fmt.Errorf("git is not installed and %s is not a directory: %w", gitDir, err)
		}
		s.report.addWarning("git hooks: git is not on PATH; assumed the default hooks directory .git/hooks")
		return filepath.Join(gitDir, "hooks"), nil
	}
	hooksDir, err := ResolveGitHooksDir(ctx, s.repoPath)
	if err != nil {
		return "", err
	}
	if err := auditHooksPath(ctx, s.repoPath); err != nil {
		var finding *hooksPathFindingError
		if errors.As(err, &finding) {
			return "", fmt.Errorf("%w; adoption installs no hook while it is set", err)
		}
		return "", err
	}
	return hooksDir, nil
}

// foreignPreCommitNote says why adoption kept a pre-commit hook it did not write and what the
// operator can do about it.
const foreignPreCommitNote = "existing pre-commit hook was not written by praetor; kept, --force included, " +
	"because it is the repository's. Audit accepts it only when lefthook or the pre-commit framework wrote it " +
	"(AuditInstalledGitHook); otherwise remove it and re-run adopt to install the praetor hook"

// installFallbackHook writes the praetor pre-commit hook. An existing hook that praetor did
// not write is kept, --force included: the hook is the repository's, and adoption neither
// replaces nor moves it; audit decides whether a known runner wrote it. An existing
// praetor hook is rewritten, which restores its mode, and listed as reconciled, never as
// created. A pre-commit.bak an earlier adoption left under --force is reported, never removed.
// A dry run records the same entry and writes nothing.
func (s *adoptSession) installFallbackHook(hookPath string) error {
	display := displayHookPath(s.repoPath, hookPath)
	warnLegacyHookBackup(s, hookPath, display)
	script := []byte(buildFallbackPreCommitScript())
	var existing []byte
	installed := fileExists(hookPath)
	if installed {
		// #nosec G304 -- hookPath is the hooks directory git reported for this repository.
		data, err := os.ReadFile(hookPath)
		if err != nil {
			return fmt.Errorf("read existing hook %s: %w", hookPath, err)
		}
		if !isFallbackPreCommitHook(data) {
			s.report.recordSkipped(display, foreignPreCommitNote)
			return nil
		}
		existing = data
	}
	if err := s.write(hookPath, script, execPerm); err != nil {
		return err
	}
	switch {
	case !installed:
		s.report.recordCreated(display, "Installed fallback pre-commit hook (lefthook is not available)")
	case bytes.Equal(existing, script):
		s.report.recordReconciled(display, "Fallback pre-commit hook already installed (lefthook is not available)")
	default:
		s.report.recordReconciled(display, "Refreshed the praetor fallback pre-commit hook (lefthook is not available)")
	}
	return nil
}

// displayHookPath renders a hook path relative to the repository when possible.
func displayHookPath(repoPath, hookPath string) string {
	rel, err := filepath.Rel(repoPath, hookPath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return hookPath
	}
	return filepath.ToSlash(rel)
}

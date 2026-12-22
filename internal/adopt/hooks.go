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
{{CONFLICT_SIDE_PATTERN}}{{PRIVILEGE_PATTERN}}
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


def select_rule_text(pattern, raw_command, command, judged):
    """Choose raw shell input for lexed rules and normalized text for regex rules."""
    if pattern in (CONFLICT_SIDE_PATTERN, PRIVILEGE_PATTERN):
        return raw_command
    return judged if pattern in READ_ONLY_EXEMPT else command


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
        text = select_rule_text(pattern, raw_command, command, judged)
        match = search_command(pattern, text, segments, READ_ONLY_EXEMPT_1, cwd=cwd)
        if match:
            if match == CONFLICT_SIDE_PATTERN and allows_generated_conflict_side(
                raw_command, cwd
            ):
                continue
            source = match if isinstance(match, str) else pattern
            reason = (refusal + source).encode()[:MAX_REASON_BYTES]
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


def search_command(pattern, text, segments, short_pattern, *, cwd=""):
    """Dispatch lexed shell rules or search short commit/am flags across spans."""
    if pattern == CONFLICT_SIDE_PATTERN:
        return matches_conflict_side(text, cwd)
    if pattern == PRIVILEGE_PATTERN:
        return matches_privilege_command(text, cwd)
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


MAX_SHELL_NEST_DEPTH = 8
SHELL_WORK_LIMIT = 512
SHELL_LEX_LIMIT = 2048
SHELL_WORD_LIMIT = 512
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
SHELL_PRELUDE_KEYWORDS = (
    "!",
    "{",
    "if",
    "then",
    "else",
    "elif",
    "while",
    "until",
    "do",
)
STDIN_NONE = -1
STDIN_UNKNOWN = 0
STDIN_SCRIPT = 1
META_BRACE = 1
META_DYNAMIC = 2
ENV_SPLIT_DOLLAR = "\x00$"
CONFLICT_EXHAUSTED_SUB = "\x00exhausted"
DIRECT_PRIVILEGE_PROGRAMS = ("sudo", "doas", "pkexec", "run0")
SHELL_DECL_BUILTINS = ("export", "declare", "typeset", "readonly")
FIND_EXEC_PREDICATES = ("-exec", "-execdir", "-ok", "-okdir")
COPROC_COMPOUND_HEADS = ("{", "if", "while", "until", "for", "select", "case")
CONFLICT_SUBCOMMANDS = (
    "checkout",
    "restore",
    "merge",
    "pull",
    "rebase",
    "cherry-pick",
    "revert",
)
STRATEGY_SUBCOMMANDS = ("merge", "pull", "rebase", "cherry-pick", "revert")
CONFLICT_ENV_BOOL = ("-i", "--ignore-environment", "-0", "--null", "-v", "--debug")
CONFLICT_GIT_ALLOWED_LONG = (
    "no-pager",
    "paginate",
    "no-optional-locks",
    "no-lazy-fetch",
    "no-replace-objects",
    "no-advice",
)
CONFLICT_TAINTED_CFG = (
    "core.attributesfile",
    "core.worktree",
    "core.bare",
    "include.path",
)
CONFLICT_SHARED_SAFE_LONG = (
    "quiet",
    "no-quiet",
    "progress",
    "no-progress",
    "overlay",
    "no-overlay",
    "ignore-skip-worktree-bits",
    "no-ignore-skip-worktree-bits",
)
CONFLICT_CHECKOUT_SAFE_LONG = (
    "force",
    "no-force",
    "overwrite-ignore",
    "no-overwrite-ignore",
    "ignore-other-worktrees",
    "no-ignore-other-worktrees",
)
CONFLICT_RESTORE_SAFE_LONG = (
    "worktree",
    "no-worktree",
    "ignore-unmerged",
    "no-ignore-unmerged",
)
CONFLICT_INDEX_SAFE_LONG = (
    "index",
    "no-index",
    "quiet",
    "no-quiet",
    "force",
    "no-force",
    "no-create",
    "create",
    "temp",
    "no-temp",
    "ignore-skip-worktree-bits",
    "no-ignore-skip-worktree-bits",
)

QUOTE_STRIP_TABLE = str.maketrans("", "", "'\"\\")
QUOTE_PATH_TABLE = str.maketrans({"'": "", '"': "", "\\": "/"})
ANSI_SIMPLE_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}
ENV_SPLIT_ESCAPES = {
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "#": "#",
    "$": "$",
    "'": "'",
    '"': '"',
    "\\": "\\",
}
SHELL_OPERATORS = (
    ";;&",
    "&>>",
    "<<<",
    "<<",
    ";;",
    ";&",
    "&&",
    "||",
    "|&",
    "&>",
    ">>",
    ">&",
    "<&",
    "<>",
    ">|",
    ";",
    "|",
    "&",
    "(",
    ")",
    "\n",
    "<",
    ">",
)
REDIR_OPERATORS = {"&>>", "<<<", "<<", "&>", ">>", ">&", "<&", "<>", ">|", "<", ">"}
COMPOUND_DROP_WORDS = {"fi", "done", "}", "esac", "for", "select", "case"}
SHELL_SPECIAL_RE = re.compile(r'[\\\'"$#<>\n\x60(]')
DBL_SPECIAL_RE = re.compile(r'[\\"$\x60]')
DBL_WORD_RE = re.compile(r'[\\"]')
HERE_OPEN_RE = re.compile(
    r'^<<(-?)[ \t]*((?:\\.|"[^"\n]*"|\'[^\'\n]*\'|[^ \t\r\n;|&()<>"\'\\])+)'
)
BRACE_SEQ_RE = re.compile(
    r"^(?:[+-]?\d+\.\.[+-]?\d+|[A-Za-z]\.\.[A-Za-z])(?:\.\.[+-]?\d+)?$"
)
NEST_WORD_RE = re.compile(r"(?:sh|ksh93|\b(?:eval|coproc|flock|busybox))\b")
CONFLICT_WORD_RE = re.compile(
    r"\b(?:checkout|restore|merge|pull|rebase|cherry|revert|submodule|bisect|config)\b"
)
PRIV_WORD_RE = re.compile(r"\b(?:sudo|doas|pkexec|run0|su)\b")
GIT_WORD_RE = re.compile(r"\bgit\b")
ENV_WORD_RE = re.compile(r"\benv\b")


def make_spec(
    *,
    short_req="",
    short_opt="",
    short_flags="",
    long_req=(),
    long_opt=(),
    long_flags=(),
    positional=0,
    exact_long=False,
    assignments=False,
    signed_num=False,
):
    """Build an option specification dictionary for one CLI wrapper or Git subcommand."""
    return {
        "sr": short_req,
        "so": short_opt,
        "sf": short_flags,
        "lr": tuple(long_req),
        "lo": tuple(long_opt),
        "lf": tuple(long_flags),
        "pos": positional,
        "exact": exact_long,
        "assign": assignments,
        "num": signed_num,
    }


def with_negated_git_flags(spec, *non_negatable):
    """Add --no-<name> boolean competitors for negatable Git long options."""
    seen = set(spec["lf"])
    extra = list(spec["lf"])
    skip = set(non_negatable)
    for group in (spec["lr"], spec["lo"], spec["lf"]):
        for opt in group:
            neg = "no-" + opt
            if not opt.startswith("no-") and opt not in skip and neg not in seen:
                seen.add(neg)
                extra.append(neg)
    updated = dict(spec)
    updated["lf"] = tuple(extra)
    return updated


WRAPPER_SPECS = {
    "builtin": make_spec(),
    "chrt": make_spec(
        short_req="TPD",
        short_flags="bdefiorRamphvV",
        long_req=("sched-runtime", "sched-period", "sched-deadline"),
        long_flags=(
            "batch",
            "deadline",
            "ext",
            "fifo",
            "idle",
            "other",
            "rr",
            "reset-on-fork",
            "all-tasks",
            "max",
            "pid",
            "verbose",
            "help",
            "version",
        ),
        positional=1,
    ),
    "command": make_spec(short_flags="pvV"),
    "env": make_spec(
        short_req="auCS",
        short_flags="i0v",
        long_req=("argv0", "env0-from", "unset", "chdir", "split-string"),
        long_opt=("block-signal", "default-signal", "ignore-signal"),
        long_flags=(
            "ignore-environment",
            "null",
            "list-signal-handling",
            "debug",
            "help",
            "version",
        ),
        assignments=True,
    ),
    "exec": make_spec(short_req="a", short_flags="cl"),
    "flock": make_spec(
        short_req="Ewl",
        short_flags="sxunoFhV",
        long_req=("timeout", "wait", "conflict-exit-code", "start", "length"),
        long_flags=(
            "shared",
            "exclusive",
            "unlock",
            "nb",
            "nonblocking",
            "close",
            "no-fork",
            "fcntl",
            "verbose",
            "help",
            "version",
        ),
        positional=1,
    ),
    "ionice": make_spec(
        short_req="cnpPu",
        short_flags="thV",
        long_req=("class", "classdata", "pid", "pgid", "uid"),
        long_flags=("ignore", "help", "version"),
    ),
    "nice": make_spec(
        short_req="n",
        long_req=("adjustment",),
        long_flags=("help", "version"),
        signed_num=True,
    ),
    "nohup": make_spec(long_flags=("help", "version")),
    "setsid": make_spec(
        short_flags="cfwhV", long_flags=("ctty", "fork", "wait", "help", "version")
    ),
    "stdbuf": make_spec(
        short_req="ioe",
        long_req=("input", "output", "error"),
        long_flags=("help", "version"),
    ),
    "sudo": make_spec(
        short_req="acCDghprRTtUu",
        short_flags="ABbEeHiIKklnNPSsVv",
        long_req=(
            "apparmor-profile",
            "auth-type",
            "class",
            "close-from",
            "chdir",
            "group",
            "host",
            "prompt",
            "chroot",
            "role",
            "other-user",
            "command-timeout",
            "type",
            "user",
        ),
        long_opt=("preserve-env",),
        long_flags=(
            "askpass",
            "bell",
            "background",
            "edit",
            "set-home",
            "help",
            "login",
            "intercept",
            "remove-timestamp",
            "reset-timestamp",
            "list",
            "no-update",
            "non-interactive",
            "preserve-groups",
            "stdin",
            "shell",
            "version",
            "validate",
        ),
        assignments=True,
    ),
    "systemd-run": make_spec(
        short_req="HMCupE",
        short_flags="hrdRtTPqvGS",
        long_req=(
            "host",
            "machine",
            "capsule",
            "unit",
            "property",
            "description",
            "slice",
            "expand-environment",
            "service-type",
            "uid",
            "gid",
            "nice",
            "working-directory",
            "root-directory",
            "setenv",
            "output",
            "json",
            "job-mode",
            "background",
            "path-property",
            "socket-property",
            "on-active",
            "on-boot",
            "on-startup",
            "on-unit-active",
            "on-unit-inactive",
            "on-calendar",
            "timer-property",
        ),
        long_flags=(
            "help",
            "version",
            "no-ask-password",
            "user",
            "system",
            "scope",
            "slice-inherit",
            "no-block",
            "remain-after-exit",
            "wait",
            "send-sighup",
            "same-dir",
            "same-root-dir",
            "pty",
            "pty-late",
            "pipe",
            "quiet",
            "verbose",
            "collect",
            "shell",
            "ignore-failure",
            "no-pager",
            "on-timezone-change",
            "on-clock-change",
        ),
    ),
    "taskset": make_spec(
        short_flags="apchV",
        long_flags=("all-tasks", "pid", "cpu-list", "help", "version"),
        positional=1,
    ),
    "time": make_spec(
        short_req="of",
        short_flags="pavqV",
        long_req=("format", "output"),
        long_flags=("portability", "append", "verbose", "quiet", "help", "version"),
    ),
    "timeout": make_spec(
        short_req="ks",
        short_flags="fpv",
        long_req=("kill-after", "signal"),
        long_flags=("foreground", "preserve-status", "verbose", "help", "version"),
        positional=1,
    ),
    "xargs": make_spec(
        short_req="adEILnPs",
        short_opt="eil",
        short_flags="0oprtx",
        long_req=(
            "arg-file",
            "delimiter",
            "max-args",
            "max-procs",
            "process-slot-var",
            "max-chars",
        ),
        long_opt=("eof", "replace", "max-lines"),
        long_flags=(
            "null",
            "open-tty",
            "interactive",
            "no-run-if-empty",
            "show-limits",
            "verbose",
            "exit",
            "help",
            "version",
        ),
    ),
}

SU_SPEC = make_spec(
    short_req="wgGs",
    short_flags="mplfhPTV",
    long_req=(
        "whitelist-environment",
        "group",
        "supp-group",
        "shell",
        "command",
        "session-command",
    ),
    long_flags=(
        "preserve-environment",
        "login",
        "fast",
        "pty",
        "no-pty",
        "help",
        "version",
    ),
)

SHELL_VERSION = re.compile(r"-[0-9]+(?:\.[0-9]+)*\Z")
SHELL_STARTUP = ("BASH_ENV", "ENV", "PS4", "SHELLOPTS", "PROMPT_COMMAND")
SHELL_SCRIPT_SUFFIXES = (".sh", ".bash", ".zsh", ".ksh", ".fish", ".csh")
SHELL_LINK_OPTION = re.compile(r"^(?:--symbolic|-[^-]*s.*)\Z")
CSH_SPEC = make_spec(short_flags="cefnsVvXx")
PWSH_SPEC = make_spec(long_flags=("noprofile", "nologo", "noninteractive"))
BASH_SPEC = make_spec(
    short_req="oO",
    short_flags="ilrsDabefhkmnptuvxBCEHPTc",
    long_flags=(
        "debug",
        "login",
        "noediting",
        "noprofile",
        "norc",
        "posix",
        "restricted",
        "verbose",
    ),
)

BOURNE_SPEC = make_spec(short_req="o", short_flags="abcefhiklmnprstuvx")
ZSH_SPEC = make_spec(short_req="o", short_flags="abcefhiklmnprstuvxDF")
FISH_SPEC = make_spec(
    short_flags="cilnNP",
    long_flags=("interactive", "login", "no-config", "no-execute", "private"),
)
SHELL_SPECS = {
    **dict.fromkeys(("bash", "rbash"), BASH_SPEC),
    **dict.fromkeys(("zsh", "rzsh"), ZSH_SPEC),
    **dict.fromkeys(
        "sh dash ksh ksh93 mksh oksh lksh posh yash ash hush".split(), BOURNE_SPEC
    ),
    "fish": FISH_SPEC,
    "csh": CSH_SPEC,
    "tcsh": CSH_SPEC,
    "pwsh": PWSH_SPEC,
}

GIT_GLOBAL_SPEC = make_spec(
    short_req="Cc",
    short_flags="vhpP",
    long_req=(
        "git-dir",
        "work-tree",
        "namespace",
        "super-prefix",
        "config-env",
        "attr-source",
    ),
    long_opt=("exec-path",),
    long_flags=(
        "version",
        "help",
        "html-path",
        "man-path",
        "info-path",
        "paginate",
        "no-pager",
        "no-replace-objects",
        "replace-objects",
        "no-lazy-fetch",
        "lazy-fetch",
        "no-optional-locks",
        "optional-locks",
        "no-advice",
        "advice",
        "bare",
        "literal-pathspecs",
        "glob-pathspecs",
        "noglob-pathspecs",
        "icase-pathspecs",
    ),
    exact_long=True,
)

GIT_SUBCOMMAND_SPECS = {
    "merge": with_negated_git_flags(
        make_spec(
            short_req="sXmF",
            short_opt="S",
            short_flags="nevq",
            long_req=(
                "cleanup",
                "strategy",
                "strategy-option",
                "message",
                "file",
                "into-name",
            ),
            long_opt=("log", "gpg-sign"),
            long_flags=(
                "stat",
                "summary",
                "compact-summary",
                "squash",
                "commit",
                "edit",
                "ff",
                "ff-only",
                "rerere-autoupdate",
                "verify-signatures",
                "verbose",
                "quiet",
                "abort",
                "quit",
                "continue",
                "allow-unrelated-histories",
                "progress",
                "autostash",
                "overwrite-ignore",
                "signoff",
                "no-verify",
                "verify",
            ),
        ),
        "file",
        "ff-only",
        "no-verify",
        "verify",
    ),
    "pull": with_negated_git_flags(
        make_spec(
            short_req="sXo",
            short_opt="rSj",
            short_flags="vqnaftpk46",
            long_req=(
                "cleanup",
                "strategy",
                "strategy-option",
                "upload-pack",
                "depth",
                "shallow-since",
                "shallow-exclude",
                "deepen",
                "refmap",
                "server-option",
                "negotiation-restrict",
                "negotiation-tip",
                "negotiation-include",
            ),
            long_opt=(
                "recurse-submodules",
                "rebase",
                "log",
                "signoff",
                "gpg-sign",
                "jobs",
            ),
            long_flags=(
                "verbose",
                "quiet",
                "progress",
                "stat",
                "summary",
                "compact-summary",
                "squash",
                "commit",
                "edit",
                "ff",
                "ff-only",
                "verify",
                "verify-signatures",
                "autostash",
                "allow-unrelated-histories",
                "all",
                "append",
                "force",
                "tags",
                "prune",
                "dry-run",
                "keep",
                "unshallow",
                "update-shallow",
                "ipv4",
                "ipv6",
                "show-forced-updates",
                "set-upstream",
            ),
        ),
        "ff-only",
        "refmap",
        "unshallow",
    ),
    "rebase": with_negated_git_flags(
        make_spec(
            short_req="sXxC",
            short_opt="Sr",
            short_flags="qvnfmikp",
            long_req=(
                "onto",
                "trailer",
                "whitespace",
                "empty",
                "exec",
                "strategy",
                "strategy-option",
            ),
            long_opt=("gpg-sign", "rebase-merges"),
            long_flags=(
                "keep-base",
                "no-verify",
                "quiet",
                "verbose",
                "no-stat",
                "signoff",
                "committer-date-is-author-date",
                "reset-author-date",
                "ignore-date",
                "ignore-whitespace",
                "force-rebase",
                "no-ff",
                "continue",
                "skip",
                "abort",
                "quit",
                "edit-todo",
                "show-current-patch",
                "apply",
                "merge",
                "interactive",
                "preserve-merges",
                "rerere-autoupdate",
                "keep-empty",
                "autosquash",
                "update-refs",
                "autostash",
                "allow-empty-message",
                "fork-point",
                "root",
                "reschedule-failed-exec",
                "reapply-cherry-picks",
                "verify",
                "stat",
                "ff",
            ),
        ),
        "no-verify",
        "no-stat",
        "no-ff",
        "continue",
        "skip",
        "abort",
        "quit",
        "edit-todo",
        "show-current-patch",
        "apply",
        "merge",
        "interactive",
        "empty",
        "verify",
        "stat",
        "ff",
    ),
    "cherry-pick": with_negated_git_flags(
        make_spec(
            short_req="mX",
            short_opt="S",
            short_flags="nesx",
            long_req=("cleanup", "mainline", "strategy", "strategy-option", "empty"),
            long_opt=("gpg-sign",),
            long_flags=(
                "quit",
                "continue",
                "abort",
                "skip",
                "no-commit",
                "edit",
                "signoff",
                "rerere-autoupdate",
                "ff",
                "allow-empty",
                "allow-empty-message",
                "keep-redundant-commits",
                "commit",
            ),
        ),
        "quit",
        "continue",
        "abort",
        "skip",
        "no-commit",
        "empty",
        "commit",
    ),
    "revert": with_negated_git_flags(
        make_spec(
            short_req="mX",
            short_opt="S",
            short_flags="nes",
            long_req=("cleanup", "mainline", "strategy", "strategy-option"),
            long_opt=("gpg-sign",),
            long_flags=(
                "quit",
                "continue",
                "abort",
                "skip",
                "no-commit",
                "edit",
                "signoff",
                "rerere-autoupdate",
                "reference",
                "commit",
            ),
        ),
        "quit",
        "continue",
        "abort",
        "skip",
        "no-commit",
        "commit",
    ),
    "checkout": with_negated_git_flags(
        make_spec(
            short_req="bBU",
            short_opt="t",
            short_flags="lqmfdp23",
            long_req=(
                "conflict",
                "orphan",
                "unified",
                "inter-hunk-context",
                "pathspec-from-file",
            ),
            long_opt=("recurse-submodules", "track"),
            long_flags=(
                "guess",
                "overlay",
                "auto-advance",
                "quiet",
                "progress",
                "merge",
                "detach",
                "force",
                "overwrite-ignore",
                "ignore-other-worktrees",
                "ours",
                "theirs",
                "patch",
                "ignore-skip-worktree-bits",
                "pathspec-file-nul",
            ),
        ),
        "ours",
        "theirs",
        "unified",
        "inter-hunk-context",
    ),
    "restore": with_negated_git_flags(
        make_spec(
            short_req="sU",
            short_flags="SWqmp23",
            long_req=(
                "source",
                "conflict",
                "unified",
                "inter-hunk-context",
                "pathspec-from-file",
            ),
            long_opt=("recurse-submodules",),
            long_flags=(
                "staged",
                "worktree",
                "ignore-unmerged",
                "overlay",
                "quiet",
                "progress",
                "merge",
                "ours",
                "theirs",
                "patch",
                "ignore-skip-worktree-bits",
                "pathspec-file-nul",
            ),
        ),
        "ours",
        "theirs",
        "unified",
        "inter-hunk-context",
    ),
    "checkout-index": with_negated_git_flags(
        make_spec(
            short_flags="afqnuz",
            long_req=("prefix", "stage"),
            long_flags=(
                "all",
                "ignore-skip-worktree-bits",
                "force",
                "quiet",
                "no-create",
                "index",
                "stdin",
                "temp",
                "create",
            ),
        ),
        "no-create",
        "stage",
        "create",
    ),
}


def resolve_long_option(spec, name):
    """Resolve an option body by exact match or unambiguous prefix."""
    if not name:
        return "", "unknown", False
    for kind, key in (("req", "lr"), ("opt", "lo"), ("flag", "lf")):
        if name in spec[key]:
            return name, kind, False
    if spec["exact"]:
        return "", "unknown", False
    return match_prefix_long_option(spec, name)


def match_prefix_long_option(spec, prefix):
    """Match unambiguous long-option prefixes and flag mixed-arity ambiguity."""
    req_hits = [entry for entry in spec["lr"] if entry.startswith(prefix)]
    opt_hits = [entry for entry in spec["lo"] if entry.startswith(prefix)]
    flag_hits = [entry for entry in spec["lf"] if entry.startswith(prefix)]
    total = len(req_hits) + len(opt_hits) + len(flag_hits)
    if total == 0:
        return "", "unknown", False
    if total > 1:
        return "", "ambig", bool(req_hits) and bool(opt_hits or flag_hits)
    if req_hits:
        return req_hits[0], "req", False
    return (opt_hits[0], "opt", False) if opt_hits else (flag_hits[0], "flag", False)


def decode_ansi_c(raw):
    """Decode Bash $'...' ANSI-C escapes and truncate at the first decoded NUL."""
    out = []
    idx = 0
    for _ in range(len(raw) + 1):
        if idx >= len(raw):
            break
        if raw[idx] != "\\" or idx + 1 >= len(raw):
            out.append(raw[idx])
            idx += 1
            continue
        nxt = idx + 1
        piece, used = decode_ansi_escape(raw[nxt:])
        out.append(piece)
        idx += 1 + used
    return "".join(out).split("\x00", 1)[0]


def decode_ansi_escape(rest):
    """Decode one ANSI-C escape sequence starting immediately after '\\'."""
    head = rest[0]
    if head in ANSI_SIMPLE_ESCAPES:
        return ANSI_SIMPLE_ESCAPES[head], 1
    if head == "c" and len(rest) >= 2:
        code = 0x7F if rest[1] == "?" else (ord(rest[1]) & 0x1F)
        return chr(code), 2
    if head in ("x", "u", "U"):
        return decode_hex_escape(rest)
    if "0" <= head <= "7":
        return decode_octal_escape(rest)
    return "\\" + head, 1


def decode_hex_escape(rest):
    """Decode \\xHH, \\uHHHH or \\UHHHHHHHH escapes inside $'...'."""
    limit = 2 if rest[0] == "x" else (4 if rest[0] == "u" else 8)
    digits = 0
    while digits < limit and digits + 1 < len(rest):
        if rest[digits + 1] not in "0123456789abcdefABCDEF":
            break
        digits += 1
    if digits == 0:
        return "\\" + rest[0], 1
    stop = 1 + digits
    value = int(rest[1:stop], 16)
    if rest[0] == "x":
        return (
            bytes([value]).decode("latin-1") if value >= 0x80 else chr(value)
        ), 1 + digits
    if value > 0x10FFFF or 0xD800 <= value <= 0xDFFF:
        return "\ufffd", 1 + digits
    return chr(value), 1 + digits


def decode_octal_escape(rest):
    """Decode 1 to 3 octal digits inside $'...'."""
    digits = 0
    while digits < 3 and digits < len(rest) and "0" <= rest[digits] <= "7":
        digits += 1
    value = int(rest[:digits], 8) & 0xFF
    return (bytes([value]).decode("latin-1") if value >= 0x80 else chr(value)), digits


def quote_single_literal(value):
    """Wrap value in POSIX single quotes so the word splitter reads every byte literally."""
    return "'" + value.replace("'", "'\"'\"'") + "'"


def is_lex_word_boundary(text, pos):
    """Report whether pos stands at an unescaped shell word boundary."""
    if pos == 0:
        return True
    if text[pos - 1] not in " \t\r\n;|&(<>":
        return False
    escapes = 0
    for idx in range(pos - 2, -1, -1):
        if text[idx] != "\\":
            break
        escapes += 1
    return escapes % 2 == 0


def scan_balanced_parens(text, start):
    """Scan balanced (...) starting after '(' and return (inner, next_pos, closed)."""
    depth = 1
    pos = start
    quote = ""
    for _ in range(len(text) - start + 1):
        if pos >= len(text):
            break
        ch = text[pos]
        pos, quote, depth = step_balanced_paren(text, pos, ch, quote, depth)
        if depth == 0:
            stop = pos - 1
            return text[start:stop], pos, True
    return text[start:], len(text), False


def step_balanced_paren(text, pos, ch, quote, depth):
    """Advance one character while tracking quotes, comments and nested parentheses."""
    if quote:
        if ch == "\\" and quote == '"':
            return min(pos + 2, len(text)), quote, depth
        return pos + 1, ("" if ch == quote else quote), depth
    if ch == "\\":
        return min(pos + 2, len(text)), quote, depth
    if ch in ("'", '"'):
        return pos + 1, ch, depth
    if ch == "#" and is_lex_word_boundary(text, pos):
        nl = text.find("\n", pos)
        return (len(text) if nl < 0 else nl), quote, depth
    delta = 1 if ch == "(" else (-1 if ch == ")" else 0)
    return pos + 1, quote, depth + delta


def scan_backtick_body(text, start, in_dbl):
    """Extract a backtick command body and unescape inner POSIX backtick escapes."""
    out = []
    pos = start
    for _ in range(len(text) - start + 1):
        if pos >= len(text):
            return "".join(out), len(text), False
        if text[pos] == "\x60":
            return "".join(out), pos + 1, True
        if text[pos] == "\\" and pos + 1 < len(text):
            pos = append_backtick_escape(text, pos, in_dbl, out)
            continue
        out.append(text[pos])
        pos += 1
    return "".join(out), len(text), False


def append_backtick_escape(text, pos, in_dbl, out):
    """Process one backslash sequence inside a backtick substitution."""
    if text.startswith("\\\n", pos):
        return pos + 2
    if text.startswith("\\\r\n", pos):
        return pos + 3
    nxt = text[pos + 1]
    if nxt in ("$", "\x60", "\\") or (in_dbl and nxt == '"'):
        out.append(nxt)
        return pos + 2
    out.append("\\")
    return pos + 1


def classify_heredoc_stdin(body, strip_tabs, expandable, closed):
    """Classify one heredoc body into literal stdin script or unknown input."""
    if not closed or (expandable and any(ch in body for ch in "$\\\x60")):
        return (STDIN_UNKNOWN, "")
    if strip_tabs:
        body = "\n".join(line.lstrip("\t") for line in body.split("\n"))
    return (STDIN_SCRIPT, body)


def unquote_heredoc_delim(raw):
    """Strip quotes and backslashes from a heredoc delimiter and report expandability."""
    out = []
    state = [0, "", False]
    for _ in range(len(raw) + 1):
        if state[0] >= len(raw):
            break
        step_heredoc_delim_char(raw, state, out)
    return "".join(out), not state[2]


def step_heredoc_delim_char(raw, state, out):
    """Advance one character in raw heredoc delimiter under state=[pos, quote, quoted]."""
    pos, quote = state[0], state[1]
    ch = raw[pos]
    if quote:
        if ch == quote:
            state[1], state[0] = "", pos + 1
            return
        if (
            ch == "\\"
            and quote == '"'
            and pos + 1 < len(raw)
            and raw[pos + 1] in '"\\$\x60'
        ):
            out.append(raw[pos + 1])
            state[0] = pos + 2
            return
        out.append(ch)
        state[0] = pos + 1
        return
    if ch in ("'", '"'):
        state[1], state[2], state[0] = ch, True, pos + 1
    elif ch == "\\" and pos + 1 < len(raw):
        out.append(raw[pos + 1])
        state[2], state[0] = True, pos + 2
    else:
        out.append(ch)
        state[0] = pos + 1


def has_unquoted_brace_exp(skel):
    """Report whether unquoted word skeleton skel holds a Bash {a,b} or {x..y} expansion."""
    stack = []
    for idx, ch in enumerate(skel):
        if ch == "{":
            kind = "p" if (idx > 0 and skel[idx - 1] == "$") else "b"
            stack.append([kind, False, idx])
        elif ch == "," and stack and stack[-1][0] == "b":
            stack[-1][1] = True
        elif ch == "}" and stack:
            kind, has_comma, start = stack.pop()
            lo = start + 1
            if kind == "b" and (
                has_comma or BRACE_SEQ_RE.match(skel[lo:idx]) is not None
            ):
                return True
    return False


class ShellPreScanner:
    """Normalize comments, continuations, $'...', heredocs and substitutions for word splitting."""

    def __init__(self, text):
        """Initialize pre-scanner buffers and substitution/heredoc queues."""
        self.text = text
        self.pos = 0
        self.out = []
        self.substs = []
        self.heredocs = []
        self.hdocs = []
        self.complete = True

    def run(self):
        """Scan text once in linear time and return (cleaned_text, substs, complete)."""
        limit = len(self.text)
        for _ in range(limit + 1):
            pos = self.pos
            if pos >= limit:
                break
            hit = SHELL_SPECIAL_RE.search(self.text, pos)
            if hit is None:
                self.out.append(self.text[pos:])
                self.pos = limit
                break
            hit_start = hit.start()
            if hit_start > pos:
                self.out.append(self.text[pos:hit_start])
            self.pos = hit_start
            self.step_special(self.text[hit_start])
        if self.pos < limit or self.heredocs:
            self.complete = False
        return "".join(self.out), self.substs, self.complete

    def step_special(self, ch):
        """Dispatch one special unquoted shell character at self.pos."""
        if ch == "\\":
            self.step_backslash()
        elif ch == "'":
            self.step_single_quote()
        elif ch == '"':
            self.step_double_quote()
        elif ch == "$":
            self.step_dollar()
        elif ch == "\x60":
            self.step_backtick(False)
        elif ch == "#":
            self.step_comment()
        elif ch in "<>(":
            self.step_angle_or_paren(ch)
        else:
            self.step_newline()

    def step_backslash(self):
        """Drop unquoted line continuations or preserve two-character escapes."""
        if self.text.startswith("\\\n", self.pos):
            self.pos += 2
        elif self.text.startswith("\\\r\n", self.pos):
            self.pos += 3
        elif self.pos + 1 < len(self.text):
            pos = self.pos
            stop = pos + 2
            self.out.append(self.text[pos:stop])
            self.pos = stop
        else:
            self.complete = False
            self.out.append("\\")
            self.pos += 1

    def step_single_quote(self):
        """Copy a literal single-quoted span through its closing quote."""
        pos = self.pos
        end = self.text.find("'", pos + 1)
        if end < 0:
            self.complete = False
            self.out.append(self.text[pos:])
            self.pos = len(self.text)
            return
        stop = end + 1
        self.out.append(self.text[pos:stop])
        self.pos = stop

    def step_double_quote(self):
        """Scan a double-quoted span, extracting nested executable substitutions."""
        self.out.append('"')
        self.pos += 1
        for _ in range(len(self.text) + 1):
            pos = self.pos
            if pos >= len(self.text):
                self.complete = False
                return
            hit = DBL_SPECIAL_RE.search(self.text, pos)
            if hit is None:
                self.complete = False
                self.out.append(self.text[pos:])
                self.pos = len(self.text)
                return
            hit_start = hit.start()
            if hit_start > pos:
                self.out.append(self.text[pos:hit_start])
            self.pos = hit_start
            if self.step_double_special(self.text[hit_start]):
                return
        self.complete = False

    def step_double_special(self, ch):
        """Handle one special character inside double quotes; return True on closing '\"'."""
        if ch == '"':
            self.out.append('"')
            self.pos += 1
            return True
        if ch == "\\":
            self.step_double_backslash()
            return False
        if ch == "\x60":
            self.step_backtick(True)
            return False
        self.step_double_dollar()
        return False

    def step_double_backslash(self):
        """Preserve escaped \\$ and backtick while dropping line continuations."""
        if self.text.startswith("\\\n", self.pos):
            self.pos += 2
        elif self.text.startswith("\\\r\n", self.pos):
            self.pos += 3
        elif self.pos + 1 >= len(self.text):
            self.complete = False
            self.out.append("\\")
            self.pos += 1
        else:
            pos = self.pos
            stop = pos + 2
            self.out.append(self.text[pos:stop])
            self.pos = stop

    def step_paren_subst(self, in_dbl):
        """Extract $(...), <(...) or >(...) substitution body and emit marker."""
        inner, end, ok = scan_balanced_parens(self.text, self.pos + 2)
        self.complete = self.complete and ok
        self.substs.append(inner)
        self.out.append("$()" if in_dbl else '"$()"')
        self.pos = end

    def replace_arith_substs(self, inner):
        """Extract $(...) and backticks inside $((...)) and escape for double quotes."""
        buf = []
        pos = 0
        for _ in range(len(inner) + 1):
            if pos >= len(inner):
                break
            ch = inner[pos]
            if ch == "\\":
                pos = self.append_arith_escape(inner, pos, buf)
            elif inner.startswith("$(", pos) and not inner.startswith("$((", pos):
                sub, pos, ok = scan_balanced_parens(inner, pos + 2)
                self.complete = self.complete and ok
                self.substs.append(sub)
                buf.append("$()")
            elif ch == "\x60":
                sub, pos, ok = scan_backtick_body(inner, pos + 1, False)
                self.complete = self.complete and ok
                self.substs.append(sub)
                buf.append("$()")
            else:
                buf.append("\\" + ch if ch in '"\\' else ch)
                pos += 1
        return "".join(buf)

    def append_arith_escape(self, inner, pos, buf):
        """Handle backslash continuations or escaped characters inside $((...))."""
        if inner.startswith("\\\n", pos):
            return pos + 2
        if inner.startswith("\\\r\n", pos):
            return pos + 3
        if pos + 1 >= len(inner):
            self.complete = False
            buf.append("\\\\")
            return pos + 1
        nxt = inner[pos + 1]
        buf.append("\\\\" + ("\\" + nxt if nxt in '"\\' else nxt))
        return pos + 2

    def try_step_arith_exp(self, in_dbl):
        """Consume $((...)) arithmetic expansion or fail closed on $( (...) ) subshells."""
        inner, end, ok = scan_balanced_parens(self.text, self.pos + 3)
        if ok and (end >= len(self.text) or self.text[end] != ")"):
            self.complete = False
            return False
        closed = ok and end < len(self.text)
        self.complete = self.complete and closed
        rendered = self.replace_arith_substs(inner)
        token = "$((" + rendered + ("))" if closed else "")
        self.out.append(token if in_dbl else ('"' + token + '"'))
        self.pos = min(end + 1, len(self.text))
        return True

    def step_double_dollar(self):
        """Extract $(...) and nested substitutions inside $((...)) in double quotes."""
        if self.text.startswith("$((", self.pos) and self.try_step_arith_exp(True):
            return
        if self.text.startswith("$(", self.pos):
            self.step_paren_subst(True)
            return
        self.out.append("$")
        self.pos += 1

    def step_dollar(self):
        """Handle $'...', $\"...\", $((...)) and $(...) outside quotes."""
        if self.text.startswith("$'", self.pos):
            self.step_ansi_quote()
        elif self.text.startswith('$"', self.pos):
            self.pos += 1
            self.step_double_quote()
        elif self.text.startswith("$((", self.pos) and self.try_step_arith_exp(False):
            return
        elif self.text.startswith("$(", self.pos):
            self.step_paren_subst(False)
        else:
            self.out.append("$")
            self.pos += 1

    def step_ansi_quote(self):
        """Scan and decode a Bash $'...' literal into a single-quoted literal token."""
        idx = self.pos + 2
        for _ in range(len(self.text) - idx + 1):
            if idx >= len(self.text):
                break
            if self.text[idx] == "\\":
                idx += 2
                continue
            if self.text[idx] == "'":
                start = self.pos + 2
                decoded = decode_ansi_c(self.text[start:idx])
                self.out.append(quote_single_literal(decoded))
                self.pos = idx + 1
                return
            idx += 1
        self.complete = False
        self.pos = len(self.text)

    def step_backtick(self, in_dbl):
        """Extract a backtick command substitution into substs and emit a $() marker."""
        inner, end, ok = scan_backtick_body(self.text, self.pos + 1, in_dbl)
        self.complete = self.complete and ok
        self.substs.append(inner)
        self.out.append("$()" if in_dbl else '"$()"')
        self.pos = end

    def step_comment(self):
        """Discard a word-boundary # comment up to its terminating newline."""
        if not is_lex_word_boundary(self.text, self.pos):
            self.out.append("#")
            self.pos += 1
            return
        nl = self.text.find("\n", self.pos)
        self.pos = len(self.text) if nl < 0 else nl

    def step_angle_or_paren(self, ch):
        """Dispatch unquoted '(' arithmetic checks or '<'/'>' redirections."""
        if ch == "(":
            self.step_lparen()
        else:
            self.step_angle()

    def step_lparen(self):
        """Consume standalone ((...)) arithmetic clauses or emit literal '('."""
        if self.text.startswith("((", self.pos):
            inner, end, ok = scan_balanced_parens(self.text, self.pos + 2)
            if not ok:
                self.complete = False
                self.replace_arith_substs(inner)
                self.pos = len(self.text)
                return
            if end < len(self.text) and self.text[end] == ")":
                self.replace_arith_substs(inner)
                self.out.append(" ")
                self.pos = end + 1
                return
        self.out.append("(")
        self.pos += 1

    def step_angle(self):
        """Recognize <(...) / >(...) process substitutions, <<< here-strings and << heredocs."""
        if self.text.startswith(("<(", ">("), self.pos):
            self.step_paren_subst(False)
            return
        if self.text.startswith("<<<", self.pos):
            self.out.append("<<<")
            self.pos += 3
            return
        if self.text.startswith("<<", self.pos):
            pos = self.pos
            match = HERE_OPEN_RE.match(self.text[pos:])
            if match is not None:
                delim, expandable = unquote_heredoc_delim(match[2])
                hdoc_id = len(self.hdocs)
                self.hdocs.append((STDIN_UNKNOWN, ""))
                self.heredocs.append((hdoc_id, delim, match[1] == "-", expandable))
                self.out.append("<<'\x00H" + str(hdoc_id) + "'")
                self.pos += match.end()
                return
        self.out.append(self.text[self.pos])
        self.pos += 1

    def step_newline(self):
        """Emit newline and consume any pending here-document bodies."""
        self.out.append("\n")
        self.pos += 1
        if not self.heredocs:
            return
        pending = self.heredocs
        self.heredocs = []
        for hdoc_id, delim, strip_tabs, expandable in pending:
            body, closed = self.consume_heredoc_body(delim, strip_tabs)
            if expandable and ("$(" in body or "\x60" in body):
                self.extract_heredoc_substs(body)
            self.hdocs[hdoc_id] = classify_heredoc_stdin(
                body, strip_tabs, expandable, closed
            )

    def consume_heredoc_body(self, delim, strip_tabs):
        """Read up to 256 lines of one here-document body until delim."""
        lines = []
        for _ in range(256):
            pos = self.pos
            if pos >= len(self.text):
                break
            nl = self.text.find("\n", pos)
            end = len(self.text) if nl < 0 else nl
            line = self.text[pos:end].rstrip("\r")
            self.pos = end + (1 if nl >= 0 else 0)
            check = line.lstrip("\t") if strip_tabs else line
            if check == delim:
                return "\n".join([*lines, ""]), True
            lines.append(line)
        self.complete = False
        return "\n".join(lines), False

    def extract_heredoc_substs(self, body):
        """Extract $(...) and backtick substitutions inside an expandable here-document."""
        pos = 0
        for _ in range(len(body) + 1):
            if pos >= len(body):
                break
            if body[pos] == "\\":
                pos += 2
            elif body.startswith("$(", pos) and not body.startswith("$((", pos):
                inner, pos, ok = scan_balanced_parens(body, pos + 2)
                self.complete = self.complete and ok
                self.substs.append(inner)
            elif body[pos] == "\x60":
                inner, pos, ok = scan_backtick_body(body, pos + 1, False)
                self.complete = self.complete and ok
                self.substs.append(inner)
            else:
                pos += 1


def split_operator_cluster(cluster):
    """Split a contiguous unquoted punctuation run into greedy shell operators."""
    ops = []
    pos = 0
    for _ in range(len(cluster)):
        if pos >= len(cluster):
            break
        matched = cluster[pos]
        for cand in SHELL_OPERATORS:
            if cluster.startswith(cand, pos):
                matched = cand
                break
        ops.append(matched)
        pos += len(matched)
    return ops


def normalize_stmt_with_meta(words, metas):
    """Strip compound shell keywords and named coproc/function headers with aligned meta."""
    idx = 0
    while idx < len(words) and words[idx] in (*SHELL_PRELUDE_KEYWORDS, "coproc"):
        if (
            words[idx] == "coproc"
            and idx + 2 < len(words)
            and words[idx + 2] in COPROC_COMPOUND_HEADS
        ):
            idx += 2
            continue
        idx += 1
    trimmed, tmeta = words[idx:], metas[idx:]
    if not trimmed or trimmed[0] in COMPOUND_DROP_WORDS:
        return [], []
    if trimmed[0] == "function":
        rest, rmeta = trimmed[2:], tmeta[2:]
        if rest and rest[0] == "{":
            return rest[1:], rmeta[1:]
        return rest, rmeta
    return trimmed, tmeta


def step_posix_backslash(text, pos, in_dbl):
    """Decode one POSIX backslash at pos into (piece, next_pos, ok, emitted)."""
    if text.startswith("\\\n", pos):
        return "", pos + 2, True, False
    if text.startswith("\\\r\n", pos):
        return "", pos + 3, True, False
    nxt_pos = pos + 1
    if nxt_pos >= len(text):
        return "", len(text), False, False
    nxt = text[nxt_pos]
    if not in_dbl or nxt in '"\\$\x60':
        return nxt, pos + 2, True, True
    return "\\", nxt_pos, True, True


class PosixWordSplitter:
    """Bounded pure-Python POSIX shell word and punctuation tokenizer."""

    def __init__(self, text, *, punctuation_chars):
        """Initialize input bounds and compiled plain-character matcher."""
        self.text = text
        self.length = len(text)
        self.pos = 0
        self.punct = punctuation_chars
        self.last_dyn = False
        self.last_brace = False
        escaped_punct = re.escape(punctuation_chars)
        self.plain_re = re.compile("[^ \\t\\r'\"\\\\" + escaped_punct + "]+")

    def skip_ignorable(self):
        """Advance past unquoted blanks, line continuations and #-comments."""
        for _ in range(self.length - self.pos + 1):
            if self.pos >= self.length:
                return
            ch = self.text[self.pos]
            if ch in " \t\r" and ch not in self.punct:
                self.pos += 1
            elif self.text.startswith("\\\n", self.pos):
                self.pos += 2
            elif self.text.startswith("\\\r\n", self.pos):
                self.pos += 3
            elif ch == "#":
                nl = self.text.find("\n", self.pos)
                self.pos = (
                    self.length if nl < 0 else (nl if "\n" in self.punct else nl + 1)
                )
            else:
                return

    def next_token(self):
        """Return (token, is_op, is_fd, ok), with token=None at clean EOF."""
        self.last_dyn = False
        self.last_brace = False
        self.skip_ignorable()
        if self.pos >= self.length:
            return None, False, False, True
        if self.text[self.pos] in self.punct:
            return self.read_punctuation()
        return self.read_word()

    def read_punctuation(self):
        """Consume a contiguous run of unquoted punctuation characters."""
        start = self.pos
        for _ in range(self.length - start):
            if self.pos >= self.length or self.text[self.pos] not in self.punct:
                break
            self.pos += 1
        stop = self.pos
        return self.text[start:stop], True, False, True

    def read_word(self):
        """Consume one POSIX word across quotes and backslash escapes within piece bounds."""
        buf, skel = [], []
        plain, has_tok, is_dyn = True, False, False
        for _ in range(SHELL_WORD_LIMIT):
            if self.pos >= self.length or self.text[self.pos] in (self.punct + " \t\r"):
                break
            at_start = not has_tok and plain
            ok, quoted, emitted, piece_dyn = self.step_word_piece(
                self.text[self.pos], buf, skel, at_start
            )
            is_dyn = is_dyn or piece_dyn
            if not ok:
                self.last_dyn = is_dyn
                return ("".join(buf) if has_tok else None), False, False, False
            plain = plain and not quoted
            has_tok = has_tok or emitted
        skel_str = "".join(skel)
        self.last_brace = ("{" in skel_str) and has_unquoted_brace_exp(skel_str)
        self.last_dyn = is_dyn or self.last_brace
        if self.pos < self.length and self.text[self.pos] not in (self.punct + " \t\r"):
            return ("".join(buf) if has_tok else None), False, False, False
        tok = "".join(buf)
        adj = self.pos < self.length and self.text[self.pos] not in " \t\r"
        is_fd = tok.isdigit() or (
            tok.startswith("{") and tok.endswith("}") and is_shell_ident(tok[1:-1])
        )
        return tok, False, (plain and is_fd and adj), True

    def step_word_piece(self, ch, buf, skel, at_start):
        """Consume one plain, single-quoted, double-quoted or escaped piece."""
        if ch == "'":
            skel.append("q")
            return self.step_single_quoted(buf), True, True, False
        if ch == '"':
            skel.append("q")
            ok, dbl_dyn = self.step_double_quoted(buf)
            return ok, True, True, dbl_dyn
        if ch == "\\":
            piece, self.pos, ok, emitted = step_posix_backslash(
                self.text, self.pos, False
            )
            if piece:
                buf.append(piece)
                skel.append("q")
            return ok, emitted, emitted, piece == "{"
        hit = self.plain_re.match(self.text, self.pos)
        seg = hit[0] if hit is not None else ch
        self.pos = hit.end() if hit is not None else self.pos + 1
        buf.append(seg)
        skel.append(seg)
        seg_dyn = (at_start and seg.startswith("~")) or any(c in "$*?[{" for c in seg)
        return True, False, True, seg_dyn

    def step_single_quoted(self, buf):
        """Consume literal bytes through closing single quote or fail closed."""
        end = self.text.find("'", self.pos + 1)
        if end < 0:
            self.pos = self.length
            return False
        start = self.pos + 1
        buf.append(self.text[start:end])
        self.pos = end + 1
        return True

    def step_double_quoted(self, buf):
        """Consume double-quoted text with POSIX backslash rules and track unescaped $."""
        self.pos += 1
        qbuf = []
        dbl_dyn = False
        for _ in range(self.length - self.pos + 1):
            if self.pos >= self.length:
                return False, dbl_dyn
            hit = DBL_WORD_RE.search(self.text, self.pos)
            if hit is None:
                self.pos = self.length
                return False, dbl_dyn
            start, hit_pos = self.pos, hit.start()
            if hit_pos > start:
                seg = self.text[start:hit_pos]
                dbl_dyn = dbl_dyn or ("$" in seg)
                qbuf.append(seg)
            if self.text[hit_pos] == '"':
                self.pos = hit_pos + 1
                buf.extend(qbuf)
                return True, dbl_dyn
            piece, self.pos, ok, _ = step_posix_backslash(self.text, hit_pos, True)
            if not ok:
                return False, dbl_dyn
            if piece:
                qbuf.append(piece)
        return False, dbl_dyn


class ShellStatementBuilder:
    """Convert POSIX word and operator tokens into simple-command statements with stdin."""

    def __init__(self, cleaned, hdocs=(), *, nested=False):
        """Initialize token stream state, statement accumulator and stdin tracking."""
        self.cleaned = cleaned
        self.nested = nested
        self.hdocs = hdocs
        self.stmts = []
        self.current = []
        self.cur_meta = []
        self.cur_stdin = (STDIN_NONE, "")
        self.prev_fd = False
        self.skip_redir = False
        self.redir_op = ""
        self.after_lparen = False
        self.groups = []
        self.function_body = False
        self.compound_depth = 0
        self.previous_op = ""
        self.job_start = 0
        self.command_start = 0
        self.complete = True

    def build(self):
        """Tokenize self.cleaned with PosixWordSplitter and return (stmts, ok)."""
        splitter = PosixWordSplitter(self.cleaned, punctuation_chars="();<>|&\n")
        ok = True
        eof_seen = False
        for _ in range(len(self.cleaned) + 1):
            tok, is_op, is_fd, tok_ok = splitter.next_token()
            if tok is not None:
                wmeta = (META_BRACE if splitter.last_brace else 0) | (
                    META_DYNAMIC if splitter.last_dyn else 0
                )
                self.feed_token(tok, is_op, is_fd, wmeta)
            if not tok_ok:
                ok = False
                break
            if tok is None:
                eof_seen = True
                break
        if not eof_seen:
            ok = False
        self.flush()
        return self.stmts, ok and self.complete

    def feed_token(self, tok, is_op, is_fd, wmeta):
        """Route one token as either unquoted punctuation or a shell word."""
        if is_op:
            for op in split_operator_cluster(tok):
                self.handle_operator(op)
            return
        self.after_lparen = False
        if self.skip_redir:
            self.consume_redir_target(tok, bool(wmeta & META_DYNAMIC))
            return
        if tok == "{" and len(self.current) == 2 and self.current[0] == "function":
            self.current, self.cur_meta = [], []
            self.function_body = True
        if not self.current and tok in ("{", "}"):
            self.group_boundary(tok == "{")
            return
        if len(self.current) < SHELL_WORD_LIMIT:
            self.current.append(tok)
            self.cur_meta.append(wmeta)
        else:
            self.complete = False
        self.prev_fd = is_fd

    def group_boundary(self, opening):
        """End the local statement without inheriting input across a group."""
        self.flush()
        if opening:
            if len(self.groups) >= SHELL_WORD_LIMIT:
                self.complete = False
                return
            self.groups.append(
                (self.compound_depth, self.job_start, self.command_start)
            )
            if self.function_body or self.previous_op in ("&&", "||", "|", "|&"):
                self.compound_depth += 1
            self.job_start = self.command_start = len(self.stmts)
        elif self.groups:
            self.compound_depth, self.job_start, self.command_start = self.groups.pop()
        self.function_body = False
        self.previous_op = ""

    def consume_redir_target(self, tok, is_dyn):
        """Only a sole literal redirect can supply the script."""
        self.skip_redir = False
        self.prev_fd = False
        self.cur_stdin = self.resolve_redir_stdin(tok, is_dyn)

    def resolve_redir_stdin(self, tok, is_dyn):
        """Classify a <<, <<< or < target token into literal script or unknown stdin."""
        if self.redir_op == "<<" and tok.startswith("\x00H") and tok[2:].isdigit():
            hid = int(tok[2:])
            return self.hdocs[hid] if hid < len(self.hdocs) else (STDIN_UNKNOWN, "")
        if self.redir_op == "<<<":
            return (STDIN_UNKNOWN, "") if is_dyn else (STDIN_SCRIPT, tok)
        return (STDIN_UNKNOWN, "")

    def handle_operator(self, op):
        """Apply redirection stripping, subshell grouping or statement/pipe splitting."""
        if op in REDIR_OPERATORS:
            self.begin_redirection(op)
            return
        if op == "(" and self.is_func_header():
            self.current, self.cur_meta = [], []
            self.after_lparen = True
            return
        if op == ")" and self.after_lparen and not self.current:
            self.after_lparen = False
            self.function_body = True
            return
        self.after_lparen = False
        if op in ("(", ")"):
            self.group_boundary(op == "(")
        else:
            self.finish_list(op)

    def finish_list(self, op):
        """A trailing & applies to the whole job and a pipe to its last command or group."""
        continued = self.previous_op in ("&&", "||", "|", "|&")
        if op == "\n" and not self.current and continued:
            return
        self.flush(op)
        if op in ("&", "|", "|&"):
            start = self.job_start if op == "&" else self.command_start
            for idx in range(start, len(self.stmts)):
                self.stmts[idx][3] = (True, self.stmts[idx][3][1])
        self.previous_op = op
        self.command_start = len(self.stmts)
        if op not in ("&&", "||", "|", "|&"):
            self.job_start = self.command_start

    def begin_redirection(self, op):
        """Record pending redirection state and pop any adjacent descriptor token."""
        fd_tok = ""
        if self.prev_fd and op not in ("&>", "&>>") and self.current:
            fd_tok = self.current.pop()
            self.cur_meta.pop()
        sole = self.cur_stdin[0] == STDIN_NONE and fd_tok in ("", "0")
        self.redir_op = op if sole else ""
        self.cur_stdin = (STDIN_UNKNOWN, "")
        self.prev_fd = False
        self.skip_redir = True
        self.after_lparen = False

    def is_func_header(self):
        """Report whether current holds a POSIX function declaration header before '('."""
        if len(self.current) == 1 and is_shell_ident(self.current[0]):
            return True
        return len(self.current) == 2 and self.current[0] == "function"

    def statement_flow(self, words, op):
        """Track compound bodies and the operators bounding a simple command."""
        for word in words[:SHELL_WORD_LIMIT]:
            if word in ("if", "while", "until", "for", "select", "case"):
                self.compound_depth += 1
            elif word in ("fi", "done", "esac"):
                self.compound_depth = max(0, self.compound_depth - 1)
            if word not in SHELL_PRELUDE_KEYWORDS:
                break
        pipeline = self.previous_op in ("|", "|&")
        guarded = self.previous_op in ("&&", "||")
        conditional = self.compound_depth > 0 or guarded or pipeline
        return conditional, op == "&&" and not pipeline

    def flush(self, op=""):
        """Normalize and append any pending simple command with its resolved stdin."""
        self.prev_fd = False
        self.skip_redir = False
        eff_stdin = self.cur_stdin
        self.cur_stdin = (STDIN_NONE, "")
        if not self.current:
            return
        words, metas = self.current, self.cur_meta
        self.current, self.cur_meta = [], []
        flow = self.statement_flow(words, op)
        # A pattern's ')' may have ended the substitution before its case body.
        idx = skip_shell_prelude(words)
        head = words[idx] if idx < len(words) else ""
        if self.nested and head == "case":
            self.complete = False
        if head == "coproc":
            self.append_command(["coproc"], (STDIN_NONE, ""), [])
        norm, nmeta = normalize_stmt_with_meta(words, metas)
        if norm:
            self.append_command(norm, eff_stdin, nmeta, flow)

    def append_command(self, words, stdin_info, metas, flow=(False, False)):
        """Keep coprocess markers and ordinary commands under the same bound."""
        if len(self.stmts) < SHELL_LEX_LIMIT:
            self.stmts.append([words, stdin_info, metas, flow])
        else:
            self.complete = False


def is_shell_ident(word):
    """Report whether word is a valid ASCII shell identifier."""
    if not word or not (word[0].isalpha() or word[0] == "_"):
        return False
    return all(ch.isalnum() or ch == "_" for ch in word[1:])


def lex_shell_statements(command):
    """Lex command and nested substitutions into statements with stdin, word and flow metadata."""
    if "\x00" in command:
        return [], False
    queue = [command]
    stmts = []
    complete = True
    idx = 0
    for _ in range(SHELL_WORK_LIMIT):
        if idx >= len(queue):
            break
        scanner = ShellPreScanner(queue[idx])
        cleaned, substs, pre_ok = scanner.run()
        builder = ShellStatementBuilder(cleaned, scanner.hdocs, nested=idx > 0)
        built, lex_ok = builder.build()
        complete = complete and pre_ok and lex_ok
        for entry in built:
            if len(stmts) < SHELL_LEX_LIMIT:
                stmts.append(entry)
            else:
                complete = False
        for sub in substs:
            if len(queue) < SHELL_WORK_LIMIT:
                queue.append(sub)
            else:
                complete = False
        idx += 1
    if idx < len(queue):
        complete = False
    return stmts, complete


def lex_shell_commands(command):
    """Lex command and nested command substitutions into word lists via POSIX word splitting."""
    stmts, complete = lex_shell_statements(command)
    return [entry[0] for entry in stmts], complete


def split_env_string(raw):
    """Tokenize a GNU coreutils env -S / --split-string argument."""
    if len(raw) > MAX_SCAN_CHARS:
        return [], False
    tokens, word = [], []
    state = [0, "", False, False, True]
    for _ in range(len(raw) + 1):
        if state[0] >= len(raw) or state[3]:
            break
        if not step_env_split(raw, state, word, tokens):
            flush_env_word(state, word, tokens)
            return tokens, False
    if state[0] < len(raw) and not state[3]:
        return tokens, False
    flush_env_word(state, word, tokens)
    return tokens, (not state[1]) and state[4]


def flush_env_word(state, word, tokens):
    """Flush one accumulated env -S token or mark overflow past SHELL_WORD_LIMIT."""
    if state[2]:
        if len(tokens) < SHELL_WORD_LIMIT:
            tokens.append("".join(word))
        else:
            state[4] = False
        word.clear()
        state[2] = False


def step_env_split(raw, state, word, tokens):
    """Advance one character or escape in env -S under state=[pos, quote, in_word, stop, ok]."""
    pos, quote = state[0], state[1]
    ch = raw[pos]
    if quote == "'":
        return step_env_single(raw, state, word)
    if quote == '"':
        if ch == '"':
            state[1], state[0] = "", pos + 1
            return True
        if ch == "\\":
            return step_env_escape(raw, state, word, tokens, True)
        word.append(ENV_SPLIT_DOLLAR if ch == "$" else ch)
        state[0] = pos + 1
        return True
    return step_env_unquoted(raw, state, word, tokens, ch)


def step_env_single(raw, state, word):
    """Consume single-quoted bytes in env -S (supporting \\' and \\\\)."""
    pos = state[0]
    ch = raw[pos]
    if ch == "'":
        state[1], state[0] = "", pos + 1
        return True
    if ch == "\\" and pos + 1 < len(raw) and raw[pos + 1] in ("'", "\\"):
        word.append(raw[pos + 1])
        state[0] = pos + 2
        return True
    word.append(ch)
    state[0] = pos + 1
    return True


def step_env_unquoted(raw, state, word, tokens, ch):
    """Consume unquoted whitespace, comments, quotes, escapes and bytes in env -S."""
    pos = state[0]
    if ch in " \t\n\v\f\r":
        flush_env_word(state, word, tokens)
        state[0] = pos + 1
        return True
    if ch == "#" and not state[2]:
        nl = raw.find("\n", pos)
        state[0] = len(raw) if nl < 0 else nl + 1
        return True
    if ch in ("'", '"'):
        state[2], state[1], state[0] = True, ch, pos + 1
        return True
    if ch == "\\":
        return step_env_escape(raw, state, word, tokens, False)
    state[2] = True
    word.append(ENV_SPLIT_DOLLAR if ch == "$" else ch)
    state[0] = pos + 1
    return True


def step_env_escape(raw, state, word, tokens, in_dbl):
    """Decode one GNU env -S backslash escape sequence."""
    pos = state[0]
    if pos + 1 >= len(raw):
        return False
    nxt = raw[pos + 1]
    if nxt == "c":
        if in_dbl:
            return False
        state[3] = True
        return True
    if nxt == "_":
        if in_dbl:
            word.append(" ")
        else:
            flush_env_word(state, word, tokens)
        state[0] = pos + 2
        return True
    if nxt not in ENV_SPLIT_ESCAPES:
        return False
    state[2] = True
    word.append(ENV_SPLIT_ESCAPES[nxt])
    state[0] = pos + 2
    return True


def command_base_name(word):
    """Return the normalized base program name without a Windows .exe suffix."""
    base = word.replace("\\", "/").rsplit("/", 1)[-1]
    return base[:-4] if base.endswith(".exe") else base


def strip_quotes_views(raw):
    """Return (escape_collapsed_flat, path_normalized_flat) for O(N) prefiltering."""
    joined = raw.replace("\\\r\n", "").replace("\\\n", "")
    return joined.translate(QUOTE_STRIP_TABLE), joined.translate(QUOTE_PATH_TABLE)


def matches_any_view(flat, path_flat, pattern):
    """Report whether pattern matches either normalized text view."""
    return pattern.search(flat) is not None or (
        path_flat != flat and pattern.search(path_flat) is not None
    )


def may_expand_braces(raw, flat):
    """Leave brace candidates in substitution bodies to the full lexer."""
    if "{" not in raw or "}" not in raw or ("," not in raw and ".." not in raw):
        return False
    return "$(" in flat or "\x60" in raw or has_unquoted_brace_candidate(raw)


def has_unquoted_brace_candidate(raw):
    """Look for an unquoted opening brace outside parameter expansions."""
    quote, idx = "", 0
    while idx < len(raw):
        ch = raw[idx]
        if quote:
            if ch == "\\" and quote == '"':
                idx += 2
                continue
            if ch == quote:
                quote = ""
            idx += 1
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "\\":
            idx += 2
            continue
        elif ch == "{" and (idx == 0 or raw[idx - 1] != "$"):
            return True
        idx += 1
    return False


def has_shell_nest_trigger(raw, flat, path_flat):
    """Report whether raw or normalized text views can invoke nested command lexing."""
    if "\x00" in raw or "CDPATH" in flat:
        return True
    if "$'" in raw or may_expand_braces(raw, flat):
        return True
    # A leading Git push is a subcommand, even if a later operand fails to parse.
    if raw.startswith("git push "):
        flat = flat.removeprefix("git push ")
        path_flat = path_flat.removeprefix("git push ")
    if matches_any_view(flat, path_flat, NEST_WORD_RE):
        return True
    return matches_any_view(flat, path_flat, ENV_WORD_RE) and (
        "S" in flat or "--s" in flat
    )


def may_match_conflict_side(raw):
    """Fast O(N) word-bounded prefilter before lexing for whole-side conflict rules."""
    flat, path_flat = strip_quotes_views(raw)
    if has_shell_nest_trigger(raw, flat, path_flat) or "GIT_CONFIG" in flat:
        return True
    if not matches_any_view(flat, path_flat, GIT_WORD_RE):
        return False
    return matches_any_view(flat, path_flat, CONFLICT_WORD_RE) or "alias." in flat


def may_match_privilege_command(raw):
    """Lex rebase even when an attached exec operand lacks a word boundary."""
    flat, path_flat = strip_quotes_views(raw)
    if has_shell_nest_trigger(raw, flat, path_flat) or matches_any_view(
        flat, path_flat, PRIV_WORD_RE
    ):
        return True
    return matches_any_view(flat, path_flat, GIT_WORD_RE) and (
        "rebase" in flat or ("config" in flat and "alias." in flat)
    )


def shell_assignment_name(token):
    """Extract NAME from NAME=VALUE or NAME+=VALUE when NAME is a shell identifier."""
    name, sep, _ = token.partition("=")
    if not sep:
        return ""
    if name.endswith("+"):
        name = name[:-1]
    return name if is_shell_ident(name) else ""


def skip_shell_prelude(words):
    """Return index of the first word past assignments and shell prelude keywords."""
    idx = 0
    while idx < len(words) and idx < SHELL_WORD_LIMIT:
        if shell_assignment_name(words[idx]) or words[idx] in SHELL_PRELUDE_KEYWORDS:
            idx += 1
            continue
        break
    return idx


def has_env_split_expansion(tokens):
    """Report whether any token holds an unescaped env -S dollar expansion."""
    return any(ENV_SPLIT_DOLLAR in tok for tok in tokens)


def may_expand_find_predicate(word):
    """Match simple alternatives or compatible edges of nested braces and ranges."""
    before, _, rest = word.partition("{")
    inside, close, after = rest.rpartition("}")
    if not close or not re.search(r"(?:^|[{},])-", word):
        return False
    nested = "{" in inside or "}" in inside or ".." in inside
    alternatives = inside.split(",")
    for pred in FIND_EXEC_PREDICATES:
        if not pred.startswith(before):
            continue
        rest = pred.removeprefix(before)
        middle = rest.removesuffix(after)
        if rest.endswith(after) and (nested or middle in alternatives):
            return True
    return False


def skip_dash_flags(words, idx):
    """Advance over builtin switches and the optional separator."""
    while idx < min(len(words), SHELL_WORD_LIMIT) and words[idx].startswith("-"):
        idx += 1
        if words[idx - 1] == "--":
            break
    return idx


def shell_builtin_index(words):
    """Skip assignments and wrappers that can run a builtin in this shell."""
    idx = skip_shell_prelude(words)
    while idx < min(len(words), SHELL_WORD_LIMIT) and words[idx] in (
        "command",
        "builtin",
    ):
        idx = skip_dash_flags(words, idx + 1)
    return idx


def enables_allexport(args):
    """Check all option bundles, including those after a named option."""
    for idx, opt in enumerate(args[:SHELL_WORD_LIMIT]):
        if opt == "--":
            break
        if not opt.startswith("-"):
            continue
        following = args[idx + 1] if idx + 1 < len(args) else ""
        if "a" in opt or ("o" in opt and following == "allexport"):
            return True
    return False


def startup_builtin(prog, args):
    """Recognize bare names and assignments in declarations and set operands."""
    if prog != "set" and prog not in SHELL_DECL_BUILTINS:
        return False
    for word in args[:SHELL_WORD_LIMIT]:
        if (shell_assignment_name(word) or word) in SHELL_STARTUP:
            return True
    return prog == "set" and enables_allexport(args)


def next_shell_directory(words, directory):
    """Invalidate locations affected by opaque commands or link creation."""
    if not words:
        return directory
    prog = command_base_name(words[0])
    if prog == "cd":
        return resolve_conflict_cd(words[1:], directory)
    if prog in ("pushd", "popd", "eval", "source", ".", "time"):
        return ""
    if prog == "ln" and any(SHELL_LINK_OPTION.match(arg) for arg in words[1:]):
        return ""
    return directory


def pwsh_option(tok):
    """Accept only complete selectors and known argument-free switches."""
    opt = tok.lower()
    if opt in ("-c", "-command"):
        return 1, "c"
    if opt in ("-f", "-file"):
        return 1, "f"
    return (1, "") if opt.startswith("-") and opt[1:] in PWSH_SPEC["lf"] else (0, "")


def shell_option(spec, args, idx, mode):
    """Return zero width for unknown, ambiguous or competing source flags."""
    tok = args[idx]
    if spec is PWSH_SPEC:
        return pwsh_option(tok)
    if tok.startswith("--"):
        return (1, mode) if tok[2:] in spec["lf"] else (0, "")
    if spec is FISH_SPEC and (tok[0] != "-" or "c" in tok[:-1]):
        return 0, ""
    if len(tok) == 2 and tok[1] in spec["sr"]:
        if idx + 1 >= len(args) or not re.match(r"[a-zA-Z_]", args[idx + 1]):
            return 0, ""
        return 2, mode
    return shell_short_flags(spec, tok, mode)


def shell_short_flags(spec, tok, mode):
    """Accept only known argument-free flags and one source selector."""
    for flag in tok[1:]:
        if flag not in spec["sf"]:
            return 0, ""
        if flag in "cs":
            if mode or tok[0] != "-":
                return 0, ""
            mode = flag
    return 1, mode


def shell_operand(spec, args, metas):
    """Consume only known options and literal values before the script."""
    idx, mode = 0, ""
    while idx < len(args) and idx < SHELL_WORD_LIMIT:
        tok = args[idx]
        if (spec is FISH_SPEC or spec is PWSH_SPEC) and mode:
            break
        if tok in ("--", "-"):
            idx += 1
            break
        if len(tok) < 2 or tok[0] not in "-+":
            break
        step, mode = shell_option(spec, args, idx, mode)
        if not step:
            return 0, "", "shell-option"
        idx += step
    return check_shell_operand(spec, args, metas, idx, mode)


def check_shell_operand(spec, args, metas, idx, mode):
    """Exclude expansions that could change the selected source."""
    if has_env_split_expansion(args) or has_brace_meta(metas):
        return 0, "", "shell-dynamic"
    if any(m & META_DYNAMIC for m in metas[: idx + 1]):
        return 0, "", "shell-dynamic"
    if spec is PWSH_SPEC and mode and (idx == len(args) or args[idx] == "-"):
        return 0, "", "shell-option"
    single = spec is FISH_SPEC or spec is PWSH_SPEC
    if mode == "c" and (idx == len(args) or single and idx + 1 != len(args)):
        return 0, "", "shell-option"
    return idx, mode, ""


def ordinary_shell_root(clean):
    """Exclude device and process trees, including descriptor aliases."""
    return clean.lstrip("/").partition("/")[0] not in ("dev", "proc")


def plain_shell_path(name, directory):
    """Check a literal script path relative to the effective execution directory."""
    if not name or name == "-" or name.endswith("/"):
        return False
    clean = os.path.normpath(name).replace(os.sep, "/")
    if clean in (".", ".."):
        return False
    if not clean.startswith("/"):
        if not directory:
            return name.endswith(SHELL_SCRIPT_SUFFIXES)
        if clean.startswith("../") and not ordinary_shell_root(
            os.path.normpath("/" + clean)
        ):
            return False
        clean = os.path.normpath(os.path.join(directory, clean)).replace(os.sep, "/")
    return ordinary_shell_root(clean)


def shell_script(spec, args, metas, stdin_info, directory):
    """Separate literal -c, plain script files and local literal input."""
    if len(args) == 1 and args[0] in ("--version", "--help"):
        return None, ""
    idx, mode, reason = shell_operand(spec, args, metas)
    if reason:
        return None, reason
    kind, body = stdin_info
    if mode == "s" or idx == len(args):
        if kind == STDIN_SCRIPT:
            return body, ""
        reason = "shell-stdin-unknown" if kind == STDIN_NONE else "shell-redirection"
        return None, reason
    if mode != "c" and not plain_shell_path(args[idx], directory):
        return None, "shell-script-path"
    return (args[idx] if mode == "c" else None), ""


def parse_su_command_option(args):
    """Scan su arguments across all positions up to -- for -c / --command."""
    idx = 0
    while idx < len(args) and idx < SHELL_WORD_LIMIT:
        tok = args[idx]
        if tok == "--":
            return False, ""
        if not tok.startswith("-") or tok == "-":
            idx += 1
            continue
        if tok.startswith("--"):
            hit, cmd_str, idx = step_su_long_option(args, idx)
        else:
            hit, cmd_str, idx = step_su_short_bundle(args, idx)
        if hit:
            return True, cmd_str
    return False, ""


def step_su_long_option(args, idx):
    """Resolve one long option on su against SU_SPEC."""
    name, sep, val = args[idx][2:].partition("=")
    canonical, kind, _ = resolve_long_option(SU_SPEC, name)
    if canonical in ("command", "session-command"):
        if sep:
            return True, val, idx + 1
        if idx + 1 < len(args):
            return True, args[idx + 1], idx + 2
        return True, "", idx + 1
    step = 2 if kind == "req" and not sep else 1
    return False, "", idx + step


def step_su_short_bundle(args, idx):
    """Scan a single-dash bundle on su for -c and value-taking short options."""
    tok = args[idx]
    for pos in range(1, len(tok)):
        ch = tok[pos]
        if ch == "c":
            nxt = pos + 1
            if nxt < len(tok):
                return True, tok[nxt:], idx + 1
            if idx + 1 < len(args):
                return True, args[idx + 1], idx + 2
            return True, "", idx + 1
        if ch in SU_SPEC["sr"]:
            return False, "", idx + (2 if pos + 1 == len(tok) else 1)
    return False, "", idx + 1


def word_meta_at(metas, idx):
    """Return per-word metadata bitmask at idx or 0 when absent."""
    return metas[idx] if 0 <= idx < len(metas) else 0


def has_brace_meta(metas):
    """Report whether any entry in metas carries META_BRACE."""
    return any(m & META_BRACE for m in metas)


def is_conflict_git_cfg_key(raw_key):
    """Report whether raw_key affects Git aliases, pull strategy or attributes."""
    lower = raw_key.strip().lower()
    if not lower or lower == "pull.twohead" or lower.startswith("alias."):
        return True
    return lower in CONFLICT_TAINTED_CFG or lower.startswith(("attr.", "includeif."))


def git_cfg_params_tainted(raw):
    """Report whether GIT_CONFIG_PARAMETERS names alias, strategy or attribute keys."""
    lower = raw.lower()
    return any(
        needle in lower
        for needle in (
            "alias.",
            "pull.twohead",
            "attr.",
            "includeif.",
            *CONFLICT_TAINTED_CFG,
        )
    )


class ShellWorklist:
    """Bounded iterative evaluator for conflict-side and privilege command rules."""

    def __init__(self, mode, cwd=""):
        """Initialize worklist for 'conflict' or 'privilege' evaluation."""
        self.mode = mode
        self.reason = ""
        self.items = []
        self.cd_path = False
        self.changes_dir = False
        self.directory = resolve_initial_conflict_dir(cwd)
        self.startup = False
        self.saw_shell = False

    def enqueue_argv(self, argv, depth):
        """Append a non-empty argv item without stdin metadata or return False on overflow."""
        return self.enqueue_stmt(argv, (STDIN_NONE, ""), depth)

    def enqueue_stmt(self, argv, stdin_info, depth, metas=()):
        """Append a non-empty argv item with stdin and word metadata within bounds."""
        if not argv:
            return True
        if len(argv) > SHELL_WORD_LIMIT or len(self.items) >= SHELL_WORK_LIMIT:
            return False
        self.items.append(
            (argv, list(metas), "", stdin_info, depth, False, self.directory)
        )
        return True

    def enqueue_raw(self, raw, depth):
        """Append a nested raw command string at depth or return False on overflow."""
        if len(self.items) >= SHELL_WORK_LIMIT:
            return False
        self.items.append(([], [], raw, (STDIN_NONE, ""), depth, True, self.directory))
        return True

    def run(self):
        """Process queued commands iteratively without recursion (HISS-01)."""
        head = 0
        while head < len(self.items) and head < SHELL_WORK_LIMIT:
            argv, metas, raw, stdin_info, depth, is_raw, cwd = self.items[head]
            self.directory = cwd
            head += 1
            if depth > MAX_SHELL_NEST_DEPTH:
                return True
            if is_raw:
                if not self.expand_raw_item(raw, depth):
                    return True
                continue
            if self.inspect_argv(argv, metas, stdin_info, depth):
                return True
        if self.startup and self.saw_shell:
            self.reason = "shell-startup"
            return True
        return head < len(self.items) or (self.cd_path and self.changes_dir)

    def expand_raw_item(self, raw, depth):
        """Lex raw into statements with metadata and enqueue them within bounds."""
        stmts, complete = lex_shell_statements(raw)
        if not complete:
            return False
        conditional_dir = False
        for words, stdin_info, metas, (conditional, and_next) in stmts:
            if not self.enqueue_stmt(words, stdin_info, depth, metas):
                return False
            idx = shell_builtin_index(words)
            if idx < len(words) and command_base_name(words[idx]) == "cd":
                conditional_dir = conditional
            self.directory = next_shell_directory(words[idx:], self.directory)
            if conditional_dir and not and_next:
                self.directory = ""
                conditional_dir = False
        return True

    def inspect_argv(self, words, metas, stdin_info, depth):
        """Strip prelude words, inspect assignments and evaluate one simple command."""
        idx = skip_shell_prelude(words)
        if self.inspect_assign_tokens(words[:idx], metas[:idx], depth):
            return True
        if idx >= len(words):
            return False
        if ENV_SPLIT_DOLLAR in words[idx] or (word_meta_at(metas, idx) & META_BRACE):
            return True
        prog = command_base_name(words[idx])
        nxt = idx + 1
        args, ameta = words[nxt:], metas[nxt:]
        self.changes_dir |= prog == "cd"
        self.startup |= startup_builtin(prog, args)
        if prog in SHELL_DECL_BUILTINS:
            self.cd_path |= "CDPATH" in args
            return self.inspect_assign_tokens(args, ameta, depth)
        if prog in DIRECT_PRIVILEGE_PROGRAMS and self.mode == "privilege":
            return True
        return self.dispatch_program(
            prog, args, ameta, stdin_info=stdin_info, depth=depth
        )

    def inspect_assign_tokens(self, tokens, metas, depth):
        """Check inline or declaration GIT_CONFIG_* assignments for aliases or overrides."""
        state = [False, False]
        for idx, tok in enumerate(tokens[:SHELL_WORD_LIMIT]):
            name = shell_assignment_name(tok)
            if not name:
                continue
            self.cd_path |= name == "CDPATH"
            self.startup |= name in SHELL_STARTUP
            val = tok.partition("=")[2]
            dyn = bool(word_meta_at(metas, idx) & META_DYNAMIC) or (
                ENV_SPLIT_DOLLAR in tok
            )
            if self.inspect_git_cfg_assign(name, val, dyn, state=state, depth=depth):
                return True
        return self.mode == "conflict" and state[0] and not state[1]

    def inspect_git_cfg_assign(self, name, val, dyn, *, state, depth):
        """Evaluate one GIT_CONFIG_* NAME=VAL pair for shell aliases or conflict keys."""
        if name.startswith("GIT_CONFIG_VALUE_") and val.startswith("!"):
            if not self.enqueue_raw(val[1:], depth + 1):
                return True
        if self.mode != "conflict":
            return False
        if name == "GIT_CONFIG_COUNT":
            state[0] = True
            return dyn
        if name == "GIT_CONFIG_PARAMETERS":
            return dyn or git_cfg_params_tainted(val)
        if name.startswith("GIT_CONFIG_KEY_"):
            state[1] = True
            return dyn or is_conflict_git_cfg_key(val)
        return False

    def dispatch_program(self, prog, args, metas, *, stdin_info, depth):
        """Route prog to nested shell, su, git, env, flock, find, busybox or wrappers."""
        if prog == "eval":
            return self.handle_eval(args, depth)
        shell = SHELL_SPECS.get(SHELL_VERSION.sub("", prog))
        if shell:
            return self.handle_posix_shell(shell, args, metas, stdin_info, depth=depth)
        if prog == "su":
            return self.handle_su(args, metas, depth)
        if prog == "git":
            return self.handle_git(args, metas, depth)
        if prog == "env":
            return self.handle_env(args, metas, stdin_info, depth)
        return self.dispatch_aux_launcher(
            prog, args, metas, stdin_info=stdin_info, depth=depth
        )

    def dispatch_aux_launcher(self, prog, args, metas, *, stdin_info, depth):
        """Route flock, find, busybox and generic option-table wrappers."""
        if prog == "flock":
            return self.handle_flock(args, metas, stdin_info, depth)
        if prog == "coproc":
            self.reason = "shell-coproc"
            return True
        if prog == "find":
            return self.handle_find(args, metas, depth)
        if prog == "busybox":
            return (
                bool(args)
                and not args[0].startswith("-")
                and not self.enqueue_stmt(args, stdin_info, depth + 1, metas)
            )
        spec = WRAPPER_SPECS.get(prog)
        if not spec:
            return False
        return self.handle_wrapper(
            prog, spec, args, metas, stdin_info=stdin_info, depth=depth
        )

    def handle_eval(self, args, depth):
        """Re-lex joined eval operands at depth+1."""
        if has_env_split_expansion(args):
            return True
        rest = args[1:] if args and args[0] == "--" else args
        return bool(rest) and not self.enqueue_raw(" ".join(rest), depth + 1)

    def handle_posix_shell(self, spec, args, metas, stdin_info, *, depth):
        """Accept one script source and queue literal code for the same policy."""
        self.saw_shell = True
        if self.startup:
            self.reason = "shell-startup"
            return True
        script, self.reason = shell_script(
            spec, args, metas, stdin_info, self.directory
        )
        if self.reason:
            return True
        return script is not None and not self.enqueue_raw(script, depth + 1)

    def handle_su(self, args, metas, depth):
        """Refuse su -c/--command under privilege mode and re-lex command otherwise."""
        if has_env_split_expansion(args) or has_brace_meta(metas):
            return True
        hit, cmd_str = parse_su_command_option(args)
        if not hit:
            return False
        if self.mode == "privilege":
            return True
        return bool(cmd_str) and not self.enqueue_raw(cmd_str, depth + 1)

    def handle_env(self, args, metas, stdin_info, depth):
        """Unwrap GNU env options, post-option assignments and -S/--split-string."""
        base = self.directory
        idx = 0
        while idx < len(args) and idx < SHELL_WORD_LIMIT:
            tok = args[idx]
            if tok in ("--", "-") or not tok.startswith("-"):
                start = idx + (1 if tok in ("--", "-") else 0)
                return self.enqueue_after_env_assigns(
                    args, metas, start, stdin_info=stdin_info, depth=depth
                )
            if ENV_SPLIT_DOLLAR in tok or (word_meta_at(metas, idx) & META_BRACE):
                return True
            done, bad, idx = self.step_env_option(
                base, args, metas, idx, stdin_info=stdin_info, depth=depth
            )
            if done:
                return bad
        return False

    def enqueue_after_env_assigns(self, args, metas, start, *, stdin_info, depth):
        """Skip post-option NAME=VAL words on env and enqueue the target command."""
        idx = start
        while idx < len(args) and idx < SHELL_WORD_LIMIT and "=" in args[idx]:
            idx += 1
        if self.inspect_assign_tokens(args[start:idx], metas[start:idx], depth):
            return True
        return not self.enqueue_stmt(args[idx:], stdin_info, depth, metas[idx:])

    def step_env_option(self, base, args, metas, idx, *, stdin_info, depth):
        """Process one env option token at idx, splicing -S / --split-string."""
        tok = args[idx]
        if tok.startswith("--"):
            return self.step_env_long(
                base, args, metas, idx, stdin_info=stdin_info, depth=depth
            )
        for pos in range(1, len(tok)):
            ch = tok[pos]
            if ch == "S":
                return self.splice_short_env_split(
                    args, metas, idx, pos + 1, stdin_info=stdin_info, depth=depth
                )
            if ch == "C":
                start = pos + 1
                nxt = idx + 1
                target = tok[start:] or (args[nxt] if nxt < len(args) else "")
                self.directory = join_conflict_dir(base, target)
            if ch in WRAPPER_SPECS["env"]["sr"]:
                return False, False, idx + (2 if pos + 1 == len(tok) else 1)
        return False, False, idx + 1

    def splice_short_env_split(self, args, metas, idx, pos, *, stdin_info, depth):
        """Extract attached or separate -S argument and splice split tokens."""
        tok = args[idx]
        nxt, after = idx + 1, idx + 2
        if pos < len(tok):
            bad = self.splice_env_split(
                tok[pos:], args[nxt:], metas[nxt:], stdin_info=stdin_info, depth=depth
            )
            return True, bad, idx
        if nxt < len(args):
            bad = self.splice_env_split(
                args[nxt],
                args[after:],
                metas[after:],
                stdin_info=stdin_info,
                depth=depth,
            )
            return True, bad, idx
        return True, False, idx

    def step_env_long(self, base, args, metas, idx, *, stdin_info, depth):
        """Resolve a long option on env, splicing --split-string or branching."""
        name, sep, val = args[idx][2:].partition("=")
        canonical, kind, ambig_req = resolve_long_option(WRAPPER_SPECS["env"], name)
        nxt = idx + 1
        if kind == "req" and not sep:
            if nxt >= len(args):
                return True, False, idx
            val = args[nxt]
            nxt += 1
        if canonical == "split-string":
            bad = self.splice_env_split(
                val, args[nxt:], metas[nxt:], stdin_info=stdin_info, depth=depth
            )
            return True, bad, idx
        if canonical == "chdir":
            self.directory = join_conflict_dir(base, val)
        if kind == "ambig" and ambig_req and not sep:
            bad = self.branch_wrapper(
                "env", args, metas, idx, stdin_info=stdin_info, depth=depth
            )
            return True, bad, idx
        return False, False, nxt

    def splice_env_split(self, raw_split, rest, rest_meta, *, stdin_info, depth):
        """Split raw_split per GNU env -S and enqueue spliced env command at depth+1."""
        split_tokens, ok = split_env_string(raw_split)
        if not ok:
            return True
        spliced_meta = [0] * (1 + len(split_tokens)) + list(rest_meta)
        return not self.enqueue_stmt(
            ["env", *split_tokens, *rest], stdin_info, depth + 1, spliced_meta
        )

    def branch_wrapper(self, prog, args, metas, idx, *, stdin_info, depth):
        """Explore both 0-arg and 1-arg interpretations of an ambiguous prefix."""
        nxt, after = idx + 1, idx + 2
        ok1 = self.enqueue_stmt(
            [prog, *args[nxt:]], stdin_info, depth, [0, *metas[nxt:]]
        )
        ok2 = True
        if after <= len(args):
            ok2 = self.enqueue_stmt(
                [prog, *args[after:]], stdin_info, depth, [0, *metas[after:]]
            )
        return not (ok1 and ok2)

    def handle_flock(self, args, metas, stdin_info, depth):
        """Unwrap flock options, <file> operand, and exact post-file -c/--command."""
        after_opts, branched, overflow = self.consume_wrapper_opts(
            "flock",
            WRAPPER_SPECS["flock"],
            args,
            metas,
            stdin_info=stdin_info,
            depth=depth,
        )
        if branched:
            return overflow
        after_file = after_opts + 1
        if after_file >= len(args):
            return False
        if args[after_file] in ("-c", "--command"):
            if word_meta_at(metas, after_file) & META_BRACE:
                return True
            return after_file + 1 < len(args) and not self.enqueue_raw(
                args[after_file + 1], depth + 1
            )
        return not self.enqueue_stmt(
            args[after_file:], stdin_info, depth, metas[after_file:]
        )

    def handle_find(self, args, metas, depth):
        """Extract -exec, -execdir, -ok and -okdir argv spans up to ; or +."""
        idx = 0
        while idx < len(args) and idx < SHELL_WORD_LIMIT:
            tok = args[idx]
            if word_meta_at(metas, idx) & META_BRACE and may_expand_find_predicate(tok):
                self.reason = "find-brace-predicate"
                return True
            if tok not in FIND_EXEC_PREDICATES:
                idx += 1
                continue
            start = idx + 1
            end = start
            while (
                end < len(args)
                and end < SHELL_WORD_LIMIT
                and args[end] not in (";", "+")
            ):
                end += 1
            directory = self.directory
            if tok in ("-execdir", "-okdir"):
                self.directory = ""
            queued = self.enqueue_stmt(
                args[start:end], (STDIN_NONE, ""), depth + 1, metas[start:end]
            )
            self.directory = directory
            if not queued:
                return True
            idx = end + 1
        return False

    def handle_wrapper(self, prog, spec, args, metas, *, stdin_info, depth):
        """Unwrap a generic wrapper command using its option specification."""
        after_opts, branched, overflow = self.consume_wrapper_opts(
            prog, spec, args, metas, stdin_info=stdin_info, depth=depth
        )
        if branched:
            return overflow
        start = after_opts + spec["pos"]
        cmd_idx = start
        while spec["assign"] and cmd_idx < len(args) and "=" in args[cmd_idx]:
            cmd_idx += 1
        if start < cmd_idx and self.inspect_assign_tokens(
            args[start:cmd_idx], metas[start:cmd_idx], depth
        ):
            return True
        return cmd_idx < len(args) and not self.enqueue_stmt(
            args[cmd_idx:], stdin_info, depth, metas[cmd_idx:]
        )

    def consume_wrapper_opts(self, prog, spec, args, metas, *, stdin_info, depth):
        """Advance past wrapper options until -- or the first positional operand."""
        idx = 0
        while idx < len(args) and idx < SHELL_WORD_LIMIT:
            tok = args[idx]
            if tok == "--":
                return idx + 1, False, False
            if (word_meta_at(metas, idx) & META_BRACE) or (ENV_SPLIT_DOLLAR in tok):
                return idx, True, True
            if spec["assign"] and not tok.startswith("-") and "=" in tok:
                nxt_i = idx + 1
                if self.inspect_assign_tokens(args[idx:nxt_i], metas[idx:nxt_i], depth):
                    return idx, True, True
                idx = nxt_i
                continue
            if not tok.startswith("-") or tok == "-":
                return idx, False, False
            if spec["num"] and len(tok) > 1 and tok[1:].isdigit():
                idx += 1
                continue
            branched, bad, idx = self.step_wrapper_opt(
                prog, spec, args, metas, idx=idx, stdin_info=stdin_info, depth=depth
            )
            if branched:
                return idx, True, bad
        return len(args), False, False

    def track_systemd_option(self, option, value, attached, args, idx):
        """Handle attached and separate directory and environment options."""
        if not attached and idx + 1 < len(args):
            value = args[idx + 1]
        if option in ("E", "setenv"):
            self.startup |= value.partition("=")[0] in SHELL_STARTUP
        elif option in ("d", "working-directory", "same-dir") or (
            option in ("p", "property") and value.startswith("WorkingDirectory=")
        ):
            self.directory = ""

    def wrapper_short_consumes_next(self, prog, spec, args, idx):
        """Track wrapper flags up to the first option taking a value."""
        tok = args[idx]
        for pos in range(1, len(tok)):
            ch = tok[pos]
            start = pos + 1
            if prog == "systemd-run":
                self.track_systemd_option(ch, tok[start:], start < len(tok), args, idx)
            if ch in spec["sr"]:
                return start == len(tok)
            if ch in spec["so"]:
                return False
        return False

    def step_wrapper_opt(self, prog, spec, args, metas, *, idx, stdin_info, depth):
        """Advance idx past one long or short option on a generic wrapper."""
        tok = args[idx]
        if not tok.startswith("--"):
            takes_value = self.wrapper_short_consumes_next(prog, spec, args, idx)
            return False, False, idx + (2 if takes_value else 1)
        name, sep, value = tok[2:].partition("=")
        option, kind, ambig_req = resolve_long_option(spec, name)
        if prog == "systemd-run":
            self.track_systemd_option(option, value, sep, args, idx)
        if kind == "req" and not sep:
            return False, False, idx + 2
        if kind == "ambig" and ambig_req and not sep:
            bad = self.branch_wrapper(
                prog, args, metas, idx, stdin_info=stdin_info, depth=depth
            )
            return True, bad, idx
        return False, False, idx + 1

    def handle_git(self, args, metas, depth):
        """Evaluate git global config overrides, shell subcommands and conflict flags."""
        if has_env_split_expansion(args):
            return True
        sub_idx, sub, hit = self.scan_git_global_rules(args, metas, depth)
        if hit or not sub:
            return hit
        sub_args, sub_meta = args[sub_idx:], metas[sub_idx:]
        if self.inspect_git_shell_sub(sub, sub_args, sub_meta, depth):
            return True
        if self.mode != "conflict":
            return False
        triggered, _, _ = parse_conflict_subcommand(sub, sub_args, sub_meta)
        return triggered

    def scan_git_global_rules(self, args, metas, depth):
        """Walk git global options, checking -c, --config-env, braces and budget."""
        idx = 0
        for _ in range(CONFLICT_LIMIT):
            if idx >= len(args):
                return len(args), "", False
            if word_meta_at(metas, idx) & META_BRACE:
                return len(args), "", True
            tok = args[idx]
            if tok == "--":
                sub = args[idx + 1] if idx + 1 < len(args) else ""
                bad = bool(
                    idx + 1 < len(args) and (word_meta_at(metas, idx + 1) & META_BRACE)
                )
                return min(idx + 2, len(args)), sub, bad
            if not tok.startswith("-") or tok == "-":
                return idx + 1, tok, False
            idx, hit = self.step_git_global_rule(args, metas, idx, depth)
            if hit:
                return len(args), "", True
        return len(args), CONFLICT_EXHAUSTED_SUB, self.mode == "conflict"

    def step_git_global_rule(self, args, metas, idx, depth):
        """Advance past one git global option while checking -c and --config-env."""
        tok = args[idx]
        if tok.startswith("--"):
            return self.step_git_global_rule_long(args, metas, idx)
        for pos in range(1, len(tok)):
            ch = tok[pos]
            if ch == "C":
                nxt_idx, _, _ = consume_git_bundle_val(args, idx, pos + 1)
                return nxt_idx, False
            if ch == "c":
                nxt_idx, kv, bad = consume_git_bundle_val(args, idx, pos + 1)
                val_idx = nxt_idx - 1
                dyn = bool(word_meta_at(metas, val_idx) & (META_DYNAMIC | META_BRACE))
                hit = (bad and self.mode == "conflict") or self.inspect_git_cfg_pair(
                    kv, dyn, depth
                )
                return nxt_idx, hit
        return idx + 1, False

    def step_git_global_rule_long(self, args, metas, idx):
        """Check long git global options, inspecting --config-env overrides."""
        name, sep, val = args[idx][2:].partition("=")
        canonical, kind, _ = resolve_long_option(GIT_GLOBAL_SPEC, name)
        if canonical == "config-env":
            if sep:
                dyn = bool(word_meta_at(metas, idx) & META_DYNAMIC)
                return idx + 1, self.inspect_git_cfg_env(val, dyn)
            if idx + 1 >= len(args):
                return idx + 1, self.mode == "conflict"
            dyn = bool(word_meta_at(metas, idx + 1) & (META_DYNAMIC | META_BRACE))
            return idx + 2, self.inspect_git_cfg_env(args[idx + 1], dyn)
        step = 2 if kind == "req" and not sep else 1
        return min(idx + step, len(args)), False

    def inspect_git_cfg_pair(self, pair, dyn, depth):
        """Inspect git -c KEY=VAL for alias definitions and pull.twohead=ours."""
        key, sep, val = pair.partition("=")
        lower = key.strip().lower()
        if lower.startswith("alias."):
            if not sep or dyn:
                return True
            target = val[1:] if val.startswith("!") else ("git " + val)
            return not self.enqueue_raw(target, depth + 1)
        if self.mode == "conflict" and lower == "pull.twohead":
            return (not sep) or dyn or val.strip().lower() == "ours"
        return False

    def inspect_git_cfg_env(self, pair, dyn):
        """Inspect git --config-env=KEY=ENVVAR overrides."""
        if dyn:
            return True
        key, sep, _ = pair.partition("=")
        lower = key.strip().lower()
        if lower.startswith("alias."):
            return True
        return self.mode == "conflict" and ((not sep) or is_conflict_git_cfg_key(lower))

    def inspect_git_shell_sub(self, sub, args, metas, depth):
        """Enqueue shell commands from git rebase -x/--exec, submodule foreach, bisect."""
        if sub == "rebase":
            return self.enqueue_rebase_exec(args, depth)
        if sub == "submodule":
            return self.enqueue_submodule_foreach(args, metas, depth)
        if sub == "bisect" and word_meta_at(metas, 0) & META_BRACE:
            return True
        if sub == "bisect" and len(args) > 1 and args[0] == "run":
            return not self.enqueue_stmt(
                args[1:], (STDIN_NONE, ""), depth + 1, metas[1:]
            )
        return False

    def enqueue_rebase_exec(self, args, depth):
        """Extract -x and --exec shell command strings from git rebase arguments."""
        spec = GIT_SUBCOMMAND_SPECS["rebase"]
        idx = 0
        for _ in range(CONFLICT_LIMIT):
            if idx >= len(args) or args[idx] == "--":
                return False
            tok = args[idx]
            if tok.startswith("--"):
                bad, idx = self.step_rebase_long_exec(spec, args, idx, depth)
            elif len(tok) > 1 and tok.startswith("-"):
                bad, idx = self.step_rebase_short_exec(spec, args, idx, depth)
            else:
                bad, idx = False, idx + 1
            if bad:
                return True
        return False

    def step_rebase_long_exec(self, spec, args, idx, depth):
        """Inspect one long option on git rebase for --exec."""
        name, sep, val = args[idx][2:].partition("=")
        canonical, kind, _ = resolve_long_option(spec, name)
        if canonical == "exec":
            if sep:
                return not self.enqueue_raw(val, depth + 1), idx + 1
            if idx + 1 >= len(args):
                return False, idx + 1
            return not self.enqueue_raw(args[idx + 1], depth + 1), idx + 2
        step = 2 if kind == "req" and not sep else 1
        return False, idx + step

    def step_rebase_short_exec(self, spec, args, idx, depth):
        """Inspect one short option bundle on git rebase for -x."""
        tok = args[idx]
        for pos in range(1, len(tok)):
            ch = tok[pos]
            if ch == "x":
                tail_pos = pos + 1
                tail = tok[tail_pos:]
                if tail:
                    return not self.enqueue_raw(tail, depth + 1), idx + 1
                if idx + 1 >= len(args):
                    return False, idx + 1
                return not self.enqueue_raw(args[idx + 1], depth + 1), idx + 2
            if ch in spec["sr"]:
                return False, idx + (2 if pos + 1 == len(tok) else 1)
        return False, idx + 1

    def enqueue_submodule_foreach(self, args, metas, depth):
        """Extract the shell command passed to git submodule foreach."""
        idx = 0
        while idx < len(args) and idx < CONFLICT_LIMIT and args[idx].startswith("-"):
            idx += 1
        end = idx + 1
        if has_brace_meta(metas[:end]):
            return True
        if idx >= len(args) or args[idx] != "foreach":
            return False
        idx += 1
        while idx < len(args) and idx < CONFLICT_LIMIT and args[idx].startswith("-"):
            if args[idx] == "--":
                idx += 1
                break
            idx += 1
        return idx < len(args) and not self.enqueue_raw(" ".join(args[idx:]), depth + 1)


def matches_conflict_side(raw_command, cwd=""):
    """Report whether raw_command invokes whole-side Git conflict resolution."""
    if not may_match_conflict_side(raw_command):
        return False
    worklist = ShellWorklist("conflict", cwd)
    worklist.enqueue_raw(raw_command, 0)
    return (worklist.reason or CONFLICT_SIDE_PATTERN) if worklist.run() else ""


def matches_privilege_command(raw_command, cwd=""):
    """Report whether raw_command invokes a privilege escalator."""
    if not may_match_privilege_command(raw_command):
        return False
    worklist = ShellWorklist("privilege", cwd)
    worklist.enqueue_raw(raw_command, 0)
    return worklist.run()


def argv_list_matches_conflict(cmds):
    """Report whether any pre-split argv command invokes whole-side Git conflict resolution."""
    worklist = ShellWorklist("conflict")
    if not all(worklist.enqueue_argv(cmd, 0) for cmd in cmds):
        return True
    return worklist.run()


def git_argv_triggers_conflict(args):
    """Report whether git arguments select a conflict-side subcommand option."""
    if has_env_split_expansion(args):
        return True
    sub, sub_args, _, _ = parse_git_conflict_global(args, "")
    triggered, _, _ = parse_conflict_subcommand(sub, sub_args)
    return triggered


def is_env_split_option_token(token):
    """Report whether token is env -S or an unambiguous --split-string prefix."""
    if token.startswith("--"):
        canonical, _, _ = resolve_long_option(
            WRAPPER_SPECS["env"], token[2:].partition("=")[0]
        )
        return canonical == "split-string"
    if len(token) <= 1 or not token.startswith("-"):
        return False
    spec = WRAPPER_SPECS["env"]
    for ch in token[1:]:
        if ch == "S":
            return True
        if ch in spec["sr"]:
            return False
    return False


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
        if self.pos < len(self.command) or self.quote or not self.flush_statement():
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
    """Check one side take against the pre-command index and attributes."""
    statements = ConflictTokens(command).parse()
    if not statements:
        return False
    current_dir = resolve_initial_conflict_dir(cwd)
    exempted = False
    for statement in statements[:CONFLICT_LIMIT]:
        current_dir, matched, allowed = evaluate_conflict_statement(
            statement, current_dir, exempted
        )
        if not allowed:
            return False
        exempted |= matched
    return exempted


def resolve_initial_conflict_dir(cwd):
    """Resolve the hook input cwd physically or fall back to the process cwd."""
    try:
        resolved = os.path.realpath(cwd if cwd else os.getcwd(), strict=True)
    except OSError:
        return ""
    return resolved if os.path.isdir(resolved) else ""


def evaluate_conflict_statement(tokens, current_dir, exempted):
    """Judge one statement, returning (next_dir, matched_conflict, allowed)."""
    cmd, rest, stmt_dir, tainted = unwrap_conflict_prelude(tokens, current_dir)
    if tainted or conflict_git_declaration(cmd, rest):
        return current_dir, True, False
    if cmd == "cd" and tokens[0] == "cd":
        return resolve_conflict_cd(rest, stmt_dir), False, True
    if not is_conflict_git_program(cmd):
        if cmd not in (":", "true", "false", "echo", "pwd", "export"):
            return current_dir, False, False
        has_git = (
            len(rest) > CONFLICT_LIMIT
            or argv_list_matches_conflict([tokens])
            or any(
                is_conflict_git_program(tok) or is_env_split_option_token(tok)
                for tok in rest
            )
        )
        return current_dir, False, not has_git
    return evaluate_git_conflict_call(rest, current_dir, stmt_dir, exempted)


def conflict_git_declaration(cmd, args):
    """Refuse bare exports and assignments affecting later calls."""
    return cmd in ("export", "declare", "typeset", "readonly") and (
        len(args) > CONFLICT_LIMIT or any(arg.startswith("GIT_") for arg in args)
    )


def evaluate_git_conflict_call(args, current_dir, stmt_dir, exempted):
    """Reject tainted options even when the subcommand itself looks harmless."""
    sub, sub_args, git_dir, opt_tainted = parse_git_conflict_global(args, stmt_dir)
    if opt_tainted or not git_dir:
        return current_dir, False, False
    triggered, operands, valid = parse_conflict_subcommand(sub, sub_args)
    if not triggered:
        return current_dir, False, conflict_companion_allowed(sub, sub_args, exempted)
    if exempted or not valid:
        return current_dir, True, False
    return current_dir, True, all_operands_linguist_generated(git_dir, operands)


def conflict_companion_allowed(sub, args, exempted):
    """Allow known reads first and exclude nested shell commands throughout."""
    if sub == "config":
        return conflict_config_query(args)
    if sub in ("add", "merge"):
        return exempted
    return sub in ("status", "ls-files", "check-attr", "rev-parse")


CONFIG_QUERY_ACTIONS = (
    "--get",
    "--get-all",
    "--get-regexp",
    "--get-urlmatch",
    "--get-color",
    "--get-colorbool",
    "--list",
    "-l",
)
CONFIG_QUERY_FLAGS = (
    "--local",
    "--global",
    "--system",
    "--worktree",
    "--includes",
    "--no-includes",
    "--show-origin",
    "--show-scope",
    "--show-names",
    "--fixed-value",
    "--name-only",
    "--null",
    "-z",
    "--bool",
    "--bool-or-int",
    "--bool-or-str",
    "--expiry-date",
    "--int",
    "--path",
)
CONFIG_VALUE_OPTIONS = ("--file", "--blob", "--type", "--default")


def conflict_config_inline_value(arg):
    """Recognize attached values of supported config options."""
    if arg.startswith(("-f", "-t")):
        return len(arg) > 2
    return "=" in arg and arg.partition("=")[0] in CONFIG_VALUE_OPTIONS


def literal_conflict_config_key(arg):
    """Exclude options and globs that could expand into a write."""
    wildcard = any(ch in arg for ch in "*?[]")
    return not arg.startswith("-") and "." in arg and not wildcard


def conflict_config_query(args):
    """Recognize explicit queries and the legacy single-key read after options."""
    idx = 0
    while idx < len(args) and idx < CONFLICT_LIMIT:
        arg = args[idx]
        if arg in ("get", "list"):
            return idx == 0
        if arg in CONFIG_QUERY_ACTIONS:
            return True
        if arg in CONFIG_QUERY_FLAGS or conflict_config_inline_value(arg):
            idx += 1
        elif arg in CONFIG_VALUE_OPTIONS or arg in ("-f", "-t"):
            idx += 2
        else:
            return idx == len(args) - 1 and literal_conflict_config_key(arg)
    return False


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
            return "", [], directory, tainted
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
    return "", [], "", True


def conflict_assignment_name(token):
    """Return the variable name when token is a shell NAME=VALUE assignment."""
    name, sep, _ = token.partition("=")
    if not sep or not name:
        return ""
    return name if is_shell_ident(name) else ""


def consume_conflict_env(tokens, start, base_dir):
    """Resolve only the final chdir relative to this env invocation."""
    target = "."
    tainted = False
    idx = start
    while idx < len(tokens) and idx < CONFLICT_LIMIT:
        tok = tokens[idx]
        if tok == "--":
            idx += 1
            break
        name = conflict_assignment_name(tok)
        if name:
            tainted |= name.startswith("GIT_")
            idx += 1
            continue
        if not tok.startswith("-") or tok == "-":
            break
        idx, target, bad = step_conflict_env_option(tokens, idx, target)
        tainted |= bad
    return idx, join_conflict_dir(base_dir, target), tainted


def step_conflict_env_option(tokens, idx, target):
    """Record a pending chdir without resolving superseded operands."""
    tok = tokens[idx]
    short_unset = tok.startswith("-u") and len(tok) > 2
    if tok in CONFLICT_ENV_BOOL or tok.startswith("--unset=") or short_unset:
        return idx + 1, target, False
    if tok.startswith("--chdir="):
        return idx + 1, tok[8:], False
    if tok.startswith("-C") and len(tok) > 2:
        return idx + 1, tok[2:], False
    if idx + 1 < len(tokens) and tok in ("-C", "--chdir", "-u", "--unset"):
        if tok in ("-C", "--chdir"):
            target = tokens[idx + 1]
        return idx + 2, target, False
    return idx + 1, target, True


def resolve_conflict_cd(args, base_dir):
    """Resolve a static cd destination when lexical and physical paths agree."""
    items = args[1:] if args and args[0] == "--" else args
    if len(items) != 1 or items[0] in ("", "-"):
        return ""
    physical = join_conflict_dir(base_dir, items[0])
    if not physical:
        return ""
    raw = items[0] if os.path.isabs(items[0]) else os.path.join(base_dir, items[0])
    lexical = os.path.normpath(raw)
    if os.path.normcase(physical) != os.path.normcase(lexical):
        return ""
    return physical


def join_conflict_dir(base_dir, target):
    """Resolve target physically from base_dir, refusing unresolved hops."""
    if not base_dir or not target or target.startswith("~"):
        return ""
    if any(ch in "$\x60*?[]{}\x00\r\n" for ch in target):
        return ""
    candidate = target if os.path.isabs(target) else os.path.join(base_dir, target)
    try:
        resolved = os.path.realpath(candidate, strict=True)
    except OSError:
        return ""
    return resolved if os.path.isdir(resolved) else ""


def parse_git_conflict_global(tokens, base_dir):
    """Consume git global options, chaining physical -C hops and failing closed on budget."""
    directory = base_dir
    tainted = False
    idx = 0
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(tokens):
            return "", [], directory, tainted
        tok = tokens[idx]
        nxt = idx + 1
        after = idx + 2
        if not tok.startswith("-") or tok == "-":
            return tok, tokens[nxt:], directory, tainted
        if tok == "--":
            sub = tokens[nxt] if nxt < len(tokens) else ""
            return sub, tokens[after:], directory, True
        idx, directory, bad = step_git_conflict_global(tokens, idx, directory)
        tainted |= bad
    return CONFLICT_EXHAUSTED_SUB, [], "", True


def step_git_conflict_global(tokens, idx, directory):
    """Process one git global option token against GIT_GLOBAL_SPEC."""
    tok = tokens[idx]
    if tok.startswith("--"):
        return step_git_global_long(tokens, idx, directory)
    return step_git_global_short(tokens, idx, directory)


def step_git_global_long(tokens, idx, directory):
    """Resolve a long git global option, consuming separate values including --."""
    name, sep, _ = tokens[idx][2:].partition("=")
    canonical, kind, _ = resolve_long_option(GIT_GLOBAL_SPEC, name)
    if not sep and canonical in CONFLICT_GIT_ALLOWED_LONG:
        return idx + 1, directory, False
    step = 2 if kind == "req" and not sep else 1
    return min(idx + step, len(tokens)), directory, True


def step_git_global_short(tokens, idx, directory):
    """Scan a single-dash git global option bundle (-p, -P, -C, -c)."""
    tok = tokens[idx]
    tainted = False
    for pos in range(1, len(tok)):
        ch = tok[pos]
        if ch == "C":
            nxt_idx, val, bad = consume_git_bundle_val(tokens, idx, pos + 1)
            next_dir = (
                "" if bad else (join_conflict_dir(directory, val) if val else directory)
            )
            return nxt_idx, next_dir, tainted or bad
        if ch == "c":
            nxt_idx, val, bad = consume_git_bundle_val(tokens, idx, pos + 1)
            return nxt_idx, directory, tainted or bad or is_tainted_git_config(val)
        if ch not in ("p", "P"):
            tainted = True
    return idx + 1, directory, tainted


def consume_git_bundle_val(tokens, idx, pos):
    """Extract an attached or next-word value for git -C or -c."""
    tok = tokens[idx]
    if pos < len(tok):
        return idx + 1, tok[pos:], False
    if idx + 1 >= len(tokens):
        return idx + 1, "", True
    return idx + 2, tokens[idx + 1], False


def is_tainted_git_config(pair):
    """Refuse git -c overrides that redirect attributes, roots, aliases or strategy."""
    key, sep, _ = pair.partition("=")
    if not sep or not key:
        return True
    return is_conflict_git_cfg_key(key)


def parse_conflict_subcommand(sub, args, metas=()):
    """Classify a git subcommand and extract path operands on conflict flags."""
    if sub == CONFLICT_EXHAUSTED_SUB:
        return True, [], False
    if sub in STRATEGY_SUBCOMMANDS:
        return parse_conflict_strategy(sub, args, metas), [], False
    if sub in ("checkout", "restore"):
        return parse_conflict_checkout_restore(sub, args, metas)
    if sub == "checkout-index":
        return parse_conflict_checkout_index(args, metas)
    return False, [], True


def parse_conflict_strategy(sub, args, metas=()):
    """Parse merge/pull/rebase/cherry-pick/revert with brace and dynamic checks."""
    spec = GIT_SUBCOMMAND_SPECS[sub]
    idx = 0
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(args):
            return False
        tok = args[idx]
        if tok == "--":
            return False
        if word_meta_at(metas, idx) & META_BRACE:
            return True
        if not tok.startswith("-") or tok == "-":
            idx += 1
            continue
        if tok.startswith("--"):
            hit, idx = step_strategy_long(spec, args, metas, idx)
        else:
            hit, idx = step_strategy_short(spec, args, metas, idx)
        if hit:
            return True
    return idx < len(args)


def step_strategy_long(spec, args, metas, idx):
    """Resolve one long option on a strategy subcommand, refusing ours or dynamic."""
    name, sep, val = args[idx][2:].partition("=")
    canonical, kind, _ = resolve_long_option(spec, name)
    if canonical == "strategy":
        return check_strategy_value(args, metas, idx, val if sep else None)
    step = 2 if kind == "req" and not sep else 1
    return False, idx + step


def step_strategy_short(spec, args, metas, idx):
    """Scan a single-dash bundle letter by letter on a strategy subcommand."""
    tok = args[idx]
    strategy_req = "s" in spec["sr"]
    for pos in range(1, len(tok)):
        ch = tok[pos]
        if ch == "s":
            if not strategy_req:
                if is_signoff_ours_tail(tok, pos, args, idx):
                    return True, idx + 1
                continue
            tail_pos = pos + 1
            return check_strategy_value(args, metas, idx, tok[tail_pos:] or None)
        if ch in spec["sr"]:
            return False, idx + (2 if pos + 1 == len(tok) else 1)
        if ch in spec["so"] and pos + 1 < len(tok):
            return False, idx + 1
    return False, idx + 1


def check_strategy_value(args, metas, idx, value):
    """Check the inline or next strategy word, keeping an empty --strategy= inline."""
    if value is None:
        idx += 1
        if idx >= len(args):
            return False, idx
        value = args[idx]
    dynamic = bool(word_meta_at(metas, idx) & META_DYNAMIC)
    return value == "ours" or dynamic, idx + 1


def is_signoff_ours_tail(tok, pos, args, idx):
    """Report whether a cherry-pick or revert -s letter stands right before ours."""
    tail_pos = pos + 1
    if tail_pos < len(tok):
        return tok[tail_pos:] == "ours"
    return idx + 1 < len(args) and args[idx + 1] == "ours"


def scan_conflict_path_subcommand(args, metas, step_opt):
    """Scan options and path operands of path-scoped Git conflict subcommands."""
    after_sep, triggered, valid = False, False, True
    operands = []
    idx = 0
    for _ in range(CONFLICT_LIMIT):
        if idx >= len(args):
            return triggered, operands, valid
        tok = args[idx]
        if not after_sep and tok == "--":
            after_sep = True
            idx += 1
        elif not after_sep and (word_meta_at(metas, idx) & META_BRACE):
            return True, [], False
        elif not after_sep and tok.startswith("-") and tok != "-":
            trig, ok, idx = step_opt(args, metas, idx)
            triggered = triggered or trig
            valid = valid and ok
        else:
            operands.append(tok)
            idx += 1
    if idx < len(args):
        return True, [], False
    return triggered, operands, valid


def parse_conflict_checkout_restore(sub, args, metas=()):
    """Parse git checkout or restore for --ours/--theirs and path operands."""
    spec = GIT_SUBCOMMAND_SPECS[sub]
    return scan_conflict_path_subcommand(
        args, metas, lambda argv, _, i: step_checkout_restore_opt(sub, spec, argv, i)
    )


def step_checkout_restore_opt(sub, spec, args, idx):
    """Classify one checkout/restore option, consuming values including --."""
    tok = args[idx]
    if tok.startswith("--"):
        return step_checkout_restore_long(sub, spec, tok, idx)
    return step_checkout_restore_short(sub, spec, tok, idx)


def step_checkout_restore_long(sub, spec, tok, idx):
    """Resolve a long option on git checkout or git restore."""
    name, sep, _ = tok[2:].partition("=")
    canonical, kind, _ = resolve_long_option(spec, name)
    if canonical in ("ours", "theirs"):
        return True, not sep, idx + 1
    extra = (
        CONFLICT_CHECKOUT_SAFE_LONG if sub == "checkout" else CONFLICT_RESTORE_SAFE_LONG
    )
    if not sep and (canonical in CONFLICT_SHARED_SAFE_LONG or canonical in extra):
        return False, True, idx + 1
    step = 2 if kind == "req" and not sep else 1
    return False, False, idx + step


def step_checkout_restore_short(sub, spec, tok, idx):
    """Scan a single-dash short option bundle on git checkout or git restore."""
    safe_short = "fq23" if sub == "checkout" else "qW23"
    triggered, valid = False, True
    for pos in range(1, len(tok)):
        ch = tok[pos]
        if ch in ("2", "3"):
            triggered = True
        elif ch in spec["sr"]:
            return triggered, False, idx + (2 if pos + 1 == len(tok) else 1)
        elif ch in spec["so"]:
            return triggered, False, idx + 1
        elif ch not in safe_short:
            valid = False
    return triggered, valid, idx + 1


def parse_conflict_checkout_index(args, metas=()):
    """Parse git checkout-index for --stage=2/3 and path operands."""
    return scan_conflict_path_subcommand(args, metas, classify_checkout_index_flag)


def classify_checkout_index_flag(args, metas, idx):
    """Inspect one git checkout-index option token against GIT_SUBCOMMAND_SPECS."""
    tok = args[idx]
    if not tok.startswith("--"):
        ok = len(tok) > 1 and all(ch in "uqfn" for ch in tok[1:])
        return False, ok, idx + 1
    spec = GIT_SUBCOMMAND_SPECS["checkout-index"]
    name, sep, val = tok[2:].partition("=")
    canonical, kind, _ = resolve_long_option(spec, name)
    if canonical == "stage":
        return step_checkout_index_stage(args, metas, idx, sep=sep, val=val)
    if not sep and canonical in CONFLICT_INDEX_SAFE_LONG:
        return False, True, idx + 1
    step = 2 if kind == "req" and not sep else 1
    return False, False, idx + step


def step_checkout_index_stage(args, metas, idx, *, sep, val):
    """Resolve --stage=<n> or --stage <n> on git checkout-index."""
    if sep:
        if word_meta_at(metas, idx) & META_DYNAMIC:
            return True, False, idx + 1
        trig, ok = classify_stage_value(val)
        return trig, ok, idx + 1
    if idx + 1 >= len(args):
        return True, False, idx + 1
    if word_meta_at(metas, idx + 1) & META_DYNAMIC:
        return True, False, idx + 2
    trig, ok = classify_stage_value(args[idx + 1])
    return trig, ok, idx + 2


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
    """Verify every operand matches its exact index entry and linguist-generated attribute."""
    if not operands or len(operands) > CONFLICT_LIMIT or not os.path.isdir(directory):
        return False
    if not all(valid_conflict_operand(directory, op) for op in operands):
        return False
    if not operands_match_git_index(directory, operands):
        return False
    stdout = run_conflict_check_attr(directory, operands)
    return bool(stdout) and check_linguist_attr_records(stdout, operands)


def check_linguist_attr_records(stdout, operands):
    """Verify NUL-delimited git check-attr records mark every operand linguist-generated."""
    fields = stdout.decode("utf-8", errors="replace").split("\x00")
    if len(fields) != 3 * len(operands) + 1 or fields[-1] != "":
        return False
    for index, operand in enumerate(operands):
        base = 3 * index
        if (
            fields[base] != operand
            or fields[base + 1] != "linguist-generated"
            or fields[base + 2] not in ("set", "true")
        ):
            return False
    return True


def operands_match_git_index(directory, operands):
    """Verify git ls-files resolves operands solely to the operands themselves."""
    stdout = run_conflict_git_probe(
        directory,
        [
            "ls-files",
            "-z",
            "--cached",
            "--deduplicate",
            "--error-unmatch",
            "--",
            *operands,
        ],
    )
    if not stdout or not stdout.endswith(b"\x00"):
        return False
    entries = stdout[:-1].decode("utf-8", errors="replace").split("\x00")
    if len(entries) > CONFLICT_LIMIT:
        return False
    return set(entries) == set(operands)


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


def run_conflict_git_probe(directory, git_args):
    """Run an isolated read-only git probe in conflict_probe_environment."""
    environment = conflict_probe_environment()
    try:
        result = subprocess.run(
            [
                "git",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=" + os.devnull,
                *git_args,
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


def run_conflict_check_attr(directory, operands):
    """Match util.GitProbeArgs for this read, in conflict_probe_environment."""
    return run_conflict_git_probe(
        directory, ["check-attr", "-z", "linguist-generated", "--", *operands]
    )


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
		} else if rule.Source == agenthook.PrivilegeCommandSource() {
			pattern = pyToken{"PRIVILEGE_PATTERN", pyName}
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
		"{{PRIVILEGE_PATTERN}}", pythonAssignment("PRIVILEGE_PATTERN", pyToken{agenthook.PrivilegeCommandSource(), pyRaw}),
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
	"c6306fa9f56c155afa7f3c148ae6c1da0cc1ba3177daa31b7351899f32dabcbe": "track conditional directories and systemd-run startup variables",
	"989dbcd63159887f4a714cee22344f883c67e6cd4dbec8f7f5f092aecee31203": "refuse shell startup names and restrict scripts in unknown directories",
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

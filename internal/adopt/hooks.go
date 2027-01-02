package adopt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/cordanaLLM/praetor/internal/agenthook"
	"github.com/cordanaLLM/praetor/internal/contextopt"
	"github.com/cordanaLLM/praetor/internal/gating"
	"github.com/cordanaLLM/praetor/internal/gomanifest"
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
	// govulnGateArgs is the Go vulnerability gate the generated pre-push security job runs:
	// govulncheck at symbol level over every tracked module, judged against the repository's
	// OpenVEX document (internal/govuln), the check the gate run's security stage makes. The job
	// ran `govulncheck ./...` before, which failed on a called symbol only (#778). The command
	// itself decides where the scanner is needed: without a tracked go.mod, or in a module without
	// Go packages, it says the scan does not apply; elsewhere it refuses a missing govulncheck (#2251).
	govulnGateArgs = "security govuln"
	// toolGoModFile is the repository-relative path to the Go tool module that pins CLI tools.
	toolGoModFile = gomanifest.ToolModuleFile
	// govulnToolScanner is the scanner command that runs govulncheck through the repository's
	// tool module.
	govulnToolScanner = "go tool -modfile=" + toolGoModFile + " govulncheck"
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
		args := govulnGateArgs
		if shape.toolGovuln {
			args += " -- " + govulnToolScanner
		}
		jobs += "    security:\n" + lefthookRun(lefthookGovernedCommand(args))
	}
	secretsCmd := requiredToolGuard("gitleaks", gitleaksInstallHint, lefthookGovernedCommand("security secrets"))
	docstringsCmd := lefthookGovernedCommand("docstrings check --pre-push")
	return jobs + "    secrets:\n" + lefthookRun(secretsCmd) + "    docstrings:\n      use_stdin: true\n" + lefthookRun(docstringsCmd)
}

// reuseLintCommand renders the run line of the reuse-lint job: reuse lint at the release line
// praetor pins for REUSE (supplychain.ReuseActionVersion), the one the image of the emitted
// workflow holds (reuseWorkflow). It runs only where the root still carries REUSE.toml or
// LICENSES/ (rootGuardCommand), is skipped with the reason where reuse is not installed, as every
// third-party tool is (optionalToolGuard), and fails on another reuse major, naming the major and the hosted gate. The
// line holds no quote (lefthookPythonCommand) and no ": ": the version reads as its digits and
// dots alone, so the comparison needs neither.
func reuseLintCommand() string {
	major := supplychain.ReuseMajor()
	pinned := "if [ x$(reuse --version | head -n 1 | tr -dc 0-9. | cut -d . -f 1) = x" + major +
		" ]; then reuse lint; else echo reuse " + major + ".x is required, the release line of the gate in " +
		reuseWorkflowFile + " >&2; exit 1; fi"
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
		"# reuse lint at release " + supplychain.ReuseMajor() + ".x, like the gate in " + reuseWorkflowFile + ".\n" +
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
// work (Order: engine-dropped-hunk-gate-20261027). The commit-msg job runs a script
// (commitMessageScript), which gets git's arguments as its own, not a run line with {1}: lefthook
// 2.2.4 to 2.3.2 puts that in without quotes, also where the line has some. A commit with a too
// wide body or without a sign-off is so refused when it is made, not first when its pull request
// lands (Order: engine-adoption-commit-msg-render-20261229).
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
		"commit-msg:\n" +
		"  jobs:\n" +
		"    - name: message-policy\n" +
		"      script: " + commitMessageScriptName + "\n" +
		"      runner: sh\n" +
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
"""Agent PreToolUse evasion interceptor (HISS), written by praetorctl adopt."""

# Wire this script as a PreToolUse hook of the agent harness's shell tool. The harness passes
# the pending tool call as one JSON object on stdin with the shell command at
# tool_input.command; a command may instead be passed as arguments. Exit code 2 blocks the
# call and returns the reason to the agent. Input of any other shape is refused, not allowed.
#
# The rules and their refusals are the engine's built-in command policy (internal/agenthook),
# rendered at adoption; operator rules belong in hooks.command_policy.deny of .standards.yaml.
#
# A git hook cannot observe --no-verify because git skips hooks entirely, so this script
# is deliberately not part of lefthook.yml.

import json
import os
import re
import sys
from contextlib import suppress
from importlib.util import module_from_spec, spec_from_file_location

MAX_INPUT_BYTES = {{MAX_INPUT_BYTES}}
MAX_SCAN_CHARS = {{MAX_SCAN_CHARS}}
MAX_SCAN_LINE_CHARS = {{MAX_SCAN_LINE_CHARS}}
MAX_REASON_BYTES = {{MAX_REASON_BYTES}}
BLOCK_EXIT = 2

{{REFUSALS}}
{{SHELL_WORDS}}
# The rules judged without the words of read-only commands chained after a commit have names
# of their own: wrapped inside a list, one would read as two items with the comma forgotten.
{{READ_ONLY_EXEMPT_PATTERNS}}RULES = [
{{RULES}}]

{{RULE_PREFILTERS}}

READ_ONLY_EXEMPT = [
{{READ_ONLY_EXEMPT}}]
{{READ_ONLY_WORDS}}{{READ_ONLY_VETO}}
LEFTHOOK_DISABLED = [
{{LEFTHOOK_DISABLED}}]
LEFTHOOK_NARROWING = {{LEFTHOOK_NARROWING}}


class Blocked(Exception):
    pass


def read_payload_command(stream):
    """Read one bounded tool-call payload and require a shell command."""
    raw = stream.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("hook input exceeds " + str(MAX_INPUT_BYTES) + " bytes")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise TypeError("hook input must be one JSON object")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        raise TypeError("tool_input must be an object")
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        raise ValueError("tool_input.command must be nonempty text")
    return command


def pending_command():
    """Select the pending command from arguments or standard input."""
    if len(sys.argv) > 1:
        return " ".join(sys.argv[1:])
    if sys.stdin.isatty():
        raise Blocked(NO_INPUT_REFUSAL)
    try:
        return read_payload_command(sys.stdin.buffer)
    except (TypeError, ValueError, OSError, RecursionError) as error:
        raise Blocked(INVALID_INPUT_REFUSAL + str(error)) from error


def check_environment(environ):
    """Reject environment settings that bypass the configured checks."""
    if refusal := dict(LEFTHOOK_DISABLED).get(environ.get("LEFTHOOK")):
        raise Blocked(refusal)
    if any(environ.get(name) for name in LEFTHOOK_NARROWING):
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


def check_command(command):
    """Reject oversized commands and commands matching the evasion policy."""
    raw_command, command = command, join_line_continuations(command)
    # re backtracks, so a longer command or line could stall this script past the harness's
    # hook timeout. Such a command is refused, never truncated.
    longest = max(map(len, command.split("\n")))
    if len(command) > MAX_SCAN_CHARS or longest > MAX_SCAN_LINE_CHARS:
        raise Blocked(SCAN_BOUND_REFUSAL)
    try:
        segments = command_segments(raw_command, READ_ONLY_EXEMPT_1)
    except ValueError as error:
        raise Blocked(INVALID_INPUT_REFUSAL + str(error)) from error
    judged = without_read_only_words(command)
    for pattern, refusal in RULES:
        text = judged if pattern in READ_ONLY_EXEMPT else command
        if search_command(pattern, text, segments, READ_ONLY_EXEMPT_1):
            reason = (refusal + pattern).encode()[:MAX_REASON_BYTES]
            raise Blocked(reason.decode(errors="ignore"))


def main():
    """Validate the pending tool call and exit with the harness refusal status."""
    try:
        if not WORDS_LOADED:
            raise Blocked(WORDS_REFUSAL)
        check_environment(os.environ)
        check_command(pending_command())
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


# Follows the refusals that a text which only names the skip flag can cause.
WAY_OUT = "; message naming such flag goes through file: git commit -F FILE, gh --body-file FILE"


def command_segments(command, short_pattern):
    """The spans of a command, then, apart from them, the ones of each text that $_ runs again."""
    if PLAIN_COMMIT.fullmatch(command):
        return []
    queue, seen, budget = [(command, SHELL, 0)], set(), MAX_SCAN_CHARS
    parts = read_segments(queue, short_pattern, len(command) + 1)
    for index in range(MAX_SCAN_CHARS):
        if index >= len(queue):
            break
        for text in recalled(*queue[index][:2], short_pattern) - seen:
            budget -= len(text)
            if budget < 0:
                raise ValueError(UNKNOWN_ARGUMENTS)
            again = [(text, BODY, 0)]
            try:
                found = read_segments(again, short_pattern, len(text) + 1)
            except ValueError:  # such as an unknown argument list: judged as it stands
                again, found = [], [(text, True)]
            parts += found + [(unquoted(part), veto) for part, veto in found]
            queue += again
            seen.add(text)
    return parts


def recalled(command, kind, short_pattern):
    """The texts of one command text that its $_ can run; one that is no shell text has none."""
    if kind == EXPANSIONS or not recalls_command(command):
        return set()
    spans = CommandSpans(command, short_pattern)
    try:
        spans.walk(spans.step, True)
    except ValueError:
        return set()
    commands = CommandList(command, "".join(spans.skeleton))
    bodies = [(at, command[start:end]) for at, start, end, _ in spans.bodies]
    return recalled_texts(commands, bodies)


def read_segments(queue, short_pattern, bound):
    """Scan executable message bodies iteratively, with no recursive parser calls."""
    parts, seen = [], set()
    for index in range(bound):
        if index >= len(queue):
            break
        text, kind, depth = queue[index]
        spans, found = scan_shell_input((text, kind), short_pattern)
        parts.extend(spans)
        nested = unread(seen, found, depth, CommandSpans.nesting_limit)
        queue.extend(nested)
        if len(queue) > bound:
            raise ValueError(f"{INVALID}executable span bound exceeded: {bound}")
    return parts


def scan_body(text, short_pattern, foreign):
    """Read a document that a program can run; a text that is no shell is judged as it stands."""
    try:
        return scan_command_spans(text, short_pattern, foreign)
    except ValueError as error:
        if str(error) == UNKNOWN_ARGUMENTS:
            raise ValueError(UNKNOWN_ARGUMENTS + WAY_OUT) from None
        return [(text, True)], []


def scan_shell_input(source, short_pattern):
    """Choose command parsing or executable extraction from document data."""
    command, kind = source
    if kind == SHELL:
        return scan_command_spans(command, short_pattern)
    if kind >= BODY:
        return scan_body(command, short_pattern, kind == PROGRAM)
    spans = CommandSpans(command, short_pattern)
    spans.walk(spans.document_step, False)
    spans.nested.extend((execution, SHELL) for execution in spans.word_executions)
    return spans.raw_text(), spans.nested


def scan_command_spans(command, short_pattern, foreign=False):
    """Mask data operands and collect executable substitutions; foreign marks no shell text."""
    if not commit_command(command, short_pattern):
        return [(command, bool(re.search(READ_ONLY_VETO, command)))], []
    spans = CommandSpans(command, short_pattern)
    spans.foreign = foreign
    spans.walk(spans.step, True)
    if spans.whole:
        spans.parts = [("".join(spans.judged), True)]
    spans.nested.extend(spans.document_commands())
    spans.raw |= REDEFINES_GIT.search("".join(spans.skeleton)) is not None
    return spans.parts + spans.raw_text(), spans.nested


class SimpleCommand:
    """One simple command: its words from the program on, its pipeline and the command around."""

    def __init__(self, parent, pipe, nested):
        """Start an empty command inside parent, as a part of pipeline pipe."""
        self.parent, self.pipe = parent, pipe
        # keyword says that a reserved word can still follow: no assignment or redirection yet.
        # into holds each redirection sign with the word behind it.
        self.words, self.into, self.nested, self.keyword = [], [], nested, True
        # The substitution the command stands in, and whether it is git or gh that takes messages.
        self.place = self.sends = None


# The skeleton is the command with quoted text, comments and here-documents blanked and joined
# lines marked, so every sign left in it is a sign of the shell.
class CommandList:
    """Split the skeleton of a command into simple commands, pipelines and substitutions."""

    def __init__(self, command, skeleton):
        """Read every command and note which pipelines read data alone."""
        self.command, self.all = command, [SimpleCommand(None, 0, False)]
        # texts holds every word, with the assignments in front of the programs.
        self.documents, self.frames, self.texts = {}, [], []
        self.current, self.word, self.redirect = 0, None, ""
        self.depth, self.joins, self.skip = 0, False, 0
        self.everywhere = self.redefines = False
        self.recalls = LAST_ARGUMENT.search(command) is not None
        for token in SHELL_TOKEN.finditer(ARITHMETIC.sub(arithmetic_word, skeleton)):
            if token.start() >= self.skip:
                self.take(token.lastgroup, token)
        self.end_word()
        self.summarize()

    def take(self, kind, token):
        """Read one token of the skeleton; the mark of a joined line is no token at all."""
        if kind == "word":
            if token[0] == "[[" and self.test_starts(token):
                return
            if token[0] == ":" and self.word is None and not self.redirect:
                self.keep(":")  # the mark of an arithmetic command stands for no text
                return
            start, _, places = self.word or (token.start(), 0, [])
            self.word = [start, token.end(), places]
        elif kind == "blank":
            self.end_word()
        elif kind == "tick" and self.frames and self.frames[-1][3] == "tick":
            self.close(kind, token.end())
        elif kind in ("sub", "tick", "group"):
            self.open(kind, token)
        elif kind == "close":
            self.close(kind, token.end())
        elif kind == "redirect":
            self.redirection(token)
        elif kind != "join":
            self.separate(kind, token[0])

    def test_starts(self, token):
        """Skip a [[ ]] test: the signs in it are no list operators, at command position."""
        simple = self.all[self.current]
        if self.word or simple.words or not simple.keyword:
            return False
        test = CONDITION.match(token.string, token.start())
        if test is None:
            return False
        self.skip = test.end()
        self.keep(":")
        return True

    def begin(self, parent, pipe=None, place=None):
        """Start the next command, in a pipeline of its own unless pipe names one."""
        pipe = len(self.all) if pipe is None else pipe
        self.all.append(SimpleCommand(parent, pipe, self.depth > 0))
        self.all[-1].place = place
        self.current = len(self.all) - 1

    def open(self, kind, token):
        """Enter a group or substitution; a substitution is a part of the word it stands in."""
        outer = self.all[self.current]
        if kind == "group":
            self.end_word()
            # Parentheses behind a word define a function, unless the word assigns an array.
            self.everywhere |= bool(outer.words) and not outer.words[-1].endswith("=")
            self.depth += 1
            place = outer.place
        else:
            # A substitution is a place: where it starts, where it ends and whether it is allowed.
            place = [token.start(), token.end(), False]
            self.word = self.word or [token.start(), token.end(), []]
            self.word[2].append(place)
        outer.nested |= kind == "group" or token[0] == ">("
        self.frames.append((self.current, self.word, self.redirect, kind))
        self.word, self.redirect = None, ""
        self.begin(self.current, place=place)

    def close(self, kind, end):
        """Return to the command around; a sign that closes nothing ends a case pattern."""
        self.end_word()
        simple = self.all[self.current]
        if not self.frames or (kind == "close") == (self.frames[-1][3] == "tick"):
            self.begin(simple.parent, place=simple.place)
            return
        self.current, self.word, self.redirect, form = self.frames.pop()
        if form != "group":
            self.word[1] = self.word[2][-1][1] = end
            return
        self.depth -= 1
        simple = self.all[self.current]
        if simple.words:
            # Behind name () the body is a command of its own.
            self.begin(simple.parent, place=simple.place)

    def redirection(self, token):
        """Note a redirection sign; the number in front of it names a descriptor, no word."""
        if self.word and self.text().isdigit():
            self.word = None
        self.end_word()
        self.all[self.current].keyword = False
        if token[0] in ("<<", "<<-"):
            self.documents[token.start()] = self.current
        self.redirect = token[0]

    def end_word(self):
        """Keep a finished word; the target of a redirection is no word of the command."""
        if self.word is None:
            return
        self.joins = False  # a list operator has its right side now
        if not self.redirect:
            for place in self.word[2]:
                place[2] = self.takes_message(place)
            self.keep(self.text())
        else:
            self.all[self.current].into.append((self.redirect, self.text()))
        self.word, self.redirect = None, ""

    def text(self):
        """The text of the word that is being read, joined lines put together."""
        start, end, _ = self.word
        return self.command[start:end].replace("\\\n", "")

    def takes_message(self, place):
        """Tell whether a message option of git or gh takes this place as its whole operand."""
        (start, end, _), (first, last, _) = self.word, place
        if self.recalls or self.command.startswith(">", first):
            return False
        if self.command.startswith("<", first):
            whole, before, option = last == end, self.command[start:first], FILE_OPTION
        else:
            whole = first > start and last == end - 1
            whole = whole and self.command[first - 1] == self.command[last] == '"'
            quote = first - 1
            before, option = self.command[start:quote], MESSAGE_OPTION
        simple = self.all[self.current]
        before = before or "".join(simple.words[-1:])
        if not whole or option.fullmatch(before) is None:
            return False
        if simple.sends is None:  # once per command: unwrapping reads all its words
            words = unwrapped(simple.words)
            name = program(words).lstrip("\\")
            simple.sends = name in ("git", "gh") and reads_data(words)
        return simple.sends

    def keep(self, text):
        """Add a word from the program on; reserved words in front of it open or close."""
        simple = self.all[self.current]
        self.texts.append(text)
        if not simple.words:
            if text in OPENERS or text in CLOSERS:
                self.depth += 1 if text in OPENERS else -1
                simple.nested = True
            if prefix_word(text):
                simple.keyword &= text in PREFIX_WORDS
                simple.into.append(("<", text))  # an assignment can name a script
                return
        simple.words.append(text)

    def separate(self, kind, sign):
        """Start the next command; a line end behind |, && or || goes on with the list."""
        self.end_word()
        self.redirect = ""
        simple = self.all[self.current]
        if sign == "\n" and self.joins and not simple.words:
            return
        self.joins = kind == "pipe" or sign in ("&&", "||")
        self.begin(simple.parent, simple.pipe if kind == "pipe" else None, simple.place)

    def summarize(self):
        """Note for each pipeline whether all of it reads data, and whether a construct is in it."""
        self.reading, self.nesting, self.interpreting = {}, set(), set()
        editors = set(running_editors(editor_values(self.texts, self.all)))
        editors -= PLAIN_EDITORS | DATA_PROGRAMS | {""}
        for simple in self.all:
            self.note_command(simple)
        # An editor that can run its input reads what git is given. Its pipelines are marked behind
        # the walk along them, so that an interpreter further on still counts.
        edited = {s.pipe for s in self.all if editors and starts_editor(s.words)}
        self.reading.update(dict.fromkeys(edited, False))
        foreign = any(map(INTERPRETER.fullmatch, editors))
        self.interpreting |= edited if foreign else set()
        # A substitution of a command reads what the command reads, as in cat <<E | echo "$(sh)".
        for simple in reversed(self.all):
            if simple.parent is not None and not self.reading[simple.pipe]:
                self.reading[self.all[simple.parent].pipe] = False
            if simple.parent is not None and simple.pipe in self.interpreting:
                self.interpreting.add(self.all[simple.parent].pipe)
        self.harmless = all(self.reading.values())
        self.note_runs()

    def note_command(self, simple):
        """Note what one command does to its pipeline and to what other commands mean."""
        # The text gets as far as the first command of the pipeline that does not pass it on.
        if self.reading.setdefault(simple.pipe, True) and interprets(simple.words):
            self.interpreting.add(simple.pipe)
        self.reading[simple.pipe] &= reads_data(simple.words)
        if simple.nested:
            self.nesting.add(simple.pipe)
        name = bare(program(unwrapped(simple.words)))
        self.everywhere |= name in REDIRECTORS
        if name in ("eval", "alias"):
            # Their words are commands: read them with the quotes off.
            text = " ".join(simple.words).replace('"', "").replace("'", "")
            self.redefines |= REDEFINES_GIT.search(text) is not None
            self.everywhere |= name == "eval" and DEFINES.search(text) is not None

    def note_runs(self):
        """A pipeline that writes a file which a command can run reads no data."""
        # Both once for each command, so that the work grows with the length of the text.
        self.made = [written(simple) for simple in self.all]
        self.read = [mentions(simple) for simple in self.all]
        ran = {}
        for index, simple in enumerate(self.all):
            first = command_word(simple.words)[0]
            first_name = named(first)
            files = {first_name} if "/" in first else set()
            inside = simple.nested and not self.harmless
            runs = self.travels(simple) or inside or not self.reading[simple.pipe]
            # less shows the files it names, unless a setting names a program for it.
            shows = bare(program(simple.words)) == "less" and "LESS" not in self.command
            if runs and not shows:
                files.update(self.read[index])
            foreign = any(INTERPRETER.fullmatch(bare(word)) for word in simple.words)
            for name in files:
                # A file that is the program itself can name any interpreter in its first line.
                ran[name] = ran.get(name) or foreign or name == first_name
        self.note_scripts(ran)
        self.follow_copies(ran)
        for index, simple in enumerate(self.all):
            found = [ran[name] for name in self.made[index] & ran.keys()]
            self.reading[simple.pipe] &= not found
            if any(found):
                self.interpreting.add(simple.pipe)
        self.harmless = all(self.reading.values())

    def note_scripts(self, ran):
        """Note the written files that the text of eval, or of a shell behind -c, names."""
        runnable = {name for names in self.made for name in names}
        for simple in self.all if runnable else ():
            for word in script_words(simple.words):
                for name in SCRIPT_NAME.findall(word):
                    ran.update(
                        (file, True) for file in {named(name), bare(name)} & runnable
                    )

    def follow_copies(self, ran):
        """Note what a copy of a file that runs was made from, over any number of copies."""
        makers, seen, names = {}, {}, list(ran)
        for index, files in enumerate(self.made):
            for file in files:
                makers.setdefault(file, []).append(index)
        # A command is read once for a file that runs, once more where an interpreter runs it.
        while names:
            name = names.pop()
            foreign = ran[name]
            for index in makers.get(name, ()):
                if index in seen and (seen[index] or not foreign):
                    continue
                seen[index] = foreign
                added = [
                    of for of in self.read[index] if of not in ran or foreign > ran[of]
                ]
                ran.update(dict.fromkeys(added, foreign))
                names += added

    def travels(self, simple):
        """Tell whether the text of the substitution around a command can become a command."""
        if not simple.place or simple.place[2]:
            return False
        # A count holds no command.
        if bare(program(simple.words)) == "wc":
            return False
        around = None if simple.parent is None else self.all[simple.parent]
        shown = around and bare(program(around.words)) in ("echo", "test", "[")
        # $_ would hand the last word of the command around to the next one.
        return not shown or bool(
            around.place
            or around.nested
            or self.made[simple.parent]
            or not self.reading[around.pipe]
            or self.recalls
        )

    def appends(self, commits):
        """Tell whether xargs or parallel in any command hands a commit unknown arguments."""
        return any(hands_on(simple.words, commits) for simple in self.all)

    def is_data(self, opener):
        """Tell whether only programs that read data receive the document opened there."""
        index, wide = self.documents.get(opener), False
        if index is None or not self.all[index].words:
            return False
        while index is not None:
            simple = self.all[index]
            wide = wide or self.everywhere or simple.pipe in self.nesting
            # The text of such a substitution travels on.
            travels = simple.place and not simple.place[2]
            if travels or not (wide or self.reading[simple.pipe]):
                return False
            index = simple.parent
        return self.harmless or not wide

    def is_foreign(self, opener):
        """Tell whether an interpreter can receive the document opened there."""
        index = self.documents.get(opener)
        wide = self.everywhere or index is None
        while index is not None:
            simple = self.all[index]
            wide |= simple.pipe in self.nesting | self.interpreting
            wide |= bool(simple.place and not simple.place[2])
            index = simple.parent
        return wide and bool(self.interpreting)


# The patterns below list the expansions and arithmetic that this reader knows. At another one,
# and where a line, a document or a substitution can end elsewhere, the walk goes on and the
# rule judges the text as it stands as well (raw), so this can only add a refusal. An unknown
# delimiter is refused. A sign without a pattern is read as a plain one.
class CommandSpans:
    """Walk raw shell spans with bounded frames and here-document body lines."""

    nesting_limit = 16
    here_line_limit = 256
    state_start = READ_ONLY_VETO.index("(?i:")
    state_pattern = READ_ONLY_VETO[state_start:]
    here_opener = re.compile(r"<<(-?)[ \t]*")
    # The whole delimiter word: bare, escaped at its start, or quoted as one. An opening parenthesis
    # or a process substitution behind it still belongs to the word.
    here_word = re.compile(
        r"(\\?[-A-Za-z0-9_.]+|'[^\n$\x60'\"\\]+'|\"[^\n$\x60'\"\\]+\")"
        r"(?=[ \t\n;&|)]|[<>](?!\(|\\\r?(?:\n|\Z))|$)"
    )
    # A substitution, a parameter with a plain operand, plain arithmetic, or a sign alone.
    expansion_pattern = re.compile(
        r"\$(?:\((?!\()|\(\([A-Za-z0-9_+*/% \t-]*\)\)|[A-Za-z0-9_?#@*!$-]"
        r"|\{[#!]?(?:[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[?#@*!$-])(?:\[[@*0-9]+\]|[@*])?"
        r"(?:[-:=+?#%/@][-A-Za-z0-9_./:@%+,=*?#]*)?\}"
        r"|(?=[ \t\n\"'\x60.,:;/|&)=%\]}]|$))"
    )
    arithmetic_pattern = re.compile(r"\(\([A-Za-z0-9_+*/% \t=-]*\)\)")
    case_pattern = re.compile(r"case[ \t\n\\]")
    name_characters = (
        "-_./:=@%+,~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    )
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
        self.position = self.start = self.here_lines = self.closing = 0
        self.whole = bool(re.search(self.state_pattern + r"|--%|%[;&|]", command))
        self.word_start = self.execution_start = -1
        self.execution_depth = 0
        self.next_data = self.redirect_data = self.word_expansion = False
        # foreign marks the program of an interpreter, which is no shell text.
        self.word_splitting = self.raw = self.foreign = False
        self.arguments_uncertain = self.command_word_seen = False
        self.git_command, self.direct = "", False
        self.word_executions, self.nested = [], []
        self.holds_document = "<<" in command
        # The command with its texts blanked, the documents read and the words of this command.
        self.skeleton, self.bodies, self.span_words = list(command), [], []

    def walk(self, step, split):
        """Step to the end of the text, end its last command if asked; refuse what is open."""
        for _ in range(len(self.command)):
            if self.position >= len(self.command):
                break
            step()
        if split:
            self.split(len(self.command), len(self.command))
        if self.stack:
            raise ValueError(INVALID + "unbalanced shell stack")
        if self.documents:
            raise ValueError(INVALID + "unterminated here-document")

    def raw_text(self):
        """The text as it stands, for the rule to judge as well, once a form was not known."""
        return [(self.command, True)] if self.raw else []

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
            self.joined_line()
            joined = self.command.startswith("\\\n", self.position)
            # A joined line is no sign and no blank: the list marks it and puts the word together.
            self.blank(self.position, self.position + 2, "\x00" if joined else "_")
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
            if self.opens_substitution(self.top() == '"'):
                return True, self.open_execution(")", 2)
        return False, True

    def joined_line(self):
        """Know a joined line behind a blank or in quotes; elsewhere it can build an operator."""
        position = self.position
        if self.top() != '"' and self.command.startswith("\\\n", position):
            self.raw |= position > 0 and self.command[position - 1] not in " \t"

    def opens_substitution(self, text):
        """Report $( at the position; know the other listed expansions, in text also $'."""
        quoted = self.command.startswith("$'", self.position) and not text
        known = self.expansion_pattern.match(self.command, self.position)
        self.raw |= quoted or known is None
        return self.command.startswith("$(", self.position)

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
                self.blank(self.position, literal.end())
                self.position = literal.end()
                return True
            self.uncertain |= self.command[self.position] == "\n"
            self.blank(self.position, self.position + 1)
            self.position += 1
            return True
        return self.structural_step()

    def structural_step(self):
        """Interpret punctuation only outside literal double-quoted text."""
        ch = self.command[self.position]
        self.raw |= ch in "([c" and not self.known_start(ch)
        if ch == "'":
            return self.single_quote()
        if ch in "()":
            return self.parenthesis(ch)
        if ch == "#":
            return self.comment()
        return self.boundary_step(ch)

    def known_start(self, ch):
        """Doubt a case pattern, other arithmetic, and an index or array beside a document."""
        command, position = self.command, self.position
        if ch == "(" and command.startswith("((", position):
            return self.arithmetic_pattern.match(command, position) is not None
        behind_name = position > 0 and command[position - 1] in self.name_characters
        if ch in "([":
            return not (behind_name and self.holds_document)
        if ch == "c" and self.case_pattern.match(command, position):
            # Behind a dollar sign the letters are a parameter name, as in $case, and no keyword.
            return behind_name or command.endswith("$", 0, position)
        return True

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
        # A backslash at a line end joins the lines: the shell drops both before it reads words.
        while self.command.startswith("\\\n", self.word_start):
            self.word_start += 2
        start = self.word_start
        # Joined lines alone, or a blank in front of a redirection, are no word.
        if start >= end:
            self.word_start = -1
            return
        word = self.command[start:end]
        self.enter_git_command(word, end)
        data = self.next_data or self.redirect_data
        self.mask_word(word, end)
        self.note_word(word, end)
        self.command_word_seen |= not self.redirect_data
        self.nested.extend((execution, SHELL) for execution in self.word_executions)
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

    def note_word(self, word, end):
        """Keep the words of the command, without redirected files and descriptor numbers."""
        descriptor = word.isdigit() and self.command.startswith(("<", ">"), end)
        leading = not self.span_words and prefix_word(word)
        if not (self.redirect_data or descriptor or leading):
            self.span_words.append(word)

    def enter_git_command(self, word, end):
        """Identify the Git subcommand before interpreting its operands."""
        if self.git_command or word not in ("commit", "am"):
            return
        if program(self.span_words) in READERS:
            return
        start = self.start
        if commit_command(self.command[start:end], self.short_pattern):
            self.git_command = word
            self.direct = program(self.span_words).lstrip("\\") == "git"

    def data_offset(self, word):
        """Identify a full data operand or an option's attached value."""
        if self.next_data or self.redirect_data:
            return 0
        # Behind another program, as eval or a wrapper, the quoted words can be commands.
        if self.git_command != "commit" or not self.direct:
            return -1
        option = self.data_option_pattern.match(word)
        if option is None:
            return -1
        self.next_data = option.end() == len(word) and not option[0].endswith("=")
        return option.end()

    def mask(self, start, end):
        """Remove data from short-option matching without changing offsets."""
        self.judged[start:end] = " " * (end - start)

    def blank(self, start, end, mark="_"):
        """Take a text that is no shell syntax out of the skeleton."""
        end = min(end, len(self.command))
        self.skeleton[start:end] = mark * (end - start)

    def document_commands(self):
        """Refuse an xargs that can feed a commit; queue the documents a program can run."""
        joined = self.command.replace("\\\n", "")
        if not self.bodies and not any(name in joined for name in LISTED):
            return []
        commands = CommandList(self.command, "".join(self.skeleton))
        self.raw |= commands.redefines
        if commands.appends(lambda text: commit_command(text, self.short_pattern)):
            raise ValueError(UNKNOWN_ARGUMENTS)
        found = []
        for opener, start, end, expands in self.bodies:
            if commands.is_data(opener):
                continue
            text = self.command[start:end]
            kinds = (BODY, PROGRAM) if commands.is_foreign(opener) else (BODY,)
            found.extend((text, kind) for kind in kinds)
            if expands and "\\" in text:
                text = ESCAPED.sub(lambda sign: sign[1].replace("\n", ""), text)
                found.extend((text.replace("\\-", "-"), kind) for kind in kinds)
        return found

    def mark_expansion(self):
        """Retain splitting for array expansions even inside double quotes."""
        self.word_expansion = True
        array = bool(self.array_expansion_pattern.match(self.command, self.position))
        self.word_splitting |= not self.stack or self.execution_start < 0 and array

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
        self.raw |= any(document[3] == len(self.stack) for document in self.documents)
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
        start = self.position
        self.raw |= "\x60" in self.stack and "\x60" in self.command[start:end]
        self.mask(self.position, end)
        self.blank(self.position, end, " ")
        self.uncertain |= bool(self.stack)
        self.position = end
        return True

    def document_data(self, document, start):
        """Exclude body text while keeping executable expansions available."""
        position = self.position
        body = self.command[start:position]
        self.mask(start, self.position)
        self.blank(start, self.position, " ")
        self.bodies.append((document[5], start, self.closing, document[4]))
        if document[4] and any(ch in body for ch in "$\x60"):
            self.word_expansion = True
            self.nested.append((body, EXPANSIONS))

    def document_step(self):
        """Treat document text as data; parse only executable substitutions."""
        if self.stack:
            return self.step()
        ch = self.command[self.position]
        if ch == "\\":
            self.position += min(2, len(self.command) - self.position)
        elif ch == "$" and self.opens_substitution(True):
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
        self.blank(start + 1, end - 1)
        self.position = end
        return True

    def split(self, end, next_position):
        """Refuse splitting commit/am arguments before resetting command context."""
        self.finish_word(end)
        if self.git_command and self.arguments_uncertain and not self.stack:
            raise ValueError(UNKNOWN_ARGUMENTS)
        start = self.start
        part = "".join(self.judged[start:end])
        if program(self.span_words) not in READERS:
            self.whole |= self.uncertain and commit_command(part, self.short_pattern)
        veto = bool(re.search(READ_ONLY_VETO, self.command[start:end]))
        self.parts.append((part, veto))
        self.start, self.git_command, self.span_words = next_position, "", []
        self.uncertain = self.next_data = self.redirect_data = False
        self.arguments_uncertain = self.command_word_seen = False

    def redirection(self):
        """Keep descriptor duplication and document openers in their span."""
        if not self.stack:
            self.finish_word(self.position)
        position = self.position
        rest = self.command[position:]
        if rest.startswith("<<"):
            return self.here_document()
        redirect = re.match(self.redirect_pattern, rest)[0]
        self.position += len(redirect)
        # In the program of an interpreter > opens no file, as in () => run(): the word stays.
        digits = re.search("[0-9-]", redirect)
        self.redirect_data = not (self.foreign or self.stack or digits)
        return True

    def here_document(self):
        """Queue a document; refuse a delimiter that is not one known word."""
        opener = self.here_opener.match(self.command, self.position)
        word = self.here_word.match(self.command, opener.end())
        if word is None:
            raise ValueError(INVALID + "unsupported here-document delimiter")
        self.raw |= "\x60" in self.stack
        if len(self.documents) == self.nesting_limit:
            raise ValueError(INVALID + "pending here-document bound exceeded: 16")
        delimiter = word[1].strip("\"'\\")
        depth, quoted = len(self.stack), delimiter == word[1]
        self.documents.append(
            (delimiter, opener[1] == "-", len(self.parts), depth, quoted, self.position)
        )
        self.position = word.end()
        return True

    # A document that waits outside the innermost double quotes starts behind them. For one that
    # waits at another depth beside this line the shells differ.
    def newline(self):
        """Consume bounded document bodies before ending an outer command."""
        depth = len(self.stack)
        quote = max((i for i, ch in enumerate(self.stack) if ch == '"'), default=-1)
        self.raw |= any(quote < doc[3] != depth for doc in self.documents)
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
            self.document_body(document)
            self.document_data(document, body_start)
        self.documents = remaining
        if depth == 0:
            self.start = self.position
        return True

    # Behind a bare delimiter Bash joins a line that ends in a backslash before it compares;
    # behind a quoted one the joined line is the line itself. Bash also ends a document inside
    # a substitution at a line with a parenthesis behind the delimiter.
    def document_ends(self, line, joined, document):
        """Compare a line with the delimiter; doubt an end that not all shells read alike."""
        delimiter, tabs = document[:2]
        if tabs:
            line, joined = line.lstrip("\t"), joined.lstrip("\t")
        early = ")" in self.stack and joined.startswith(delimiter) and ")" in joined
        self.raw |= early or (line == delimiter) != (joined == delimiter)
        return joined == delimiter

    def document_body(self, document):
        """Consume bounded body lines; refuse unterminated or over-bound input."""
        joined, goes_on = "", False
        while self.here_lines < self.here_line_limit:
            if self.position >= len(self.command):
                break
            self.here_lines += 1
            position = self.position
            if not goes_on:  # the closing line starts where its logical line starts
                self.closing = position
            line, found, _ = self.command[position:].partition("\n")
            self.position += len(line) + bool(found)
            joined += line
            if self.document_ends(line, joined, document):
                return True
            trailing = len(line) - len(line.rstrip("\\"))
            goes_on = document[4] and trailing % 2 == 1
            joined = joined[:-1] if goes_on else ""
        if self.here_lines == self.here_line_limit:
            raise ValueError(INVALID + "here-document body-line bound exceeded: 256")
        raise ValueError("invalid shell command: unterminated here-document")


def search_command(pattern, text, segments, short_pattern):
    """Search short commit/am flags after each span's read-only exemption."""
    if pattern != short_pattern:
        return search(pattern, text)
    for segment in segments:
        text, veto = segment
        if not veto:
            # A command starts here, as behind a separator: a read-only one keeps its words.
            text = without_read_only_words(";" + text)
        if "-" in text and search(
            pattern, join_line_continuations(text).replace("\n", " ")
        ):
            return True
    return False


`

// noInputRefusal is the refusal of a call with neither arguments nor piped input. It is the
// interceptor's own: the Go engine always reads the payload its client pipes in.
const noInputRefusal = "[BLOCKED BY HISS] input: PreToolUse JSON on stdin or command arguments required; none given"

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
		{"WORDS_REFUSAL", evasionWordsRefusal},
	}
	seen := map[string]bool{}
	for _, rule := range agenthook.BuiltinRules() {
		if name := ruleRefusalName(rule); !seen[name] {
			seen[name] = true
			refusals = append(refusals, interceptorRefusal{name, rule.RefusalPrefix()})
		}
	}
	return refusals
}

// ruleRefusalName is the Python name of the refusal a rule prints ahead of its pattern:
// HISS_REFUSAL, HISS_SKIP_FLAG_REFUSAL, DEV_01_REFUSAL.
func ruleRefusalName(rule agenthook.BuiltinRule) string {
	name := strings.ToUpper(strings.ReplaceAll(rule.Invariant, "-", "_"))
	if rule.SkipFlag() {
		name += "_SKIP_FLAG"
	}
	return name + "_REFUSAL"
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
// #1219). For the same reason any other rule's pattern too long for one line has a name
// (RULE_PATTERN_1, ...): Ruff reports the two literals in an entry of RULES (ISC004).
func buildBlockEvasionPY() string {
	var refusals, rules, namedPatterns, exempt, disabled strings.Builder
	for _, refusal := range interceptorRefusals() {
		refusals.WriteString(pythonAssignment(refusal.name, pyToken{refusal.text, pyString}))
	}
	exemptCount, longCount := 0, 0
	for _, rule := range agenthook.BuiltinRules() {
		// An exempt rule has a name, which RULES and the exempt list share: the pattern stands once.
		pattern, name := pyToken{rule.Source, pyRaw}, ""
		switch {
		case rule.ReadOnlyExempt:
			exemptCount++
			name = "READ_ONLY_EXEMPT_" + strconv.Itoa(exemptCount)
			exempt.WriteString(pythonItemLines("    ", pyToken{name, pyName}, ","))
		case !pattern.fitsPairLine():
			longCount++
			name = "RULE_PATTERN_" + strconv.Itoa(longCount)
		}
		if name != "" {
			namedPatterns.WriteString(pythonAssignment(name, pattern))
			pattern = pyToken{name, pyName}
		}
		rules.WriteString(pythonPairEntry(pattern, pyToken{ruleRefusalName(rule), pyName}))
	}
	for _, value := range agenthook.LefthookDisableValues() {
		refusal := pyToken{agenthook.LefthookDisabledRefusal(value), pyString}
		disabled.WriteString(pythonPairEntry(pyToken{value, pyString}, refusal))
	}
	return strings.NewReplacer(
		"{{COMMAND_SEGMENTS}}", evasionCommandSegments,
		"{{SHELL_WORDS}}", evasionWordsLoader,
		"{{MAX_INPUT_BYTES}}", strconv.Itoa(agenthook.MaxInputBytes),
		"{{MAX_SCAN_CHARS}}", strconv.Itoa(agenthook.MaxScanChars),
		"{{MAX_SCAN_LINE_CHARS}}", strconv.Itoa(agenthook.MaxScanLineChars),
		"{{MAX_REASON_BYTES}}", strconv.Itoa(agenthook.MaxReasonBytes),
		"{{REFUSALS}}", refusals.String(),
		"{{RULES}}", rules.String(),
		"{{RULE_PREFILTERS}}", interceptorPrefilters(),
		"{{READ_ONLY_EXEMPT_PATTERNS}}", namedPatterns.String(),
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
	var entries []string
	for index, rule := range agenthook.BuiltinRules() {
		if len(rule.RequiredAny) > 0 {
			entries = append(entries, "RULES["+strconv.Itoa(index)+"][0]: "+pythonStringTuple(rule.RequiredAny))
		}
	}
	return pythonDict("RULE_PREFILTERS", entries)
}

// pythonDict lays out a module-level dict of rendered entries the way black leaves it: one line
// when it fits and no trailing comma asks for more, otherwise one entry per line.
func pythonDict(name string, entries []string) string {
	if line := name + " = {" + strings.Join(entries, ", ") + "}"; len(line) <= blackLineLimit {
		return line + "\n"
	}
	return name + " = {\n    " + strings.Join(entries, ",\n    ") + ",\n}\n"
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

// buildFallbackPreCommitScript renders the hook installed where lefthook installs none.
// It runs the same engine launcher as the lefthook jobs (engineLauncherFile) and fails closed
// when the launcher is absent or cannot resolve an engine.
func buildFallbackPreCommitScript() string {
	missing := "'[HISS] " + engineLauncherFile + " is missing; refusing to commit unverified changes. " +
		"Run praetorctl adopt to restore it'"
	return "#!/usr/bin/env bash\n" +
		fallbackPreCommitMarker + " (installed where lefthook installs none)\n" +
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
// installed (#1172), and beside it the commit-msg script that runs it: a repository that keeps
// its own lefthook.yml is told the job it lacks, and copies it over a script that is there.
func reconcilePlannedEngineLauncher(ctx context.Context, s *adoptSession) error {
	if !launcherInstalledOrPlanned(s) {
		return nil
	}
	if err := reconcileEngineLauncher(ctx, s); err != nil {
		return err
	}
	return reconcileCommitMessageScript(ctx, s)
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
// is one of them. Audit does not compare the interceptor with them, so --force keeps an edited copy: these
// texts are what adoption refreshes to the current rendering without --force, in the file's own
// consistent line-ending style. testdata/evasion reproduces each digest, and
// TestPriorEvasionHookDigests_Boundary_CurrentRenderingRecorded fails until a changed rendering
// is recorded here, so the next release still refreshes it (evasion_prior_test.go).
var priorEvasionHookDigests = map[string]string{
	"72c353fd3bef0510bd210b51449d6a6a92155fb1928f33248021ed2fe75af11b": "a name for each long rule pattern, a TypeError for a payload of another type (Ruff ISC004, TRY004)",
	"647bde58f77da4e546aa0c4dde365b1e5f8af0159a3307c17af25621bc70fed3": "text that an interpreter, an editor or a written file can run is read as commands",
	"be2d36c9749f175e61c335a872397d86b42d7e63dc855f6155bd113c19ed2bf3": "bounded adjacent word pairs for adopter Ruff B905",
	"bb69bf46b42d714492ea798530d67319c963ab75aa26bddf61a09acaa921b778": "a shell form that the reader does not know adds the raw text to what the skip flag rule judges",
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
	"8c0977a2af2ca2431af4dad5df5e59cc18fb94f43c1372ae0abaf71fbde54d32": "a document or quoted words that a program can run are read as commands",
	"4f98d67fd3c59d0a8c43b15d776878a5713cac031b70bd91c85a3e8e43f8865e": "a text that the last argument runs again is judged",
}

// reconcileEvasionHook scaffolds the interceptor. It is generated, not audit-verified, so an
// edited copy is kept, --force included, and an unedited earlier rendering is refreshed
// (priorEvasionHookDigests). With vendored set, the repository carries the canonical hook
// policy, whose interceptor belongs to that vendored bundle: an existing copy is never
// refreshed, so the policy and its interceptor stay one version. None is written there either
// beside a part of another release.
func reconcileEvasionHook(ctx context.Context, s *adoptSession, vendored bool) error {
	sc := scaffold{
		rel:       evasionHookFile,
		perm:      execPerm,
		content:   []byte(buildBlockEvasionPY()),
		created:   "Scaffolded standalone agent PreToolUse anti-evasion interceptor; the agent-hooks step registers the engine call",
		verified:  "Existing agent anti-evasion interceptor verified present",
		refreshed: "Refreshed an unedited earlier Praetor agent anti-evasion interceptor to the current rendering",

		executeAsRead: runtime.GOOS != "windows",
	}
	words := scaffold{
		rel:       evasionWordsFile,
		perm:      filePerm,
		content:   []byte(evasionShellWords),
		created:   "Scaffolded the word reader the agent anti-evasion interceptor loads",
		verified:  "Existing word reader of the agent anti-evasion interceptor verified present",
		refreshed: "Refreshed an unedited earlier word reader of the agent anti-evasion interceptor",
	}
	if !vendored {
		sc.prior, words.prior = priorEvasionHookDigests, priorEvasionWordsDigests
	}
	// The part comes first: a script without it refuses every command, and so does one beside the part of an earlier release.
	state, err := s.scaffoldFile(ctx, words)
	if err != nil {
		return err
	}
	if state != scaffoldWritten && state != scaffoldIdentical && !s.hasCurrentPart() && (!vendored || s.lacksEvasionHook()) {
		return s.keepEvasionHook(ctx, sc)
	}
	_, err = s.scaffoldFile(ctx, sc)
	return err
}

// lacksEvasionHook reports whether the repository holds no script.
func (s *adoptSession) lacksEvasionHook() bool {
	full, err := repoFile(s.repoPath, evasionHookFile)
	return err == nil && !fileExists(full)
}

// maxEvasionPart bounds the read of a part that the repository edited.
const maxEvasionPart = 1 << 20

// hasCurrentPart reports whether the part that adoption kept, with the repository's own edits or behind a link, still holds the number the
// script asks for. Python follows the link too.
func (s *adoptSession) hasCurrentPart() bool {
	full, err := repoFile(s.repoPath, evasionWordsFile)
	if err != nil {
		return false
	}
	text, err := util.ReadFileLimited(full, maxEvasionPart)
	return err == nil && holdsCurrentNumber(text)
}

// holdsCurrentNumber reports whether a line of text is the one that ends the part of this release, with its number.
func holdsCurrentNumber(text []byte) bool {
	lines := strings.Split(strings.TrimSpace(evasionShellWords), "\n")
	return slices.Contains(strings.Split(strings.ReplaceAll(string(text), "\r\n", "\n"), "\n"), lines[len(lines)-1])
}

// keepEvasionHook leaves the script sc as it is beside a part that adoption kept, and writes none where there is none.
func (s *adoptSession) keepEvasionHook(ctx context.Context, sc scaffold) error {
	s.report.addWarning("%s is not the word reader this release writes, so %s is left as it is: the current one would refuse every command beside it. "+
		"To get the current pair, save your edits, delete %s and re-run adopt", evasionWordsFile, sc.rel, evasionWordsFile)
	full, err := repoFile(s.repoPath, sc.rel)
	if err != nil || !fileExists(full) {
		return err
	}
	sc.prior = nil
	_, err = s.scaffoldFile(ctx, sc)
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
	installed, retired := fileExists(hookPath), retiredHooks(hooksDir)
	out, err := util.RunCommand(ctx, s.repoPath, "lefthook", "install")
	s.warnRetiredHooks(hooksDir, retired) // an install that failed may have moved some
	if err == nil {
		if !fileExists(hookPath) {
			s.report.addError("git hooks: lefthook install completed but %s was not created", hookPath)
			return nil
		}
		s.recordLefthookInstall(hookPath, installed)
		return nil
	}
	if said := installFailure(out, err); said != "" {
		s.report.addError("git hooks: lefthook install failed, so not every hook of %s runs: %s", lefthookFile, firstLines(said, 6))
	}
	return s.installFallbackHook(hookPath)
}

// installFailure returns what a lefthook on PATH said when its install failed, "" when there is none or it said nothing.
func installFailure(out string, err error) string {
	if _, missing := exec.LookPath("lefthook"); missing != nil {
		return ""
	}
	printed := strings.TrimSpace(out) + "\n"
	if bareExitStatus.MatchString(strings.TrimSpace(printed + util.FailureText(err))) {
		return ""
	}
	return strings.TrimSpace(printed + err.Error())
}

// bareExitStatus is the text of a failed command that printed nothing.
var bareExitStatus = regexp.MustCompile(`^exit status [0-9]+$`)

// firstLines returns at most count lines of text, joined by "; ".
func firstLines(text string, count int) string {
	lines := strings.Split(text, "\n")
	return strings.Join(lines[:min(len(lines), count)], "; ")
}

// installedHookNames are the Git hooks that lefthook install writes for the generated lefthook.yml.
var installedHookNames = [...]string{preCommitHook, "commit-msg", "post-commit", "pre-push"}

// retiredHookSuffix ends the name lefthook install gives a hook of another writer that stands in its place.
const retiredHookSuffix = ".old"

// retiredHooks returns the hooks of installedHookNames that already have a retired copy in hooksDir.
func retiredHooks(hooksDir string) map[string]bool {
	retired := make(map[string]bool, len(installedHookNames))
	for _, name := range installedHookNames {
		retired[name] = fileExists(filepath.Join(hooksDir, name+retiredHookSuffix))
	}
	return retired
}

// warnRetiredHooks names each hook that this run's lefthook install moved aside: it no longer runs, and Git says nothing about it.
func (s *adoptSession) warnRetiredHooks(hooksDir string, before map[string]bool) {
	for _, name := range installedHookNames {
		moved := filepath.Join(hooksDir, name+retiredHookSuffix)
		if !before[name] && fileExists(moved) {
			s.report.addWarning("lefthook install moved your own %s hook to %s, and it no longer runs. Put its command into a "+
				"lefthook.yml of your own, or into the tool that wrote it.", name, displayHookPath(s.repoPath, moved))
		}
	}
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
	return match.exact && (!match.checkpoint || checkpointFilesPresent(ctx, s.repoPath))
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

// lefthookPreCommitNote says why adoption kept the pre-commit hook lefthook wrote: an install that
// failed part-way leaves it, and it runs the pre-commit jobs.
const lefthookPreCommitNote = "lefthook wrote it, and it stays; run 'lefthook install' again for the other hooks"

// fallbackReason says why the fallback hook stands where lefthook's should: a lefthook on PATH
// whose install failed, or none.
func fallbackReason() string {
	if _, err := exec.LookPath("lefthook"); err == nil {
		return "(lefthook install failed)"
	}
	return "(lefthook is not available)"
}

// recordKeptPreCommit records the pre-commit hook data at display that adoption did not write and
// keeps: lefthook's own, or one of the repository's.
func (s *adoptSession) recordKeptPreCommit(display string, data []byte) {
	if classifyPreCommitHook(data) == runnerLefthook {
		s.report.recordReconciled(display, lefthookPreCommitNote)
		return
	}
	s.report.recordSkipped(display, foreignPreCommitNote)
}

// installFallbackHook writes the praetor pre-commit hook. An existing hook that praetor did
// not write is kept, --force included: the hook is lefthook's or the repository's, and adoption neither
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
			s.recordKeptPreCommit(display, data)
			return nil
		}
		existing = data
	}
	if err := s.write(hookPath, script, execPerm); err != nil {
		return err
	}
	switch why := fallbackReason(); {
	case !installed:
		s.report.recordCreated(display, "Installed fallback pre-commit hook "+why)
	case bytes.Equal(existing, script):
		s.report.recordReconciled(display, "Fallback pre-commit hook already installed "+why)
	default:
		s.report.recordReconciled(display, "Refreshed the praetor fallback pre-commit hook "+why)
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

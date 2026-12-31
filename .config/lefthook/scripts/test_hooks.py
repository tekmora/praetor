#!/usr/bin/env python3
"""Behavioral gates in disposable Git repositories; never disable real hooks."""

import ast
import concurrent.futures
import contextlib
import importlib.util
import io
import json
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
from pathlib import Path
from unittest import mock

import checks
import common
import common_process
import common_session
import common_tools
from bundle_patch import patched
from checks import (
    Command,
    HOOK_LINT_BIN_ENV,
    HOOK_LINT_SUITE,
    hook_lint_cache_root,
    hook_lint_digest,
    hook_sources_changed,
    load_hook_lint,
    parallel,
    provision_hook_lint,
    require_hook_lint_tools,
    venv_bin,
)
import hooks
import sandbox
import toolchain
from checks import (
    FIXTURE_DIRECTORY,
    GATE_LAUNCH_MARGIN,
    GATE_QUERY_TIMEOUT,
    SEMGREP_LANGUAGE_EXTENSIONS,
    SEMGREP_SUFFIXES,
    audit_scope,
    checkpoint_checks,
    context_changed,
    file_checks,
    gate_timeout,
    go_packages,
    gofmt_check,
    golangci_lint_command,
    governance_commands,
    is_chart_template,
    is_fixture,
    lint_commands,
    local_package_patterns,
    run_full_gate,
    self_test_commands,
    semgrep_commands,
    source_checks,
)
from common import (
    MANAGED_PROCESS_ENV,
    MAX_PROCESS_ENV_ENTRIES,
    HookError,
    clean_env,
    run,
    snapshot,
    stop_process_group,
)
from hooks import (
    new_branch_base,
    pre_push,
    prepare_message,
    push_check_mode,
    push_updates,
)
from privacy import check_private_history, check_private_index

ROOT = Path(__file__).resolve().parents[3]
RUNNER = Path(".config/lefthook/scripts/hooks.py")
GUARD = ROOT / ".config/agent/hooks/block_evasion.py"
# Bounds fixture setup commands, not timeout behaviour asserted by tests.
FIXTURE_TIMEOUT_S = 120
# The scan budget is 5 s of child CPU time (user + system) on POSIX, where host
# load cannot inflate it. On Windows, where os.times() reports no child times,
# fall back to wall clock with a stated looser bound (8 s) to tolerate scheduler
# contention while staying inside the 10 s subprocess wall-clock hang guard.
GUARD_TIMING_BOUND = 8.0 if os.name == "nt" else 5.0
# Make and Git localize their diagnostics; pin the message catalogue so
# assertions on tool output hold on workstations with non-English locales.
LOCALE_ENV = {"LC_ALL": "C", "LANGUAGE": "C"}


def isolated_git_env():
    """The process environment without inherited GIT_* variables and with global and system Git config off."""
    env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    return env
# windows-latest's git defaults core.autocrlf=true (the same runner default #282 pinned
# .gitattributes eol=lf against for the real tree's *.go and archetype yaml files). Every
# fixture repo this file builds is its own throwaway git repository with no .gitattributes
# of its own, so `git checkout-index` inside common.snapshot() -- the pre-commit hook's own
# export step -- reintroduced CRLF into a fixture-committed .go file before gofmt ever saw
# it, and gofmt reports any CRLF file as unformatted. That masked
# test_vet_checks_staged_go_package's intended "go vet: wrong type" assertion behind
# "Run gofmt and stage the intended changes: main.go" on Windows. NO_AUTOCRLF_ENV forces
# autocrlf off for every git invocation this suite makes itself (env, not a per-repo
# `git config`). It does not reach the hook's nested Git: common.index_env() and clean_env()
# strip GIT_CONFIG_COUNT and its indexed keys at the gate boundary, so each nested checkout in
# common.snapshot() passes SNAPSHOT_GIT_CONFIG (-c core.autocrlf=false) itself, matching how
# internal/bump pins the same flag (#282).
# test_snapshot_pins_autocrlf_against_persistent_configuration replays that pin.
NO_AUTOCRLF_ENV = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.autocrlf",
                   "GIT_CONFIG_VALUE_0": "false"}
AUTOCRLF_ENV = {**NO_AUTOCRLF_ENV, "GIT_CONFIG_VALUE_0": "true"}


# A command the way git runs one: it holds a lock and removes it on a terminating signal,
# leaving `cleaned` as evidence. Its marker `survived` appears only if nothing stopped it.
LOCK_HOLDING_COMMAND = r"""
import signal, sys, time
from pathlib import Path
root = Path(sys.argv[1])
def cleanup(number, _frame):
    (root / "lock").unlink(missing_ok=True)
    (root / "cleaned").touch()
    raise SystemExit(128 + number)
signal.signal(signal.SIGTERM, cleanup)
signal.signal(signal.SIGINT, cleanup)
(root / "lock").touch()
(root / "command-ready").touch()
time.sleep(30)
(root / "survived").touch()
"""

# The praetor CLI's shape (internal/util/command_bytes_unix.go): it runs the command in a
# process group of its own, and forwards the signal that stops it to that group before it
# exits. It reports the command's pid in `ready` once both handlers are installed.
FORWARDING_CLI = r"""
import os, signal, subprocess, sys, time
from pathlib import Path
root = Path(sys.argv[1])
command = subprocess.Popen([sys.executable, "-c", sys.argv[2], str(root)], start_new_session=True)
received = []
def forward(number, _frame):
    received.append(number)
    os.killpg(command.pid, number)
signal.signal(signal.SIGTERM, forward)
signal.signal(signal.SIGINT, forward)
for _ in range(400):
    if (root / "command-ready").exists():
        break
    time.sleep(0.025)
(root / "ready.tmp").write_text(str(command.pid))
(root / "ready.tmp").rename(root / "ready")
command.wait()
raise SystemExit(128 + received[0] if received else 0)
"""

# A CLI that ignores the catchable signals, so only SIGKILL stops it.
STUBBORN_CLI = r"""
import signal, sys, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
signal.signal(signal.SIGINT, signal.SIG_IGN)
Path(sys.argv[1], "ready").write_text("")
time.sleep(30)
"""


def start_cli(test, root, script, *args):
    """Start ``script`` the way ``run`` starts a child and return it once it reported ready."""
    process = subprocess.Popen([sys.executable, "-c", script, str(root), *args],
                               start_new_session=True)
    test.addCleanup(lambda: process.poll() is not None or (process.kill(), process.wait()))
    for _ in range(400):
        if (root / "ready").exists():
            return process
        time.sleep(0.025)
    test.fail("the child never reported ready")


def reap_command_group(root):
    """Kill the command's group if a failing assertion left it running, and report whether it was."""
    raw = (root / "ready").read_text()
    if not raw:
        return False
    try:
        pid = int(raw)
        if pid <= 1 or pid == os.getpgrp():
            return False
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, ValueError):
        return False
    return True


# SystemRoot on Windows and its System32\taskkill.exe, absolute on every host the tests run on.
SYSTEM_ROOT = os.path.abspath(os.path.join(os.sep, "Windows"))
TASKKILL_PATH = str(Path(SYSTEM_ROOT) / "System32" / "taskkill.exe")


class _TreePopenDouble:
    """Popen double whose __exit__ calls an unbounded wait(), matching subprocess.Popen."""

    def __init__(self, target=None, *, survives_kill=False):
        self._target = target
        self._survives_kill = survives_kill
        self.returncode = None
        self.wait_timeouts = []
        self.killed = 0

    def wait(self, timeout=None):
        self.wait_timeouts.append(timeout)
        if timeout is None and self.returncode is None:
            raise AssertionError("unbounded Popen.wait() called on a running tree killer")
        if self._target is not None:
            result = self._target.wait(timeout=timeout)
            self.returncode = result
            return result
        if self.returncode is None:
            if self._survives_kill or not self.killed:
                raise subprocess.TimeoutExpired("taskkill", timeout)
            self.returncode = -9
        return self.returncode

    def kill(self):
        self.killed += 1
        if self._target is not None:
            self._target.kill()
            return
        if not self._survives_kill:
            self.returncode = -9

    def __enter__(self):
        return self

    def __exit__(self, exc_type, _value, _tb):
        if exc_type is not KeyboardInterrupt:
            self.wait()


@contextlib.contextmanager
def replaced_tree_kill(system_root=SYSTEM_ROOT, tree=None, error=None, path_prefix=None):
    """Run a hook step where no process group exists and SystemRoot names the system folder.

    The sleeping test child (sys.executable) starts for real so the direct kill underneath
    reaps it; every other process start common_process._start is asked for is recorded in requested and
    answered with tree wrapped in _TreePopenDouble (or error), so Popen.__exit__ is exercised
    faithfully and a planted PATH entry never runs.
    """
    requested, real_start = [], common_process._start

    def start(args, **options):
        if args and args[0] == sys.executable:
            return real_start(args, **options)
        requested.append(list(args))
        if error is not None:
            raise error
        if isinstance(tree, _TreePopenDouble):
            return tree
        target = tree or mock.Mock(wait=mock.Mock(return_value=0))
        return _TreePopenDouble(target)

    env = {key: value for key, value in os.environ.items() if key.upper() != "SYSTEMROOT"}
    if system_root is not None:
        env["SystemRoot"] = system_root
    if path_prefix is not None:
        env["PATH"] = f"{path_prefix}{os.pathsep}{env.get('PATH', '')}"
    with (
        patched("common", "os", _WithoutProcessGroup()),
        mock.patch.dict(os.environ, env, clear=True),
        patched("common", "_start", side_effect=start),
    ):
        yield requested


class _WithoutProcessGroup:
    """``os`` as Windows presents it: everything except ``killpg``.

    common_process._kill_bounded selects its branch on ``hasattr(os, "killpg")``, so this makes the
    non-POSIX branch reachable from a POSIX host instead of leaving it to the one platform
    that cannot run the rest of this suite yet.
    """

    def __getattr__(self, name):
        if name == "killpg":
            raise AttributeError(name)
        return getattr(os, name)
# The CLI a fixture carries, named as hooks.praetorctl_path() looks for it: with the host's
# executable suffix. The fixture used to link an extensionless bin/praetorctl, which the hooks
# never found on Windows.
PRAETORCTL = "bin/praetorctl" + (".exe" if os.name == "nt" else "")
# Codex runs a command hook through the login shell on Linux and macOS and through %COMSPEC% /C
# on Windows (codex-rs/hooks/src/engine/command_runner.rs; see docs/guides/agent-hooks.md). The
# registration's $( ) Git-root lookup is shell syntax cmd.exe lacks, so the Windows form is the
# `commandWindows` override, and the test runs it through cmd.exe as Codex does (#209).


def codex_command(action):
    """The process Codex's hook runner starts for one registered action on this host.

    Linux and macOS: the login shell with -lc and the `command` string. Windows: %COMSPEC% /C
    with the `commandWindows` override, else `command`, passed raw inside one pair of quotes
    (build_command in codex-rs/hooks/src/engine/command_runner.rs). On Windows the result is a
    command line, not an argv, because Codex passes it raw and argv quoting would change it.
    """
    if os.name != "nt":
        return ["/bin/sh", "-c", action["command"]]
    line = action.get("commandWindows", action["command"])
    return '"' + os.environ.get("COMSPEC", "cmd.exe") + '" /C "' + line + '"'
# The policy prints job output and failures only, so a passing job is evidenced by what it
# printed, never by Lefthook's success line naming it. commit-msg and pre-push print this after
# verifying the live ledger.
STATE_VERIFIED = b'PRAETOR_STATE_RESULT={"schema_version":1,"verified":true}'


LAUNCHER = ".config/lefthook/python.sh"
# Why the cases that put a stand-in program on PATH skip on Windows (HISS-21).
POSIX_STUB = ("a stand-in program is a shebang script, which the Windows loader does not "
              "start; the cases that answer the version probe from a stubbed process cover "
              "the same decisions on this platform")


def stand_in(directory, name, body):
    """Write a POSIX program named name into directory and return its path."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text("#!/bin/sh\n" + body, newline="\n")
    path.chmod(0o755)
    return path


def interpreter_stand_in(directory, name, answer):
    """A stand-in that answers the version probe with printf format answer.

    Started any other way it prints its own path, its argument count and its arguments, so a
    test reads which candidate the launcher ran and with what.
    """
    body = ('if [ "$1" = -c ] || [ "$2" = -c ]; then printf \'' + answer + "'; exit 0; fi\n"
            'echo "stub:$0:$#:$*"\n')
    return stand_in(directory, name, body)


def only(directory):
    """A PATH lookup that sees directory alone."""
    return lambda program: shutil.which(program, path=str(directory))


def cli_path(repo):
    """The fixture CLI as an absolute path.

    CreateProcess resolves a relative program path against the parent's working directory, not
    the cwd it is given, so "bin/praetorctl" ran whatever binary sat under the directory the suite
    was started from -- on CI the real repository's, and inside a pre-commit snapshot none at all.
    """
    return str(repo / PRAETORCTL)


def command(repo, *args, data=None, ok=True, maintain_state=True):
    """Run one command in the fixture repository, syncing Praetor state before a commit or push unless maintain_state is false."""
    # Most fixtures model an agent obeying the sync obligation. Negative state
    # tests opt out and execute the same real hooks against stale/missing state.
    if (maintain_state and args[:2] in (("git", "commit"), ("git", "push"))
            and (repo / PRAETORCTL).is_file()):
        run_command(repo, (cli_path(repo), "state", "sync", "."), None, ok)
    result = run_command(repo, args, data, ok)
    if args[:2] == ("git", "init") and "--bare" not in args and (repo / ".git").is_dir():
        run_command(repo, ("git", "config", "commit.gpgsign", "false"), None, False)
        run_command(repo, ("git", "config", "tag.gpgsign", "false"), None, False)
    return result


def run_command(repo, args, data, ok):
    """Run one fixture command; command() adds the state sync a commit or push obliges.

    Kept apart from command() so the sync runs through the same environment without the
    helper calling itself (HISS-01).
    """
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **LOCALE_ENV, **NO_AUTOCRLF_ENV)
    for key in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE"):
        env.pop(key, None)
    # A test command without explicit input must see EOF, not inherit the operator's
    # terminal. Lefthook post hooks otherwise wait on a live TTY until this helper's
    # fixture timeout; commands that exercise stdin still receive their payload.
    stdin = b"" if data is None else data
    result = run_fixture(args, cwd=repo, env=env, input=stdin, capture_output=True,
                         check=False)
    if ok and result.returncode:
        raise AssertionError(result.stdout.decode() + result.stderr.decode())
    return result


def fixture_test_id():
    """Identify the owning unittest case, including class-level fixture setup."""
    frame = sys._getframe(1)
    try:
        for _ in range(sys.getrecursionlimit()):
            if frame is None:
                break
            test = frame.f_locals.get("self")
            if isinstance(test, unittest.TestCase):
                return test.id()
            cls = frame.f_locals.get("cls")
            if isinstance(cls, type) and issubclass(cls, unittest.TestCase):
                return f"{cls.__module__}.{cls.__qualname__}.{frame.f_code.co_name}"
            frame = frame.f_back
        return "<fixture outside unittest>"
    finally:
        del frame


def run_fixture(args, *, check=False, **kwargs):
    """Run a fixture command under the shared setup bound."""
    try:
        return subprocess.run(args, timeout=FIXTURE_TIMEOUT_S, check=check, **kwargs)
    except subprocess.TimeoutExpired:
        # repr keeps multiline stub arguments on one marker line.
        print(f"FIXTURE TIMEOUT: {fixture_test_id()}: {args!r} exceeded {FIXTURE_TIMEOUT_S} s",
              file=sys.stderr, flush=True)
        raise


class FixtureCommands(unittest.TestCase):
    """Fixture setup timeouts remain distinguishable from assertion failures."""

    def test_timeout_reports_test_and_argv_then_reraises(self):
        """A fixture timeout prints the marker naming the test and argv, then re-raises."""
        args = [sys.executable, "-c", "import time\ntime.sleep(10)"]
        for helper in (run_fixture, run_command, command):
            stderr = io.StringIO()
            with self.subTest(helper=helper.__name__), \
                    mock.patch.object(sys.modules[__name__], "FIXTURE_TIMEOUT_S", 0.01), \
                    contextlib.redirect_stderr(stderr), \
                    self.assertRaises(subprocess.TimeoutExpired) as raised:
                if helper is run_fixture:
                    helper(args, cwd=ROOT, capture_output=True, check=False)
                elif helper is run_command:
                    helper(ROOT, args, None, True)
                else:
                    helper(ROOT, *args)
            self.assertEqual(raised.exception.cmd, args if helper is not command else tuple(args))
            self.assertEqual(raised.exception.timeout, 0.01)
            self.assertEqual(stderr.getvalue().splitlines(), [
                f"FIXTURE TIMEOUT: {self.id()}: {raised.exception.cmd!r} exceeded 0.01 s",
            ])

    def test_timeout_keeps_exception_identity_without_retry(self):
        """The re-raised TimeoutExpired is the original object and the command is not retried."""
        args = ["fixture", "argument with spaces"]
        expired = subprocess.TimeoutExpired(args, FIXTURE_TIMEOUT_S)
        stderr = io.StringIO()
        with mock.patch.object(subprocess, "run", side_effect=expired) as process, \
                contextlib.redirect_stderr(stderr), \
                self.assertRaises(subprocess.TimeoutExpired) as raised:
            run_fixture(args)
        self.assertIs(raised.exception, expired)
        self.assertEqual(process.call_count, 1)
        self.assertEqual(stderr.getvalue(),
                         f"FIXTURE TIMEOUT: {self.id()}: {args!r} exceeded {FIXTURE_TIMEOUT_S} s\n")

    def test_success_and_assertion_failure_have_no_timeout_marker(self):
        """Success and ordinary assertion failures print no fixture timeout marker."""
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            for data in (None, b"fixture input"):
                result = command(ROOT, sys.executable, "-c",
                                 "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())",
                                 data=data)
                self.assertEqual(result.stdout, b"" if data is None else data)
                self.assertEqual(result.returncode, 0)
            args = (sys.executable, "-c", "print('fixture failure'); raise SystemExit(7)")
            self.assertEqual(command(ROOT, *args, ok=False).returncode, 7)
            with self.assertRaisesRegex(AssertionError, "fixture failure"):
                command(ROOT, *args)
        self.assertEqual(stderr.getvalue(), "")



def race_detector_available():
    """Report whether `go test -race` can build here, and why not when it cannot.

    The race detector needs cgo and a host C toolchain. On a Windows box without gcc every race
    leg fails to build, so the harness self-tests could never pass there -- and those tests run
    precisely when `.config/lefthook/` changes, which is exactly what a contributor fixing Windows
    support has to touch. The gate could not be repaired from the platform it was broken on.

    Skipping is reported rather than silent. A skipped race leg that reads as a pass would be the
    same defect this repository keeps finding elsewhere: an unexamined thing certified as clean.
    CI runs on Linux with cgo, so coverage is not lost, only deferred to where it can run.
    """
    if os.environ.get("CGO_ENABLED") == "0":
        return False, "CGO_ENABLED=0"
    try:
        enabled = subprocess.run(["go", "env", "CGO_ENABLED"], capture_output=True, text=True,
                                 timeout=30, check=False).stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, f"go env unavailable: {error}"
    if enabled == "0":
        return False, "go env CGO_ENABLED=0"
    # CGO_ENABLED defaults to 1 whether or not a compiler exists, so it alone reported the race
    # detector available on a Windows host without gcc, and every race leg then failed to build.
    # The compiler go would invoke is what the answer actually depends on.
    try:
        compiler = subprocess.run(["go", "env", "CC"], capture_output=True, text=True,
                                  timeout=30, check=False).stdout.strip()
    except (OSError, subprocess.TimeoutExpired) as error:
        return False, f"go env unavailable: {error}"
    if not compiler or shutil.which(compiler.split()[0]) is None:
        return False, f"C compiler {compiler or '(unset)'!r} not found"
    return True, ""


def skip_without_race_detector(test):
    """Skip one test when the race detector cannot build, naming the reason."""
    available, reason = race_detector_available()
    if not available:
        test.skipTest(f"race detector unavailable ({reason}); CI runs these legs on Linux with cgo")


# Disposable fixture signer; calls the engine writer, never the workstation key loader.
RECEIPT_SIGNER = '''package main
import (
    "crypto/ed25519"
    "encoding/hex"
    "fmt"
    "os"
    "github.com/cordanaLLM/praetor/internal/lockdown"
    "github.com/cordanaLLM/praetor/internal/util"
)
// main signs fixture receipts with a disposable key and reports failures without panic.
func main() {
    seed := make([]byte, ed25519.SeedSize)
    if len(os.Args) > 3 && os.Args[3] == "foreign" { seed[0] = 1 }
    key := ed25519.NewKeyFromSeed(seed)
    if len(os.Args) == 1 {
        fmt.Println(hex.EncodeToString(key[ed25519.SeedSize:]))
        return
    }
    command := util.GateReceiptCommand
    if os.Args[3] != "gate" && os.Args[3] != "foreign" { command = "another command" }
    output := lockdown.GateOutputVersion + "\\n" + lockdown.WorktreeCleanLine(os.Args[4] == "clean") + "\\n"
    race, err := fixtureRaceOutput(os.Args[5:])
    if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
    output += race
    receipt, err := lockdown.CreateReceipt(command, 0, []byte(output), os.Args[2], "fixture/repo", key)
    if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
    err = lockdown.SaveReceiptFile(os.Args[1], &lockdown.ReceiptFile{ExecutionReceipt: *receipt, GateOutput: output}, 0o600)
    if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
}

// fixtureRaceOutput renders explicit scopes or historical unscoped race stages.
func fixtureRaceOutput(args []string) (string, error) {
    if len(args) == 0 { return "", nil }
    output, status, reason := "", "passed", "fixture race tests"
    if args[0] != "unscoped" {
        packages, err := util.ParseRacePackages(args[0])
        if err != nil { return "", err }
        output = lockdown.RacePackagesLine(packages) + "\\n"
        reason = lockdown.RacePackagesReason(packages)
        if len(packages) == 0 { status, reason = "not_applicable", lockdown.NoAffectedGoPackage }
    }
    if len(args) == 3 { status, reason = args[1], args[2] }
    return output + "stage\\t" + lockdown.RaceStageName + "\\t" + status + "\\t" + reason + "\\n", nil
}
'''


class PushedReceipt(unittest.TestCase):
    """Exercise signed receipt reuse without hooks or workstation signing keys."""

    @classmethod
    def setUpClass(cls):
        """Build the engine CLI and a fixture signer once; the signer holds a disposable test key only."""
        scratch = ROOT / ".tmp"
        scratch.mkdir(exist_ok=True)
        cls.build = tempfile.TemporaryDirectory(prefix="receipt-build-", dir=scratch)
        cls.addClassCleanup(cls.build.cleanup)
        root = Path(cls.build.name)
        cls.binary = root / Path(PRAETORCTL).name
        cls.signer = root / ("signer.exe" if os.name == "nt" else "signer")
        source = root / "main.go"
        # Only fixture material: no LoadSigningKey or workstation credential lookup.
        source.write_text(RECEIPT_SIGNER, encoding="utf-8")
        for output, target in ((cls.binary, "./cmd/standardsctl"), (cls.signer, str(source))):
            subprocess.run(["go", "build", "-o", str(output), target], cwd=ROOT,
                           check=True, timeout=180)
        cls.public_key = subprocess.check_output([str(cls.signer)], timeout=30).decode().strip()

    def setUp(self):
        """Create a two-commit fixture repository pinning the fixture signer's public key."""
        self.temp = tempfile.TemporaryDirectory(prefix="receipt-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.env = {key: value for key, value in os.environ.items() if not key.upper().startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Receipt Fixture")
        self.git("config", "user.email", "receipt@example.invalid")
        (self.repo / ".standards.yaml").write_text(
            f'receipt:\n  public_key: "{self.public_key}"\n', encoding="utf-8")
        (self.repo / "value.txt").write_text("parent\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "chore: parent fixture")
        self.parent = self.git("rev-parse", "HEAD").decode().strip()
        (self.repo / "value.txt").write_text("head\n", encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "chore: head fixture")
        self.head = self.git("rev-parse", "HEAD").decode().strip()
        self.receipt = self.repo / ".git/praetor-receipts" / (self.head + ".json")
        self.receipt.parent.mkdir()

    def git(self, *args):
        """Run local Git with all inherited Git settings isolated from the fixture."""
        return subprocess.check_output(["git", *args], cwd=self.repo, env=self.env,
                                       stderr=subprocess.STDOUT, timeout=30)

    def mint(self, head=None, command="gate", clean="clean", scope=None, status=None, reason="fixture race tests"):
        """Sign fixture output with the engine's receipt writer and a disposable test key."""
        args = [str(self.signer), str(self.receipt), head or self.head, command, clean]
        if status is not None:
            args += [scope or "unscoped", status, reason]
        elif scope is not None:
            args += [scope]
        subprocess.run(args, env=self.env, check=True, timeout=30)

    def check_snapshot(self, reused, packages=()):
        """Keep file and auxiliary checks observable while replacing the expensive gate."""
        def process(argv, **kwargs):
            """Route verify-receipt to the freshly built engine; every other command runs as the hook would."""
            if "forge" in argv and "verify-receipt" in argv:
                argv = [str(self.binary), *argv[argv.index("forge"):]]
            return common.run(argv, **kwargs)

        with contextlib.chdir(self.repo), mock.patch.dict(os.environ, self.env, clear=True), \
                mock.patch("hooks.run", side_effect=process), \
                mock.patch("hooks.file_checks") as files, \
                mock.patch("checks.tool_module_check") as modules, \
                mock.patch("checks.go_packages", return_value=list(packages)), \
                mock.patch("checks.source_commands", return_value=[["lint"]]) as source, \
                mock.patch("checks.governance_commands", return_value=[["go", "run", "cli", "audit"]]), \
                mock.patch("checks.parallel") as auxiliary, \
                mock.patch("checks.run", return_value=b""), \
                mock.patch("checks.run_full_gate", return_value=False) as gate, \
                mock.patch("sys.stdout", new_callable=io.StringIO) as output:
            with hooks.snapshot(self.head) as directory:
                hooks.check_pushed_snapshot(self.head, self.parent, "strict", ["value.txt"], directory)
            files.assert_called_once()
            modules.assert_called_once()
            self.assertEqual(auxiliary.call_count, 3 if packages else 2)
            if packages:
                source.assert_called_once()
            self.assertEqual(gate.call_count, 0 if reused else 1)
            message = (f"receipt verified for {self.head}: gate skipped" if reused else
                       f"no verified receipt for {self.head}: full gate")
            self.assertIn(message, output.getvalue())

    def test_pushed_receipt_exact_head_and_tree(self):
        """A receipt for the exact pushed head skips only the gate, even with a dirty operator checkout."""
        self.mint()
        # The operator checkout is dirty; only the exported pushed head is certified.
        (self.repo / "value.txt").write_text("uncommitted\n", encoding="utf-8")
        self.check_snapshot(reused=True)
        self.assertEqual((self.repo / "value.txt").read_text(), "uncommitted\n")

    def test_pushed_receipt_parent_head_runs_full_gate(self):
        """A receipt minted for the parent commit does not certify the pushed head."""
        self.mint(head=self.parent)
        self.check_snapshot(reused=False)

    def test_pushed_receipt_tampered_field_or_signature_runs_full_gate(self):
        """A tampered field or signature fails verification and leaves the full gate."""
        for field in ("repository", "signature", "gate_output"):
            with self.subTest(field=field):
                self.mint()
                receipt = json.loads(self.receipt.read_text())
                if field == "signature":
                    prefix = "00" if receipt[field][:2] != "00" else "01"
                    receipt[field] = prefix + receipt[field][2:]
                else:
                    receipt[field] = "tampered"
                self.receipt.write_text(json.dumps(receipt), encoding="utf-8")
                self.check_snapshot(reused=False)

    def test_pushed_receipt_other_command_runs_full_gate(self):
        """A receipt from another command than the gate is not reused."""
        self.mint(command="other")
        self.check_snapshot(reused=False)

    def test_pushed_receipt_unpinned_signer_runs_full_gate(self):
        """A receipt signed by a key the manifest does not pin is not reused."""
        self.mint(command="foreign")
        self.check_snapshot(reused=False)

    def test_pushed_receipt_unavailable_verifier_runs_full_gate(self):
        """A verifier that cannot start leaves the full gate mandatory."""
        self.mint()
        with mock.patch("hooks.praetorctl_path", side_effect=OSError("fixture verifier unavailable")):
            self.check_snapshot(reused=False)

    def test_pushed_receipt_checkpoint_keeps_checkpoint_checks(self):
        """Checkpoint pushes keep their own checks and never consult a receipt."""
        self.mint()
        with contextlib.chdir(self.repo), mock.patch.dict(os.environ, self.env, clear=True), \
                mock.patch("hooks.file_checks") as files, \
                mock.patch("hooks.checkpoint_checks") as checkpoint, \
                mock.patch("hooks.verified_pushed_receipt") as receipt:
            with hooks.snapshot(self.head) as directory:
                hooks.check_pushed_snapshot(self.head, self.parent, "checkpoint", ["value.txt"], directory)
            files.assert_called_once()
            checkpoint.assert_called_once()
            receipt.assert_not_called()

    def test_pushed_receipt_different_scanned_tree_runs_full_gate(self):
        """A receipt whose signed clean-tree record is not clean is not reused."""
        self.mint(clean="dirty")
        self.check_snapshot(reused=False)

    def test_pushed_receipt_missing_or_malformed_runs_full_gate(self):
        """No receipt, or an unreadable one, runs the full gate."""
        self.check_snapshot(reused=False)
        self.receipt.write_text("{broken", encoding="utf-8")
        self.check_snapshot(reused=False)

    def test_pushed_receipt_race_scope_must_cover_this_push(self):
        """The receipt's race scope must be full or equal to this push's affected packages."""
        for scope, packages, reused in (("none", (), True),
                                        ("./...", ("example.test/affected",), True),
                                        ("example.test/affected", ("example.test/affected",), True),
                                        ("none", ("example.test/affected",), False),
                                        ("example.test/other", ("example.test/affected",), False)):
            with self.subTest(scope=scope, packages=packages):
                self.mint(scope=scope)
                self.check_snapshot(reused=reused, packages=packages)

    def test_pushed_receipt_nonpassing_race_stage_runs_full_gate(self):
        """Affected packages require passed race tests, even with an unscoped or full-scope receipt."""
        for scope in (None, "./..."):
            for status in ("skipped", "not_applicable"):
                with self.subTest(scope=scope, status=status):
                    reason = "race detector unavailable"
                    if scope is not None:
                        reason += "; " + "race packages: ./...; affected Go packages supplied explicitly"
                    self.mint(scope=scope, status=status, reason=reason)
                    self.check_snapshot(reused=False, packages=("example.test/affected",))

    def test_pushed_receipt_nonpassing_race_stage_with_no_affected_packages(self):
        """No affected Go package preserves unscoped and full-scope reuse regardless of race execution."""
        for scope in (None, "./..."):
            for status in ("skipped", "not_applicable"):
                with self.subTest(scope=scope, status=status):
                    reason = "race detector unavailable"
                    if scope is not None:
                        reason += "; " + "race packages: ./...; affected Go packages supplied explicitly"
                    self.mint(scope=scope, status=status, reason=reason)
                    self.check_snapshot(reused=True)

    def test_pushed_receipt_unscoped_passed_race_stage(self):
        """An unscoped receipt certifying passed race tests covers affected Go packages."""
        self.mint(status="passed")
        self.check_snapshot(reused=True, packages=("example.test/affected",))

    def test_pushed_receipt_signer_errors_are_nonzero(self):
        """Invalid scopes and unwritable receipt destinations fail checked signer calls without panic."""
        for destination, scope in ((self.receipt, "../outside"), (self.receipt.parent, "none")):
            with self.subTest(destination=destination, scope=scope):
                with self.assertRaises(subprocess.CalledProcessError) as failure:
                    subprocess.run([str(self.signer), str(destination), self.head, "gate", "clean", scope],
                                   env=self.env, check=True, capture_output=True, text=True, timeout=30)
                self.assertEqual(failure.exception.returncode, 1)
                self.assertTrue(failure.exception.stderr.strip())
                self.assertNotIn("panic:", failure.exception.stderr)

    def test_pushed_receipt_snapshot_tree_mismatch_runs_full_gate(self):
        """A snapshot tree that differs from the pushed tree is not reused."""
        self.mint()
        parent_tree = self.git("rev-parse", self.parent + "^{tree}")
        def wrong_tree(*args, **kwargs):
            """Report the parent's tree for the pushed head so the snapshot tree check must refuse."""
            if args == ("--no-replace-objects", "rev-parse", self.head + "^{tree}"):
                return parent_tree
            return common.git(*args, **kwargs)
        with mock.patch("hooks.git", side_effect=wrong_tree):
            self.check_snapshot(reused=False)

    def test_pushed_receipt_dirty_snapshot_runs_full_gate(self):
        """A dirty exported snapshot fails the gate's clean-tree precondition."""
        self.mint()
        original = hooks.snapshot

        @contextlib.contextmanager
        def dirty_tree(head):
            """Yield the exported snapshot with one tracked file changed."""
            with original(head) as directory:
                (directory / "value.txt").write_text("different tree\n", encoding="utf-8")
                yield directory

        with mock.patch("hooks.snapshot", side_effect=dirty_tree):
            self.check_snapshot(reused=False)

    def test_pushed_receipt_ignored_subtractive_input_runs_full_gate(self):
        """An ignored subtractive input fails the clean-tree precondition."""
        self.mint()
        original = hooks.snapshot

        @contextlib.contextmanager
        def ignored_input(head):
            """Yield the exported snapshot with an ignored, untracked subtractive input."""
            with original(head) as directory:
                (directory / ".git/info/exclude").write_text("/.gosec.json\n", encoding="utf-8")
                (directory / ".gosec.json").write_text("{}\n", encoding="utf-8")
                yield directory

        with mock.patch("hooks.snapshot", side_effect=ignored_input):
            self.check_snapshot(reused=False)

    def test_stale_tracking_tip_cannot_hide_new_ref_from_scanner(self):
        """A usable receipt and stale tracking tip must not suppress the real history scan."""
        destination = self.repo / ".git/destination.git"
        self.git("clone", "--bare", "--quiet", ".", str(destination))
        self.git("--git-dir", str(destination), "update-ref", "refs/heads/main", self.parent)
        self.git("remote", "add", "origin", str(destination))
        self.git("update-ref", "refs/remotes/origin/main", self.head)
        marker_commit = self.head
        pin_fixture_scanner(self.repo)
        (self.repo / ".gitleaks.toml").write_text(
            '[[rules]]\nid="marker"\ndescription="inert test"\nregex="h[e]ad"\n', encoding="utf-8", newline="\n")
        (self.repo / "value.txt").write_text("parent\n", encoding="utf-8", newline="\n")
        self.git("add", "go.mod", "tools/go", ".gitleaks.toml", "value.txt")
        self.git("commit", "-qm", "chore: pin scanner policy")
        self.head = self.git("rev-parse", "HEAD").decode().strip()
        self.git("update-ref", "refs/remotes/origin/main", self.head)
        self.receipt = self.receipt.parent / (self.head + ".json")
        self.mint()
        self.check_snapshot(reused=True)
        (self.repo / ".gitleaks.toml").write_text(
            '[[rules]]\nid="ignored"\ndescription="inert test"\nregex="unmatched"\n', encoding="utf-8", newline="\n")
        protocol = f"HEAD {self.head} refs/heads/new {'0' * 40}\n"
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.chdir(self.repo))
            stack.enter_context(mock.patch.dict(os.environ, self.env, clear=True))
            stack.enter_context(mock.patch("hooks.sys.stdin", io.StringIO(protocol)))
            stack.enter_context(mock.patch("hooks.praetorctl_path", return_value=str(self.binary)))
            for name in ("guard", "verify_live_state", "check_private_history", "check_refactor_range",
                         "check_docstring_range", "check_merge_range", "check_commit_message_range",
                         "check_signature_range", "check_whitespace_range"):
                stack.enter_context(mock.patch("hooks." + name))
            snapshot_check = stack.enter_context(mock.patch("hooks.check_pushed_snapshot"))
            with self.assertRaisesRegex(HookError, "exited 3"):
                pre_push("origin")
            snapshot_check.assert_not_called()
            # The same marker is now exclusively in the advertised history.
            self.git("--git-dir", str(destination), "update-ref", "refs/heads/main", marker_commit)
            scanned = stack.enter_context(mock.patch("hooks.check_outgoing_secrets", wraps=hooks.check_outgoing_secrets))
            with mock.patch("hooks.sys.stdin", io.StringIO(protocol)):
                pre_push("origin")
            scanned.assert_called_once_with(marker_commit, self.head, mock.ANY)
            snapshot_check.assert_not_called()

    def test_outgoing_secrets_checked_before_empty_diff_or_receipt(self):
        """A new ref, a fast-forward and a checkpoint with no net diff all need the history check."""
        for destination, old, base in (("main", self.parent, self.parent), ("new", "0" * 40, None),
                                       ("checkpoint/test", "0" * 40, self.parent)):
            protocol = f"HEAD {self.head} refs/heads/{destination} {old}\n"
            with self.subTest(destination=destination), contextlib.ExitStack() as stack:
                stack.enter_context(contextlib.chdir(self.repo))
                stack.enter_context(mock.patch.dict(os.environ, self.env, clear=True))
                stack.enter_context(mock.patch("hooks.sys.stdin", io.StringIO(protocol)))
                stack.enter_context(mock.patch("hooks.push_base", return_value=base))
                for name in ("guard", "verify_live_state", "check_private_history", "check_refactor_range",
                             "check_docstring_range", "check_merge_range", "check_commit_message_range",
                             "check_signature_range", "check_whitespace_range", "changed", "paths"):
                    stack.enter_context(mock.patch("hooks." + name, return_value=[]))
                scan = stack.enter_context(mock.patch("hooks.check_outgoing_secrets", side_effect=HookError("blocked")))
                with self.assertRaisesRegex(HookError, "blocked"):
                    pre_push("origin")
                scan.assert_called_once_with(None if old == "0" * 40 else old, self.head, mock.ANY)

    def test_multi_ref_before_source_checks(self):
        """A finding on a later update stops the whole push before any source checks."""
        protocol = (f"HEAD {self.head} refs/heads/one {self.parent}\n"
                    f"HEAD {self.head} refs/heads/duplicate {self.parent}\n"
                    f"HEAD {self.head} refs/heads/two {'0' * 40}\n")
        with contextlib.ExitStack() as stack:
            stack.enter_context(contextlib.chdir(self.repo))
            stack.enter_context(mock.patch.dict(os.environ, self.env, clear=True))
            stack.enter_context(mock.patch("hooks.sys.stdin", io.StringIO(protocol)))
            stack.enter_context(mock.patch("hooks.push_base", return_value=self.parent))
            for name in ("guard", "verify_live_state", "check_private_history", "check_docstring_range",
                         "check_merge_range", "check_commit_message_range", "check_signature_range",
                         "check_whitespace_range"):
                stack.enter_context(mock.patch("hooks." + name))
            scan = stack.enter_context(mock.patch("hooks.check_outgoing_secrets", side_effect=[None, HookError("blocked")]))
            source = stack.enter_context(mock.patch("hooks.check_pushed_snapshot"))
            refactor = stack.enter_context(mock.patch("hooks.check_refactor_range"))
            with self.assertRaisesRegex(HookError, "blocked"):
                pre_push("origin")
            self.assertEqual([call.args[0] for call in scan.call_args_list], [self.parent, None])
            source.assert_not_called()
            refactor.assert_not_called()
            scan.reset_mock(side_effect=True)
            with mock.patch("hooks.sys.stdin", io.StringIO(protocol)):
                pre_push("origin")
            self.assertEqual([call.args[0] for call in scan.call_args_list], [self.parent, None])
            source.assert_called_once()
            refactor.assert_called_once_with(self.parent, self.head)


    def test_pre_push_whitespace_preserves_crlf_and_refuses_trailing_spaces(self):
        """Raw CRLF passes; a space before either LF or CRLF fails before snapshot checks."""
        for content, refused in ((b"clean CRLF\r\n", False),
                                 (b"trailing space \n", True),
                                 (b"trailing space \r\n", True)):
            with self.subTest(content=content):
                base = self.git("rev-parse", "HEAD").decode().strip()
                (self.repo / "value.txt").write_bytes(content)
                self.git("commit", "-qam", "chore: plant line ending fixture")
                head = self.git("rev-parse", "HEAD").decode().strip()
                self.assertEqual(self.git("show", head + ":value.txt"), content)
                protocol = f"refs/heads/main {head} refs/heads/main {base}\n"
                with contextlib.ExitStack() as stack:
                    stack.enter_context(contextlib.chdir(self.repo))
                    stack.enter_context(mock.patch.dict(os.environ, self.env, clear=True))
                    stack.enter_context(mock.patch("hooks.sys.stdin", io.StringIO(protocol)))
                    for name in ("guard", "verify_live_state", "check_private_history",
                                 "check_outgoing_secrets",
                                 "check_refactor_range", "check_docstring_range", "check_merge_range",
                                 "check_commit_message_range", "check_signature_range"):
                        stack.enter_context(mock.patch("hooks." + name))
                    snapshot_check = stack.enter_context(mock.patch("hooks.check_pushed_snapshot"))
                    if refused:
                        with self.assertRaisesRegex(HookError, "trailing whitespace"):
                            pre_push("origin")
                        snapshot_check.assert_not_called()
                    else:
                        pre_push("origin")
                        snapshot_check.assert_called_once()

    def test_pre_push_receipt_keeps_range_checks_and_rejects_hidden_text_defects(self):
        """Whitespace and conflict markers in any pushed commit fail the push even with a valid tip receipt."""
        for defect, diagnostic in (("bad trailing space \n", "trailing whitespace"),
                                   ("<<<<<<< fixture\n", "leftover conflict marker")):
            with self.subTest(defect=defect):
                base = self.git("rev-parse", "HEAD").decode().strip()
                (self.repo / "value.txt").write_text(defect, encoding="utf-8")
                self.git("commit", "-qam", "chore: plant historical text defect")
                (self.repo / "value.txt").write_text("clean tip\n", encoding="utf-8")
                self.git("commit", "-qam", "chore: remove tip defect")
                head = self.git("rev-parse", "HEAD").decode().strip()
                self.receipt = self.receipt.parent / (head + ".json")
                self.mint(head=head)
                protocol = f"refs/heads/main {head} refs/heads/main {base}\n"
                with contextlib.ExitStack() as stack:
                    stack.enter_context(contextlib.chdir(self.repo))
                    stack.enter_context(mock.patch.dict(os.environ, self.env, clear=True))
                    stack.enter_context(mock.patch("hooks.sys.stdin", io.StringIO(protocol)))
                    for name in ("guard", "verify_live_state", "check_refactor_range",
                                 "check_docstring_range", "check_merge_range", "check_signature_range"):
                        stack.enter_context(mock.patch("hooks." + name))
                    scan = stack.enter_context(mock.patch("hooks.check_outgoing_secrets"))
                    private = stack.enter_context(mock.patch("hooks.check_private_history"))
                    messages = stack.enter_context(mock.patch("hooks.check_commit_message_range"))
                    snapshot_check = stack.enter_context(mock.patch("hooks.check_pushed_snapshot"))
                    with self.assertRaisesRegex(HookError, diagnostic):
                        pre_push("origin")
                    scan.assert_called_once_with(base, head, mock.ANY)
                    private.assert_called_once_with(head, base)
                    messages.assert_called_once_with(base, head, remote="origin")
                    snapshot_check.assert_not_called()


def pin_fixture_scanner(repo):
    """Include the pinned scanner in the pushed snapshot as well as the checkout."""
    (repo / "go.mod").write_text("module example.test/fixture\n", encoding="utf-8", newline="\n")
    tools = repo / "tools/go"
    tools.mkdir(parents=True)
    for name in ("go.mod", "go.sum"):
        shutil.copyfile(ROOT / "tools/go" / name, tools / name)


class GitHooks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cli_temp = tempfile.TemporaryDirectory(prefix="praetor-hook-cli-")
        cls.addClassCleanup(cls.cli_temp.cleanup)
        cls.binary = Path(cls.cli_temp.name) / Path(PRAETORCTL).name
        command(ROOT, "go", "build", "-o", str(cls.binary), "./cmd/standardsctl")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="praetor-hook-test-")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name) / "repo"
        self.initialize_repo()

    def initialize_repo(self, initial_files=()):
        """Create the fixture repository: git init on main, a test identity, the hook folders and initial_files."""
        self.repo.mkdir()
        command(self.repo, "git", "init", "-q", "-b", "main")
        command(self.repo, "git", "config", "user.name", "Hook Test")
        command(self.repo, "git", "config", "user.email", "hook@example.test")
        for path in (".config/lefthook", ".config/agent/hooks"):
            shutil.copytree(ROOT / path, self.repo / path)
        shutil.copy(ROOT / "lefthook.yml", self.repo / "lefthook.yml")
        # Fixture policy self-tests are data, not another recursive full suite.
        for self_test in ("test_hooks.py", "test_checkpoint.py", "test_security_scope.py", "test_race_packages.py"):
            (self.repo / f".config/lefthook/scripts/{self_test}").write_text(
                'print("fixture hook self-tests passed")\n', newline="\n")
        (self.repo / "README.md").write_text("# Fixture\n", newline="\n")
        pin_fixture_scanner(self.repo)
        for name, content in initial_files:
            self.write(name, content, stage=False)
        command(self.repo, "git", "add", ".")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "chore: initialize fixture")
        self.initialize_state()
        command(self.repo, "lefthook", "install")

    def initialize_state(self):
        (self.repo / "bin").mkdir()
        os.link(self.binary, self.repo / PRAETORCTL)
        (self.repo / ".git/info/exclude").write_text("/bin/\n/.workingdir/\n/Makefile\n")
        (self.repo / "Makefile").write_text(f"hook-cli:\n\t@test -x {PRAETORCTL}\n")
        command(self.repo, cli_path(self.repo), "state", "init", ".")
        command(self.repo, cli_path(self.repo), "state", "sync", ".")

    def write(self, name, data, stage=True):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        # Fixture content is the bytes given. Text mode on Windows writes CRLF, which git diff
        # --check reports as trailing whitespace before the check a test targets can run.
        path.write_text(data, newline="\n")
        if stage:
            command(self.repo, "git", "add", "--", name)

    def assertMissingMakeTarget(self, result, target):
        # GNU make quotes the missing target differently per build: 4.x prints
        # 'state-audit', while the make 3.81 macOS still ships prints `state-audit'.
        # The property under test is that the hook surfaced make's refusal, not which
        # quoting the platform's make chose, so match the message and the target
        # separately.
        output = result.stdout + result.stderr
        self.assertIn(b"No rule to make target", output, output)
        self.assertIn(target.encode(), output, output)

    def hook(self, name="pre-commit", *args, data=None, maintain_state=True):
        # Path arguments are given as git gives them to hooks, with forward slashes. Lefthook on
        # Windows substitutes arguments into `sh -c "..."`, and a backslashed native path there
        # left an unterminated quote, so the message hooks failed before running -- and the
        # negative message cases passed for that reason alone.
        if maintain_state and name in {"pre-commit", "pre-push", "commit-msg"}:
            command(self.repo, cli_path(self.repo), "state", "sync", ".")
        return command(self.repo, "lefthook", "run", name, *args, data=data, ok=False)

    def test_no_variable_takes_a_hook_job_off_its_interpreter_or_its_make(self):
        # PRAETOR_PYTHON and PRAETOR_MAKE once named the programs a job started, so a value
        # naming anything that exits 0 passed every gate without running it. Both are plain
        # variables now: the commit-msg job still judges the message and the pre-commit job
        # still runs the hook-cli target, which this fixture makes fail.
        skipped = {"PRAETOR_PYTHON": "true", "PRAETOR_MAKE": "true"}
        message = self.repo / "message.txt"
        message.write_text("bad subject\n")
        with mock.patch.dict(os.environ, skipped):
            refused = self.hook("commit-msg", message.as_posix())
        self.assertNotEqual(refused.returncode, 0, refused.stdout + refused.stderr)
        self.assertIn(b"Commit subject must be", refused.stdout + refused.stderr)
        self.write("README.md", "# Staged\n")
        with mock.patch.dict(os.environ, skipped):
            passed = self.hook()
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertIn(b"Index: 1 changed paths checked", passed.stdout + passed.stderr)
        (self.repo / "Makefile").write_text("hook-cli:\n\t@exit 3\n")
        with mock.patch.dict(os.environ, skipped):
            built = self.hook()
        self.assertNotEqual(built.returncode, 0, built.stdout + built.stderr)
        # GNU Make names the target whose recipe failed: the target ran.
        self.assertIn(b"hook-cli] Error 3", built.stdout + built.stderr)

    @unittest.skipIf(os.name == "nt", POSIX_STUB)
    def test_a_hook_job_refuses_stand_ins_for_its_interpreter_and_its_make(self):
        # A program that exits 0 is neither Python nor GNU Make. First on PATH under every
        # candidate name, it must fail the job as a missing dependency, never pass it.
        self.write("README.md", "# Staged\n")
        with tempfile.TemporaryDirectory(prefix="praetor-stand-in-") as temp:
            shadowed = os.pathsep.join([temp, os.environ["PATH"]])
            for names, missing in (
                    (toolchain.MAKE_CANDIDATES, b"praetor hooks: missing dependency: GNU Make"),
                    (toolchain.PYTHON_CANDIDATES,
                     b"praetor hooks: missing dependency: no Python 3.10 or newer interpreter")):
                for candidate in names:
                    stand_in(Path(temp), candidate[0], "exit 0\n")
                with self.subTest(names=names), mock.patch.dict(os.environ, {"PATH": shadowed}):
                    refused = self.hook()
                    self.assertNotEqual(refused.returncode, 0, refused.stdout + refused.stderr)
                    self.assertIn(missing, refused.stdout + refused.stderr)
                    self.assertNotIn(b"changed paths checked", refused.stdout + refused.stderr)

    def test_docs_commit_preserves_unstaged_and_untracked_files(self):
        self.write("README.md", "# Intended\n")
        self.write("README.md", "# Unstaged\n", stage=False)
        self.write("private scratch.txt", "keep me\n", stage=False)
        before = command(self.repo, "git", "diff", "--cached", "--binary").stdout
        checked = self.hook()
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertEqual(before, command(self.repo, "git", "diff", "--cached", "--binary").stdout)
        result = command(self.repo, "git", "commit", "-s", "-m", "docs: add staged text")
        self.assertIn(b"Index: 1 changed paths checked", result.stdout + result.stderr)
        self.assertIn(STATE_VERIFIED, result.stdout + result.stderr)
        self.assertIn(b"Dedupe review due", result.stdout + result.stderr)
        self.assertEqual(command(self.repo, "git", "show", "HEAD:README.md").stdout, b"# Intended\n")
        self.assertEqual((self.repo / "README.md").read_text(), "# Unstaged\n")
        self.assertTrue((self.repo / "private scratch.txt").exists())
        self.assertTrue((self.repo / ".workingdir/STATE.md").is_file())
        command(self.repo, cli_path(self.repo), "state", "sync", "--verify", ".")

    def test_staged_python_failure_cannot_be_hidden_by_worktree_fix(self):
        self.write("bad name 'quoted'.py", "def invalid(:\n")
        self.write("bad name 'quoted'.py", "value = 1\n", stage=False)
        result = self.hook()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"invalid syntax", result.stdout + result.stderr)

    def test_forced_private_state_staging_blocks_commit_without_reading_content(self):
        self.write(".gitignore", "/.workingdir/\n")
        self.write(".workingdir/docs/cluster.json", "not JSON: PRIVATE_FIXTURE\n", stage=False)
        command(self.repo, "git", "add", "-f", "--", ".workingdir/docs/cluster.json")
        before = command(self.repo, "git", "rev-parse", "HEAD").stdout
        result = command(self.repo, "git", "commit", "-s", "-m", "docs: accidental private guide", ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"Private .workingdir content must stay untracked", result.stdout + result.stderr)
        self.assertNotIn(b"PRIVATE_FIXTURE", result.stdout + result.stderr)
        self.assertEqual(before, command(self.repo, "git", "rev-parse", "HEAD").stdout)
        self.assertEqual((self.repo / ".workingdir/docs/cluster.json").read_text(),
                         "not JSON: PRIVATE_FIXTURE\n")

    def test_untracking_legacy_private_state_keeps_local_file_and_allows_commit(self):
        self.repo = Path(self.temp.name) / "legacy"
        self.initialize_repo(((".workingdir/docs/cluster.md", "private fixture\n"),))
        self.write(".gitignore", "/.workingdir/\n")
        command(self.repo, "git", "rm", "--cached", "--", ".workingdir/docs/cluster.md")
        result = command(self.repo, "git", "commit", "-s", "-m", "chore: keep state private")
        self.assertIn(b"Index: 2 changed paths checked", result.stdout + result.stderr)
        self.assertEqual(command(self.repo, "git", "ls-files", ".workingdir").stdout, b"")
        self.assertEqual((self.repo / ".workingdir/docs/cluster.md").read_text(), "private fixture\n")

    def test_private_gitlinks_block_commit_before_snapshot_export(self):
        for index, name in enumerate((".workingdir", ".workingdir/submodule")):
            with self.subTest(name=name):
                self.repo = Path(self.temp.name) / f"gitlink-{index}"
                self.initialize_repo()
                if name == ".workingdir":
                    shutil.rmtree(self.repo / ".workingdir")
                head = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
                command(self.repo, "git", "clone", "-q", str(self.repo), str(self.repo / name))
                command(self.repo, "git", "update-index", "--add", "--cacheinfo", f"160000,{head},{name}")
                result = command(self.repo, "git", "commit", "-s", "-m", "chore: private gitlink", ok=False)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(b"Private .workingdir content must stay untracked", result.stdout + result.stderr)
                self.assertEqual(command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip(), head)

    def incoming_private_history(self, legacy=False, gitlink=False, old_topic=False):
        # Simulate commits received from a plain repository that never installed
        # Praetor hooks. The receiving fixture keeps all real hooks enabled.
        external = Path(self.temp.name) / "external"
        remote = Path(self.temp.name) / "remote.git"
        external.mkdir()
        command(external, "git", "init", "-q", "-b", "main")
        command(external, "git", "config", "user.name", "External Fixture")
        command(external, "git", "config", "user.email", "external@example.test")
        pin_fixture_scanner(external)
        if old_topic:
            (external / "README.md").write_text("# Earlier public baseline\n")
            command(external, "git", "add", ".")
            command(external, "git", "commit", "-q", "-s", "-m", "docs: earlier baseline")
            command(external, "git", "branch", "feat/old-topic")
        (external / "README.md").write_text("# External fixture\n")
        if legacy:
            (external / ".workingdir").mkdir()
            (external / ".workingdir/private.txt").write_text("PRIVATE_HISTORY_SENTINEL\n")
        command(external, "git", "add", ".")
        command(external, "git", "commit", "-q", "-s", "-m", "chore: published baseline")
        base = command(external, "git", "rev-parse", "HEAD").stdout.decode().strip()
        command(external, "git", "init", "--bare", "-q", str(remote))
        command(external, "git", "remote", "add", "origin", str(remote))
        command(external, "git", "push", "-q", "origin", "main")
        if old_topic:
            command(external, "git", "push", "-q", "origin", "feat/old-topic")
        if not legacy:
            if gitlink:
                command(external, "git", "update-index", "--add", "--cacheinfo", f"160000,{base},.workingdir")
            else:
                (external / ".workingdir").mkdir()
                (external / ".workingdir/private.txt").write_text("PRIVATE_HISTORY_SENTINEL\n")
                command(external, "git", "add", ".workingdir")
            command(external, "git", "commit", "-q", "-s", "-m", "docs: incoming private content")
        command(external, "git", "rm", "-r", "--cached", "--", ".workingdir")
        command(external, "git", "commit", "-q", "-s", "-m", "chore: remove private tracking")
        head = command(external, "git", "rev-parse", "HEAD").stdout.decode().strip()
        command(self.repo, "git", "remote", "add", "origin", str(remote))
        command(self.repo, "git", "fetch", "-q", "origin")
        if old_topic:
            command(self.repo, "git", "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
        command(self.repo, "git", "fetch", "-q", str(external), "main")
        return remote, base, head

    def test_public_snapshot_initializes_private_state_before_flavor_and_gate(self):
        public = Path(self.temp.name) / "snapshot-source"
        public.mkdir()
        command(public, "git", "init", "-q", "-b", "main")
        command(public, "git", "config", "user.name", "Snapshot Fixture")
        command(public, "git", "config", "user.email", "snapshot@example.test")
        # The fixture carries a go.mod and an internal package so it genuinely matches a
        # registered flavor. It previously matched nothing and was classified go-library only by
        # the silent fallback that detection no longer has; the .golangci.yml it already shipped
        # made sense for no other language.
        #
        # lefthook.yml and the ruleset file must parse as non-empty (validYAMLMapping /
        # validJSONObject in internal/flavor/flavor.go reject `{}`: a lefthook.yml or ruleset
        # holding nothing installs or enforces nothing, so it no longer counts as configuration).
        files = {".standards.yaml": "repository: {}\n", ".standards.lock": "version: 1\n",
                 "go.mod": "module fixture\n\ngo 1.25\n", "internal/doc.go": "package internal\n",
                 ".golangci.yml": "version: '2'\n", ".github/workflows/ci.yml": "name: fixture\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
                 "lefthook.yml": "pre-commit:\n  commands:\n    fixture: {}\n",
                 ".github/rulesets/main.json": '{"name": "main"}\n',
                 ".gitignore": "/.workingdir/\n",
                 "Makefile": 'state-audit: state-init\n\t"' + str(self.binary) + '" state audit .\n'
                             'state-init:\n\t"' + str(self.binary) + '" state init --if-absent .\n'}
        for name, value in files.items():
            path = public / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value)
        command(public, "git", "add", ".")
        command(public, "git", "commit", "-q", "-s", "-m", "chore: public snapshot fixture")
        private = public / ".workingdir/STATE.md"
        private.parent.mkdir()
        private.write_text("PRIVATE_SNAPSHOT_SENTINEL\n")
        with contextlib.chdir(public), snapshot("HEAD") as directory:
            self.assertFalse((directory / ".workingdir").exists())
            def check_flavor(commands, root):
                for argv in commands:
                    if argv[3:5] == ["flavor", "audit"]:
                        run([str(self.binary), *argv[3:]], cwd=root)
            def check_gate(root, packages):
                run([str(self.binary), "state", "audit", "."], cwd=root)
                return True
            with mock.patch("checks.parallel", side_effect=check_flavor), \
                    mock.patch("checks.run_full_gate", side_effect=check_gate) as gated:
                self.assertTrue(source_checks(directory, [".standards.yaml"], base="HEAD"))
                gated.assert_called_once_with(directory, [])
            self.assertTrue((directory / ".workingdir/OPEN.md").is_file())
            self.assertNotIn("PRIVATE_SNAPSHOT_SENTINEL", (directory / ".workingdir/STATE.md").read_text())
            self.assertEqual(command(directory, "git", "status", "--porcelain").stdout, b"")
            # Existing partial state must not be repaired or permitted into later gates.
            (directory / ".workingdir/OPEN.md").unlink()
            before = {p.name: p.read_bytes() for p in (directory / ".workingdir").iterdir() if p.is_file()}
            with mock.patch("checks.parallel") as scans, mock.patch("checks.run_full_gate") as gated:
                with self.assertRaisesRegex(HookError, "state audit failed"):
                    source_checks(directory, [".standards.yaml"], base="HEAD")
                scans.assert_not_called()
                gated.assert_not_called()
            self.assertEqual(before, {p.name: p.read_bytes() for p in (directory / ".workingdir").iterdir() if p.is_file()})
        self.assertEqual(private.read_text(), "PRIVATE_SNAPSHOT_SENTINEL\n")

    def test_new_branch_push_prefers_remote_default_over_older_topic_for_private_removal(self):
        remote, base, head = self.incoming_private_history(legacy=True, old_topic=True)
        result = command(self.repo, "git", "push", "origin", f"{head}:refs/heads/review/removal")
        self.assertIn(STATE_VERIFIED, result.stdout + result.stderr)
        self.assertEqual((result.stdout + result.stderr).count(f"Push: {head[:12]} checked".encode()), 1)
        self.assertEqual(command(remote, "git", "rev-parse", "refs/heads/review/removal").stdout.decode().strip(), head)
        self.assertEqual(command(remote, "git", "rev-parse", "refs/heads/main").stdout.decode().strip(), base)
        self.assertEqual(command(remote, "git", "ls-tree", "-r", "--name-only", head, "--", ".workingdir").stdout, b"")

    def test_new_branch_default_baseline_rejects_new_private_add_then_delete(self):
        remote, base, head = self.incoming_private_history(old_topic=True)
        result = command(self.repo, "git", "push", "origin", f"{head}:refs/heads/review/private", ok=False)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(b"Private .workingdir content must stay untracked", result.stdout + result.stderr)
        self.assertNotIn(b"PRIVATE_HISTORY_SENTINEL", result.stdout + result.stderr)
        self.assertEqual(command(remote, "git", "for-each-ref", "refs/heads/review/private").stdout, b"")
        self.assertEqual(command(remote, "git", "rev-parse", "refs/heads/main").stdout.decode().strip(), base)

    def test_missing_vendored_push_script_rejects_actual_push(self):
        remote, _, head = self.incoming_private_history(legacy=True, old_topic=True)
        (self.repo / ".config/lefthook/pre-push/pushed-checks.sh").unlink()
        result = command(self.repo, "git", "push", "origin", f"{head}:refs/heads/review/removal", ok=False)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(b"script does not exist", result.stdout + result.stderr)
        self.assertEqual(command(remote, "git", "for-each-ref", "refs/heads/review/removal").stdout, b"")

    def test_real_push_rejects_private_add_then_delete_in_requested_history(self):
        remote, base, head = self.incoming_private_history()
        self.write("README.md", "# Unstaged unrelated content\n", stage=False)
        for destination in ("refs/heads/main", "refs/heads/checkpoint/private"):
            result = command(self.repo, "git", "push", "origin", f"{head}:{destination}", ok=False)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(b"Private .workingdir content must stay untracked", result.stdout + result.stderr)
            self.assertNotIn(b"PRIVATE_HISTORY_SENTINEL", result.stdout + result.stderr)
        self.assertEqual(command(remote, "git", "rev-parse", "refs/heads/main").stdout.decode().strip(), base)
        self.assertEqual(command(remote, "git", "for-each-ref", "refs/heads/checkpoint/private").stdout, b"")
        self.assertEqual((self.repo / "README.md").read_text(), "# Unstaged unrelated content\n")

    def test_real_push_rejects_deleted_private_gitlink_history(self):
        remote, base, head = self.incoming_private_history(gitlink=True)
        result = command(self.repo, "git", "push", "origin", f"{head}:refs/heads/main", ok=False)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(b"Private .workingdir content must stay untracked", result.stdout + result.stderr)
        self.assertEqual(command(remote, "git", "rev-parse", "refs/heads/main").stdout.decode().strip(), base)

    def test_real_push_allows_removal_of_already_remote_private_state(self):
        remote, _, head = self.incoming_private_history(legacy=True)
        result = command(self.repo, "git", "push", "origin", f"{head}:refs/heads/main")
        self.assertIn(f"Push: {head[:12]} checked".encode(), result.stdout + result.stderr)
        self.assertEqual(command(remote, "git", "rev-parse", "refs/heads/main").stdout.decode().strip(), head)
        self.assertEqual(command(remote, "git", "ls-tree", "-r", "--name-only", head, "--", ".workingdir").stdout, b"")
        self.assertEqual((Path(self.temp.name) / "external/.workingdir/private.txt").read_text(),
                         "PRIVATE_HISTORY_SENTINEL\n")

    def test_command_line_git_config_stops_at_the_registered_pre_push_boundary(self):
        persisted = Path(self.temp.name) / "persisted.git"
        transient = Path(self.temp.name) / "transient.git"
        command(self.repo, "git", "init", "--bare", "-q", str(persisted))
        command(self.repo, "git", "init", "--bare", "-q", str(transient))
        command(self.repo, "git", "remote", "add", "origin", str(persisted))
        probe = '''import os
import subprocess

expected = os.environ.get("PRAETOR_TEST_SNAPSHOT_ORIGIN")
if expected:
    transient = [key for key in os.environ if key in {"GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"}
                 or key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))]
    if transient:
        raise SystemExit("transient Git config reached gate child: " + ",".join(sorted(transient)))
    actual = subprocess.run(["git", "config", "--get", "remote.origin.url"],
                            capture_output=True, text=True, timeout=10, check=True).stdout.strip()
    if actual != expected:
        raise SystemExit(f"snapshot origin {actual!r} != persisted origin {expected!r}")
print("fixture hook self-tests passed")
'''
        self.write(".config/lefthook/scripts/test_hooks.py", probe)
        command(self.repo, "git", "commit", "-q", "-s", "-m", "test: add isolation probe")
        marker = {"PRAETOR_TEST_SNAPSHOT_ORIGIN": str(persisted)}
        with mock.patch.dict(os.environ, marker, clear=False):
            pushed = command(self.repo, "git", "-c", f"remote.origin.url={transient}",
                             "push", "-q", "origin", "HEAD:refs/heads/config-isolation")
        self.assertIn(b"fixture hook self-tests passed", pushed.stdout + pushed.stderr)
        self.assertTrue(command(transient, "git", "show-ref", "--verify",
                                "refs/heads/config-isolation").stdout)

    def hook_env(self, index=None, **extra):
        """The environment a pre-commit hook inherits; ``index`` is the one Git records."""
        env = {key: value for key, value in os.environ.items()
               if key not in {"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"}
               and key not in {"GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"}
               and not key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))}
        if index is not None:
            env["GIT_INDEX_FILE"] = str(index)
        return {**env, **LOCALE_ENV, **extra}

    def test_index_snapshot_exports_the_hook_index_without_command_line_config(self):
        # `git commit -a` and `git commit <path>` run pre-commit with GIT_INDEX_FILE naming
        # index.lock or next-index-*.lock. The export must hold the bytes that commit records,
        # not the stale .git/index, while the caller's -c configuration stays outside it.
        self.write("data.json", '{"index": "stale"}\n')
        alternate = Path(self.temp.name) / "next-index-hook.lock"
        shutil.copyfile(self.repo / ".git/index", alternate)
        (self.repo / "data.json").write_text('{"index": "recorded"}\n', newline="\n")
        subprocess.run(["git", "add", "--", "data.json"], cwd=self.repo, check=True,
                       env=self.hook_env(alternate), capture_output=True, timeout=30)
        attributes = Path(self.temp.name) / "leak-attributes"
        attributes.write_text("* filter=leak\n", newline="\n")
        smudge = "sed s/^/LEAKED/"
        encodings = {
            "count": {"GIT_CONFIG_COUNT": "2",
                      "GIT_CONFIG_KEY_0": "core.attributesFile",
                      "GIT_CONFIG_VALUE_0": attributes.as_posix(),
                      "GIT_CONFIG_KEY_1": "filter.leak.smudge", "GIT_CONFIG_VALUE_1": smudge},
            "parameters": {"GIT_CONFIG_PARAMETERS":
                           f"'core.attributesfile'='{attributes.as_posix()}' "
                           f"'filter.leak.smudge'='{smudge}'"},
        }
        for name, leak in encodings.items():
            with self.subTest(encoding=name):
                env = self.hook_env(alternate, **leak)
                # Control: the injected configuration is live for an unscrubbed Git, so the
                # clean export below is evidence rather than an assertion that cannot fail.
                with tempfile.TemporaryDirectory() as control:
                    subprocess.run(["git", "checkout-index", "--all", "--force",
                                    f"--prefix={control}/"], cwd=self.repo, env=env,
                                   check=True, capture_output=True, timeout=30)
                    self.assertTrue((Path(control) / "data.json").read_bytes()
                                    .startswith(b"LEAKED"))
                with mock.patch.dict(os.environ, env, clear=True), \
                        contextlib.chdir(self.repo), snapshot() as directory:
                    self.assertEqual((directory / "data.json").read_bytes(),
                                     b'{"index": "recorded"}\n')
                    self.assertEqual((directory / "README.md").read_bytes(), b"# Fixture\n")

    def test_snapshot_pins_autocrlf_against_persistent_configuration(self):
        # Scrubbing -c configuration leaves the operator's persistent configuration in force,
        # and Git for Windows sets core.autocrlf=true there. Each nested checkout must pin it.
        self.write("data.json", '{"line": "lf"}\n')
        command(self.repo, "git", "commit", "-q", "-s", "-m", "test: commit lf fixture")
        persistent = Path(self.temp.name) / "autocrlf-gitconfig"
        persistent.write_text("[core]\n\tautocrlf = true\n", newline="\n")
        env = self.hook_env(GIT_CONFIG_GLOBAL=str(persistent), GIT_CONFIG_NOSYSTEM="1")
        with tempfile.TemporaryDirectory() as control:
            subprocess.run(["git", "checkout-index", "--all", "--force", f"--prefix={control}/"],
                           cwd=self.repo, env=env, check=True, capture_output=True, timeout=30)
            self.assertEqual((Path(control) / "data.json").read_bytes(), b'{"line": "lf"}\r\n')
        for ref in (None, "HEAD"):
            with self.subTest(ref=ref), mock.patch.dict(os.environ, env, clear=True), \
                    contextlib.chdir(self.repo), snapshot(ref) as directory:
                self.assertEqual((directory / "data.json").read_bytes(), b'{"line": "lf"}\n')

    def test_commit_all_and_path_commit_check_the_bytes_git_records(self):
        self.write("data.json", '{"seed": 0}\n')
        command(self.repo, "git", "commit", "-q", "-s", "-m", "test: seed json fixture")
        for index, mode in enumerate((("-a",), ("--", "data.json"))):
            with self.subTest(mode=mode):
                head = command(self.repo, "git", "rev-parse", "HEAD").stdout
                # .git/index holds valid JSON; the bytes the commit records do not.
                self.write("data.json", '{"broken":\n', stage=False)
                rejected = command(self.repo, "git", "commit", "-q", "-s", "-m",
                                   "test: record broken json", *mode, ok=False)
                self.assertNotEqual(rejected.returncode, 0, rejected.stdout + rejected.stderr)
                self.assertIn(b"data.json: Expecting value", rejected.stdout + rejected.stderr)
                self.assertEqual(command(self.repo, "git", "rev-parse", "HEAD").stdout, head)
                # .git/index holds invalid JSON; the bytes the commit records are valid.
                self.write("data.json", '{"broken":\n')
                recorded = f'{{"recorded": {index}}}\n'
                self.write("data.json", recorded, stage=False)
                accepted = command(self.repo, "git", "commit", "-q", "-s", "-m",
                                   "test: record valid json", *mode, ok=False)
                self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
                self.assertEqual(command(self.repo, "git", "show", "HEAD:data.json").stdout,
                                 recorded.encode())

    def test_merge_retaining_remote_private_baseline_is_not_new_private_content(self):
        external = Path(self.temp.name) / "merge-source"
        external.mkdir()
        command(external, "git", "init", "-q", "-b", "main")
        command(external, "git", "config", "user.name", "External Fixture")
        command(external, "git", "config", "user.email", "external@example.test")
        (external / "README.md").write_text("# Fixture\n")
        command(external, "git", "add", ".")
        command(external, "git", "commit", "-q", "-s", "-m", "chore: initial source")
        command(external, "git", "branch", "side")
        (external / ".workingdir").mkdir()
        (external / ".workingdir/private.txt").write_text("old published fixture\n")
        command(external, "git", "add", ".workingdir")
        command(external, "git", "commit", "-q", "-s", "-m", "docs: old remote state")
        base = command(external, "git", "rev-parse", "HEAD").stdout.decode().strip()
        command(external, "git", "checkout", "-q", "side")
        (external / "other.md").write_text("public change\n")
        command(external, "git", "add", "other.md")
        command(external, "git", "commit", "-q", "-s", "-m", "docs: side change")
        command(external, "git", "checkout", "-q", "main")
        command(external, "git", "merge", "-q", "--no-ff", "-m", "Merge side fixture", "side")
        original = Path.cwd()
        try:
            os.chdir(external)
            check_private_history("HEAD", base)
        finally:
            os.chdir(original)

    def test_unknown_push_baseline_still_checks_private_history(self):
        _, _, head = self.incoming_private_history()
        protocol = f"refs/heads/incoming {head} refs/heads/main {'f' * 40}\n".encode()
        result = self.hook("pre-push", "origin", data=protocol)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(b"scope: full tree", result.stdout + result.stderr)
        self.assertIn(b"Private .workingdir content must stay untracked", result.stdout + result.stderr)

    def test_private_symlink_and_ancestor_rejected_without_reading_target(self):
        target = Path(self.temp.name) / "outside-private"
        target.write_text("PRIVATE_SYMLINK_SENTINEL\n")
        for index, name in enumerate((".workingdir", ".workingdir/docs/link")):
            with self.subTest(name=name):
                self.repo = Path(self.temp.name) / f"symlink-{index}"
                self.initialize_repo()
                if name == ".workingdir":
                    shutil.rmtree(self.repo / ".workingdir")
                link = self.repo / name
                link.parent.mkdir(parents=True, exist_ok=True)
                link.symlink_to(target)
                command(self.repo, "git", "add", "-f", "--", name)
                result = command(self.repo, "git", "commit", "-s", "-m", "docs: private symlink", ok=False)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(b"Private .workingdir content must stay untracked", result.stdout + result.stderr)
                self.assertNotIn(b"PRIVATE_SYMLINK_SENTINEL", result.stdout + result.stderr)
                self.assertTrue(link.is_symlink())
                self.assertEqual(target.read_text(), "PRIVATE_SYMLINK_SENTINEL\n")

    def test_private_history_commit_bound_and_missing_objects_fail_closed(self):
        """Private commit limit bounds walk, and missing objects or failed checks fail closed."""
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        heads = []
        for number in range(3):
            self.write("README.md", f"# Revision {number}\n")
            command(self.repo, "git", "commit", "-q", "-s", "-m", "docs: bounded history")
            heads.append(command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip())
        original = Path.cwd()
        try:
            os.chdir(self.repo)
            with mock.patch("privacy.MAX_PRIVATE_COMMITS", 2):
                check_private_history(heads[1], base)
                with self.assertRaisesRegex(HookError, "exceeds 2 commits"):
                    check_private_history(heads[2], base)
            with self.assertRaises(HookError):
                check_private_history("f" * 40, base)
            with (
                mock.patch("privacy.subprocess.run", return_value=subprocess.CompletedProcess([], 2)),
                self.assertRaisesRegex(HookError, "inspection failed"),
            ):
                check_private_index()
            with (
                mock.patch("privacy.subprocess.run", side_effect=subprocess.TimeoutExpired("git", 60)),
                self.assertRaisesRegex(HookError, "inspection failed"),
            ):
                check_private_index()
        finally:
            os.chdir(original)

    def test_private_history_rejects_incomplete_shallow_ancestry(self):
        shallow = Path(self.temp.name) / "shallow"
        command(self.repo, "git", "clone", "-q", "--depth=1", self.repo.as_uri(), str(shallow))
        original = Path.cwd()
        try:
            os.chdir(shallow)
            with self.assertRaisesRegex(HookError, "shallow repository"):
                check_private_history("HEAD", None)
        finally:
            os.chdir(original)

    def test_codex_adapter_routes_guard_and_normalizes_failures(self):
        adapter = self.repo / ".config/agent/hooks/codex_pre_tool.py"
        allowed = {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                   "tool_input": {"command": "printf 'policy-test'"}}
        denied = {"tool_input": {"command": "git commit --no-verify"}}
        cases = [(json.dumps(allowed).encode(), 0), (json.dumps(denied).encode(), 2),
                 (b"", 2), (b"not JSON", 2), (b"{}", 2),
                 (b'{"tool_input":{"command":null}}', 2), (b" " * ((1 << 20) + 1), 2)]
        for payload, expected in cases:
            with self.subTest(size=len(payload), prefix=payload[:48]):
                result = command(self.repo, sys.executable, str(adapter), data=payload, ok=False)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                self.assertNotIn(b"policy-test\n", result.stdout)

    def test_codex_adapter_missing_guard_blocks(self):
        adapter = self.repo / ".config/agent/hooks/codex_pre_tool.py"
        (self.repo / ".config/agent/hooks/block_evasion.py").unlink()
        result = command(self.repo, sys.executable, str(adapter),
                         data=b'{"tool_input":{"command":"git status"}}', ok=False)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)

    def test_codex_adapter_requires_executed_lefthook_job(self):
        adapter = self.repo / ".config/agent/hooks/codex_pre_tool.py"
        empty_bin = self.repo / "empty-bin"
        empty_bin.mkdir()
        payload = b'{"tool_input":{"command":"git status"}}'
        with mock.patch.dict(os.environ, {"PATH": str(empty_bin)}):
            missing = command(self.repo, sys.executable, str(adapter), data=payload, ok=False)
        self.assertEqual(missing.returncode, 2, missing.stdout + missing.stderr)
        fake = empty_bin / "lefthook"
        fake.write_text("#!/bin/sh\nexit 0\n")
        fake.chmod(0o755)
        with mock.patch.dict(os.environ, {"PATH": str(empty_bin)}):
            skipped = command(self.repo, sys.executable, str(adapter), data=payload, ok=False)
        self.assertEqual(skipped.returncode, 2, skipped.stdout + skipped.stderr)

    def test_lefthook_agent_job_consumes_and_checks_command(self):
        for proposed, allowed in (("git status", True), ("git commit --no-verify", False)):
            result = self.hook("agent-pre-tool", data=json.dumps({
                "tool_input": {"command": proposed},
            }).encode())
            self.assertEqual(result.returncode == 0, allowed, result.stdout + result.stderr)
            if allowed:
                self.assertIn(b"PRAETOR_COMMAND_POLICY_OK", result.stdout)

    def test_hook_output_is_job_output_and_failures_only(self):
        """Every run lands in an agent's context: a pass prints its payload, a failure its reason."""
        allowed = b'{"tool_input":{"command":"git status"}}'
        passed = self.hook("agent-pre-tool", data=allowed)
        self.assertEqual(passed.returncode, 0, passed.stdout + passed.stderr)
        self.assertEqual((passed.stdout + passed.stderr).strip(), b"PRAETOR_COMMAND_POLICY_OK")
        denied = self.hook("agent-pre-tool", data=json.dumps(
            {"tool_input": {"command": "git commit --no-" + "verify"}}).encode())
        output = denied.stdout + denied.stderr
        self.assertNotEqual(denied.returncode, 0, output)
        self.assertIn(b"[BLOCKED BY HISS]", output)
        self.assertIn(b"command-policy", output)
        self.assertNotIn(b"\x1b[", output)
        # The environment override still restores Lefthook's own reporting for a human.
        with mock.patch.dict(os.environ, {"LEFTHOOK_OUTPUT": "meta,execution_out"}):
            verbose = self.hook("agent-pre-tool", data=allowed)
        self.assertIn(b"agent-pre-tool", verbose.stdout + verbose.stderr)
        self.assertIn(b"PRAETOR_COMMAND_POLICY_OK\n", verbose.stdout)

    def test_codex_hook_configuration_runs_from_nested_directory(self):
        self.write(".codex/hooks.json", (ROOT / ".codex/hooks.json").read_text())
        settings = json.loads((self.repo / ".codex/hooks.json").read_text())
        registration = settings["hooks"]["PreToolUse"][0]
        self.assertRegex("Bash", registration["matcher"])
        self.assertNotRegex("Write", registration["matcher"])
        action = registration["hooks"][0]
        self.assertEqual(action["type"], "command")
        nested = self.repo / "nested directory"
        nested.mkdir()
        for command_text, expected in (("git status", 0), ("git commit --no-verify", 2)):
            payload = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                  "tool_input": {"command": command_text}}).encode()
            process = codex_command(action)
            result = (run_command(nested, process, payload, False) if isinstance(process, str)
                      else command(nested, *process, data=payload, ok=False))
            self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_guard_and_command_guard_enforce_admission_through_praetorctl(self):
        """With hooks.admission.enforce enabled, block_evasion and command_guard reach praetorctl."""
        fleet_on = Path(self.temp.name) / "fleet-on.yaml"
        fleet_on.write_text("hooks:\n  admission:\n    enforce: true\n", newline="\n")
        fleet_off = Path(self.temp.name) / "fleet-off.yaml"
        fleet_off.write_text("hooks:\n  admission:\n    enforce: false\n", newline="\n")
        payload = json.dumps({"cwd": str(self.repo), "tool_input": {"command": "make verify-all"}}).encode()
        admitted = json.dumps({"cwd": str(self.repo), "tool_input": {"command": "praetorctl admit -- make"}}).encode()
        # Enforcement off: allowed without praetorctl.
        (self.repo / PRAETORCTL).unlink()
        env_off = {**os.environ, "PATH": "", "PRAETOR_FLEET_CONFIG": str(fleet_off)}
        off_res = subprocess.run([sys.executable, "-B", str(GUARD)], cwd=self.repo, env=env_off,
                                 input=payload, capture_output=True, timeout=10, check=False)
        self.assertEqual(off_res.returncode, 0, off_res.stderr)
        self.assertIn(b"PRAETOR_COMMAND_POLICY_OK", off_res.stdout)
        # Enforcement on, praetorctl absent: refused (fail closed).
        env_absent = {**os.environ, "PATH": "", "PRAETOR_FLEET_CONFIG": str(fleet_on)}
        absent_res = subprocess.run([sys.executable, "-B", str(GUARD)], cwd=self.repo, env=env_absent,
                                    input=payload, capture_output=True, timeout=10, check=False)
        self.assertNotEqual(absent_res.returncode, 0)
        self.assertIn(b"[BLOCKED BY HISS]", absent_res.stderr)
        # Enforcement on, praetorctl present in self.repo: unwrapped make refused, admitted passes.
        os.link(self.binary, self.repo / PRAETORCTL)
        env_on = {**os.environ, "PRAETOR_FLEET_CONFIG": str(fleet_on)}
        cmd_guard = self.repo / ".config/agent/hooks/command_guard.py"
        refused = subprocess.run([sys.executable, "-B", str(cmd_guard)],
                                 cwd=self.repo, env=env_on, input=payload, capture_output=True,
                                 timeout=15, check=False)
        self.assertEqual(refused.returncode, 2, refused.stderr)
        self.assertIn(b"heavy step needs host admission: make", refused.stderr)
        allowed = subprocess.run([sys.executable, "-B", str(cmd_guard)],
                                 cwd=self.repo, env=env_on, input=admitted, capture_output=True,
                                 timeout=15, check=False)
        self.assertEqual(allowed.returncode, 0, allowed.stderr)

    @unittest.skipIf(os.name == "nt", "the stale-binary stand-in is a POSIX shell script")
    def test_guard_skips_a_praetorctl_older_than_admission_check(self):
        """A bin/praetorctl built before admission-check (it answers with the usage error) is skipped
        for praetorctl on PATH, so a stale checkout binary never refuses every command; with no binary
        that knows the check the guard refuses naming both (order engine-hook-build-scope-gate-20261027)."""
        fleet_on = Path(self.temp.name) / "fleet-on.yaml"
        fleet_on.write_text("hooks:\n  admission:\n    enforce: true\n", newline="\n")
        payload = json.dumps({"cwd": str(self.repo), "tool_input": {"command": "make verify-all"}}).encode()
        listing = json.dumps({"cwd": str(self.repo), "tool_input": {"command": "ls -la"}}).encode()
        stale = self.repo / PRAETORCTL
        stale.unlink()
        stale.write_text("#!/bin/sh\necho 'Error: unknown command: admission-check' >&2\nexit 1\n", newline="\n")
        stale.chmod(0o755)
        fresh = Path(self.temp.name) / "path-bin"
        fresh.mkdir()
        os.link(self.binary, fresh / "praetorctl")
        env = {**os.environ, "PATH": str(fresh), "PRAETOR_FLEET_CONFIG": str(fleet_on)}
        for data, code, text in ((payload, 2, b"heavy step needs host admission: make"), (listing, 0, b"")):
            result = subprocess.run([sys.executable, "-B", str(GUARD)], cwd=self.repo, env=env,
                                    input=data, capture_output=True, timeout=10, check=False)
            self.assertEqual(result.returncode != 0, code != 0, result.stderr)
            self.assertIn(text, result.stderr)
        env_stale_only = {**os.environ, "PATH": "", "PRAETOR_FLEET_CONFIG": str(fleet_on)}
        result = subprocess.run([sys.executable, "-B", str(GUARD)], cwd=self.repo, env=env_stale_only,
                                input=listing, capture_output=True, timeout=10, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"praetorctl too old", result.stderr)

    def test_good_index_ignores_unstaged_python_syntax_error(self):
        self.write("strange ; $ name.py", "value = 1\n")
        self.write("strange ; $ name.py", "def invalid(:\n", stage=False)
        result = self.hook()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_invalid_encoded_source_bytes_are_rejected(self):
        for name in ("bad.py", "bad.json"):
            (self.repo / name).write_bytes(b'"\xff"\n')
            command(self.repo, "git", "add", "--", name)
            self.assertNotEqual(self.hook().returncode, 0)
            command(self.repo, "git", "rm", "--cached", "--", name)

    def test_delete_only_and_empty_index(self):
        self.assertEqual(self.hook().returncode, 0)
        command(self.repo, "git", "rm", "README.md")
        result = self.hook()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_staged_policy_validates_and_runs_its_behavioral_gate(self):
        self.write("lefthook.yml", (self.repo / "lefthook.yml").read_text() + "# policy edit\n")
        result = self.hook()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(b"fixture hook self-tests passed", result.stdout + result.stderr)
        self.write("lefthook.yml", "pre-commit: [malformed\n")
        self.assertNotEqual(self.hook().returncode, 0)

    def test_client_settings_alone_run_hook_behavioral_gate(self):
        for name in (".claude/settings.json", ".gemini/settings.json"):
            with self.subTest(client=name):
                self.write(name, (ROOT / name).read_text())
                result = self.hook()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(b"fixture hook self-tests passed", result.stdout + result.stderr)
                command(self.repo, "git", "reset", "-q", "HEAD", "--", name)

    def test_gofmt_failure_does_not_modify_or_stage_file(self):
        self.write("go.mod", "module example.test/hooks\n\ngo 1.27\n")
        self.write("main.go", "package main\nfunc main(){println(1)}\n")
        before = (self.repo / "main.go").read_bytes()
        result = self.hook()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"gofmt", result.stdout + result.stderr)
        self.assertEqual(before, (self.repo / "main.go").read_bytes())

    def test_fmt_check_skips_testdata_and_names_unformatted_source(self):
        # `make fmt-check` and CI run this stage over every tracked Go file.
        def fmt_check():
            return command(self.repo, sys.executable, "-B", str(RUNNER), "fmt-check", ok=False)

        # Boundary: a tree without Go files passes.
        result = fmt_check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # Positive: formatted source passes beside a deliberately unformatted testdata fixture.
        self.write("go.mod", "module example.test/fmt\n\ngo 1.27\n")
        self.write("main.go", "package main\n\nfunc main() {}\n")
        self.write("testdata/fixture.go", "package fixture\nfunc  f(){}\n")
        result = fmt_check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # Negative: an unformatted tracked source file fails and is named.
        self.write("pkg/bad.go", "package pkg\nfunc  f(){}\n")
        result = fmt_check()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"pkg/bad.go", result.stdout + result.stderr)
        self.assertNotIn(b"testdata/fixture.go", result.stdout + result.stderr)

    def test_vet_checks_staged_go_package(self):
        self.write("go.mod", "module example.test/hooks\n\ngo 1.27\n")
        self.write("main.go", 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Printf("%d", "bad") }\n')
        result = self.hook()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"wrong type", result.stdout + result.stderr)

    def test_message_good_negative_and_missing_dco(self):
        message = self.repo / "message.txt"
        message.write_text("fix(hooks): gate changes\n\nSigned-off-by: Hook Test <hook@example.test>\n")
        self.assertEqual(self.hook("commit-msg", message.as_posix()).returncode, 0)
        message.write_text("fix: missing signoff\n")
        self.assertNotEqual(self.hook("commit-msg", message.as_posix()).returncode, 0)
        message.write_text("bad subject\n\nSigned-off-by: Hook Test <hook@example.test>\n")
        self.assertNotEqual(self.hook("commit-msg", message.as_posix()).returncode, 0)

    def test_commit_requires_explicit_state_sync_after_staging(self):
        self.write("README.md", "# Staged after sync\n")
        before = command(self.repo, "git", "rev-parse", "HEAD").stdout
        rejected = command(self.repo, "git", "commit", "-s", "-m", "docs: stale state",
                           ok=False, maintain_state=False)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn(b"state synchronization stale", rejected.stdout + rejected.stderr)
        self.assertEqual(command(self.repo, "git", "rev-parse", "HEAD").stdout, before)
        command(self.repo, cli_path(self.repo), "state", "sync", ".")
        command(self.repo, "git", "commit", "-s", "-m", "docs: maintained state", maintain_state=False)
        command(self.repo, cli_path(self.repo), "state", "sync", "--verify", ".")

    def test_precommit_missing_and_incomplete_ledger_are_not_repaired(self):
        self.write("README.md", "# Need live ledger\n")
        for name in ("BACKLOG.md", "STATE.md"):
            with self.subTest(name=name):
                path = self.repo / ".workingdir" / name
                before = path.read_bytes()
                path.unlink()
                rejected = self.hook(maintain_state=False)
                self.assertNotEqual(rejected.returncode, 0)
                self.assertFalse(path.exists())
                path.write_bytes(before)
        shutil.rmtree(self.repo / ".workingdir")
        self.assertNotEqual(self.hook(maintain_state=False).returncode, 0)
        self.assertFalse((self.repo / ".workingdir").exists())

    def test_postcommit_sync_failure_is_reported(self):
        (self.repo / ".workingdir/BACKLOG.md").unlink()
        rejected = self.hook("post-commit", maintain_state=False)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn(b"state sync failed", rejected.stdout + rejected.stderr)

    def test_initial_commit_has_valid_unborn_state(self):
        command(self.repo, "git", "checkout", "--orphan", "new-history")
        command(self.repo, "git", "rm", "-r", "--cached", ".config", "lefthook.yml")
        command(self.repo, cli_path(self.repo), "state", "sync", ".")
        command(self.repo, "git", "commit", "-s", "-m", "chore: initial history", maintain_state=False)
        command(self.repo, cli_path(self.repo), "state", "sync", "--verify", ".")

    def test_prepare_does_not_invent_attestation(self):
        message = self.repo / "message.txt"
        message.write_text("")
        # Invoked as git invokes it for a commit with no message source: one argument, never an
        # empty second one. The empty string this used to pass is not a shape git produces, and
        # on Windows Lefthook could not even hand it to sh.
        result = self.hook("prepare-commit-msg", message.as_posix())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("type(scope)", message.read_text())
        self.assertNotIn("Signed-off-by:", message.read_text())

    def test_prepare_message_sources(self):
        message = self.repo / "sourced.txt"
        for source in ("message", "template", "merge", "squash", "commit"):
            message.write_text("")
            prepare_message(str(message), source)
            self.assertEqual(message.read_text(), "", source)
        for absent in ("", "2", "{2}"):
            message.write_text("")
            prepare_message(str(message), absent)
            self.assertIn("type(scope)", message.read_text(), absent)
        message.write_text("fix: already written\n")
        prepare_message(str(message), "2")
        self.assertEqual(message.read_text(), "fix: already written\n")

    def test_refactor_range_uses_exact_base_or_skips_without_one(self):
        with mock.patch("hooks.cli") as run_cli:
            hooks.check_refactor_range("base-sha", "head-sha")
        run_cli.assert_called_once_with([
            "forge", "refactor-check", "--base=base-sha", "--head=head-sha",
        ])
        for base in (None, ""):
            with self.subTest(base=base), mock.patch("hooks.cli") as run_cli, \
                    mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                hooks.check_refactor_range(base, "head-sha")
            run_cli.assert_not_called()
            self.assertIn("Refactor check: skipped, no pushed-range base", out.getvalue())

    def test_docstring_range_uses_exact_base_or_skips_without_one(self):
        """Verify check_docstring_range runs with an exact base and skips when absent."""
        with mock.patch("hooks.cli") as run_cli:
            hooks.check_docstring_range("base-sha", "head-sha")
        run_cli.assert_called_once_with([
            "docstrings", "check", "--base=base-sha", "--head=head-sha", "--own-functions",
        ])
        for base in (None, ""):
            with self.subTest(base=base), mock.patch("hooks.cli") as run_cli, \
                    mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                hooks.check_docstring_range(base, "head-sha")
            run_cli.assert_not_called()
            self.assertIn("Docstring check: skipped, no pushed-range base", out.getvalue())

    def test_real_push_initial_docs_update_new_branch_and_deletion(self):
        remote = Path(self.temp.name) / "remote.git"
        command(self.repo, "git", "init", "--bare", "-q", str(remote))
        command(self.repo, "git", "remote", "add", "origin", str(remote))
        first = command(self.repo, "git", "push", "-u", "origin", "main")
        self.assertIn(STATE_VERIFIED, first.stdout + first.stderr)
        self.assertIn(b"Push:", first.stdout + first.stderr)
        self.write("README.md", "# Pushed docs\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "docs: update fixture")
        self.assertEqual(command(self.repo, "git", "push").returncode, 0)
        command(self.repo, "git", "checkout", "-q", "-b", "topic")
        self.assertEqual(command(self.repo, "git", "push", "origin", "topic").returncode, 0)
        self.assertEqual(command(self.repo, "git", "push", "origin", "--delete", "topic").returncode, 0)

    def test_push_checks_requested_ref_and_ignores_dirty_worktree(self):
        head = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        self.write("bad.json", "{", stage=False)
        protocol = f"refs/heads/main {head} refs/heads/main {'0' * 40}\n".encode()
        result = self.hook("pre-push", "origin", data=protocol)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue((self.repo / "bad.json").exists())
        missing = protocol.replace(b"0" * 40, b"f" * 40)
        result = self.hook("pre-push", "origin", data=missing)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(b"scope: full tree", result.stdout + result.stderr)
        self.assertNotEqual(self.hook("pre-push", "origin", data=b"broken\n").returncode, 0)

    def test_push_passes_actual_base_to_snapshot_audit(self):
        """Verify pre_push forwards the resolved base revision to snapshot and range checks."""
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        self.write("README.md", "# Range audit\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "docs: test pushed range")
        head = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        protocol = f"refs/heads/main {head} refs/heads/main {base}\n"
        original = Path.cwd()
        try:
            os.chdir(self.repo)
            # Drive the Windows checkout default on every host. The hook must inspect the
            # committed bytes, not let core.autocrlf rewrite its isolated snapshot.
            with mock.patch.dict(os.environ, AUTOCRLF_ENV), \
                    mock.patch("hooks.sys.stdin", io.StringIO(protocol)), \
                    mock.patch("hooks.source_checks", return_value=False) as check, \
                    mock.patch("hooks.check_refactor_range") as refactors, \
                    mock.patch("hooks.check_docstring_range") as docstrings, \
                    mock.patch("hooks.check_merge_range") as merges:
                pre_push("origin")
                self.assertEqual(check.call_args.kwargs["base"], base)
                self.assertTrue(callable(check.call_args.kwargs["receipt_check"]))
                self.assertEqual(check.call_args.args[1], ["README.md"])
                refactors.assert_called_once_with(base, head)
                docstrings.assert_called_once_with(base, head)
                merges.assert_called_once_with(base, head)
            with mock.patch.dict(os.environ, AUTOCRLF_ENV), \
                    mock.patch("hooks.sys.stdin", io.StringIO(protocol.replace(base, "f" * 40))), \
                    mock.patch("hooks.source_checks", return_value=False) as check, \
                    mock.patch("hooks.check_refactor_range"), \
                    mock.patch("hooks.check_docstring_range"), \
                    mock.patch("hooks.check_merge_range"):
                pre_push("origin")
                self.assertIsNone(check.call_args.kwargs["base"])
                self.assertIn("lefthook.yml", check.call_args.args[1])
        finally:
            os.chdir(original)

    def test_force_push_of_rewritten_history_scans_against_merge_base(self):
        """Verify a rebased branch is scanned against the merge base, not its replaced head.

        Diffing against the replaced head counts every commit the rebase picked up from the
        default branch as this push's work, so the range checks judged code the push did not
        write (#1741: docstring coverage counted the default branch's new functions).
        """
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        self.write("README.md", "# Old branch head\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "docs: old branch head")
        old = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        tree = command(self.repo, "git", "rev-parse", f"{old}^{{tree}}").stdout.decode().strip()
        orphan = command(self.repo, "git", "commit-tree", tree,
                         "-m", "docs: unrelated root").stdout.decode().strip()
        command(self.repo, "git", "reset", "-q", "--hard", base)
        self.write("README.md", "# Rewritten branch head\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "docs: rewritten branch head")
        head = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        original = Path.cwd()
        try:
            os.chdir(self.repo)
            for replaced in (old, orphan):
                protocol = f"refs/heads/main {head} refs/heads/main {replaced}\n"
                with self.subTest(replaced=replaced), mock.patch.dict(os.environ, AUTOCRLF_ENV), \
                        mock.patch("hooks.sys.stdin", io.StringIO(protocol)), \
                        mock.patch("hooks.new_branch_base", return_value=base) as merge_base, \
                        mock.patch("hooks.source_checks", return_value=False) as check, \
                        mock.patch("hooks.check_refactor_range") as refactors, \
                        mock.patch("hooks.check_docstring_range") as docstrings, \
                        mock.patch("hooks.check_merge_range") as merges:
                    pre_push("origin")
                    merge_base.assert_called_once_with(head, "origin", False)
                    self.assertEqual(check.call_args.kwargs["base"], base)
                    self.assertTrue(callable(check.call_args.kwargs["receipt_check"]))
                    self.assertEqual(check.call_args.args[1], ["README.md"])
                    refactors.assert_called_once_with(base, head)
                    docstrings.assert_called_once_with(base, head)
                    merges.assert_called_once_with(base, head)
            with mock.patch("hooks.new_branch_base") as merge_base:
                self.assertEqual(hooks.push_base(head, base, "origin"), base)
                self.assertEqual(hooks.push_base(head, "f" * 40, "origin"), "f" * 40)
                merge_base.assert_not_called()
        finally:
            os.chdir(original)

    def test_push_refuses_dropped_hunk_merge_and_passes_clean_merge(self):
        """Verify pre-push refuses merge commits that drop parent hunks and accepts clean merges."""
        # Order: engine-dropped-hunk-gate-20261027.
        alpha_base = "line 1\nline 2\nline 3\nline 4\nline 5\n"
        self.write("alpha.txt", alpha_base)
        command(self.repo, "git", "commit", "-q", "-s", "-m", "chore: base commit")

        # Set up a bare remote to push to
        remote = Path(self.temp.name) / "remote.git"
        command(self.repo, "git", "init", "--bare", "-q", str(remote))
        command(self.repo, "git", "remote", "add", "origin", str(remote))
        command(self.repo, "git", "push", "-q", "origin", "main")

        # Branch X: modify line 2
        command(self.repo, "git", "checkout", "-q", "-b", "branch-x")
        self.write("alpha.txt", "line 1\nline 2 modified by X\nline 3\nline 4\nline 5\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "feat: branch X edit")

        # Branch Y: from main, modify line 5
        command(self.repo, "git", "checkout", "-q", "-b", "branch-y", "main")
        self.write("alpha.txt", "line 1\nline 2\nline 3\nline 4\nline 5 modified by Y\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "feat: branch Y edit")

        # Merge branch-y into branch-x taking Y whole file (drops X line 2)
        command(self.repo, "git", "checkout", "-q", "branch-x")
        run_command(self.repo, ("git", "merge", "--no-commit", "branch-y"), None, False)
        command(self.repo, "git", "checkout", "branch-y", "--", "alpha.txt")
        command(self.repo, "git", "add", "alpha.txt")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "feat(test): bad merge taking branch-y whole file")

        # Push branch-x with bad merge: MUST BE REFUSED
        result = command(self.repo, "git", "push", "origin", "branch-x", ok=False)
        output = (result.stdout + result.stderr).decode(errors="replace")
        self.assertNotEqual(result.returncode, 0, output)
        self.assertIn("alpha.txt", output)
        self.assertIn("Fix: resolve inside conflict markers, re-merge.", output)

        # Reset merge and resolve keeping both hunks
        command(self.repo, "git", "reset", "--hard", "HEAD~1")
        run_command(self.repo, ("git", "merge", "--no-commit", "branch-y"), None, False)
        self.write("alpha.txt", "line 1\nline 2 modified by X\nline 3\nline 4\nline 5 modified by Y\n")
        command(self.repo, "git", "add", "alpha.txt")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "feat(test): merge resolved per hunk")

        # Push branch-x with clean merge: MUST PASS
        result = command(self.repo, "git", "push", "origin", "branch-x", ok=False)
        output = (result.stdout + result.stderr).decode(errors="replace")
        self.assertEqual(result.returncode, 0, output)

    def test_push_refuses_commit_message_body_exceeding_72_columns(self):
        """Verify pre-push enforces 72-column commit body wrapping on the pushed range (#1814)."""
        remote = Path(self.temp.name) / "remote.git"
        command(self.repo, "git", "init", "--bare", "-q", str(remote))
        command(self.repo, "git", "remote", "add", "origin", str(remote))
        command(self.repo, "git", "push", "-q", "origin", "main")

        command(self.repo, "git", "checkout", "-q", "-b", "topic")
        self.write("doc1.txt", "doc1\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "docs: compliant commit one")

        # Boundary: 72 columns passes
        line72 = "word " * 14 + "ab"  # 14*5 + 2 = 72 columns
        msg72 = f"docs: boundary 72 columns\n\n{line72}\n"
        self.write("doc2.txt", "doc2\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", msg72)

        # Range of compliant commits passes
        result = command(self.repo, "git", "push", "origin", "topic", ok=False)
        output = (result.stdout + result.stderr).decode(errors="replace")
        self.assertEqual(result.returncode, 0, output)

        # Boundary: 73 columns is refused; bypass commit-msg with --no-verify
        line73 = "word " * 14 + "abc"  # 14*5 + 3 = 73 columns
        msg73 = f"docs: boundary 73 columns\n\n{line73}\n"
        self.write("doc3.txt", "doc3\n")
        command(self.repo, "git", "commit", "--no-verify", "-q", "-s", "-m", msg73)
        bad_73 = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        result = command(self.repo, "git", "push", "origin", "topic", ok=False)
        output = (result.stdout + result.stderr).decode(errors="replace")
        self.assertNotEqual(result.returncode, 0, output)
        self.assertIn(bad_73[:12], output)
        self.assertIn("73 columns", output)

        # Reset commit so branch is clean
        command(self.repo, "git", "reset", "--hard", "HEAD~1")

        # Planted defect: 90-column body line in pushed range is refused, output names commit
        line90 = "word " * 17 + "words"  # 17*5 + 5 = 90 columns
        msg90 = f"docs: planted 90 columns\n\n{line90}\n"
        self.write("doc4.txt", "doc4\n")
        command(self.repo, "git", "commit", "--no-verify", "-q", "-s", "-m", msg90)
        bad_90 = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        # Add a compliant commit on top to prove the check scans the full range, not only head
        self.write("doc5.txt", "doc5\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "docs: compliant commit after bad")

        result = command(self.repo, "git", "push", "origin", "topic", ok=False)
        output = (result.stdout + result.stderr).decode(errors="replace")
        self.assertNotEqual(result.returncode, 0, output)
        self.assertIn(bad_90[:12], output)

    def test_commit_message_range_uses_exact_base_or_skips_without_one(self):
        """Verify check_commit_message_range runs with an exact base and skips when absent."""
        if not hasattr(hooks, "check_commit_message_range"):
            self.skipTest("check_commit_message_range not present")
        with mock.patch("hooks.praetorctl_path", return_value="praetorctl"), \
                mock.patch("hooks.run") as run_cmd:
            hooks.check_commit_message_range("base-sha", "head-sha")
        run_cmd.assert_called_once_with(
            ["praetorctl", "forge", "check-commits", "--base=base-sha", "--head=head-sha"],
            capture=False, timeout=180,
        )
        for base in (None, ""):
            with self.subTest(base=base), mock.patch("hooks.run") as run_cmd, \
                    mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                hooks.check_commit_message_range(base, "head-sha")
            run_cmd.assert_not_called()
            self.assertIn("Commit message check: skipped, no pushed-range base", out.getvalue())

    def test_commit_message_range_skips_published_commits_in_two_remote_fixture(self):
        """In a two-remote fixture, commits published on upstream are skipped while own commits fail."""
        origin = Path(self.temp.name) / "origin.git"
        command(self.repo, "git", "init", "--bare", "-q", "-b", "main", str(origin))
        command(self.repo, "git", "remote", "add", "origin", str(origin))
        command(self.repo, "git", "push", "-q", "-u", "origin", "main")
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        upstream = Path(self.temp.name) / "upstream.git"
        command(self.repo, "git", "init", "--bare", "-q", "-b", "main", str(upstream))
        command(self.repo, "git", "remote", "add", "upstream", str(upstream))

        # 1. Upstream commit with 74-column body line (simulating upstream squash commit)
        body_74 = ("word " * 14) + "abcd"
        self.write("upstream.txt", "upstream\n")
        command(
            self.repo, "git", "commit", "-q", "-s", "--no-verify",
            "-m", f"feat: upstream squash commit\n\n{body_74}",
        )
        upstream_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        command(self.repo, "git", "push", "-q", "-u", "upstream", "main")

        original = Path.cwd()
        try:
            os.chdir(self.repo)
            hooks.check_commit_message_range(base, upstream_sha, remote="origin")

            # 2. Own commit with 74-column body line on top of upstream commit
            self.write("own.txt", "own\n")
            command(
                self.repo, "git", "commit", "-q", "-s", "--no-verify",
                "-m", f"feat: own commit\n\n{body_74}",
            )
            own_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

            with self.assertRaises(HookError):
                hooks.check_commit_message_range(base, own_sha, remote="origin")
        finally:
            os.chdir(original)

    def setup_ops_sync_fixture(self):
        """Set up origin, upstream with a 74-column commit, and return (base, upstream_sha, body_74)."""
        origin = Path(self.temp.name) / "origin.git"
        command(self.repo, "git", "init", "--bare", "-q", "-b", "main", str(origin))
        command(self.repo, "git", "remote", "add", "origin", str(origin))
        command(self.repo, "git", "push", "-q", "-u", "origin", "main")
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        upstream = Path(self.temp.name) / "upstream.git"
        command(self.repo, "git", "init", "--bare", "-q", "-b", "main", str(upstream))
        command(self.repo, "git", "remote", "add", "upstream", str(upstream))

        # Upstream main branch holds a tip commit with a 74-column body line
        command(self.repo, "git", "checkout", "-q", "-b", "upstream-main")
        body_74 = ("word " * 14) + "abcd"
        self.write("upstream.txt", "upstream\n")
        command(
            self.repo, "git", "commit", "-q", "-s", "--no-verify",
            "-m", f"feat: upstream tip\n\n{body_74}",
        )
        upstream_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        command(self.repo, "git", "push", "-q", "-u", "upstream", "upstream-main:main")
        command(self.repo, "git", "checkout", "-q", "main")
        return base, upstream_sha, body_74

    def test_commit_message_range_ops_sync_merge_passes_and_skips_upstream_ref(self):
        """Own merge commit of upstream main passes pre-push check and skips upstream ref."""
        base, _, _ = self.setup_ops_sync_fixture()
        valid_merge_msg = "Merge branch 'main' of upstream into main\n\nSigned-off-by: Hook Test <hook@example.test>"
        command(
            self.repo, "git", "merge", "--no-ff", "-q", "--no-verify",
            "-m", valid_merge_msg, "upstream/main",
        )
        merge_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        original = Path.cwd()
        try:
            os.chdir(self.repo)
            hooks.check_commit_message_range(base, merge_sha, remote="origin")
        finally:
            os.chdir(original)

    def test_commit_message_range_ops_sync_merge_with_overlong_message_fails(self):
        """Own merge commit of upstream main with 74-column body line fails pre-push check."""
        base, _, body_74 = self.setup_ops_sync_fixture()
        invalid_merge_msg = (
            f"Merge branch 'main' of upstream into main\n\n{body_74}\n\n"
            "Signed-off-by: Hook Test <hook@example.test>"
        )
        command(
            self.repo, "git", "merge", "--no-ff", "-q", "--no-verify",
            "-m", invalid_merge_msg, "upstream/main",
        )
        bad_merge_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        original = Path.cwd()
        try:
            os.chdir(self.repo)
            with self.assertRaises(HookError):
                hooks.check_commit_message_range(base, bad_merge_sha, remote="origin")
        finally:
            os.chdir(original)

    def test_other_push_remotes_bound_exceeded_raises(self):
        """Verify other_push_remotes raises HookError when configured remotes exceed MAX_REMOTES."""
        self.assertTrue(hasattr(hooks, "MAX_REMOTES"))
        fake_remotes = b"\n".join(f"remote{i}".encode() for i in range(hooks.MAX_REMOTES + 10))
        with mock.patch("hooks.git", return_value=fake_remotes):
            with self.assertRaises(HookError) as ctx:
                hooks.other_push_remotes("origin")
            self.assertIn(str(hooks.MAX_REMOTES), str(ctx.exception))

    def test_other_remote_refs_bound_exceeded_raises(self):
        """Verify other_remote_refs raises HookError when tracking refs exceed bound."""
        self.assertTrue(hasattr(hooks, "MAX_COMMIT_MESSAGE_COMMITS"))
        fake_refs = b"\n".join(f"0123456789abcdef0123456789abcdef0123456{i:03d}".encode()
                               for i in range(hooks.MAX_COMMIT_MESSAGE_COMMITS + 10))
        with mock.patch("hooks.git", return_value=fake_refs):
            with self.assertRaises(HookError) as ctx:
                hooks.other_remote_refs(["origin"])
            self.assertIn(str(hooks.MAX_COMMIT_MESSAGE_COMMITS), str(ctx.exception))

    def test_other_push_remotes_url_target_excludes_matching_remote(self):
        """A push to a URL resolves remote.NAME.url/pushurl and drops the matching remote."""
        target_url = "git@github.com:example/repo.git"
        config_output = (
            f"remote.origin.url {target_url}\n"
            "remote.upstream.url https://github.com/upstream/repo.git\n"
        ).encode()

        def fake_git(*args, **kwargs):
            if args[0] == "remote":
                return b"origin\nupstream\n"
            if args[0] == "config":
                return config_output
            return b""

        with mock.patch("hooks.git", side_effect=fake_git):
            remotes = hooks.other_push_remotes(target_url)
        self.assertEqual(remotes, ["upstream"])

    def test_other_push_remotes_rejects_excess_url_entries(self):
        """A remote URL config with more entries than the bound is refused (HISS-02), not scanned."""
        excess = b"\n".join(
            f"remote.r{i}.url https://host/{i}.git".encode()
            for i in range(2 * hooks.MAX_REMOTES + 1)
        )

        def fake_git(*args, **kwargs):
            """Stub git: one remote, but an over-bound list of URL config entries."""
            if args[0] == "remote":
                return b"origin\n"
            if args[0] == "config":
                return excess
            return b""

        with mock.patch("hooks.git", side_effect=fake_git):
            with self.assertRaises(HookError) as ctx:
                hooks.other_push_remotes("origin")
        self.assertIn(str(2 * hooks.MAX_REMOTES), str(ctx.exception))

    def test_ref_deleted_after_enumeration_still_lets_check_run(self):
        """A ref deleted after enumeration passes object names so check runs without error."""
        base, upstream_sha, _ = self.setup_ops_sync_fixture()
        valid_merge_msg = (
            "Merge branch 'main' of upstream into main\n\n"
            "Signed-off-by: Hook Test <hook@example.test>"
        )
        command(
            self.repo, "git", "merge", "--no-ff", "-q", "--no-verify",
            "-m", valid_merge_msg, "upstream/main",
        )
        merge_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        original = Path.cwd()
        try:
            os.chdir(self.repo)
            refs = hooks.other_remote_refs(["upstream"])
            self.assertIn(upstream_sha, refs)
            self.assertFalse(any(r.startswith("refs/") for r in refs))

            command(self.repo, "git", "update-ref", "-d", "refs/remotes/upstream/main")
            with mock.patch("hooks.other_remote_refs", return_value=refs):
                hooks.check_commit_message_range(base, merge_sha, remote="origin")
        finally:
            os.chdir(original)

    def test_stored_commit_comment_line_and_scissors_with_bad_footer_fails(self):
        """A stored commit with comment line and scissors tail holding bad footer fails validation."""
        base, _, _ = self.setup_ops_sync_fixture()
        bad_stored_msg = (
            "feat: add feature\n\n"
            "# a comment line\n"
            "# ------------------------ >8 ------------------------\n"
            "BREAKING CHANGE: change without migration footer"
        )
        self.write("change.txt", "change\n")
        command(
            self.repo, "git", "commit", "-q", "-s", "--no-verify",
            "-m", bad_stored_msg,
        )
        head = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        original = Path.cwd()
        try:
            os.chdir(self.repo)
            with self.assertRaises(HookError):
                hooks.check_commit_message_range(base, head, remote="origin")
        finally:
            os.chdir(original)


    def test_commit_message_range_single_remote_fixture_keeps_existing_behaviour(self):
        """A single-remote fixture retains today's behaviour: unskipped range checking."""
        origin = Path(self.temp.name) / "origin.git"
        command(self.repo, "git", "init", "--bare", "-q", "-b", "main", str(origin))
        command(self.repo, "git", "remote", "add", "origin", str(origin))
        command(self.repo, "git", "push", "-q", "-u", "origin", "main")
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        self.write("valid.txt", "valid\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "feat: valid commit\n\nwrapped line")
        valid_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        original = Path.cwd()
        try:
            os.chdir(self.repo)
            hooks.check_commit_message_range(base, valid_sha, remote="origin")

            body_74 = ("word " * 14) + "abcd"
            self.write("invalid.txt", "invalid\n")
            command(
                self.repo, "git", "commit", "-q", "-s", "--no-verify",
                "-m", f"feat: invalid commit\n\n{body_74}",
            )
            invalid_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

            with self.assertRaises(HookError):
                hooks.check_commit_message_range(base, invalid_sha, remote="origin")
        finally:
            os.chdir(original)

    def setup_target_main_merge_message_fixture(self):
        """Set up origin main with a 74-column commit merged into topic; return fixture SHAs."""
        origin = Path(self.temp.name) / "origin.git"
        command(self.repo, "git", "init", "--bare", "-q", "-b", "main", str(origin))
        command(self.repo, "git", "remote", "add", "origin", str(origin))
        command(self.repo, "git", "push", "-q", "-u", "origin", "main")

        command(self.repo, "git", "checkout", "-q", "-b", "topic")
        self.write("topic.txt", "topic\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "feat: start topic branch")
        topic_base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        command(self.repo, "git", "checkout", "-q", "main")
        body_74 = ("word " * 14) + "abcd"
        self.write("main_squash.txt", "main\n")
        command(
            self.repo, "git", "-c", "user.name=GitHub", "-c", "user.email=noreply@github.com",
            "commit", "-q", "-s", "--no-verify",
            "-m", f"feat: squash commit on origin main\n\n{body_74}",
        )
        main_wide = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        # The forge publishes its squash commit: origin takes it by fetch, so no client pre-push hook judges it.
        command(origin, "git", "fetch", "-q", str(self.repo), "main:main")
        command(self.repo, "git", "fetch", "-q", "origin")

        command(self.repo, "git", "checkout", "-q", "topic")
        merge_msg = "Merge remote-tracking branch 'origin/main' into topic\n\nSigned-off-by: Hook Test <hook@example.test>"
        command(
            self.repo, "git", "merge", "--no-ff", "-q", "--no-verify",
            "-m", merge_msg, "origin/main",
        )
        merge_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        return origin, topic_base, main_wide, merge_sha, body_74

    def test_commit_message_range_skips_target_default_branch_merged_into_pr_branch(self):
        """Merging target-remote main skips main's commits while still judging own commits."""
        origin, topic_base, _, merge_sha, body_74 = self.setup_target_main_merge_message_fixture()
        original = Path.cwd()
        try:
            os.chdir(self.repo)
            hooks.check_commit_message_range(topic_base, merge_sha, remote="origin")
            hooks.check_commit_message_range(topic_base, merge_sha, remote=str(origin))

            # Fallback to local refs/remotes/origin/HEAD symref when remote HEAD symref unavailable.
            main_tip = command(self.repo, "git", "rev-parse", "refs/remotes/origin/main").stdout.decode().strip()
            (origin / "HEAD").write_text(main_tip + "\n", encoding="utf-8")
            command(self.repo, "git", "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
            hooks.check_commit_message_range(topic_base, merge_sha, remote="origin")

            # Own commit in the same range with a 74-column body line is still refused.
            self.write("own_wide.txt", "own\n")
            command(
                self.repo, "git", "commit", "-q", "-s", "--no-verify",
                "-m", f"feat: own overwide commit\n\n{body_74}",
            )
            own_wide = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
            with self.assertRaises(HookError):
                hooks.check_commit_message_range(topic_base, own_wide, remote="origin")
        finally:
            os.chdir(original)

    def publish_main_into_topic(self, origin):
        """Publish local main to origin as the forge does, fetch it and merge origin/main into topic; return the merge."""
        command(origin, "git", "fetch", "-q", str(self.repo), "main:main")
        command(self.repo, "git", "fetch", "-q", "origin")
        command(self.repo, "git", "checkout", "-q", "topic")
        command(self.repo, "git", "merge", "--no-ff", "-q", "--no-verify", "-m",
                "Merge origin/main again\n\nSigned-off-by: Hook Test <hook@example.test>", "origin/main")
        return command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

    def merge_own_main_commit(self, message):
        """Publish an own commit on target main beside the fixture's overwide upstream one, then merge main in."""
        origin, topic_base, _, _, _ = self.setup_target_main_merge_message_fixture()
        command(self.repo, "git", "checkout", "-q", "main")
        self.write("own_main.txt", "own\n")
        command(self.repo, "git", "commit", "-q", "-s", "--no-verify", "-m", message)
        own_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        return topic_base, self.publish_main_into_topic(origin), own_sha

    def message_check_output(self, base, head, refused):
        """Run the message check from the fixture repository; return its printed lines."""
        original = Path.cwd()
        try:
            os.chdir(self.repo)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                if refused:
                    with self.assertRaises(HookError):
                        hooks.check_commit_message_range(base, head, remote="origin")
                else:
                    hooks.check_commit_message_range(base, head, remote="origin")
        finally:
            os.chdir(original)
        return out.getvalue()

    def assert_message_fetch_retry(self, rewind):
        """Move only origin/main during the real range check and verify both attempts' exclusions."""
        origin, base, wide, head, _ = self.setup_target_main_merge_message_fixture()
        parent = command(origin, "git", "rev-parse", "main^").stdout.decode().strip()
        before, after = (wide, parent) if rewind else (parent, wide)
        command(self.repo, "git", "update-ref", "refs/remotes/origin/main", before)
        command(origin, "git", "update-ref", "refs/heads/main", after)
        check = hooks.run_commit_excludes
        attempts = []

        def fetch_then_check(cmd, refs):
            """Fetch after the own-commit walk, before the CLI reads the pinned exclusions."""
            if not attempts:
                command(self.repo, "git", "fetch", "-q", "origin")
            attempts.append(refs)
            check(cmd, refs)

        with mock.patch("hooks.run_commit_excludes", side_effect=fetch_then_check), \
                mock.patch("hooks.own_target_commits", wraps=hooks.own_target_commits) as walk, \
                mock.patch("hooks.advertised_default_branch", wraps=hooks.advertised_default_branch) as lookup:
            self.message_check_output(base, head, refused=rewind)
        self.assertEqual(attempts, [[before], [after]])
        self.assertEqual(walk.call_args_list, [mock.call(sha, base, head) for sha in (before, after)])
        lookup.assert_called_once_with("origin")

    def test_message_fetch_rewind_discards_stale_pass(self):
        """The overwide commit leaves main during the check and must be refused."""
        self.assert_message_fetch_retry(rewind=True)

    def test_message_fetch_advance_discards_stale_refusal(self):
        """The overwide commit reaches main during the check and must be exempted."""
        self.assert_message_fetch_retry(rewind=False)

    def test_message_fetch_advance_keeps_uncollected_own_commit_checked(self):
        """A fetch after the walk leaves an own commit in the first range and judged alone on retry."""
        base, head, own = self.merge_own_main_commit("invalid own subject")
        previous = command(self.repo, "git", "rev-parse", f"{own}^").stdout.decode().strip()
        command(self.repo, "git", "update-ref", "refs/remotes/origin/main", previous)
        walk = hooks.own_target_commits

        def walk_then_fetch(target, start, end):
            """Move the live ref after the first walk has missed the invalid commit."""
            commits = walk(target, start, end)
            if target == previous:
                self.assertEqual(commits, [])
                command(self.repo, "git", "fetch", "-q", "origin")
            return commits

        with mock.patch("hooks.own_target_commits", side_effect=walk_then_fetch), \
                mock.patch("hooks.run_commit_excludes", wraps=hooks.run_commit_excludes) as check:
            out = self.message_check_output(base, head, refused=True)
        self.assertEqual([call.args[1] for call in check.call_args_list], [[previous], [own]])
        self.assertIn(f"own commit {own[:12]} on refs/remotes/origin/main judged alone", out)

    def test_message_pinned_target_counts_toward_ref_bound(self):
        """One other ref and the pinned target fit two slots but exceed one."""
        _, base, _, head, _ = self.setup_target_main_merge_message_fixture()
        command(self.repo, "git", "remote", "add", "upstream", str(self.repo))
        command(self.repo, "git", "update-ref", "refs/remotes/upstream/topic", base)
        with mock.patch("hooks.MAX_COMMIT_MESSAGE_COMMITS", 2):
            self.message_check_output(base, head, refused=False)
        with contextlib.chdir(self.repo), mock.patch("hooks.MAX_COMMIT_MESSAGE_COMMITS", 1), \
                self.assertRaisesRegex(HookError, "remote tracking refs exceed 1"):
            hooks.check_commit_message_range(base, head, remote="origin")

    def test_message_unset_email_names_entire_remote(self):
        """A slash in a remote name survives the unset-email diagnostic."""
        _, base, _, head, _ = self.setup_target_main_merge_message_fixture()
        command(self.repo, "git", "remote", "rename", "origin", "org/origin")
        command(self.repo, "git", "config", "user.email", "")
        with contextlib.chdir(self.repo), contextlib.redirect_stdout(io.StringIO()) as out, \
                self.assertRaisesRegex(HookError, "check-commits"):
            hooks.check_commit_message_range(base, head, remote="org/origin")
        self.assertIn("unresolved for org/origin: user.email unset", out.getvalue())

    def test_commit_message_range_judges_own_commit_on_target_main(self):
        """An overwide own commit on target main is refused by its own check, after the range check passed."""
        body_74 = ("word " * 14) + "abcd"
        base, merge_sha, own_sha = self.merge_own_main_commit(f"feat: own overwide commit on main\n\n{body_74}")
        out = self.message_check_output(base, merge_sha, refused=True)
        self.assertEqual(out.strip().splitlines()[-1],
                         f"Commit message check: own commit {own_sha[:12]} on refs/remotes/origin/main judged alone")

    def merge_own_root_into_topic(self, message):
        """Merge an own root commit with message into main, publish main and merge it into topic; return
        (pushed base, merge commit, root commit)."""
        origin, base, _, _, _ = self.setup_target_main_merge_message_fixture()
        command(self.repo, "git", "checkout", "-q", "--orphan", "own-root")
        command(self.repo, "git", "rm", "-rfq", ".")
        self.write("root.txt", "root\n")
        command(self.repo, "git", "add", "root.txt")
        command(self.repo, "git", "commit", "-q", "-s", "--no-verify", "-m", message)
        root = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        command(self.repo, "git", "checkout", "-q", "-f", "main")
        command(self.repo, "git", "merge", "--no-ff", "-q", "--no-verify", "--allow-unrelated-histories", "-m",
                "Merge own root into main\n\nSigned-off-by: Hook Test <hook@example.test>", "own-root")
        return base, self.publish_main_into_topic(origin), root

    def test_commit_message_range_judges_own_root_commit_on_target_main(self):
        """An own root commit that main reaches has no parent: its own check starts at the pushed base and passes."""
        base, merge_sha, root = self.merge_own_root_into_topic("feat: own root commit")
        out = self.message_check_output(base, merge_sha, refused=False)
        self.assertIn(f"own commit {root[:12]} on refs/remotes/origin/main judged alone", out)

    def test_commit_message_range_refuses_overwide_own_root_on_target_main(self):
        """An overwide own root commit that main reaches is judged from the pushed base and refused."""
        body_74 = ("word " * 14) + "abcd"
        base, merge_sha, root = self.merge_own_root_into_topic(f"feat: overwide own root commit\n\n{body_74}")
        out = self.message_check_output(base, merge_sha, refused=True)
        self.assertEqual(out.strip().splitlines()[-1],
                         f"Commit message check: own commit {root[:12]} on refs/remotes/origin/main judged alone")

    def publish_own_merge_on_main(self, subject):
        """Publish an own merge with an overwide upstream second parent."""
        origin, base, _, _, body_74 = self.setup_target_main_merge_message_fixture()
        command(self.repo, "git", "checkout", "-q", "-b", "side", "main")
        self.write("side.txt", "side\n")
        command(self.repo, "git", "-c", "user.name=GitHub", "-c", "user.email=noreply@github.com", "commit", "-q",
                "-s", "--no-verify", "-m", f"feat: upstream side commit\n\n{body_74}")
        command(self.repo, "git", "checkout", "-q", "main")
        command(self.repo, "git", "merge", "--no-ff", "-q", "--no-verify", "-m",
                f"{subject}\n\nSigned-off-by: Hook Test <hook@example.test>", "side")
        own_merge = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        return base, self.publish_main_into_topic(origin), own_merge

    def test_commit_message_range_judges_own_merge_on_main_by_first_parent(self):
        """An own merge on main is judged alone along its first parent: the overwide upstream commit it merged stays out."""
        base, merge_sha, own_merge = self.publish_own_merge_on_main("Merge side into main")
        out = self.message_check_output(base, merge_sha, refused=False)
        self.assertIn(f"own commit {own_merge[:12]} on refs/remotes/origin/main judged alone", out)

    def test_commit_message_range_refuses_invalid_own_merge_on_main(self):
        """The merge's own invalid subject still fails the first-parent check."""
        base, head, merge = self.publish_own_merge_on_main("invalid merge subject")
        out = self.message_check_output(base, head, refused=True)
        self.assertIn(f"own commit {merge[:12]} on refs/remotes/origin/main judged alone", out)

    def assert_unresolved_ranges(self, target, reason, base, head, wide):
        """Both policies must see the unsigned, overwide commit when the target is unresolved."""
        with contextlib.chdir(self.repo), mock.patch.dict(os.environ, isolated_git_env(), clear=True), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(common.git("config", "--get", "--type=bool", "commit.gpgsign").strip(), b"true")
            with self.assertRaisesRegex(HookError, "check-commits"):
                hooks.check_commit_message_range(base, head, remote=target)
            self.assertIn(reason, out.getvalue())
            out.seek(0)
            out.truncate()
            with self.assertRaisesRegex(HookError, f"{wide[:12]}.*no signature"):
                hooks.check_signature_range(base, head, remote=target)
            self.assertIn(reason, out.getvalue())

    def test_both_ranges_refuse_unconfigured_shared_and_differing_urls(self):
        """Neither an ambiguous URL nor a different push destination vouches for origin/main."""
        origin, base, wide, head, _ = self.setup_target_main_merge_message_fixture()
        command(self.repo, "git", "config", "commit.gpgsign", "true")
        command(self.repo, "git", "remote", "add", "mirror", str(origin))
        self.assert_unresolved_ranges(str(origin), "several configured remotes", base, head, wide)
        command(self.repo, "git", "config", "--remove-section", "remote.mirror")
        command(self.repo, "git", "config", "remote.origin.pushurl", str(self.repo))
        self.assert_unresolved_ranges("origin", "pushurl differs", base, head, wide)
        command(self.repo, "git", "config", "--remove-section", "remote.origin")
        self.assert_unresolved_ranges("origin", "remote not configured locally", base, head, wide)

    def test_both_ranges_refuse_outside_head_and_symbolic_tracking_ref(self):
        """A symbolic tracking ref or a local HEAD outside origin leaves the bad commit checked."""
        origin, base, wide, head, _ = self.setup_target_main_merge_message_fixture()
        command(self.repo, "git", "config", "commit.gpgsign", "true")
        command(self.repo, "git", "symbolic-ref", "refs/remotes/origin/main", "refs/heads/main")
        self.assert_unresolved_ranges("origin", "is a symbolic ref", base, head, wide)
        (origin / "HEAD").write_text(wide + "\n", encoding="utf-8")
        command(self.repo, "git", "symbolic-ref", "refs/remotes/origin/HEAD", "refs/heads/main")
        self.assert_unresolved_ranges("origin", "outside the remote", base, head, wide)

    def test_own_target_commits_unrelated_target_is_empty(self):
        """A target that shares no history with the pushed head has no merge base: no own commit is on it."""
        _origin, base, _main_wide, merge_sha, _body = self.setup_target_main_merge_message_fixture()
        command(self.repo, "git", "checkout", "-q", "--orphan", "unrelated")
        command(self.repo, "git", "rm", "-rfq", ".")
        self.write("unrelated.txt", "unrelated\n")
        command(self.repo, "git", "add", "unrelated.txt")
        command(self.repo, "git", "commit", "-q", "-s", "--no-verify", "-m", "feat: unrelated history")
        unrelated = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        original = Path.cwd()
        try:
            os.chdir(self.repo)
            self.assertEqual(hooks.own_target_commits(unrelated, base, merge_sha), [])
        finally:
            os.chdir(original)

    def test_commit_message_range_keeps_upstream_out_beside_valid_own_commit(self):
        """A valid own commit on target main leaves the overwide upstream commit out of the check: the push passes."""
        base, merge_sha, own_sha = self.merge_own_main_commit(
            "feat: own commit on main\n\nSigned-off-by: Hook Test <hook@example.test>")
        out = self.message_check_output(base, merge_sha, refused=False)
        self.assertIn(f"own commit {own_sha[:12]} on refs/remotes/origin/main judged alone", out)

    def test_commit_message_range_unresolvable_target_default_refuses_and_prints_reason(self):
        """When neither remote HEAD nor local symref resolves, commit check fails closed and says why."""
        origin, topic_base, main_wide, merge_sha, _ = self.setup_target_main_merge_message_fixture()
        (origin / "HEAD").write_text(main_wide + "\n", encoding="utf-8")
        command(self.repo, "git", "update-ref", "--no-deref", "-d", "refs/remotes/origin/HEAD", ok=False)

        original = Path.cwd()
        try:
            os.chdir(self.repo)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                with self.assertRaises(HookError):
                    hooks.check_commit_message_range(topic_base, merge_sha, remote="origin")
            self.assertIn("target default branch unresolved for origin", out.getvalue())
            self.assertIn("remote HEAD symref unavailable", out.getvalue())
        finally:
            os.chdir(original)

    def test_ci_workflow_enforces_commit_message_policy_on_main_push(self):
        """ci.yml requires forge check-commits on push to main with BEFORE_SHA and --first-parent.

        The assertions read the workflow text directly, with no YAML parser, so the self-test interpreter
        needs no PyYAML and the policy check can neither be skipped nor reported as passing when absent.
        """
        ci_path = ROOT / ".github" / "workflows" / "ci.yml"
        self.assertTrue(ci_path.is_file(), f"{ci_path} must exist")
        text = ci_path.read_text(encoding="utf-8")
        # Slice the one named push-to-main step from its "- name:" to the next step header, so the fields
        # below are asserted against that step alone, not anywhere in the workflow.
        marker = "Enforce Commit Message Policy on Main Push"
        start = text.find(marker)
        self.assertNotEqual(start, -1, "ci.yml must contain the push-to-main policy step")
        step_start = text.rfind("- name:", 0, start)
        self.assertNotEqual(step_start, -1, "the policy step must be a named workflow step")
        next_step = text.find("\n      - name:", start)
        step = text[step_start: next_step if next_step != -1 else len(text)]
        for needle in (
            "github.event_name == 'push'",
            "refs/heads/main",
            "forge check-commits",
            "BEFORE_SHA: ${{ github.event.before }}",
            "HEAD_SHA: ${{ github.sha }}",
            '--base="$BEFORE_SHA"',
            '--head="$HEAD_SHA"',
            "--first-parent",
            "0000000000000000000000000000000000000000",
            "force push",
        ):
            self.assertIn(needle, step, f"push-to-main policy step must carry {needle!r}")

    def test_forge_check_commits_fails_on_74_column_body_commit(self):
        """A commit with a 74-column body line fails forge check-commits with non-zero exit."""
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        body_74 = ("word " * 14) + "abcd"
        self.write("change.txt", "change\n")
        command(
            self.repo, "git", "commit", "-q", "-s", "--no-verify",
            "-m", f"feat: wide body\n\n{body_74}",
        )
        head = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        result = command(
            self.repo, cli_path(self.repo), "forge", "check-commits",
            f"--base={base}", f"--head={head}", ok=False,
        )
        self.assertNotEqual(result.returncode, 0)
        output = (result.stdout + result.stderr).decode(errors="replace")
        self.assertIn("74 columns; maximum 72", output)

    def test_signature_check_passes_all_signed_commits(self):
        """All G-status commits pass the signature check."""
        log_output = (
            "aaaa000000000000000000000000000000000000 G\n"
            "bbbb000000000000000000000000000000000000 G\n"
        )
        with mock.patch("hooks.run", side_effect=[b"true\n", log_output.encode()]) as run_cmd, \
                mock.patch("hooks.git", return_value=log_output.encode()) as git_cmd, \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            hooks.check_signature_range("base-sha", "head-sha")
        git_cmd.assert_called_once_with(
            "log", f"--max-count={hooks.MAX_SIGNATURE_COMMITS + 1}",
            "--format=%H %G?", "base-sha..head-sha", "--",
        )
        self.assertIn("2 commit(s)", out.getvalue())
        self.assertIn("verified", out.getvalue())

    def test_signature_check_refuses_unsigned_commit(self):
        """N-status commit raises HookError listing only the bad SHA."""
        log_output = (
            "aaaa000000000000000000000000000000000000 G\n"
            "cccc000000000000000000000000000000000000 N\n"
        )
        with mock.patch("hooks.run", return_value=b"true\n"), \
                mock.patch("hooks.git", return_value=log_output.encode()), \
                self.assertRaises(HookError) as ctx:
            hooks.check_signature_range("base-sha", "head-sha")
        self.assertIn("cccc00000000", str(ctx.exception))
        self.assertIn("no signature", str(ctx.exception))
        self.assertNotIn("aaaa00000000", str(ctx.exception))

    def test_signature_check_refuses_unverifiable_key(self):
        """U-status commit (unknown validity) is refused, not silently accepted."""
        log_output = "dddd000000000000000000000000000000000000 U\n"
        with mock.patch("hooks.run", return_value=b"true\n"), \
                mock.patch("hooks.git", return_value=log_output.encode()), \
                self.assertRaises(HookError) as ctx:
            hooks.check_signature_range("base-sha", "head-sha")
        self.assertIn("dddd00000000", str(ctx.exception))
        self.assertIn("unknown validity", str(ctx.exception))

    def test_signature_check_skips_without_base(self):
        """None or empty base skips the check; git log is not called."""
        for base in (None, ""):
            with self.subTest(base=base), \
                    mock.patch("hooks.run", return_value=b"true\n"), \
                    mock.patch("hooks.git") as git_cmd, \
                    mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                hooks.check_signature_range(base, "head-sha")
            git_cmd.assert_not_called()
            self.assertIn("Signature check: skipped, no pushed-range base", out.getvalue())

    def test_signature_check_skips_when_gpgsign_disabled(self):
        """commit.gpgsign=false skips the check entirely."""
        with mock.patch("hooks.run", return_value=b"false\n"), \
                mock.patch("hooks.git") as git_cmd, \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            hooks.check_signature_range("base-sha", "head-sha")
        git_cmd.assert_not_called()
        self.assertIn("Signature check: skipped, commit.gpgsign not set to true", out.getvalue())

    def test_signature_check_skips_when_gpgsign_unset(self):
        """Unset commit.gpgsign (empty output) skips the check."""
        with mock.patch("hooks.run", return_value=b""), \
                mock.patch("hooks.git") as git_cmd, \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            hooks.check_signature_range("base-sha", "head-sha")
        git_cmd.assert_not_called()
        self.assertIn("Signature check: skipped, commit.gpgsign not set to true", out.getvalue())

    def test_signature_check_refuses_range_exceeding_limit(self):
        """Range with more than MAX_SIGNATURE_COMMITS commits raises HookError."""
        lines = [f"{i:040x} G" for i in range(hooks.MAX_SIGNATURE_COMMITS + 1)]
        log_output = "\n".join(lines) + "\n"
        with mock.patch("hooks.run", return_value=b"true\n"), \
                mock.patch("hooks.git", return_value=log_output.encode()), \
                self.assertRaises(HookError) as ctx:
            hooks.check_signature_range("base-sha", "head-sha")
        self.assertIn("exceeds", str(ctx.exception))
        self.assertIn(str(hooks.MAX_SIGNATURE_COMMITS), str(ctx.exception))

    def test_signature_check_accepts_range_at_limit(self):
        """Exactly MAX_SIGNATURE_COMMITS commits passes without overflow error."""
        lines = [f"{i:040x} G" for i in range(hooks.MAX_SIGNATURE_COMMITS)]
        log_output = "\n".join(lines) + "\n"
        with mock.patch("hooks.run", return_value=b"true\n"), \
                mock.patch("hooks.git", return_value=log_output.encode()), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            hooks.check_signature_range("base-sha", "head-sha")
        self.assertIn(f"{hooks.MAX_SIGNATURE_COMMITS} commit(s)", out.getvalue())

    def test_signature_check_refuses_malformed_log_line(self):
        """Unparseable git log line raises HookError instead of silent skip."""
        log_output = "aaaa000000000000000000000000000000000000 G\nmalformed-line\n"
        with mock.patch("hooks.run", return_value=b"true\n"), \
                mock.patch("hooks.git", return_value=log_output.encode()), \
                self.assertRaises(HookError) as ctx:
            hooks.check_signature_range("base-sha", "head-sha")
        self.assertIn("unparseable", str(ctx.exception))
        self.assertIn("malformed-line", str(ctx.exception))

    def test_signature_range_skips_published_commits_in_two_remote_fixture(self):
        """In a two-remote fixture, unverifiable commits published on upstream are skipped while own commits fail."""
        origin = Path(self.temp.name) / "origin.git"
        command(self.repo, "git", "init", "--bare", "-q", "-b", "main", str(origin))
        command(self.repo, "git", "remote", "add", "origin", str(origin))
        command(self.repo, "git", "push", "-q", "-u", "origin", "main")
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        upstream = Path(self.temp.name) / "upstream.git"
        command(self.repo, "git", "init", "--bare", "-q", "-b", "main", str(upstream))
        command(self.repo, "git", "remote", "add", "upstream", str(upstream))

        # 1. Upstream commit without valid signature (published on upstream remote)
        self.write("upstream.txt", "upstream\n")
        command(
            self.repo, "git", "-c", "user.email=upstream@example.test",
            "commit", "-q", "-s", "--no-verify", "--no-gpg-sign",
            "-m", "feat: upstream commit without signature",
        )
        upstream_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        command(self.repo, "git", "push", "-q", "-u", "upstream", "main")

        def fake_run(args, *r_args, **r_kwargs):
            """Report commit.gpgsign as true and pass every other command to the real run."""
            if args[:4] == ["git", "config", "--get", "--type=bool"] and args[4:] == ["commit.gpgsign"]:
                return b"true\n"
            return common.run(args, *r_args, **r_kwargs)

        original = Path.cwd()
        try:
            os.chdir(self.repo)
            with mock.patch("hooks.run", side_effect=fake_run):
                # A commit published on the other remote with an unverifiable signature is left out and passes
                with io.StringIO() as out, mock.patch("sys.stdout", out):
                    hooks.check_signature_range(base, upstream_sha, remote="origin")
                    output = out.getvalue()
                    self.assertIn("1 published commit(s) in", output)
                    self.assertIn(upstream_sha, output)

                # 2. Own unsigned commit on top of it still fails naming its sha
                self.write("own.txt", "own\n")
                command(
                    self.repo, "git", "commit", "-q", "-s", "--no-verify", "--no-gpg-sign",
                    "-m", "feat: own unsigned commit",
                )
                own_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
                command(self.repo, "git", "update-ref", "refs/remotes/upstream/own", own_sha)

                with self.assertRaises(HookError) as ctx:
                    hooks.check_signature_range(base, own_sha, remote="origin")
                self.assertIn(own_sha[:12], str(ctx.exception))
                self.assertNotIn(upstream_sha[:12], str(ctx.exception))
        finally:
            os.chdir(original)

    def test_signature_range_single_remote_fixture_refuses_unverifiable_commit(self):
        """A single-remote fixture retains today's refusal of an unverifiable commit."""
        origin = Path(self.temp.name) / "origin.git"
        command(self.repo, "git", "init", "--bare", "-q", "-b", "main", str(origin))
        command(self.repo, "git", "remote", "add", "origin", str(origin))
        command(self.repo, "git", "push", "-q", "-u", "origin", "main")
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        self.write("unverified.txt", "unverified\n")
        command(
            self.repo, "git", "commit", "-q", "-s", "--no-verify", "--no-gpg-sign",
            "-m", "feat: unverified commit",
        )
        unverified_sha = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

        def fake_run(args, *r_args, **r_kwargs):
            """Report commit.gpgsign as true and pass every other command to the real run."""
            if args[:4] == ["git", "config", "--get", "--type=bool"] and args[4:] == ["commit.gpgsign"]:
                return b"true\n"
            return common.run(args, *r_args, **r_kwargs)

        original = Path.cwd()
        try:
            os.chdir(self.repo)
            with mock.patch("hooks.run", side_effect=fake_run):
                with self.assertRaises(HookError) as ctx:
                    hooks.check_signature_range(base, unverified_sha, remote="origin")
                self.assertIn(unverified_sha[:12], str(ctx.exception))
        finally:
            os.chdir(original)

    def test_signature_range_bound_applies_to_remaining_commits(self):
        """The range bound MAX_SIGNATURE_COMMITS still applies to the remaining commits."""
        lines = [f"{i:040x} G" for i in range(hooks.MAX_SIGNATURE_COMMITS + 1)]
        log_output = "\n".join(lines) + "\n"
        with mock.patch("hooks.run", side_effect=[b"true\n", log_output.encode()]), \
                upstream_refs(return_value=["upstream-sha"]), \
                mock.patch("hooks.git", side_effect=[b"", b"600\n"]), \
                self.assertRaises(HookError) as ctx:
            hooks.check_signature_range("base-sha", "head-sha", remote="origin")
        self.assertIn("exceeds", str(ctx.exception))
        self.assertIn(str(hooks.MAX_SIGNATURE_COMMITS), str(ctx.exception))


    def test_real_checkpoint_push_builds_and_tests_without_release_receipt(self):
        skip_without_race_detector(self)
        self.write("go.mod", "module example.test/checkpoint\n\ngo 1.27\n")
        self.write("value.go", "package checkpoint\n\nfunc Value() int { return 1 }\n")
        self.write("value_test.go", 'package checkpoint\n\nimport "testing"\n\n'
                   'func TestValue(t *testing.T) {\n\tif Value() != 1 {\n\t\tt.Fatal("wrong value")\n\t}\n}\n')
        # Valid syntax, but no signing authority or release gate implementation.
        self.write(".standards.yaml", 'receipt:\n  public_key: ""\n')
        command(self.repo, "git", "commit", "-q", "-s", "-m", "feat: add checkpoint fixture")
        remote = Path(self.temp.name) / "remote.git"
        command(self.repo, "git", "init", "--bare", "-q", str(remote))
        command(self.repo, "git", "remote", "add", "origin", str(remote))
        result = command(self.repo, "git", "push", "origin", "HEAD:refs/heads/checkpoint/wip")
        output = result.stdout + result.stderr
        self.assertIn(b"Checkpoint Go scope: example.test/checkpoint", output)
        self.assertIn(b"ok  \texample.test/checkpoint", output)
        self.assertIn(b"WIP checkpoint:", output)
        self.assertIn(b"no release receipt issued", output)
        self.assertEqual(command(remote, "git", "rev-parse", "refs/heads/checkpoint/wip").stdout,
                         command(self.repo, "git", "rev-parse", "HEAD").stdout)
        self.assertFalse((self.repo / ".git/praetor-receipts").exists())
        self.assertFalse((self.repo / ".standards-receipt.json").exists())
        # Existing remote checkpoints cannot become trusted strict baselines.
        # Promotion must reach strict checks and reject the absent state-audit
        # bootstrap target before attempting the remaining release pipeline.
        for destination in ("refs/heads/review/wip", "refs/tags/checkpoint/wip"):
            rejected = command(self.repo, "git", "push", "origin", "HEAD:" + destination, ok=False)
            self.assertNotEqual(rejected.returncode, 0, rejected.stdout + rejected.stderr)
            self.assertMissingMakeTarget(rejected, "state-audit")
            self.assertNotIn(b"WIP checkpoint:", rejected.stdout + rejected.stderr)
            self.assertEqual(command(self.repo, "git", "ls-remote", "origin", destination).stdout, b"")
        mixed_refs = ("refs/heads/checkpoint/mixed", "refs/heads/review/mixed")
        rejected = command(self.repo, "git", "push", "origin",
                           *("HEAD:" + ref for ref in mixed_refs), ok=False)
        self.assertNotEqual(rejected.returncode, 0, rejected.stdout + rejected.stderr)
        self.assertMissingMakeTarget(rejected, "state-audit")
        self.assertEqual(command(self.repo, "git", "ls-remote", "origin", *mixed_refs).stdout, b"")
        self.assertFalse((self.repo / ".git/praetor-receipts").exists())
        self.assertFalse((self.repo / ".standards-receipt.json").exists())

    def test_push_destination_controls_mode_and_mixed_refs_still_run_strict_checks(self):
        """Verify pre_push selects checkpoint or strict mode from the destination ref."""
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        self.write("README.md", "# Checkpoint routing\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "docs: test destination policy")
        head = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        checkpoint = f"refs/heads/main {head} refs/heads/checkpoint/wip {base}\n"
        strict = f"refs/heads/checkpoint/local {head} refs/heads/main {base}\n"
        original = Path.cwd()
        try:
            os.chdir(self.repo)
            # Only the destination determines policy; the local branch is irrelevant.
            with mock.patch("hooks.sys.stdin", io.StringIO(strict)), \
                    mock.patch("hooks.check_refactor_range"), \
                    mock.patch("hooks.check_docstring_range"), \
                    mock.patch("hooks.checkpoint_checks") as wip, \
                    mock.patch("hooks.source_checks", return_value=False) as full:
                pre_push("origin")
                full.assert_called_once()
                wip.assert_not_called()
            # An already-checked WIP commit cannot suppress the strict check for
            # that same commit/base, including after a duplicate checkpoint ref.
            for protocol in (checkpoint + strict, checkpoint + checkpoint + strict, strict + checkpoint):
                with self.subTest(protocol=protocol), \
                        mock.patch("hooks.sys.stdin", io.StringIO(protocol)), \
                        mock.patch("hooks.check_refactor_range"), \
                        mock.patch("hooks.check_docstring_range"), \
                        mock.patch("hooks.source_checks", side_effect=HookError("strict release rejected")) as full:
                    with self.assertRaisesRegex(HookError, "strict release rejected"):
                        pre_push("origin")
                    full.assert_called_once()
            # File checks are mandatory before either mode's source checks.
            with mock.patch("hooks.sys.stdin", io.StringIO(checkpoint)), \
                    mock.patch("hooks.check_refactor_range"), \
                    mock.patch("hooks.check_docstring_range"), \
                    mock.patch("hooks.file_checks", side_effect=HookError("invalid snapshot syntax")), \
                    mock.patch("hooks.checkpoint_checks") as wip:
                with self.assertRaisesRegex(HookError, "invalid snapshot syntax"):
                    pre_push("origin")
                wip.assert_not_called()
        finally:
            os.chdir(original)

    def test_real_merge_and_rewrite_stages(self):
        base = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        command(self.repo, "git", "checkout", "-q", "-b", "topic")
        self.write("topic.md", "topic\n")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "docs: add topic")
        tip = command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()
        command(self.repo, "git", "checkout", "-q", "main")
        command(self.repo, "git", "merge", "--no-ff", "--no-commit", "topic")
        command(self.repo, "git", "commit", "-s", "-m", "chore: merge topic")
        merged = self.hook("post-merge")
        self.assertEqual(merged.returncode, 0, merged.stdout + merged.stderr)
        # The fixture is no engine checkout: the real engine skips the refresh, silently.
        self.assertNotIn(b"engine install", merged.stdout + merged.stderr)
        rewritten = self.hook("post-rewrite", data=f"{base} {tip}\n".encode())
        self.assertEqual(rewritten.returncode, 0, rewritten.stdout + rewritten.stderr)
        self.assertNotEqual(self.hook("post-rewrite", data=b"bad\n").returncode, 0)


def upstream_refs(**answers):
    """Supply only upstream tracking refs, keeping the real checkout out of range tests."""
    return mock.patch.multiple(
        hooks,
        other_push_remotes=mock.Mock(return_value=["upstream"]),
        target_default_ref=mock.Mock(return_value=None),
        other_remote_refs=mock.Mock(**answers),
    )


class CommitExcludeTransport(unittest.TestCase):
    """Revision transport in isolated fixtures; no hooks, credentials or remotes."""

    def test_300_refs_use_one_file_in_order(self):
        """The planted 300-ref regression stays below the real argv cap."""
        self.assert_exclude_file("base", "head", [f"{i:040x}" for i in range(300)])

    def assert_exclude_file(self, base, head, refs):
        """Check exact payload, argument budget, timeout and cleanup for a stable snapshot."""
        received = []

        def capture(args, **kwargs):
            """Assert bounded argv and read the exact ordered exclusion payload."""
            self.assertLess(len(args), 256)
            self.assertFalse(any(arg.startswith("--exclude=") for arg in args))
            self.assertTrue(args[-1].startswith("--exclude-file="))
            path = Path(args[-1].removeprefix("--exclude-file="))
            self.assertEqual(path.read_text(encoding="utf-8"), "\n".join(refs) + "\n")
            self.assertFalse(kwargs["capture"])
            self.assertGreater(kwargs["timeout"], 0)
            self.assertLess(kwargs["timeout"], 180)
            received.append(path)

        with (
            upstream_refs(return_value=refs),
            mock.patch("hooks.praetorctl_path", return_value="praetorctl"),
            mock.patch("hooks.run", side_effect=capture),
        ):
            hooks.check_commit_message_range(base, head, remote="origin")
        self.assertEqual(len(received), 1)
        self.assertFalse(received[0].exists())

    def test_zero_refs_preserve_command(self):
        """An empty snapshot retains the existing exact command and timeout."""
        with mock.patch("hooks.praetorctl_path", return_value="praetorctl"), \
                mock.patch("hooks.run") as run_cmd:
            hooks.check_commit_message_range("base", "head")
        run_cmd.assert_called_once_with(
            ["praetorctl", "forge", "check-commits", "--base=base", "--head=head"],
            capture=False, timeout=180,
        )

    def test_failed_tool_removes_source_and_propagates(self):
        """A refused command cannot leave its revision source behind."""
        paths = []

        def refuse(args, **kwargs):
            """Retain the source name before reporting a tool failure."""
            paths.append(Path(args[-1].removeprefix("--exclude-file=")))
            raise HookError("planted failure")

        with upstream_refs(return_value=["1" * 40]), \
                mock.patch("hooks.praetorctl_path", return_value="praetorctl"), \
                mock.patch("hooks.run", side_effect=refuse), \
                self.assertRaisesRegex(HookError, "planted failure"):
            hooks.check_commit_message_range("base", "head", remote="origin")
        self.assertFalse(paths[0].exists())

    def test_unwritable_exclude_source_names_failure(self):
        """An unavailable temporary source refuses the check with context."""
        with upstream_refs(return_value=["1" * 40]), \
                mock.patch("hooks.praetorctl_path", return_value="praetorctl"), \
                mock.patch("hooks.tempfile.TemporaryDirectory", side_effect=OSError("planted source failure")), \
                self.assertRaisesRegex(HookError, "exclude file: planted source failure"):
            hooks.check_commit_message_range("base", "head", remote="origin")

    def test_signature_refs_use_stdin_at_bound(self):
        """Signature exclusions avoid argv at 300 and the hook's 500-ref bound."""
        args = ["--max-count=501", "--format=%H %G?", "base..head"]
        for count in (300, hooks.MAX_COMMIT_MESSAGE_COMMITS):
            refs = [f"{i:064x}" for i in range(count)]
            with (
                self.subTest(count=count),
                mock.patch("hooks.run", return_value=b"log") as run_cmd,
            ):
                self.assertEqual(hooks.signature_excluded_log(args, refs), b"log")
            run_cmd.assert_called_once_with(
                ["git", "log", *args, "--stdin", "--"],
                data=("^" + "\n^".join(refs) + "\n").encode(),
                timeout=180,
            )

    def test_signature_revision_payload_matches_argv(self):
        """Option-free stdin preserves three exclusions, including an ancestor tip."""
        env = isolated_git_env()
        with tempfile.TemporaryDirectory() as directory:

            def fixture_git(args, data=None):
                """Run only isolated, local fixture Git with a fixed process deadline."""
                return subprocess.run(
                    ["git", *args],
                    input=data,
                    cwd=directory,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=True,
                    timeout=10,
                ).stdout

            fixture_git(["init", "-q"])
            history = []
            for mark, name, parents in (
                (1, "base", ""),
                (2, "ancestor", "from :1\n"),
                (3, "tip", "from :2\n"),
                (4, "side", "from :1\n"),
                (5, "head", "from :3\nmerge :4\n"),
            ):
                history.append(
                    f"commit refs/heads/{name}\nmark :{mark}\n"
                    f"committer Test <test@example.invalid> 1700000000 +0000\n"
                    f"data 4\ntest\n{parents}\n"
                )
            fixture_git(["fast-import", "--quiet"], "".join(history).encode())
            refs = ["refs/heads/tip", "refs/heads/ancestor", "refs/heads/side"]
            args = ["--format=%H", "refs/heads/base..refs/heads/head"]

            def capture(argv, **kwargs):
                """Reject pseudo-options before exercising the actual payload on Git."""
                lines = kwargs["data"].decode().splitlines()
                self.assertFalse(any(line.startswith("-") for line in lines))
                self.assertEqual(lines, [f"^{ref}" for ref in refs])
                return fixture_git(argv[1:], kwargs["data"])

            want = fixture_git(["log", *args, "--not", *refs, "--"])
            self.assertTrue(want)
            with mock.patch("hooks.run", side_effect=capture):
                self.assertEqual(hooks.signature_excluded_log(args, refs), want)

    def test_temporary_source_lifecycle_deadline(self):
        """Blocked creation, opener and cleanup refuse before the outer test timeout."""
        script = r"""
import functools
import sys
import tempfile
import threading
from unittest import mock
sys.path.insert(0, sys.argv[1])
import hooks
hooks.COMMIT_EXCLUDE_TIMEOUT = 0.1
hooks.COMMIT_EXCLUDE_STOP_RESERVE = 0.02
def block(*args, **kwargs):
    "Blocked fixture operation, released only by the lifecycle watchdog."
    threading.Event().wait(10)
create = functools.partial(tempfile.TemporaryDirectory, dir=sys.argv[2])
phase = sys.argv[3]
target = {"create": "hooks.tempfile.TemporaryDirectory", "write": "pathlib.Path.open",
          "cleanup": "tempfile.TemporaryDirectory.cleanup"}[phase]
operation = (mock.patch.object(tempfile.TemporaryDirectory, "cleanup", side_effect=block)
             if phase == "cleanup" else mock.patch(target, side_effect=block))
with mock.patch("hooks.tempfile.TemporaryDirectory", side_effect=create), \
     mock.patch("hooks.other_push_remotes", return_value=["upstream"]), \
     mock.patch("hooks.target_default_ref", return_value=None), \
     mock.patch("hooks.other_remote_refs", return_value=["1" * 40]), \
     mock.patch("hooks.praetorctl_path", return_value="praetorctl"), \
     mock.patch("hooks.run"), operation:
    hooks.check_commit_message_range("base", "head", remote="origin")
"""
        for phase in ("create", "write", "cleanup"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                result = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-c",
                        script,
                        str(RUNNER.parent.resolve()),
                        directory,
                        phase,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("exclude file lifecycle timed out", result.stderr)

    def test_cleanup_failure_refuses_success_and_failure(self):
        """A named removal error cannot silently pass either command outcome."""
        for error in (None, HookError("planted tool failure")):
            with self.subTest(error=error), tempfile.TemporaryDirectory() as directory:
                resource = mock.MagicMock(name=directory)
                resource.name = directory
                resource.__enter__.return_value = directory
                resource.__exit__.side_effect = OSError("planted removal failure")
                resource.cleanup.side_effect = OSError("planted removal failure")
                with (
                    mock.patch(
                        "hooks.tempfile.TemporaryDirectory", return_value=resource
                    ),
                    upstream_refs(return_value=["1" * 40]),
                    mock.patch("hooks.praetorctl_path", return_value="praetorctl"),
                    mock.patch("hooks.run", side_effect=error),
                    self.assertRaisesRegex(
                        HookError, "exclude file cleanup: planted removal failure"
                    ),
                ):
                    hooks.check_commit_message_range("base", "head", remote="origin")

    def test_cleanup_failure_is_not_a_fetch_retry(self):
        """A concurrent fetch cannot discard a local cleanup failure as stale policy."""
        with tempfile.TemporaryDirectory() as directory:
            resource = mock.Mock()
            resource.name = directory
            resource.cleanup.side_effect = [OSError("planted removal failure"), None]
            with (
                mock.patch("hooks.tempfile.TemporaryDirectory", return_value=resource),
                upstream_refs(side_effect=[["old"], ["new"], ["new"], ["new"]]),
                mock.patch("hooks.praetorctl_path", return_value="praetorctl"),
                mock.patch("hooks.run") as tool,
                self.assertRaisesRegex(
                    HookError, "exclude file cleanup: planted removal failure"
                ),
            ):
                hooks.check_commit_message_range("base", "head", remote="origin")
            tool.assert_called_once()

    def test_check_commit_message_range_carries_exclude_file(self):
        """Tracking object names reach check-commits through one file argument."""
        self.assert_exclude_file("base_sha", "head_sha", ["1" * 40, "2" * 40])

    def test_signature_check_excludes_commits_from_other_remotes(self):
        """Exclude other remotes' tracking tips with caret revisions on stdin."""
        log_output = "aaaa000000000000000000000000000000000000 G\n"
        with (
            mock.patch(
                "hooks.run", side_effect=[b"true\n", log_output.encode()]
            ) as run_cmd,
            upstream_refs(return_value=["1111111111111111111111111111111111111111"]),
            mock.patch("hooks.git", side_effect=[b"", b"2\n"]),
            mock.patch("sys.stdout", new_callable=io.StringIO) as out,
        ):
            hooks.check_signature_range("base-sha", "head-sha", remote="origin")
        run_cmd.assert_any_call(
            [
                "git",
                "log",
                f"--max-count={hooks.MAX_SIGNATURE_COMMITS + 1}",
                "--format=%H %G?",
                "base-sha..head-sha",
                "--stdin",
                "--",
            ],
            data=b"^1111111111111111111111111111111111111111\n",
            timeout=180,
        )
        self.assertIn("1 published commit(s) in", out.getvalue())
        self.assertIn("1111111111111111111111111111111111111111", out.getvalue())

    def test_timeout_refusal_survives_closed_diagnostics(self):
        """A closed stderr cannot prevent the watchdog's nonzero refusal."""
        with mock.patch(
            "hooks.sys.stderr.write", side_effect=OSError("planted closed stream")
        ):
            self.assertEqual(hooks.refuse_commit_exclude_timeout(), 1)

    def test_timeout_refusal_survives_closed_or_missing_stderr(self):
        """A closed (ValueError) or missing (None) stderr cannot prevent the refusal."""
        closed = io.StringIO()
        closed.close()
        for stream in (closed, None):
            with mock.patch("hooks.sys.stderr", stream):
                self.assertEqual(hooks.refuse_commit_exclude_timeout(), 1)

    def test_source_deadline_reserves_process_shutdown(self):
        """A spent command budget refuses before spawn and still cleans up."""
        with (
            mock.patch("hooks.HookBudget") as budget,
            mock.patch("hooks.refuse_after") as watchdog,
            mock.patch("hooks.run") as tool,
        ):
            budget.return_value.timeout.return_value = hooks.COMMIT_EXCLUDE_STOP_RESERVE
            with self.assertRaisesRegex(
                HookError, "exclude file lifecycle deadline before command"
            ):
                hooks.run_commit_excludes(["praetorctl"], ["1" * 40])
            tool.assert_not_called()
            watchdog.return_value.cancel.assert_called_once_with()

    def test_signature_zero_refs_preserve_git_call(self):
        """An empty signature exclude set uses the original Git seam."""
        with mock.patch("hooks.git", return_value=b"log") as git_cmd:
            self.assertEqual(hooks.signature_excluded_log(["base..head"], []), b"log")
        git_cmd.assert_called_once_with("log", "base..head", "--")

    def test_signature_stdin_failure_propagates(self):
        """A failed stdin-backed signature query fails closed."""
        with mock.patch("hooks.run", side_effect=HookError("planted failure")), \
                self.assertRaisesRegex(HookError, "planted failure"):
            hooks.signature_excluded_log(["base..head"], ["1" * 40])


class SignaturePublished(unittest.TestCase):
    """Signature and ref regressions without installing hooks or changing process config."""

    @contextlib.contextmanager
    def signature_fixture(self, lines=b"", own=b"", email=b"local@example.test\n", total=2):
        """Stub Git's bounded range queries and capture diagnostics and exact arguments."""
        def fake_git(*args, **kwargs):
            """Answer the config, log and rev-list calls signature_log_lines makes."""
            if args[0] == "config":
                self.assertEqual(args, ("config", "--get", "user.email"))
                self.assertEqual(kwargs, {"allowed": (0, 1)})
                return email
            if args[0] == "log":
                return own if "--fixed-strings" in args else lines
            if args[0] == "rev-list":
                return f"{total}\n".encode()
            self.fail(f"unexpected git call: {args}")

        def fake_run(args, **kwargs):
            """Record stdin-backed Git logs on the same query seam."""
            if args[:2] == ["git", "log"]:
                return git_cmd(*args[1:], **kwargs)
            return b"true\n"

        with mock.patch("hooks.run", side_effect=fake_run), \
                upstream_refs(return_value=["published-sha"]), \
                mock.patch("hooks.git", side_effect=fake_git) as git_cmd, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            yield out, git_cmd

    def test_signature_own_published_unsigned_commit_refused(self):
        """A published unsigned commit by the configured committer remains checked."""
        with self.signature_fixture(own=b"own-sha N\n"), \
                self.assertRaisesRegex(HookError, "own-sha.*no signature"):
            hooks.check_signature_range("base", "head", remote="origin")

    def test_signature_other_committer_published_unverifiable_commit_exempt(self):
        """An upstream commit absent from both queries is excluded exactly once."""
        with self.signature_fixture(total=1) as (out, git_cmd):
            hooks.check_signature_range("base", "head", remote="origin")
        self.assertIn("1 published commit(s)", out.getvalue())
        self.assertIn("0 commit(s)", out.getvalue())
        git_cmd.assert_any_call(
            "log", f"--max-count={hooks.MAX_SIGNATURE_COMMITS + 1}",
            "--fixed-strings", "--committer=<local@example.test>",
            "--format=%H %G?", "base..head", "--",
        )

    def test_signature_unset_email_preserves_exemption_and_reports_identity(self):
        """Without user.email the old exemption remains visible as an identity limitation."""
        with self.signature_fixture(email=b"", total=1) as (out, git_cmd):
            hooks.check_signature_range("base", "head", remote="origin")
        self.assertEqual(out.getvalue().count("own published commits left out with upstream ones"), 1)
        self.assertIn("1 published commit(s)", out.getvalue())
        self.assertEqual(sum(call.args[0] == "log" for call in git_cmd.call_args_list), 1)

    def test_signature_merge_deduplicates_sha_and_preserves_order(self):
        """Own commits already checked do not inflate the range or disturb log order."""
        with self.signature_fixture(lines=b"first G\nshared G\n", own=b"shared G\nlast G\n"):
            self.assertEqual(hooks.signature_log_lines("base", "head", "origin"),
                             ["first G", "shared G", "last G"])

    def test_signature_large_total_reports_at_least_true_exclusions(self):
        """A capped total never presents unchecked commits as an exact exclusion count."""
        with self.signature_fixture(lines=b"checked G\n", total=hooks.MAX_SIGNATURE_COMMITS + 1) as (out, _):
            hooks.check_signature_range("base", "head", remote="origin")
        self.assertIn(f"at least {hooks.MAX_SIGNATURE_COMMITS} published commit(s)", out.getvalue())

    def test_signature_total_at_cap_reports_exact_exclusions(self):
        """A complete count exactly at the cap still gives an exact exclusion count."""
        with self.signature_fixture(lines=b"checked G\n", total=hooks.MAX_SIGNATURE_COMMITS) as (out, _):
            hooks.check_signature_range("base", "head", remote="origin")
        self.assertIn(f"{hooks.MAX_SIGNATURE_COMMITS - 1} published commit(s)", out.getvalue())
        self.assertNotIn("at least", out.getvalue())

    def test_signature_filtered_over_cap_prints_no_exclusion_count(self):
        """An incomplete filtered log must fail the cap without claiming exclusions."""
        lines = "\n".join(f"{i:040x} G" for i in range(hooks.MAX_SIGNATURE_COMMITS + 1)).encode()
        with self.signature_fixture(lines=lines, total=hooks.MAX_SIGNATURE_COMMITS + 1) as (out, _), \
                self.assertRaisesRegex(HookError, f"exceeds {hooks.MAX_SIGNATURE_COMMITS} commits"):
            hooks.check_signature_range("base", "head", remote="origin")
        self.assertNotIn("published commit(s)", out.getvalue())

    def test_signature_merged_own_commits_enforce_cap(self):
        """The union, rather than either individual log, is bounded by the cap."""
        lines = "\n".join(f"{i:040x} G" for i in range(hooks.MAX_SIGNATURE_COMMITS)).encode()
        with self.signature_fixture(lines=lines, own=b"own N\n") as (out, _), \
                self.assertRaisesRegex(HookError, f"exceeds {hooks.MAX_SIGNATURE_COMMITS} commits"):
            hooks.check_signature_range("base", "head", remote="origin")
        self.assertNotIn("published commit(s)", out.getvalue())

    def test_signature_count_argv_is_bounded(self):
        """The count has its own max-count bound even when filtering leaves one commit."""
        with self.signature_fixture(lines=b"checked G\n") as (_, git_cmd):
            hooks.check_signature_range("base", "head", remote="origin")
        git_cmd.assert_any_call("rev-list", "--count", f"--max-count={hooks.MAX_SIGNATURE_COMMITS + 1}",
                                "base..head", "--")

    def test_stable_remote_refs_unchanged_runs_action_once(self):
        """The unchanged boundary returns the action's result after one comparison."""
        action = mock.Mock(return_value="result")
        with mock.patch("hooks.other_remote_refs", return_value=["same"]) as refs:
            self.assertEqual(hooks.with_stable_remote_refs(["upstream"], action), "result")
        action.assert_called_once_with(["same"], None)
        self.assertEqual(refs.call_args_list, [mock.call(["upstream"], target=None)] * 2)

    def test_stable_remote_refs_changes_once_then_retries(self):
        """A concurrent fetch discards the stale result and checks the new snapshot."""
        action = mock.Mock(side_effect=["stale", "stable"])
        with mock.patch("hooks.other_remote_refs", side_effect=[["old"], ["new"], ["new"], ["new"]]):
            self.assertEqual(hooks.with_stable_remote_refs(["upstream"], action), "stable")
        self.assertEqual(action.call_args_list, [mock.call(["old"], None), mock.call(["new"], None)])

    def test_stable_remote_refs_continuous_fetch_fails_after_attempt_bound(self):
        """Continuous changes stop after exactly MAX_REF_SNAPSHOT_ATTEMPTS actions."""
        attempts = hooks.MAX_REF_SNAPSHOT_ATTEMPTS
        action = mock.Mock()
        snapshots = [[str(i)] for i in range(2 * attempts)]
        with mock.patch("hooks.other_remote_refs", side_effect=snapshots) as refs, \
                self.assertRaisesRegex(HookError, "concurrent fetch.*retry.*push"):
            hooks.with_stable_remote_refs(["upstream"], action)
        self.assertEqual(action.call_count, attempts)
        self.assertEqual(refs.call_count, 2 * attempts)

    def test_signature_ref_snapshot_retry_checks_newly_published_set(self):
        """A fetch during signature logging causes the signature query to run again."""
        with (
            self.signature_fixture(email=b"", total=1) as (out, git_cmd),
            mock.patch(
                "hooks.other_remote_refs",
                side_effect=[["old"], ["new"], ["new"], ["new"]],
            ),
        ):
            hooks.check_signature_range("base", "head", remote="origin")
        logs = [call for call in git_cmd.call_args_list if call.args[0] == "log"]
        self.assertEqual(len(logs), 2)
        self.assertEqual(logs[0].kwargs["data"], b"^old\n")
        self.assertEqual(logs[1].kwargs["data"], b"^new\n")
        self.assertEqual(out.getvalue().count("published commit(s)"), 1)

    def test_commit_message_ref_snapshot_retry_updates_exclusions(self):
        """Commit message checking uses the same retry with the latest object names."""
        received = []

        def capture(args, **kwargs):
            """Capture snapshot bytes before the temporary source is removed."""
            received.append(Path(args[-1].removeprefix("--exclude-file=")).read_text())
            self.assertFalse(kwargs["capture"])
            self.assertGreater(kwargs["timeout"], 0)
            self.assertLess(kwargs["timeout"], 180)

        with (
            upstream_refs(side_effect=[["old"], ["new"], ["new"], ["new"]]),
            mock.patch("hooks.praetorctl_path", return_value="praetorctl"),
            mock.patch("hooks.run", side_effect=capture),
        ):
            hooks.check_commit_message_range("base", "head", remote="origin")
        self.assertEqual(received, ["old\n", "new\n"])

    def test_commit_message_ref_snapshot_retry_discards_stale_failure(self):
        """A newly published commit may resolve the failure from the previous snapshot."""
        with upstream_refs(side_effect=[["old"], ["new"], ["new"], ["new"]]), \
                mock.patch("hooks.praetorctl_path", return_value="praetorctl"), \
                mock.patch("hooks.run", side_effect=[HookError("stale failure"), b""]) as run_cmd:
            hooks.check_commit_message_range("base", "head", remote="origin")
        self.assertEqual(run_cmd.call_count, 2)

    def test_stable_remote_refs_unchanged_failure_propagates(self):
        """A failure against stable refs is preserved without unnecessary retries."""
        action = mock.Mock(side_effect=HookError("policy refused"))
        with mock.patch("hooks.other_remote_refs", return_value=["same"]), \
                self.assertRaisesRegex(HookError, "policy refused"):
            hooks.with_stable_remote_refs(["upstream"], action)
        action.assert_called_once_with(["same"], None)

    def test_signature_range_published_committer_identity_in_two_remote_fixture(self):
        """Real Git excludes a longer email but retains a published local committer."""
        with tempfile.TemporaryDirectory(prefix="signature-published-") as temp:
            repo = Path(temp)

            def fixture_git(*args, **kwargs):
                """Run only local Git plumbing, without hooks or process config changes."""
                return common.git(*args, cwd=repo, **kwargs)

            def fixture_run(args, **kwargs):
                """Answer the signing query; every other command is real Git in the fixture."""
                if args[:3] == ["git", "config", "--get"]:
                    return b"true\n"
                self.assertEqual(args[0], "git")
                return common.run(args, cwd=repo, **kwargs)

            fixture_git("init", "-q", "-b", "main")
            fixture_git("config", "user.name", "Signature Test")
            fixture_git("config", "user.email", "local@example.test")
            fixture_git("remote", "add", "origin", str(repo / "origin.git"))
            fixture_git("remote", "add", "upstream", str(repo / "upstream.git"))
            tree = common.run(["git", "mktree"], cwd=repo, data=b"").decode().strip()
            base = fixture_git("commit-tree", tree, "--no-gpg-sign", "-m", "base").decode().strip()
            upstream = fixture_git("-c", "user.email=longerlocal@example.test", "commit-tree", tree,
                                   "-p", base, "--no-gpg-sign", "-m", "upstream").decode().strip()
            own = fixture_git("commit-tree", tree, "-p", upstream,
                              "--no-gpg-sign", "-m", "own").decode().strip()
            fixture_git("update-ref", "refs/remotes/upstream/main", own)
            with mock.patch("hooks.git", side_effect=fixture_git), \
                    mock.patch("hooks.run", side_effect=fixture_run), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                hooks.check_signature_range(base, upstream, remote="origin")
                self.assertIn("1 published commit(s)", out.getvalue())
                with self.assertRaisesRegex(HookError, f"{own[:12]}.*no signature") as error:
                    hooks.check_signature_range(base, own, remote="origin")
                self.assertNotIn(upstream[:12], str(error.exception))
                out.truncate(0)
                out.seek(0)
                with mock.patch("hooks.MAX_SIGNATURE_COMMITS", 1), \
                        self.assertRaisesRegex(HookError, f"{own[:12]}.*no signature"):
                    hooks.check_signature_range(base, own, remote="origin")
                self.assertIn("at least 1 published commit(s)", out.getvalue())

    @contextlib.contextmanager
    def _target_main_ssh_fixture(self):
        """Build an isolated real-Git SSH-signing fixture where topic merges target-remote main."""
        if shutil.which("ssh-keygen") is None:
            self.skipTest("ssh-keygen unavailable; real SSH signature fixture requires OpenSSH")
        env = isolated_git_env()
        with tempfile.TemporaryDirectory(prefix="signature-target-main-") as temp:
            root = Path(temp)
            repo, origin = root / "repo", root / "origin.git"
            repo.mkdir()
            for key_name in ("own_key", "unknown_key"):
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(root / key_name)],
                               check=True, timeout=30)
            allowed = root / "allowed_signers"
            allowed.write_text("own@example.test " + (root / "own_key.pub").read_text(encoding="utf-8"),
                               encoding="utf-8")
            common.run(["git", "init", "--bare", "-q", "-b", "main", str(origin)], cwd=root, env=env)

            def git_repo(*args, **kwargs):
                """Run local Git inside the isolated fixture repository."""
                return common.git(*args, cwd=repo, env=env, **kwargs)

            def run_repo(args, **kwargs):
                """Run hook subprocesses inside the isolated fixture repository."""
                return common.run(args, cwd=repo, env=env, **kwargs)

            self._seed_target_main_ssh_repo(repo, origin, root, allowed, git_repo)
            topic_base = git_repo("rev-parse", "topic~1").decode().strip()
            main_squash = git_repo("rev-parse", "refs/remotes/origin/main").decode().strip()
            merge_sha = git_repo("rev-parse", "topic").decode().strip()
            with mock.patch("hooks.git", side_effect=git_repo), \
                    mock.patch("hooks.run", side_effect=run_repo):
                yield repo, origin, root, git_repo, topic_base, main_squash, merge_sha

    def _seed_target_main_ssh_repo(self, repo, origin, root, allowed, git_repo):
        """Populate main with an unknown-key commit and merge origin/main into signed topic."""
        git_repo("init", "-q", "-b", "main")
        for key, value in (("user.name", "Own Dev"), ("user.email", "own@example.test"),
                           ("gpg.format", "ssh"), ("gpg.ssh.allowedSignersFile", str(allowed)),
                           ("user.signingkey", str(root / "own_key")), ("commit.gpgsign", "true")):
            git_repo("config", key, value)
        git_repo("remote", "add", "origin", str(origin))
        (repo / "README.md").write_text("# Signed fixture\n", encoding="utf-8")
        git_repo("add", "README.md")
        git_repo("commit", "-q", "-m", "chore: seed main")
        git_repo("push", "-q", "-u", "origin", "main")
        git_repo("checkout", "-q", "-b", "topic")
        (repo / "topic.txt").write_text("topic\n", encoding="utf-8")
        git_repo("add", "topic.txt")
        git_repo("commit", "-q", "-m", "feat: signed topic work")
        git_repo("checkout", "-q", "main")
        (repo / "squash.txt").write_text("squash\n", encoding="utf-8")
        git_repo("add", "squash.txt")
        git_repo("-c", "user.name=GitHub", "-c", "user.email=noreply@github.com",
                 "-c", f"user.signingkey={root / 'unknown_key'}",
                 "commit", "-q", "-m", "feat: forge squash commit")
        git_repo("push", "-q", "origin", "main")
        git_repo("checkout", "-q", "topic")
        git_repo("merge", "--no-ff", "-q", "-m", "Merge origin/main into topic", "origin/main")

    def test_signature_target_default_branch_merge_with_unknown_key_passes_and_names_ref(self):
        """Branch merging target-remote main with unknown-key commit passes and names excluded SHA."""
        with self._target_main_ssh_fixture() as (_, origin, _, git_repo, topic_base, main_squash, merge_sha):
            self.assertEqual(git_repo("log", "-1", "--format=%G?", main_squash).decode().strip(), "U")
            self.assertEqual(git_repo("log", "-1", "--format=%G?", merge_sha).decode().strip(), "G")
            for target in ("origin", str(origin)):
                with self.subTest(target=target), contextlib.redirect_stdout(io.StringIO()) as out:
                    hooks.check_signature_range(topic_base, merge_sha, remote=target)
                output = out.getvalue()
                self.assertIn(f"1 published commit(s) in {topic_base[:12]}..{merge_sha[:12]} left out", output)
                self.assertIn(main_squash, output)
                self.assertIn("1 commit(s) in", output)

            # Fallback to local refs/remotes/origin/HEAD symref when remote HEAD symref unavailable.
            (origin / "HEAD").write_text(main_squash + "\n", encoding="utf-8")
            git_repo("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                hooks.check_signature_range(topic_base, merge_sha, remote="origin")
            self.assertIn(main_squash, out.getvalue())

    def test_signature_target_default_branch_merge_refuses_unsigned_own_commit(self):
        """Unsigned own commit in the same pushed range as merged target main is still refused."""
        with self._target_main_ssh_fixture() as (repo, _, _, git_repo, topic_base, main_squash, _):
            (repo / "unsigned.txt").write_text("unsigned\n", encoding="utf-8")
            git_repo("add", "unsigned.txt")
            git_repo("commit", "-q", "--no-gpg-sign", "-m", "feat: unsigned own commit")
            unsigned_own = git_repo("rev-parse", "HEAD").decode().strip()
            with contextlib.redirect_stdout(io.StringIO()), \
                    self.assertRaises(HookError) as ctx:
                hooks.check_signature_range(topic_base, unsigned_own, remote="origin")
            self.assertIn(unsigned_own[:12], str(ctx.exception))
            self.assertIn("no signature", str(ctx.exception))
            self.assertNotIn(main_squash[:12], str(ctx.exception))

    def test_signature_target_default_branch_retains_own_committer_unsigned_commit(self):
        """Own-committer unsigned commit stays checked even when reachable from target default branch."""
        with self._target_main_ssh_fixture() as (repo, _, _, git_repo, topic_base, main_squash, _):
            git_repo("checkout", "-q", "main")
            (repo / "own_on_main.txt").write_text("own\n", encoding="utf-8")
            git_repo("add", "own_on_main.txt")
            git_repo("commit", "-q", "--no-gpg-sign", "-m", "feat: own unsigned commit on main")
            own_on_main = git_repo("rev-parse", "HEAD").decode().strip()
            git_repo("push", "-q", "origin", "main")
            git_repo("checkout", "-q", "topic")
            git_repo("merge", "--no-ff", "-q", "-m", "Merge updated origin/main", "origin/main")
            merge2 = git_repo("rev-parse", "HEAD").decode().strip()
            with contextlib.redirect_stdout(io.StringIO()), \
                    self.assertRaises(HookError) as ctx:
                hooks.check_signature_range(topic_base, merge2, remote="origin")
            self.assertIn(own_on_main[:12], str(ctx.exception))
            self.assertNotIn(main_squash[:12], str(ctx.exception))

    def assert_target_refused(self, topic_base, merge_sha, main_squash, reason):
        """The signature check refuses the unverifiable main commit and prints the unresolved reason."""
        with contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(HookError) as ctx:
            hooks.check_signature_range(topic_base, merge_sha, remote="origin")
        self.assertIn(main_squash[:12], str(ctx.exception))
        self.assertIn(reason, out.getvalue())

    def test_signature_unresolvable_target_default_refuses_and_prints_reason(self):
        """Unresolvable target default ref keeps refusal of unverifiable commit and prints reason."""
        with self._target_main_ssh_fixture() as (_, origin, _, git_repo, topic_base, main_squash, merge_sha):
            # 1. Missing local tracking ref for remote's advertised default branch.
            git_repo("update-ref", "-d", "refs/remotes/origin/main")
            self.assert_target_refused(topic_base, merge_sha, main_squash,
                                       "local tracking ref refs/remotes/origin/main missing")
            # 2. Remote HEAD symref unavailable and local refs/remotes/origin/HEAD unset.
            git_repo("update-ref", "refs/remotes/origin/main", main_squash)
            (origin / "HEAD").write_text(main_squash + "\n", encoding="utf-8")
            git_repo("update-ref", "--no-deref", "-d", "refs/remotes/origin/HEAD")
            self.assert_target_refused(topic_base, merge_sha, main_squash, "remote HEAD symref unavailable")
            # 3. Local refs/remotes/origin/HEAD pointing to checkpoint/* is refused as baseline.
            git_repo("update-ref", "refs/remotes/origin/checkpoint/wip", main_squash)
            git_repo("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/checkpoint/wip")
            self.assert_target_refused(topic_base, merge_sha, main_squash, "names checkpoint ref")

    def test_target_default_refuses_local_symref_outside_remote(self):
        """A local HEAD symref naming a ref outside the remote's namespace adds nothing and says why."""
        with self._target_main_ssh_fixture() as (_, origin, _, git_repo, _, main_squash, _):
            (origin / "HEAD").write_text(main_squash + "\n", encoding="utf-8")
            git_repo("symbolic-ref", "refs/remotes/origin/HEAD", "refs/heads/main")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(hooks.target_default_ref("origin"))
            self.assertIn("names refs/heads/main, outside the remote", out.getvalue())

    def test_target_default_redacts_url_user_information(self):
        """An unconfigured URL target is printed without its user information."""
        with self._target_main_ssh_fixture():
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(hooks.target_default_ref("https://bot:s3cr3t-token@example.invalid/x.git"))
            self.assertNotIn("s3cr3t-token", out.getvalue())
            self.assertIn("https://example.invalid/x.git", out.getvalue())

    def test_target_default_names_shared_url_ambiguity(self):
        """Two configured remotes sharing the target URL add nothing and name that reason."""
        with self._target_main_ssh_fixture() as (_, origin, _, git_repo, _, _, _):
            git_repo("remote", "add", "mirror", str(origin))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(hooks.target_default_ref(str(origin)))
            self.assertIn("several configured remotes share this URL", out.getvalue())

    def test_target_default_resolved_once_per_check(self):
        """One check asks the remote once although the ref snapshot is read twice."""
        with self._target_main_ssh_fixture() as (_, _, _, _, topic_base, _, merge_sha):
            with mock.patch("hooks.advertised_default_branch", wraps=hooks.advertised_default_branch) as asked, \
                    contextlib.redirect_stdout(io.StringIO()):
                hooks.check_signature_range(topic_base, merge_sha, remote="origin")
            self.assertEqual(asked.call_count, 1)

    def test_target_default_lookup_failure_falls_back_without_url(self):
        """A failed HEAD lookup uses the local symref and names the remote, never the URL."""
        with self._target_main_ssh_fixture() as (_, _, _, git_repo, _, _, _):
            git_repo("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
            failure = HookError("git ls-remote https://bot:t0ken@example.invalid/x.git timed out")
            with mock.patch("hooks.advertised_default_branch", side_effect=failure), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(hooks.target_default_ref("origin"), ("origin", "refs/remotes/origin/main"))
            self.assertIn("remote HEAD lookup failed for origin", out.getvalue())
            self.assertNotIn("t0ken", out.getvalue())

    def test_target_default_refuses_differing_push_url(self):
        """A remote that pushes elsewhere than it fetches adds nothing and says why."""
        with self._target_main_ssh_fixture() as (_, _, _, git_repo, _, _, _):
            git_repo("config", "remote.origin.pushurl", "https://example.invalid/other.git")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(hooks.target_default_ref("origin"))
            self.assertIn("remote.origin.pushurl differs from its fetch URL", out.getvalue())

    def test_target_default_refuses_symbolic_tracking_ref(self):
        """A target tracking ref that is itself a symbolic ref adds nothing and says why."""
        with self._target_main_ssh_fixture() as (_, _, _, git_repo, _, main_squash, _):
            git_repo("update-ref", "refs/remotes/origin/checkpoint/wip", main_squash)
            git_repo("symbolic-ref", "refs/remotes/origin/main", "refs/remotes/origin/checkpoint/wip")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(hooks.pin_target(hooks.target_default_ref("origin")))
            self.assertIn("refs/remotes/origin/main is a symbolic ref", out.getvalue())

    def test_target_default_redacts_password_holding_at_sign(self):
        """Redaction removes the whole user information, also a password that holds an at sign."""
        self.assertEqual(hooks.redacted_remote("https://bot:p@ss@example.invalid/x.git"),
                         "https://example.invalid/x.git")
        self.assertEqual(hooks.redacted_remote("https://T0KEN@example.invalid/x.git"), "https://example.invalid/x.git")
        self.assertEqual(hooks.redacted_remote("git@example.invalid:o/r.git"), "git@example.invalid:o/r.git")

    def test_message_check_reports_unset_email_once_before_judging(self):
        """The unset-email reason prints once before the range check, with no target exclusion."""
        target = hooks.PinnedTarget("origin", "refs/remotes/origin/main", "t")
        with mock.patch("hooks.target_default_ref", return_value=(target.name, target.ref)), \
                mock.patch("hooks.other_push_remotes", return_value=[]), \
                mock.patch("hooks.pin_target", return_value=target), \
                mock.patch("hooks.git", return_value=b""), \
                mock.patch("hooks.praetorctl_path", return_value="praetorctl"), \
                mock.patch("hooks.run", side_effect=HookError("refused")) as check, \
                contextlib.redirect_stdout(io.StringIO()) as out, self.assertRaises(HookError):
            hooks.check_commit_message_range("base", "head", remote="origin")
        self.assertEqual(out.getvalue().count("user.email unset"), 1)
        check.assert_called_once_with(
            ["praetorctl", "forge", "check-commits", "--base=base", "--head=head"], capture=False, timeout=180,
        )

    def test_own_target_commits_bound_and_walk(self):
        """The own-commit walk starts at the merge bases, matches the address literally, reads one commit past the
        bound and refuses past it; at the bound it passes, and no merge base means no own commit on the target."""
        calls = []

        def replies(*outputs):
            calls.clear()
            return lambda *args, **_kwargs: calls.append(args) or outputs[len(calls) - 1]

        with mock.patch("hooks.MAX_COMMIT_MESSAGE_COMMITS", 2), \
                mock.patch("hooks.git", side_effect=replies(b"m.e@example.test\n", b"mb\n", b"b\na\n", b"a\n")):
            self.assertEqual(hooks.own_target_commits("target", "base", "head"), [("a", False), ("b", True)])
        self.assertEqual(calls[1], ("merge-base", "--all", "head", "target"))
        self.assertEqual(calls[2], ("rev-list", "--max-count=3", "--fixed-strings", "--committer=<m.e@example.test>",
                                    "mb", "^base", "--"))
        self.assertEqual(calls[3], ("rev-list", "--max-count=3", "--max-parents=0", "--fixed-strings",
                                    "--committer=<m.e@example.test>", "mb", "^base", "--"))
        with mock.patch("hooks.MAX_COMMIT_MESSAGE_COMMITS", 2), \
                mock.patch("hooks.git", side_effect=replies(b"m.e@example.test\n", b"m1\nm2\nm3\n")), \
                self.assertRaisesRegex(HookError, "merge bases of the pushed head and the target exceed 2"):
            hooks.own_target_commits("target", "base", "head")
        with mock.patch("hooks.MAX_COMMIT_MESSAGE_COMMITS", 2), \
                mock.patch("hooks.git", side_effect=replies(b"m.e@example.test\n", b"m1\nm2\n", b"", b"")):
            self.assertEqual(hooks.own_target_commits("target", "base", "head"), [])
        with mock.patch("hooks.MAX_COMMIT_MESSAGE_COMMITS", 2), \
                mock.patch("hooks.git", side_effect=replies(b"m.e@example.test\n", b"mb\n", b"c\nb\na\n")), \
                self.assertRaisesRegex(HookError, "own commits on the target exceed 2"):
            hooks.own_target_commits("target", "base", "head")
        with mock.patch("hooks.git", side_effect=replies(b"m.e@example.test\n", b"")):
            self.assertEqual(hooks.own_target_commits("target", "base", "head"), [])

    def test_message_check_excludes_the_pinned_target_commit(self):
        """Only the pinned SHA joins other exclusions, once and only when email is available."""
        target = hooks.PinnedTarget("origin", "refs/remotes/origin/main", "pinned")
        for own, refs, expected in (([], ["other"], ["other", "pinned"]), (None, ["other"], ["other"]),
                                    ([], ["pinned"], ["pinned"])):
            with self.subTest(own=own, refs=refs), \
                    mock.patch("hooks.target_default_ref", return_value=(target.name, target.ref)), \
                    mock.patch("hooks.other_push_remotes", return_value=["upstream"]), \
                    mock.patch("hooks.pin_target", return_value=target) as pin, \
                    mock.patch("hooks.own_target_commits", return_value=own) as walk, \
                    mock.patch("hooks.other_remote_refs", return_value=refs), \
                    mock.patch("hooks.praetorctl_path", return_value="praetorctl"), \
                    contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch("hooks.run_commit_excludes") as excludes:
                hooks.check_commit_message_range("base", "head", remote="origin")
            self.assertEqual(pin.call_count, 2)
            walk.assert_called_once_with("pinned", "base", "head")
            self.assertEqual(excludes.call_args.args[1], expected)

    def test_advertised_default_branch_reads_dash_remote_and_branch_symrefs_only(self):
        """A remote named like an option is passed after --, and only a refs/heads HEAD symref names a branch."""
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        command(root, "git", "init", "-q", "-b", "main", "src")
        command(root / "src", "git", "config", "commit.gpgsign", "true")
        git = ("git", "-c", "user.email=a@b", "-c", "user.name=a", "-c", "commit.gpgsign=false")
        self.assertEqual(command(root / "src", *git, "config", "--get", "commit.gpgsign").stdout.strip(), b"false")
        command(root / "src", *git, "commit", "-q", "--allow-empty", "-m", "x")
        command(root, "git", "clone", "-q", "--bare", "src", "o.git")
        command(root / "src", "git", "remote", "add", "--", "-q", str(root / "o.git"))
        original = Path.cwd()
        try:
            os.chdir(root / "src")
            self.assertEqual(hooks.advertised_default_branch("-q"), "main")
        finally:
            os.chdir(original)
        with mock.patch("hooks.run", return_value=b"ref: refs/tags/v1\tHEAD\nabc\tHEAD\n"):
            self.assertIsNone(hooks.advertised_default_branch("origin"))

    def test_push_reaches_fetch_url_keeps_spaced_paths_and_dash_names(self):
        """A remote path holding spaces is one endpoint, and a remote named like an option is still read."""
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name) / "space probe"
        repo = root / "repo"
        repo.mkdir(parents=True)
        command(repo, "git", "init", "-q")
        command(repo, "git", "remote", "add", "origin", str(root / "with space" / "o.git"))
        command(repo, "git", "remote", "add", "--", "-x", str(root / "x.git"))
        original = Path.cwd()
        try:
            os.chdir(repo)
            self.assertTrue(hooks.push_reaches_fetch_url("origin"))
            self.assertTrue(hooks.push_reaches_fetch_url("-x"))
            command(repo, "git", "config", "remote.origin.pushurl", str(root / "other space" / "o.git"))
            self.assertFalse(hooks.push_reaches_fetch_url("origin"))
        finally:
            os.chdir(original)

    def test_push_reaches_fetch_url_bounds_and_push_only_remote(self):
        """Equal push URLs at the limit pass, one more or a missing fetch URL fails closed."""
        with self._target_main_ssh_fixture() as (_, origin, _, git_repo, _, _, _):
            git_repo("config", "remote.sendonly.pushurl", str(origin))
            self.assertFalse(hooks.push_reaches_fetch_url("sendonly"))
            with mock.patch("hooks.MAX_REMOTES", 1):
                for _ in range(2):
                    git_repo("config", "--add", "remote.origin.pushurl", str(origin))
                self.assertTrue(hooks.push_reaches_fetch_url("origin"))
                git_repo("config", "--add", "remote.origin.pushurl", str(origin))
                self.assertFalse(hooks.push_reaches_fetch_url("origin"))

    def test_target_default_refuses_direct_second_fetch_url(self):
        """An explicit pushurl equal to the first URL cannot vouch for a direct push to the second."""
        with self._target_main_ssh_fixture() as (_, origin, root, git_repo, _, _, _):
            second = str(root / "second.git")
            git_repo("init", "--bare", "-q", "-b", "main", second)
            git_repo("config", "--add", "remote.origin.url", second)
            git_repo("config", "remote.origin.pushurl", str(origin))
            git_repo("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
            self.assertEqual(hooks.target_default_ref(str(origin)), ("origin", "refs/remotes/origin/main"))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(hooks.target_default_ref(second))
            self.assertIn("push URL", out.getvalue())

    def test_target_default_push_url_rules(self):
        """A push URL equal to the fetch URL keeps the target; a second fetch URL, which a push also reaches, drops it."""
        with self._target_main_ssh_fixture() as (_, origin, _, git_repo, _, _, _):
            git_repo("config", "remote.origin.pushurl", str(origin))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(hooks.target_default_ref("origin"), ("origin", "refs/remotes/origin/main"))
            git_repo("config", "--unset", "remote.origin.pushurl")
            git_repo("config", "--add", "remote.origin.url", "https://example.invalid/mirror.git")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(hooks.target_default_ref("origin"))
            self.assertIn("remote.origin.pushurl differs from its fetch URL", out.getvalue())

    def test_published_target_default_bound_and_unconfigured_remote_fail_closed(self):
        """Combined target and other-remote refs obey MAX_COMMIT_MESSAGE_COMMITS; unknown remote logs note."""
        with self._target_main_ssh_fixture() as (_, _, _, git_repo, topic_base, main_squash, merge_sha):
            # A target no configured remote names adds no published ref and says why.
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertIsNone(hooks.target_default_ref("unconfigured-remote"))
            self.assertIn("remote not configured locally", out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(hooks.with_stable_remote_refs([], hooks.published_excludes, "unconfigured-remote"), [])

            git_repo("remote", "add", "upstream", "https://example.invalid/upstream.git")
            git_repo("update-ref", "refs/remotes/upstream/topic", topic_base)
            with mock.patch("hooks.MAX_COMMIT_MESSAGE_COMMITS", 1), \
                    self.assertRaisesRegex(HookError, "remote tracking refs exceed 1"):
                hooks.with_stable_remote_refs(["upstream"], hooks.published_excludes, "origin")


class SnapshotRefs(unittest.TestCase):
    """Commit exports restore remote refs in one bounded transaction."""

    def test_malformed_remote_ref_names_the_line_and_snapshot_bound(self):
        """Missing and extra fields raise a contextual HookError before a transaction."""
        for line in ("onlyone", "a b c", ""):
            with self.subTest(line=line):
                with self.assertRaises(HookError) as refused:
                    common._snapshot_ref_updates((line + "\n").encode())
                message = str(refused.exception)
                self.assertIn(repr(line), message)
                self.assertIn("origin", message)
                self.assertIn(f"{common.MAX_SNAPSHOT_REFS} remote-tracking refs", message)

    def test_malformed_remote_ref_diagnostic_truncates_the_line(self):
        """A long malformed ref contributes at most its first 200 characters."""
        line = "x" * 200 + "SECRET_SUFFIX"
        with self.assertRaises(HookError) as refused:
            common._snapshot_ref_updates((line + "\n").encode())
        self.assertIn(repr(line[:200]), str(refused.exception))
        self.assertNotIn("SECRET_SUFFIX", str(refused.exception))

    def test_well_formed_remote_refs_render_the_transaction(self):
        """Each two-field ref preserves its name, object ID and input order."""
        refs = b"a refs/remotes/origin/main\nb refs/remotes/origin/topic\n"
        self.assertEqual(
            common._snapshot_ref_updates(refs),
            b"update refs/remotes/origin/main a\nupdate refs/remotes/origin/topic b\n",
        )

    def test_remote_ref_transaction_accepts_exactly_the_real_bound(self):
        """Exactly MAX_SNAPSHOT_REFS lines render without truncation."""
        refs = b"".join(
            f"a refs/remotes/origin/branch-{n}\n".encode()
            for n in range(common.MAX_SNAPSHOT_REFS)
        )
        expected = b"".join(
            f"update refs/remotes/origin/branch-{n} a\n".encode()
            for n in range(common.MAX_SNAPSHOT_REFS)
        )
        self.assertEqual(common._snapshot_ref_updates(refs), expected)

    def test_remote_refs_are_batched_at_the_limit_and_empty_is_skipped(self):
        """Zero refs skip updates; the exact limit uses one stdin update."""
        for count in (0, 2):
            refs = b"".join(
                f"{'a' * 40} refs/remotes/origin/branch-{n}\n".encode()
                for n in range(count)
            )
            with (
                self.subTest(count=count),
                patched("common", "MAX_SNAPSHOT_REFS", 2, create=True),
                patched("common", "git", side_effect=[b"/source\n", refs]),
                patched("common", "run", return_value=b"") as execute,
            ):
                common._export_commit(Path("/snapshot"), "HEAD", {})
                updates = [
                    call
                    for call in execute.call_args_list
                    if call.args[0][:2] == ["git", "update-ref"]
                ]
                self.assertEqual(len(updates), int(count > 0))
                if count:
                    self.assertEqual(
                        updates[0].args[0], ["git", "update-ref", "--stdin"]
                    )
                    expected = refs.replace(b"a" * 40 + b" ", b"update ")
                    expected = b"".join(
                        line + b" " + b"a" * 40 + b"\n"
                        for line in expected.splitlines()[:2]
                    )
                    self.assertEqual(updates[0].kwargs["data"], expected)

    def test_remote_refs_over_the_limit_fail_before_cloning(self):
        """One ref beyond the bound refuses the export before any mutation."""
        refs = b"".join(
            f"{'a' * 40} refs/remotes/origin/branch-{n}\n".encode()
            for n in range(3)
        )
        with (
            patched("common", "MAX_SNAPSHOT_REFS", 2, create=True),
            patched("common", "git", side_effect=[b"/source\n", refs]),
            patched("common", "run", return_value=b"") as execute,
            self.assertRaisesRegex(HookError, "2 remote-tracking refs"),
        ):
            common._export_commit(Path("/snapshot"), "HEAD", {})
        self.assertEqual(execute.call_count, 1)

    def test_repository_identity_ignores_inherited_git_dir(self):
        """Inherited repository selection cannot redirect checkpoint identity reads."""
        with tempfile.TemporaryDirectory() as directory:
            root, other = (Path(directory) / name for name in ("root", "other"))
            for repo in (root, other):
                run(["git", "init", "--quiet", str(repo)], env=clean_env())
            budget = common.HookBudget(10)
            with mock.patch.dict(os.environ, {"GIT_DIR": str(other / ".git")}):
                for reader in (common_session._git_common_dir, common_session._listed_worktrees):
                    with self.subTest(reader=reader.__name__):
                        result = reader(root, budget)
                        if reader == common_session._git_common_dir:
                            self.assertEqual(result, (root / ".git").resolve())
                        else:
                            self.assertEqual(
                                [Path(entry["path"]).resolve() for entry in result],
                                [root.resolve()],
                            )


class SnapshotSweep(unittest.TestCase):
    """A snapshot directory a killed hook left behind (0.6-0.7 GB each, 2026-10-19) is removed by the
    next snapshot once it is older than SNAPSHOT_STALE_S; fresh ones and other names stay."""

    def test_stale_snapshot_removed_fresh_and_foreign_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            stale, fresh, other = root / "praetor-hook-old", root / "praetor-hook-new", root / "other-old"
            for directory in (stale, fresh, other):
                (directory / "objects").mkdir(parents=True)
                (directory / "objects" / "pack").write_bytes(b"x")
            (stale / "objects").chmod(0o555)  # read-only like a packed object store
            now = time.time()
            for directory in (stale, other):
                os.utime(directory, (now - common.SNAPSHOT_STALE_S - 60,) * 2)
            removed = common.sweep_stale_snapshots(root, now)
            self.assertEqual(removed, 1)
            self.assertFalse(stale.exists(), "a stale snapshot must be removed, read-only parts included")
            self.assertTrue(fresh.exists() and other.exists(), "a fresh snapshot and another name stay")

    def test_sweep_of_an_empty_root_removes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(common.sweep_stale_snapshots(tmp), 0)


class ScopeAndGuard(unittest.TestCase):
    def test_command_closes_inherited_stdin_and_preserves_payload(self):
        completed = subprocess.CompletedProcess([], 0, b"", b"")
        with mock.patch("subprocess.run", return_value=completed) as spawned:
            command(ROOT, "probe")
            self.assertEqual(spawned.call_args.kwargs["input"], b"")
            command(ROOT, "probe", data=b"payload")
            self.assertEqual(spawned.call_args.kwargs["input"], b"payload")

    def test_clean_env_preserves_ordinary_values_and_strips_git_command_config(self):
        inherited = {"PATH": os.environ.get("PATH", ""), "KEEP": "yes",
                     "GIT_CONFIG_COUNT": "2",
                     "GIT_CONFIG_KEY_0": "remote.origin.pushurl",
                     "GIT_CONFIG_VALUE_0": "ssh://example.invalid/wrong",
                     "GIT_CONFIG_KEY_1": "user.password",
                     "GIT_CONFIG_VALUE_1": "must-not-reach-children",
                     "GIT_CONFIG_KEY_2048": "remote.other.pushurl",
                     "GIT_CONFIG_VALUE_2048": "ssh://example.invalid/also-wrong",
                     "GIT_CONFIG_PARAMETERS": "'remote.origin.pushurl'='wrong'"}
        with mock.patch.dict(os.environ, inherited, clear=True):
            cleaned = clean_env()
        self.assertEqual(cleaned["KEEP"], "yes")
        self.assertEqual(cleaned["CI"], "true")
        self.assertEqual(cleaned["GOWORK"], "off")
        self.assertEqual(cleaned["GOFLAGS"], "-mod=readonly")
        self.assertFalse(any(key == "GIT_CONFIG_COUNT" or key == "GIT_CONFIG_PARAMETERS"
                             or key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
                             for key in cleaned), cleaned)

    def test_clean_env_keeps_fixture_pushes_inside_their_own_remote(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "repo"
            intended = root / "intended.git"
            sentinel = root / "sentinel.git"
            repo.mkdir()
            command(repo, "git", "init", "-q", "-b", "main")
            command(repo, "git", "config", "user.name", "Hook Test")
            command(repo, "git", "config", "user.email", "hook@example.test")
            (repo / "README.md").write_text("# Isolated\n", encoding="utf-8")
            command(repo, "git", "add", "README.md")
            command(repo, "git", "commit", "-q", "-m", "test: seed isolated remote")
            command(root, "git", "init", "--bare", "-q", str(intended))
            command(root, "git", "init", "--bare", "-q", str(sentinel))
            command(repo, "git", "remote", "add", "origin", str(intended))
            injected = dict(os.environ, GIT_CONFIG_COUNT="1",
                            GIT_CONFIG_KEY_0="remote.origin.pushurl",
                            GIT_CONFIG_VALUE_0=str(sentinel))
            with mock.patch.dict(os.environ, injected, clear=True):
                cleaned = clean_env()
            pushed = subprocess.run(["git", "push", "-q", "origin", "main"], cwd=repo,
                                    env=cleaned, capture_output=True, timeout=30, check=False)
            self.assertEqual(pushed.returncode, 0, pushed.stdout + pushed.stderr)
            self.assertTrue(command(intended, "git", "show-ref", "--verify",
                                    "refs/heads/main").stdout)
            self.assertEqual(command(sentinel, "git", "for-each-ref").stdout, b"")

    def test_full_gate_uses_the_clean_git_environment(self):
        injected = dict(os.environ, GIT_CONFIG_COUNT="1",
                        GIT_CONFIG_KEY_0="remote.origin.pushurl",
                        GIT_CONFIG_VALUE_0="ssh://example.invalid/wrong")
        with mock.patch.dict(os.environ, injected, clear=True), \
                mock.patch("checks.run", return_value=b'{"timeout_seconds": 480}\n') as process:
            self.assertTrue(run_full_gate(Path(".")))
        self.assertEqual(process.call_count, 3)
        for call in process.call_args_list:
            child_env = call.kwargs["env"]
            self.assertFalse(any(key == "GIT_CONFIG_COUNT"
                                 or key.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
                                 for key in child_env), child_env)

    def test_full_gate_timeout_follows_the_gate_run_deadline(self):
        # Positive: a raised stage bound reaches the hook through the gate's own resolution, so
        # the subprocess outlives the gate's deadline instead of cutting it at a fixed 600 s.
        query = ["go", "run", "./cmd/standardsctl", "gate", "deadline", "--json"]
        def process(argv, **kwargs):
            return b'{"timeout_seconds": 2100, "timeout": "35m0s"}\n' if argv == query else b""
        with mock.patch("checks.run", side_effect=process) as spawned:
            self.assertTrue(run_full_gate(Path(".")))
        calls = [(call.args[0][3:5], call.kwargs["timeout"]) for call in spawned.call_args_list]
        self.assertEqual(calls, [(["gate", "deadline"], GATE_QUERY_TIMEOUT),
                                 (["gate", "run"], 2100 + GATE_LAUNCH_MARGIN),
                                 (["gate", "verify"], 2100 + GATE_LAUNCH_MARGIN)])

    def test_full_gate_refuses_an_unusable_deadline(self):
        # Negative: without a usable deadline the gate does not run under a guessed bound.
        for report in (b"", b"not json", b"[]", b"{}", b'{"timeout_seconds": 0}',
                       b'{"timeout_seconds": -5}', b'{"timeout_seconds": "480"}',
                       b'{"timeout_seconds": true}', b'{"timeout_seconds": 1.5}'):
            with self.subTest(report=report), mock.patch("checks.run", return_value=report) as spawned:
                with self.assertRaisesRegex(HookError, "gate deadline"):
                    run_full_gate(Path("."))
                self.assertEqual(spawned.call_count, 1)

    def test_gate_timeout_adds_only_the_launch_margin(self):
        # Boundary: the smallest deadline, and the default 1200 s bound plus the 300 s allowance,
        # which gets the launch margin and nothing else.
        self.assertEqual(gate_timeout(b'{"timeout_seconds": 1}'), 1 + GATE_LAUNCH_MARGIN)
        self.assertEqual(gate_timeout(b'{"timeout_seconds": 1500}'), 1500 + GATE_LAUNCH_MARGIN)

    def test_clean_env_final_bound_is_composable_for_nested_children(self):
        """Clean environment entry bound is idempotent and nested child environments compose."""
        unmanaged = MAX_PROCESS_ENV_ENTRIES - len(MANAGED_PROCESS_ENV)
        exact = {f"SAFE_{index}": "x" for index in range(unmanaged)}
        with mock.patch.dict(os.environ, exact, clear=True):
            parent = clean_env()
        self.assertEqual(len(parent), MAX_PROCESS_ENV_ENTRIES)
        self.assertEqual(parent["SAFE_0"], "x")
        with mock.patch.dict(os.environ, parent, clear=True):
            child = clean_env()
        self.assertEqual(child, parent)

        excessive = dict(exact, ONE_TOO_MANY="x")
        with (
            mock.patch.dict(os.environ, excessive, clear=True),
            self.assertRaisesRegex(HookError, "environment exceeds"),
        ):
            clean_env()

    def semgrep_tree(self, root, *files):
        """Create both rule configs and a bounded set of source paths for command tests."""
        rules = root / ".config" / "semgrep" / "hiss-invariants.yml"
        rules.parent.mkdir(parents=True)
        rules.write_text("rules: []\n", encoding="utf-8")
        parity = ROOT / ".config/semgrep/go-permissions.yml"
        (rules.parent / parity.name).write_text(
            parity.read_text(encoding="utf-8"), encoding="utf-8",
        )
        self.assertLessEqual(len(files), 32, "fixture path bound")
        for name in files[:32]:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x\n", encoding="utf-8")
        return ".config/semgrep/hiss-invariants.yml"

    def test_semgrep_permissions_command_uses_baseline_and_keeps_hiss_whole_file(self):
        """A changed Go test receives a separate parity scan with the caller's base."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rules = self.semgrep_tree(root, "internal/a_test.go")
            commands = semgrep_commands(root, ["internal/a_test.go"], base="abc123")
        self.assertEqual(commands, [
            ["semgrep", "scan", "--error", "--config", rules, "internal/a_test.go"],
            ["semgrep", "scan", "--error", "--config", ".config/semgrep/go-permissions.yml",
             "--baseline-commit", "abc123", "internal/a_test.go"],
        ])

    def test_semgrep_permissions_requires_a_trusted_baseline(self):
        """Missing history must refuse a scan rather than silently ignore added violations."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.semgrep_tree(root, "internal/a_test.go")
            with self.assertRaisesRegex(HookError, "permission.*baseline"):
                semgrep_commands(root, ["internal/a_test.go"])

    def test_semgrep_permissions_source_checks_forwards_existing_base(self):
        """The push's already computed base reaches command construction unchanged."""
        with mock.patch("checks.tool_module_check"), \
                mock.patch("checks.go_packages", return_value=[]), \
                mock.patch("checks.governance_commands", return_value=[]), \
                mock.patch("checks.parallel"), \
                mock.patch("checks.semgrep_commands", return_value=[]) as commands:
            source_checks(ROOT, ["internal/a_test.go"], base="abc123")
        commands.assert_called_once_with(ROOT, ["internal/a_test.go"], base="abc123")

    def test_semgrep_permissions_rule_only_change_validates_configuration(self):
        """A push changing only the permission rules validates the configuration without Go files."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rules = self.semgrep_tree(root)
            permissions = ".config/semgrep/go-permissions.yml"
            commands = semgrep_commands(root, [permissions])
        self.assertEqual(commands, [
            ["semgrep", "scan", "--error", "--config", rules, "--exclude", FIXTURE_DIRECTORY, "."],
            ["semgrep", "validate", permissions],
        ])

    def test_semgrep_permissions_absent_rules_file_is_the_opt_out(self):
        """A repository without the permission rules file (adoption does not emit it) gets no permission scan."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "internal").mkdir()
            (root / "internal" / "a.go").write_text("package a\n", encoding="utf-8")
            commands = semgrep_commands(root, ["internal/a.go"], base="abc123")
            self.assertFalse(any(".config/semgrep/go-permissions.yml" in command for command in commands))

    def test_semgrep_permissions_rule_file_removed_fails(self):
        """A push that removes the permission rules file is refused, not read as an opt-out."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            permissions = ".config/semgrep/go-permissions.yml"
            with self.assertRaisesRegex(HookError, "Go permission rules file removed"):
                semgrep_commands(root, [permissions])

    def test_file_checks_schedules_self_tests_on_semgrep_policy_change(self):
        """A change to .config/semgrep/ schedules harness self-tests to replay rule fixtures."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cfg = root / ".config" / "semgrep"
            cfg.mkdir(parents=True)
            permissions = ".config/semgrep/go-permissions.yml"
            (root / permissions).write_text("rules: []\n", encoding="utf-8")
            with mock.patch("checks.parallel") as scheduled, \
                    mock.patch("checks.require_floors"), \
                    mock.patch("checks.self_test_commands", return_value=[["self_test_stub"]]) as self_tests:
                file_checks(root, [permissions])
            self_tests.assert_called_once_with(root)
            scheduled.assert_called_once()
            commands = scheduled.call_args.args[0]
            self.assertIn(["self_test_stub"], commands)

    def test_semgrep_permissions_rule_validation_planted_invalid_config_fails(self):
        """Execute validation and verify that planted invalid rule syntax fails."""
        if shutil.which("semgrep") is None:
            self.skipTest("semgrep absent")
        permissions = ".config/semgrep/go-permissions.yml"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg = root / ".config" / "semgrep"
            cfg.mkdir(parents=True)
            # Positive: real permissions config passes validation
            real_text = (ROOT / permissions).read_text(encoding="utf-8")
            (cfg / "go-permissions.yml").write_text(real_text, encoding="utf-8")
            commands = semgrep_commands(root, [permissions])
            self.assertEqual(commands, [["semgrep", "validate", permissions]])
            res = subprocess.run(commands[0], cwd=root, capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            # Planted negative case: invalid rule structure fails semgrep validate
            (cfg / "go-permissions.yml").write_text(
                "rules:\n  - id: planted_invalid\n    bad_field: true\n", encoding="utf-8"
            )
            res_bad = subprocess.run(commands[0], cwd=root, capture_output=True, text=True, timeout=30)
            self.assertNotEqual(res_bad.returncode, 0)

    def semgrep_fixture_git(self, root, *args):
        """Use bounded local Git plumbing; fixture commits never invoke repository hooks."""
        result = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True,
                                timeout=30, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def semgrep_permission_id(self, finding):
        """Recognize original ids with or without Semgrep's local-config path prefix."""
        rules = ("go.lang.correctness.permissions.file_permission.incorrect-default-permission",
                 "go_file-permissions_rule-mkdir", "go_file-permissions_rule-fileperm")
        check_id = finding["check_id"]
        return next((rule for rule in rules[:3]
                     if check_id == rule or check_id.endswith("." + rule)), check_id)

    def semgrep_permission_scan(self, source, baseline="package fixture\n"):
        """Run the hook's real parity command against a local committed baseline."""
        if shutil.which("semgrep") is None:
            self.skipTest("semgrep absent; real permission matching requires the pinned engine")
        with tempfile.TemporaryDirectory(prefix="praetor-permissions-") as directory:
            root = Path(directory)
            name = "fixture_test.go"
            self.semgrep_tree(root, name)
            fixture = root / name
            fixture.write_text(baseline, encoding="utf-8")
            self.semgrep_fixture_git(root, "init", "--quiet")
            self.semgrep_fixture_git(root, "add", ".")
            tree = self.semgrep_fixture_git(root, "write-tree")
            commit = self.semgrep_fixture_git(
                root, "-c", "user.name=Permission Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit-tree", tree, "-m", "baseline")
            self.semgrep_fixture_git(root, "update-ref", "HEAD", commit)
            fixture.write_text(source, encoding="utf-8")
            self.semgrep_fixture_git(root, "add", name)
            scans = semgrep_commands(root, [name], base="HEAD")
            self.assertEqual(len(scans), 2, "the hook must construct a permission scan")
            env = {**os.environ, "XDG_CONFIG_HOME": str(root)}
            result = subprocess.run([*scans[1], "--json", "--metrics=off", "--disable-version-check"],
                                    cwd=root, env=env, capture_output=True, text=True, timeout=60, check=False)
        self.assertIn(result.returncode, (0, 1), result.stderr)
        self.assertTrue(result.stdout.strip(), f"semgrep returned no JSON: {result.stderr}")
        payload = json.loads(result.stdout)
        self.assertEqual(payload.get("errors", []), [], payload)
        return result.returncode, payload.get("results", [])

    def test_semgrep_permissions_added_writefile_fails(self):
        """Plant the executable fixture mode that previously reached Codacy."""
        source = 'package fixture\nimport "os"\nfunc added() { os.WriteFile("stub", nil, 0o755) }\n'
        status, findings = self.semgrep_permission_scan(source)
        self.assertEqual(status, 1)
        self.assertEqual({self.semgrep_permission_id(item) for item in findings}, {
            "go.lang.correctness.permissions.file_permission.incorrect-default-permission",
            "go_file-permissions_rule-fileperm",
        })

    def test_semgrep_permissions_named_suppression_passes(self):
        """A justified line above the call suppresses both matching permission ids."""
        source = ('package fixture\nimport "os"\nfunc added() {\n'
                  '// nosemgrep: go.lang.correctness.permissions.file_permission.incorrect-default-permission, '
                  'go_file-permissions_rule-fileperm -- fixture must execute\n'
                  'os.WriteFile("stub", nil, 0o755)\n}\n')
        self.assertEqual(self.semgrep_permission_scan(source), (0, []))

    def test_semgrep_permissions_baseline_ignores_unchanged_violation(self):
        """An unrelated addition in a touched file does not adopt its historical violation."""
        baseline = 'package fixture\nimport "os"\nfunc old() { os.WriteFile("stub", nil, 0o755) }\n'
        self.assertEqual(self.semgrep_permission_scan(baseline + "func added() {}\n", baseline), (0, []))

    def test_semgrep_permissions_thresholds_and_literal_call_forms(self):
        """Exercise each mode argument, numeric spelling, threshold and nonliteral exclusion."""
        calls = ('os.WriteFile("p", nil, MODE)', 'os.OpenFile("p", os.O_CREATE, MODE)',
                 'os.Chmod("p", MODE)', 'os.Mkdir("p", MODE)', 'os.MkdirAll("p", MODE)')
        modes = ("0o600", "0o601", "0o700", "0o750", "0o755", "0600", "0755",
                 "384", "385", "0x180", "0x181", "0b110000000", "0b110000001", "0o6_01", "mode")
        source = ['package fixture', 'import "os"', 'func added(mode os.FileMode) {']
        expected = {}
        for call in calls[:5]:
            for mode in modes[:15]:
                source.append(call.replace("MODE", mode))
                value = (int(mode, 8) if mode.startswith("0") and mode.isdecimal()
                         else int(mode, 0) if mode != "mode" else 0)
                ids = set()
                if value > 0o600:
                    ids.add("go.lang.correctness.permissions.file_permission.incorrect-default-permission")
                    if "Mkdir" not in call:
                        ids.add("go_file-permissions_rule-fileperm")
                if "Mkdir" in call and value > 0o750:
                    ids.add("go_file-permissions_rule-mkdir")
                expected[len(source)] = ids
        source.append("}")
        status, findings = self.semgrep_permission_scan("\n".join(source) + "\n")
        self.assertEqual(status, 1)
        actual = {}
        self.assertLessEqual(len(findings), 225, "fixture finding bound")
        for item in findings[:225]:
            actual.setdefault(item["start"]["line"], set()).add(self.semgrep_permission_id(item))
        self.assertEqual({line: ids for line, ids in expected.items() if ids}, actual)

    def test_semgrep_rule_change_scans_the_tree_without_the_corpus(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rules = self.semgrep_tree(root, "internal/a.go", ".config/hiss/testdata/HISS-08/c/positive/gets.c")
            commands = semgrep_commands(root, [rules, "internal/a.go"], base="abc123")
        self.assertEqual(commands, [["semgrep", "scan", "--error", "--config", rules,
                                     "--exclude", FIXTURE_DIRECTORY, "."],
                                   ["semgrep", "scan", "--error", "--config",
                                    ".config/semgrep/go-permissions.yml", "--baseline-commit",
                                    "abc123", "internal/a.go"]])

    def test_semgrep_file_scan_names_source_and_never_a_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rules = self.semgrep_tree(root, "internal/a.go", "internal/testdata/bad.go", "testdata/bad.py")
            mixed = semgrep_commands(root, ["internal/a.go", "internal/testdata/bad.go", "testdata/bad.py"],
                                     base="abc123")
            only_fixtures = semgrep_commands(root, ["internal/testdata/bad.go", "testdata/bad.py"])
        self.assertEqual(mixed, [["semgrep", "scan", "--error", "--config", rules, "internal/a.go"],
                                ["semgrep", "scan", "--error", "--config",
                                 ".config/semgrep/go-permissions.yml", "--baseline-commit",
                                 "abc123", "internal/a.go"]])
        self.assertEqual(only_fixtures, [])

    def test_semgrep_boundaries_missing_rules_and_lookalike_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "internal").mkdir()
            (root / "internal" / "a.py").write_text("x = 1\n", encoding="utf-8")
            self.assertEqual(semgrep_commands(root, [".config/semgrep/hiss-invariants.yml", "internal/a.py"]), [])
        self.assertTrue(is_fixture("testdata/a.go"))
        self.assertTrue(is_fixture("a\\testdata\\b.go"))
        self.assertFalse(is_fixture("internal/testdatafile.go"))
        self.assertFalse(is_fixture("mytestdata/a.go"))

    def test_gofmt_check_batches_cover_every_file(self):
        """Batched gofmt runs cover every file and report formatting errors in any batch."""
        # Boundary: gofmt runs in GOFMT_BATCH-sized argument lists, so a whole-tree check
        # stays under the Windows command-line limit; a file in the last batch is still named.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            names = [f"f{index}.go" for index in range(3)]
            for name in names[:-1]:
                (root / name).write_text("package p\n", encoding="utf-8", newline="\n")
            (root / names[-1]).write_text("package p\nfunc  f(){}\n", encoding="utf-8", newline="\n")
            with (
                mock.patch("checks.GOFMT_BATCH", 1),
                mock.patch("checks.run", wraps=run) as runner,
                self.assertRaises(HookError) as raised,
            ):
                gofmt_check(root, names)
            self.assertEqual(runner.call_count, len(names))
            self.assertIn(names[-1], str(raised.exception))
            self.assertNotIn(names[0], str(raised.exception))
            # Positive: every batch clean raises nothing.
            (root / names[-1]).write_text("package p\n", encoding="utf-8", newline="\n")
            with mock.patch("checks.GOFMT_BATCH", 1):
                gofmt_check(root, names)

    def test_semgrep_scans_every_suffix_its_rule_languages_cover(self):
        # Positive: headers, C++ and JSX/TSX sources reach semgrep; the c/cpp and
        # javascript/typescript rules target them, and the old suffix set dropped them.
        names = ["native/a.h", "native/b.hpp", "native/c.cc", "native/d.hh", "web/e.tsx",
                 "web/f.jsx", "web/g.mjs", "tools/h.pyi"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rules = self.semgrep_tree(root, *names, "docs/guide.md", "notes.txt")
            commands = semgrep_commands(root, [*names, "docs/guide.md"])
            # Negative: a documentation-only change starts no semgrep scan.
            docs_only = semgrep_commands(root, ["docs/guide.md", "notes.txt"])
        self.assertEqual(commands, [["semgrep", "scan", "--error", "--config", rules, *names]])
        self.assertEqual(docs_only, [])
        # Boundary: suffixes are case-sensitive, as they are to semgrep: .C is C++, .S is not
        # a semgrep language.
        self.assertIn(".C", SEMGREP_SUFFIXES)
        self.assertNotIn(".S", SEMGREP_SUFFIXES)

    def test_semgrep_suffixes_cover_every_rule_language(self):
        # Every language the shipped rules target has its extensions in the hook's table, so a
        # rule added for a new language cannot silently skip that language's files.
        text = (ROOT / ".config/semgrep/hiss-invariants.yml").read_text(encoding="utf-8")
        declared = re.findall(r"(?m)^\s*languages:\s*(.*)$", text)
        self.assertTrue(declared)
        languages = set()
        for value in declared:
            flow = re.fullmatch(r"\[([^\]]*)\]\s*", value)
            self.assertIsNotNone(flow, f"languages must be a flow list: {value!r}")
            languages.update(item.strip() for item in flow.group(1).split(","))
        self.assertEqual(languages - set(SEMGREP_LANGUAGE_EXTENSIONS), set())

    def test_context_changed_covers_every_compile_context_path(self):
        # Positive: every file compile-context reads or writes -- AGENTS.md, .agents/ personas,
        # skills and plugin copies, the six vendor files, the vendor persona directories and the
        # client skill directories a register skill is copied to (.claude/skills, #235) --
        # triggers compile-context --verify. The real command produces the list, so a target
        # it gains fails here instead of going unverified by the pre-commit hook.
        with tempfile.TemporaryDirectory(prefix="praetor-context-") as temp:
            root = Path(temp)
            skill = "---\nname: demo\ndescription: demo\n---\n\nRun tests.\n"
            persona = "---\nname: demo\ndescription: demo\nmodel: flash\n---\n\nRun tests.\n"  # personas carry a tier
            for name, text in {"AGENTS.md": "# Demo\n\nRun tests before commit.\n",
                               ".agents/agents/demo.md": persona,
                               ".agents/skills/demo/SKILL.md": skill,
                               ".agents/skills/caveman/SKILL.md": skill,
                               ".agents/plugins/praetor/plugin.json": '{"name": "praetor"}\n'}.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text, encoding="utf-8")
            run(["go", "run", "./cmd/standardsctl", "compile-context", "--source",
                 str(root / "AGENTS.md"), "--target-dir", str(root)],
                cwd=ROOT, env=clean_env(), timeout=600)
            written = sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file())
        for vendor in (".claude/agents/demo.md", ".codex/agents/demo.md", ".gemini/agents/demo.md",
                       ".github/agents/demo.md", ".agents/plugins/praetor/skills/demo/SKILL.md",
                       ".claude/skills/caveman/SKILL.md"):
            self.assertIn(vendor, written)
        self.assertEqual([name for name in written if not context_changed([name])], [])

    def _compile_context_below_planted_git(self, plant):
        # Plants a .git entry above a temporary tree with plant(parent), then compiles the child.
        with tempfile.TemporaryDirectory(prefix="praetor-context-planted-") as temp:
            parent = Path(temp)
            plant(parent)
            root = parent / "child"
            skill = "---\nname: demo\ndescription: demo\n---\n\nRun tests.\n"
            persona = "---\nname: demo\ndescription: demo\nmodel: flash\n---\n\nRun tests.\n"  # personas carry a tier
            for name, text in {"AGENTS.md": "# Demo\n\nRun tests before commit.\n",
                               ".agents/agents/demo.md": persona,
                               ".agents/skills/demo/SKILL.md": skill,
                               ".agents/skills/caveman/SKILL.md": skill,
                               ".agents/plugins/praetor/plugin.json": '{"name": "praetor"}\n'}.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text, encoding="utf-8")
            run(["go", "run", "./cmd/standardsctl", "compile-context", "--source",
                 str(root / "AGENTS.md"), "--target-dir", str(root)],
                cwd=ROOT, env=clean_env(), timeout=600)
            written = sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file())
            self.assertIn(".claude/agents/demo.md", written)

    def test_compile_context_succeeds_with_planted_empty_git_above_temp_dir(self):
        # A planted empty .git above a temporary tree must not count as a repository (#1100).
        # Previously, GitWorktreePresent treated any .git entry as a worktree root, causing
        # compile-context to invoke git ignore and ls-files against an invalid repository.
        self._compile_context_below_planted_git(lambda parent: (parent / ".git").mkdir())

    @unittest.skipIf(os.name == "nt", "creating symlinks requires optional Windows privileges")
    def test_compile_context_succeeds_with_dangling_git_symlink_above_temp_dir(self):
        # Git skips a dangling .git symlink and keeps walking up, so it is no repository (#1100).
        self._compile_context_below_planted_git(
            lambda parent: (parent / ".git").symlink_to(parent / "nowhere"))

    def test_compile_context_succeeds_with_planted_head_only_git_above_temp_dir(self):
        # git requires objects/ and refs/ and walks past a .git holding only HEAD (#1100).
        def plant(parent):
            (parent / ".git").mkdir()
            (parent / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        self._compile_context_below_planted_git(plant)

    def test_context_changed_ignores_paths_compile_context_does_not_touch(self):
        # Negative and boundary: documentation, vendor settings beside the persona directories,
        # workflows and lookalike prefixes do not start compile-context --verify.
        for name in ("README.md", "docs/guides/onboarding.md", ".claude/settings.json",
                     ".codex/config.toml", ".gemini/settings.json", ".github/workflows/ci.yml",
                     ".agentsrc", "docs/.agents/x.md", ".claude/agents.md", ".claude/skills.md"):
            with self.subTest(name=name):
                self.assertFalse(context_changed([name]))
        self.assertFalse(context_changed([]))

    def test_go_packages_selects_cgo_and_assembler_inputs(self):
        # Positive: every suffix go/build compiles into a package selects that package, not
        # only .go, .c, .h, .cc and .cpp.
        with tempfile.TemporaryDirectory(prefix="praetor-cgo-scope-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/cgoscope\n\ngo 1.27\n")
            (root / "native").mkdir()
            (root / "native/native.go").write_text("package native\n")
            for name in ("native/b.hpp", "native/c.hh", "native/d.cxx", "native/e.S", "native/f.sx",
                         "native/g.m", "native/h.swig", "native/i.f90"):
                with self.subTest(name=name):
                    self.assertEqual(go_packages(root, [name]), ["example.test/cgoscope/native"])
            # Negative: a documentation file beside the package selects nothing.
            self.assertEqual(go_packages(root, ["native/README.md"]), [])

    def test_go_packages_rejects_a_package_outside_the_snapshot(self):
        # Boundary: a package `go list` reports outside the snapshot (a symlinked checkout that
        # resolves elsewhere) is a HookError naming it, as in local_package_patterns, not an
        # uncaught ValueError traceback.
        with tempfile.TemporaryDirectory(prefix="praetor-outside-") as temp, \
                tempfile.TemporaryDirectory(prefix="praetor-elsewhere-") as elsewhere:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/outside\n\ngo 1.27\n")
            listing = json.dumps({"Dir": elsewhere, "ImportPath": "example.test/outside"}).encode()
            with mock.patch("checks.run", return_value=listing), \
                    self.assertRaisesRegex(HookError, "outside the checked snapshot"):
                go_packages(root, ["a.go"])

    def chart_tree(self, root):
        """A chart, an ordinary templates/ directory and a lookalike file, as one tree.

        Both the predicate test and the wiring test read this, so the two never
        disagree about what a chart looks like.
        """
        chart = root / "deploy" / "helm" / "praetor"
        (chart / "templates" / "rbac").mkdir(parents=True)
        (chart / "Chart.yaml").write_text("name: praetor\n", encoding="utf-8")
        (chart / "values.yaml").write_text("replicaCount: 1\n", encoding="utf-8")
        (chart / "templates" / "service.yaml").write_text("{{- if true }}\n", encoding="utf-8")
        (chart / "templates" / "rbac" / "role.yaml").write_text("{{- if true }}\n", encoding="utf-8")
        (root / "deploy" / "helm" / "templates.yaml").write_text("a: b\n", encoding="utf-8")
        (root / "templates").mkdir()
        (root / "templates" / "plain.yaml").write_text("a: b\n", encoding="utf-8")

    def linted_yaml(self, root, names):
        """The YAML files file_checks actually hands yamllint for a staged set.

        The gate is the wiring, not the predicate: this calls file_checks itself and
        reads the scheduled argv, so dropping the exclusion from the comprehension
        fails here rather than passing unnoticed.
        """
        # The version probe is ToolFloors' subject; here only the scheduled argv is read, so
        # the case holds on a host without yamllint.
        with mock.patch("checks.parallel") as scheduled, mock.patch("checks.require_floors"):
            file_checks(root, names)
        self.assertEqual(scheduled.call_count, 1)
        commands, directory = scheduled.call_args.args
        self.assertEqual(directory, root)
        argv = [command for command in commands if command[0] == "yamllint"]
        if not argv:
            return []
        self.assertEqual(len(argv), 1)
        return [item for item in argv[0] if item.endswith((".yml", ".yaml"))]

    def test_staged_yaml_gate_lints_the_chart_documents_and_no_chart_template(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.chart_tree(root)
            templates = ["deploy/helm/praetor/templates/service.yaml",
                         "deploy/helm/praetor/templates/rbac/role.yaml"]
            documents = ["deploy/helm/praetor/Chart.yaml",
                         "deploy/helm/praetor/values.yaml",
                         "deploy/helm/templates.yaml",
                         "templates/plain.yaml"]
            # Positive and negative in one staged set: the documents reach yamllint
            # and the templates, at either depth, do not.
            self.assertEqual(self.linted_yaml(root, documents + templates), documents)
            # Boundary: nothing lintable staged means no yamllint command at all.
            self.assertEqual(self.linted_yaml(root, templates), [])

    def test_chart_templates_are_not_linted_as_yaml_documents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.chart_tree(root)
            # A template beside Chart.yaml is a Go template: excluded.
            self.assertTrue(is_chart_template(root, "deploy/helm/praetor/templates/service.yaml"))
            self.assertTrue(is_chart_template(root, "deploy\\helm\\praetor\\templates\\service.yaml"))
            # Helm renders templates/ recursively, so a nested template is one too.
            self.assertTrue(is_chart_template(root, "deploy/helm/praetor/templates/rbac/role.yaml"))
            self.assertTrue(is_chart_template(root, "deploy\\helm\\praetor\\templates\\rbac\\role.yaml"))
            self.assertTrue(is_chart_template(root, "deploy/helm/praetor/templates/a/b/c/deep.yaml"))
            # The chart's own documents and a templates/ directory with no chart stay in scope.
            self.assertFalse(is_chart_template(root, "deploy/helm/praetor/values.yaml"))
            self.assertFalse(is_chart_template(root, "deploy/helm/praetor/Chart.yaml"))
            self.assertFalse(is_chart_template(root, "templates/plain.yaml"))
            self.assertFalse(is_chart_template(root, "templates/nested/plain.yaml"))
            self.assertFalse(is_chart_template(root, "deploy/helm/templates.yaml"))

    def init_governance_repo(self, root):
        command(root, "git", "init", "-q")
        command(root, "git", "config", "user.name", "Hook Test")
        command(root, "git", "config", "user.email", "hook@example.test")
        command(root, "git", "add", ".")
        command(root, "git", "commit", "-q", "-m", "chore: initialize audit fixture")

    def test_new_branch_ignores_unrelated_tracking_ref(self):
        with mock.patch("hooks.git", return_value=b"refs/remotes/origin/a unrelated\nrefs/remotes/origin/b related\n"), \
                mock.patch("hooks.run", side_effect=[b"", b"ancestor\n"]) as process:
            self.assertEqual(new_branch_base("head", "origin"), "ancestor")
            self.assertEqual(process.call_count, 2)

    def test_new_strict_branch_ignores_checkpoint_and_symbolic_head_baselines(self):
        refs = (b"refs/remotes/origin/HEAD checkpoint refs/remotes/origin/checkpoint/wip\n"
                b"refs/remotes/origin/alias checkpoint refs/remotes/origin/checkpoint/wip\n"
                b"refs/remotes/origin/checkpoint/wip checkpoint\n"
                b"refs/remotes/origin/main strict\n")
        with mock.patch("hooks.git", return_value=refs), \
                mock.patch("hooks.run", return_value=b"base\n") as process:
            self.assertEqual(new_branch_base("head", "origin"), "base")
            self.assertEqual(process.call_args.args[0][-1], "strict")
        with mock.patch("hooks.git", return_value=refs), \
                mock.patch("hooks.run", return_value=b"base\n") as process:
            self.assertEqual(new_branch_base("head", "origin", include_checkpoints=True), "base")
            self.assertEqual(process.call_args.args[0][-1], "checkpoint")

    def test_new_branch_prefers_named_default_and_preserves_ancestry_failures(self):
        refs = (b"refs/remotes/origin/HEAD current refs/remotes/origin/trunk\n"
                b"refs/remotes/origin/main old\nrefs/remotes/origin/trunk current\n")
        with mock.patch("hooks.git", return_value=refs), \
                mock.patch("hooks.run", return_value=b"base\n") as process:
            self.assertEqual(new_branch_base("head", "origin"), "base")
            self.assertEqual(process.call_args.args[0][-1], "current")
        with mock.patch("hooks.git", return_value=refs), \
                mock.patch("hooks.run", side_effect=HookError("missing ancestry")) as process:
            with self.assertRaisesRegex(HookError, "missing ancestry"):
                new_branch_base("head", "origin")
            self.assertEqual(process.call_count, 1)

    def test_new_branch_prefers_the_remote_default_over_a_stale_local_symref(self):
        """The local HEAD symref is not the source of truth for the scan scope.

        Git sets refs/remotes/<remote>/HEAD once at clone time and never updates it. In a real
        checkout it pointed at a feature branch, the base resolved six merges stale, and the
        staged scan grew from 3 files to 36 -- enough for semgrep-core to exhaust the host
        memlock limit and refuse the push with an allocation error naming nothing relevant.
        """
        refs = (b"refs/remotes/origin/HEAD stale refs/remotes/origin/feature\n"
                b"refs/remotes/origin/main current\n"
                b"refs/remotes/origin/feature stale\n")
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            if "ls-remote" in cmd:
                return b"ref: refs/heads/main\tHEAD\nabc123\tHEAD\n"
            return b"base\n"

        with mock.patch("hooks.git", return_value=refs), mock.patch("hooks.run", side_effect=fake_run):
            self.assertEqual(new_branch_base("head", "origin"), "base")
        merge_bases = [cmd for cmd in calls if cmd[:2] == ["git", "merge-base"]]
        self.assertTrue(merge_bases, "a merge-base must be attempted")
        self.assertEqual(merge_bases[0][-1], "current",
                         "the base must come from the remote's default branch, not the stale symref")

    def test_new_branch_falls_back_to_the_local_symref_when_the_remote_is_unreachable(self):
        """Offline must not fail the push, but the fallback has to be visible."""
        refs = (b"refs/remotes/origin/HEAD local refs/remotes/origin/trunk\n"
                b"refs/remotes/origin/trunk local\n")

        def fake_run(cmd, **kwargs):
            if "ls-remote" in cmd:
                return b""
            return b"base\n"

        with mock.patch("hooks.git", return_value=refs), \
                mock.patch("hooks.run", side_effect=fake_run), \
                mock.patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(new_branch_base("head", "origin"), "base")
        self.assertIn("remote default unavailable", out.getvalue())

    def test_remote_default_ref_reads_only_a_bounded_listing(self):
        """A remote answer is bounded input, and a malformed one yields no default at all."""
        # The bound has to be exercised, not merely present: put the only usable answer past it
        # and require that it is not found. A flood whose first line already matches would pass
        # with or without the limit and prove nothing.
        padding = b"\n".join(b"%040d\trefs/heads/pad%d" % (i, i) for i in range(hooks.MAX_LS_REMOTE_LINES + 40))
        buried = padding + b"\nref: refs/heads/main\tHEAD\n"
        with mock.patch("hooks.run", return_value=buried):
            self.assertIsNone(hooks.remote_default_ref("origin"),
                              "a default past the listing bound must not be read")

        within = b"ref: refs/heads/main\tHEAD\n" + padding
        with mock.patch("hooks.run", return_value=within):
            self.assertEqual(hooks.remote_default_ref("origin"), "refs/remotes/origin/main")
        for malformed in (b"", b"garbage\n", b"ref: refs/heads/main\tNOTHEAD\n"):
            with mock.patch("hooks.run", return_value=malformed):
                self.assertIsNone(hooks.remote_default_ref("origin"),
                                  f"malformed listing {malformed!r} must yield no default")

    def test_push_protocol_boundaries(self):
        self.assertEqual(push_updates(""), [])
        zero = "0" * 40
        self.assertEqual(push_updates(f"(delete) {zero} refs/heads/a {'a' * 40}"), [])
        self.assertEqual(len(push_updates(f"refs/heads/a {'b' * 40} refs/heads/a {zero}")), 1)
        with self.assertRaises(HookError):
            push_updates("bad")

    def test_checkpoint_destination_boundaries(self):
        for destination in ("refs/heads/checkpoint/wip", "refs/heads/checkpoint/a/b"):
            self.assertEqual(push_check_mode(destination), "checkpoint")
        for destination in ("refs/heads/main", "refs/heads/lts/1", "refs/heads/audit/wip",
                            "refs/tags/checkpoint/wip", "refs/checkpoint/wip", "checkpoint/wip",
                            "refs/heads/checkpoint", "refs/heads/checkpoint/", ""):
            with self.subTest(destination=destination):
                self.assertEqual(push_check_mode(destination), "strict")

    def test_guard_command_and_json_without_changing_live_environment(self):
        for cmd in ("git status", "git commit -s -m 'fix: valid'"):
            payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                       "tool_input": {"command": cmd, "workdir": str(ROOT)}}
            result = self.guard_input(json.dumps(payload).encode())
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b"PRAETOR_COMMAND_POLICY_OK\n")
        # Denied commands are JSON data for the guard; they are never executed.
        for cmd in ("git commit --no-verify", "git commit -n", "LEFTHOOK=0 git commit"):
            result = self.guard_input(json.dumps({"tool_input": {"command": cmd}}).encode())
            self.assertEqual(result.returncode, 1)
            self.assertNotIn(b"PRAETOR_COMMAND_POLICY_OK", result.stdout)

    def guard_input(self, data):
        return subprocess.run([sys.executable, str(GUARD)], input=data, capture_output=True,
                              timeout=10, check=False)

    def test_guard_rejects_missing_or_wrong_json_command(self):
        payloads = [None, [], "git status", {}, {"tool_input": None},
                    {"tool_input": []}, {"tool_input": "git status"}, {"tool_input": {}}]
        payloads.extend({"tool_input": {"command": value}}
                        for value in (None, False, 1, [], {}, "", " \t\r\n"))
        for payload in payloads:
            with self.subTest(payload=payload):
                result = self.guard_input(json.dumps(payload).encode())
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"Invalid hook input", result.stderr)

    def test_guard_rejects_malformed_and_oversized_json(self):
        maximum = 1 << 20
        valid = json.dumps({"tool_input": {"command": "git status"}}).encode()
        boundary = valid + b" " * (maximum - len(valid))
        result = self.guard_input(boundary)
        self.assertEqual(result.returncode, 0, result.stderr)
        for data in (b"", b"not json", b'{"tool_input":', b"\xff",
                     b"[" * 2000 + b"]" * 2000, boundary + b" "):
            with self.subTest(size=len(data), prefix=data[:20]):
                result = self.guard_input(data)
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"Invalid hook input", result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)

    def guard_command(self, command):
        payload = json.dumps({"tool_input": {"command": command}}).encode()
        if os.name != "nt":
            before = os.times()
            result = self.guard_input(payload)
            after = os.times()
            duration = (after.children_user - before.children_user) + (
                after.children_system - before.children_system
            )
            return result, duration
        started = time.monotonic()
        result = self.guard_input(payload)
        return result, time.monotonic() - started

    def test_guard_blocks_the_dev_root_and_names_no_organisation_folder(self):
        """Organisation folders are operator data (hooks.command_policy.deny), not guard rules."""
        cases = {
            "praetorctl adopt ~/dev": False,
            "standardsctl needs scan /home/u/dev/ --json": False,
            "PRAETORCTL Bootstrap ~/DEV": False,
            "praetorctl adopt ~/dev/acme": True,
            "praetorctl adopt ~/dev/scratch": True,
            "standardsctl needs scan /home/u/dev/acme-labs --json": True,
            # A Windows dev root ends in a backslash or in nothing (#200).
            "praetorctl adopt C:\\Users\\u\\dev\\": False,
            "praetorctl adopt C:\\Users\\u\\dev": False,
            "standardsctl needs scan C:/Users/u/dev\\ --json": False,
            "praetorctl adopt C:\\Users\\u\\dev\\acme": True,
            "praetorctl adopt C:\\Users\\u\\dev\\\\": True,
        }
        for command, allowed in cases.items():
            with self.subTest(command):
                result, _ = self.guard_command(command)
                self.assertEqual(result.returncode == 0, allowed, result.stderr)

    def guard_module(self):
        spec = importlib.util.spec_from_file_location("tested_block_evasion", GUARD)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def guard_scan_bounds(self):
        module = self.guard_module()
        return module.MAX_SCAN_CHARS, module.MAX_SCAN_LINE_CHARS

    def test_guard_refuses_commands_over_the_scan_bound_without_scanning(self):
        """re backtracks: one 16 KiB find..hooks line held the find rule for 16 s.

        That outlives a client's hook timeout, and a client that lets a timed-out hook
        through turns the stall into an evasion. The guard refuses such a command at once.
        """
        characters, per_line = self.guard_scan_bounds()
        full = ("x" * (per_line - 1) + "\n") * (characters // per_line)
        cases = {
            "pathological find line": ("find .git/hooks " * 1024, False),
            "line at the bound": ("x" * per_line, True),
            "line over the bound": ("x" * (per_line + 1), False),
            "command at the bound": (full, True),
            "command over the bound": (full + "x", False),
        }
        for name, (command, allowed) in cases.items():
            with self.subTest(name):
                result, elapsed = self.guard_command(command)
                self.assertEqual(result.returncode == 0, allowed, result.stderr)
                self.assertLess(elapsed, GUARD_TIMING_BOUND)
                if not allowed:
                    self.assertIn(b"exceeds scan bound", result.stderr)

    def test_guard_answers_the_slowest_admitted_commands_inside_the_bound(self):
        """The costliest shapes the bound admits, every line at the limit, still pass in time."""
        characters, per_line = self.guard_scan_bounds()
        for unit in ("find .git/hooks ", "sed -i ", " -git", " --a=git", " -C /git", "git -C\r-C\r"):
            with self.subTest(unit=unit):
                line = (unit * per_line)[:per_line - 1] + "\n"
                result, elapsed = self.guard_command(line * (characters // per_line))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertLess(elapsed, GUARD_TIMING_BOUND)

    def test_guard_privilege_prefilter_skips_regex_without_a_literal(self):
        """Guard prefilter avoids regex execution when privilege literals are absent."""
        guard = self.guard_module()
        pattern = guard.BLOCKED_PATTERNS[-1]
        with mock.patch.object(guard.re, "search", side_effect=AssertionError("regex ran")):
            self.assertFalse(guard.search(pattern, "x" * guard.MAX_SCAN_CHARS))
        for name in ("sudo", "doas", "pkexec", "run0", "su"):
            with (
                self.subTest(name=name),
                mock.patch.object(guard.re, "search", return_value=True) as search,
            ):
                self.assertTrue(guard.search(pattern, "echo " + name))
                search.assert_called_once_with(pattern, "echo " + name)
        with mock.patch.object(guard.re, "search", return_value=True) as search:
            self.assertTrue(guard.search("custom", "x"))
            search.assert_called_once_with("custom", "x")

    def test_guard_search_answers_like_re_search(self):
        """search() answers re.search for every rule, the option-run rule walked once (#1283)."""
        guard = self.guard_module()
        tokens = ["git", " ", "\t", "\n", "\r", "-", "-C", "-c", "-Cx", "-n", "-an", "-mn",
                  "-3n", "--x", "--no-pager", "=", "/", "'", '"', "x", "commit", "am", " -git",
                  "dir/git", "'a git b'"]
        options = [" -C dir", " -C 'a git b'", ' -C "x"', " -c a=b", " --no-pager", " -git",
                   " --a=git", " -C /git", " -Cx", "\t-p", " -C", " -c", " -C 'x git commit -n'",
                   ' -C "d git am -3n"']
        tails = [" -n", " -an", " -mn", " -3n", " -m x", " --x", " -v", " -sn", " x"]
        rng = random.Random(1283)
        option_run_rule = guard.BLOCKED_PATTERNS[1]
        matched = 0

        def shaped():
            # A git call with an option chain before commit or am, then flags: the rule's own
            # shape, with a random token dropped in at any place.
            parts = [rng.choice(["", "x ", "cd d && ", "-"]), "git"]
            parts += [rng.choice(options) for _ in range(rng.randint(0, 8))]
            parts += [rng.choice([" ", "\n", "\t", " \r"]), rng.choice(["commit", "am", "status"])]
            parts += [rng.choice(tails) for _ in range(rng.randint(0, 4))]
            parts.insert(rng.randint(0, len(parts)), rng.choice(tokens))
            return "".join(parts)

        # A git inside a quoted argument starts in the middle of a run, not at a boundary of it:
        # only that git matches here, so search must not skip it.
        edges = {"git -C 'x git commit -n'": True, 'git -C "d git am -3n" status': True,
                 "git -git commit -n": True, "git --a=git commit -an": True,
                 "git -C dir/git commit -n": True, "git -C 'x git status' commit -m n": False,
                 "git -git -git": False, "x-git commit -n": True}
        for text, expected in edges.items():
            self.assertEqual(re.search(option_run_rule, text) is not None, expected, text)
            self.assertEqual(guard.search(option_run_rule, text), expected, text)
        for case in range(20000):
            if case % 2:
                text = shaped()
            else:
                text = "".join(rng.choice(tokens) for _ in range(rng.randint(1, 30)))
            patterns = guard.BLOCKED_PATTERNS if case < 2000 else [option_run_rule]
            for pattern in patterns:
                expected = re.search(pattern, text) is not None
                self.assertEqual(guard.search(pattern, text), expected, (pattern, text))
                matched += expected and pattern == option_run_rule
        self.assertGreater(matched, 2000, "the comparison must hold matching texts too")

    def test_guard_option_run_costs_about_what_a_benign_command_costs(self):
        """A git word in every option of a chain cost 30 benign commands before #1283."""
        guard = self.guard_module()
        characters, per_line = guard.MAX_SCAN_CHARS, guard.MAX_SCAN_LINE_CHARS

        def cost(unit):
            line = (unit * per_line)[:per_line - 1] + "\n"
            command = line * (characters // per_line)
            readings = []
            for _ in range(3):
                started = time.perf_counter()
                self.assertTrue(guard.audit_command(command))
                readings.append(time.perf_counter() - started)
            return min(readings)

        benign = cost("x")
        for unit in (" -git", " --a=git", " -C /git"):
            with self.subTest(unit=unit):
                self.assertLess(cost(unit), 10 * benign)

    def test_guard_preserves_argv_and_environment_entry_points(self):
        for args in (("git", "status"), ("--environment",)):
            result = subprocess.run([sys.executable, str(GUARD), *args], input=b"",
                                    capture_output=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b"")

    def load_codex_adapter(self):
        path = GUARD.with_name("codex_pre_tool.py")
        spec = importlib.util.spec_from_file_location("tested_codex_pre_tool", path)
        module = importlib.util.module_from_spec(spec)
        with mock.patch.object(sys, "path", [str(GUARD.parent), *sys.path]):
            spec.loader.exec_module(module)
        return module

    def test_codex_adapter_fails_closed_when_guard_is_unavailable(self):
        adapter = self.load_codex_adapter()
        payload = b'{"tool_input":{"command":"git status"}}'
        for failure in (FileNotFoundError("missing fixture executable"),
                        subprocess.TimeoutExpired([sys.executable, "block_evasion.py"], 10)):
            with self.subTest(failure=type(failure).__name__), \
                    mock.patch.object(adapter.subprocess, "run", side_effect=failure), \
                    contextlib.redirect_stderr(io.StringIO()) as diagnostic:
                self.assertEqual(adapter.check(payload), 2)
                self.assertIn("unavailable", diagnostic.getvalue())

    def test_codex_adapter_rejects_success_without_guard_marker(self):
        adapter = self.load_codex_adapter()
        payload = b'{"tool_input":{"command":"git status"}}'
        def skipped_guard(*_args, **kwargs):
            kwargs["stdout"].write(b"guard process completed without checking policy\n")
            return subprocess.CompletedProcess([sys.executable, "block_evasion.py"], 0)
        with mock.patch.object(adapter.subprocess, "run", side_effect=skipped_guard), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(adapter.check(payload), 2)

    def test_command_guard_runs_the_shared_job_in_the_payload_session_checkout(self):
        self.load_codex_adapter()
        guard = sys.modules["command_guard"]
        self.assertEqual(guard.payload_cwd(b'{"cwd":"/session/tree"}'), "/session/tree")
        self.assertEqual(guard.payload_cwd(b'{"cwd":7}'), 7)
        for raw in (b'{"tool_input":{}}', b"[]", b"null", b"{", b"\xff", b"[" * 100000):
            with self.subTest(raw=raw[:8]):
                self.assertIsNone(guard.payload_cwd(raw))
        seen = []
        def shared_job(*_args, **kwargs):
            seen.append(kwargs["cwd"])
            kwargs["stdout"].write(b"MARKER\n")
            return subprocess.CompletedProcess(["lefthook"], 0)
        with mock.patch.object(guard, "session_root", return_value=Path("/session/tree")) as select, \
                mock.patch.object(guard.subprocess, "run", side_effect=shared_job):
            self.assertEqual(guard.check_job(b'{"cwd":"/session/tree/sub"}', "job", b"MARKER"), 0)
            self.assertEqual(guard.check_job(b"{", "job", b"MARKER"), 0)
        self.assertEqual(select.call_args_list, [mock.call(guard.ROOT, "/session/tree/sub", mock.ANY),
                                                 mock.call(guard.ROOT, None, mock.ANY)])
        self.assertEqual(seen, [Path("/session/tree")] * 2)

    def test_command_guard_draws_every_step_from_one_budget_and_refuses_once_it_is_spent(self):
        """The checkout lookup and the shared job share one budget below the client timeout.

        A client lets a call through once the guard outlives its registered timeout, so a
        lookup that cannot answer, or a budget spent before the job starts, must deny.
        """
        self.load_codex_adapter()
        guard = sys.modules["command_guard"]
        timeouts = []
        def shared_job(*_args, **kwargs):
            timeouts.append(kwargs["timeout"])
            kwargs["stdout"].write(b"MARKER\n")
            return subprocess.CompletedProcess(["lefthook"], 0)
        with mock.patch.object(guard, "session_root", return_value=Path("/session/tree")), \
                mock.patch.object(guard.subprocess, "run", side_effect=shared_job):
            self.assertEqual(guard.check_job(b"{}", "job", b"MARKER"), 0)
        self.assertEqual(len(timeouts), 1)
        self.assertTrue(0 < timeouts[0] <= guard.GUARD_JOB_TIMEOUT)
        failures = {"git timed out": {"session_root": mock.Mock(side_effect=HookError("git timed out"))},
                    "budget spent": {"GUARD_BUDGET": 0}}
        for reason, patches in failures.items():
            with self.subTest(reason=reason), mock.patch.multiple(guard, **patches), \
                    mock.patch.object(guard.subprocess, "run", side_effect=shared_job) as job, \
                    contextlib.redirect_stderr(io.StringIO()) as diagnostic:
                self.assertEqual(guard.check_job(b"{}", "job", b"MARKER"), 2)
                self.assertIn("policy unavailable", diagnostic.getvalue())
                self.assertIn(reason, diagnostic.getvalue())
                job.assert_not_called()

    def test_command_guard_refuses_when_it_is_still_blocked_at_its_limit(self):
        """A wait no process bound reaches still ends in a denial before the client gives up."""
        hooks = GUARD.parent
        script = ("import sys, time\n"
                  f"sys.path.insert(0, {str(hooks)!r})\n"
                  "import command_guard as guard\n"
                  "guard.GUARD_LIMIT = 0.3\n"
                  "guard.session_root = lambda *_args: time.sleep(30)\n"
                  "sys.exit(guard.main())\n")
        started = time.monotonic()
        result = subprocess.run([sys.executable, "-B", "-c", script], input=b'{"cwd":"/"}',
                                capture_output=True, timeout=20, check=False)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(b"no answer within 0.3 s; call refused", result.stderr)
        self.assertLess(time.monotonic() - started, 10)

    def test_reverse_dependencies_embed_testdata_module_and_docs_scope(self):
        with tempfile.TemporaryDirectory(prefix="praetor-scope-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/scope\n\ngo 1.27\n")
            (root / "a").mkdir()
            (root / "b").mkdir()
            (root / "c").mkdir()
            (root / "a/a.go").write_text('package a\nimport _ "embed"\n//go:embed data.txt guide.md\nvar Data string\n')
            (root / "a/data.txt").write_text("embedded")
            (root / "a/guide.md").write_text("embedded markdown")
            (root / "a/assets").mkdir()
            (root / "a/assets/remaining.json").write_text("{}")
            with (root / "a/a.go").open("a") as stream:
                stream.write('//go:embed assets/*\nvar Assets string\n')
            (root / "b/b.go").write_text('package b\nimport "example.test/scope/a"\nvar Value = a.Data\n')
            (root / "c/c.go").write_text("package c\n")
            expected = ["example.test/scope/a", "example.test/scope/b"]
            for names in (["a/a.go"], ["a/data.txt"], ["a/testdata/input.json"], ["a/guide.md"]):
                self.assertEqual(go_packages(root, names, reverse=True), expected)
            self.assertEqual(go_packages(root, ["README.md"], reverse=True), [])
            self.assertEqual(len(go_packages(root, ["go.mod"], reverse=True)), 3)
            self.assertEqual(go_packages(root, ["removed/old.go"], reverse=True), [])
            self.assertEqual(go_packages(root, ["a/assets/deleted.json"], reverse=True), expected)

    def test_governance_selection_without_go_changes(self):
        with tempfile.TemporaryDirectory(prefix="praetor-governance-") as temp:
            root = Path(temp)
            (root / ".standards.yaml").write_text("repository: {}\n")
            (root / ".workingdir").mkdir()
            self.init_governance_repo(root)
            for name in (".standards.yaml", ".standards.lock", ".standards-baseline.json", ".agents/persona.md"):
                commands = governance_commands(root, [name], False)
                self.assertEqual(commands[0][3:], ["audit", "--touched=.standards.yaml"])
                self.assertEqual(commands[1][3:], ["flavor", "audit", "."])
            self.assertEqual(len(governance_commands(root, ["README.md"], False)), 2)
            self.assertEqual(len(governance_commands(root, ["a.go"], True)), 2)
            self.assertEqual(governance_commands(root, [".workingdir/OPEN.md"], False)[0][3:], ["state", "audit", "."])
            for name in (".gemini/GEMINI.md", ".codex/rules.md", ".cursor/rules/hiss-invariants.mdc"):
                self.assertTrue(context_changed([name]))
            with mock.patch("checks.run", return_value=b""), \
                    mock.patch("checks.parallel", side_effect=HookError("governance rejected")) as gate:
                with self.assertRaisesRegex(HookError, "governance rejected"):
                    source_checks(root, [".standards.yaml"])
                self.assertEqual(len(gate.call_args.args[0]), 2)

    def test_governance_only_push_retains_gate_and_pinned_receipt_verification(self):
        """Governance-only push executes gate verification and checks pinned exit receipt."""
        with tempfile.TemporaryDirectory(prefix="praetor-receipt-") as temp:
            root = Path(temp)
            (root / ".standards.yaml").write_text("repository: {}\n")
            self.init_governance_repo(root)
            base = command(root, "git", "rev-parse", "HEAD").stdout.decode().strip()
            calls = []
            def process(argv, **kwargs):
                if argv[0] == "git":
                    return run(argv, **kwargs)
                calls.append(argv)
                return b'{"timeout_seconds": 480}' if argv[3:5] == ["gate", "deadline"] else b""
            with mock.patch("checks.parallel"), mock.patch("checks.run", side_effect=process):
                self.assertTrue(source_checks(root, [".standards.yaml"], base=base))
                self.assertEqual(calls, [[toolchain.make_program(), "--no-print-directory", "state-audit"],
                                        ["go", "run", "./cmd/standardsctl", "gate", "deadline", "--json"],
                                        ["go", "run", "./cmd/standardsctl", "gate", "run", "--path=.", "--race-packages=none"],
                                        ["go", "run", "./cmd/standardsctl", "gate", "verify", "--path=."]])
            def reject_pin(argv, **kwargs):
                if argv[:5] == ["go", "run", "./cmd/standardsctl", "gate", "verify"]:
                    raise HookError("pin mismatch")
                return process(argv, **kwargs)
            with (
                mock.patch("checks.parallel"),
                mock.patch("checks.run", side_effect=reject_pin),
                self.assertRaisesRegex(HookError, "pin mismatch"),
            ):
                source_checks(root, [".standards.yaml"], base=base)

    def test_gate_timeout_reads_the_real_gate_deadline(self):
        # The hook's bound comes from the CLI it runs, so replay the contract through the hook's
        # own invocation: unset, an unusable value, the exact ceiling and one step past it.
        query = ["go", "run", "./cmd/standardsctl", "gate", "deadline", "--json"]
        # PRAETOR_GATE_DEVCONTAINER=off keeps the table independent of the host: where a container
        # runtime exists, the deadline also reserves the devcontainer image build bound.
        expected = {
            "": ("20m0s", ""),
            "soon": ("20m0s", "not a duration"),
            "30m": ("30m0s", "raised"),
            "31m": ("30m0s", "clamped"),
        }
        for value, (stage_bound, note) in expected.items():
            with self.subTest(value=value):
                environment = dict(
                    clean_env(), PRAETOR_TEST_STAGE_TIMEOUT=value, PRAETOR_GATE_DEVCONTAINER="off"
                )
                report = run(query, cwd=ROOT, env=environment, timeout=GATE_QUERY_TIMEOUT)
                resolved = json.loads(report)
                self.assertEqual(resolved["stage_bound"], stage_bound)
                self.assertIn(note, resolved.get("note", ""))
                self.assertEqual(gate_timeout(report), resolved["timeout_seconds"] + GATE_LAUNCH_MARGIN)
        # With the default (auto) the hook still reads the CLI's figure: the plain deadline, or the
        # plain deadline plus the 15-minute image build bound when this host can build the image.
        report = run(query, cwd=ROOT, env=dict(clean_env(), PRAETOR_TEST_STAGE_TIMEOUT=""),
                     timeout=GATE_QUERY_TIMEOUT)
        resolved = json.loads(report)
        self.assertEqual(gate_timeout(report), resolved["timeout_seconds"] + GATE_LAUNCH_MARGIN)

    def test_audit_range_uses_exact_oid_and_touched_paths(self):
        with tempfile.TemporaryDirectory(prefix="praetor-audit-range-") as temp:
            root = Path(temp)
            (root / "legacy.go").write_text("package legacy\n")
            (root / ".standards-baseline.json").write_text('{"total_infractions": 0}\n')
            self.init_governance_repo(root)
            base = command(root, "git", "rev-parse", "HEAD").stdout.decode().strip()
            supplied = ["legacy.go", ".standards-baseline.json"]
            self.assertEqual(audit_scope(root, supplied, base),
                             ["--base=" + base, "--touched=" + ",".join(supplied)])
            # Missing explicit refs cannot silently drop historical comparison.
            for invalid in ("f" * 40, "--help", "missing-branch"):
                with self.assertRaises(HookError):
                    audit_scope(root, supplied, invalid)
            # Absent remote history makes every tracked file touched, even when
            # callers request a narrower path list.
            self.assertEqual(audit_scope(root, ["README.md"], None),
                             ["--touched=.standards-baseline.json,legacy.go"])
            for unrepresentable in (["comma,name.go"], ["line\nname.go"], [" leading.go"], ["a.go"] * 10001):
                with self.assertRaisesRegex(HookError, "lossless CSV"):
                    audit_scope(root, unrepresentable, base)

    def test_audit_scope_stays_within_argument_limit(self):
        with tempfile.TemporaryDirectory(prefix="praetor-audit-limit-") as temp:
            root = Path(temp)
            (root / "legacy.go").write_text("package legacy\n")
            (root / ".standards-baseline.json").write_text('{"total_infractions": 0}\n')
            (root / ".standards.yaml").write_text("repository: {}\n")
            self.init_governance_repo(root)
            base = command(root, "git", "rev-parse", "HEAD").stdout.decode().strip()
            # 3000 paths of 50 chars each -> CSV with prefix is ~153 KB (> 120 KB limit).
            prefix_len = len("pkg0000/")
            pad_len = 50 - prefix_len - 3
            paths_3000 = [f"pkg{i:04d}/" + "x" * pad_len + ".go" for i in range(3000)]
            self.assertEqual(len(paths_3000[0]), 50)
            self.assertEqual(len(paths_3000), 3000)
            with io.StringIO() as stderr_buf, contextlib.redirect_stderr(stderr_buf):
                args = audit_scope(root, paths_3000, base)
                self.assertEqual(args, ["--base=" + base])
                self.assertIn(
                    "3000 touched paths exceed argument limit; "
                    "audit derives touched files from base.",
                    stderr_buf.getvalue(),
                )
            with io.StringIO(), contextlib.redirect_stderr(io.StringIO()):
                commands = governance_commands(root, paths_3000, True, base=base)
                self.assertEqual(commands[0][3:], ["audit", "--base=" + base])

    def test_audit_scope_argument_limit_boundaries_and_negative(self):
        with tempfile.TemporaryDirectory(prefix="praetor-audit-bound-") as temp:
            root = Path(temp)
            (root / "legacy.go").write_text("package legacy\n")
            (root / ".standards-baseline.json").write_text('{"total_infractions": 0}\n')
            self.init_governance_repo(root)
            base = command(root, "git", "rev-parse", "HEAD").stdout.decode().strip()

            # Boundary: CSV exactly at limit (120,000 bytes). Prefix "--touched=" is 10 bytes.
            p1 = [f"d/{i:04d}/" + "a" * (49 - len(f"d/{i:04d}/")) for i in range(2399)]
            exact_paths = p1 + ["last/" + "b" * (40 - len("last/"))]
            exact_csv = "--touched=" + ",".join(exact_paths)
            self.assertEqual(len(exact_csv.encode("utf-8")), 120_000)
            self.assertEqual(audit_scope(root, exact_paths, base), ["--base=" + base, exact_csv])

            # One byte over limit -> base only.
            over_paths = p1 + ["last/" + "b" * (41 - len("last/"))]
            over_csv = "--touched=" + ",".join(over_paths)
            self.assertEqual(len(over_csv.encode("utf-8")), 120_001)
            with io.StringIO() as stderr_buf, contextlib.redirect_stderr(stderr_buf):
                self.assertEqual(audit_scope(root, over_paths, base), ["--base=" + base])
                self.assertIn(
                    "2400 touched paths exceed argument limit; "
                    "audit derives touched files from base.",
                    stderr_buf.getvalue(),
                )

            # Negative: small scope stays byte-identical to base.
            self.assertEqual(
                audit_scope(root, ["legacy.go"], base),
                ["--base=" + base, "--touched=legacy.go"],
            )

        # Negative: no base + over limit -> HookError.
        with tempfile.TemporaryDirectory(prefix="praetor-audit-nobase-") as temp_nobase:
            nobase = Path(temp_nobase)
            for i in range(2400):
                target = nobase / f"pkg{i:04d}" / ("z" * 41)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("ok\n")
            self.init_governance_repo(nobase)
            with self.assertRaisesRegex(
                HookError, r"Audit touched paths \(2400\) exceed single-argument limit"
            ):
                audit_scope(nobase, ["ignored"], None)

    def test_real_scoped_race_test_propagates_failure(self):
        skip_without_race_detector(self)
        with tempfile.TemporaryDirectory(prefix="praetor-race-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/race\n\ngo 1.27\n")
            (root / "a.go").write_text("package a\n")
            test = root / "a_test.go"
            test.write_text('package a\nimport "testing"\nfunc TestA(t *testing.T) {}\n')
            source_checks(root, ["a_test.go"], "test")
            test.write_text('package a\nimport "testing"\nfunc TestA(t *testing.T) { t.Fatal("negative control") }\n')
            with self.assertRaisesRegex(HookError, "negative control"):
                source_checks(root, ["a_test.go"], "test")

    def test_real_scoped_lint_scans_reverse_dependencies(self):
        with tempfile.TemporaryDirectory(prefix="praetor-lint-scope-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/scopes\n\ngo 1.27\n")
            (root / ".golangci.yml").write_text(
                'version: "2"\nlinters:\n  default: none\n  enable: [errcheck]\n')
            (root / "tools/lint").mkdir(parents=True)
            shutil.copyfile(ROOT / "tools/lint/go.mod", root / "tools/lint/go.mod")
            shutil.copyfile(ROOT / "tools/lint/go.sum", root / "tools/lint/go.sum")
            (root / "core").mkdir()
            (root / "core/core.go").write_text("package core\nfunc Value() int { return 1 }\n")
            consumer = root / "consumer.go"
            consumer.write_text('package consumer\nimport "example.test/scopes/core"\n'
                                'func Value() int { return core.Value() }\n')
            # Use the actual from-source invocation: an installed binary may have been
            # built with an older Go version than the checked module requires.
            source_checks(root, ["core/core.go"], "lint")
            consumer.write_text('package consumer\nimport ("example.test/scopes/core"; "os")\n'
                                'func Value() int { os.Chdir("."); return core.Value() }\n')
            with self.assertRaisesRegex(HookError, "errcheck"):
                source_checks(root, ["core/core.go"], "lint")

    def test_checkpoint_test_only_packages_still_run_and_propagate_failure(self):
        skip_without_race_detector(self)
        with tempfile.TemporaryDirectory(prefix="praetor-checkpoint-test-only-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/onlytests\n\ngo 1.27\n")
            test = root / "only_test.go"
            test.write_text('package onlytests\nimport "testing"\n'
                            'func TestOnly(t *testing.T) {}\n')
            checkpoint_checks(root, ["only_test.go"])
            test.write_text('package onlytests\nimport "testing"\n'
                            'func TestOnly(t *testing.T) { t.Fatal("test-only failure") }\n')
            with self.assertRaisesRegex(HookError, "test-only failure"):
                checkpoint_checks(root, ["only_test.go"])

    def test_checkpoint_real_build_rejects_broken_reverse_dependency(self):
        skip_without_race_detector(self)
        with tempfile.TemporaryDirectory(prefix="praetor-checkpoint-build-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/checkpoint\n\ngo 1.27\n")
            (root / "core").mkdir()
            (root / "core/core.go").write_text("package core\nfunc Value() int { return 1 }\n")
            consumer = root / "consumer.go"
            consumer.write_text('package consumer\nimport "example.test/checkpoint/core"\n'
                                'func Value() int { return core.Value() }\n')
            checkpoint_checks(root, ["core/core.go"])
            consumer.write_text('package consumer\nimport "example.test/checkpoint/core"\n'
                                'func Value() int { return core.Missing() }\n')
            with self.assertRaisesRegex(HookError, "go build.*|undefined: core.Missing") as failure:
                checkpoint_checks(root, ["core/core.go"])
            self.assertIn("undefined: core.Missing", str(failure.exception))

    def test_checkpoint_real_race_detector_rejects_consumer_test_race(self):
        skip_without_race_detector(self)
        with tempfile.TemporaryDirectory(prefix="praetor-checkpoint-race-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/checkpoint\n\ngo 1.27\n")
            (root / "core").mkdir()
            (root / "core/core.go").write_text("package core\nfunc Value() int { return 1 }\n")
            (root / "consumer.go").write_text("package consumer\n")
            test = root / "consumer_test.go"
            test.write_text('package consumer\nimport ("testing"; "example.test/checkpoint/core")\n'
                            'func TestConsumer(t *testing.T) { if core.Value() != 1 { t.Fatal("value") } }\n')
            checkpoint_checks(root, ["core/core.go"])
            test.write_text('package consumer\nimport ("testing"; "example.test/checkpoint/core")\n'
                            'func TestConsumer(t *testing.T) {\n'
                            'var value int; done := make(chan bool)\n'
                            'go func() { value = core.Value(); done <- true }()\n'
                            'value = 2; <-done; _ = value\n}\n')
            with self.assertRaisesRegex(HookError, "DATA RACE"):
                checkpoint_checks(root, ["core/core.go"])

    def test_real_scoped_gosec_cannot_succeed_without_scanning(self):
        with tempfile.TemporaryDirectory(prefix="praetor-gosec-scope-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/scopes\n\ngo 1.27\n")
            (root / ".gosec.json").write_text("{}\n")
            (root / "core").mkdir()
            (root / "core/core.go").write_text("package core\nfunc Value() int { return 1 }\n")
            consumer = root / "consumer.go"
            consumer.write_text('package consumer\nimport "example.test/scopes/core"\n'
                                'func Value() int { return core.Value() }\n')
            source_checks(root, ["core/core.go"], "sec")
            consumer.write_text('package consumer\nimport ("example.test/scopes/core"; "crypto/md5")\n'
                                'func Sum() [md5.Size]byte { return md5.Sum([]byte{byte(core.Value())}) }\n')
            with self.assertRaisesRegex(HookError, "G401|G501"):
                source_checks(root, ["core/core.go"], "sec")

    def test_scoped_vuln_runs_the_go_vulnerability_gate(self):
        """The vuln job runs praetorctl security govuln, the gate's one implementation (HISS-19).

        Plain govulncheck over the affected packages failed only on a called symbol and judged
        no OpenVEX statement, a second vulnerability check that could drift from the gate.
        """
        root = Path(tempfile.mkdtemp(prefix="praetor-vuln-gate-test-"))
        self.addCleanup(shutil.rmtree, root)
        (root / "tools/lint").mkdir(parents=True)
        (root / "tools/lint/go.mod").write_text("module lint\n")
        gate = ["go", "run", "./cmd/standardsctl", "security", "govuln", "--path=.", "--",
                "govulncheck"]
        for gate_name, governance in (("vuln", []), ("all", [["go", "run", "./cmd/standardsctl",
                                                                "flavor", "audit", "."]])):
            with self.subTest(gate=gate_name), \
                    mock.patch("checks.go_packages", return_value=["example.test/core"]), \
                    mock.patch("checks.governance_commands", return_value=governance), \
                    mock.patch("checks.semgrep_commands", return_value=[]), \
                    mock.patch("checks.local_package_patterns", return_value=["./core"]), \
                    mock.patch("checks.run", return_value=(
                        b"github.com/golangci/golangci-lint/v2/cmd/golangci-lint\n")), \
                    mock.patch("checks.parallel") as jobs:
                self.assertFalse(source_checks(root, ["core/core.go"], gate_name))
                commands = jobs.call_args_list[-1].args[0]
                self.assertIn(gate, commands)
                self.assertFalse([command for command in commands if command[0] == "govulncheck"])

    def test_tool_module_dirs_finds_nested_go_modules(self):
        # Order: engine-prepush-trivy-tool-modules-20261027.
        with tempfile.TemporaryDirectory(prefix="praetor-tool-dirs-") as temp:
            root = Path(temp)
            (root / "tools/lefthook").mkdir(parents=True)
            (root / "tools/lefthook/go.mod").write_text("module example.test/lh\n")
            (root / "tools/lefthook/go.sum").write_text("")
            (root / "tools/lint").mkdir(parents=True)
            (root / "tools/lint/go.mod").write_text("module example.test/lint\n")
            (root / "tools/apicompat/testdata/alias/base").mkdir(parents=True)
            (root / "tools/apicompat/testdata/alias/base/go.mod").write_text("module alias\n")
            (root / "core").mkdir()
            (root / "core/go.mod").write_text("module core\n")

            dirs = checks.tool_module_dirs(
                root,
                [
                    "tools/lefthook/go.mod",
                    "tools/lefthook/go.sum",
                    "tools/lint/go.mod",
                    "tools/missing/go.mod",
                    "tools/apicompat/testdata/alias/base/go.mod",
                    "core/go.mod",
                    "README.md",
                ],
            )
            self.assertEqual(dirs, ["tools/lefthook", "tools/lint"])

    def test_trivy_tool_command_matches_ci_specification(self):
        # Order: engine-prepush-trivy-tool-modules-20261027.
        cmd = checks.trivy_tool_command("tools/lefthook")
        self.assertEqual(
            cmd,
            [
                "trivy",
                "fs",
                "--scanners",
                "vuln",
                "--severity",
                "HIGH,CRITICAL",
                "--exit-code",
                "1",
                "--skip-version-check",
                "tools/lefthook",
            ],
        )

    @unittest.skipIf(os.name == "nt", POSIX_STUB)
    def test_prepush_two_tool_modules_scan_one_target_each(self):
        # Order: engine-1629-landing-failed-20261027-0914. Real trivy fs takes one target; the stub
        # refuses more than one the same way, and a finding in either module refuses the push.
        with tempfile.TemporaryDirectory(prefix="praetor-trivy-two-") as temp:
            root = Path(temp)
            for name in ("lefthook", "lint"):
                (root / "tools" / name).mkdir(parents=True)
                (root / "tools" / name / "go.mod").write_text(f"module example.test/{name}\n")
            bin_dir = root / "bin"
            calls = root / "trivy_calls.txt"
            stand_in(
                bin_dir,
                "trivy",
                f'printf "%s\\n" "$*" >> "{calls}"\n'
                'last=""; n=0; for a in "$@"; do case "$a" in tools/*) n=$((n+1)); last="$a";; esac; done\n'
                'if [ "$n" -ne 1 ]; then echo "FATAL multiple targets cannot be specified" >&2; exit 1; fi\n'
                'if [ "$last" = tools/lint ]; then echo "CVE-2026-78669 HIGH in golang.org/x/net" >&2; exit 1; fi\n'
                'exit 0\n',
            )
            shadowed = os.pathsep.join([str(bin_dir), os.environ.get("PATH", "")])
            with mock.patch.dict(os.environ, {"PATH": shadowed}):
                with self.assertRaises(HookError) as cm:
                    source_checks(root, ["tools/lefthook/go.mod", "tools/lint/go.mod"])
            error_msg = str(cm.exception)
            self.assertIn("tools/lint", error_msg)
            self.assertIn("CVE-2026-78669", error_msg)
            self.assertNotIn("multiple targets", error_msg)
            self.assertEqual(len(calls.read_text().splitlines()), 2)

    @unittest.skipIf(os.name == "nt", POSIX_STUB)
    def test_prepush_tool_module_trivy_finding_fails(self):
        # Order: engine-prepush-trivy-tool-modules-20261027.
        with tempfile.TemporaryDirectory(prefix="praetor-trivy-fail-") as temp:
            root = Path(temp)
            (root / "tools/lefthook").mkdir(parents=True)
            (root / "tools/lefthook/go.mod").write_text("module example.test/lh\n")
            bin_dir = root / "bin"
            stand_in(
                bin_dir,
                "trivy",
                'echo "CVE-2026-78669 HIGH in golang.org/x/net" >&2\nexit 1\n',
            )
            shadowed = os.pathsep.join([str(bin_dir), os.environ.get("PATH", "")])
            with mock.patch.dict(os.environ, {"PATH": shadowed}):
                with self.assertRaises(HookError) as cm:
                    source_checks(root, ["tools/lefthook/go.mod"])
            error_msg = str(cm.exception)
            self.assertIn("tools/lefthook", error_msg)
            self.assertIn("CVE-2026-78669", error_msg)

    @unittest.skipIf(os.name == "nt", POSIX_STUB)
    def test_prepush_tool_module_trivy_clean_passes(self):
        # Order: engine-prepush-trivy-tool-modules-20261027.
        with tempfile.TemporaryDirectory(prefix="praetor-trivy-pass-") as temp:
            root = Path(temp)
            (root / "tools/lefthook").mkdir(parents=True)
            (root / "tools/lefthook/go.mod").write_text("module example.test/lh\n")
            bin_dir = root / "bin"
            args_file = root / "trivy_args.txt"
            stand_in(
                bin_dir,
                "trivy",
                f'printf "%s\\n" "$@" > "{args_file}"\nexit 0\n',
            )
            shadowed = os.pathsep.join([str(bin_dir), os.environ.get("PATH", "")])
            with mock.patch.dict(os.environ, {"PATH": shadowed}):
                source_checks(root, ["tools/lefthook/go.mod"])
            self.assertTrue(args_file.is_file(), "stub trivy was not invoked")
            argv = args_file.read_text().splitlines()
            self.assertIn("--severity", argv)
            self.assertIn("HIGH,CRITICAL", argv)
            self.assertIn("--exit-code", argv)
            self.assertIn("1", argv)
            self.assertIn("--scanners", argv)
            self.assertIn("vuln", argv)
            self.assertIn("tools/lefthook", argv)

    def test_prepush_tool_module_trivy_absent_skips_with_notice(self):
        # Order: engine-prepush-trivy-tool-modules-20261027.
        with tempfile.TemporaryDirectory(prefix="praetor-trivy-absent-") as temp:
            root = Path(temp)
            (root / "tools/lefthook").mkdir(parents=True)
            (root / "tools/lefthook/go.mod").write_text("module example.test/lh\n")
            orig_which = shutil.which
            with mock.patch("shutil.which", side_effect=lambda cmd, *a, **kw: None if cmd == "trivy" else orig_which(cmd, *a, **kw)), \
                    io.StringIO() as out, \
                    contextlib.redirect_stdout(out):
                source_checks(root, ["tools/lefthook/go.mod"])
                output = out.getvalue()
            expected = "Trivy not installed: tool-module vulnerability scan skipped for tools/lefthook; scan runs only in CI security.yml"
            self.assertIn(expected, output)

    def test_prepush_without_tool_module_skips_trivy(self):
        # Order: engine-prepush-trivy-tool-modules-20261027.
        with tempfile.TemporaryDirectory(prefix="praetor-trivy-unused-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/main\n\ngo 1.27\n")
            (root / "core").mkdir()
            (root / "core/core.go").write_text("package core\nfunc Value() int { return 1 }\n")
            bin_dir = root / "bin"
            invoked_file = root / "trivy_invoked"
            stand_in(
                bin_dir,
                "trivy",
                f'touch "{invoked_file}"\nexit 1\n',
            )
            shadowed = os.pathsep.join([str(bin_dir), os.environ.get("PATH", "")])
            with mock.patch.dict(os.environ, {"PATH": shadowed}), \
                    mock.patch("checks.go_packages", return_value=[]), \
                    mock.patch("checks.governance_commands", return_value=[]), \
                    mock.patch("checks.semgrep_commands", return_value=[]):
                source_checks(root, ["core/core.go"])
            self.assertFalse(invoked_file.exists(), "trivy must not be invoked when no tool module changed")

    def test_prepush_hook_sources_changed_identifies_hook_paths(self):
        self.assertTrue(hook_sources_changed([".config/lefthook/scripts/checkpoint.py"]))
        self.assertTrue(hook_sources_changed([".config/agent/hooks/block_evasion.py"]))
        self.assertTrue(hook_sources_changed([HOOK_LINT_SUITE]))
        self.assertFalse(hook_sources_changed([".config/lefthook/README.md"]))
        self.assertFalse(hook_sources_changed([".config/lefthook/praetor.yml"]))
        self.assertFalse(hook_sources_changed(["cmd/praetorctl/main.go"]))
        self.assertFalse(hook_sources_changed(["docs/guides/git-hooks.md"]))

    def test_prepush_require_hook_lint_tools_fails_closed_when_mismatched_or_absent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            # When suite is absent (e.g. adopted repository), require_hook_lint_tools returns None
            self.assertIsNone(require_hook_lint_tools(root))

        # Test tool missing / version mismatch fails closed with install command (HISS-19, HISS-21)
        mock_module = mock.Mock()
        mock_module.TOOLS = ("black", "flake8", "yamllint", "ruff")
        mock_module.GO_PINNED_TOOLS = ("gofumpt", "shfmt")
        mock_module.toolchain_pins.return_value = {"black": "26.10.1", "flake8": "7.4.1"}
        mock_module.resolve_tool.side_effect = lambda tool, pins, environ=None: (
            (None, f"{tool} 7.4.1 is pinned but /bin/{tool} reports 7.5.0; install it with: "
                   "python3 -m pip install --require-hashes -r .config/hook-lint/requirements.txt",
             False) if tool == "flake8" else (f"/bin/{tool}", None, False)
        )
        with mock.patch("checks.load_hook_lint", return_value=mock_module):
            with self.assertRaises(HookError) as cm:
                require_hook_lint_tools(Path.cwd())
            err = str(cm.exception)
            self.assertIn("flake8 7.4.1 is pinned", err)
            self.assertIn(
                "python3 -m pip install --require-hashes -r .config/hook-lint/requirements.txt",
                err,
            )

    def test_prepush_file_checks_schedules_hook_lint_on_hook_path(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "scripts").mkdir(parents=True)
            (root / HOOK_LINT_SUITE).write_text("# suite\n", encoding="utf-8")
            (root / ".config/lefthook/scripts").mkdir(parents=True)
            hook_script = root / ".config/lefthook/scripts/checkpoint.py"
            hook_script.write_text("# script\n", encoding="utf-8")
            # LF on every platform: text mode writes CRLF on Windows, and gofmt -l lists such a file.
            (root / "main.go").write_text("package main\n", encoding="utf-8", newline="\n")

            stub_bin = root / "cached" / "bin"
            stub_bin.mkdir(parents=True)

            # A push touching a hook path schedules the hook lint suite with toolchain env
            with mock.patch("checks.parallel") as scheduled, \
                    mock.patch("checks.require_floors"), \
                    mock.patch("checks.provision_hook_lint", return_value=stub_bin), \
                    mock.patch("checks.require_hook_lint_tools") as require_lint:
                file_checks(root, [".config/lefthook/scripts/checkpoint.py"])
            require_lint.assert_called_once_with(root, environ={HOOK_LINT_BIN_ENV: str(stub_bin)})
            scheduled.assert_called_once()
            commands = scheduled.call_args.args[0]
            self.assertIn([sys.executable, "-B", HOOK_LINT_SUITE], commands)
            suite_cmd = next(c for c in commands if c == [sys.executable, "-B", HOOK_LINT_SUITE])
            self.assertEqual(suite_cmd.env, {HOOK_LINT_BIN_ENV: str(stub_bin)})

            # A push touching no hook path does not run or schedule the stage
            with mock.patch("checks.parallel") as scheduled, \
                    mock.patch("checks.require_floors"), \
                    mock.patch("checks.provision_hook_lint") as prov_lint, \
                    mock.patch("checks.require_hook_lint_tools") as require_lint:
                file_checks(root, ["main.go"])
            prov_lint.assert_not_called()
            require_lint.assert_not_called()
            scheduled.assert_called_once()
            commands = scheduled.call_args.args[0]
            self.assertNotIn([sys.executable, "-B", HOOK_LINT_SUITE], commands)

    def hook_lint_repo(self, temp):
        root = Path(temp) / "repo"
        (root / ".config/hook-lint").mkdir(parents=True)
        (root / "tools/go").mkdir(parents=True)
        (root / ".config/hook-lint/requirements.txt").write_bytes(b"black==26.10.1\n")
        (root / "tools/go/go.mod").write_bytes(b"module tools\n")
        return root, Path(temp) / "cache"

    @staticmethod
    def fake_toolchain_runner(fail=None, calls=None):
        """A provisioning runner that builds a venv directory and fails the named step."""
        def runner(cmd, cwd=None, env=None, timeout=None):
            if calls is not None:
                calls.append(cmd)
            step = "venv" if "venv" in cmd else "pip" if "pip" in cmd else "go"
            if step == fail:
                raise HookError(f"{step} execution error")
            if step == "venv":
                venv_bin(Path(cmd[-1])).mkdir(parents=True)
            return b""
        return runner

    def test_prepush_hook_lint_provisioning_builds_once_and_reuses(self):
        with tempfile.TemporaryDirectory() as temp:
            root, cache_home = self.hook_lint_repo(temp)
            calls = []
            runner = self.fake_toolchain_runner(calls=calls)
            with mock.patch("shutil.which", return_value="/usr/bin/go"):
                first = provision_hook_lint(root, cache_home=cache_home, runner=runner)
                self.assertEqual(len(calls), 3)
                self.assertEqual(provision_hook_lint(root, cache_home=cache_home, runner=runner), first)
            self.assertEqual(len(calls), 3, "the second call runs no installer")
            self.assertTrue(first.is_dir())
            self.assertEqual(first.parent.parent, hook_lint_cache_root(cache_home))
            # The venv is used where it was built: no rename, so its scripts keep their path.
            self.assertIn(str(first.parent), " ".join(calls[0]))

    def test_prepush_hook_lint_rebuilds_when_the_build_is_gone_or_python_changed(self):
        with tempfile.TemporaryDirectory() as temp:
            root, cache_home = self.hook_lint_repo(temp)
            calls = []
            runner = self.fake_toolchain_runner(calls=calls)
            with mock.patch("shutil.which", return_value="/usr/bin/go"):
                first = provision_hook_lint(root, cache_home=cache_home, runner=runner)
                shutil.rmtree(first.parent)
                second = provision_hook_lint(root, cache_home=cache_home, runner=runner)
                self.assertEqual(len(calls), 6, "a pointer to a removed build builds again")
                self.assertTrue(second.is_dir())
                digest = hook_lint_digest(root)
                with mock.patch("checks.sys.version", "another interpreter"):
                    self.assertNotEqual(hook_lint_digest(root), digest)

    def test_prepush_hook_lint_provisioning_failure_leaves_nothing_and_names_step(self):
        cases = (("venv", "/usr/bin/go", "python3 -m venv"),
                 ("pip", "/usr/bin/go", "pip install --require-hashes"),
                 (None, None, "go install -modfile"),
                 ("go", "/usr/bin/go", "go install -modfile"))
        for fail, go_path, command in cases:
            with self.subTest(fail=fail, go=go_path), tempfile.TemporaryDirectory() as temp:
                root, cache_home = self.hook_lint_repo(temp)
                with mock.patch("shutil.which", return_value=go_path), self.assertRaises(HookError) as cm:
                    provision_hook_lint(root, cache_home=cache_home, runner=self.fake_toolchain_runner(fail))
                self.assertIn("hook lint toolchain provisioning failed", str(cm.exception))
                self.assertIn(command, str(cm.exception))
                self.assertEqual(list(hook_lint_cache_root(cache_home).iterdir()), [],
                                 "neither a build folder nor a pointer stays behind")

    @unittest.skipIf(os.name == "nt", POSIX_STUB)
    def test_prepush_hook_lint_planted_stub_toolchain_end_to_end(self):
        """Planted: the real suite passes on stub tools at the pins and fails on a rejecting black."""
        with tempfile.TemporaryDirectory() as temp:
            fake_bin = Path(temp) / "bin"
            fake_bin.mkdir()
            module = load_hook_lint(ROOT)
            pins = module.toolchain_pins()

            for tool in (*module.TOOLS, *module.GO_PINNED_TOOLS):
                version = pins[tool]
                stub = fake_bin / tool
                stub.write_text(f"""#!/bin/sh
if [ "$1" = "--version" ]; then
    echo "{tool} {version}"
    exit 0
fi
exit 0
""")
                stub.chmod(0o755)

            # Passing case: command carrying PRAETOR_HOOK_LINT_BIN=fake_bin passes parallel file check
            cmd_pass = Command([sys.executable, "-B", "scripts/test_emitted_hook_lint.py",
                                "EmittedSourcesTest.test_black_accepts_hook_python"],
                               env={HOOK_LINT_BIN_ENV: str(fake_bin)})
            parallel([cmd_pass], ROOT)

            # Planted rejecting black: stub black exits 1
            stub_black = fake_bin / "black"
            stub_black.write_text(f"""#!/bin/sh
if [ "$1" = "--version" ]; then
    echo "black {pins['black']}"
    exit 0
fi
echo "planted black formatting refusal" >&2
exit 1
""")
            stub_black.chmod(0o755)

            cmd_fail = Command([sys.executable, "-B", "scripts/test_emitted_hook_lint.py",
                                "EmittedSourcesTest.test_black_accepts_hook_python"],
                               env={HOOK_LINT_BIN_ENV: str(fake_bin)})
            with self.assertRaises(HookError) as cm:
                parallel([cmd_fail], ROOT)
            self.assertIn("exited 1", str(cm.exception))
            self.assertIn("planted black formatting refusal", str(cm.exception))

    def test_local_package_patterns_confine_actual_go_metadata(self):
        with tempfile.TemporaryDirectory(prefix="praetor-package-dirs-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/scopes\n\ngo 1.27\n")
            (root / "a.go").write_text("package scopes\n")
            (root / "nested").mkdir()
            (root / "nested/a.go").write_text("package nested\n")
            selected = ["example.test/scopes", "example.test/scopes/nested"]
            self.assertEqual(local_package_patterns(root, selected), [".", "./nested"])
            with self.assertRaisesRegex(HookError, "outside the checked snapshot"):
                local_package_patterns(root, ["fmt"])
            with self.assertRaises(HookError):
                local_package_patterns(root, ["example.test/scopes/missing"])

    def test_local_package_patterns_resolves_a_symlinked_root(self):
        """A symlinked snapshot root must not read as outside the checked snapshot.

        `local_package_patterns` already resolved both operands before comparing; this locks
        that behavior in through the shared `common.resolved_relative_to` helper introduced for
        `go_packages` below, so the two call sites cannot drift back to resolving one side and
        not the other (HISS-19). See `test_go_packages_resolves_a_symlinked_directory` for the
        call site that actually raised on a symlinked ancestor.
        """
        with tempfile.TemporaryDirectory(prefix="praetor-package-real-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/symlinked\n\ngo 1.27\n")
            (root / "a.go").write_text("package symlinked\n")
            alias = root.parent / (root.name + "-alias")
            alias.symlink_to(root)
            try:
                self.assertEqual(local_package_patterns(alias, ["example.test/symlinked"]), ["."])
            finally:
                alias.unlink()

    def test_go_packages_resolves_a_symlinked_directory(self):
        """go_packages must match a package's Dir even when `directory` is reached via a symlink.

        `go list`, run the way `run()` invokes it (subprocess.Popen with no $PWD override), loses
        its caller's spelling and reports each package's Dir through the syscall-resolved real
        path once cwd is a symlink -- exactly what common.snapshot()'s
        tempfile.TemporaryDirectory(prefix="praetor-hook-") sits under on macOS's own
        /var -> /private/var. `Path(pkg["Dir"]).relative_to(directory)` then raised for every
        touched package inside a pre-commit/pre-push snapshot (#135 second pass; #282 collapsed
        the Go-side equivalents onto internal/util.ResolveExistingPath).
        """
        with tempfile.TemporaryDirectory(prefix="praetor-package-real-") as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/hookscope\n\ngo 1.27\n")
            (root / "a.go").write_text("package hookscope\n")
            alias = root.parent / (root.name + "-alias")
            alias.symlink_to(root)
            try:
                self.assertEqual(go_packages(alias, ["a.go"]), ["example.test/hookscope"])
            finally:
                alias.unlink()

    def test_unresolved_relative_to_matches_root_by_identity_and_keeps_the_rest_as_spelled(self):
        """The root is found by identity above it; nothing below it is resolved.

        The alias stands in for macOS's /var -> /private/var and Windows's 8.3 short names: a
        spelling of the root's ancestors that differs from the resolved root while naming the
        same directory, reproducible on every host.
        """
        with tempfile.TemporaryDirectory(prefix="praetor-unresolved-real-") as temp:
            root = Path(temp).resolve()
            (root / "sub").mkdir()
            (root / "sub/link").symlink_to(root)
            alias = root.parent / (root.name + "-alias")
            alias.symlink_to(root)
            self.addCleanup(alias.unlink)
            relative = common.unresolved_relative_to
            self.assertEqual(relative(alias / "sub/file.go", root), Path("sub/file.go"))
            self.assertEqual(relative(root / "sub/file.go", alias), Path("sub/file.go"))
            # A symlink below the root stays visible instead of collapsing onto the root.
            self.assertEqual(relative(alias / "sub/link/file.go", root), Path("sub/link/file.go"))
            self.assertEqual(relative(alias, root), Path("."))
            for outside in (root.parent / "file.go", Path("sub/file.go"), alias / "sub/../file.go"):
                with self.subTest(path=str(outside)), self.assertRaises(ValueError):
                    relative(outside, root)
            with self.assertRaises(ValueError):
                relative(root / "file.go", root / "missing")

    def test_unresolved_relative_to_walks_past_a_component_it_cannot_inspect(self):
        """A component whose stat fails is not the root, and the walk goes on with the next.

        Positive: with an ancestor above the root refusing inspection, the root below it is
        still found. Boundary: a path not written yet is found the same way, its missing
        components never inspected before the root matches. Negative: when the one component
        that names the root is the one refusing, the path is not below it, and the refusal
        is the function's ValueError, never the OSError of the stat (#1219).
        """
        with tempfile.TemporaryDirectory(prefix="praetor-unresolved-denied-") as temp:
            root = Path(temp).resolve() / "repository"
            (root / "sub").mkdir(parents=True)
            alias = root.parent / "alias"
            alias.symlink_to(root)
            real_stat = os.stat

            def refusing(refused):
                def stat(path, *args, **kwargs):
                    if Path(path) == refused:
                        raise PermissionError(13, "planted refusal", os.fspath(path))
                    return real_stat(path, *args, **kwargs)
                return mock.patch.object(common.os, "stat", stat)

            relative = common.unresolved_relative_to
            with refusing(root.parent):
                self.assertEqual(relative(root / "sub/file.go", alias), Path("sub/file.go"))
                self.assertEqual(relative(root / "new/dir/file.go", alias), Path("new/dir/file.go"))
            with refusing(root), self.assertRaisesRegex(ValueError, "is not below"):
                relative(root / "sub/file.go", alias)

    def test_process_failure_and_timeout_are_not_swallowed(self):
        with self.assertRaises(HookError):
            run([sys.executable, "-c", "raise SystemExit(7)"])
        with self.assertRaises(HookError):
            run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.01)

    def test_timeout_kills_child_process_group(self):
        """The timeout stops the command and the child it started.

        The parent records when it started the child, before the timeout fires, so the test
        proves the group stop and not a race with interpreter start-up: with a 0.05 s timeout
        the stop signal could reach the group before the child existed, and the child then
        wrote its marker inside the stop grace (#668).
        """
        with tempfile.TemporaryDirectory(prefix="praetor-child-") as temp:
            spawned = Path(temp) / "child-spawned"
            marker = Path(temp) / "child-survived"
            child = f"import time; from pathlib import Path; time.sleep(5); Path({str(marker)!r}).touch()"
            parent = (
                "import subprocess, sys, time; from pathlib import Path; "
                f"subprocess.Popen([sys.executable, '-c', {child!r}]); "
                f"Path({str(spawned)!r}).write_text(repr(time.time())); time.sleep(30)"
            )
            with self.assertRaises(HookError):
                run([sys.executable, "-c", parent], timeout=3)
            self.assertTrue(spawned.exists(), "the parent did not start its child within the timeout")
            started = float(spawned.read_text())
            time.sleep(max(0.0, started + 5.5 - time.time()))
            self.assertFalse(marker.exists())

    def test_timeout_reaps_the_tree_where_no_process_group_exists(self):
        """Windows has no process group, and killing the child alone left its children running.

        The case above proves the POSIX path; this one proves the other branch is reached and
        asks the platform for the whole tree, without needing a Windows host to observe it.
        ``taskkill`` is replaced so the assertion is about what was requested; the direct kill
        underneath it still reaps the real child this test started.
        """
        requested = self.tree_kill_requests()
        self.assertEqual([args[:4] for args in requested], [[TASKKILL_PATH, "/F", "/T", "/PID"]])

    def tree_kill_requests(self, system_root=SYSTEM_ROOT, tree=None, path_prefix=None):
        """Time out a sleeping child under replaced_tree_kill; return the tree-kill argv asked."""
        started = time.monotonic()
        with (
            replaced_tree_kill(system_root, tree=tree, path_prefix=path_prefix) as requested,
            self.assertRaises(HookError) as raised,
        ):
            run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.05)
        self.assertIn("timed out", str(raised.exception))
        self.assertLess(time.monotonic() - started, 5, "the child outlived the tree kill")
        return requested

    def tree_kill_failure(self, system_root=SYSTEM_ROOT, tree=None, error=None):
        """Time out a sleeping child when tree kill fails; return (requested, error message)."""
        started = time.monotonic()
        with (
            replaced_tree_kill(system_root, tree=tree, error=error) as requested,
            self.assertRaises(HookError) as raised,
        ):
            run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.05)
        self.assertLess(time.monotonic() - started, 5, "the child outlived the failed tree kill")
        return requested, str(raised.exception)

    def test_tree_kill_ignores_planted_taskkill_on_path(self):
        """SystemRoot\\System32\\taskkill.exe runs even when PATH leads with a planted taskkill."""
        # The checkout and temporary directory can be on different Windows drives.
        with (
            tempfile.TemporaryDirectory(prefix="praetor-taskkill-") as temp,
            contextlib.chdir(temp),
        ):
            planted = Path(temp) / "planted"
            planted.mkdir()
            for name in ("taskkill", "taskkill.exe"):
                entry = planted / name
                entry.write_text("#!/bin/sh\nexit 0\n", newline="\n")
                entry.chmod(0o755)
            alt_root = str(Path(temp) / "AltWindows")
            alt_killer = str(Path(alt_root) / "System32" / "taskkill.exe")
            for prefix in (str(planted), os.path.relpath(planted)):
                with self.subTest(path_prefix=prefix):
                    requested = self.tree_kill_requests(system_root=alt_root, path_prefix=prefix)
                    self.assertEqual([args[:4] for args in requested],
                                     [[alt_killer, "/F", "/T", "/PID"]])

    def test_tree_kill_refuses_unset_or_non_absolute_system_root(self):
        """Unset, relative, traversing or non-printable SystemRoot fails loud and reaps child."""
        invalid = (
            None,
            "",
            os.path.join("tools", "Windows"),
            os.path.join(SYSTEM_ROOT, os.pardir, "Windows"),
            SYSTEM_ROOT + "\x1b",
        )
        for bad in invalid:
            with self.subTest(system_root=bad):
                requested, message = self.tree_kill_failure(system_root=bad)
                self.assertEqual(requested, [])
                self.assertIn("SystemRoot", message)
                self.assertIn("taskkill", message)

    def test_tree_kill_missing_system_taskkill_raises_named_error(self):
        """Missing SystemRoot\\System32\\taskkill.exe fails loud naming the path tried."""
        with tempfile.TemporaryDirectory(prefix="praetor-noroot-") as temp:
            expected = str(Path(temp) / "System32" / "taskkill.exe")
            env = {**os.environ, "SystemRoot": temp}
            for runner in (
                lambda: run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.05),
                lambda: common.run_bounded(
                    [sys.executable, "-c", "import time; time.sleep(10)"],
                    timeout=0.05,
                    grace=0.3,
                ),
            ):
                started = time.monotonic()
                with (
                    patched("common", "os", _WithoutProcessGroup()),
                    mock.patch.dict(os.environ, env, clear=True),
                    self.assertRaises(HookError) as raised,
                ):
                    runner()
                self.assertLess(time.monotonic() - started, 5, "the child outlived the direct kill")
                self.assertIn("missing system taskkill", str(raised.exception))
                self.assertIn(expected, str(raised.exception))

    def test_tree_kill_that_fails_or_hangs_reaps_child_and_names_failure(self):
        """Boundary: a tree kill that cannot start or hangs still reaps the child and fails loud."""
        failed, message = self.tree_kill_failure(error=OSError("planted"))
        self.assertEqual(len(failed), 1)
        self.assertIn(TASKKILL_PATH, message)
        hung = mock.Mock(wait=mock.Mock(side_effect=subprocess.TimeoutExpired("taskkill", 5)))
        requested, hung_msg = self.tree_kill_failure(tree=hung)
        self.assertEqual(len(requested), 1)
        hung.kill.assert_called_once_with()
        self.assertIn(TASKKILL_PATH, hung_msg)

    def test_tree_kill_hang_bounds_post_kill_reap_without_exit_wait(self):
        """Hung taskkill uses bounded post-kill wait, never unbounded Popen.__exit__ wait."""
        for survives in (False, True):
            with self.subTest(survives_kill=survives):
                hung = _TreePopenDouble(survives_kill=survives)
                started = time.monotonic()
                with replaced_tree_kill(SYSTEM_ROOT, hung), self.assertRaises(HookError) as raised:
                    common.run_bounded(
                        [sys.executable, "-c", "import time; time.sleep(10)"],
                        timeout=0.05,
                        grace=0.3,
                    )
                self.assertLess(time.monotonic() - started, 0.05 + 2 * 0.3 + 1.0)
                self.assertEqual(hung.killed, 1)
                self.assertEqual(len(hung.wait_timeouts), 2)
                self.assertTrue(all(t is not None and 0 < t <= 0.3 for t in hung.wait_timeouts))
                self.assertIn(TASKKILL_PATH, str(raised.exception))
                self.assertIn("TimeoutExpired", str(raised.exception))
        if os.name != "nt":
            with tempfile.TemporaryDirectory(prefix="praetor-hung-killer-") as temp:
                killer = Path(temp) / "System32" / "taskkill.exe"
                killer.parent.mkdir(parents=True)
                killer.write_text(
                    f"#!{sys.executable}\nimport time\ntime.sleep(30)\n",
                    newline="\n",
                )
                killer.chmod(0o755)
                env = {**os.environ, "SystemRoot": temp}
                started = time.monotonic()
                with (
                    patched("common", "os", _WithoutProcessGroup()),
                    mock.patch.dict(os.environ, env, clear=True),
                    self.assertRaises(HookError) as raised,
                ):
                    common.run_bounded(
                        [sys.executable, "-c", "import time; time.sleep(10)"],
                        timeout=0.05,
                        grace=0.3,
                    )
                self.assertLess(time.monotonic() - started, 0.05 + 2 * 0.3 + 1.5)
                self.assertIn("TimeoutExpired", str(raised.exception))

    def test_tree_kill_refuses_invalid_or_own_pids(self):
        """_kill_process_tree rejects non-int, bool, <= 1, own PID and own group before taskkill."""
        bad_pids = [None, "123", "123 /IM explorer.exe", 12.5, True, False, -5, -1, 0, 1, os.getpid()]
        if hasattr(os, "getpgrp"):
            bad_pids.append(os.getpgrp())
        for bad in bad_pids:
            with self.subTest(pid=bad):
                proc = mock.Mock(pid=bad)
                with replaced_tree_kill(SYSTEM_ROOT) as requested, self.assertRaises(HookError) as raised:
                    common_process._kill_process_tree(proc, timeout=0.1)
                self.assertEqual(requested, [])
                proc.kill.assert_not_called()
                self.assertIn("PID", str(raised.exception))
        valid_pid = max(2, os.getpid() + 1000)
        if hasattr(os, "getpgrp") and valid_pid == os.getpgrp():
            valid_pid += 1
        valid_proc = mock.Mock(pid=valid_pid)
        with replaced_tree_kill(SYSTEM_ROOT) as requested:
            common_process._kill_process_tree(valid_proc, timeout=0.1)
        self.assertEqual(requested, [[TASKKILL_PATH, "/F", "/T", "/PID", str(valid_pid)]])
        valid_proc.kill.assert_called_once_with()
        # Windows os has no getpgrp; own-PID guard still rejects os.getpid() without AttributeError.
        win_os = mock.Mock(spec=["environ", "getpid", "name", "pardir", "path", "sep"])
        win_os.getpid.return_value = os.getpid()
        win_os.environ, win_os.pardir, win_os.sep = os.environ, os.pardir, os.sep
        own_proc = mock.Mock(pid=os.getpid())
        with patched("common", "os", win_os), self.assertRaisesRegex(HookError, "PID"):
            common_process._kill_process_tree(own_proc, timeout=0.1)
        own_proc.kill.assert_not_called()

    def test_start_refuses_string_or_bytes_argv(self):
        """_start refuses str, bytes and bytearray instead of splitting them into characters."""
        for bad in ("git", "", b"git", b"", bytearray(b"git")):
            for caller in (common_process._start, run, common.run_bounded):
                with self.subTest(bad=bad, caller=caller.__name__), mock.patch.object(
                    common_process.subprocess, "Popen"
                ) as popen, self.assertRaisesRegex(HookError, "argv"):
                    caller(bad)
                popen.assert_not_called()

    def test_start_refuses_empty_argv_and_shell(self):
        """_start refuses empty argument sequences with HookError and keeps refusing shell=True."""
        for empty in ([], (), iter(())):
            with self.subTest(empty=type(empty).__name__), mock.patch.object(
                common_process.subprocess, "Popen"
            ) as popen, self.assertRaisesRegex(HookError, "empty"):
                common_process._start(empty)
            popen.assert_not_called()
        for caller in (run, common.run_bounded):
            with self.subTest(caller=caller.__name__), self.assertRaisesRegex(HookError, "empty"):
                caller([])
        with self.assertRaises(TypeError):
            common_process._start([sys.executable, "-c", "pass"], shell=True)
        with common_process._start((sys.executable, "-c", "pass")) as proc:
            self.assertEqual(proc.wait(timeout=5), 0)

    @unittest.skipUnless(hasattr(os, "killpg"), "Windows has no process group; _kill_bounded "
                         "asks taskkill for the tree there, as the case above proves")
    def test_stop_lets_the_cli_stop_the_commands_in_their_own_groups(self):
        """SIGKILL on the CLI's group ended the CLI and missed its commands.

        The praetor CLI runs each git or go command in a process group of its own, so the old
        SIGKILL left the command running with its lock held. The catchable signal first lets the
        CLI forward it: the command removes its lock, and nothing of it is left running.
        """
        with tempfile.TemporaryDirectory(prefix="praetor-stop-") as temp:
            root = Path(temp)
            process = start_cli(self, root, FORWARDING_CLI, LOCK_HOLDING_COMMAND)
            try:
                common_process._kill_bounded(process)
                process.wait(timeout=5)
                self.assertTrue((root / "cleaned").exists(), "the command never got the signal")
                self.assertFalse((root / "lock").exists())
            finally:
                self.assertFalse(reap_command_group(root), "the command outlived its CLI")
            self.assertEqual(process.returncode, 128 + signal.SIGTERM)

    @unittest.skipUnless(hasattr(os, "killpg"), "Windows has no process group to signal")
    def test_stop_kills_a_group_that_outlasts_the_grace(self):
        with tempfile.TemporaryDirectory(prefix="praetor-stop-") as temp, \
                patched("common", "STOP_GRACE", 0.3):
            process = start_cli(self, Path(temp), STUBBORN_CLI)
            started = time.monotonic()
            common_process._kill_bounded(process)
            self.assertEqual(process.wait(timeout=5), -signal.SIGKILL)
            self.assertGreaterEqual(time.monotonic() - started, 0.3)

    @unittest.skipUnless(hasattr(os, "killpg"), "Windows has no process group to signal")
    def test_stop_boundaries(self):
        """Process group stop enforces graceful termination, interrupt handling, and SIGKILL."""
        with tempfile.TemporaryDirectory(prefix="praetor-stop-") as temp:
            # A second Ctrl-C during the grace kills the group at once and is not swallowed.
            process = start_cli(self, Path(temp), STUBBORN_CLI)
            with (
                mock.patch.object(common.time, "sleep", side_effect=KeyboardInterrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                stop_process_group(process, signal.SIGINT)
            self.assertEqual(process.wait(timeout=5), -signal.SIGKILL)
            # A group already gone is not an error.
            stop_process_group(process)
        # Ctrl-C reaches the child as SIGINT, a timeout as SIGTERM.
        with patched("common", "_kill_bounded", wraps=common_process._kill_bounded) as stop:
            with self.assertRaises(HookError):
                run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.05)
            self.assertEqual(stop.call_args.args[1], signal.SIGTERM)
            real = subprocess.Popen.communicate
            calls = []
            def interrupted(process, *args, **kwargs):
                calls.append(process)
                if len(calls) == 1:
                    raise KeyboardInterrupt
                return real(process, *args, **kwargs)
            with (
                mock.patch.object(subprocess.Popen, "communicate", interrupted),
                self.assertRaises(KeyboardInterrupt),
            ):
                run([sys.executable, "-c", "import time; time.sleep(10)"])
            self.assertEqual(stop.call_args.args[1], signal.SIGINT)

    def test_hook_budget_hands_out_what_is_left_and_refuses_once_spent(self):
        with mock.patch.object(common.time, "monotonic", side_effect=[100.0, 101.0, 109.5, 110.0]):
            budget = common.HookBudget(10)
            self.assertEqual(budget.timeout(2), 2)
            self.assertEqual(budget.timeout(2), 0.5)
            with self.assertRaisesRegex(HookError, "budget spent"):
                budget.timeout(2)

    def test_bounded_stop_takes_at_most_twice_its_grace(self):
        """A native hook reserves 2 * grace for stopping the step that overran its timeout.

        The default grace is STOP_GRACE (10 s) for the group plus 5 s to reap, which alone
        outlasts a 15 s client timeout.
        """
        with tempfile.TemporaryDirectory(prefix="praetor-grace-") as temp:
            started = time.monotonic()
            with self.assertRaisesRegex(HookError, "timed out"):
                common.run_bounded([sys.executable, "-c", STUBBORN_CLI, temp],
                                   timeout=0.5, grace=0.3)
            self.assertLess(time.monotonic() - started, 0.5 + 2 * 0.3 + 1.5)
        tree = mock.Mock(wait=mock.Mock(return_value=0))
        with replaced_tree_kill(SYSTEM_ROOT, tree), self.assertRaises(HookError):
            common.run_bounded([sys.executable, "-c", "import time; time.sleep(10)"],
                               timeout=0.05, grace=0.3)
        tree.wait.assert_called_once_with(timeout=0.3)

    def test_refuse_after_answers_for_a_blocked_hook_unless_cancelled_or_answered(self):
        scripts = Path(common.__file__).parent
        cases = (("2 if True else None", "time.sleep(30)", 2),
                 ("None", "time.sleep(0.6)", 0),
                 ("2", "timer.cancel(); time.sleep(0.6)", 0))
        for refuse, rest, expected in cases:
            with self.subTest(refuse=refuse, rest=rest):
                script = ("import sys, time\n"
                          f"sys.path.insert(0, {str(scripts)!r})\n"
                          "import common\n"
                          f"timer = common.refuse_after(0.3, lambda: {refuse})\n"
                          f"{rest}\n")
                started = time.monotonic()
                result = subprocess.run([sys.executable, "-B", "-c", script],
                                        capture_output=True, timeout=20, check=False)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertLess(time.monotonic() - started, 10)

    def test_sandbox_failure_removes_only_owned_container(self):
        """Sandbox container failures clean up only the owned container instance."""
        calls = []
        def docker(argv, **kwargs):
            calls.append(argv)
            if argv[:2] == ["docker", "run"]:
                raise HookError("simulated container timeout")
            return b"owned-container\n" if argv[:2] == ["docker", "ps"] else b""
        with (
            tempfile.TemporaryDirectory(prefix="praetor-docker-") as temp,
            mock.patch("sandbox.git", return_value=b"a" * 40 + b"\n"),
            mock.patch("sandbox.snapshot", return_value=contextlib.nullcontext(Path(temp))),
            mock.patch("sandbox.run", side_effect=docker),
            self.assertRaisesRegex(HookError, "simulated container timeout"),
        ):
            sandbox.main([])
        start = next(cmd for cmd in calls if cmd[:2] == ["docker", "run"])
        name = start[start.index("--name") + 1]
        self.assertTrue(name.startswith("praetor-gate-"))
        self.assertEqual(calls[-1], ["docker", "container", "rm", "--force", name])
        expected = sandbox.user_arguments()
        after_rm = start[start.index("--rm") + 1:]
        self.assertEqual(after_rm[:len(expected)], expected)

    def test_sandbox_user_mapping_follows_the_host(self):
        posix = mock.Mock(getuid=mock.Mock(return_value=1000), getgid=mock.Mock(return_value=100))
        self.assertEqual(sandbox.user_arguments(posix), ["--user", "1000:100"])
        root = mock.Mock(getuid=mock.Mock(return_value=0), getgid=mock.Mock(return_value=0))
        self.assertEqual(sandbox.user_arguments(root), ["--user", "0:0"])
        self.assertEqual(sandbox.user_arguments(object()), [])


class InstallRefresh(unittest.TestCase):
    """post-merge refreshes a lagging engine install through the engine's own decision (BUG-1004)."""

    def refresh(self, answer, head=b"8d2d46183\n"):
        out = io.StringIO()
        with mock.patch("hooks.run", side_effect=[b"", answer]) as process, \
                mock.patch("hooks.git", return_value=head), \
                contextlib.redirect_stdout(out):
            hooks.refresh_install()
        return process, out.getvalue()

    def test_rebuilt_install_prints_one_line(self):
        process, out = self.refresh(b'{"refreshed":true,"reason":"install was 2 commits behind the checkout"}')
        self.assertEqual(out, "engine install: refreshed; install was 2 commits behind the checkout.\n")
        engine = process.call_args_list[1]
        self.assertEqual(engine.args[0][1:], ["workstation", "install", "--source", os.getcwd(), "--if-stale"])
        self.assertEqual(engine.kwargs["timeout"], hooks.WORKSTATION_REFRESH_TIMEOUT)

    def test_rebuilt_install_names_a_backup_problem(self):
        _, out = self.refresh(b'{"refreshed":true,"reason":"behind","install":{"backup_problem":"no right to read\\nno right to write"}}')
        self.assertEqual(out, "engine install: refreshed; behind.\n"
                              "engine install: older backups stay: no right to read; no right to write\n")

    def test_rebuilt_install_names_a_cleanup_problem(self):
        _, out = self.refresh(b'{"refreshed":true,"reason":"behind","install":{"cleanup_problem":"clone stays\\nlock stays"}}')
        self.assertEqual(out, "engine install: refreshed; behind.\n"
                              "engine install: clean-up failed: clone stays; lock stays\n")
        _, out = self.refresh(b'{"refreshed":true,"reason":"behind",'
                              b'"install":{"backup_problem":"one stays","cleanup_problem":"lock stays"}}')
        self.assertEqual(out, "engine install: refreshed; behind.\n"
                              "engine install: older backups stay: one stays\n"
                              "engine install: clean-up failed: lock stays\n")

    def test_invalid_engine_answer_is_an_error(self):
        for answer in (b"[]", b'{"refreshed":"yes"}', b"{}"):
            with self.subTest(answer=answer), self.assertRaisesRegex(HookError, "invalid result"):
                self.refresh(answer)
        with self.assertRaises(ValueError):
            self.refresh(b"not json")

    def test_skip_prints_nothing(self):
        for answer in (
            b'{"refreshed":false,"reason":"no install manifest at /x; nothing installed to refresh"}',
            b'{"refreshed":false,"reason":"installed commit is not behind the checkout HEAD","commits_behind":0}',
        ):
            with self.subTest(answer=answer):
                _, out = self.refresh(answer)
                self.assertEqual(out, "")

    def test_refused_while_behind_prints_warning(self):
        _, out = self.refresh(
            b'{"refreshed":false,"reason":"checkout has modified tracked files","commits_behind":7}',
            head=b"8d2d46183\n",
        )
        self.assertEqual(
            out,
            "engine install: NOT refreshed, 7 commits behind 8d2d46183: checkout has modified tracked files; "
            "next: clean checkout, run make dev-install\n",
        )

    def test_post_merge_refreshes_context_then_install(self):
        order = []
        with mock.patch("hooks.changed", return_value=["go.mod"]), \
                mock.patch("hooks.refresh", side_effect=lambda names: order.append(("context", names))), \
                mock.patch("hooks.refresh_install", side_effect=lambda: order.append(("install",))):
            hooks.post_stage("post-merge", [])
        self.assertEqual(order, [("context", ["go.mod"]), ("install",)])
        with mock.patch("hooks.changed", return_value=[]), mock.patch("hooks.refresh"), \
                mock.patch("hooks.refresh_install") as install:
            hooks.post_stage("post-checkout", ["a" * 40, "b" * 40, "1"])
            install.assert_not_called()


# What each floored linter prints for --version, verbatim from a release build.
VERSION_REPORTS = {
    "actionlint": b"v1.7.12\ninstalled by building from source\n"
                  b"built with go1.26.4 compiler for linux/amd64\n",
    "shellcheck": b"ShellCheck - shell script analysis tool\nversion: 0.11.0\n"
                  b"license: GNU General Public License, version 3\n",
    "yamllint": b"yamllint 1.38.0\n",
}
# One staged path per declared linter, in the order lint_commands schedules them.
LINTED_PATHS = {"shellcheck": "run.sh", "actionlint": ".github/workflows/ci.yml",
                "hadolint": "Dockerfile", "yamllint": "config.yaml"}
# The linter declared without a floor: no file in the repository names a version of it.
UNFLOORED = "hadolint"


def installed(tool):
    """A PATH lookup that finds every program."""
    return "/usr/bin/" + tool


class ToolFloors(unittest.TestCase):
    """The hook linters are held to the floors declared in tool-floors.txt (#343)."""

    def reports(self, **overrides):
        """A stand-in for toolchain.run that answers --version from VERSION_REPORTS."""
        answers = {**VERSION_REPORTS, **overrides}

        def process(argv, **settings):
            self.assertEqual(argv[1:], ["--version"])
            self.assertEqual(settings["timeout"], toolchain.VERSION_TIMEOUT)
            answer = answers[argv[0]]
            if isinstance(answer, Exception):
                raise answer
            return answer
        return mock.patch("toolchain.run", side_effect=process)

    def staged(self, root, tools):
        for tool in tools:
            path = root / LINTED_PATHS[tool]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("a: b\n", encoding="utf-8")
        return [LINTED_PATHS[tool] for tool in tools]

    def test_declared_linters_are_exactly_the_ones_the_hook_runs(self):
        floors = toolchain.tool_floors()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            commands = lint_commands(root, self.staged(root, LINTED_PATHS))
        scheduled = [command[0] for command in commands]
        self.assertEqual(scheduled, list(LINTED_PATHS))
        self.assertEqual(sorted(floors), sorted(scheduled))
        floored = {tool: floor for tool, floor in floors.items() if floor is not None}
        # A version reader exists for each floored linter and for no other tool.
        self.assertEqual(sorted(toolchain.VERSION_OUTPUT), sorted(floored))
        self.assertEqual([tool for tool in floors if tool not in floored], [UNFLOORED])
        for tool, floor in floored.items():
            self.assertRegex(floor, r"^\d+\.\d+\.\d+$", tool)

    def test_golangci_lint_uses_lint_module_pin_first(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "tools/lint").mkdir(parents=True)
            (root / "tools/lint/go.mod").write_text("module lint\n")
            (root / "tools/go").mkdir(parents=True)
            (root / "tools/go/go.mod").write_text("module tools\n")
            with mock.patch("checks.run", return_value=b"github.com/golangci/golangci-lint/v2/cmd/golangci-lint\n") as run:
                command = golangci_lint_command(root, ["./..."])
        self.assertEqual(command, ["go", "tool", "-modfile=tools/lint/go.mod",
                                   "golangci-lint", "run", "--allow-serial-runners", "./..."])
        self.assertEqual(run.call_args.args[0], ["go", "list", "-modfile=tools/lint/go.mod", "tool"])

    def test_golangci_lint_uses_go_module_pin_when_lint_module_lacks_tool(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "tools/lint").mkdir(parents=True)
            (root / "tools/lint/go.mod").write_text("module lint\n")
            (root / "tools/go").mkdir(parents=True)
            (root / "tools/go/go.mod").write_text("module tools\n")
            answers = [b"unrelated/tool\n", b"github.com/golangci/golangci-lint/v2/cmd/golangci-lint\n"]
            with mock.patch("checks.run", side_effect=answers):
                command = golangci_lint_command(root, ["./pkg"])
        self.assertEqual(command, ["go", "tool", "-modfile=tools/go/go.mod",
                                   "golangci-lint", "run", "--allow-serial-runners", "./pkg"])

    def test_golangci_lint_without_pin_fails_with_remedy(self):
        """Running golangci-lint without a pinned tool module fails with remedy instructions."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with (
                mock.patch("checks.run") as run,
                self.assertRaisesRegex(HookError, r"golangci-lint.*tools/lint/go.mod"),
            ):
                golangci_lint_command(root, ["./..."])
            run.assert_not_called()

    def test_floor_lines_parse_with_comments_and_blanks(self):
        text = "# header\n\nshellcheck>=0.11.0  # trailing\n  yamllint>=1.38\r\nhadolint\n"
        self.assertEqual(toolchain.parse_floors(text),
                         {"shellcheck": "0.11.0", "yamllint": "1.38", "hadolint": None})
        self.assertEqual(toolchain.parse_floors(""), {})
        boundary = "\n" * (toolchain.MAX_FLOOR_LINES - 1) + "shellcheck>=0.11.0"
        self.assertEqual(toolchain.parse_floors(boundary), {"shellcheck": "0.11.0"})

    def test_malformed_floor_lines_are_refused_with_their_line(self):
        cases = {"shellcheck==0.11.0\n": ":1:", "\nshell check\n": ":2:",
                 "shellcheck>=0.11.0\nshellcheck>=0.12.0\n": ":2:",
                 "hadolint\nhadolint>=2.14.0\n": ":2:",
                 "shellcheck >= 0.11.0\n": ":1:", "shellcheck>=v0.11.0\n": ":1:",
                 "shellcheck>=0.11.0rc1\n": ":1:", "shellcheck>=\n": ":1:",
                 "shellcheck>=0.11.0 ; marker\n": ":1:", "shellcheck>=0.11.0 \\\n": ":1:"}
        for text, where in cases.items():
            with self.subTest(text=text), self.assertRaises(HookError) as refused:
                toolchain.parse_floors(text)
            self.assertIn(toolchain.FLOORS_NAME + where, str(refused.exception))
        with self.assertRaisesRegex(HookError, "more than"):
            toolchain.parse_floors("\n" * (toolchain.MAX_FLOOR_LINES + 1))

    def test_one_reader_serves_every_requirement_line(self):
        # The floors file and the hash-locked lint lock are read through the same function.
        lines = {"yamllint>=1.38.0  # pin": ("yamllint", ">=", "1.38.0"),
                 "black==26.5.1 \\": ("black", "==", "26.5.1"),
                 "tomli==2.4.1 ; python_full_version < '3.11' \\": ("tomli", "==", "2.4.1"),
                 "hadolint": ("hadolint", None, None)}
        for line, parsed in lines.items():
            with self.subTest(line=line):
                self.assertEqual(toolchain.requirement(line), parsed)
        for line in ("", "# comment", "    --hash=sha256:0e48b87e", "-r other.txt", "a b",
                     "tool>=", "tool<2.0"):
            with self.subTest(line=line):
                self.assertIsNone(toolchain.requirement(line))

    def test_unreadable_floors_fail_the_hook(self):
        with tempfile.TemporaryDirectory() as directory, \
                mock.patch("toolchain.FLOORS", Path(directory) / "absent.txt"), \
                self.assertRaisesRegex(HookError, "cannot read the tool floors"):
            toolchain.require_floors(["shellcheck"])

    def test_versions_compare_as_numbers(self):
        self.assertFalse(toolchain.below("0.11.0", "0.11.0"))
        self.assertFalse(toolchain.below("1.7", "1.7.0"))
        self.assertFalse(toolchain.below("0.11.0", "0.9.0"))
        self.assertTrue(toolchain.below("0.9.0", "0.11.0"))
        self.assertTrue(toolchain.below("1.7.11", "1.7.12"))
        self.assertTrue(toolchain.below("1.7", "1.7.1"))
        self.assertFalse(toolchain.below("2.0", "1.38.0"))

    def test_each_floored_linter_states_the_version_the_policy_reads(self):
        with self.reports():
            for tool in toolchain.VERSION_OUTPUT:
                with self.subTest(tool=tool):
                    self.assertEqual(toolchain.installed_version(tool),
                                     toolchain.tool_floors()[tool])
        for tool in ("gofmt", UNFLOORED):
            with self.subTest(tool=tool), self.assertRaisesRegex(HookError, "no --version reader"):
                toolchain.installed_version(tool)

    def test_a_build_that_states_no_version_is_refused(self):
        # An untagged actionlint build prints "(devel)" and names the Go release it was
        # built with; reading that as its own version would pass any floor.
        devel = b"(devel)\ninstalled by building from source\nbuilt with go1.26.4 compiler\n"
        with self.reports(actionlint=devel, yamllint=b"yamllint UNKNOWN\n"):
            for tool in ("actionlint", "yamllint"):
                with self.subTest(tool=tool), \
                        self.assertRaisesRegex(HookError, "states no version"):
                    toolchain.installed_version(tool)

    def test_a_linter_below_its_floor_fails_with_the_required_version(self):
        old = {"actionlint": b"v1.7.11\n", "shellcheck": b"version: 0.9.0\n"}
        with self.reports(**old), self.assertRaises(HookError) as refused:
            toolchain.require_floors(list(LINTED_PATHS), which=installed)
        message = str(refused.exception)
        self.assertIn("actionlint >= 1.7.12 is required (.config/lefthook/tool-floors.txt): "
                      "the actionlint on PATH is 1.7.11", message)
        self.assertIn("shellcheck >= 0.11.0 is required", message)
        self.assertIn("the shellcheck on PATH is 0.9.0", message)
        self.assertNotIn("hadolint", message)
        self.assertNotIn("yamllint", message)

    def test_a_linter_at_or_above_its_floor_passes(self):
        newer = {"actionlint": b"v1.8.0\n", "yamllint": b"yamllint 2.0\n"}
        with self.reports(**newer) as process:
            toolchain.require_floors(list(LINTED_PATHS), which=installed)
        # One probe per floored linter; the linter without a floor is not asked its version.
        self.assertEqual(process.call_count, len(VERSION_REPORTS))
        with self.reports() as process:
            toolchain.require_floors([])
        process.assert_not_called()

    def test_a_missing_linter_fails_with_the_required_version(self):
        missing = HookError("yamllint: [Errno 2] No such file or directory: 'yamllint'")
        with self.reports(yamllint=missing), self.assertRaises(HookError) as refused:
            toolchain.require_floors(["yamllint"])
        self.assertIn("yamllint >= 1.38.0 is required", str(refused.exception))
        self.assertIn("No such file or directory", str(refused.exception))
        with self.assertRaisesRegex(HookError, "gofmt: not declared in"):
            toolchain.require_floors(["gofmt"])

    def test_a_linter_without_a_floor_only_has_to_be_installed(self):
        floors = toolchain.tool_floors()
        self.assertIsNone(floors[UNFLOORED])
        with self.reports() as process:
            self.assertIsNone(toolchain.checked_version(UNFLOORED, floors, which=installed))
            toolchain.require_floors([UNFLOORED], which=installed)
            with self.assertRaisesRegex(
                    HookError, r"hadolint is required \(\.config/lefthook/tool-floors\.txt, "
                               r"any version\): it is not on PATH"):
                toolchain.require_floors([UNFLOORED], which=lambda _tool: None)
        # Present is accepted: no version is read, so none can refuse a contributor.
        process.assert_not_called()

    def test_file_checks_settles_the_floor_before_any_linter_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            names = self.staged(root, ["shellcheck", "yamllint"])
            with self.reports(shellcheck=b"version: 0.10.0\n") as process, \
                    mock.patch("checks.parallel") as scheduled, \
                    self.assertRaisesRegex(HookError, "shellcheck >= 0.11.0 is required"):
                file_checks(root, names)
            scheduled.assert_not_called()
            self.assertEqual([call.args[0][0] for call in process.call_args_list],
                             ["shellcheck", "yamllint"])
            with self.reports(), mock.patch("checks.parallel") as scheduled:
                file_checks(root, names)
            self.assertEqual([command[0] for command in scheduled.call_args.args[0]],
                             ["shellcheck", "yamllint"])
            # Boundary: no file of a linter's type staged, no probe of that linter.
            (root / "notes.txt").write_text("plain\n", encoding="utf-8")
            with self.reports() as process, mock.patch("checks.parallel"):
                file_checks(root, ["notes.txt"])
            process.assert_not_called()

    def test_installed_linters_state_a_readable_version(self):
        """Replay the readers against the real tools on this host; an absent one is named."""
        absent = []
        for tool in toolchain.VERSION_OUTPUT:
            if shutil.which(tool) is None:
                absent.append(tool)
                continue
            with self.subTest(tool=tool):
                self.assertRegex(toolchain.installed_version(tool), r"^\d+(\.\d+)+$")
        if len(absent) == len(toolchain.VERSION_OUTPUT):
            self.skipTest("none of " + ", ".join(absent) + " is on PATH; the readers are "
                          "replayed against recorded --version output instead")


class HookToolRestores(unittest.TestCase):
    """Missing and outdated linters name a usable restore source, including non-Go tools."""

    def test_restore_missing_module_before_the_pinned_install(self):
        """Absent Go module files need restoration before their pinned install commands."""
        for tool, module, install in (
            ("lefthook", "tools/lefthook/go.mod", "install github.com/evilmartians/lefthook/v2"),
            ("gosec", "tools/go/go.mod", "install -modfile=tools/go/go.mod github.com/securego/gosec/v2/cmd/gosec"),
            ("govulncheck", "tools/go/go.mod", "install -modfile=tools/go/go.mod golang.org/x/vuln/cmd/govulncheck"),
        ):
            with self.subTest(tool=tool), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                message = common.missing_tool_line(tool, root)
                self.assertIn(f"restore {module} from version control (git restore -- {module}) and run:", message)
                self.assertIn(install, message)
                self.assertLess(message.index("git restore --"), message.index(install))
                self.assertIn(f"or install {tool} at the floor in .config/lefthook/tool-floors.txt", message)
                self.assertNotIn("praetorctl adopt", message)
                self.assertNotIn(f"read {root}", message)

    def test_present_modules_keep_the_pinned_install_hints(self):
        """Existing modules retain the direct restore command without an adoption step."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for module in ("tools/lefthook", "tools/go"):
                path = root / module / "go.mod"
                path.parent.mkdir(parents=True)
                path.write_text("module fixture\n", encoding="utf-8")
            quoted_root = common_tools._shell_quote_path(root)
            quoted_module = common_tools._shell_quote_path(root / "tools/lefthook")
            for tool, command in (
                ("lefthook", f"go -C {quoted_module} install github.com/evilmartians/lefthook/v2"),
                ("gosec", f"go -C {quoted_root} install -modfile=tools/go/go.mod github.com/securego/gosec/v2/cmd/gosec"),
                ("govulncheck", f"go -C {quoted_root} install -modfile=tools/go/go.mod golang.org/x/vuln/cmd/govulncheck"),
            ):
                with self.subTest(tool=tool):
                    message = common.missing_tool_line(tool, root)
                    restore = message.split("Restore: ")[1].split("; read-back:")[0]
                    self.assertEqual(restore, command)

    def test_restore_paths_use_the_platform_shell_quotes(self):
        """Windows prints double quotes; POSIX preserves spaces and apostrophes."""
        import shlex

        with tempfile.TemporaryDirectory(prefix="restore path's ") as directory:
            root = Path(directory)
            for module in ("tools/lefthook", "tools/go"):
                path = root / module / "go.mod"
                path.parent.mkdir(parents=True)
                path.write_text("module fixture\n", encoding="utf-8")
            for platform in ("nt", "posix"):
                for tool in ("lefthook", "gosec", "govulncheck", "yamllint"):
                    with (
                        self.subTest(platform=platform, tool=tool),
                        patched("common", "os", wraps=os) as platform_os,
                    ):
                        platform_os.name = platform
                        message = common.missing_tool_line(tool, root)
                    restore = message.split("Restore: ")[1].split("; read-back:")[0]
                    path = (
                        sys.executable
                        if tool == "yamllint"
                        else str(root / "tools/lefthook" if tool == "lefthook" else root)
                    )
                    if platform == "nt":
                        self.assertIn('"' + path + '"', restore)
                        self.assertNotIn("'\"'\"'", restore)
                    else:
                        self.assertIn(path, shlex.split(restore))

    def _run_tool_command(self, script, args, env, stdin=None):
        """Execute script with given arguments, environment, and optional stdin input."""
        return subprocess.run(
            [sys.executable, "-B", str(script), *args],
            input=stdin, env=env, capture_output=True, text=True, timeout=15, check=False)

    def test_empty_path_names_every_floor_restore_and_the_lefthook_guard(self):
        """Empty PATH reports missing floor tools with restore remedies and guards execution."""
        floors = toolchain.tool_floors()
        with tempfile.TemporaryDirectory() as directory:
            env = {**os.environ, "PATH": directory}
            result = self._run_tool_command(
                POLICY_SCRIPTS / "toolchain.py", ["--require", ",".join(floors)], env)
            guard = self._run_tool_command(
                ROOT / ".config/agent/hooks/command_guard.py", [], env, stdin="{}")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        restores = {
            "actionlint": f"go install github.com/rhysd/actionlint/cmd/actionlint@v{floors['actionlint']}",
            "yamllint": "-m pip install --require-hashes -r .config/hook-lint/requirements.txt",
            "shellcheck": f"shellcheck v{floors['shellcheck']}",
            "hadolint": "https://github.com/hadolint/hadolint/releases",
        }
        self.assertEqual(set(restores), set(floors))
        for tool, restore in restores.items():
            with self.subTest(tool=tool):
                line = next(line for line in result.stdout.splitlines()
                            if line.startswith(f"{tool}: UNUSABLE:"))
                self.assertIn(
                    f"{tool} is required" if floors[tool] is None
                    else f"{tool} >= {floors[tool]} is required", line)
                self.assertIn("Restore: ", line)
                self.assertIn(restore, line)
                if tool == "shellcheck":
                    self.assertIn("https://github.com/koalaman/shellcheck/releases", line)
        self.assertEqual(guard.returncode, 2, guard.stdout + guard.stderr)
        self.assertIn("lefthook not found on PATH", guard.stderr)
        self.assertIn("Restore: go -C", guard.stderr)
        self.assertIn("install github.com/evilmartians/lefthook/v2", guard.stderr)

    @unittest.skipIf(os.name == "nt", "POSIX executable stub; Windows has no shebang execution")
    def test_actionlint_below_and_at_the_floor_on_a_planted_path(self):
        """Sub-floor actionlint is rejected with a restore command; floor version passes."""
        floor = toolchain.tool_floors()["actionlint"]
        parts = floor.split(".")
        older = ".".join([*parts[:-1], str(int(parts[-1]) - 1)])
        with tempfile.TemporaryDirectory() as directory:
            stub = Path(directory) / "actionlint"
            for version, status in ((older, 1), (floor, 0)):
                with self.subTest(version=version):
                    stub.write_text(f"#!/bin/sh\nprintf 'v{version}\\n'\n", encoding="utf-8")
                    stub.chmod(0o755)
                    result = subprocess.run(
                        [sys.executable, "-B", str(POLICY_SCRIPTS / "toolchain.py"),
                         "--require", "actionlint"],
                        env={**os.environ, "PATH": directory},
                        capture_output=True, text=True, timeout=15, check=False)
                    self.assertEqual(result.returncode, status, result.stdout + result.stderr)
                    line = next(line for line in result.stdout.splitlines()
                                if line.startswith("actionlint:"))
                    if status:
                        self.assertIn(f"the actionlint on PATH is {older}", line)
                        self.assertIn(
                            "Restore: go install github.com/rhysd/actionlint/"
                            f"cmd/actionlint@v{floor}", line)
                    else:
                        self.assertNotIn("Restore:", line)

    def test_restore_versions_follow_the_floor_file(self):
        """Restore commands incorporate exact versions declared in the tool floors file."""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tool-floors.txt"
            path.write_text("actionlint>=9.8.7\nshellcheck>=6.5.4\n", encoding="utf-8")
            with (
                mock.patch("toolchain.FLOORS", path),
                mock.patch.dict(os.environ, {"PATH": directory}),
                self.assertRaises(HookError) as refused,
            ):
                toolchain.require_floors(["actionlint", "shellcheck"])
            message = str(refused.exception)
            self.assertIn("Restore: go install github.com/rhysd/actionlint/cmd/actionlint@v9.8.7", message)
            self.assertIn("shellcheck v6.5.4", message)
            self.assertNotIn("@v1.7.12", message)
            self.assertNotIn("shellcheck v0.11.0", message)

    def test_unknown_tool_has_a_named_generic_restore(self):
        """Unknown tool missing on PATH produces a generic restore remedy naming floors file."""
        message = common.missing_tool_line("new-linter")
        self.assertIn("new-linter not found on PATH", message)
        restore = message.split("Restore: ")[1].split("; read-back:")[0]
        self.assertIn("new-linter", restore)
        self.assertIn(toolchain.FLOORS_NAME, restore)
        self.assertNotIn("tools/go/go.mod", restore)

    def test_restore_uses_the_running_python_and_handles_a_new_declared_tool(self):
        """Python restore uses running executable and new declared tools report restore advice."""
        import shlex

        message = common.missing_tool_line("yamllint")
        restore = message.split("Restore: ")[1].split("; read-back:")[0]
        self.assertEqual(shlex.split(restore), [
            sys.executable, "-m", "pip", "install", "--require-hashes",
            "-r", ".config/hook-lint/requirements.txt"])
        with self.assertRaises(HookError) as refused:
            toolchain.checked_version("new-linter", {"new-linter": None}, which=lambda _: None)
        self.assertIn("new-linter is required", str(refused.exception))
        self.assertIn("Restore: read .config/lefthook/tool-floors.txt", str(refused.exception))


class HookInterpreter(unittest.TestCase):
    """Every hook starts through one launcher, which proves its interpreter first (#339)."""

    def launch(self, *args, path=None, data=b"", **variables):
        env = dict(os.environ, **variables)
        if path is not None:
            env["PATH"] = path
        # The path is relative and the directory is the repository root, as for every hook.
        return subprocess.run([shutil.which("sh") or "sh", LAUNCHER, *args], cwd=ROOT, env=env,
                              input=data, capture_output=True, timeout=60, check=False)

    def test_the_proven_interpreter_runs_the_hook_and_returns_its_status(self):
        result = self.launch("-c", "print(40+2)")
        self.assertEqual((result.returncode, result.stdout.strip()), (0, b"42"), result.stderr)
        # Boundary: the statuses a shell gives for a program it cannot start are a verdict
        # when a hook returns them. The interpreter was proven before the hook ran.
        for status in (1, 7, 49, 126, 127):
            with self.subTest(status=status):
                failed = self.launch("-c", f"raise SystemExit({status})")
                self.assertEqual(failed.returncode, status, failed.stderr)
                self.assertNotIn(b"missing dependency", failed.stderr)

    def test_the_probe_leaves_standard_input_to_the_hook(self):
        # The command guard and the post-rewrite hook read their input from stdin.
        result = self.launch("-c", "import sys; print(sys.stdin.read().upper())", data=b"payload")
        self.assertEqual(result.stdout.strip(), b"PAYLOAD", result.stderr)

    def test_no_variable_selects_the_interpreter(self):
        for variable in ("PRAETOR_PYTHON", "PYTHON"):
            with self.subTest(variable=variable):
                result = self.launch("-c", "raise SystemExit(7)", **{variable: "true"})
                self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        # The launcher expands its arguments and its own lower-case variables, nothing else.
        launcher = (ROOT / LAUNCHER).read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"\$\{?[A-Z_][A-Z0-9_]*", launcher), [])
        self.assertIsNotNone(re.search(r"\$\{?[A-Z_][A-Z0-9_]*", '"${PRAETOR_PYTHON:-python3}"'))

    def test_git_repository_selection_is_dropped_by_default(self):
        variables = {
            "GIT_DIR": "/fake/git/dir",
            "GIT_WORK_TREE": "/fake/work/tree",
            "GIT_INDEX_FILE": "fake/index/file",
            "GIT_COMMON_DIR": "/fake/common/dir",
            "GIT_OBJECT_DIRECTORY": "/fake/objects",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": "/fake/alt/objects",
        }
        probe = (
            "import os, json; "
            "print(json.dumps([os.environ.get(k) for k in "
            "('GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR', "
            "'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES')]))"
        )
        result = self.launch("-c", probe, **variables)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [None, None, None, None, None, None])

    def test_keep_index_preserves_git_index_file_only(self):
        variables = {
            "GIT_DIR": "/fake/git/dir",
            "GIT_WORK_TREE": "/fake/work/tree",
            "GIT_INDEX_FILE": "fake/index/file",
            "GIT_COMMON_DIR": "/fake/common/dir",
            "GIT_OBJECT_DIRECTORY": "/fake/objects",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES": "/fake/alt/objects",
        }
        probe = (
            "import os, json; "
            "print(json.dumps([os.environ.get(k) for k in "
            "('GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR', "
            "'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES')]))"
        )
        result = self.launch("--keep-index", "-c", probe, **variables)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [None, None, "fake/index/file", None, None, None])

    def refused(self, result):
        self.assertEqual(result.returncode, 127, result.stdout + result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"praetor hooks: missing dependency: no Python 3.10 or newer interpreter.",
                      result.stderr)
        self.assertIn(b"Tried: python3, python, py -3; none answered the version probe.",
                      result.stderr)

    @unittest.skipIf(os.name == "nt", POSIX_STUB)
    def test_a_stand_in_that_exits_zero_is_no_interpreter(self):
        with tempfile.TemporaryDirectory(prefix="praetor-interpreter-") as temp:
            directory = Path(temp) / "bin"
            for candidate in toolchain.PYTHON_CANDIDATES:
                stand_in(directory, candidate[0], "exit 0\n")
            self.refused(self.launch("-c", "raise SystemExit(0)", path=str(directory)))
            with self.assertRaisesRegex(
                    HookError, r"missing dependency: a Python 3\.10 or newer interpreter\. Tried: "
                               r"python3 \(does not answer the version probe as Python\); "
                               r"python \(does not answer .*\); py -3 \(does not answer"):
                toolchain.python_program(which=only(directory))

    def test_no_candidate_on_path_is_a_missing_dependency(self):
        # Boundary, on every platform: nothing under any candidate name. The launcher needs
        # nothing but its shell to say so.
        with tempfile.TemporaryDirectory(prefix="praetor-interpreter-") as empty:
            self.refused(self.launch("-B", "hook.py", path=empty))
            with self.assertRaisesRegex(HookError, r"python3 \(not on PATH\); python \(not on "
                                                   r"PATH\); py -3 \(not on PATH\)"):
                toolchain.python_program(which=only(empty))

    @unittest.skipIf(os.name == "nt", POSIX_STUB)
    def test_the_store_alias_is_skipped_for_the_next_candidate(self):
        # What Windows puts on PATH as python3.exe and python.exe: found by every lookup,
        # and started with arguments it prints its own message and exits nonzero.
        alias = ('echo "Python was not found; run without arguments to install from the '
                 'Microsoft Store" >&2\nexit 49\n')
        with tempfile.TemporaryDirectory(prefix="praetor-interpreter-") as temp:
            directory = Path(temp) / "bin"
            for name in ("python3", "python"):
                stand_in(directory, name, alias)
            self.refused(self.launch("-B", "hook.py", path=str(directory)))
            with self.assertRaisesRegex(HookError, r"python3 \(.* exited 49 Python was not found"):
                toolchain.python_program(which=only(directory))
            launcher = interpreter_stand_in(directory, "py", "3.13\\n")
            result = self.launch("-B", "hook.py", path=str(directory))
            self.assertEqual(result.stdout.decode().strip(), f"stub:{launcher}:3:-3 -B hook.py",
                             result.stderr)
            self.assertEqual(toolchain.python_program(which=only(directory)),
                             ([str(launcher), "-3"], "3.13"))

    @unittest.skipIf(os.name == "nt", POSIX_STUB)
    def test_candidates_are_tried_in_order_and_held_to_the_floor(self):
        # What python3 and python answer the probe with, and the candidate that then runs
        # the hook. The launcher and toolchain.python_program must agree on every row.
        cases = (("3.14\\n", "3.13\\n", "python3"),
                 ("3.9\\n", "3.10\\n", "python"),
                 ("2.7\\n", "3.12\\r\\n", "python"),
                 ("3.x\\n", "3.\\n", None),
                 ("Python 3.13.1\\n", "4.0\\n", None),
                 ("3.10.1\\n", "\\n", None))
        for first, second, expected in cases:
            with self.subTest(python3=first, python=second), \
                    tempfile.TemporaryDirectory(prefix="praetor-interpreter-") as temp:
                directory = Path(temp)
                interpreter_stand_in(directory, "python3", first)
                interpreter_stand_in(directory, "python", second)
                result = self.launch("-B", "hook.py", path=temp)
                if expected is None:
                    self.refused(result)
                    with self.assertRaisesRegex(HookError, "missing dependency"):
                        toolchain.python_program(which=only(directory))
                    continue
                chosen = str(directory / expected)
                self.assertEqual(result.stdout.decode().strip(), f"stub:{chosen}:2:-B hook.py",
                                 result.stderr)
                self.assertEqual(toolchain.python_program(which=only(directory))[0], [chosen])

    @unittest.skipIf(os.name == "nt", POSIX_STUB)
    def test_a_path_and_arguments_with_spaces_stay_whole(self):
        with tempfile.TemporaryDirectory(prefix="praetor-interpreter-") as temp:
            program = interpreter_stand_in(Path(temp) / "program files", "python3", "3.13\\n")
            result = self.launch("a b", "c", path=str(program.parent))
            self.assertEqual(result.stdout.decode().strip(), f"stub:{program}:2:a b c",
                             result.stderr)

    def test_the_policy_names_no_interpreter_but_the_launcher(self):
        policy = (ROOT / ".config/lefthook/praetor.yml").read_text(encoding="utf-8")
        script = (ROOT / ".config/lefthook/pre-push/pushed-checks.sh").read_text(encoding="utf-8")
        for name, text in (("praetor.yml", policy), ("pushed-checks.sh", script)):
            lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
            body = "\n".join(lines)
            with self.subTest(file=name):
                self.assertIsNone(re.search(r"\bpython(?!\.sh\b)", body), body)
                # One launcher call for each hook script a job or the push script starts.
                self.assertEqual(body.count(LAUNCHER), len(re.findall(r"\.py\b", body)))
                self.assertGreater(body.count(LAUNCHER), 0)
        self.assertEqual(toolchain.LAUNCHER, LAUNCHER)

    def test_the_launcher_and_the_policy_declare_one_candidate_list(self):
        """Launcher script and toolchain policy agree on ordered Python candidates."""
        launcher = (ROOT / LAUNCHER).read_text(encoding="utf-8")
        # The guards sit in the column shfmt -i 2 -ci aligns them to, one space or more away.
        lines = re.findall(r'^if proven (.+); then exec (.+) "\$@"; fi +#$', launcher, re.MULTILINE)
        self.assertEqual([tuple(proved.split()) for proved, _ in lines],
                         list(toolchain.PYTHON_CANDIDATES))
        # A candidate is started exactly as it was proven, and nothing else is started.
        self.assertEqual([proved for proved, _ in lines], [started for _, started in lines])
        self.assertEqual(len(re.findall(r"\bexec\b", launcher)), len(lines))
        quoted_probe = re.escape("'" + toolchain.PYTHON_PROBE + "'")
        self.assertRegex(launcher, rf"\nprobe={quoted_probe} +#\n")
        major, minor = toolchain.PYTHON_FLOOR.split(".")
        self.assertEqual(major, "3")
        self.assertRegex(launcher, rf"\nfloor={minor} +#\n")

    def test_a_crlf_checkout_of_the_launcher_runs_the_hook(self):
        # Adoption writes the launcher into repositories whose checkout may convert it
        # (core.autocrlf), and a shell takes a carriage return as part of a line's last word.
        launcher = (ROOT / LAUNCHER).read_text(encoding="utf-8")
        code = [line for line in launcher.splitlines()[1:] if not line.startswith("#")]
        self.assertGreater(len(code), 20)
        self.assertEqual([line for line in code if not line.endswith(" #")], [])
        self.assertNotIn("\r", launcher)
        with tempfile.TemporaryDirectory(prefix="praetor-launcher-") as temp:
            converted = Path(temp) / "python.sh"
            converted.write_bytes(launcher.replace("\n", "\r\n").encode())
            shell = shutil.which("sh") or "sh"
            for status in (0, 7):
                with self.subTest(status=status):
                    result = subprocess.run(
                        [shell, str(converted), "-c", f"print(40+2); raise SystemExit({status})"],
                        input=b"", capture_output=True, timeout=60, check=False)
                    self.assertEqual((result.returncode, result.stdout.strip()), (status, b"42"),
                                     result.stderr)
            if os.name == "nt":
                # A Windows shell may be configured to drop carriage returns itself, so
                # what the layout prevents is shown on the platforms where no shell does.
                return
            # Negative: the same conversion of a launcher without the comment signs stops
            # at its first line.
            bare = Path(temp) / "bare.sh"
            bare.write_bytes(b"#!/bin/sh\r\nset -eu\r\nexit 0\r\n")
            broken = subprocess.run([shell, str(bare)], input=b"", capture_output=True,
                                    timeout=60, check=False)
            self.assertNotEqual(broken.returncode, 0, broken.stdout + broken.stderr)

    def test_self_tests_run_under_the_interpreter_running_the_hook(self):
        """Start each suite with the Python that runs the hook, behind the check of the Lefthook file."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual({command[0] for command in self_test_commands(root)}, {"lefthook", sys.executable})
            self.assertEqual(self_test_commands(root),
                             [["lefthook", "validate"],
                              *(command for suite in checks.SELF_TESTS
                                for command in checks.suite_commands(suite))])
            (root / "scripts").mkdir()
            (root / "scripts/test_praetor_hook.py").write_text("", encoding="utf-8")
            self.assertEqual(self_test_commands(root)[-1],
                             [sys.executable, "-B", "scripts/test_praetor_hook.py"])
            self.assertEqual({command[2] for command in self_test_commands(root)[1:]},
                             {*checks.SELF_TESTS, "scripts/test_praetor_hook.py"})

    def test_spelling_self_test_is_gated_on_adopter_codespell_configuration(self):
        """Self-test commands must gate test_spelling.py on adopter's .codespellrc."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            commands = self_test_commands(root)
            self.assertNotIn([sys.executable, "-B", ".config/lefthook/scripts/test_spelling.py"],
                             commands)
            (root / ".codespellrc").write_text("[codespell]\n", encoding="utf-8")
            script = root / ".config/lefthook/scripts/test_spelling.py"
            script.parent.mkdir(parents=True, exist_ok=True)
            script.write_text("", encoding="utf-8")
            self.assertIn([sys.executable, "-B", ".config/lefthook/scripts/test_spelling.py"],
                          self_test_commands(root))

    def test_the_probe_answer_decides_not_the_name_or_the_status(self):
        for output, version in ((b"3.14\n", "3.14"), (b"3.10\r\n", "3.10"), (b"3.100\n", "3.100")):
            with self.subTest(output=output), \
                    mock.patch("toolchain.run", return_value=output) as process:
                self.assertEqual(toolchain.python_proof(["py", "-3"]), version)
                self.assertEqual(process.call_args.args[0],
                                 ["py", "-3", "-c", toolchain.PYTHON_PROBE])
                self.assertEqual(process.call_args.kwargs["timeout"], toolchain.VERSION_TIMEOUT)
        # A zero status with any other answer proves nothing: no output, the answer of -V,
        # a release below the floor, Python 2, and a major version that is not 3.
        refused = {b"": "does not answer the version probe as Python",
                   b"Python 3.13.1\n": "does not answer the version probe as Python",
                   b"3.10.1\n": "does not answer the version probe as Python",
                   b"3.9\n": "is Python 3.9; Python 3.10 or newer is required",
                   b"2.7\n": "is Python 2.7; Python 3.10 or newer is required",
                   b"4.0\n": "is Python 4.0; Python 3.10 or newer is required"}
        for output, reason in refused.items():
            with self.subTest(output=output), mock.patch("toolchain.run", return_value=output), \
                    self.assertRaisesRegex(HookError, re.escape(reason)):
                toolchain.python_proof(["python3"])

    def test_the_interpreter_on_this_host_proves_itself(self):
        """Host Python interpreter resolves successfully and validates version requirements."""
        argv, version = toolchain.python_program()
        self.assertTrue(Path(argv[0]).is_file(), argv)
        self.assertRegex(version, r"^3\.\d+$")
        self.assertEqual(toolchain.python_proof([sys.executable]), f"{sys.version_info[0]}.{sys.version_info[1]}")
        with self.assertRaisesRegex(HookError, "praetor-no-such-interpreter"):
            toolchain.python_proof(["praetor-no-such-interpreter"])

    def check(self, required, states):
        """Run toolchain.check with describe answering from states; return (failed, lines)."""
        def describe(tool, _floors):
            if isinstance(states.get(tool), Exception):
                raise states[tool]
            return states.get(tool, "present")
        out = io.StringIO()
        with mock.patch("toolchain.describe", side_effect=describe), \
                contextlib.redirect_stdout(out):
            failed = toolchain.check(required)
        return failed, out.getvalue().splitlines()

    def test_check_fails_only_the_required_tools_and_reports_every_declared_one(self):
        declared = [*toolchain.RESOLVED, *toolchain.BY_NAME, *toolchain.tool_floors()]
        failed, lines = self.check(["python", "yamllint"], {})
        self.assertEqual(failed, [])
        self.assertEqual(lines, [f"{tool}: present" for tool in declared])
        gone = {"hadolint": HookError("hadolint is required"),
                "yamllint": HookError("yamllint >= 1.38.0 is required")}
        failed, lines = self.check(["python", "yamllint"], gone)
        self.assertEqual(failed, ["yamllint"])
        self.assertIn("hadolint: not asserted: hadolint is required", lines)
        self.assertIn("yamllint: UNUSABLE: yamllint >= 1.38.0 is required", lines)
        # Boundary: nothing required, so nothing fails, and every tool is still reported.
        failed, lines = self.check([], gone)
        self.assertEqual((failed, len(lines)), ([], len(declared)))
        with self.assertRaisesRegex(HookError, "not declared hook tools: docker"):
            self.check(["docker"], {})

    def test_a_program_started_by_name_is_reported_where_path_resolves_it(self):
        self.assertEqual(toolchain.describe("gofmt", {}), shutil.which("gofmt"))
        self.assertEqual(toolchain.on_path("sh", which=installed), "/usr/bin/sh")
        with self.assertRaisesRegex(HookError, "^sh is not on PATH$"):
            toolchain.on_path("sh", which=lambda _program: None)

    def test_codespell_is_described_with_floor_and_refuses_outdated_versions(self):
        """Tool describe reports codespell floor and rejects versions below CODESPELL_FLOOR."""
        with (
            mock.patch("toolchain.on_path", return_value="/usr/bin/codespell"),
            mock.patch("toolchain.stated_version", return_value="2.4.3"),
        ):
            self.assertEqual(toolchain.describe("codespell", {}), "2.4.3 (floor 2.4.3)")
        with (
            mock.patch("toolchain.on_path", return_value="/usr/bin/codespell"),
            mock.patch("toolchain.stated_version", return_value="2.4.1"),
            self.assertRaisesRegex(HookError, "codespell >= 2.4.3 is required"),
        ):
            toolchain.describe("codespell", {})

    def test_check_exits_nonzero_for_a_required_tool_that_is_unusable(self):
        """toolchain check exits nonzero when a required tool is present but unusable."""
        runner = [sys.executable, "-B", str(ROOT / ".config/lefthook/scripts/toolchain.py")]
        with tempfile.TemporaryDirectory(prefix="praetor-toolchain-") as empty:
            env = dict(os.environ, PATH=empty)
            refused = run_fixture([*runner, "--require", "python,sh"], env=env, cwd=empty,
                                  capture_output=True, check=False)
            self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
            self.assertIn(b"python: UNUSABLE: missing dependency: a Python 3.10 or newer "
                          b"interpreter. Tried: python3 (not on PATH); python (not on PATH); "
                          b"py -3 (not on PATH)", refused.stdout)
            self.assertIn(b"sh: UNUSABLE: sh is not on PATH", refused.stdout)
            self.assertIn(b"required hook tools unusable: python, sh", refused.stderr)
            reported = run_fixture(runner, env=env, cwd=empty, capture_output=True,
                                   check=False)
            self.assertEqual(reported.returncode, 0, reported.stdout + reported.stderr)
            self.assertIn(b"python: not asserted: missing dependency", reported.stdout)
            self.assertIn(b"make: not asserted: missing dependency: GNU Make", reported.stdout)


class HookMake(unittest.TestCase):
    """The hooks take GNU Make from fixed candidates, each proven by what it states (#341)."""

    GNU = b"GNU Make 4.4.1\nBuilt for x86_64-pc-linux-gnu\n"

    def resolve(self, answers):
        """Resolve make on a PATH holding the candidates of answers, by their --version output."""
        def process(argv, **settings):
            self.assertEqual(argv[1:], ["--version"])
            self.assertEqual(settings["timeout"], toolchain.VERSION_TIMEOUT)
            answer = answers[argv[0].rsplit("/", 1)[1]]
            if isinstance(answer, Exception):
                raise answer
            return answer

        def which(program):
            return "/opt/bin/" + program if program in answers else None
        with mock.patch("toolchain.run", side_effect=process):
            return toolchain.make_program(which=which)

    def test_the_first_candidate_that_states_gnu_make_is_the_make_the_hooks_run(self):
        self.assertEqual([candidate[0] for candidate in toolchain.MAKE_CANDIDATES],
                         ["make", "gmake", "mingw32-make"])
        self.assertEqual(self.resolve({"make": self.GNU}), "/opt/bin/make")
        old = b"GNU Make 3.81\nCopyright (C) 2006  Free Software Foundation, Inc.\n"
        self.assertEqual(self.resolve({"make": old, "gmake": self.GNU}), "/opt/bin/make")
        # Where make is another make, GNU Make is installed as gmake.
        other = HookError("/opt/bin/make --version exited 2\nusage: make [-BeikNnqrSstWwX]")
        self.assertEqual(self.resolve({"make": other, "gmake": self.GNU}), "/opt/bin/gmake")
        self.assertEqual(self.resolve({"mingw32-make": self.GNU}), "/opt/bin/mingw32-make")

    def test_a_program_that_is_no_gnu_make_is_a_missing_dependency(self):
        gone = HookError("/opt/bin/make --version exited 49\nnot found")
        cases = (({}, "make (not on PATH); gmake (not on PATH); mingw32-make (not on PATH)"),
                 ({"make": b""}, "make (does not state a GNU Make version); gmake (not on PATH)"),
                 ({"make": b"bmake 20240108\n", "gmake": b"usage: gmake\n"},
                  "make (does not state a GNU Make version); gmake (does not state"),
                 ({"make": gone}, "make (/opt/bin/make --version exited 49 not found); gmake"))
        for answers, tried in cases:
            with self.subTest(answers=answers), self.assertRaises(HookError) as refused:
                self.resolve(answers)
            message = str(refused.exception)
            self.assertIn("missing dependency: GNU Make", message)
            self.assertIn("hook-cli", message)
            self.assertIn("Tried: " + tried, message)

    @unittest.skipIf(os.name == "nt", POSIX_STUB)
    def test_a_stand_in_on_path_that_exits_zero_is_not_make(self):
        with tempfile.TemporaryDirectory(prefix="praetor-make-") as temp:
            directory = Path(temp)
            stand_in(directory, "make", "exit 0\n")
            with self.assertRaisesRegex(HookError, r"Tried: make \(does not state a GNU Make "
                                                   r"version\); gmake \(not on PATH\)"):
                toolchain.make_program(which=only(directory))
            real = stand_in(directory, "gmake", 'echo "GNU Make 4.4.1"\n')
            self.assertEqual(toolchain.make_program(which=only(directory)), str(real))

    def test_no_variable_selects_make(self):
        resolved = toolchain.make_program()
        with mock.patch.dict(os.environ, {"PRAETOR_MAKE": "true", "MAKE": "true"}):
            self.assertEqual(toolchain.make_program(), resolved)
        # The module reads no environment variable at all.
        source = (POLICY_SCRIPTS / "toolchain.py").read_text(encoding="utf-8")
        for reader in ("import os", "os.environ", "getenv"):
            self.assertNotIn(reader, source)

    def test_every_make_call_of_the_hooks_runs_the_resolved_program(self):
        with mock.patch("hooks.make_program", return_value="proven-make") as resolved, \
                mock.patch("hooks.run", return_value=b'{"refreshed":false}') as process:
            hooks.cli(["state", "audit", "."])
            hooks.refresh(["main.go"])
            hooks.refresh_install()
        built = [call.args[0] for call in process.call_args_list if "hook-cli" in call.args[0]]
        self.assertEqual([argv[0] for argv in built], ["proven-make"] * 3)
        self.assertEqual(resolved.call_count, 3)
        self.assertEqual(built[0][1:], ["--always-make", "--no-print-directory", "-s", "hook-cli"])
        missing = HookError("missing dependency: GNU Make")
        with mock.patch("hooks.make_program", side_effect=missing), \
                mock.patch("hooks.run") as process, \
                self.assertRaisesRegex(HookError, "missing dependency: GNU Make"):
            hooks.cli(["state", "audit", "."])
        process.assert_not_called()

    def test_the_make_on_this_host_is_reported(self):
        argv, version = toolchain.resolved_make()
        self.assertTrue(Path(argv[0]).is_file(), argv)
        self.assertRegex(version, r"^\d+(\.\d+)+$")
        self.assertEqual(toolchain.make_program(), argv[0])
        self.assertEqual(toolchain.describe("make", {}), f"{version} ({argv[0]})")


POLICY_SCRIPTS = ROOT / ".config/lefthook/scripts"
PROGRAM_NAME = re.compile(r"[a-z][a-z0-9_-]*")


def started_programs(source, kinds=(ast.List,)):
    """Return the bare program names source starts: the first element of each command.

    A command is a list literal that opens with a string spelled like a program name. A list
    handed to cli() holds arguments of the repository's own CLI and a list compared with
    another value is data; neither starts a program.
    """
    tree = ast.parse(source)
    data = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "cli":
            data.update(id(argument) for argument in node.args)
        elif isinstance(node, ast.Compare):
            data.update(id(operand) for operand in node.comparators)
    return {node.elts[0].value for node in ast.walk(tree)
            if isinstance(node, kinds) and id(node) not in data and node.elts
            and isinstance(node.elts[0], ast.Constant) and isinstance(node.elts[0].value, str)
            and PROGRAM_NAME.fullmatch(node.elts[0].value)}


class DeclaredPrograms(unittest.TestCase):
    """Every program the command tables start by name is declared in toolchain.py (#341)."""

    def scripts(self):
        return sorted(path for path in POLICY_SCRIPTS.glob("*.py")
                      if not path.name.startswith("test_"))

    def test_the_declared_programs_are_what_the_command_tables_start(self):
        started = set()
        for name in ("checks.py", "hooks.py"):
            started |= started_programs((POLICY_SCRIPTS / name).read_text(encoding="utf-8"))
        linters = set(toolchain.tool_floors())
        # sh starts the jobs themselves, not a command of these two files.
        self.assertEqual(started - linters, set(toolchain.BY_NAME) - {"sh"})
        self.assertLessEqual(linters, started)
        self.assertEqual(len(toolchain.BY_NAME), len(set(toolchain.BY_NAME)))
        self.assertEqual(list(toolchain.RESOLVED), ["python", "make"])
        self.assertEqual(set(toolchain.RESOLVED) & (started | set(toolchain.BY_NAME)), set())

    def test_sh_is_the_one_program_the_jobs_start(self):
        """Lefthook job configurations invoke sh as their execution runner."""
        policy = (ROOT / ".config/lefthook/praetor.yml").read_text(encoding="utf-8")
        runs = re.findall(r"^ +run: (?:>-\n +)?(\S+)", policy, re.MULTILINE)
        runners = re.findall(r"^ +runner: (\S+)$", policy, re.MULTILINE)
        self.assertGreater(len(runs), 10)
        self.assertEqual(len(runners), 1)
        self.assertEqual(set(runs) | set(runners), {"sh"})
        self.assertIn("sh", toolchain.BY_NAME)
        script = (ROOT / ".config/lefthook/pre-push/pushed-checks.sh").read_text(encoding="utf-8")
        self.assertIn(f"\nexec sh {LAUNCHER} ", script)

    def test_a_new_program_is_found_and_data_is_not(self):
        source = ('run(["newtool", "--flag"])\n'
                  'groups = [(["linter"], None)]\n'
                  'cli(["state", "sync"])\n'
                  'full = command[3:4] == ["audit"]\n'
                  'options = ["--exclude", "x"]\n'
                  'names = ["go.mod", "Makefile"]\n'
                  'pair = ("git", "x")\n')
        self.assertEqual(started_programs(source), {"newtool", "linter"})
        self.assertEqual(started_programs(source, (ast.List, ast.Tuple)),
                         {"newtool", "linter", "git"})

    def test_no_hook_script_starts_an_interpreter_or_make_by_name(self):
        resolved = {candidate[0] for candidates in toolchain.RESOLVED.values()
                    for candidate in candidates}
        self.assertEqual(resolved, {"python3", "python", "py", "make", "gmake", "mingw32-make"})
        scripts = self.scripts()
        self.assertGreater(len(scripts), 5)
        for path in scripts:
            source = path.read_text(encoding="utf-8")
            with self.subTest(script=path.name):
                # A command is a list; the candidates are declared once, as tuples, in
                # toolchain.py, and no other script holds one in either form.
                self.assertEqual(started_programs(source) & resolved, set())
                declared = resolved if path.name == "toolchain.py" else set()
                self.assertEqual(started_programs(source, (ast.List, ast.Tuple)) & resolved,
                                 declared)
        calls = sum(path.read_text(encoding="utf-8").count("[make_program(), ")
                    for path in scripts)
        self.assertEqual(calls, 4)


class CommitRange(unittest.TestCase):
    """hooks.py commits, CI's re-run of the commit checks over every pull request commit (#61).

    The fixture installs no hook, as a commit made with its hooks skipped had none run.
    """

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="praetor-commit-range-")
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name) / "repo"
        self.repo.mkdir()
        command(self.repo, "git", "init", "-q", "-b", "main")
        command(self.repo, "git", "config", "user.name", "Range Test")
        command(self.repo, "git", "config", "user.email", "range@example.test")
        self.base = self.commit("README.md", "# Fixture\n", "chore: initialize fixture")

    def commit(self, name, data, message):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode())
        command(self.repo, "git", "add", "-f", "--", name)
        command(self.repo, "git", "commit", "-q", "-s", "-m", message)
        return command(self.repo, "git", "rev-parse", "HEAD").stdout.decode().strip()

    def check(self, *args):
        original = Path.cwd()
        try:
            os.chdir(self.repo)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                hooks.main(["commits", *args])
            return output.getvalue()
        finally:
            os.chdir(original)

    def test_clean_commits_pass(self):
        self.commit("docs/guide.md", "# Guide\n", "docs: add a guide")
        self.commit("data.json", '{"ok": true}\n', "feat: add data")
        self.assertIn("carry no private state, whitespace error or conflict marker",
                      self.check(self.base))

    def test_commit_whitespace_matches_pre_push_for_lf_and_crlf(self):
        """CI accepts raw CRLF and rejects spaces before LF or CRLF with the shared check."""
        for data, refused in (("clean CRLF\r\n", False), ("trailing space \n", True),
                              ("trailing space \r\n", True)):
            with self.subTest(data=data):
                base = self.rev("HEAD")
                self.commit("line-endings.txt", data, "docs: plant line ending fixture")
                if refused:
                    with self.assertRaisesRegex(HookError, "trailing whitespace"):
                        self.check(base)
                else:
                    self.check(base)

    def test_every_commit_is_checked_not_only_the_head(self):
        # The head tree is clean: only the commit in the middle introduced each defect, so a check
        # of the pull request's result alone would pass.
        for name, data, want in (("notes.md", "trailing  \n", "trailing whitespace"),
                                 ("merge.txt", "<<<<<<< HEAD\nours\n", "leftover conflict marker")):
            with self.subTest(defect=want):
                bad = self.commit(name, data, "docs: introduce a defect")
                self.commit(name, "fixed\n", "docs: fix the defect")
                with self.assertRaisesRegex(HookError, f"(?s)commit {bad}.*{want}"):
                    self.check(self.base)
                self.base = self.rev("HEAD")

    def test_private_state_in_any_commit_fails(self):
        self.commit(".workingdir/notes.md", "private\n", "docs: leak private state")
        command(self.repo, "git", "rm", "-q", "-r", "--cached", ".workingdir")
        command(self.repo, "git", "commit", "-q", "-s", "-m", "docs: untrack private state")
        with self.assertRaisesRegex(HookError, "Private .workingdir content must stay untracked"):
            self.check(self.base)

    def test_range_boundaries(self):
        # An empty range passes; a defect in the base is outside the range; the private-state
        # bound refuses a longer range before anything is read; the stage takes one base.
        self.commit("old.md", "trailing  \n", "docs: defect before the range")
        self.base = self.rev("HEAD")
        self.check(self.base)
        self.commit("new.md", "clean\n", "docs: inside the range")
        self.check(self.base)
        self.commit("more.md", "clean\n", "docs: past the bound")
        with mock.patch("privacy.MAX_PRIVATE_COMMITS", 1), \
                self.assertRaisesRegex(HookError, "exceeds 1 commits"):
            self.check(self.base)
        for args in ((), (self.base, "HEAD")):
            with self.subTest(args=args), self.assertRaises(ValueError):
                self.check(*args)
        with self.assertRaises(HookError):
            self.check("f" * 40)

    def rev(self, ref):
        return command(self.repo, "git", "rev-parse", ref).stdout.decode().strip()


class SessionRecord(unittest.TestCase):
    """Checkpoint session record writes and cleanup."""

    def test_session_record_cleanup_preserves_replace_error(self):
        """A failed unlink must not hide the original session record write error."""
        failure = OSError("replace failed")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = root / "session.json"
            with (
                mock.patch.object(common.os, "replace", side_effect=failure) as replace,
                mock.patch.object(
                    Path, "unlink", autospec=True, side_effect=OSError("unlink failed")
                ) as unlink,
                self.assertRaises(OSError) as raised,
            ):
                common._write_session_record(root, record, set())
            self.assertIs(raised.exception, failure)
            unlink.assert_called_once_with(replace.call_args.args[0], missing_ok=True)


PIPE_HOLDER_SECONDS = 25
PIPE_HOLDER_DRIVER = """
import sys
sys.path.insert(0, sys.argv[1])
from common import HookError, run, run_bounded
HOLDER = (
    "import subprocess, sys; "
    "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(""" + str(PIPE_HOLDER_SECONDS) + """)'],"
    " stdin=subprocess.DEVNULL, close_fds=False)"
)
STDIN_HOLDER = HOLDER.replace("stdin=subprocess.DEVNULL", "stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL")
try:
    {call}
except HookError as error:
    print('HookError', error)
"""


class HookStop(unittest.TestCase):
    """Exercise both hook runners and the Windows tree killer on every host."""

    def test_taskkill_status_requires_confirmed_exit_for_128(self):
        """Only success or a missing target confirmed by poll permits a clean stop."""
        for code, status, ok in ((0, None, True), (128, 0, True), (128, None, False),
                                 (5, None, False), (5, 0, False)):
            child = mock.Mock(pid=max(os.getpid(), getattr(os, "getpgrp", os.getpid)()) + 1)
            child.poll.return_value = status
            tree = mock.Mock()
            tree.wait.return_value = code
            calls = mock.Mock()
            calls.attach_mock(tree.wait, "wait")
            calls.attach_mock(child.poll, "poll")
            calls.attach_mock(child.kill, "kill")
            with self.subTest(code=code, status=status), replaced_tree_kill(tree=tree):
                if ok:
                    common_process._kill_bounded(child, grace=0.1)
                else:
                    with self.assertRaisesRegex(HookError, rf"taskkill.*{code}.*tree"):
                        common_process._kill_bounded(child, grace=0.1)
                child.kill.assert_called_once_with()
                if code == 128:
                    self.assertEqual(calls.mock_calls, [
                        mock.call.wait(timeout=0.1), mock.call.poll(), mock.call.kill(),
                    ])

    def test_failed_direct_kill_reports_surviving_pid_and_tree_status(self):
        """A direct kill error must not mask taskkill's failure or a surviving child."""
        pid = max(os.getpid(), getattr(os, "getpgrp", os.getpid)()) + 1
        for code in (0, 5):
            child = mock.Mock(pid=pid)
            child.kill.side_effect = OSError("direct kill failed")
            child.wait.side_effect = subprocess.TimeoutExpired("child", 0.1)
            tree = mock.Mock()
            tree.wait.return_value = code
            with self.subTest(code=code), replaced_tree_kill(tree=tree):
                with self.assertRaises(HookError) as raised:
                    common_process._stop_bounded(child, grace=0.1)
                child.kill.assert_called_once_with()
                child.wait.assert_called_once()
                self.assertLessEqual(child.wait.call_args.kwargs["timeout"], 0.1)
                prefix = "system taskkill.*exited 5.*; " if code else ""
                self.assertRegex(str(raised.exception),
                                 rf"^{prefix}could not reap child PID {pid} \(TimeoutExpired\)")

    def orphan_helper(self, server):
        """Code that starts a process and exits. The process tells server its id, writes nothing more and lives while its line stands."""
        orphan = ("import os, socket\n"
                  f"with socket.create_connection({server.getsockname()!r}, timeout=90) as line:\n"
                  "    line.sendall(str(os.getpid()).encode())\n"
                  "    line.recv(1)")
        return f"import subprocess, sys; subprocess.Popen([sys.executable, '-c', {orphan!r}])"

    def orphan_ended(self, line, limit):
        """Whether the process at the other end of line has ended within limit, and its id: the system closes the line of a dead process."""
        said = b""
        try:
            line.settimeout(30)  # a loaded host can hold the process between its line and its id
            said = line.recv(64)
            line.settimeout(limit)
            return line.recv(1) == b"", said
        except ConnectionError:
            return True, said  # Windows resets the line of a process that was ended
        except TimeoutError:
            return False, said

    def test_a_living_orphan_that_writes_nothing_is_seen(self):
        """The probe of the next test: a silent process counts as alive, and ends once its line is closed from here."""
        with socket.create_server(("127.0.0.1", 0)) as server:
            server.settimeout(30)
            subprocess.run([sys.executable, "-c", self.orphan_helper(server)], check=True, timeout=30)
            line, _address = server.accept()
            with line:
                ended, pid = self.orphan_ended(line, 1)
                self.assertFalse(ended, "a living process counts as ended")
                self.assertTrue(pid.isdigit(), pid)
                line.shutdown(socket.SHUT_WR)
                line.settimeout(30)
                with contextlib.suppress(ConnectionError):
                    self.assertEqual(line.recv(1), b"", f"process {pid.decode()} outlives its line")

    def test_timeout_ends_a_process_whose_parent_already_exited(self):
        """Git Bash leaves its commands without a living parent; the stop must still reach them."""
        for runner in (run, common.run_bounded):
            with self.subTest(runner=runner.__name__), socket.create_server(("127.0.0.1", 0)) as server, \
                    concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                server.settimeout(60)
                # accepted while the runner works: Windows can refuse the line of a process that has ended before
                waiting = pool.submit(server.accept)
                command = ("import subprocess, sys, time; "
                           f"subprocess.run([sys.executable, '-c', {self.orphan_helper(server)!r}], check=True); time.sleep(60)")
                for bound in (3, 20):  # a loaded host can need longer than the first bound
                    began = time.monotonic()
                    with self.assertRaisesRegex(HookError, "timed out"):
                        runner([sys.executable, "-c", command], timeout=bound)
                    self.assertLess(time.monotonic() - began, 60, "the stop waited for the orphan")
                    if concurrent.futures.wait([waiting], timeout=1).done:
                        break
                line, _address = waiting.result()  # a TimeoutError here says that the orphan never started
                with line:  # closing it ends a process that is still there
                    ended, pid = self.orphan_ended(line, 5)
                    self.assertTrue(ended, f"process {pid.decode()} without a living parent survived")

    def test_failed_job_is_reported_and_the_child_still_killed(self):
        """A child without a job names the Windows error; a child outside a job passes."""
        child = mock.Mock(pid=max(os.getpid(), getattr(os, "getpgrp", os.getpid)()) + 1)
        with replaced_tree_kill():
            common_process._kill_process_tree(child, timeout=0.1)
            child.kill.assert_called_once_with()
            child.job = OSError("planted")
            with self.assertRaisesRegex(HookError, "job object.*planted.*may still run"):
                common_process._kill_process_tree(child, timeout=0.1)
        self.assertEqual(child.kill.call_count, 2)
        child = mock.Mock(pid=child.pid)
        with patched("common", "ctypes", None), mock.patch.object(os, "name", "nt"):
            common_process._join_job(child, contextlib.ExitStack())
        with replaced_tree_kill(), self.assertRaisesRegex(HookError, "lacks ctypes.*may still run"):
            common_process._kill_process_tree(child, timeout=0.1)

    def test_failed_job_keeps_the_earlier_stop_failure(self):
        """A job that cannot be ended adds to the taskkill failure, and never replaces an interrupt or an exit."""
        child = mock.Mock(pid=98765, job=OSError("planted"))
        for primary, wanted, message in ((HookError("taskkill exited 5"), HookError, "taskkill exited 5; job object.*planted"),
                                         (KeyboardInterrupt("stop"), KeyboardInterrupt, "^stop$"), (SystemExit("leave"), SystemExit, "^leave$")):
            with (self.subTest(primary=primary), replaced_tree_kill(), patched("common", "_run_tree_killer", side_effect=primary),
                  contextlib.redirect_stderr(io.StringIO()) as told, self.assertRaisesRegex(wanted, message) as raised):
                common_process._kill_process_tree(child, timeout=0.1)
            if wanted is not HookError:
                notes = getattr(raised.exception, "__notes__", [])
                self.assertRegex(told.getvalue() + "".join(notes), "hook cleanup failed: job object.*planted")
        self.assertEqual(child.kill.call_count, 3)

    def test_failed_taskkill_and_job_are_both_in_the_timeout_report(self):
        """What the caller of a command past its bound reads names the bound, the taskkill failure and the job failure."""
        child = mock.Mock(pid=98765, job=OSError("planted"))
        with (replaced_tree_kill(), patched("common", "_run_tree_killer", side_effect=HookError("taskkill exited 5")),
              patched("common", "_kill_bounded", side_effect=lambda process, *_args, **_grace: common_process._kill_process_tree(process, 0.1)),
              self.assertRaisesRegex(HookError, "timed out.*taskkill exited 5; job object.*planted")):
            try:
                raise subprocess.TimeoutExpired(["child"], 1)
            except subprocess.TimeoutExpired:
                common_process._stop_bounded(child, 0.1)

    def test_interrupt_while_the_job_is_made_stops_the_child(self):
        """Planted: Ctrl-C in each call that makes the job. The child is stopped, and the handle is open until then."""
        for call, wanted in (("CreateJobObjectW", ["stopped"]), ("AssignProcessToJobObject", ["stopped", "closed"])):
            order, kernel32, child = [], mock.Mock(), mock.Mock(pid=98765, _handle=5)
            kernel32.CreateJobObjectW.return_value = 7
            kernel32.CloseHandle.side_effect = lambda _job, order=order: order.append("closed")
            getattr(kernel32, call).side_effect = KeyboardInterrupt
            with (self.subTest(call=call), patched("common", "ctypes", mock.Mock()), mock.patch.object(os, "name", "nt"),
                  patched("common", "_kernel32", return_value=kernel32), patched("common", "_close_pipes"),
                  patched("common", "_stop_bounded", side_effect=lambda *_args, order=order: order.append("stopped")),
                  self.assertRaises(KeyboardInterrupt), common_process._managed_child(child)):
                self.fail("the child is handed out without its job")
            self.assertEqual(order, wanted, call)

    def test_interrupt_before_the_job_reaps_a_real_child(self):
        """Ctrl-C before the job holds the child must not leave it running, and closes its pipes."""
        child = common_process._start([sys.executable, "-c", "import time; time.sleep(60)"],
                                      stdout=subprocess.PIPE, start_new_session=True)
        self.addCleanup(child.kill)
        with (patched("common", "_join_job", side_effect=KeyboardInterrupt),
              self.assertRaises(KeyboardInterrupt), common_process._managed_child(child, 5)):
            self.fail("the block ran without its job")
        self.assertIsNotNone(child.returncode, "the child was not reaped")
        self.assertTrue(child.stdout.closed)

    def test_interrupted_assignment_keeps_the_job_for_the_stop(self):
        """The stop ends the job through its handle, so the handle is known and still open."""
        kernel32, child = mock.Mock(), mock.Mock(_handle=1)
        kernel32.CreateJobObjectW.return_value = 7
        kernel32.AssignProcessToJobObject.side_effect = KeyboardInterrupt
        with contextlib.ExitStack() as held:
            with (patched("common", "_kernel32", return_value=kernel32), patched("common", "ctypes", mock.Mock()),
                  mock.patch.object(os, "name", "nt"), self.assertRaises(KeyboardInterrupt)):
                common_process._join_job(child, held)
            self.assertEqual(child.job, 7)
            kernel32.CloseHandle.assert_not_called()
        kernel32.CloseHandle.assert_called_once_with(7)

    @contextlib.contextmanager
    def failing_child(self, child, failure, kill_error=None):
        """Fail either runner during collection, with no system kill or signal."""
        child.communicate = mock.Mock(side_effect=failure)
        collector = "_bounded_output_threaded" if os.name == "nt" else "_bounded_output"
        with (
            patched("common", "_start", return_value=child),
            patched("common", collector, side_effect=failure),
            patched("common", "_join_job"),
            patched("common", "_kill_bounded", side_effect=kill_error) as kill,
        ):
            yield kill

    def test_surviving_child_never_gets_an_untimed_wait(self):
        """A failed reap names the child and closes pipes without entering Popen.__exit__."""
        for runner, options, limit in ((common.run_bounded, {"grace": 0.1}, 0.1), (run, {}, 5)):
            child = _TreePopenDouble(survives_kill=True)
            child.pid = 98765
            child.stdin, child.stdout, child.stderr = None, io.BytesIO(), io.BytesIO()
            timeout = subprocess.TimeoutExpired("child", 0.1)
            with self.subTest(runner=runner.__name__), self.failing_child(child, timeout):
                with self.assertRaisesRegex(HookError, "PID 98765"):
                    runner(["child"], **options)
                self.assertEqual(len(child.wait_timeouts), 1)
                self.assertLessEqual(child.wait_timeouts[0], limit)
                self.assertTrue(child.stdout.closed and child.stderr.closed)

    def test_grandchild_that_keeps_the_pipe_never_holds_up_the_hook(self):
        """The child exits, its own child keeps its output or its input open; the hook and its exit stay bounded.

        Runs on every host: on Windows closing such a pipe lasts as long as the grandchild lives.
        """
        calls = ["run_bounded([sys.executable, '-c', HOLDER], timeout=2, grace=0.5)", "run([sys.executable, '-c', HOLDER], timeout=2)"]
        if os.name != "nt" or hasattr(subprocess.Popen, "_writerthread"):  # older versions write stdin on Windows without any limit
            calls.append("run([sys.executable, '-c', STDIN_HOLDER], data=b'x' * (4 << 20), timeout=2)")
        with tempfile.TemporaryDirectory(prefix="praetor-holder-", ignore_cleanup_errors=True) as temp:
            for call in calls:
                with self.subTest(call=call), open(Path(temp) / "out", "w+b") as out:
                    started = time.monotonic()
                    # Files, not pipes: the grandchild must hold only the pipes of the hook.
                    done = subprocess.run(
                        [sys.executable, "-B", "-c", PIPE_HOLDER_DRIVER.format(call=call),
                         str(Path(common.__file__).parent)],
                        stdin=subprocess.DEVNULL, stdout=out, stderr=out, timeout=60, check=False)
                    elapsed = time.monotonic() - started
                    out.seek(0)
                    text = out.read().decode(errors="replace")
                    self.assertEqual(done.returncode, 0, text)
                    self.assertIn("HookError", text)
                    self.assertIn("timed out", text)
                    self.assertLess(elapsed, PIPE_HOLDER_SECONDS - 5, text)

    def test_pipe_of_a_waiting_reader_is_left_to_the_reader(self):
        """A live reader or writer keeps its pipe open and costs one bounded join; a finished or unstarted one gets it closed."""
        import threading  # here, not at the top: a moved line makes the file's duplicate exceptions stale (issue 2154)

        release = threading.Event()
        waiting = threading.Thread(target=release.wait, args=(30,), daemon=True)
        ended = threading.Thread(target=lambda: None)
        waiting.start()
        ended.start()
        try:
            for threads, open_pipe in (((None, waiting, ended), "stdout"), ((waiting, ended, threading.Thread(target=release.wait)), "stdin")):
                child = mock.Mock(stdin=mock.Mock(), stdout=mock.Mock(), stderr=mock.Mock(),
                                  _stdin_thread=threads[0], stdout_thread=threads[1], stderr_thread=threads[2])
                started = time.monotonic()
                common_process._close_pipes(child)
                self.assertLess(time.monotonic() - started, common.READER_JOIN_TIMEOUT + 1)
                for name in ("stdin", "stdout", "stderr"):
                    self.assertEqual(getattr(child, name).close.called, name != open_pipe, (name, open_pipe))
        finally:
            release.set()

    def test_pipe_threads_are_the_ones_subprocess_starts(self):
        """The cleanup looks for the threads under the names this interpreter's subprocess stores them."""
        source = Path(subprocess.__file__).read_text(encoding="utf-8")
        stored = set(re.findall(r"self\.(\w*std(?:in|out|err)_thread)\b", source))
        self.assertGreaterEqual(stored, {"stdout_thread", "stderr_thread"})
        self.assertLessEqual(stored, {thread for _, thread in common.PIPE_THREADS})

    def test_wait_after_the_output_names_the_whole_limit(self):
        """A child that closes its output and stays is reported with the limit it was given, not with the rest of it."""
        for collector in (common_process._bounded_output, common_process._bounded_output_threaded):
            if collector is common_process._bounded_output and os.name == "nt":
                continue  # select() takes no pipes there
            process = common_process._spawn_bounded([sys.executable, "-c", "import os, time; os.close(1); os.close(2); time.sleep(20)"], None, None)
            with self.subTest(collector=collector.__name__), self.assertRaises((HookError, subprocess.TimeoutExpired)) as raised, \
                    common_process._managed_child(process, 0.3):
                collector(process, 1.5, 1024)
            self.assertRegex(str(raised.exception), r"\b1\.5 s")
            self.assertIsNotNone(process.poll())

    def test_threaded_collector_leaves_a_held_pipe_open(self):
        """The Windows collector names its readers to the cleanup; a survivor outside the group keeps the pipe."""
        holder = ("import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(6)'],"
                  " stdin=subprocess.DEVNULL, close_fds=False, start_new_session=True)")
        process = common_process._spawn_bounded([sys.executable, "-c", holder], None, None)
        started = time.monotonic()
        with (
            patched("common", "_join_job"),  # the job would end the holder too
            self.assertRaisesRegex(HookError, "timed out"),
            common_process._managed_child(process, 0.3),
        ):
            common_process._bounded_output_threaded(process, 1.5, 1024)
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(process.stdout_thread.is_alive())
        self.assertFalse(process.stdout.closed)
        process.stdout_thread.join(20)
        process.stderr_thread.join(20)
        common_process._close_pipes(process)
        self.assertTrue(process.stdout.closed and process.stderr.closed)

    def test_first_error_stays_first_when_cleanup_fails(self):
        """A limit or timeout names command and limit before the cleanup failure, without directories."""
        for primary, text in (
            (HookError("checkpoint command output exceeded its byte limit"), "exceeded its byte limit"),
            (subprocess.TimeoutExpired([str(Path("/secret/place/tool")), "arg"], 3), "timed out after 3 s: tool arg"),
        ):
            child = mock.Mock(pid=98765)
            child.wait.side_effect = subprocess.TimeoutExpired("child", 0.1)
            with (self.subTest(primary=type(primary).__name__), patched("common", "_kill_bounded"),
                  self.assertRaisesRegex(HookError, f"{text}; could not reap child PID 98765") as raised):
                try:
                    raise primary
                except (HookError, subprocess.TimeoutExpired):
                    common_process._stop_bounded(child, grace=0.1)
            self.assertNotIn("secret", str(raised.exception))

    def test_interrupt_in_the_last_wait_keeps_the_kill_failure(self):
        """Ctrl-C while reaping stays the error and carries the failure seen before it."""
        child = mock.Mock(pid=98765)
        interrupt = KeyboardInterrupt()
        child.wait.side_effect = interrupt
        log = io.StringIO()
        with (patched("common", "_kill_bounded", side_effect=HookError("taskkill exited 5")),
              contextlib.redirect_stderr(log), self.assertRaises(KeyboardInterrupt) as raised):
            common_process._stop_bounded(child, grace=0.1)
        self.assertIs(raised.exception, interrupt)
        self.assertIn("taskkill exited 5", log.getvalue() + str(getattr(interrupt, "__notes__", ())))

    def test_interrupt_precedes_cleanup_failure(self):
        """Forward the signal, reap, report cleanup failure and re-raise the original object."""
        for runner in (common.run_bounded, run):
            for primary in (KeyboardInterrupt(), SystemExit(23)):
                child = mock.MagicMock()
                child.__enter__.return_value = child
                log = io.StringIO()
                with (
                    self.subTest(runner=runner.__name__, error=type(primary).__name__),
                    self.failing_child(child, primary, HookError("kill failed")) as kill,
                    contextlib.redirect_stderr(log),
                ):
                    child.attach_mock(kill, "stop")
                    with self.assertRaises(type(primary)) as raised:
                        runner(["child"])
                    self.assertIs(raised.exception, primary)
                    self.assertIn("kill failed", log.getvalue() + str(getattr(primary, "__notes__", ())))
                    if isinstance(primary, SystemExit):  # no interpreter prints the notes of an exit
                        self.assertIn("kill failed", log.getvalue())
                    sig = signal.SIGINT if isinstance(primary, KeyboardInterrupt) else signal.SIGTERM
                    child.assert_has_calls([
                        mock.call.stop(child, sig, grace=None), mock.call.wait(timeout=5),
                    ])

    def test_stop_reports_both_tree_failure_and_surviving_pid(self):
        """A reap timeout must not erase the taskkill failure or consume a second grace."""
        child = mock.Mock(pid=98765)
        child.wait.side_effect = subprocess.TimeoutExpired("child", 0.1)
        with (
            patched("common", "_kill_bounded", side_effect=HookError("taskkill exited 5")),
            mock.patch.object(common.time, "monotonic", side_effect=[10, 10.15]),
            self.assertRaisesRegex(HookError, "taskkill exited 5.*PID 98765"),
        ):
            common_process._stop_bounded(child, grace=0.1)
        self.assertAlmostEqual(child.wait.call_args.kwargs["timeout"], 0.05)

    @unittest.skipUnless(hasattr(os, "killpg"), "POSIX TERM and SIGKILL")
    def test_term_ignoring_child_holds_pipes_until_killed(self):
        """The child installs SIG_IGN before timeout and keeps both inherited pipes open."""
        grace = 0.3
        with tempfile.TemporaryDirectory(prefix="praetor-pipes-") as temp:
            started = time.monotonic()
            with (
                patched("common", "_stop_bounded", wraps=common_process._stop_bounded) as stop,
                self.assertRaisesRegex(HookError, "timed out"),
            ):
                common.run_bounded([sys.executable, "-c", STUBBORN_CLI, temp],
                                   timeout=0.5, grace=grace)
            self.assertLess(time.monotonic() - started, 2 * grace + 1)
            self.assertTrue((Path(temp) / "ready").exists())
            self.assertEqual(stop.call_args.args[0].returncode, -signal.SIGKILL)


class ScannerFixtureFiles(unittest.TestCase):
    """Keep the fixture valid for an unborn index on every host."""

    def test_scanner_module_uses_lf_with_windows_text_defaults(self):
        """Simulate Windows text translation before Git checks the staged module."""
        write = Path.write_text

        def windows_write(path, data, **kwargs):
            """Use CRLF unless the fixture requests a specific line ending."""
            kwargs.setdefault("newline", "\r\n")
            return write(path, data, **kwargs)

        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(Path, "write_text", windows_write):
            repo = Path(tmp)
            pin_fixture_scanner(repo)
            self.assertEqual((repo / "go.mod").read_bytes(), b"module example.test/fixture\n")


PART_ARGUMENT = re.compile(r"--part=([1-9][0-9]{0,2})/([1-9][0-9]{0,2})")


def suite_tests(suite):
    """Return the test cases of suite in run order."""
    pending, cases = [suite], []
    for _ in range(100_000):
        if not pending:
            return cases
        item = pending.pop()
        if isinstance(item, unittest.TestSuite):
            pending.extend(reversed(list(item)))
        else:
            cases.append(item)
    raise ValueError("the suite holds more entries than one run may read")


def suite_part(suite, argument):
    """Return the tests of one part, named --part=K/N: every Nth test of suite, starting at the Kth.

    A malformed or empty part is an error, because a run without tests would read as a pass.
    """
    match = PART_ARGUMENT.fullmatch(argument)
    if match is None:
        raise ValueError(f"{argument}: expected --part=K/N")
    part, parts = int(match[1]), int(match[2])
    cases = suite_tests(suite)[part - 1::parts] if part <= parts else []
    if not cases:
        raise ValueError(f"{argument}: this part holds no test")
    return unittest.TestSuite(cases)


class SuiteParts(unittest.TestCase):
    """The parts the commit check runs hold every test of this file once (#2008)."""

    def own_suite(self):
        """Load this file's tests as a whole run does."""
        return unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])

    def test_the_parts_of_the_commit_check_hold_every_test_once(self):
        """Read the parts from the real commands and compare them with the whole suite."""
        name = ".config/lefthook/scripts/test_hooks.py"
        commands = [command for command in self_test_commands(ROOT) if name in command]
        self.assertGreater(len(commands), 1)
        ran = [case.id() for command in commands
               for case in suite_tests(suite_part(self.own_suite(), command[-1]))]
        whole = [case.id() for case in suite_tests(self.own_suite())]
        self.assertIn(self.id(), whole)
        self.assertEqual(sorted(ran), sorted(whole))

    def test_one_part_is_the_whole_suite_in_order(self):
        """Keep the order, so the tests of a class stay together and share its setup."""
        self.assertEqual([case.id() for case in suite_part(self.own_suite(), "--part=1/1")],
                         [case.id() for case in suite_tests(self.own_suite())])

    def test_a_part_that_names_no_test_is_refused(self):
        """Refuse a malformed part, one past the last, and one the suite is too small for."""
        for argument in ("--part=", "--part=0/2", "--part=1/0", "--part=3/2", "--part=1", "--part=1/2x"):
            with self.subTest(argument=argument), self.assertRaisesRegex(ValueError, "--part="):
                suite_part(self.own_suite(), argument)
        with self.assertRaisesRegex(ValueError, "holds no test"):
            suite_part(unittest.TestSuite([self]), "--part=2/2")

    def test_the_exit_status_of_a_part_is_its_result(self):
        """End with 1 for a failing test and a refused part, with 0 for a passing part, and show a warning as a whole run does."""
        def planted(result):
            """Return a suite of one test that ends as result says."""
            return unittest.TestSuite([unittest.FunctionTestCase(result)])

        def fails():
            """End as a failing test."""
            raise AssertionError("planted")

        def warns():
            """Pass with a warning."""
            warnings.warn("planted warning", ResourceWarning, stacklevel=1)

        for suite, argument, options, status, told in (
                (planted(fails), "--part=1/1", [], True, "FAILED (failures=1)"),
                (planted(warns), "--part=1/1", [], False, "planted warning"),
                (planted(warns), "--part=1/1", ["ignore"], False, "OK"),
                (planted(warns), "--part=2/2", [], "test_hooks.py: --part=2/2: this part holds no test", "")):
            with self.subTest(told=told, argument=argument, options=options):
                with mock.patch.object(unittest.defaultTestLoader, "loadTestsFromModule", return_value=suite), \
                        contextlib.redirect_stderr(io.StringIO()) as shown, warnings.catch_warnings(), \
                        mock.patch.object(sys, "warnoptions", options), self.assertRaises(SystemExit) as ended:
                    warnings.simplefilter("ignore")  # as Python does without an option, and with -W ignore
                    main([argument])
                self.assertEqual(ended.exception.code, status)
                self.assertIn(told, shown.getvalue())
                self.assertEqual("planted warning" in shown.getvalue(), told == "planted warning")

    def test_a_suite_without_parts_keeps_its_one_command(self):
        """Run every other suite as before."""
        suite = ".config/lefthook/scripts/test_checkpoint.py"
        self.assertEqual(checks.suite_commands(suite), [[sys.executable, "-B", suite]])


def main(arguments):
    """Run the whole file as unittest does, or the one part that --part=K/N names."""
    if len(arguments) != 1 or not arguments[0].startswith("--part"):
        unittest.main(verbosity=2)
        return
    try:
        part = suite_part(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]), arguments[0])
    except ValueError as error:
        sys.exit(f"test_hooks.py: {error}")
    sys.exit(not unittest.TextTestRunner(verbosity=2, warnings=None if sys.warnoptions else "default").run(part).wasSuccessful())


if __name__ == "__main__":
    main(sys.argv[1:])

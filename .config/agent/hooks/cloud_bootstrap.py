#!/usr/bin/env python3
"""Provision a cloud session with the two tools the engine's hooks need: lefthook and praetorctl.

Claude Code runs this at SessionStart. Outside a cloud session (CLAUDE_CODE_REMOTE is not "true") it does nothing.
In a cloud VM, which has neither tool, the before-tool guards and the stop checkpoint fail closed; this installs the
lefthook pin from tools/lefthook/go.mod, the module CI installs it from, and builds praetorctl from ./cmd/standardsctl
of this checkout, as the Makefile does, into a directory on the agent's PATH. Both builds run with -mod=readonly, so
every module is verified against a go.sum this checkout holds. The Go toolchain switch is the one download that
still needs sum.golang.org and storage.googleapis.com; a failed step names each host the session's network refused
(measured 2026-10-19: a VM with go1.24.7 and both hosts refused). The bootstrap refuses to run while checksum
verification is switched off. It never disables a hook: a step that fails is reported and the guards stay closed.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lefthook/scripts"))
if __name__ == "__main__":  # an uncaught import error exits 1, which a client reads as "go on"
    try:
        import runpy

        # This folder's own guard, run from its path: another checkout's helper_guard.py that
        # sys.path finds (PYTHONPATH) must never judge this one, and a missing file is a refusal.
        helper_guard = runpy.run_path(str(Path(__file__).resolve().with_name("helper_guard.py")))
        code = helper_guard["refusal"]("cloud_bootstrap.py")
    except (Exception, SystemExit) as error:  # noqa: BLE001  a guard that cannot load names no helper
        # One printable line of at most 300 characters in all, whatever the error holds: the
        # fixed text is reserved before the error is cut.
        head = "Praetor: helper_guard.py missing or unusable ("
        tail = "); call refused. Rerun praetorctl adopt."
        shown = "".join(ch if ch.isprintable() else " " for ch in str(error)[:1024])
        detail = " ".join(shown.split())[:300 - len(head) - len(tail)]
        try:
            sys.stderr.write(head + detail + tail + "\n")
            sys.stderr.flush()
        except (OSError, ValueError, AttributeError):  # a stderr that cannot take it takes none
            sys.stderr = None  # dropped: its flush at exit would fail again (exit 120, not 2)
        code = 2
    if code is not None:
        sys.exit(code)
from common import LEFTHOOK, LEFTHOOK_MODULE, launch

# Claude Code registers this hook with a 600 s timeout (.claude/settings.json). The steps below share
# BOOTSTRAP_BUDGET, a step that overruns is killed within BOOTSTRAP_STOP, and BOOTSTRAP_LIMIT stays under the
# registration; scripts/test_checkpoint_hooks.py checks this arithmetic against the registration.
ENV_TIMEOUT = 10
INSTALL_TIMEOUT = 180
BUILD_TIMEOUT = 280
STATE_TIMEOUT = 30
BOOTSTRAP_BUDGET = 3 * ENV_TIMEOUT + INSTALL_TIMEOUT + BUILD_TIMEOUT + STATE_TIMEOUT
BOOTSTRAP_STOP = 10
BOOTSTRAP_LIMIT = 560
TARGETS = (Path("/usr/local/bin"), Path.home() / ".local" / "bin")
# How a go command reports a host the session's egress proxy refused (measured 2026-10-19 in a cloud VM).
REFUSED = re.compile(r'Get "https://([^/":]+)[^"]*": Forbidden')


def target_dir(path_value):
    """The first writable install directory that is on the agent's PATH, or None."""
    on_path = {Path(entry) for entry in path_value.split(os.pathsep) if entry}
    for candidate in TARGETS:
        if candidate in on_path and candidate.is_dir() and os.access(candidate, os.W_OK):
            return candidate
    return None


def go_env(name):
    """One `go env` value, or "" when go cannot answer."""
    try:
        result = launch.run(["go", "env", name], capture_output=True, text=True, timeout=ENV_TIMEOUT,
                                check=False)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout.strip()


def verification_off():
    """Whether module checksum verification is switched off for any module."""
    return go_env("GOSUMDB") == "off" or bool(go_env("GONOSUMDB")) or bool(go_env("GOINSECURE"))


def refused_hosts(text):
    """The hosts a go command was refused, each once, in order of first mention."""
    return list(dict.fromkeys(REFUSED.findall(text)))


def run_step(name, command, timeout):
    """Run one named step in the checkout; "" on success, else one line naming the failure."""
    try:
        result = launch.run(command, cwd=ROOT, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"{name} failed: {error}"
    if result.returncode == 0:
        return ""
    hosts = refused_hosts(result.stderr)
    # Named before the stderr tail, which a long signed download URL can fill.
    refused = f" (the network refuses {', '.join(hosts)}; allow it in the cloud environment)" if hosts else ""
    return f"{name} exit {result.returncode}{refused}: {result.stderr.strip()[-300:]}"


def provision(bindir):
    """Build whichever tool is missing; the failure lines of the steps that ran."""
    failures = []
    if shutil.which("lefthook") is None:
        failures.append(run_step("lefthook build", ["go", "build", "-C", LEFTHOOK_MODULE, "-mod=readonly", "-o",
                                                    str(bindir / "lefthook"), LEFTHOOK], INSTALL_TIMEOUT))
    if shutil.which("praetorctl") is None:
        failures.append(run_step("praetorctl build", ["go", "build", "-mod=readonly", "-o",
                                                      str(bindir / "praetorctl"), "./cmd/standardsctl"],
                                 BUILD_TIMEOUT))
    return [line for line in failures if line]


def bootstrap(environ):
    """The one status line for the session, or None outside a cloud session."""
    if environ.get("CLAUDE_CODE_REMOTE") != "true":
        return None
    if shutil.which("go") is None:
        return "no go toolchain; the engine hooks stay closed"
    if verification_off():
        return "module checksum verification is off; refusing to install, the engine hooks stay closed"
    bindir = target_dir(environ.get("PATH", ""))
    if bindir is None:
        return "no writable install directory on PATH; the engine hooks stay closed"
    bindir = PurePosixPath(bindir.as_posix())
    failures = provision(bindir)
    found = {name: shutil.which(name) for name in ("lefthook", "praetorctl")}
    missing = [name for name, path in found.items() if path is None]
    if not missing:
        # A fresh clone has no private state ledger, and the stop checkpoint refuses an unverified one (measured
        # 2026-10-19: "lstat .workingdir: no such file"); --if-absent never repairs a partial ledger.
        failures.append(run_step("state init", [found["praetorctl"], "state", "init", "--if-absent", "."],
                                 STATE_TIMEOUT))
    state = "ready" if not missing else "missing " + ", ".join(missing) + "; the engine hooks stay closed"
    return "; ".join([f"{state} in {bindir}", *[line for line in failures if line]])


def main(environ=os.environ):
    line = bootstrap(environ)
    if line is not None:
        sys.stdout.write(f"Praetor cloud session bootstrap: {line}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

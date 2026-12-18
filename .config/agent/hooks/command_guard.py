#!/usr/bin/env python3
"""Share Lefthook's command policy across compatible native before-tool hooks."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

if __name__ == "__main__":  # an uncaught import error exits 1, which a client reads as "go on"
    try:
        import runpy

        # This folder's own guard, run from its path: another checkout's helper_guard.py that
        # sys.path finds (PYTHONPATH) must never judge this one, and a missing file is a refusal.
        helper_guard = runpy.run_path(str(Path(__file__).resolve().with_name("helper_guard.py")))
        code = helper_guard["refusal"]("command_guard.py")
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

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / ".config/lefthook/scripts"))
from common import (
    SESSION_GIT_GRACE,
    HookBudget,
    HookError,
    launch,
    missing_tool_line,
    refuse_after,
    require_tool,
    session_root,
)

MAX_INPUT = 1024 * 1024
MAX_DIAGNOSTIC = 4096
PASSED = b"PRAETOR_COMMAND_POLICY_OK"
# Every client registers this guard with a 15 s timeout (.claude/settings.json,
# .gemini/settings.json, .codex/hooks.json) and lets the call through once it passes (see
# HookBudget). The checkout lookup and the shared job share GUARD_BUDGET; a step that overruns
# is stopped within 2 * SESSION_GIT_GRACE (the job is killed outright), and GUARD_LIMIT refuses
# the call whatever the guard is still blocked on. What remains of the 15 s starts the
# interpreter. scripts/test_checkpoint_hooks.py checks this arithmetic against each registration.
GUARD_BUDGET = 10
GUARD_JOB_TIMEOUT = 10
GUARD_STOP = 2 * SESSION_GIT_GRACE
GUARD_LIMIT = 12


def payload_cwd(payload: bytes):
    """Return the session cwd a native payload names; the shared job judges everything else."""
    try:
        value = json.loads(payload)
    except (RecursionError, UnicodeDecodeError, ValueError):
        return None
    return value.get("cwd") if isinstance(value, dict) else None


def say(text: str) -> None:
    """Write text to stderr, best effort: the exit 2 of a refused call never depends on it.

    A stderr that cannot take it (closed, so that sys.stderr is None, or a broken pipe) takes none,
    and the stream that failed is dropped (sys.stderr is None): left in place, an exception here
    would end the call with exit 1, which a client reads as "go on", and the flush at exit of its
    unwritten bytes with exit 120. Unlike helper_guard.py's say, the text is not cut or put on one
    line: the diagnostic of the shared job that rejected a call is the reason the agent reads, and
    it keeps its lines (at most MAX_DIAGNOSTIC bytes of it)."""
    try:
        sys.stderr.write(text)  # caveman:not-applicable untrusted-passthrough
        sys.stderr.flush()
    except (OSError, ValueError, AttributeError):
        sys.stderr = None


def overrun() -> int:
    """Say that the shared hook policy gave no answer in time; return 2, a refused call."""
    say(f"Praetor: shared hook policy gave no answer within {GUARD_LIMIT} s; call refused.\n")
    return 2


def check_job(payload: bytes, job: str, marker: bytes) -> int:
    """Return blocking exit code 2 for every failed or unavailable check."""
    if not payload or len(payload) > MAX_INPUT:
        say("Praetor: missing or oversized before-tool input.\n")
        return 2
    backstop = refuse_after(GUARD_LIMIT, overrun)
    try:
        return run_job(payload, job, marker, HookBudget(GUARD_BUDGET))
    finally:
        backstop.cancel()


def run_job(payload: bytes, job: str, marker: bytes, budget: HookBudget) -> int:
    """Run the shared job in the session's checkout; exit 2 unless it printed ``marker``."""
    try:
        require_tool("lefthook")
    except HookError as error:
        say(str(error) + "\n")
        return 2
    try:
        cwd = session_root(ROOT, payload_cwd(payload), budget)
        with tempfile.TemporaryFile() as output:
            result = launch.run(
                ["lefthook", "run", job, "--no-tty", "--no-auto-install"],
                cwd=cwd, input=payload, stdout=output, stderr=subprocess.STDOUT,
                timeout=budget.timeout(GUARD_JOB_TIMEOUT), check=False,
            )
            output.seek(0)
            diagnostic = output.read(MAX_DIAGNOSTIC)
            if result.returncode or marker not in diagnostic.splitlines():
                say("Praetor: shared hook policy rejected this tool call.\n"
                    + diagnostic.decode(errors="replace"))
                return 2
    except FileNotFoundError as error:
        diagnostic = (
            missing_tool_line("lefthook")
            if error.filename == "lefthook"
            else f"Praetor: shared hook policy unavailable: {error}"
        )
        say(diagnostic + "\n")
        return 2
    except (HookError, OSError, subprocess.TimeoutExpired) as error:
        say(f"Praetor: shared hook policy unavailable: {error}\n")
        return 2
    return 0


def check(payload: bytes) -> int:
    return check_job(payload, "agent-pre-tool", PASSED)


def main() -> int:
    return check(sys.stdin.buffer.read(MAX_INPUT + 1))


if __name__ == "__main__":
    sys.exit(main())

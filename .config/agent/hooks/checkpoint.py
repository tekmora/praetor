#!/usr/bin/env python3
"""Adapt the shared Lefthook checkpoint result to native agent lifecycle events."""

import hashlib
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / ".config/lefthook/scripts"))
# The tool events that record the worktrees a tool touched, and the marker a refused one leaves
# when helper_guard.py is the file that cannot load (mark_without_guard). HISS-19: these repeat
# helper_guard.py's RECORDING, SESSION_FOLDER, MARKER_SUFFIX, GIT_FILE_LIMIT, session_hash,
# pointed_directory, common_git_dir, leave_marker and read_payload with the standard library
# alone, because a guard that is missing or broken cannot be asked; test_checkpoint.py
# (test_the_adapter_leaves_the_marker_the_guard_leaves) runs both on the same payloads and holds
# the markers, their names and their touch equal.
RECORDING = ("PostToolUse", "AfterTool")
SESSION_FOLDER = ("praetor-checkpoint", "sessions")
MARKER_SUFFIX = ".incomplete"
GIT_FILE_LIMIT = 4096
MARKER_ATTEMPTS = 3
PAYLOAD_LIMIT = 1024 * 1024 + 1
# The error of a guard that cannot load is named on one line of at most DETAIL_LIMIT characters in
# all, the fixed text of the line included, read from at most DETAIL_SCAN of its text.
DETAIL_LIMIT = 300
DETAIL_SCAN = 1024


def one_line(text):
    """text on one printable line of at most DETAIL_LIMIT characters: line breaks and other
    non-printable characters are spaces, and runs of spaces are one, so the error of a guard that
    raises a long message with line breaks in it stays a bounded reason line."""
    shown = "".join(ch if ch.isprintable() else " " for ch in str(text)[:DETAIL_SCAN])
    return " ".join(shown.split())[:DETAIL_LIMIT]


def say(head, detail="", tail=""):
    """Write head, detail and tail to stderr as one line of at most DETAIL_LIMIT characters in all.

    head and tail are the fixed words and stay whole; detail (an error text) is put on one line
    (one_line) and cut to the room they leave. A stderr that cannot take the line (closed, so that
    sys.stderr is None, or a broken pipe) takes none, and nothing is raised: the exit 2 of the
    refusal never depends on it, and the stream that failed is dropped (sys.stderr is None) so that
    its flush at exit cannot fail again and end the process with exit 120. HISS-19: this repeats
    helper_guard.py's say with the standard library alone, for the call whose guard cannot load;
    test_checkpoint.py holds both equal."""
    room = max(0, DETAIL_LIMIT - len(head) - len(tail))
    line = (head + one_line(detail)[:room] + tail)[:DETAIL_LIMIT]
    try:
        sys.stderr.write(line + "\n")
        sys.stderr.flush()
    except (OSError, ValueError, AttributeError):
        sys.stderr = None


def say_text(text):
    """Write text to stderr as say does, best effort, but keep its lines and its length.

    The diagnostics of this adapter (the first 1000 characters of an error: the restore advice of a
    missing tool is one) must not be cut to the one 300-character line say writes. A stderr that
    cannot take the text takes none, and is dropped (sys.stderr is None) so that its flush at exit
    cannot end the call with exit 120, nor an exception with exit 1: the exit 2 stays."""
    try:
        sys.stderr.write(text)  # caveman:not-applicable untrusted-passthrough
        sys.stderr.flush()
    except (OSError, ValueError, AttributeError):
        sys.stderr = None


def read_payload(timeout=2):
    """The bytes descriptor 0 yields within timeout seconds, at most PAYLOAD_LIMIT of them."""
    received = bytearray()

    def consume():
        for _ in range(PAYLOAD_LIMIT):  # every read returns at least one byte before the end
            try:
                chunk = os.read(0, min(PAYLOAD_LIMIT - len(received), 64 * 1024))
            except (OSError, ValueError):
                return
            received.extend(chunk)
            if not chunk or len(received) >= PAYLOAD_LIMIT:
                return

    reader = threading.Thread(target=consume, daemon=True)
    reader.start()
    reader.join(timeout)
    return bytes(received)


def pointed_directory(file, prefix):
    """The directory file names after prefix, as Git reads a pointer file, or None."""
    try:
        with open(file, "rb") as stream:
            raw = stream.read(GIT_FILE_LIMIT + 1)
    except OSError:
        return None
    if len(raw) > GIT_FILE_LIMIT:
        return None
    text = os.fsdecode(raw).rstrip("\r\n")
    start = len(prefix)
    path = text[start:] if text.startswith(prefix) else ""
    if "\0" in path:
        # Path.resolve raises for a NUL on POSIX and not on Windows: refuse it by name on both.
        raise ValueError(f"{file.name} names a path with a NUL byte")
    return (file.parent / path).resolve() if path else None


def common_git_dir(checkout):
    """The Git directory every worktree of checkout's repository shares, or None."""
    dotgit = checkout / ".git"
    if dotgit.is_dir():
        return dotgit.resolve()
    own = pointed_directory(dotgit, "gitdir: ") if dotgit.is_file() else None
    if own is None:
        return None
    # Git takes its own directory for the shared one only when commondir is absent: a commondir it
    # cannot read (unreadable, oversized, empty) names no directory, so the caller reports the
    # marker it cannot write instead of leaving it under own, where Stop never looks.
    commondir = own / "commondir"
    if not os.path.lexists(commondir):
        return own
    return pointed_directory(commondir, "")


def marker_path(document):
    """The marker file of the session a refused tool event names, or None for any other call."""
    if document.get("hook_event_name") not in RECORDING:
        return None
    for key in ("session_id", "conversationId"):
        value = document.get(key)
        if isinstance(value, str) and value.strip():
            try:
                digest = hashlib.sha256(value.strip().encode("utf-8")).hexdigest()[:16]
            except UnicodeEncodeError:  # a lone surrogate names no record the evaluator reads
                return None
            git_dir = common_git_dir(ROOT)
            if git_dir is None:
                raise OSError("no Git directory found")
            return git_dir.joinpath(*SESSION_FOLDER) / (digest + MARKER_SUFFIX)
    return None


def leave_marker(path):
    """Create the empty file at path and touch it; a touch that finds it claimed starts again.
    Returns whether one of the attempts created the file (helper_guard.leave_marker, kept in step)."""
    created = False
    for _ in range(MARKER_ATTEMPTS):
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            created = True
        except FileExistsError:
            pass
        try:
            os.utime(path, None)
        except FileNotFoundError:
            continue
        return created
    raise OSError("the marker was claimed again and again")


def mark_without_guard():
    """Leave the incomplete-record marker of a refused tool event without helper_guard.py.

    The guard leaves it for every refusal it answers (mark_incomplete); when the guard itself is
    missing or broken the call is refused here, before checkpoint.py records the worktree the
    tool touched, and a stop after the repair would trust a record that misses it. This reads
    the payload (at most 1 MiB, 2 seconds) and leaves the same empty, touched marker, with the
    standard library alone. Anything that stops it is said on stderr; the refusal stands. A symlink
    loop in the .git pointer path raises OSError from Python 3.13 and RuntimeError before it."""
    try:
        document = json.loads(read_payload().decode("utf-8"))
        path = marker_path(document if isinstance(document, dict) else {})
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            leave_marker(path)
    except (OSError, ValueError, RecursionError, RuntimeError) as error:
        say("Praetor: checkpoint ownership marker not written: ", error)


if __name__ == "__main__":  # an uncaught import error exits 1, which a client reads as "go on"
    try:
        import runpy

        # This folder's own guard, run from its path: another checkout's helper_guard.py that
        # sys.path finds (PYTHONPATH) must never judge this one, and a missing file is a refusal.
        helper_guard = runpy.run_path(str(Path(__file__).resolve().with_name("helper_guard.py")))
        code = helper_guard["refusal"]("checkpoint.py")
    except (Exception, SystemExit) as error:  # noqa: BLE001  a guard that cannot load names no helper
        say("Praetor: helper_guard.py missing or unusable (", error,
            "); call refused. Rerun praetorctl adopt.")
        mark_without_guard()
        code = 2
    if code is not None:
        sys.exit(code)
from common import (
    HookBudget,
    HookError,
    prepare_checkpoint_session,
    refuse_after,
    require_tool,
    run_bounded,
    session_root,
)
from checkpoint_session import MAX_WORKTREES, SESSION_ENV, _write_session_record, session_hash_for

__all__ = ["MAX_WORKTREES", "_write_session_record", "session_hash_for"]

LIMIT = 1024 * 1024
MARKER = "PRAETOR_CHECKPOINT_RESULT="
STATE_MARKER = "PRAETOR_STATE_RESULT="
EVENTS = {"Stop", "PostToolUse", "AfterAgent", "AfterTool"}
STOPPING = {"Stop", "AfterAgent"}
# Every client registers this adapter with a 60 s timeout (.claude/settings.json,
# .gemini/settings.json, .codex/hooks.json) and lets the event through once it passes (see
# HookBudget). The checkout lookup, the state job and the checkpoint job share HOOK_BUDGET. A
# job that overruns gets JOB_GRACE to stop, which outlasts the praetor CLI's own 5 s wait for
# the Git commands it runs (see STOP_GRACE), and as long again to be reaped. HOOK_LIMIT answers
# for the adapter whatever it is still blocked on. What remains of the 60 s starts the
# interpreter. scripts/test_checkpoint_hooks.py checks this arithmetic against each registration.
HOOK_BUDGET = 42
STATE_TIMEOUT = 20
CHECKPOINT_TIMEOUT = 30
JOB_GRACE = 6
HOOK_STOP = 2 * JOB_GRACE
HOOK_LIMIT = 55
ANSWERED = threading.Lock()


def verify_state(root=ROOT, budget=None):
    """Require a fresh existing ledger; Stop must not silently perform its upkeep."""
    budget = HookBudget(HOOK_BUDGET) if budget is None else budget
    require_tool("lefthook")
    raw = run_bounded(
        ["lefthook", "run", "agent-state-stop", "--no-tty", "--no-auto-install"],
        cwd=root,
        timeout=budget.timeout(STATE_TIMEOUT),
        max_output=LIMIT,
        grace=JOB_GRACE,
    )
    rows = [
        line.removeprefix(STATE_MARKER)
        for line in raw.decode().splitlines()
        if line.startswith(STATE_MARKER)
    ]
    if len(rows) != 1:
        raise ValueError("shared state job returned no unique execution result")
    report = json.loads(rows[0])
    if (
        not isinstance(report, dict)
        or type(report.get("schema_version")) is not int
        or report["schema_version"] != 1
        or report.get("verified") is not True
    ):
        raise ValueError("shared state job did not verify ledger freshness")


def checkpoint(event, root=ROOT, budget=None, env=None):
    """Require execution of the configured shared job, not just exit zero."""
    budget = HookBudget(HOOK_BUDGET) if budget is None else budget
    require_tool("lefthook")
    cmd_env = dict(os.environ)
    if env:
        cmd_env.update(env)
    raw = run_bounded(
        [
            "lefthook",
            "run",
            "agent-checkpoint-" + event,
            "--no-tty",
            "--no-auto-install",
        ],
        cwd=root,
        timeout=budget.timeout(CHECKPOINT_TIMEOUT),
        max_output=LIMIT,
        grace=JOB_GRACE,
        env=cmd_env,
    )
    rows = [
        line.removeprefix(MARKER)
        for line in raw.decode().splitlines()
        if line.startswith(MARKER)
    ]
    if len(rows) != 1:
        raise ValueError("shared checkpoint job returned no unique execution result")
    report = json.loads(rows[0])
    if (
        not isinstance(report, dict)
        or report.get("schema_version") != 1
        or type(report.get("enabled")) is not bool
        or type(report.get("due")) is not bool
        or not isinstance(report.get("actions"), list)
        or len(report["actions"]) > 16
        or not all(
            isinstance(item, str) and len(item) <= 1024 for item in report["actions"]
        )
        or (
            report.get("deferred") is True
            and (
                report["due"]
                or report["actions"]
                or not isinstance(report.get("deferral"), str)
                or not report["deferral"]
            )
        )
    ):
        raise ValueError("shared checkpoint job returned an invalid result")
    if report["due"] and not report["actions"]:
        raise ValueError("due checkpoint has no actionable disposition")
    return report


def blocked(reason, active):
    """One continuation can reconcile the checkpoint; repeat failure stays explicit."""
    if active:
        return {
            "continue": False,
            "stopReason": "Checkpoint blocked: " + reason,
            "systemMessage": "Checkpoint remains incomplete: " + reason,
        }
    return {"decision": "block", "reason": reason}


def feedback(name, active, reason):
    """Block a stopping event; annotate a tool event, whose tool has already run."""
    if name in STOPPING:
        return blocked(reason, active)
    return {"hookSpecificOutput": {"hookEventName": name, "additionalContext": reason}}


def lifecycle_event(payload):
    """Return the validated event name and whether a stop hook already continued once."""
    if not isinstance(payload, dict):
        raise TypeError("hook input must be an object")
    name = payload.get("hook_event_name")
    if not isinstance(name, str) or name not in EVENTS:
        raise ValueError("expected Stop, PostToolUse, AfterAgent or AfterTool event")
    if type(payload.get("stop_hook_active", False)) is not bool:
        raise ValueError("stop_hook_active must be a boolean")
    return name, payload.get("stop_hook_active", False)


def _prepare_session(payload, root, budget, stopping):
    """Prepare session record and environment variable for checkpoint."""
    try:
        session_hash = prepare_checkpoint_session(payload, root, budget, stopping)
    except (HookError, OSError, ValueError) as error:
        say_text("Praetor checkpoint adapter: " + str(error)[:1000] + "\n")
        return None
    return {SESSION_ENV: session_hash} if session_hash else None


def respond(payload, budget=None):
    name, active = lifecycle_event(payload)
    budget = HookBudget(HOOK_BUDGET) if budget is None else budget
    stopping = name in STOPPING
    try:
        root = session_root(ROOT, payload.get("cwd"), budget)
    except HookError as error:
        return feedback(
            name,
            active,
            "Praetor checkpoint could not be verified: " + str(error)[:1000],
        )
    session_env = _prepare_session(payload, root, budget, stopping)
    if stopping:
        try:
            verify_state(root, budget)
        except (HookError, OSError, ValueError, subprocess.TimeoutExpired) as error:
            reason = (
                "Praetor state could not be verified: "
                + str(error)[:1000]
                + ". Inspect and repair the existing ledger, run praetorctl state "
                "sync ., then retry; do not report completion while state is unverified."
            )
            return blocked(reason, active)
    try:
        report = checkpoint(
            "stop" if stopping else "tool", root, budget, env=session_env
        )
        if (
            report.get("deferred") is True
        ):  # a detached job that cannot publish: printed, never a block
            return {
                "systemMessage": "Praetor checkpoint deferred: " + report["deferral"]
            }
        if not report["enabled"] or not report["due"]:
            return {}
        reason = (
            "Praetor checkpoint due: "
            + "; ".join(report["actions"])
            + ". Review and stage only task-owned public changes; run required "
            "verification and normal signed-off commits/pushes. Reuse an existing "
            "PR or create a draft for the exact pushed branch. Preserve unrelated "
            "and private files. Report a concrete blocker if this cannot complete."
        )
    except (HookError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        reason = "Praetor checkpoint could not be verified: " + str(error)[:1000]
    return feedback(name, active, reason)


def answer(result):
    """Print the adapter's one response; False when the backstop already printed it."""
    if not ANSWERED.acquire(blocking=False):
        return False
    print(json.dumps(result), flush=True)  # caveman:not-applicable structured-protocol
    return True


def overrun(payload):
    """The backstop's response: the event stays unverified, blocking a stop."""
    try:
        name, active = lifecycle_event(payload)
    except (TypeError, ValueError):
        return None  # respond() rejects this input itself, long before the limit.
    reason = (
        f"Praetor checkpoint adapter gave no answer within {HOOK_LIMIT} s; the "
        "checkpoint is unverified. Retry once the host responds again."
    )
    return 0 if answer(feedback(name, active, reason)) else None


def main():
    """Read lifecycle event from stdin, dispatch hook handler, and return status code."""
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if not raw or len(raw) > LIMIT:
            raise ValueError("missing or oversized lifecycle input")
        payload = json.loads(raw)
        require_tool("lefthook")
        backstop = refuse_after(HOOK_LIMIT, lambda: overrun(payload))
        try:
            result = respond(payload, HookBudget(HOOK_BUDGET))
        finally:
            backstop.cancel()
        if not answer(result):
            backstop.join(
                HOOK_STOP
            )  # The backstop is printing; let it finish and exit.
        return 0
    except (HookError, OSError, TypeError, ValueError) as error:
        say_text("Praetor checkpoint adapter: " + str(error)[:1000] + "\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Adapt the shared Lefthook checkpoint result to native agent lifecycle events."""

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / ".config/lefthook/scripts"))
# Appended, not inserted: this folder has a checkpoint.py and a checkpoint_scope.py of its own,
# and ``import checkpoint`` must keep finding the evaluators in the scripts folder.
sys.path.append(str(ROOT / ".config/agent/hooks"))
from command_guard import marker_rows
from common import (
    MAX_ACTION_LENGTH,
    MAX_CHECKPOINT_ACTIONS,
    MAX_WORKTREES,
    SESSION_ENV,
    HookBudget,
    HookError,
    _write_session_record,
    list_for_other_checkout,
    prepare_checkpoint_session,
    refuse_after,
    require_tool,
    run_bounded,
    session_hash_for,
    session_root,
)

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
JOB_START_MARGIN = 0.5
JOB_GRACE = 6
HOOK_STOP = 2 * JOB_GRACE
HOOK_LIMIT = 55
ANSWERED = threading.Lock()


def _job_report(raw, marker, job):
    """Read the single execution result among the shared job's output lines."""
    raw.decode()  # Output that is no UTF-8 text stays refused, wherever the bytes sit.
    rows = marker_rows(raw, marker.encode())
    if len(rows) != 1:
        raise ValueError(f"shared {job} job returned no unique execution result")
    return json.loads(rows[0].decode())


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
    report = _job_report(raw, STATE_MARKER, "state")
    if (
        not isinstance(report, dict)
        or type(report.get("schema_version")) is not int
        or report["schema_version"] != 1
        or report.get("verified") is not True
    ):
        raise ValueError("shared state job did not verify ledger freshness")


def _valid_actions(actions):
    """Keep the shared job's action count and each message within the protocol limits."""
    return (
        isinstance(actions, list)
        and len(actions) <= MAX_CHECKPOINT_ACTIONS
        and all(isinstance(item, str) and len(item) <= MAX_ACTION_LENGTH for item in actions)
    )


def _valid_deferral(report):
    """A deferred job must explain why it has no outstanding actions."""
    if report.get("deferred") is not True:
        return True
    return (
        not report["due"]
        and not report["actions"]
        and isinstance(report.get("deferral"), str)
        and bool(report["deferral"])
    )


def checkpoint(event, root=ROOT, budget=None, env=None):
    """Require execution of the configured shared job, not just exit zero."""
    budget = HookBudget(HOOK_BUDGET) if budget is None else budget
    require_tool("lefthook")
    cmd_env = dict(os.environ)
    if env:
        cmd_env.update(env)
    start_ns = time.time_ns()
    timeout = budget.timeout(CHECKPOINT_TIMEOUT)
    if event == "stop":
        grant = timeout - JOB_START_MARGIN
        if grant <= 0:
            raise HookError("checkpoint budget spent before job startup")
        cmd_env["PRAETOR_CHECKPOINT_BUDGET"] = str(grant)
        end_ns = start_ns + int(grant * 1_000_000_000)
        cmd_env["PRAETOR_CHECKPOINT_DEADLINE_MS"] = str(end_ns // 1_000_000)
    raw = run_bounded(
        [
            "lefthook",
            "run",
            "agent-checkpoint-" + event,
            "--no-tty",
            "--no-auto-install",
        ],
        cwd=root,
        timeout=timeout,
        max_output=LIMIT,
        grace=JOB_GRACE,
        env=cmd_env,
    )
    return _checkpoint_report(raw)


def _checkpoint_report(raw):
    """Decode the unique result marker and validate the stop disposition."""
    report = _job_report(raw, MARKER, "checkpoint")
    if (
        not isinstance(report, dict)
        or report.get("schema_version") != 1
        or type(report.get("enabled")) is not bool
        or type(report.get("due")) is not bool
        or not _valid_actions(report.get("actions"))
        or not _valid_deferral(report)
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
    """Prepare the session record and the job's session variable.

    The variable is empty when there is no session to judge by, so that a value the client was
    started with never takes its place.
    """
    try:
        session_hash = prepare_checkpoint_session(payload, root, budget, stopping)
        # A linked checkout can carry an older evaluator, which reads the list alone. Without
        # a list of every owned worktree it gets no session, and judges by recent activity.
        if session_hash and stopping and root != ROOT:
            if not list_for_other_checkout(root, session_hash, budget):
                session_hash = ""
    except (HookError, OSError, ValueError) as error:
        print("Praetor checkpoint adapter: " + str(error)[:1000], file=sys.stderr)
        session_hash = ""
    return {SESSION_ENV: session_hash}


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
        print("Praetor checkpoint adapter: " + str(error)[:1000], file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

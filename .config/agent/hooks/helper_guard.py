"""Name the helper scripts a hook call lacks, before the call imports them.

Every script a client starts under .config/agent/hooks/ (except praetor_hook.py, which stands
alone) imports helpers from .config/lefthook/scripts: launch.py starts every process,
checkpoint_session.py owns the session records and common.py bounds the work between them. An
import error that nothing catches exits 1, which a client reads as "go on", so a partial
installation would let the guarded call through. Each script's entry block puts its own folder
first on sys.path, calls refusal() before its own imports and exits with the code it returns;
an exception of any kind before or inside that call refuses the call with exit 2 as well. This
library never exits.

A refused stop must not trap the agent: a client that reads exit 2 as "continue the turn"
stops again after the next turn, so the refusal of a repeated stop is the halt that
praetor_hook.py gives (refusal there), and only the first one blocks.
"""

import importlib
import json
import sys
from pathlib import Path

HOOKS = Path(__file__).resolve().parent
SCRIPTS = HOOKS.parents[1] / "lefthook" / "scripts"
# Imported in dependency order: common.py imports the other two.
HELPERS = ("launch", "checkpoint_session", "common")
# The one helper that sits beside the scripts: codex_pre_tool.py and checkpoint_scope.py ask for it.
FOLDERS = {"command_guard": HOOKS}
# What the hook scripts take from a helper beyond the import itself: a file cut short, or empty,
# imports cleanly and still lacks these. test_checkpoint.py checks that every name the hook
# scripts import from a helper is listed.
CALLS = {
    "launch": ("run", "popen"),
    "checkpoint_session": (
        "prepare_checkpoint_session",
        "session_hash_for",
        "_write_session_record",
    ),
    "common": (
        "HookBudget",
        "HookError",
        "clean_env",
        "missing_tool_line",
        "prepare_checkpoint_session",
        "refuse_after",
        "require_tool",
        "resolved_relative_to",
        "run_bounded",
        "session_root",
    ),
    "command_guard": ("check", "check_job", "main"),
}
VALUES = {
    "checkpoint_session": (
        "MAX_WORKTREES",
        "SESSION_ENV",
        "SESSION_GIT_GRACE",
        "SESSION_GIT_OUTPUT",
        "SESSION_GIT_TIMEOUT",
    ),
    "common": ("LEFTHOOK", "LEFTHOOK_MODULE", "SESSION_GIT_GRACE", "launch"),
}
REFUSED = 2
DETAIL_LIMIT = 300
# The events checkpoint.py serves as a stop (its STOPPING).
STOPPING = ("Stop", "AfterAgent")


def unusable_reason(name):
    """Why the helper called name cannot serve a hook, or "" when it can."""
    # The file itself must be there: another module of the same name on sys.path is no helper.
    if not (FOLDERS.get(name, SCRIPTS) / f"{name}.py").is_file():
        return "file not found"
    try:
        module = importlib.import_module(name)
    # An unreadable helper raises whatever its text raises, and SystemExit would end the hook
    # with the exit code of the helper's own choosing: each one means the call is not served.
    except (Exception, SystemExit) as error:  # noqa: BLE001  the refusal below names the error
        return f"{type(error).__name__}: {error}"[:DETAIL_LIMIT]
    problems = [f"no {item}" for item in VALUES.get(name, ()) if not hasattr(module, item)]
    problems += [f"{item} is not callable" for item in CALLS.get(name, ())
                 if not callable(getattr(module, item, None))]
    if not problems and name == "launch":
        problems.append(importlib.import_module("praetor_hook").smoke(module))
    return ", ".join(problem for problem in problems if problem)[:DETAIL_LIMIT]


def stopping(payload):
    """Whether the payload (bytes) names an event that ends a turn."""
    try:
        document = json.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError):
        return False
    return isinstance(document, dict) and document.get("hook_event_name") in STOPPING


def answer(line):
    """The exit code of a call refused with line: 2, or 0 after the halt a repeated stop gets.

    The payload is read here, after the refusal is certain: the script never reads it. The
    forms are praetor_hook.py's own (refusal): the native clients read exit 2 and stderr, and a
    stop that already continued once is ended by continue:false, so the turn cannot loop."""
    try:
        praetor_hook = importlib.import_module("praetor_hook")
        payload = praetor_hook.drain(praetor_hook.read_stdin)
        event = "stop" if stopping(payload) else "pre-tool"
        body, code = praetor_hook.refusal(("claude", event), payload, line)
        praetor_hook.emit(body)
    except Exception:  # noqa: BLE001  a refusal that cannot read its payload is still a refusal
        return REFUSED
    return code


def refuse(script, name, reason):
    """Say on stderr which helper the call lacks and why; the exit code the call ends with."""
    line = f"{script}: hook helper {name}.py missing or unusable ({reason})"
    sys.stderr.write(f"Praetor: {line}; call refused. Rerun praetorctl adopt.\n")
    sys.stderr.flush()
    return answer(line + "; call refused")


def refusal(script, *siblings):
    """None when every helper imports and serves; else the exit code the refused call ends with.

    script is the file name of the caller, for the reason line; siblings name modules of this
    folder the script imports as well (command_guard)."""
    for folder in (SCRIPTS, HOOKS):
        if str(folder) not in sys.path:
            sys.path.insert(0, str(folder))
    for name in (*HELPERS, *siblings):
        reason = unusable_reason(name)
        if reason:
            return refuse(script, name, reason)
    return None

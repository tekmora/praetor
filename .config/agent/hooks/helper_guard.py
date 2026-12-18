"""Name the helper scripts a hook call lacks, before the call imports them.

Every script a client starts under .config/agent/hooks/ (except praetor_hook.py, which stands
alone) imports helpers from .config/lefthook/scripts: launch.py starts every process,
checkpoint_session.py owns the session records and common.py bounds the work between them. An
import error that nothing catches exits 1, which a client reads as "go on", so a partial
installation would let the guarded call through. Each script's entry block calls refusal() before
its own imports and exits with the code it returns; an exception of any kind before or inside
that call refuses the call with exit 2 as well. refusal() puts this checkout's two script folders
first on sys.path, whatever PYTHONPATH holds or the interpreter left off, and takes each helper
only from the file of this checkout it named: a module of the same name from anywhere else, or
one that was imported before the guard ran, is a refusal. This library never exits.

A refused stop must not trap the agent: a client that reads exit 2 as "continue the turn"
stops again after the next turn, so the refusal of a repeated stop is the halt that
praetor_hook.py gives (refusal there), and only the first one blocks. When praetor_hook.py is the
file this checkout cannot serve, the guard gives the same halt line itself (answer_alone).
"""

import importlib
import json
import os
import sys
import threading
from pathlib import Path

HOOKS = Path(__file__).resolve().parent
SCRIPTS = HOOKS.parents[1] / "lefthook" / "scripts"
# Imported in dependency order: praetor_hook.py judges the smoke call of launch.py and gives every
# refusal its answer, and common.py imports the other two.
HELPERS = ("praetor_hook", "launch", "checkpoint_session", "common")
# The helpers that sit beside the scripts: codex_pre_tool.py and checkpoint_scope.py ask for
# command_guard, and this guard asks for praetor_hook.
FOLDERS = {"command_guard": HOOKS, "praetor_hook": HOOKS}
# What the hook scripts take from a helper beyond the import itself: a file cut short, or empty,
# imports cleanly and still lacks these. test_checkpoint.py checks that every name the hook
# scripts import from a helper is listed.
CALLS = {
    "launch": ("popen", "run", "taskkill"),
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
    "praetor_hook": ("drain", "emit", "read_stdin", "refusal", "smoke"),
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
# What answer_alone reads of the payload: the bound praetor_hook.py drains, one more byte than the
# largest payload it keeps, in reads of one pipe buffer, and how long the read may take.
PAYLOAD_LIMIT = 1024 * 1024 + 1
PAYLOAD_CHUNK = 64 * 1024
PAYLOAD_TIMEOUT = 2


def pin(folder):
    """Put folder first on sys.path, ahead of whatever PYTHONPATH holds.

    An entry for it that sits further back is taken out first, so no other folder stands between
    it and the front; -P, -I and PYTHONSAFEPATH leave it off, and this puts it on."""
    sys.path[:] = [entry for entry in sys.path if entry != str(folder)]
    sys.path.insert(0, str(folder))


def pin_paths():
    """Put both of this checkout's script folders first on sys.path.

    load() puts the folder of the helper it imports ahead of the other, so a same-named file in
    the other folder never outranks the helper; this leaves both ahead of PYTHONPATH for the
    script's own imports, which find every helper in sys.modules by then."""
    for folder in (HOOKS, SCRIPTS):
        pin(folder)


def load(name):
    """(module, "") for the helper called name, or (None, why) when this checkout cannot serve it.

    The file of this checkout must be there, and the import must come from that very file: a
    module of the same name from another folder of sys.path, or one that is in sys.modules
    already, is no helper."""
    folder = FOLDERS.get(name, SCRIPTS)
    file = folder / f"{name}.py"
    if not file.is_file():
        return None, "file not found"
    pin(folder)
    try:
        module = importlib.import_module(name)
        origin = Path(module.__file__).resolve()
        wanted = file.resolve()
    # An unreadable helper raises whatever its text raises, and SystemExit would end the hook
    # with the exit code of the helper's own choosing: each one means the call is not served.
    except (Exception, SystemExit) as error:  # noqa: BLE001  the refusal below names the error
        return None, f"{type(error).__name__}: {error}"[:DETAIL_LIMIT]
    if origin != wanted:
        return None, f"imported from {origin}, not from {wanted}"[:DETAIL_LIMIT]
    return module, ""


def smoke_reason(module):
    """Why module (launch) cannot start a process, by the smoke call of this checkout's launcher."""
    launcher, reason = load("praetor_hook")
    return f"praetor_hook.py: {reason}" if launcher is None else launcher.smoke(module)


def unusable_reason(name):
    """Why the helper called name cannot serve a hook, or "" when it can."""
    module, reason = load(name)
    if module is None:
        return reason
    problems = [f"no {item}" for item in VALUES.get(name, ()) if not hasattr(module, item)]
    problems += [f"{item} is not callable" for item in CALLS.get(name, ())
                 if not callable(getattr(module, item, None))]
    if not problems and name == "launch":
        problems.append(smoke_reason(module))
    return ", ".join(problem for problem in problems if problem)[:DETAIL_LIMIT]


def payload_document(payload):
    """The JSON object the payload (bytes) holds, or {} when it is anything else."""
    try:
        document = json.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError):
        return {}
    return document if isinstance(document, dict) else {}


def stopping(payload):
    """Whether the payload (bytes) names an event that ends a turn."""
    return payload_document(payload).get("hook_event_name") in STOPPING


def read_payload(limit=PAYLOAD_LIMIT, timeout=PAYLOAD_TIMEOUT):
    """The bytes descriptor 0 yields within timeout seconds, at most limit of them.

    The read runs on a daemon thread, so a client that holds stdin open cannot hold the hook; what
    arrived so far is returned. os.read holds no buffer lock (praetor_hook.py read_stdin)."""
    received = bytearray()

    def consume():
        """Read until the end of the input, the limit or an unreadable descriptor."""
        for _ in range(limit):  # every read returns at least one byte before the end
            try:
                chunk = os.read(0, min(limit - len(received), PAYLOAD_CHUNK))
            except (OSError, ValueError):
                return
            received.extend(chunk)
            if not chunk or len(received) >= limit:
                return

    reader = threading.Thread(target=consume, daemon=True)
    reader.start()
    reader.join(timeout)
    return bytes(received)


def answer_alone(line):
    """The exit code of a call refused with line when praetor_hook.py cannot give the answer.

    The exit code is 2, as for any refused call, and 0 for a stop that already continued once:
    the client then reads continue:false and ends the turn, in praetor_hook.py's own halt form, so
    a checkout without a usable launcher cannot trap the agent in a stop loop."""
    try:
        document = payload_document(read_payload())
        if document.get("hook_event_name") not in STOPPING or document.get("stop_hook_active") is not True:
            return REFUSED
        halt = {"continue": False, "stopReason": line, "systemMessage": line}
        body = json.dumps(halt, separators=(",", ":")) + "\n"
        sys.stdout.write(body)  # caveman:not-applicable structured-protocol
        sys.stdout.flush()
    except (OSError, ValueError):
        return REFUSED
    return 0


def answer(line):
    """The exit code of a call refused with line: 2, or 0 after the halt a repeated stop gets.

    The payload is read here, after the refusal is certain: the script never reads it. The
    forms are praetor_hook.py's own (refusal): the native clients read exit 2 and stderr, and a
    stop that already continued once is ended by continue:false, so the turn cannot loop."""
    # The launcher of this checkout alone answers: a refusal that another module formed could
    # read as an approval.
    praetor_hook, _ = load("praetor_hook")
    if praetor_hook is None:
        return answer_alone(line)
    try:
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
    pin_paths()
    for name in (*HELPERS, *siblings):
        reason = unusable_reason(name)
        if reason:
            return refuse(script, name, reason)
    return None

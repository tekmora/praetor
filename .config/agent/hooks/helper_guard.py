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
file this checkout cannot serve (missing, broken, empty or cut short), the guard gives the same
halt line itself (answer_alone).

A refused tool event (PostToolUse, AfterTool) exits before checkpoint.py records the worktree the
tool touched, and a stop that reads that session's record afterwards would take the gap for an
owned set: the refusal leaves an empty marker beside the session's record (mark_incomplete), and
the stop judges every recent worktree while the marker stands (checkpoint.py INCOMPLETE_SUFFIX).

A refusal that leaves the dispatch receipt of a Claude Agent launch unrun (PostToolUse of the Agent
tool: praetor_hook.py or launch.py unusable) says so: the receipt is where the engine compares the
launch prompt with the read-only projection, so the launch is unchecked and the parent is told to
stop an agent whose brief asked for read-only work (unchecked_launch).
"""

import hashlib
import importlib
import json
import os
import sys
import threading
from pathlib import Path

HOOKS = Path(__file__).resolve().parent
SCRIPTS = HOOKS.parents[1] / "lefthook" / "scripts"
# The checkout these hook scripts belong to, whose Git directory holds the session records.
CHECKOUT = HOOKS.parents[2]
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
# The helpers the dispatch receipt of the engine needs: without either, praetorctl is never asked.
RECEIPT_HELPERS = ("praetor_hook", "launch")
# The launched agent's name in the unchecked-launch line, cut to this many characters.
LABEL_LIMIT = 80
# The events checkpoint.py serves as a stop (its STOPPING).
STOPPING = ("Stop", "AfterAgent")
# The tool events on which checkpoint.py records the worktrees a tool touched, and what the marker
# of a refused one is called and holds: the suffix is the evaluator's INCOMPLETE_SUFFIX, the folder
# and the 16 hex characters of the session hash are the ones checkpoint_session.py writes the
# record under. test_checkpoint.py holds every spelling equal to the helpers', which this guard
# cannot import: any of them may be the one it refuses.
RECORDING = ("PostToolUse", "AfterTool")
SESSION_FOLDER = ("praetor-checkpoint", "sessions")
MARKER_SUFFIX = ".incomplete"
SESSION_HASH_LENGTH = 16
# How far the checkout lookup climbs, and the most it reads of the file that points a linked
# worktree at its Git directory.
CHECKOUT_DEPTH = 64
GIT_FILE_LIMIT = 4096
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


def lacking(name, module):
    """The reason fragments for what the hook scripts take from helper name and module lacks."""
    problems = [f"no {item}" for item in VALUES.get(name, ()) if not hasattr(module, item)]
    problems += [f"{item} is not callable" for item in CALLS.get(name, ())
                 if not callable(getattr(module, item, None))]
    return problems


def unusable_reason(name):
    """Why the helper called name cannot serve a hook, or "" when it can."""
    module, reason = load(name)
    if module is None:
        return reason
    problems = lacking(name, module)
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


def session_hash(document):
    """The 16 hex characters of the session the payload names, or "" when it names none.

    The same session checkpoint_session.py reads (session_id, else conversationId) and hashes
    (sha256, first 16 hex characters); the raw id is never stored."""
    for key in ("session_id", "conversationId"):
        value = document.get(key)
        if isinstance(value, str) and value.strip():
            return hashlib.sha256(value.strip().encode("utf-8")).hexdigest()[:SESSION_HASH_LENGTH]
    return ""


def pointed_directory(file, prefix):
    """The directory the first line of file names after prefix, or None; read at most GIT_FILE_LIMIT bytes."""
    try:
        with open(file, "rb") as stream:
            line = stream.read(GIT_FILE_LIMIT).decode("utf-8").splitlines()[0].strip()
    except (OSError, UnicodeDecodeError, IndexError):
        return None
    if not line.startswith(prefix) or not line[len(prefix):]:
        return None
    return (file.parent / line[len(prefix):]).resolve()


def common_git_dir(checkout):
    """The Git directory every worktree of checkout's repository shares, read from the files Git
    keeps (no process starts: Git itself may be what the call lacks), or None.

    A linked worktree's .git file names its own directory, and that directory's commondir file
    names the shared one."""
    dotgit = checkout / ".git"
    if dotgit.is_dir():
        return dotgit.resolve()
    own = pointed_directory(dotgit, "gitdir: ") if dotgit.is_file() else None
    if own is None:
        return None
    return pointed_directory(own / "commondir", "") or own


def mark_incomplete(document):
    """Leave the marker that the session's ownership record misses this refused tool event.

    An empty file named after the session beside its record, in the folder checkpoint_session.py
    already uses: the stop that reads the record afterwards judges every recent worktree
    (checkpoint.py), and clears the marker once none is due. A call that is no recording event, or
    names no session, leaves nothing; a marker that cannot be written is said on stderr."""
    digest = session_hash(document)
    if document.get("hook_event_name") not in RECORDING or not digest:
        return
    try:
        git_dir = common_git_dir(CHECKOUT)
        if git_dir is None:
            raise OSError("no Git directory found")
        folder = git_dir.joinpath(*SESSION_FOLDER)
        folder.mkdir(parents=True, exist_ok=True)
        os.close(os.open(folder / (digest + MARKER_SUFFIX), os.O_WRONLY | os.O_CREAT, 0o600))
    except OSError as error:
        sys.stderr.write(f"Praetor: checkpoint ownership marker not written: {error}"[:DETAIL_LIMIT] + "\n")
        sys.stderr.flush()


def launch_label(document):
    """The launched agent as a bounded, printable JSON string: its description, else its tool_use_id.

    The payload is the client's, so nothing in it reaches the line as it is: control characters and
    line breaks become spaces, the text is cut to LABEL_LIMIT characters, and JSON quotes it."""
    tool_input = document.get("tool_input")
    described = tool_input.get("description") if isinstance(tool_input, dict) else None
    for value in (described, document.get("tool_use_id")):
        if isinstance(value, str):
            text = " ".join("".join(ch if ch.isprintable() else " " for ch in value[:LABEL_LIMIT]).split())
            if text:
                return json.dumps(text)
    return json.dumps("unnamed")


def unchecked_launch(payload):
    """The line for a refused Claude Agent dispatch receipt (PostToolUse of the Agent tool), or "".

    The receipt compares the prompt the agent launched with against the rewritten read-only prompt;
    a refusal that leaves it unrun leaves that launch unchecked, and only the parent can stop an
    agent whose brief asked for read-only work without its projected context."""
    document = payload_document(payload)
    if document.get("hook_event_name") != "PostToolUse" or document.get("tool_name") != "Agent":
        return ""
    return (f"Praetor: launch of agent {launch_label(document)} unchecked against projected context; "
            "dispatch receipt not run. Brief asked read-only work: stop that agent, read-only "
            "projection possibly missing.")


def record_refusal(payload, receipt):
    """What a refused call leaves behind besides its exit code, from the payload it carried.

    A refused tool event never reaches checkpoint.py's ownership record: it leaves the marker
    (mark_incomplete). A refused dispatch receipt left its launch unchecked: the line on stderr
    says so; receipt is whether the refused helper is one the receipt needs (RECEIPT_HELPERS)."""
    mark_incomplete(payload_document(payload))
    line = unchecked_launch(payload) if receipt else ""
    if line:
        sys.stderr.write(line + "\n")
        sys.stderr.flush()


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


def answer_alone(line, receipt=False):
    """The exit code of a call refused with line when praetor_hook.py cannot give the answer.

    The exit code is 2, as for any refused call, and 0 for a stop that already continued once:
    the client then reads continue:false and ends the turn, in praetor_hook.py's own halt form, so
    a checkout without a usable launcher cannot trap the agent in a stop loop."""
    try:
        payload = read_payload()
        record_refusal(payload, receipt)
        document = payload_document(payload)
        if document.get("hook_event_name") not in STOPPING or document.get("stop_hook_active") is not True:
            return REFUSED
        halt = {"continue": False, "stopReason": line, "systemMessage": line}
        body = json.dumps(halt, separators=(",", ":")) + "\n"
        sys.stdout.write(body)  # caveman:not-applicable structured-protocol
        sys.stdout.flush()
    except (OSError, ValueError):
        return REFUSED
    return 0


def answer(line, receipt=False):
    """The exit code of a call refused with line: 2, or 0 after the halt a repeated stop gets.

    The payload is read here, after the refusal is certain: the script never reads it. The
    forms are praetor_hook.py's own (refusal): the native clients read exit 2 and stderr, and a
    stop that already continued once is ended by continue:false, so the turn cannot loop.
    receipt is whether the refused helper is one the dispatch receipt needs (record_refusal)."""
    # The launcher of this checkout alone answers: a refusal that another module formed could
    # read as an approval, and one that is empty or cut short cannot form any (the payload would
    # be read for nothing): either hands the answer to answer_alone, which reads it itself.
    praetor_hook, _ = load("praetor_hook")
    if praetor_hook is None or lacking("praetor_hook", praetor_hook):
        return answer_alone(line, receipt)
    try:
        payload = praetor_hook.drain(praetor_hook.read_stdin)
        record_refusal(payload, receipt)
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
    return answer(line + "; call refused", name in RECEIPT_HELPERS)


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

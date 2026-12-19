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
checkpoint.py leaves the same marker itself, with the standard library alone, when this file is
the one it cannot load (mark_without_guard there; test_checkpoint.py holds both writers equal).

The launcher that cannot run the release of a correlation row (praetor_hook.py: the abort of a
dispatch, the last return of an agent) asks this file to mark the row doomed (mark_doomed), so the
engine evicts it before an unrelated live agent's binding. A marker is left only for a row that
exists, and at most DOOMED_LIMIT of them stand, so a flood of calls cannot fill the store.

The dispatch receipt warning, which says a launch is unconfirmed, is the launcher's own
(praetor_hook.py). When praetor_hook.py is the file this guard refuses (missing, one that does not
import here, empty, cut short, or older than the names this guard asks for), the receipt row, which
runs the file directly and not through this import, may or may not have run: the guard says the
launch is unconfirmed and the receipt run unknown, in the launcher's own words (unchecked_launch),
never that it did not run, and the parent decides. A launch.py that only this guard refuses leaves
the receipt served: the guard says nothing then.

Every line the guard writes to stderr, and the reason of every halt, is one printable line of at
most DETAIL_LIMIT characters whose fixed words stay whole (fit); a stderr that cannot take a line
(closed, a broken pipe) takes none, and the answer of the call is never changed by it (say).
"""

import hashlib
import importlib
import itertools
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
# The helper the dispatch receipt row runs through: its refusal leaves the launch unconfirmed.
RECEIPT_HELPER = "praetor_hook"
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
    "command_guard": ("check", "check_job", "main", "say"),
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
# One line the guard writes, or halts with, is at most DETAIL_LIMIT characters in all, the fixed
# words included, read from at most DETAIL_SCAN characters of the text that varies (fit).
DETAIL_LIMIT = 300
DETAIL_SCAN = 1024
# The events checkpoint.py serves as a stop (its STOPPING).
STOPPING = ("Stop", "AfterAgent")
# The tool events on which checkpoint.py records the worktrees a tool touched, and what the marker
# of a refused one is called and holds: the suffix is the evaluator's INCOMPLETE_SUFFIX, the folder
# and the 16 hex characters of the session hash are the ones checkpoint_session.py writes the
# record under. test_checkpoint.py holds every spelling equal to the helpers' (and RECORDING to
# the adapter's EVENTS less STOPPING), which this guard cannot import: any of them may be the one
# it refuses.
RECORDING = ("PostToolUse", "AfterTool")
SESSION_FOLDER = ("praetor-checkpoint", "sessions")
MARKER_SUFFIX = ".incomplete"
SESSION_HASH_LENGTH = 16
MARKER_ATTEMPTS = 3
# The most it reads of the file that points a linked worktree at its Git directory.
GIT_FILE_LIMIT = 4096
# The correlation store of the engine below the shared Git directory, and the marker a refused
# release leaves in it for a row: doomed-<sha256 of client, session, id joined by NUL>.mark, the
# digest of the row's own name (internal/agenthook correlationName); the pairs are the launcher
# rows whose release frees a row, with the payload member that names it.
CORRELATION_FOLDER = ("praetor", "agenthook-correlations")
DOOMED_PREFIX = "doomed-"
DOOMED_SUFFIX = ".mark"
CORRELATION_ID_LIMIT = 1024
# A marker names a row that exists: <kind>-<the same digest>.json, one kind per state of a row.
ROW_KINDS = ("pending", "active", "delivered")
ROW_SUFFIX = ".json"
# At most as many markers as the engine keeps rows (MaxCorrelationEntries), counted over at most
# the entries the engine reads of its store (correlationScanLimit + correlationMarkerLimit).
DOOMED_LIMIT = 128
CORRELATION_READ_LIMIT = 2048
# The launched agent's name, and its agentId, in the unchecked-launch line are each cut to this many
# output characters once quoted (a backslash or a quote in it is escaped, and counts as two), from
# at most LABEL_SCAN characters of the payload's text (praetor_hook.py spells the same two): the
# line with both at their longest is under DETAIL_LIMIT, so no advice of it is ever cut off.
LABEL_LIMIT = 40
LABEL_SCAN = 1024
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
    (sha256, first 16 hex characters); the raw id is never stored. An id with no UTF-8 form (a
    lone surrogate, which JSON allows) names no record the evaluator could read: "" as well."""
    for key in ("session_id", "conversationId"):
        value = document.get(key)
        if isinstance(value, str) and value.strip():
            try:
                return hashlib.sha256(value.strip().encode("utf-8")).hexdigest()[:SESSION_HASH_LENGTH]
            except UnicodeEncodeError:
                return ""
    return ""


def pointed_directory(file, prefix):
    """The directory file names after prefix, as Git reads a pointer file, or None.

    Git takes the file less its trailing CR and LF as the path (read_gitfile_gently), so the path
    keeps every character, U+2028, a line break and the blanks that open it included, which
    splitlines() and strip() would cut. At most GIT_FILE_LIMIT bytes are read; a longer file is
    an incomplete read and names no path."""
    try:
        with open(file, "rb") as stream:
            raw = stream.read(GIT_FILE_LIMIT + 1)
    except OSError:
        return None
    if len(raw) > GIT_FILE_LIMIT:
        return None
    text = os.fsdecode(raw).rstrip("\r\n")
    path = text[len(prefix):] if text.startswith(prefix) else ""
    if "\0" in path:
        # Path.resolve raises for a NUL on POSIX and not on Windows: refuse it by name on both.
        raise ValueError(f"{file.name} names a path with a NUL byte")
    return (file.parent / path).resolve() if path else None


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
    # Git takes its own directory for the shared one only when commondir is absent: a commondir it
    # cannot read (unreadable, oversized, empty) names no directory, so the caller reports the
    # marker it cannot write instead of leaving it under own, where Stop never looks.
    commondir = own / "commondir"
    if not os.path.lexists(commondir):
        return own
    return pointed_directory(commondir, "")


def marker_note(subject, error):
    """Say on one stderr line that the marker of subject was not written, and why: the error text
    (a path with a line break in it) never splits the line."""
    say(f"Praetor: {subject} not written: ", error)


def leave_marker(path):
    """Create the empty file at path, and touch it when it stands.

    The stop that judges the session reads the marker's modification time first and keeps a marker
    touched since, so a refusal that lands while it judges is never lost. The stop claims the
    marker by renaming it before it clears it: a touch that then finds no file at path means the
    marker was claimed between the two calls, and a new one is left (at most MARKER_ATTEMPTS
    times). Returns whether one of the attempts created the file, not only touched it: a marker
    that stood when the caller looked may have been evicted since and come back from this call."""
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


def mark_incomplete(document):
    """Leave the marker that the session's ownership record misses this refused tool event.

    An empty file named after the session beside its record, in the folder checkpoint_session.py
    already uses: the stop that reads the record afterwards judges every recent worktree
    (checkpoint.py), and clears the marker once none is due. A call that is no recording event, or
    names no session, leaves nothing; a marker that cannot be written is said on stderr."""
    if document.get("hook_event_name") not in RECORDING:
        return
    digest = session_hash(document)
    if not digest:
        return
    try:
        git_dir = common_git_dir(CHECKOUT)
        if git_dir is None:
            raise OSError("no Git directory found")
        folder = git_dir.joinpath(*SESSION_FOLDER)
        folder.mkdir(parents=True, exist_ok=True)
        leave_marker(folder / (digest + MARKER_SUFFIX))
    except OSError as error:
        marker_note("checkpoint ownership marker", error)


def doomed_digest(client, session, identifier):
    """The hex digest in the name of the correlation row of client, session and identifier, or ""
    when one of them is no bounded nonempty text: no row can exist for it, and none is guessed."""
    parts = (client, session, identifier)
    try:
        encoded = [part.encode("utf-8") for part in parts if isinstance(part, str) and part.strip()]
    except UnicodeEncodeError:
        return ""
    if len(encoded) != len(parts) or any(len(part) > CORRELATION_ID_LIMIT for part in encoded):
        return ""
    return hashlib.sha256(b"\x00".join(encoded)).hexdigest()


def correlation_folder():
    """The correlation store of this checkout's repository, or None when there is none."""
    git_dir = common_git_dir(CHECKOUT)
    folder = None if git_dir is None else git_dir.joinpath(*CORRELATION_FOLDER)
    return folder if folder is not None and folder.is_dir() else None


def has_row(folder, digest):
    """Whether folder holds a correlation row, in any state, that the digest names."""
    return any((folder / f"{kind}-{digest}{ROW_SUFFIX}").is_file() for kind in ROW_KINDS)


def marker_count(folder):
    """How many doomed markers stand in folder, among at most CORRELATION_READ_LIMIT entries."""
    with os.scandir(folder) as entries:
        names = [entry.name for entry in itertools.islice(entries, CORRELATION_READ_LIMIT)]
    return sum(name.startswith(DOOMED_PREFIX) and name.endswith(DOOMED_SUFFIX) for name in names)


def mark_doomed(client, session, identifier, name):
    """Leave the doomed marker of the correlation row that client's session and identifier name.

    The row's release (the abort of a dispatch, the last return of an agent) did not run, so
    nothing holds the row; the engine evicts a doomed row before any other, and removes the marker
    with the row. name is the payload member that held identifier, for the note. A payload without
    a usable session_id or identifier gets no marker: no stable id names a row, and none is
    guessed. With no correlation store, or no row in it for the digest (released, evicted or
    never reserved), there is nothing to mark: a marker without a row only fills the store. At
    most DOOMED_LIMIT markers stand. A row with no marker finds the cap reached before it writes
    one and leaves none, so a full store is never written to and a refusal that says it did not
    mark never leaves a marker standing for a moment (several at once may each find room, and each
    one that then finds the cap passed takes its own new marker back, says so on stderr and
    returns False: none leaves the cap passed). A marker that stands already takes no new slot: it
    is refreshed (touched) and stands, whatever the count. Returns whether the marker stands once
    the call is done, read again after the count."""
    digest = doomed_digest(client, session, identifier)
    if not digest:
        marker_note("doomed correlation marker", f"the payload names no usable session_id and {name}")
        return False
    try:
        folder = correlation_folder()
        if folder is None or not has_row(folder, digest):
            return False
        marker = folder / (DOOMED_PREFIX + digest + DOOMED_SUFFIX)
        return mark_row(folder, marker)
    except OSError as error:
        marker_note("doomed correlation marker", error)
        return False


def mark_row(folder, marker):
    """Leave marker for its row in folder within the cap, and say whether it stands."""
    standing = marker.is_file()
    if not standing and marker_count(folder) >= DOOMED_LIMIT:
        marker_note("doomed correlation marker", f"{DOOMED_LIMIT} markers stand already")
        return False
    # A marker that stood may have been evicted with its row since, and another refusal may have
    # taken the slot: whatever standing said, a marker this call created counts against the cap.
    if leave_marker(marker) and marker_count(folder) > DOOMED_LIMIT:
        marker.unlink(missing_ok=True)
        marker_note("doomed correlation marker", f"{DOOMED_LIMIT} markers stand already")
        return False
    # Another refusal that found the cap passed takes its own marker back, which may be this one:
    # True is what the call leaves standing after the count, never what it left before it.
    return marker.is_file()


def record_refusal(payload, receipt=False):
    """What a refused call leaves behind besides its exit code, from the payload it carried.

    A refused tool event never reaches checkpoint.py's ownership record: it leaves the marker
    (mark_incomplete). A refused dispatch receipt that praetor_hook.py may not have run
    (receipt: the refused helper is praetor_hook, whatever is wrong with it) says its launch is
    unconfirmed. Nothing it does may cost the answer a repeated stop is owed, so an error of the
    marker is said and goes no further."""
    line = unchecked_launch(payload) if receipt else ""
    if line:
        say(line)  # caveman:not-applicable untrusted-passthrough
    try:
        mark_incomplete(payload_document(payload))
    except Exception as error:  # noqa: BLE001  a marker that cannot be left must not cost the halt
        marker_note("checkpoint ownership marker", f"{type(error).__name__}: {error}")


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


def halt_answer(line, payload):
    """The exit code of a call refused with line, from the payload (bytes) it carried.

    The exit code is 2, as for any refused call, and 0 for a stop that already continued once:
    the client then reads continue:false and ends the turn, in praetor_hook.py's own halt form, so
    a checkout without a usable launcher cannot trap the agent in a stop loop."""
    document = payload_document(payload)
    if document.get("hook_event_name") not in STOPPING or document.get("stop_hook_active") is not True:
        return REFUSED
    reason = fit(line)
    halt = {"continue": False, "stopReason": reason, "systemMessage": reason}
    body = json.dumps(halt, separators=(",", ":")) + "\n"
    try:
        write_utf8(sys.stdout, body)  # caveman:not-applicable structured-protocol
    except (OSError, ValueError):
        return REFUSED
    return 0


def answer_alone(line, receipt=False):
    """The exit code of a call refused with line when praetor_hook.py cannot give the answer: the
    guard reads the payload itself, records the refusal and halts a repeated stop (halt_answer).
    receipt is whether the refused helper is praetor_hook and does not load (record_refusal)."""
    payload = read_payload()
    record_refusal(payload, receipt)
    return halt_answer(line, payload)


def answer(line, receipt=False):
    """The exit code of a call refused with line: 2, or 0 after the halt a repeated stop gets.

    The payload is read here, after the refusal is certain: the script never reads it. The
    forms are praetor_hook.py's own (refusal): the native clients read exit 2 and stderr, and a
    stop that already continued once is ended by continue:false, so the turn cannot loop. A
    launcher that raises after it drained the payload leaves the payload read: the halt is formed
    from it here (halt_answer), because stdin is spent and exit 2 would block the repeated stop
    again. The refusal is recorded once, before either answer. receipt is whether the refused
    helper is praetor_hook, the file the dispatch receipt runs through, whatever is wrong with it
    (record_refusal)."""
    # The launcher of this checkout alone answers: a refusal that another module formed could
    # read as an approval, and one that is empty or cut short cannot form any (the payload would
    # be read for nothing): either hands the answer to answer_alone, which reads it itself.
    launcher, _ = load("praetor_hook")
    if launcher is None or lacking("praetor_hook", launcher):
        return answer_alone(line, receipt)
    try:
        payload = launcher.drain(launcher.read_stdin)
    except Exception:  # noqa: BLE001  a refusal that cannot read its payload is still a refusal
        return REFUSED
    record_refusal(payload, receipt)
    try:
        event = "stop" if stopping(payload) else "pre-tool"
        body, code = launcher.refusal(("claude", event), payload, line)
        launcher.emit(body)
    except Exception:  # noqa: BLE001  a launcher that fails here still owes the halt
        return halt_answer(line, payload)
    return code


def one_line(text):
    """text on one printable line: every line break and other non-printable character is a space,
    and runs of spaces are one, so a message that holds a line break cannot split a reason line."""
    return " ".join("".join(ch if ch.isprintable() else " " for ch in str(text)).split())


def fit(head, detail="", tail=""):
    """head, detail and tail as one printable line of at most DETAIL_LIMIT characters.

    head and tail are the fixed words and stay whole; detail (an error text, which may span lines
    and any length) is put on one line, read from at most DETAIL_SCAN characters, and cut to the
    room the fixed words leave. Every stderr line and every halt reason of the guard is made here,
    so none of them is longer than the limit, whatever text it carries."""
    room = max(0, DETAIL_LIMIT - len(head) - len(tail))
    return (head + one_line(str(detail)[:DETAIL_SCAN])[:room] + tail)[:DETAIL_LIMIT]


def write_utf8(stream, text):
    """Write text to stream as UTF-8 bytes with its line breaks as written, through the stream's
    binary buffer when it has one, and flush.

    A Windows console or pipe writes text in the locale encoding and LF as CRLF: an astral
    character the locale cannot hold becomes a ten-character escape and outgrows the line bound
    (Windows shard 2, job 155899202374), and a client would read other bytes on each platform. A
    stream without a buffer (a test's StringIO) takes the text as it is."""
    # The text is a line say made (its wording checked where say is called) or a protocol answer:
    # this function only carries it.
    buffer = getattr(stream, "buffer", None)
    if buffer is None:
        stream.write(text)  # caveman:not-applicable untrusted-passthrough
        stream.flush()
        return
    stream.flush()
    buffer.write(text.encode("utf-8", "replace"))  # caveman:not-applicable untrusted-passthrough
    buffer.flush()


def say(head, detail="", tail=""):
    """Write fit(head, detail, tail) to stderr as one line.

    A stderr that cannot take it (closed, so that sys.stderr is None, or a broken pipe) takes no
    line, and nothing is raised: the exit code and the answer on stdout a refused call owes never
    depend on it. The stream that failed is dropped (sys.stderr is None): the bytes of the failed
    line stay in its buffer, and the flush at exit would fail again and end the process with exit
    120, whatever exit code the refusal chose."""
    try:
        write_utf8(sys.stderr, fit(head, detail, tail) + "\n")
    except (OSError, ValueError, AttributeError):
        sys.stderr = None


def printable(value):
    """value (text) on one printable line, read from at most LABEL_SCAN characters of it, and ""
    for anything else."""
    return one_line(value[:LABEL_SCAN]) if isinstance(value, str) else ""


def quoted_label(text):
    """text as a JSON string, quoted without \\u escapes, whose escaped text is at most
    LABEL_LIMIT output characters (praetor_hook.py quoted_label): cut one character at a time on
    the escaped form, so a quote or a backslash counts as two and an astral character as one."""
    pieces, size = [], 0
    for ch in text[:LABEL_SCAN]:
        piece = json.dumps(ch, ensure_ascii=False)[1:-1]
        if size + len(piece) > LABEL_LIMIT:
            break
        pieces.append(piece)
        size += len(piece)
    return '"' + "".join(pieces) + '"'


def launch_label(document):
    """The launched agent as a JSON string: its description, else its tool_use_id, else "unnamed".

    The name is bounded on its escaped text (quoted_label: at most LABEL_LIMIT output characters,
    an astral one counts as one, a backslash or a quote as two), and every character in the line
    is printable (praetor_hook.py launch_label)."""
    tool_input = document.get("tool_input")
    described = tool_input.get("description") if isinstance(tool_input, dict) else None
    for value in (described, document.get("tool_use_id")):
        text = printable(value)
        if text:
            return quoted_label(text)
    return json.dumps("unnamed")


def unchecked_launch(payload):
    """The stderr line for a Claude Agent dispatch receipt (PostToolUse of Agent) that may not have
    run, or "" for any other tool or event. The launcher says the same line, word for word
    (praetor_hook.py unchecked_launch): the launch is unconfirmed and the receipt run unknown,
    never that it did not run, because the guard, used only when praetor_hook.py is refused, does
    not know: the receipt row runs that file directly, and an import this guard rejects (a module
    of the same name preloaded, an unreadable file in this process, a file older than the names the
    guard asks for) may leave the file intact. The line names the launch and ends in the advice;
    test_checkpoint.py holds the whole line equal to the launcher's."""
    document = payload_document(payload)
    if document.get("tool_name") != "Agent" or document.get("hook_event_name") != "PostToolUse":
        return ""
    response = document.get("tool_response")
    native = printable(response.get("agentId")) if isinstance(response, dict) else ""
    named = f" (agentId {quoted_label(native)})" if native else ""
    return (f"praetor hook: launch of agent {launch_label(document)}{named} unconfirmed, receipt "
            "run unknown: it may be unchecked against projected context. If its brief asked "
            "read-only work, stop that agent: its read-only projection may be missing.")


def refuse(script, name, reason):
    """Say on stderr which helper the call lacks and why; the exit code the call ends with.

    The reason (an exception text of a broken helper, which may span lines) is put on one line
    here, where it leaves for stderr and the answers, and both lines are at most DETAIL_LIMIT
    characters with their fixed words whole (fit). A praetor_hook.py that is refused, whatever the
    cause, is the one helper that leaves a dispatch receipt unconfirmed (record_refusal)."""
    subject = f"{script}: hook helper {name}.py missing or unusable ("
    say("Praetor: " + subject, reason, "); call refused. Rerun praetorctl adopt.")
    return answer(fit(subject, reason, "); call refused"), name == RECEIPT_HELPER)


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

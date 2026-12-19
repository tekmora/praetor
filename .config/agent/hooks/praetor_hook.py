#!/usr/bin/env python3
"""Hand one tracked hook row to a praetorctl that serves it, or skip with the reason.

This repository's client files reach the subagent rows of `praetorctl hook <client> <event>`
through this launcher instead of through PATH alone. An engine built before a row existed
answers that row with its usage and exit 2, and exit 2 is a block in Claude Code, Codex and
Gemini CLI: every subagent launch stops until someone reinstalls. The engine cannot fix
that for binaries that are already installed, so the check happens here, before any engine
sees the call.

`praetorctl hook` with no arguments lists every pair an engine serves, in every engine
version. The launcher asks each candidate in order and hands the call, stdin included, to
the first one that lists this pair:

1. `bin/praetorctl` of the checkout this file belongs to, built from that tree by
   `make hook-cli` and kept current by the Git hooks, so it serves the rows the tree
   registers;
2. `praetorctl` from PATH, the installed engine.

When no candidate serves a native client's stop pair, the launcher falls back to the checkpoint
adapter (.config/agent/hooks/checkpoint.py) that gated stop before the engine row existed, and
prints one stderr line naming the fallback, so the stop gate is never weaker than it was.
When no candidate serves any other pair, or none exists, the call is a stated skip: exit 0 and the
reason on stderr, the same shape the engine gives an event newer than itself. AGY also needs
a decision object on stdout, so the launcher prints the one the engine's agy encoder prints
for a skip. The gate is then not enforced, and the reason says so. A version-skewed or
missing engine never blocks the client. docs/guides/agent-hooks.md describes the rollout.

A missing or unusable launch.py beside this file (one that does not import, lacks a callable
run or popen, or cannot start a process and report its exit) is a broken installation, not skew:
the call is refused in the form its event reads (refusal), with the reason on stderr. The refusal
says what it left undone, because only this launcher knows: the dispatch receipt of a Claude Agent
launch is the engine's comparison of the launch prompt with the read-only projection, so a
refused receipt names the launch as unconfirmed (unchecked_launch); the abort of a dispatch and the
return of an agent are what free their correlation row, so a refused abort, and a refused return
that is the agent's second (the first keeps the agent running, its row held), ask helper_guard.py,
beside this file in a checkout, to mark the row doomed (leave_doomed_marker) and the engine evicts
it before any live agent's binding. What a refusal leaves undone is said on a best-effort basis: a
notice or a marker that fails is one stderr line, never a change of the answer (note_undone). Every
line the launcher writes (a refusal, the usage line, a skip, the fall back to the adapter, an engine
that did not answer) is one printable line of at most DETAIL_LIMIT characters (fit), and a stderr
that cannot take it takes none (say): the exit code and the answer on stdout stay the call's.

The AGY plugin carries a byte-identical copy of this file at
.agents/plugins/praetor/praetor_hook.py: AGY runs a plugin's hooks from the plugin directory,
and an installed plugin directory may sit outside any checkout. Both copies sit three
directories below the checkout root. TestPluginLauncherIsTheTrackedLauncher pins them equal.
"""

import importlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading

HERE = Path(__file__).resolve()
# The checkout root, for both tracked copies (.config/agent/hooks/, .agents/plugins/praetor/).
ROOT = HERE.parents[3] if len(HERE.parents) > 3 else HERE.parent
# Installed plugins carry the helper beside this script, outside any checkout.
SCRIPTS = HERE.parent
if HERE.parent == ROOT / ".config/agent/hooks":
    SCRIPTS = ROOT / ".config/lefthook/scripts"

# The engine's own argument grammar (internal/agenthook argumentShape).
ARGUMENT = re.compile(r"[a-z-]+")
# The engine reads at most 1 MiB + 1 byte of payload (agenthook.MaxInputBytes).
DRAIN_LIMIT = 1024 * 1024 + 1
DRAIN_CHUNK = 64 * 1024
DRAIN_TIMEOUT = 2
# What a client needs on stdout to go on when no engine gives a verdict. The native clients
# go on after exit 0 with nothing on stdout. AGY's contract always wants a JSON object: the
# one the engine prints for a skip (agyEncodePreTool, agyEncodeStop and the prompt row in
# internal/agenthook/dialect_agy.go). An agy event missing here has no known answer shape.
PROCEED = {
    ("agy", "pre-tool"): '{"decision":"allow"}\n',
    ("agy", "pre-dispatch"): '{"decision":"allow"}\n',
    ("agy", "prompt"): "{}\n",
    ("agy", "stop"): "{}\n",
}
REFUSED = "praetor hook: launch.py missing or unusable, call refused"


class BrokenLaunch(Exception):
    """launch.run gave a result the launcher cannot read: the installation is broken, as when
    smoke fails, so entry refuses the call (refuse_missing_launch)."""


def captured(result):
    """Whether a launch.run result carries both captured streams as bytes."""
    return isinstance(getattr(result, "stdout", None), bytes) and isinstance(
        getattr(result, "stderr", None), bytes)
# The smoke start in smoke() runs before the call's own budget starts, inside the start-up margin
# the timing checks leave (TestLauncherTimeoutsOutwaitEngineBudgets pins SMOKE_TIMEOUT to it).
SMOKE_TIMEOUT = 2
SMOKE_DETAIL = 300
# The launcher rows whose refusal leaves a launch unchecked or a correlation row held: the
# dispatch receipt, and the release rows with the payload member that names the row they free.
RECEIPT = ("claude", "dispatch-receipt")
RELEASES = {("claude", "dispatch-abort"): "tool_use_id", ("claude", "post-return"): "agent_id"}
# The return of an agent frees its row only as the agent's last: a refused first return (exit 2)
# keeps the agent running and its row in use, so it is the repeated return that is doomed.
RETURN = ("claude", "post-return")
# One line the launcher writes on a refusal is at most DETAIL_LIMIT characters in all, the fixed
# words included, read from at most DETAIL_SCAN characters of the text that varies (fit); the
# guard (helper_guard.py) spells the same two.
DETAIL_LIMIT = 300
DETAIL_SCAN = 1024
# The launched agent's name, and its agentId, in the unchecked-launch line are each cut to this many
# output characters once quoted (a backslash or a quote in it is escaped, and counts as two), from
# at most LABEL_SCAN characters of the payload's text: the line with both at their longest is under
# DETAIL_LIMIT, so no advice of it is ever cut off.
LABEL_LIMIT = 40
LABEL_SCAN = 1024


def read_stdin(limit):
    """Read the payload from descriptor 0, never through sys.stdin.buffer.

    A reader still blocked when the drain gives up would hold the buffer's lock while the
    interpreter shuts down, and CPython then aborts the process (exit 134) instead of
    exiting 0. os.read holds no such lock."""
    return os.read(0, limit)


def drain(read, limit=DRAIN_LIMIT, timeout=DRAIN_TIMEOUT):
    """Consume the payload no engine will read, so the client's write never breaks a pipe.

    read(n) returns at most n bytes, and b"" at the end of the input. The reader is a daemon
    thread, so a client that holds stdin open past the timeout cannot hold the launcher. What
    it read so far is returned."""
    received = bytearray()

    def consume():
        """Read until the end of the input, the limit or an unreadable descriptor."""
        remaining = limit
        for _ in range(limit):  # every read returns at least one byte before the end
            try:
                chunk = read(min(remaining, DRAIN_CHUNK))
            except (OSError, ValueError):
                return
            received.extend(chunk)
            remaining -= len(chunk)
            if not chunk or remaining <= 0:
                return

    reader = threading.Thread(target=consume, daemon=True)
    reader.start()
    reader.join(timeout)
    return bytes(received)


def well_formed(argv):
    """The engine's argument grammar; an agy event also needs a known answer shape."""
    if len(argv) != 2 or not all(ARGUMENT.fullmatch(value) for value in argv):
        return False
    return argv[0] != "agy" or tuple(argv) in PROCEED


def payload_object(payload):
    """The JSON object the payload (bytes) holds, or {} when it is anything else."""
    try:
        document = json.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError):
        return {}
    return document if isinstance(document, dict) else {}


def continued(pair, payload):
    """Whether a stop or return payload says a stop hook already continued the turn: the
    native clients' stop_hook_active, AGY's executionNum above its first execution."""
    document = payload_object(payload)
    if pair[0] == "agy":
        step = document.get("executionNum")
        return isinstance(step, int) and not isinstance(step, bool) and step > 1
    return document.get("stop_hook_active") is True


def refusal(pair, payload, reason=REFUSED):
    """(stdout, exit code) of a call refused for lack of a usable helper, as its event reads it.

    The forms are the engine's own refusals (internal/agenthook). AGY always answers on stdout
    with exit 0: a pre-tool or pre-dispatch deny, a stop that continues the agent only once
    (agyEncodeStop), a prompt that injects the message (agyEncode). The native clients read
    exit 2 and the reason on stderr; a repeated stop is halted once by continue:false
    (haltStop), and a repeated return is not blocked again. reason is the one line the
    answers carry; helper_guard.py gives its own. A reason longer than DETAIL_LIMIT is cut to it
    (fit), so no stopReason, systemMessage or reason an answer carries is longer."""
    client, event = pair
    reason = fit(reason)
    if client == "agy":
        if event == "stop":
            body = {} if continued(pair, payload) else {"decision": "continue", "reason": reason}
        elif event == "prompt":
            body = {"injectSteps": [{"ephemeralMessage": reason}]}
        else:
            body = {"decision": "deny", "reason": reason}
        return json.dumps(body, separators=(",", ":")) + "\n", 0
    if event == "stop" and continued(pair, payload):
        halt = {"continue": False, "stopReason": reason, "systemMessage": reason}
        return json.dumps(halt, separators=(",", ":")) + "\n", 0
    repeated_return = event == "post-return" and continued(pair, payload)
    return "", 0 if repeated_return else 2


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


def emit(answer):
    """Write the answer a client reads on stdout, as UTF-8 with LF line ends (write_utf8)."""
    write_utf8(sys.stdout, answer)  # caveman:not-applicable structured-protocol


def one_line(text):
    """text on one printable line: every line break and other non-printable character is a space,
    and runs of spaces are one, so a message that holds a line break cannot split a line."""
    return " ".join("".join(ch if ch.isprintable() else " " for ch in str(text)).split())


def fit(head, detail="", tail=""):
    """head, detail and tail as one printable line of at most DETAIL_LIMIT characters.

    head and tail are the fixed words and stay whole; detail (an error text, which may span lines
    and any length) is put on one line, read from at most DETAIL_SCAN characters, and cut to the
    room the fixed words leave. Every line the launcher writes on a refusal is made here."""
    room = max(0, DETAIL_LIMIT - len(head) - len(tail))
    return (head + one_line(str(detail)[:DETAIL_SCAN])[:room] + tail)[:DETAIL_LIMIT]


def say(head, detail="", tail=""):
    """Write fit(head, detail, tail) to stderr as one line.

    A stderr that cannot take it (closed, so that sys.stderr is None, or a broken pipe) takes no
    line, and nothing is raised: the answer a refusal owes, and its exit code, never depend on it.
    The stream that failed is dropped (sys.stderr is None): the bytes of the failed line stay in its
    buffer, and the flush at exit would fail again and end the process with exit 120, whatever
    exit code the call chose. Every line the launcher writes goes through here."""
    try:
        write_utf8(sys.stderr, fit(head, detail, tail) + "\n")
    except (OSError, ValueError, AttributeError):
        sys.stderr = None


def printable(value):
    """value (text) on one printable line, read from at most LABEL_SCAN characters of it, and ""
    for anything else.

    The payload is the client's, so nothing in it reaches a line as it is: control characters and
    line breaks become spaces."""
    return one_line(value[:LABEL_SCAN]) if isinstance(value, str) else ""


def quoted_label(text):
    """text as a JSON string, quoted without \\u escapes, whose escaped text is at most
    LABEL_LIMIT output characters.

    The text is cut on its escaped form, one character at a time, so a quote or a backslash in it
    (two characters once escaped) counts as two, and an astral character as one."""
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
    an astral character one, not twelve, and a backslash or a quote two), and every character in
    the line is printable."""
    tool_input = document.get("tool_input")
    described = tool_input.get("description") if isinstance(tool_input, dict) else None
    for value in (described, document.get("tool_use_id")):
        text = printable(value)
        if text:
            return quoted_label(text)
    return json.dumps("unnamed")


def unchecked_launch(pair, payload):
    """The stderr line for a Claude Agent dispatch receipt this launcher cannot hand to the engine.

    The receipt is where the engine compares the prompt the agent launched with against the
    rewritten read-only prompt; with it unrun the launch is unchecked, and only the parent can
    stop an agent whose brief asked for read-only work without its projected context. The line
    names the agent by its description (its tool_use_id without one) and by the native agentId of
    the launch receipt when the payload holds it, and says the launch is unconfirmed and the
    receipt run unknown: the one wording of the launcher and of the guard, which cannot know. "" for
    any other row, tool or event.

    When this file is itself the one a hook script refuses, helper_guard.py says the same line
    (its unchecked_launch repeats this one with the standard library alone); test_checkpoint.py
    (test_helper_guard_says_the_unchecked_launch_the_launcher_says) holds the two equal."""
    document = payload_object(payload)
    if tuple(pair) != RECEIPT or document.get("tool_name") != "Agent":
        return ""
    if document.get("hook_event_name") != "PostToolUse":
        return ""
    response = document.get("tool_response")
    native = printable(response.get("agentId")) if isinstance(response, dict) else ""
    named = f" (agentId {quoted_label(native)})" if native else ""
    return (f"praetor hook: launch of agent {launch_label(document)}{named} unconfirmed, receipt "
            "run unknown: it may be unchecked against projected context. If its brief asked "
            "read-only work, stop that agent: its read-only projection may be missing.")


def load_guard():
    """The helper_guard module beside this file in a checkout, or None.

    Read from this file's own folder by path, never through sys.path: a plugin copy sits outside
    any checkout and holds none, and another checkout's guard must not stand in for this one."""
    path = HERE.parent / "helper_guard.py"
    if not path.is_file():
        return None
    try:
        spec = importlib.util.spec_from_file_location("praetor_helper_guard", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    # A broken guard raises whatever its text raises, and SystemExit would end this refusal with
    # an exit code of its own choosing: either means no marker, said on stderr by the caller.
    except (Exception, SystemExit):  # noqa: BLE001  the caller names the missing marker
        return None
    return module if callable(getattr(module, "mark_doomed", None)) else None


def leave_doomed_marker(pair, payload):
    """Mark the correlation row a refused abort or return would have freed as doomed.

    The engine did not run, so the row stays; the marker lets the engine evict it before the
    binding of an unrelated live agent (internal/agenthook doomed rows). The row is named by the
    payload's session_id and the member RELEASES gives, never guessed. A return that is the
    agent's first leaves none: the agent runs on and its row is live. A guard that cannot be
    loaded leaves no marker, and the line says so."""
    key = RELEASES.get(tuple(pair))
    if key is None or (tuple(pair) == RETURN and not continued(pair, payload)):
        return
    guard = load_guard()
    if guard is None:
        say("praetor hook: correlation row not marked doomed: helper_guard.py missing or unusable")
        return
    document = payload_object(payload)
    guard.mark_doomed(pair[0], document.get("session_id"), document.get(key), key)


def note_undone(pair, payload):
    """Say what the refusal of pair left undone: the unchecked launch of a receipt
    (unchecked_launch), the doomed row of a release (leave_doomed_marker).

    Best effort: whatever raises here (a .git pointer with a NUL in it, a store that cannot be
    read, a marker callback that exits) is one stderr line of at most DETAIL_LIMIT characters in
    all, with no line break or control character of the error in it, because the answer the client
    reads must still be given: an exception that escaped would end the call with exit 1, which a
    client reads as "go on". Every line is best effort as well (say): a stderr that cannot take it
    takes none."""
    try:
        line = unchecked_launch(pair, payload)
        if line:
            say(line)  # caveman:not-applicable untrusted-passthrough
        leave_doomed_marker(pair, payload)
    # SystemExit is no Exception: a guard whose mark_doomed exits would end the hook with its own
    # exit code, and 1 is the one a client reads as "go on".
    except (Exception, SystemExit) as error:  # noqa: BLE001  the answer is owed whatever it costs
        say("praetor hook: refusal notice incomplete: ", f"{type(error).__name__}: {error}")


def refuse_missing_launch(argv):
    """Answer a call whose launch.py is missing or unusable: the reason on stderr, the answer of its
    event on stdout; a malformed registration fails closed. The exit code.

    The reason line is followed by what the refusal left undone (note_undone), and the answer is
    given whatever that costs."""
    say(REFUSED)  # caveman:not-applicable protocol-marker
    if not well_formed(argv):
        return 2
    payload = drain(read_stdin)
    answer, code = refusal(tuple(argv), payload)
    note_undone(argv, payload)
    emit(answer)
    return code


def load_launch():
    """The launch module beside this file's helpers, or None when launch.py is missing or unusable.

    Unusable is a file that does not import, or one that lacks a callable run or popen."""
    if not (SCRIPTS / "launch.py").is_file():
        return None
    sys.path.insert(0, str(SCRIPTS))
    try:
        module = importlib.import_module("launch")
    # A broken launch.py raises whatever its text raises, and SystemExit would end the hook with
    # an exit code of its own choosing: each one means the call is refused, never a traceback.
    except (Exception, SystemExit):  # noqa: BLE001  refuse_missing_launch names the file
        return None
    # A launch module another checkout imported first stays in sys.modules and import_module
    # returns it: only this checkout's file serves (helper_guard.load checks the same origin).
    origin = getattr(module, "__file__", None)
    if not origin or Path(origin).resolve() != (SCRIPTS / "launch.py").resolve():
        return None
    needed = ("run", "popen")
    return module if all(callable(getattr(module, name, None)) for name in needed) else None


def smoke(module):
    """Why module.run cannot start a process, or "" when it starts one and reports its exit 0.

    A launch.py cut at a statement boundary defines run and popen, passes load_launch, and
    returns None: the first call that reads a result raises, and an uncaught exception exits 1,
    which a client reads as "go on". The one process is this interpreter, with nothing to import
    and no stdin to read from the payload."""
    try:
        result = module.run([sys.executable, "-I", "-S", "-c", "pass"], input=b"",
                            capture_output=True, timeout=SMOKE_TIMEOUT, check=False)
        code = result.returncode
    # SystemExit is no Exception: a run that exits would end the hook with its own exit code, and
    # 1 is the one a client reads as "go on".
    except (Exception, SystemExit) as error:  # noqa: BLE001  whatever run raises is a refusal
        return f"run: {type(error).__name__}: {error}"[:SMOKE_DETAIL]
    if code != 0:
        return f"run: the smoke process exited {code}"
    return "" if captured(result) else "run: the smoke result carries no captured stdout and stderr"


launch = load_launch()
SUFFIX = ".exe" if os.name == "nt" else ""
PROBE_TIMEOUT = 5
PROBE_LIMIT = 64 * 1024
# How long the launcher waits for the engine's verdict. It outwaits every engine budget of a
# launcher row (budgetFor in internal/agenthook/evaluate.go: 10 s for the dispatch and handback
# rows, 30 s for post-return), so a slow engine still gives its own verdict. Both probes plus
# this wait end before the longest launcher row (60 s) gives up; a shorter row's client timeout
# ends that row first. TestLauncherTimeoutsOutwaitEngineBudgets pins both bounds.
RUN_TIMEOUT = 45
# The stop row outlasts the others: the engine reads own PR reviews (4 s), verifies the
# state ledger (20 s), then asks the checkpoint evaluator (30 s). Both probes plus this
# wait still end before the 90 s stop client timeout. TestStopLauncherTimeouts pins both.
STOP_RUN_TIMEOUT = 60
# The no-engine stop fallback runs checkpoint.py, whose own backstop answers a hang with a
# block after HOOK_LIMIT (55 s) plus its stop allowance HOOK_STOP (12 s), counted from the
# adapter's start. This wait must outlast that, or the launcher kills the adapter first and
# the client sees exit 1, a non-blocking fault, instead of the block. Both probes plus this
# wait still end before the 90 s client timeout. TestStopLauncherTimeouts pins both bounds.
STOP_FALLBACK_TIMEOUT = 70


def candidates(root, which=shutil.which):
    """Existing engines in preference order, each path once."""
    found = []
    local = root / "bin" / ("praetorctl" + SUFFIX)
    # Only a checkout builds bin/praetorctl. Above an installed AGY plugin, root is an
    # unrelated directory whose bin/ is not this tree's engine.
    if (root / ".git").exists() and local.is_file():
        found.append(str(local))
    installed = which("praetorctl")
    if installed and not any(same_file(installed, engine) for engine in found):
        found.append(installed)
    return found


def same_file(first, second):
    try:
        return os.path.samefile(first, second)
    except OSError:
        return False


def serves(engine, pair, run=None):
    """Whether engine lists `praetorctl hook <client> <event>` among the pairs it serves."""
    run = launch.run if run is None else run
    try:
        result = run([engine, "hook"], stdin=subprocess.DEVNULL, capture_output=True,
                     timeout=PROBE_TIMEOUT, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    if not captured(result):
        raise BrokenLaunch(f"run gave {engine} hook no captured stdout and stderr")
    listing = result.stdout[:PROBE_LIMIT] + b"\n" + result.stderr[:PROBE_LIMIT]
    wanted = "praetorctl hook " + " ".join(pair)
    return any(line.strip() == wanted for line in listing.decode("utf-8", "replace").splitlines())


def serve(engine, pair, run=None, argv=None, payload=None):
    """Run the engine (or, for the stop fallback, argv with payload as its stdin) on the
    inherited streams and return its exit code unchanged."""
    run = launch.run if run is None else run
    limit = STOP_RUN_TIMEOUT if pair[-1] == "stop" else RUN_TIMEOUT
    if argv:
        limit = STOP_FALLBACK_TIMEOUT
    options = {} if payload is None else {"input": payload}
    try:
        command = argv or [engine, "hook", *pair]
        return run(command, timeout=limit, check=False, **options).returncode
    except subprocess.TimeoutExpired:
        reason = f"{engine} did not answer within {limit} s"
    except OSError as error:
        reason = f"{engine} could not start: {error}"
    say("praetor hook: ", reason)
    # The engine gave no verdict. Exit 1 is a fault the native clients report without
    # blocking; AGY gets its allow answer instead, because no exit code is documented for it.
    return proceed(pair, 1)


def proceed(pair, code):
    """Let the client go on without a verdict: print the answer it needs, if it needs one."""
    answer = PROCEED.get(tuple(pair))
    if answer is None:
        return code
    emit(answer)
    return 0


def skip(pair, engines):
    """Say that no engine serves the call and let the client go on: the exit code of proceed."""
    checked = "checked " + ", ".join(engines) if engines else "no praetorctl is built or installed"
    say(f"praetor hook: no engine serves {' '.join(pair)} (", checked,
        "); gate unenforced until bin/praetorctl rebuilt (make hook-cli) or engine reinstalled "
        "(make dev-install), skipped")
    return proceed(pair, 0)


def stop_fallback(pair, root):
    """The checkpoint adapter that gated stop before the engine row existed, or None.

    Only the native clients' stop falls back (agy's stop never had an adapter), and only
    where the adapter sits beside this launcher in a checkout."""
    adapter = root / ".config" / "agent" / "hooks" / "checkpoint.py"
    if pair[-1] != "stop" or pair[0] == "agy" or not adapter.is_file():
        return None
    return adapter


def fall_back(argv, adapter, run, stdin):
    """The checkpoint adapter's verdict on a stop no engine serves.

    The stop gate stays as strict as before the engine row: the adapter reads the payload this
    launcher read for it and answers in the client's own protocol. The prose-question check is
    the engine's, so it is not enforced on this path. An adapter that refuses (exit 2) a stop
    that already continued once would hold the agent in a loop, whatever the reason: that stop
    is halted instead, as refusal does."""
    say(f"praetor hook: no engine serves {' '.join(argv)}; falling back to ", adapter.name,
        " (checkpoint and ledger only, prose questions not judged)")
    payload = drain(stdin.read if stdin is not None else read_stdin)
    code = serve(str(adapter), argv, run, [sys.executable, "-B", str(adapter)], payload)
    if code != 2 or not continued(argv, payload):
        return code
    reason = "praetor hook: the checkpoint adapter refused a repeated stop"
    answer, code = refusal(tuple(argv), payload, reason)
    emit(answer)
    return code


def main(argv, root=ROOT, which=shutil.which, run=None, stdin=None):
    """The exit code of one launch: the first engine that serves the call, else the stop adapter
    where one applies, else skip; 2 for a malformed registration."""
    if not well_formed(argv):
        # A malformed registration is not skew; it fails closed, as the engine does.
        say("praetor hook: usage: praetor_hook.py <client> <event>")
        return 2
    engines = candidates(root, which)
    for engine in engines:
        if serves(engine, argv, run):
            return serve(engine, argv, run)
    adapter = stop_fallback(argv, root)
    if adapter is not None:
        return fall_back(argv, adapter, run, stdin)
    drain(stdin.read if stdin is not None else read_stdin)
    return skip(argv, engines)


def entry(argv):
    """The exit code of one call: refused without a usable launch.py, else the launcher's own."""
    if launch is None or smoke(launch):
        return refuse_missing_launch(argv)
    try:
        return main(argv)
    except BrokenLaunch:
        return refuse_missing_launch(argv)


if __name__ == "__main__":
    sys.exit(entry(sys.argv[1:]))

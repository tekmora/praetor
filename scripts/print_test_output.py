#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
#
# SPDX-License-Identifier: EUPL-1.2
"""Print the output of tests into a workflow log, where it is text and nothing else.

GitHub Actions reads every log line that starts with ``::`` as a command. A test that prints
``::error title=...`` as part of its fixture made an annotation on the job, and the release of
review holds took such an annotation for its own (#1784). The commands are stopped here under a
token no test can know.

Usage: print_test_output.py <file>             a go test -json stream
       print_test_output.py -- <command>...    run the command; its exit code is the result
"""

import contextlib
import json
import math
import secrets
import shutil
import signal
import subprocess
import sys

from portability_selftest import OWN_GROUP, stop_suite

OUTPUT_ACTIONS = ("output", "build-output")
# The events of go test -json (go doc test2json) that carry no text. Any other line is output.
SILENT_ACTIONS = ("start", "run", "pause", "cont", "pass", "bench", "fail", "skip", "attr", "artifacts", "build-fail")
# Below the 40 minutes of the self-test step, the only one with a time limit of its own among those that run a command through this script.
LIMIT_S = 38 * 60
GLANCE_S = 0.5  # how long a signal waits at most until the command is ended for it
TIMED_OUT = 124
NOT_STARTED = 127


@contextlib.contextmanager
def stopped_commands(out):
    """Hold back workflow commands for everything written to out, by this process or by a child."""
    token = secrets.token_hex(16)
    out.write(f"::stop-commands::{token}\n")
    out.flush()
    try:
        yield
    finally:
        # The output may end without a line end, and the resume command needs its own line.
        out.write(f"\n::{token}::\n")
        out.flush()


class EndingSignals:
    """The signals that end this script are noted, and raised when the block is left: the command is ended first.

    A handler that raises can do so at any point of the script, such as before it knows the process, or
    between the time limit and the end of the command. The command would then live on. Ctrl-C raises
    KeyboardInterrupt, so this script dies of SIGINT, and the shell that called it stops as well. A
    signal the caller ignores stays ignored.
    """

    def __init__(self):
        """No signal has come, and no handler is replaced yet."""
        self.came, self.before = 0, {}

    def __enter__(self):
        """Note the signals from now on, except those the caller ignores."""
        for name in ("SIGINT", "SIGTERM", "SIGHUP"):
            number = getattr(signal, name, None)  # Windows has no SIGHUP
            if number and signal.getsignal(number) is not signal.SIG_IGN:
                self.before[number] = signal.signal(number, self.note)
        return self

    def note(self, number, _frame):
        """The handler. The first signal counts."""
        self.came = self.came or number

    def __exit__(self, *_error):
        """Put the handlers back, then raise what the noted signal means."""
        for number, handler in self.before.items():
            signal.signal(number, handler)
        if self.came == signal.SIGINT:
            raise KeyboardInterrupt
        if self.came:
            raise SystemExit(128 + self.came)


def show(chunks, out):
    """Write chunks to out as text."""
    with stopped_commands(out):
        for chunk in chunks:
            out.write(chunk)


def run(command, out):
    """Run command with out as both of its streams and return its exit code.

    The command writes to the log itself. A pipe in between held lines back, and a child that
    kept the pipe open held up the step. What such a child writes after its parent ended comes
    after the resume, so it is no longer held back. A command that is ended here, at the limit or
    because this script is, takes its process group with it. A process that has moved to a session
    of its own stays.
    """
    # Windows starts npm by its full name npm.cmd only.
    program = shutil.which(command[0]) or command[0]
    with EndingSignals() as signals, stopped_commands(out):
        try:
            process = subprocess.Popen([program, *command[1:]], stdout=out, stderr=out, **OWN_GROUP)
        except OSError as exc:
            out.write(f"{command[0]} did not start: {exc}\n")
            return NOT_STARTED
        try:
            code = wait(process, signals)
        except BaseException:
            end(process)
            raise
        # A signal that came in the last moment of the command still ends what the command has started.
        if code is None or signals.came:
            limit = not signals.came
            left = end(process)
            if limit:
                out.write(f"\n{command[0]} was ended after {LIMIT_S} s{left}\n")
            return TIMED_OUT
    return code if code >= 0 else 128 - code


def wait(process, signals):
    """The exit code of the command, None when a signal came or the time was up before it ended."""
    for _glance in range(math.ceil(LIMIT_S / GLANCE_S)):
        if signals.came:
            break
        with contextlib.suppress(subprocess.TimeoutExpired):
            return process.wait(timeout=GLANCE_S)
    return None


def end(process):
    """End the command with the processes it started; returns what could not be ended, as text for the log."""
    try:
        stop_suite(process)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"; not all of its processes were: {exc}"
    return ""


def texts(lines):
    """Yield the text of each go test -json event, and every other line as it stands."""
    for line in lines:
        try:
            event = json.loads(line) if line.startswith("{") else None
        except (ValueError, RecursionError):
            event = None
        # Every event names its package, or its import path while it builds (go doc test2json, go help buildjson).
        told = isinstance(event, dict) and ("Package" in event or "ImportPath" in event)
        action = event.get("Action") if told else None
        if action in OUTPUT_ACTIONS:
            yield str(event.get("Output", ""))
        elif action not in SILENT_ACTIONS:
            yield line


def main(argv):
    """Print the named file, or run the command behind --."""
    if len(argv) > 2 and argv[1] == "--":
        return run(argv[2:], sys.stdout)
    if len(argv) != 2 or argv[1] == "--":
        print(__doc__, file=sys.stderr)
        return 2
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    with open(argv[1], encoding="utf-8", errors="replace") as stream:
        show(texts(stream), sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

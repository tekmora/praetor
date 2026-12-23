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


@contextlib.contextmanager
def stopped_by_signals():
    """Let a signal that ends this script end its command first: raise for it, as Python does for Ctrl-C."""

    def stop(number, _frame):
        raise SystemExit(128 + number)

    # Windows has no SIGHUP.
    before = {number: signal.signal(number, stop)
              for number in (getattr(signal, name, None) for name in ("SIGTERM", "SIGHUP")) if number}
    try:
        yield
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)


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
    with stopped_commands(out), stopped_by_signals():
        try:
            process = subprocess.Popen([program, *command[1:]], stdout=out, stderr=out, **OWN_GROUP)
        except OSError as exc:
            out.write(f"{command[0]} did not start: {exc}\n")
            return NOT_STARTED
        try:
            code = process.wait(timeout=LIMIT_S)
        except subprocess.TimeoutExpired:
            left = end(process)
            out.write(f"\n{command[0]} was ended after {LIMIT_S} s{left}\n")
            return TIMED_OUT
        except BaseException:
            end(process)
            raise
    return code if code >= 0 else 128 - code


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

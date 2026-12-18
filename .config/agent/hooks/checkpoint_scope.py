#!/usr/bin/env python3
"""Native bridge to the configured Lefthook checkpoint batch-scope job."""

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
LIMIT = 1024 * 1024
sys.path.insert(0, str(ROOT / ".config/agent/hooks"))
if __name__ == "__main__":  # command_guard cannot refuse while it is only being imported
    try:
        import runpy

        # This folder's own guard, run from its path: another checkout's helper_guard.py that
        # sys.path finds (PYTHONPATH) must never judge this one, and a missing file is a refusal.
        helper_guard = runpy.run_path(str(Path(__file__).resolve().with_name("helper_guard.py")))
        code = helper_guard["refusal"]("checkpoint_scope.py", "command_guard")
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
from command_guard import check_job, say


def main():
    raw = sys.stdin.buffer.read(LIMIT + 1)
    if not raw or len(raw) > LIMIT:
        raise ValueError("missing or oversized native pre-tool input")
    return check_job(raw, "agent-checkpoint-pre-edit", b"PRAETOR_CHECKPOINT_SCOPE_OK")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as error:
        say("Praetor batch scope bridge: " + str(error)[:1000] + "\n")
        sys.exit(2)

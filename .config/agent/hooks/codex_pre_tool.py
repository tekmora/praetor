#!/usr/bin/env python3
"""Compatibility entry point for existing Codex hook registrations."""

import sys
from pathlib import Path

if __name__ == "__main__":  # command_guard cannot refuse while it is only being imported
    try:
        import runpy

        # This folder's own guard, run from its path: another checkout's helper_guard.py that
        # sys.path finds (PYTHONPATH) must never judge this one, and a missing file is a refusal.
        helper_guard = runpy.run_path(str(Path(__file__).resolve().with_name("helper_guard.py")))
        code = helper_guard["refusal"]("codex_pre_tool.py", "command_guard")
    except (Exception, SystemExit) as error:  # noqa: BLE001  a guard that cannot load names no helper
        sys.stderr.write(f"Praetor: helper_guard.py missing or unusable ({error}); "
                         "call refused. Rerun praetorctl adopt.\n")
        code = 2
    if code is not None:
        sys.exit(code)
from command_guard import check, main


if __name__ == "__main__":
    sys.exit(main())

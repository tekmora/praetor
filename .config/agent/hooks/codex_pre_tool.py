#!/usr/bin/env python3
"""Compatibility entry point for existing Codex hook registrations."""

import sys
from pathlib import Path

if __name__ == "__main__":  # command_guard cannot refuse while it is only being imported
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        import helper_guard

        code = helper_guard.refusal("codex_pre_tool.py", "command_guard")
    except Exception as error:  # noqa: BLE001  a guard that cannot load names no helper
        sys.stderr.write(f"Praetor: helper_guard.py missing or unusable ({error}); "
                         "call refused. Rerun praetorctl adopt.\n")
        code = 2
    if code is not None:
        sys.exit(code)
from command_guard import check, main


if __name__ == "__main__":
    sys.exit(main())

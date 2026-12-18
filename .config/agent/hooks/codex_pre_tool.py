#!/usr/bin/env python3
"""Compatibility entry point for existing Codex hook registrations."""

import sys

if __name__ == "__main__":  # command_guard cannot refuse while it is only being imported
    import helper_guard

    if code := helper_guard.refusal():
        sys.exit(code)
from command_guard import check, main


if __name__ == "__main__":
    sys.exit(main())

"""Name the helper scripts a hook call lacks, before the call imports them.

Every script a client starts under .config/agent/hooks/ (except praetor_hook.py, which stands
alone) imports helpers from .config/lefthook/scripts: launch.py starts every process,
checkpoint_session.py owns the session records and common.py bounds the work between them. An
import error that nothing catches exits 1, which a client reads as "go on", so a partial
installation would let the guarded call through. Each script's entry block calls refusal() before
its own imports and exits with the code it returns; this library never exits.
"""

import importlib
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[2] / "lefthook" / "scripts"
# Imported in dependency order: common.py imports the other two.
HELPERS = ("launch", "checkpoint_session", "common")
# What the hook scripts take from a helper beyond the import itself: a file cut short, or empty,
# imports cleanly and still lacks these. test_checkpoint.py checks that every name the hook
# scripts import from checkpoint_session or common is listed.
CALLS = {
    "launch": ("run", "popen"),
    "checkpoint_session": (
        "prepare_checkpoint_session",
        "session_hash_for",
        "_write_session_record",
    ),
    "common": (
        "HookBudget",
        "HookError",
        "missing_tool_line",
        "prepare_checkpoint_session",
        "refuse_after",
        "require_tool",
        "run_bounded",
        "session_root",
    ),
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


def unusable_reason(name):
    """Why the helper called name cannot serve a hook, or "" when it can."""
    # The file itself must be there: another module of the same name on sys.path is no helper.
    if not (SCRIPTS / f"{name}.py").is_file():
        return "file not found"
    try:
        module = importlib.import_module(name)
    # An unreadable helper raises whatever its text raises, and SystemExit would end the hook
    # with the exit code of the helper's own choosing: each one means the call is not served.
    except (Exception, SystemExit) as error:  # noqa: BLE001  the refusal below names the error
        return f"{type(error).__name__}: {error}"[:DETAIL_LIMIT]
    problems = [f"no {item}" for item in VALUES.get(name, ()) if not hasattr(module, item)]
    problems += [f"{item} is not callable" for item in CALLS.get(name, ())
                 if not callable(getattr(module, item, None))]
    return ", ".join(problems)[:DETAIL_LIMIT]


def refusal():
    """0 when every helper imports and serves; else the reason on stderr and the refusing code 2."""
    scripts = str(SCRIPTS)
    if scripts not in sys.path:
        sys.path.insert(0, scripts)
    for name in HELPERS:
        reason = unusable_reason(name)
        if reason:
            sys.stderr.write(f"Praetor: hook helper {name}.py is missing or unusable ({reason}); "
                             "call refused. Rerun praetorctl adopt.\n")
            sys.stderr.flush()
            return REFUSED
    return 0

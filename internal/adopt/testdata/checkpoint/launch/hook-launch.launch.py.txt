"""Resolve a hook program before starting it without a shell."""

import errno
import os
import subprocess

WINDOWS = os.name == "nt"


def _candidates(name, env):
    """Search PATH in directory order, expanding Windows executable suffixes per entry."""
    absolute = os.path.isabs(name)
    if not absolute and (
        os.path.dirname(name) or (WINDOWS and ("\\" in name or ":" in name))
    ):
        return
    names = (name,)
    if WINDOWS:
        extensions = (env.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD").split(";")
        if not any(ext and name.lower().endswith(ext.lower()) for ext in extensions):
            if absolute:
                return
            names = tuple(name + ext for ext in extensions if ext)
    if absolute:
        yield name
        return
    for directory in os.get_exec_path(env):
        if directory:
            for candidate in names:
                yield os.path.abspath(os.path.join(directory, candidate))


def resolve(program, env=None):
    """Return a checked executable path or report the original program name."""
    name = os.fsdecode(program)
    for path in _candidates(name, os.environ if env is None else env):
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), name)


def taskkill():
    """Only the Windows system directory can supply the process tree killer."""
    root = os.environ.get("SystemRoot", "")
    if not os.path.isabs(root):
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), "taskkill.exe")
    return os.path.join(root, "System32", "taskkill.exe")


def _checked(args, options):
    """Keep arguments intact and disallow overriding the checked executable."""
    if options.get("shell") or "executable" in options:
        raise ValueError("hook commands require a direct executable")
    return [resolve(args[0], options.get("env")), *args[1:]]


def popen(args, **options):
    """Start a child whose caller controls its streams and process group."""
    return subprocess.Popen(_checked(args, options), **options)


def run(args, **options):
    """Run a checked command with the caller's timeout and stream settings."""
    return subprocess.run(_checked(args, options), **options)

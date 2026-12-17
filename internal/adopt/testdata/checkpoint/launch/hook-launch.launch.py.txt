"""Start hook processes in one place; the operating system finds the program."""

import errno
import os
import subprocess


def taskkill():
    """Only the Windows system directory can supply the process tree killer."""
    root = os.environ.get("SystemRoot", "")
    if not os.path.isabs(root):
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), "taskkill.exe")
    return os.path.join(root, "System32", "taskkill.exe")


def _direct(args, options):
    """Return args unchanged; refuse a shell and an executable that replaces args[0]."""
    if options.get("shell") or "executable" in options:
        raise ValueError("hook commands require a direct executable")
    return args


def popen(args, **options):
    """Start a child whose caller controls its streams and process group."""
    return subprocess.Popen(_direct(args, options), **options)


def run(args, **options):
    """Run a command with the caller's timeout and stream settings."""
    return subprocess.run(_direct(args, options), **options)

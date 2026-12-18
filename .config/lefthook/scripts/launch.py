"""Start hook processes in one place; the operating system finds the program."""

import errno
import os
import subprocess

# Room for a system directory path (MAX_PATH), counted in characters with the final NUL.
SYSTEM_DIRECTORY_CHARS = 260


def _windows_system_directory():
    """Ask Windows for its system directory; empty where Windows names none."""
    try:
        import ctypes
    # python3-minimal has no ctypes; only Windows has the library this calls.
    except ImportError:
        return ""
    buffer = ctypes.create_unicode_buffer(SYSTEM_DIRECTORY_CHARS)
    try:
        size = ctypes.windll.kernel32.GetSystemDirectoryW(buffer, len(buffer))
    except (AttributeError, OSError):  # ctypes.windll exists on Windows only
        return ""
    return buffer.value if 0 < size < len(buffer) else ""


def taskkill():
    """Only the Windows system directory can supply the process tree killer.

    Windows names the directory first. The inherited SystemRoot answers where Windows cannot, and
    no lookup on PATH ever does: a caller that gets the error kills the direct child alone.
    """
    folder = _windows_system_directory()
    if not folder:
        root = os.environ.get("SystemRoot", "")
        folder = os.path.join(root, "System32") if os.path.isabs(root) else ""
    if not os.path.isabs(folder):
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), "taskkill.exe")
    return os.path.join(folder, "taskkill.exe")


def _direct(args, options):
    """Return args unchanged; refuse a shell and an executable that replaces args[0]."""
    if options.get("shell") or "executable" in options:
        raise ValueError("hook commands require a direct executable")
    return args


def popen(args, **options):
    """Start a child whose caller controls its streams and process group.

    This is the only place in the hook sources that starts a process. The argument list comes
    from tracked hook code and no shell runs it, so ruff S603 is waived on the one call below.
    """
    return subprocess.Popen(_direct(args, options), **options)  # noqa: S603 2026-12-17


def _routed(options, data, capture):
    """Add the pipes that input and capture_output ask for; refuse a stream set twice."""
    if data is not None:
        if options.get("stdin") is not None:
            raise ValueError("stdin and input arguments may not both be used.")
        options["stdin"] = subprocess.PIPE
    if capture:
        if options.get("stdout") is not None or options.get("stderr") is not None:
            raise ValueError(
                "stdout and stderr arguments may not be used with capture_output."
            )
        options["stdout"] = options["stderr"] = subprocess.PIPE


def _communicate(process, data, timeout):
    """Wait for the child; a timeout or an interrupt kills it first, as subprocess.run does."""
    try:
        return process.communicate(data, timeout=timeout)
    except subprocess.TimeoutExpired as expired:
        process.kill()
        if os.name == "nt":
            expired.stdout, expired.stderr = process.communicate()
        else:
            process.wait()
        raise
    except BaseException:
        process.kill()
        raise


def run(args, **options):
    """Run a command with the caller's timeout and stream settings, as subprocess.run does."""
    data = options.pop("input", None)
    capture = options.pop("capture_output", False)
    timeout = options.pop("timeout", None)
    check = options.pop("check", False)
    _routed(options, data, capture)
    with popen(args, **options) as process:
        stdout, stderr = _communicate(process, data, timeout)
        code = process.poll()
        if check and code:
            raise subprocess.CalledProcessError(
                code, process.args, output=stdout, stderr=stderr
            )
    return subprocess.CompletedProcess(process.args, code, stdout, stderr)

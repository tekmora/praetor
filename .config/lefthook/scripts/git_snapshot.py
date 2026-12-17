"""Export isolated Git snapshots and sweep expired copies."""

import contextlib
import os
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path

from common import HookError, clean_env, git, index_env, run

SNAPSHOT_GIT_CONFIG = ("-c", "core.autocrlf=false")
# A commit snapshot clones without checkout or hardlinks; the source keeps a remote name of
# its own so the adopter's origin can be restored under "origin".
SNAPSHOT_CLONE = (
    "git",
    "clone",
    "--quiet",
    "--no-hardlinks",
    "--no-checkout",
    "--origin",
    "praetor-snapshot",
)

# A snapshot whose hook was killed (a timeout, a cancelled push) keeps its directory: a commit
# snapshot holds a full clone, 0.6-0.7 GB. Before a new snapshot, the directories of this prefix
# that this user owns and nobody touched for SNAPSHOT_STALE_S are removed; no hook runs that long.
SNAPSHOT_PREFIX = "praetor-hook-"
SNAPSHOT_STALE_S = 3 * 60 * 60
MAX_STALE_SNAPSHOTS = 256
MAX_SNAPSHOT_REFS = 4096


def _writable_retry(function, path, _exc):
    """rmtree onexc: make the parent and the entry writable, then retry the removal once."""
    for target in (os.path.dirname(path), path):
        with contextlib.suppress(OSError):
            os.chmod(target, os.stat(target).st_mode | stat.S_IWUSR | stat.S_IXUSR)
    function(path)


def sweep_stale_snapshots(root=None, now=None):
    """Remove leaked snapshot directories in root (the temporary directory); the count removed."""
    root = Path(root or tempfile.gettempdir())
    now = time.time() if now is None else now
    removed = 0
    for entry in sorted(root.glob(SNAPSHOT_PREFIX + "*"))[:MAX_STALE_SNAPSHOTS]:
        with contextlib.suppress(OSError):
            info = entry.lstat()
            if (
                not stat.S_ISDIR(info.st_mode)
                or now - info.st_mtime < SNAPSHOT_STALE_S
                or (hasattr(os, "getuid") and info.st_uid != os.getuid())
            ):
                continue
            if sys.version_info >= (3, 12):
                shutil.rmtree(entry, onexc=_writable_retry)
            else:  # Python 3.10 and 3.11 (the hooks' floor) name the callback onerror
                shutil.rmtree(
                    entry, onerror=_writable_retry
                )  # pylint: disable=deprecated-argument
            removed += 1
    return removed


@contextlib.contextmanager
def snapshot(ref=None):
    """Export the exact index or commit; never stash, stage, or edit the source. Leaked snapshots of
    killed hooks are swept first (sweep_stale_snapshots)."""
    sweep_stale_snapshots()
    with tempfile.TemporaryDirectory(prefix=SNAPSHOT_PREFIX) as directory:
        dest = Path(directory)
        env = clean_env()
        if ref is None:
            _export_index(dest, env)
        else:
            _export_commit(dest, ref, env)
        yield dest


def _export_index(dest, env):
    """Write the index the commit will record into dest, as a repository of its own."""
    # Snapshot checks consume repository bytes, not the operator's checkout
    # preference. Without this pin, Windows' core.autocrlf=true rewrites LF
    # shell/YAML blobs to CRLF and the isolated gate rejects bytes absent from
    # the index it claims to inspect. The export reads the index the commit will
    # record (index_env), never the stale .git/index clean_env would select.
    git(
        *SNAPSHOT_GIT_CONFIG,
        "checkout-index",
        "--all",
        "--force",
        f"--prefix={dest}/",
        env=index_env(),
    )
    # Lefthook's validator requires a repository even though it only
    # validates configuration. This metadata belongs solely to the export.
    run(["git", "init", "--quiet", str(dest)], env=env)


def _snapshot_ref_updates(refs):
    """Build one Git stdin transaction, refusing remote refs beyond the snapshot bound."""
    entries = refs.decode().splitlines()
    if len(entries) > MAX_SNAPSHOT_REFS:
        raise HookError(f"origin exceeds {MAX_SNAPSHOT_REFS} remote-tracking refs")
    updates = []
    for line in entries[:MAX_SNAPSHOT_REFS]:
        fields = line.split(maxsplit=2)
        if len(fields) != 2:
            raise HookError(
                f"origin snapshot (limit {MAX_SNAPSHOT_REFS} remote-tracking refs): "
                f"malformed ref line {line[:200]!r}"
            )
        oid, name = fields
        updates.append(f"update {name} {oid}\n")
    return "".join(updates).encode()


def _export_commit(dest, ref, env):
    """Clone this repository into dest with origin and its refs, detached at ref."""
    source = git("rev-parse", "--show-toplevel", env=env).decode().strip()
    origin = (
        run(
            ["git", "config", "--get", "remote.origin.url"],
            env=env,
            allowed=(0, 1),
        )
        .decode()
        .strip()
    )
    refs = git(
        "for-each-ref",
        "--format=%(objectname) %(refname)",
        "refs/remotes/origin/",
        env=env,
    )
    updates = _snapshot_ref_updates(refs)
    run([*SNAPSHOT_CLONE, source, str(dest)], env=env)
    if origin:
        run(["git", "remote", "add", "origin", origin], cwd=dest, env=env)
    if updates:
        run(["git", "update-ref", "--stdin"], cwd=dest, env=env, data=updates)
    run(
        ["git", *SNAPSHOT_GIT_CONFIG, "checkout", "--quiet", "--detach", ref],
        cwd=dest,
        env=env,
    )

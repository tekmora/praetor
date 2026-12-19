"""Read-only periodic checkpoint and draft-publication planner."""

import argparse
import json
import os
import re
import stat
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

from common import HookBudget, HookError, prepare_checkpoint_session, run_bounded

MAX_OUTPUT = 1024 * 1024
MAX_PATHS = 10000
MAX_WORKTREES = 512
MAX_UNFINISHED_WORKTREES = 20
MAX_WORKTREE_ACTIONS = 10
OPEN_ITEMS_LIMIT = 1024 * 1024
SESSION_ENV = "PRAETOR_CHECKPOINT_SESSION"
MAX_RECORD_BYTES = 512 * 1024
# Beside a session's record, an empty file with this suffix says the record is incomplete: a tool
# event the hook guard refused never recorded its worktree (.config/agent/hooks/helper_guard.py
# writes it, and .config/agent/hooks/checkpoint.py when the guard is the file it cannot load;
# test_checkpoint.py holds the spellings equal). Each refusal touches the marker. A stop reads no
# owned set while it stands, and drops it only when it returns not due (_clear_incomplete_marker).
# A stop drops the marker under the lock of that marker: it creates the lock (exclusively) before it
# renames the marker to a claim, named for that call alone (the marker's name, CLAIM_SUFFIX, the
# process and a nonce), and removes the lock once it has unlinked the claim or put the marker
# back. Overlapping stops never share a claim: the one that finds the lock held leaves the marker
# for the next. The lock, the claims and a generation counter stand in a folder of their own below
# the sessions folder (CLAIM_FOLDER), so the session records never count against CLAIM_SCAN_LIMIT.
# A reader takes the marker for unresolved while the marker, a claim of it, or the lock stands, read
# in that order and the lock last: the lock outlives every moment at which the marker is away. The
# three reads are not one instant, so the reader also reads the generation around them: the stop
# makes it odd (a claim is in progress) before it renames the marker and even again, one step
# further, after the marker is back, so a reader whose reads overlapped any part of a claim sees the
# generation differ or odd, and takes the marker for unresolved (_marker_stands). A claim or a
# lock that stays (an interruption, a failed restore) stands for the marker; the next stop puts the
# marker back before it reads the record, and removes a lock whose owner is gone or that is older
# than LOCK_MAX_AGE (_recover_marker_claim). A lock dated in the future is as stale as an old one, a
# lock token nobody can read (undecodable bytes, no number, a number no process has) is judged by
# its age alone, and a generation file that holds no number is written again with a fresh even one
# once no live stop holds the lock (_settle_generation). Claim folder entries nobody reads any more
# (the generation file of a marker that does not stand, the temporary file of a killed write) are
# removed once they are idle for GENERATION_MAX_AGE (LOCK_MAX_AGE for the temporary file), as the
# claim of a stop is unlinked and by every stop's recovery (_prune_claim_files). A generation file
# is never removed with the claim: a reader that read it absent before a claim, and absent again
# after the claim cleared the marker, could not tell that a claim ran between its reads.
INCOMPLETE_SUFFIX = ".incomplete"
CLAIM_SUFFIX = ".clear"
CLAIM_FOLDER = "claims"
LOCK_SUFFIX = ".lock"
GENERATION_SUFFIX = ".generation"
# How often a reader looks again when a stop's claim overlapped its reads, before it reads the
# marker as unresolved.
READ_ATTEMPTS = 3
# The longest a stop runs is its client's timeout (90 s); a lock older than that has no live owner.
LOCK_MAX_AGE = 90
# The most entries of the claim folder read to find the claims of a marker; more is unresolved.
CLAIM_SCAN_LIMIT = 65536
# A generation file holds one to this many ASCII digits (a stop adds two per claim, and a number a
# recovery writes is the clock's seconds doubled: twenty digits hold them all); anything else
# (empty, a letter, a longer run, which int() refuses past 4300 digits) holds no number.
GENERATION_DIGITS = 20
# A lock token is read from at most this many bytes: the token a stop writes is under forty.
LOCK_TOKEN_LIMIT = 256
# A claim folder entry nobody reads any more goes after this many seconds untouched
# (_prune_claim_files): the generation file of a marker that does not stand, as long as the window
# a stop looks back on, and the temporary file of a generation write that was killed after
# LOCK_MAX_AGE, longer than any write.
GENERATION_MAX_AGE = 24 * 60 * 60
# The most entries one stop removes from the claim folder.
PRUNE_LIMIT = 256
# The names of a claim folder's own files: <marker>.generation, its temporary files
# (<marker>.generation.<pid>-<nonce>), and the claims and the lock of a marker (group 1 is the
# marker).
GENERATION_FILE_RE = re.compile(
    r"([0-9a-f]{16}\.incomplete)\.generation(\.[0-9]+-[0-9a-f]{8})?"
)
CLAIMING_FILE_RE = re.compile(r"([0-9a-f]{16}\.incomplete)(?:\.clear|\.lock)")
OWNERSHIP_UNKNOWN_REASON = "worktree ownership unknown: judged by recent activity"
SESSION_HASH_RE = re.compile(r"^[0-9a-f]{16}$")
# The hook has no session-start timestamp; recent Git admin-file activity stands in for
# "created or changed by this session" and deliberately excludes older inventory worktrees.
WORKTREE_ACTIVITY_WINDOW = 24 * 60 * 60
WORKTREE_CHECK_BUDGET = 22
WORKTREE_CHECK_WORKERS = 8
WORKTREE_COMMAND_TIMEOUT = 1
# Seconds per Git call of the landed-by-content check, which diffs and applies a whole branch.
LANDED_CHECK_TIMEOUT = 5
# Seconds for git check-ref-format, the judge of a remote or base name.
REF_CHECK_TIMEOUT = 5
PULL_REQUEST_TIMEOUT = 2
# gh 2.100.0 requests the first 100 contexts for pr list; equality is incomplete.
MAX_CHECKS = 100
# GitHub reports check-run start times in UTC with second precision.
START_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
TIMEOUT = 5
PUBLIC_ACTIONS = [
    "Review the owned public paths and run the required verification gates.",
    "Create a normal signed-off commit after review: git commit -s.",
]
PUSH_ACTION = "Push the reviewed checkpoint with normal git push after verification."
PR_ACTION = "Create a draft PR with an explicit head and base after review."
# The hosted gates Praetor emits fail on a draft by design: their first step prints an error
# annotation with exactly this title and message and exits 1, and the gate runs once the pull
# request is marked ready (internal/ghworkflow/hostedgate.go; a Go test holds both lines to it).
DRAFT_GATE_TITLE = "Gate not run on a draft"
DRAFT_GATE_MESSAGE = (
    "The gate did not run because the pull request is a draft."
    " It runs when the pull request is marked ready for review."
)
# Bounds of the one annotation read on a draft: check suites, failed runs per suite, and
# annotations per run. The draft annotation is the first one a refused job writes.
MAX_DRAFT_SUITES = 50
MAX_DRAFT_RUNS = 50
MAX_DRAFT_ANNOTATIONS = 10
DRAFT_GATE_QUERY = (
    "query($owner: String!, $name: String!, $oid: GitObjectID!) {"
    " repository(owner: $owner, name: $name) { object(oid: $oid) { ... on Commit {"
    f" checkSuites(first: {MAX_DRAFT_SUITES}) {{ nodes {{"
    f" checkRuns(first: {MAX_DRAFT_RUNS},"
    " filterBy: {checkType: LATEST, conclusions: [FAILURE]}) {"
    f" nodes {{ name annotations(first: {MAX_DRAFT_ANNOTATIONS})"
    " { nodes { title message } } }"
    " } } } } } } }"
)
OID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
REPO_PART = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
REF_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")


class CheckpointError(Exception):
    """A bounded, actionable planner failure."""


class _BudgetExhausted(Exception):
    """Stop the whole judgement, including checks that recover from Git errors."""


BUDGET_REASON = "pull request state not verified (worktree check budget exhausted)"


def _command_env(index, argv):
    """Isolate repository selection and keep Git trace output out of ref diagnostics."""
    env = dict(os.environ)
    for key in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_EXTERNAL_DIFF",
        "GIT_DIFF_OPTS",
    ):
        env.pop(key, None)
    env.update(
        GIT_TERMINAL_PROMPT="0", GH_PROMPT_DISABLED="1", PYTHONDONTWRITEBYTECODE="1"
    )
    if index is not None:
        env["GIT_INDEX_FILE"] = str(index)
    if argv[0] == "git" and argv[1] in {
        "check-ref-format",
        "rev-parse",
        "symbolic-ref",
        "show-ref",
        "config",
        "ls-remote",
        "merge-base",
    }:
        env = {k: v for k, v in env.items() if not k.startswith("GIT_TRACE")}
        if argv[1] == "show-ref":
            env["LC_ALL"] = "C"  # Match Git's untranslated ref diagnostics.
    return env


def _require_capture_result():
    """Reject partial adoptions with an older common.py before starting a command."""
    if "capture_result" not in (run_bounded.__kwdefaults__ or {}):
        raise HookError(
            "common.py lacks run_bounded capture_result. Rerun praetorctl adopt."
        )


def _run(
    argv,
    root,
    *,
    allowed=(0,),
    network=False,
    timeout=None,
    index=None,
    ref_check=False,
    budget=None,
):
    """Run a bounded command, retaining exit status and stderr for ref checks."""
    try:
        _require_capture_result()
        limit = timeout if timeout is not None else (15 if network else TIMEOUT)
        env = _command_env(index, argv)
        return run_bounded(
            argv,
            cwd=root,
            timeout=budget.timeout(limit) if budget else limit,
            max_output=MAX_OUTPUT,
            allowed=allowed,
            env=env,
            capture_result=ref_check,
        )
    except HookError as error:
        prefix = (
            "Git name check failed: " if argv[:2] == ["git", "check-ref-format"] else ""
        )
        raise CheckpointError(prefix + str(error)) from error
    finally:
        # Both a timed-out child and a late success consume the shared deadline.
        if budget and time.monotonic() >= budget.expires:
            raise _BudgetExhausted(BUDGET_REASON)


def _git(root, *args, **kwargs):
    """Run Git through the checkpoint command boundary."""
    return _run(["git", *args], root, **kwargs)


def _git_text(command, raw, *, path=False, allow_empty=False):
    """Remove exactly Git's record LF. Only a filesystem path can contain another LF."""
    value = raw[:-1]
    if (
        not raw.endswith(b"\n")
        or (not value and not allow_empty)
        or b"\0" in value
        or (not path and b"\n" in value)
    ):
        raise CheckpointError(f"git {command} returned malformed text")
    try:
        return os.fsdecode(value)
    except UnicodeError as error:
        raise CheckpointError(f"git {command} returned undecodable text") from error


def _optional_git_text(command, result, *, allow_empty=False):
    """Distinguish a missing value (status 1) from a truncated successful answer."""
    if result.returncode == 1 and not result.stdout and not result.stderr:
        return None
    if result.returncode:
        raise CheckpointError(f"git {command} exited {result.returncode}")
    return _git_text(command, result.stdout, allow_empty=allow_empty)


def _config_value(result):
    """Read one `git config --null` value, which may hold line feeds; None when it is unset."""
    if result.returncode == 1 and not result.stdout and not result.stderr:
        return None
    value = result.stdout[:-1]
    if result.returncode or not result.stdout.endswith(b"\0") or b"\0" in value:
        raise CheckpointError("git config returned a malformed value")
    return value


def _git_oid(command, raw):
    """Require one full lowercase SHA-1 or SHA-256 object ID and its LF."""
    oid = _git_text(command, raw)
    if not raw.isascii() or not OID.fullmatch(oid):
        raise CheckpointError(f"git {command} returned a malformed object ID")
    return oid


def _git_numbers(command, raw, count=1):
    """Read Git's unsigned decimal fields, tab-separated in left/right counts."""
    fields = _git_text(command, raw).split("\t")
    if (
        not raw.isascii()
        or len(fields) != count
        or any(not re.fullmatch("[0-9]{1,20}", field) for field in fields)
    ):
        raise CheckpointError(f"git {command} returned a malformed count")
    return tuple(map(int, fields))


def _git_flag(command, raw):
    """Read a literal Git boolean."""
    if raw not in (b"true\n", b"false\n"):
        raise CheckpointError(f"git {command} returned a malformed flag")
    return raw == b"true\n"


# Windows has no raw byte names: it would replace a byte escape and ask Git about another ref.
POSIX = os.name == "posix"


def _valid_ref_argument(name):
    """Keep option-like names and unrepresentable arguments out of Git calls."""
    if (
        not isinstance(name, str)
        or not 1 <= len(name) <= 200
        or name.startswith("-")
        or "\0" in name
    ):
        return False
    try:
        # Restrict surrogates to byte escapes even where fsencode uses surrogatepass.
        name.encode("utf-8", "surrogateescape" if POSIX else "strict")
        os.fsencode(name)
    except UnicodeEncodeError:
        return False
    return True


def _valid_ref_name(name, *, remote=False, budget=None):
    """Check a literal full ref without expanding branch shorthand."""
    if not _valid_ref_argument(name) or (not remote and name == "HEAD"):
        return False
    ref = f"refs/remotes/{name}/x" if remote else f"refs/heads/{name}"
    result = _git(
        Path(__file__).resolve().parent,
        "check-ref-format",
        ref,
        timeout=REF_CHECK_TIMEOUT,
        ref_check=True,
        budget=budget,
    )
    if result.returncode in (0, 1) and not result.stdout and not result.stderr:
        return result.returncode == 0
    diagnostic = result.stderr[:512].partition(b"\n")[0]
    detail = diagnostic.decode("utf-8", "replace")
    raise CheckpointError(
        f"Git name check failed: git check-ref-format exited {result.returncode}"
        + (f": {detail}" if detail else "")
    )


# Descriptor-relative opens are how the policy path is confined: each component is opened
# beneath the previous one and never through a link. Windows has no dir_fd support and no
# O_DIRECTORY or O_NOFOLLOW, so there the evaluator raised AttributeError before it read
# anything, and every checkpoint hook in an adopted repository failed.
DESCRIPTOR_RELATIVE = (
    os.open in os.supports_dir_fd
    and hasattr(os, "O_DIRECTORY")
    and hasattr(os, "O_NOFOLLOW")
)
POLICY_PARTS = (".config", "agent")
POLICY_FILE = "checkpoint.json"


def _policy_bytes(root):
    """Read the optional checkpoint policy using the platform's confined reader."""
    if DESCRIPTOR_RELATIVE:
        return _policy_bytes_relative(root)
    return _policy_bytes_checked(root)


def _policy_bytes_relative(root):
    """Read the policy through descriptor-relative opens, closing every descriptor here.

    One directory is held at a time: a parent is closed once its child is open, and the
    last one once the policy file is open or an open failed. The stream is opened with
    closefd=False and the descriptor closed below, because a wrap that fails (the policy
    path is a directory) leaves a descriptor it was meant to own open.
    """
    directories = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        directory = os.open(root, directories)
        try:
            for part in POLICY_PARTS:
                parent = directory
                directory = os.open(part, directories, dir_fd=parent)
                os.close(parent)
            descriptor = os.open(
                POLICY_FILE,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=directory,
            )
        finally:
            os.close(directory)
        try:
            with open(descriptor, "rb", closefd=False) as stream:
                return _read_policy(stream)
        finally:
            os.close(descriptor)
    except FileNotFoundError:
        return None


def _redirects(info):
    """Whether an lstat result is a link, including a Windows junction or other reparse point."""
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(
        attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def _policy_bytes_checked(root):
    """Read the policy where descriptor-relative opens are unavailable.

    Every component is inspected without following it and refused if it redirects or is not
    a directory, with the errors the descriptor path raises for the same layouts. The file is
    then opened and must be the file that was inspected. Unlike the descriptor path this
    detects a component replaced between inspection and open rather than preventing it; it
    is the confinement this platform's API allows.
    """
    path = Path(root)
    try:
        for index, part in enumerate(("",) + POLICY_PARTS):
            path = path / part if part else path
            info = os.lstat(path)
            if _redirects(info):
                raise OSError(f"checkpoint policy path component is a link: {index}")
            if not stat.S_ISDIR(info.st_mode):
                raise NotADirectoryError(
                    f"checkpoint policy path component is not a directory: {index}"
                )
        path = path / POLICY_FILE
        inspected = os.lstat(path)
        if _redirects(inspected):
            raise OSError("checkpoint configuration is a link")
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except FileNotFoundError:
        return None
    try:
        return _read_inspected(descriptor, inspected)
    finally:
        os.close(descriptor)


def _read_inspected(descriptor, inspected):
    """Read the policy from descriptor, which must be the file that was inspected.

    The caller keeps the descriptor and closes it: a wrap that fails (the policy path is a
    directory) leaves a descriptor it was meant to own open.
    """
    with open(descriptor, "rb", closefd=False) as stream:
        if not os.path.samestat(inspected, os.fstat(stream.fileno())):
            raise CheckpointError(
                "checkpoint configuration was replaced while it was read"
            )
        return _read_policy(stream)


def _read_policy(stream):
    """Read a regular policy file within the configured byte limit."""
    info = os.fstat(stream.fileno())
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_OUTPUT:
        raise CheckpointError(
            "checkpoint configuration must be a regular file <= 1 MiB"
        )
    raw = stream.read(MAX_OUTPUT + 1)
    if len(raw) > MAX_OUTPUT:
        raise CheckpointError("checkpoint configuration exceeds 1 MiB")
    return raw


def _config(root):
    """Load and validate the checkpoint policy, disabling an absent policy."""
    try:
        raw = _policy_bytes(root)
        if raw is None:
            return {"enabled": False}
        pairs = []
        value = json.loads(
            raw, object_pairs_hook=lambda items: (pairs.append(items), dict(items))[1]
        )
    except (OSError, ValueError, RecursionError) as error:
        raise CheckpointError(
            "invalid or inaccessible checkpoint configuration"
        ) from error
    return _validate_config(value, pairs)


CONFIG_FIELDS = frozenset(
    {
        "version",
        "enabled",
        "commit_after_minutes",
        "commit_after_files",
        "on_stop",
        "publish",
        "remote",
        "base",
        "repository",
        "branch_prefixes",
        "require_pr",
    }
)
OPTIONAL_CONFIG_FIELDS = frozenset(
    {"enforce_batch_scope", "require_checks", "required_checks"}
)


def _validate_config(value, pairs):
    """Reject duplicate keys and malformed checkpoint policy fields."""
    if any(len(dict(items)) != len(items) for items in pairs):
        raise CheckpointError("checkpoint configuration contains duplicate keys")
    if (
        not isinstance(value, dict)
        or type(value.get("version")) is not int
        or value.get("version") != 1
    ):
        raise CheckpointError("checkpoint configuration requires version 1")
    if not CONFIG_FIELDS.issubset(value) or not set(value).issubset(
        CONFIG_FIELDS | OPTIONAL_CONFIG_FIELDS
    ):
        raise CheckpointError("checkpoint configuration has unknown or missing fields")
    if any(
        type(value[name]) is not bool
        for name in ("enabled", "on_stop", "publish", "require_pr")
    ):
        raise CheckpointError("checkpoint boolean fields must be booleans")
    _validate_review_policy(value)
    _validate_thresholds_and_refs(value)
    _validate_repository(value["repository"], value["branch_prefixes"])
    return value


def _accepted_policy_name(value, field):
    """Whether Git accepts the remote or base name of the policy.

    A disabled policy publishes nothing. Stop still reads both names for its linked worktrees, as
    one full ref that has to exist, and an unknown ref proves no landing. A check that cannot
    answer therefore stops nothing there; a name Git refuses stays refused.
    """
    try:
        return _valid_ref_name(value[field], remote=field == "remote")
    except CheckpointError:
        if value["enabled"]:
            raise
        return True


def _validate_thresholds_and_refs(value):
    """Validate checkpoint thresholds and check remote and base names in Git."""
    if (
        type(value["commit_after_minutes"]) is not int
        or not 1 <= value["commit_after_minutes"] <= 1440
        or type(value["commit_after_files"]) is not int
        or not 1 <= value["commit_after_files"] <= 1000
    ):
        raise CheckpointError("checkpoint thresholds are outside their bounds")
    for field in ("remote", "base"):
        if not _accepted_policy_name(value, field):
            raise CheckpointError(f"checkpoint {field} is not a valid Git name")
        # JSON can spell the same Git bytes in two ways; keep the one Git answers are read in.
        value[field] = os.fsdecode(os.fsencode(value[field]))


def _validate_repository(repo, prefixes):
    """Validate the forge repository name and allowed branch prefixes."""
    if (
        not isinstance(repo, str)
        or repo.count("/") != 1
        or any(
            item in {".", ".."} or not REPO_PART.fullmatch(item)
            for item in repo.split("/")
        )
        or not isinstance(prefixes, list)
        or not 1 <= len(prefixes) <= 32
        or any(
            not isinstance(item, str)
            or not REF_NAME.fullmatch(item)
            or not item.endswith("/")
            or ".." in item
            or "//" in item
            for item in prefixes
        )
    ):
        raise CheckpointError("checkpoint repository or branch_prefixes is malformed")


def _validate_review_policy(value):
    """Validate review booleans, required check names and their bounds."""
    for key in ("enforce_batch_scope", "require_checks"):
        if key in value and type(value[key]) is not bool:
            raise CheckpointError("checkpoint boolean fields must be booleans")
    names = value.get("required_checks", [])
    if (
        not isinstance(names, list)
        or len(names) > 64
        or any(
            not isinstance(name, str)
            or not 1 <= len(name) <= 200
            or name.strip() != name
            or any(ord(char) < 32 for char in name)
            for name in names
        )
    ):
        raise CheckpointError(
            "required_checks must contain at most 64 bounded check names"
        )
    if len(set(names)) != len(names):
        raise CheckpointError("required_checks contains duplicate names")
    if names and not value.get("require_checks", False):
        raise CheckpointError("required_checks requires require_checks")
    if value.get("require_checks", False) and not (
        value["publish"] and value["require_pr"]
    ):
        raise CheckpointError("require_checks requires publication and PR observation")
    if value.get("require_checks", False) and not names:
        raise CheckpointError(
            "require_checks requires a nonempty required_checks selection"
        )


def _paths(raw):
    """Decode nonempty paths from Git's NUL-separated output."""
    return {os.fsdecode(item) for item in raw.split(b"\0") if item}


def _public(path):
    """Report whether a path belongs to the public checkpoint batch."""
    return path not in (
        ".standards-receipt.json",
        ".workingdir",
    ) and not path.startswith(".workingdir/")


WORKTREE_DIFF = ("--no-ext-diff", "--no-textconv", "--ignore-submodules=all")
NAME_ONLY = ("--name-only", "-z", "--no-renames")


def _diff_names(root, *options, **limits):
    """Read changed paths with external diff and text conversion disabled."""
    return _paths(_git(root, "diff", *WORKTREE_DIFF, *options, **limits))


def _worktree(root, timeout=None, budget=None):
    """Collect tracked and untracked public worktree changes."""
    limits = {"timeout": timeout, "budget": budget}
    tracked = _diff_names(root, *NAME_ONLY, "--", **limits)
    untracked = _paths(
        _git(root, "ls-files", "--others", "--exclude-standard", "-z", "--", **limits)
    )
    staged = _diff_names(root, "--cached", *NAME_ONLY, "--", **limits)
    private_writes = _diff_names(
        root, "--cached", *NAME_ONLY, "--diff-filter=ACMRTUXB", "--", **limits
    )
    conflicts = _paths(_git(root, "ls-files", "-u", "-z", **limits))
    public = {name for name in tracked | staged | untracked if _public(name)}
    if len(public) > MAX_PATHS:
        raise CheckpointError(f"changed public path count exceeds {MAX_PATHS}")
    if any(
        name == ".workingdir" or name.startswith(".workingdir/")
        for name in private_writes
    ):
        raise CheckpointError("private .workingdir content is staged")
    if conflicts:
        raise CheckpointError("unresolved merge conflict in worktree")
    return public


def _listed_worktrees(root):
    """Read a bounded NUL-delimited worktree listing; record fields cannot contain NUL."""
    fields = _git(
        root, "worktree", "list", "--porcelain", "-z", timeout=WORKTREE_COMMAND_TIMEOUT
    ).split(b"\0")
    entries = []
    entry = {}
    for raw in fields:
        field = os.fsdecode(raw)
        if not field:
            if entry:
                entries.append(entry)
                entry = {}
            if len(entries) >= MAX_WORKTREES:
                break
            continue
        key, separator, value = field.partition(" ")
        if key == "worktree" and separator:
            entry["path"] = value
        elif key in {"bare", "prunable", "detached"}:
            entry[key] = True
        elif key in {"HEAD", "branch"} and separator:
            entry[key] = value
    if entry and len(entries) < MAX_WORKTREES:
        entries.append(entry)
    return entries


def _gitdir(path, common_dir):
    """Resolve a worktree's admin directory from its .git directory or pointer file."""
    marker = path / ".git"
    try:
        if marker.is_dir():
            return marker.resolve()
        raw = marker.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError):
        return common_dir if path.resolve() == Path(common_dir).parent else None
    if len(raw) > 4096 or not raw.startswith("gitdir: "):
        return None
    # Git reads the target as written after "gitdir: ", blanks at its start included; only the
    # line end goes.
    target = Path(raw[8:].rstrip("\r\n"))
    return (target if target.is_absolute() else marker.parent / target).resolve()


def _worktree_recent(path, common_dir, now):
    """Use admin-directory and selected state-file mtimes as bounded activity evidence."""
    directory = _gitdir(path, common_dir)
    if directory is None:
        return False
    candidates = (
        directory,
        directory / "HEAD",
        directory / "index",
        directory / "logs" / "HEAD",
    )
    newest = 0
    for candidate in candidates:
        try:
            newest = max(newest, candidate.stat().st_mtime)
        except OSError:
            continue
    age = now - newest
    return newest > 0 and 0 <= age <= WORKTREE_ACTIVITY_WINDOW


# Characters that continue a name, a dot aside: a branch may hold "/", a directory name may not,
# and a whole path is bounded by white space. A dot continues a name only when a name character
# follows it, so a name that ends a sentence still counts. OPEN.md holds a name when nothing on
# either side continues it: "branch=feat/x" and ".../worktrees/x." name the worktree, while
# "feat/x2", "old-x" and "x.old" do not.
BRANCH_NAME_CHARS = "A-Za-z0-9_/-"
DIRECTORY_NAME_CHARS = "A-Za-z0-9_-"


def _name_held(open_text, name, chars):
    """Whether open_text holds name with no name character, or dot and name character, around it."""
    if not name:
        return False
    pattern = f"(?<![.{chars}])" + re.escape(name) + f"(?![{chars}]|\\.[{chars}])"
    return re.search(pattern, open_text) is not None


def _path_held(open_text, path):
    """Whether open_text holds path bounded by white space, a sentence-ending dot allowed."""
    pattern = r"(?<!\S)" + re.escape(path) + r"(?![^\s.]|\.\S)"
    return bool(path) and re.search(pattern, open_text) is not None


def _named_worktree(open_text, entry):
    """Match branch, directory name, or whole path in bounded OPEN.md text."""
    return (
        _name_held(
            open_text,
            entry.get("branch", "").removeprefix("refs/heads/"),
            BRANCH_NAME_CHARS,
        )
        or _name_held(open_text, Path(entry["path"]).name, DIRECTORY_NAME_CHARS)
        or _path_held(open_text, entry["path"])
    )


def _open_worktree_text(root):
    """Read only the bounded OPEN ledger; a missing ledger names no worktrees."""
    try:
        with (Path(root) / ".workingdir" / "OPEN.md").open("rb") as stream:
            raw = stream.read(OPEN_ITEMS_LIMIT + 1)
    except FileNotFoundError:
        return ""
    if len(raw) > OPEN_ITEMS_LIMIT:
        raise CheckpointError(".workingdir/OPEN.md exceeds 1 MiB")
    return raw.decode("utf-8", errors="replace")


def _resolve_ref(path, ref, budget=None):
    """Resolve HEAD or a full ref exactly, returning empty only for a missing ref."""
    result = _git(
        path,
        "show-ref",
        "--verify",
        "--hash",
        ref,
        timeout=WORKTREE_COMMAND_TIMEOUT if budget else TIMEOUT,
        budget=budget,
        ref_check=True,
    )
    if result.returncode == 0:
        return _git_oid("show-ref", result.stdout)
    # Without --quiet Git can die (128) for a missing ref. Match only that diagnostic.
    missing = b"fatal: '%s' - not a valid ref\n" % os.fsencode(ref)
    if not result.stdout and (
        (result.returncode == 1 and not result.stderr)
        or (result.returncode == 128 and result.stderr == missing)
    ):
        return ""
    raise CheckpointError(f"git show-ref exited {result.returncode}")


def _unmoved(path, refs, budget):
    """Whether every ref still names the commit a judgement used.

    A commit or fetch made while the check runs is not part of what it proved.
    """
    return all(_resolve_ref(path, ref, budget) == oid for ref, oid in refs.items())


def _rev_list_count(path, *refs, budget=None):
    """Count HEAD commits outside refs, with a bounded Git call."""
    raw = _git(
        path,
        "rev-list",
        "--count",
        "HEAD",
        "--not",
        *refs,
        "--",
        timeout=WORKTREE_COMMAND_TIMEOUT,
        budget=budget,
    )
    return _git_numbers("rev-list", raw)[0]


def _worktree_base_ahead(path, cfg, budget):
    """Return whether this branch is pushed to its configured remote and ahead of base."""
    branch = _branch(path, timeout=WORKTREE_COMMAND_TIMEOUT, budget=budget)
    if not branch:
        return False
    tracking = f"refs/remotes/{cfg['remote']}/"
    tip = _resolve_ref(path, tracking + branch, budget)
    if not tip:
        return False
    base = _resolve_ref(path, tracking + cfg["base"], budget)
    ahead = (
        bool(base)
        and _rev_list_count(path, tip, budget=budget) == 0
        and _rev_list_count(path, base, budget=budget) > 0
    )
    used = {tracking + branch: tip, tracking + cfg["base"]: base}
    if not _unmoved(path, used, budget):
        raise CheckpointError("a tracking ref moved during the worktree check")
    return ahead


def _pull_request_argv(cfg, branch=None):
    """Build the bounded repository listing or one explicit-head PR probe."""
    argv = ["gh", "pr", "list", "--repo", cfg["repository"], "--state", "all"]
    if branch:
        argv.extend(("--head", branch))
    return [
        *argv,
        "--limit",
        "200",
        "--json",
        "headRefName,state,headRefOid,baseRefName",
    ]


def _pull_request_rows(raw, kind):
    """Decode a bounded PR listing and reject unknown row shapes or states."""
    rows = json.loads(raw)
    if not isinstance(rows, list) or len(rows) > 200:
        raise CheckpointError(f"pull request {kind} is malformed")
    if any(
        not isinstance(row, dict)
        or not isinstance(row.get("headRefName"), str)
        or row.get("state") not in {"OPEN", "CLOSED", "MERGED"}
        or not isinstance(row.get("headRefOid", ""), str)
        or not isinstance(row.get("baseRefName", ""), str)
        for row in rows
    ):
        raise CheckpointError(f"pull request {kind} is malformed")
    return rows


def _row_marks(row):
    """A row's state; a merged row also names the head it carried and the base it landed on."""
    if row["state"] != "MERGED":
        return {row["state"]}
    return {"MERGED", ("MERGED", row.get("headRefOid", ""), row.get("baseRefName", ""))}


def _list_pull_requests(root, cfg, deadline):
    """Return validated states from repository PR listing with bounded retry."""
    last_error = ""
    backoffs = (1, 2)
    for attempt in range(3):
        if time.monotonic() >= deadline:
            break
        try:
            raw = _run(
                _pull_request_argv(cfg),
                root,
                network=True,
                allowed=(0,),
                timeout=PULL_REQUEST_TIMEOUT,
            )
            rows = _pull_request_rows(raw, "listing")
            states = {}
            for row in rows:
                states.setdefault(row["headRefName"], set()).update(_row_marks(row))
            return states, ""
        except (CheckpointError, ValueError, TypeError) as error:
            last_error = str(error)
            if attempt < len(backoffs):
                delay = backoffs[attempt]
                if time.monotonic() + delay > deadline:
                    break
                time.sleep(delay)
    return None, last_error or "worktree check budget exhausted"


def _probe_one_pull_request(root, cfg, branch):
    """Return the validated states for one explicit branch-head query."""
    raw = _run(
        _pull_request_argv(cfg, branch),
        root,
        network=True,
        allowed=(0,),
        timeout=PULL_REQUEST_TIMEOUT,
    )
    rows = _pull_request_rows(raw, "probe")
    return set().union(
        *(_row_marks(row) for row in rows if row["headRefName"] == branch)
    )


def _probe_pull_requests(root, cfg, branches, states, deadline):
    """Probe at most three absent branches; unavailable state stays explicitly unverified."""
    probes = 0
    for branch in branches:
        if branch in states or probes >= 3 or time.monotonic() >= deadline:
            continue
        probes += 1
        try:
            states[branch] = _probe_one_pull_request(root, cfg, branch)
        except (CheckpointError, ValueError, TypeError, KeyError):
            states[branch] = {"UNVERIFIED"}
    return states


def _pull_request_states(root, cfg, branches, deadline):
    """Read all PR heads once, then probe at most three absent branches."""
    if not cfg.get("enabled") or not cfg.get("repository"):
        return {}, "checkpoint config disabled or repository missing"
    if not branches:
        return {}, ""
    if time.monotonic() >= deadline:
        return None, "worktree check budget exhausted"
    states, error = _list_pull_requests(root, cfg, deadline)
    if error:
        return None, error
    return _probe_pull_requests(root, cfg, branches, states, deadline), ""


GATE_SCRATCH_RE = re.compile(r"gate-([1-9][0-9]{0,9})-[0-9]{1,20}")
MAX_GATE_CMDLINE = 16 * 1024


def _gate_scratch_pid(resolved, worktree_paths):
    """Recognize a gate path beneath any listed checkout of this repository."""
    for candidate in (resolved, *resolved.parents)[:256]:
        match = GATE_SCRATCH_RE.fullmatch(candidate.name)
        if match is None:
            continue
        parent = candidate.parent
        if (
            parent.name == "worktrees"
            and parent.parent.name == ".standards"
            and parent.parent.parent in worktree_paths
        ):
            return int(match[1])
    return None


def _live_gate_pid(pid):
    """Require bounded /proc command identity; a reused or unreadable PID fails closed."""
    try:
        with Path(f"/proc/{pid}/cmdline").open("rb") as stream:
            raw = stream.read(MAX_GATE_CMDLINE + 1)
    except OSError:
        return False
    if not raw or len(raw) > MAX_GATE_CMDLINE:
        return False
    argv = raw.rstrip(b"\0").split(b"\0")
    return (
        len(argv) >= 2
        and Path(os.fsdecode(argv[0])).name == "praetorctl"
        and argv[1] == b"gate"
    )


def _is_gate_scratch(resolved, worktree_paths):
    """Only a scratch checkout whose owning praetorctl gate is live can be skipped."""
    pid = _gate_scratch_pid(resolved, worktree_paths)
    return pid is not None and _live_gate_pid(pid)


def _existing_worktree(entry):
    """Resolve only present checkout directories; broken paths remain unselected."""
    try:
        path = Path(entry.get("path", "")).resolve(strict=True)
        return path if path.is_dir() else None
    except (OSError, RuntimeError):
        return None


def _unfinished_candidate(entry, path, *, common_dir, open_text, now, owned, paths):
    """Keep dead gate owners independently of session ownership and recent activity."""
    if _is_gate_scratch(path, paths):
        return False
    pid = _gate_scratch_pid(path, paths)
    if pid is not None:
        entry["gate_reason"] = f"gate owner pid {pid} is not a live praetorctl gate run"
        return True
    if not _worktree_recent(path, common_dir, now) or (
        owned is not None and str(path) not in owned
    ):
        return False
    return not _named_worktree(open_text, entry)


class WorktreeCandidates(list):
    """The candidates of one scan; unresolved counts the listed worktrees whose Git folder could not
    be resolved, which the scan therefore never judged."""

    unresolved = 0


def _recent_unnamed_worktrees(root, common_dir, open_text, now, owned=None):
    """Select session worktrees, retaining abandoned gate scratch regardless of ownership. A listed
    worktree whose Git folder does not resolve is counted (WorktreeCandidates.unresolved), never
    judged: the scan that skips it is no clean scan."""
    raw = _git(root, "rev-parse", "--show-toplevel", timeout=WORKTREE_COMMAND_TIMEOUT)
    root_path = Path(_git_text("rev-parse", raw, path=True)).resolve()
    entries = [(entry, _existing_worktree(entry)) for entry in _listed_worktrees(root)]
    paths = {path for _entry, path in entries if path is not None}
    candidates = WorktreeCandidates()
    for entry, resolved in entries:
        if resolved is None or resolved == root_path:
            continue
        if entry.get("bare") or entry.get("prunable"):
            continue
        if _gitdir(resolved, common_dir) is None:
            candidates.unresolved += 1
            continue
        entry["path"] = str(resolved)
        entry["branch"] = entry.get("branch", "").removeprefix("refs/heads/")
        if _unfinished_candidate(
            entry,
            resolved,
            common_dir=common_dir,
            open_text=open_text,
            now=now,
            owned=owned,
            paths=paths,
        ):
            candidates.append((entry, resolved))
    return candidates


def _session_files(common_dir):
    """(record file, incomplete marker) of the session this stop runs for, or None without one."""
    session_hash = os.environ.get(SESSION_ENV, "").strip().lower()
    if not SESSION_HASH_RE.fullmatch(session_hash):
        return None
    sessions = common_dir / "praetor-checkpoint" / "sessions"
    return (
        sessions / f"{session_hash}.json",
        sessions / f"{session_hash}{INCOMPLETE_SUFFIX}",
    )


def _read_session_record(record):
    """The set of resolved worktree paths the record file names, or None when it cannot be read."""
    try:
        with record.open("rb") as stream:
            raw = stream.read(MAX_RECORD_BYTES + 1)
        if len(raw) > MAX_RECORD_BYTES:
            return None
        data = json.loads(raw)
        if not isinstance(data, list):
            return None
        return {str(Path(p).resolve()) for p in data if isinstance(p, str)}
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None


def _session_ownership(common_dir):
    """(set of resolved worktree paths owned by the session or None if unknown, cause).

    A session whose record is marked incomplete owns nothing the record can name: the stop judges
    every recent worktree instead, as it does without a record. The cause is "" unless the folder
    of the claims cannot be read whole, which the reason of the stop names (_unreadable_cause).
    """
    files = _session_files(common_dir)
    if files is None:
        return None, ""
    try:
        if _marker_stands(files[1]):
            return None, ""
    except OSError as error:
        return None, _unreadable_cause(error)
    return _read_session_record(files[0]), ""


def _session_owned_worktrees(common_dir):
    """Return set of resolved worktree paths owned by session, or None if unknown."""
    return _session_ownership(common_dir)[0]


def _marker_stamp(path):
    """(modification time in ns, inode) of the marker file at path, or None without one.

    The guard touches the marker on every refused tool event, so the stamp changes with each.
    """
    try:
        info = path.stat()
    except OSError:
        return None
    return (info.st_mtime_ns, info.st_ino) if path.is_file() else None


def _claim_folder(marker):
    """The folder of marker's claims and lock: below the sessions folder, apart from the records."""
    return marker.parent / CLAIM_FOLDER


def _lock_path(marker):
    """The lock a stop holds while it claims marker."""
    return _claim_folder(marker) / (marker.name + LOCK_SUFFIX)


def _new_claim(marker):
    """A claim name for marker that no other call shares: CLAIM_SUFFIX, this process, a nonce."""
    folder = _claim_folder(marker)
    folder.mkdir(exist_ok=True)
    return folder / f"{marker.name}{CLAIM_SUFFIX}-{os.getpid()}-{os.urandom(4).hex()}"


def _stands(path):
    """Whether path stands. Raises OSError for any failure but its absence, so that a path that
    cannot be told reads as unresolved, never as absent."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    return True


def _marker_claims(marker):
    """The claim files of marker that stand, by name. Raises OSError when the claim folder cannot
    be read whole (unreadable, or more than CLAIM_SCAN_LIMIT entries): the caller then reads it as
    an unresolved marker. A folder that does not exist holds no claim."""
    folder = _claim_folder(marker)
    names = []
    try:
        with os.scandir(folder) as entries:
            for entry in entries:
                names.append(entry.name)
                if len(names) > CLAIM_SCAN_LIMIT:
                    raise OSError(f"more than {CLAIM_SCAN_LIMIT} entries in {folder}")
    except FileNotFoundError:
        return []
    prefix = marker.name + CLAIM_SUFFIX
    return [folder / name for name in sorted(names) if name.startswith(prefix)]


def _generation_path(marker):
    """The file that holds the generation of marker's claims."""
    return _claim_folder(marker) / (marker.name + GENERATION_SUFFIX)


def _fresh_generation():
    """An even generation number that no number of an earlier generation file equals: the clock's
    seconds, doubled. A file that was removed or written again starts here, never at a number a
    reader may have read before, so a reader cannot take the new file for the old one.
    """
    return 2 * int(time.time())


def _generation(marker):
    """The generation of marker's claims: 0 before any stop claimed it, odd while a stop claims it.
    Raises OSError when the file is there and holds no number: anything but one to GENERATION_DIGITS
    ASCII digits, read from at most one byte more."""
    try:
        with _generation_path(marker).open("rb") as stream:
            raw = stream.read(GENERATION_DIGITS + 1)
    except FileNotFoundError:
        return 0
    if not raw.isdigit() or len(raw) > GENERATION_DIGITS:
        raise OSError("generation file holds no number")
    return int(raw)


def _write_generation(marker, value):
    """Set the generation of marker's claims to value, atomically: a reader sees the old number or
    the new one, never a part. The caller holds the lock of marker."""
    target = _generation_path(marker)
    temporary = target.with_name(f"{target.name}.{os.getpid()}-{os.urandom(4).hex()}")
    try:
        temporary.write_text(
            str(value), encoding="ascii"
        )  # caveman:not-applicable protocol-marker
        os.replace(temporary, target)
    except OSError:
        temporary.unlink(missing_ok=True)
        raise


def _marker_stands(marker):
    """Whether the session's marker stands for ownership that is unresolved: the marker itself, a
    claim of it (a stop is dropping it, was interrupted, or could not put it back), or the lock of
    a stop that is claiming it, read in that order, the lock last (the lock is created before the
    marker goes away and removed after it is back), between two reads of the generation. A claim
    that overlaps the reads makes the generation odd or different: the reads are made again, and
    after READ_ATTEMPTS the marker stands. Raises OSError when the claim folder cannot be read
    whole; the caller reads that as unresolved too."""
    for _ in range(READ_ATTEMPTS):
        before = _generation(marker)
        stands = (
            marker.is_file()
            or bool(_marker_claims(marker))
            or _stands(_lock_path(marker))
        )
        if before % 2 == 0 and _generation(marker) == before:
            return stands
    return True


def _unreadable_cause(error):
    """The cause the stop's reason names when the claim folder could not be read whole."""
    text = str(error)
    if text.startswith("more than"):
        return f"claim folder holds {text.split(' in ')[0]}"
    return f"claim folder unreadable: {type(error).__name__}"


def _pid_namespace():
    """The process namespace this process's id belongs to, as a lock token names it: the link
    /proc/self/ns/pid where Linux has one ("pid:[4026531836]"); "host" on a platform without
    process namespaces (macOS, the BSDs: every process of the host shares one id space); "-"
    where neither is known (a /proc that cannot be read). Only a token of the reader's own
    namespace names a process the reader can ask after (_owner_gone)."""
    if not sys.platform.startswith("linux"):
        return "host"
    try:
        return os.readlink("/proc/self/ns/pid")
    except OSError:
        return "-"


def _take_lock(marker):
    """Create the lock of marker, exclusively, and return its token (pid, nonce, process namespace);
    None when another stop holds it or the folder cannot be written (the marker then stays for the
    next stop)."""
    token = f"{os.getpid()} {os.urandom(4).hex()} {_pid_namespace()}\n"
    lock = _lock_path(marker)
    try:
        _claim_folder(marker).mkdir(exist_ok=True)
        descriptor = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError:
        return None
    try:
        # Bytes, not text: a text stream on Windows writes the LF as CRLF, and the token read back
        # would no longer equal the one this stop holds (_drop_lock).
        encoded = token.encode("utf-8")
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(encoded)  # caveman:not-applicable protocol-marker
    except OSError:
        lock.unlink(missing_ok=True)
        return None
    return token


def _read_lock(lock):
    """The token the lock file holds: at most LOCK_TOKEN_LIMIT bytes, read as text whatever they are
    (an undecodable byte is a replacement character, so a token nobody wrote still equals itself).
    """
    with lock.open("rb") as stream:
        return stream.read(LOCK_TOKEN_LIMIT).decode("utf-8", errors="replace")


def _drop_lock(marker, token):
    """Remove the lock of marker if it still holds token: one a recovery took over is another's."""
    lock = _lock_path(marker)
    try:
        held = _read_lock(lock)
        # A lock an earlier release wrote through a Windows text stream ends in CRLF.
        if token in (held, held.replace("\r\n", "\n")):
            lock.unlink()
    except OSError:
        pass  # a lock that stays stands for the marker until a stop finds it stale


def _owner_gone(token):
    """Whether the process a lock token names no longer exists. Windows has no signal 0 (os.kill
    would end the process): there only the age of the lock tells, and so it does for a token that
    names no process (no number, or one no process id can be: ValueError, OverflowError).

    A process id is the id of one process namespace: a stop of another namespace that shares the
    Git directory (a container) would read as gone while it lives. So the owner is asked after only
    when the token names this process's namespace (_pid_namespace); a token of another namespace,
    an unknown one ("-"), or one an earlier release wrote without it is judged by its age alone
    (LOCK_MAX_AGE).
    """
    fields = token.split()
    namespace = _pid_namespace()
    if os.name == "nt" or len(fields) < 3 or namespace == "-" or fields[2] != namespace:
        return False
    try:
        pid = int(fields[0])
        if pid > 0:
            os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except (ValueError, IndexError, OverflowError, OSError):
        return False  # no process id (PermissionError: the owner lives)
    return False


def _lock_holder(marker):
    """(token, stale) of the lock of marker, or None when none stands. Stale: its owner is gone, it
    is older than LOCK_MAX_AGE, or it is dated in the future (a clock that was set back, a folder on
    a host that runs ahead): a negative age is stale on every platform, where the owner of a lock
    cannot be asked (Windows) as much as where it can."""
    lock = _lock_path(marker)
    try:
        info = lock.stat()
        token = _read_lock(lock)
    except FileNotFoundError:
        return None
    # The clock is read after the lock was: a lock made in between would read as dated in the
    # future, and a live stop's lock would be taken for stale.
    age = time.time() - info.st_mtime
    return token, age < 0 or age > LOCK_MAX_AGE or _owner_gone(token)


def _put_back(claim, marker):
    """Put the marker back from its claim, and never over a marker a refusal made meanwhile.

    A hard link names the claim's file as the marker only where no marker stands (os.link fails
    with FileExistsError otherwise), and the claim is unlinked after it. A marker that stands is
    newer than the claim and is the refusal's own evidence: it stays as it is. Replacing it would
    put back the older file, whose stamp another stop may have read, and that stop would then
    clear it: the newer refusal would be lost. Any other OSError leaves the claim, which stands
    for the marker until the next stop settles it."""
    try:
        os.link(claim, marker)
    except FileExistsError:
        pass  # a newer marker stands: the claim has served
    claim.unlink()


def _settle_claim(claim, marker):
    """Drop a claim that stands beside its marker, else put the marker back from it."""
    try:
        _put_back(claim, marker)
    except OSError:
        pass  # the claim stays visible; the next stop settles it


def _settled_generation(marker):
    """The number the generation file of marker is to hold, or None when it holds the right one: the
    next even number for an odd one, a fresh even number for a file that holds no number.
    """
    try:
        generation = _generation(marker)
    except OSError:
        return _fresh_generation()
    return generation + 1 if generation % 2 else None


def _settle_generation(marker):
    """Make the generation even again after a stop that was interrupted inside its claim, or whose
    last step failed: no stop holds a live lock here, the claims it left are settled and the marker
    is back. A generation file that holds no number (empty, a letter, too many digits) is written
    again with a fresh even number: left alone it would leave every reader of the session with an
    unresolved marker, and every stop unable to clear it."""
    try:
        number = _settled_generation(marker)
        if number is not None:
            _write_generation(marker, number)
    except OSError:
        pass  # an odd generation stays: readers take the marker for unresolved


def _idle_claim_file(entry, claiming, sessions):
    """Whether entry of the claim folder is a file nothing reads any more: the temporary file of a
    generation write older than LOCK_MAX_AGE (a killed stop left it), or the generation file of a
    marker that does not stand (claiming: the markers that have a claim or a lock; sessions: the
    folder the markers stand in) that nobody touched for GENERATION_MAX_AGE. A file dated that far
    in the future is as old as any; one dated a little ahead (a file a live stop makes while this
    runs, a host whose clock runs ahead) is not touched, unlike a lock (_lock_holder), because no
    stop waits for what this removes."""
    found = GENERATION_FILE_RE.fullmatch(entry.name)
    if found is None:
        return False
    try:
        modified = entry.stat(follow_symlinks=False).st_mtime
    except OSError:
        return False
    age = time.time() - modified
    if found.group(2):
        return abs(age) > LOCK_MAX_AGE
    stem = found.group(1)
    standing = stem in claiming or (sessions / stem).exists()
    return not standing and abs(age) > GENERATION_MAX_AGE


def _claim_folder_entries(marker):
    """The entries of the claim folder of marker, at most CLAIM_SCAN_LIMIT of them; [] for a folder
    that cannot be read."""
    found = []
    try:
        with os.scandir(_claim_folder(marker)) as entries:
            for entry in entries:
                found.append(entry)
                if len(found) >= CLAIM_SCAN_LIMIT:
                    break
    except OSError:
        return []
    return found


def _prune_claim_files(marker):
    """Remove from the claim folder of marker the entries nothing reads any more (_idle_claim_file),
    at most PRUNE_LIMIT of them: the folder is shared by every session, so what a session that is
    done left must not fill it. Best effort: a folder that cannot be read, or an entry that cannot
    be removed, stays for the next stop."""
    found = _claim_folder_entries(marker)
    matched = (CLAIMING_FILE_RE.match(entry.name) for entry in found)
    claiming = {name.group(1) for name in matched if name}
    sessions, removed = marker.parent, 0
    for entry in found:
        if removed >= PRUNE_LIMIT:
            return
        if _idle_claim_file(entry, claiming, sessions):
            try:
                os.unlink(entry.path)
                removed += 1
            except OSError:
                continue  # it stays for the next stop


def _recover_marker_claim(common_dir):
    """Put the session's marker back when a stop claimed it and did not finish with it.

    A claim that stands without its marker is a stop interrupted after the rename, or one that
    could not restore a marker a refusal had touched: either way a refusal may have been lost, so
    the marker is back before the record is read and the next clean stop drops it as usual. A
    claim beside a marker (a refusal left a new one meanwhile) is dropped: the marker stands for
    it. A claim that cannot be settled stays, and the readers take it for the marker. A lock that
    a stop holds now keeps its claim: that stop settles it. A lock whose owner is gone, or that is
    older than LOCK_MAX_AGE, is a stop interrupted: its claim is settled and the lock removed.
    """
    files = _session_files(common_dir)
    if files is None:
        return
    try:
        holder = _lock_holder(files[1])
    except OSError:
        return  # unresolved: _session_ownership says so to the readers
    if holder is not None and not holder[1]:
        return
    if holder is not None:
        # The stale lock goes only while it still holds that token.
        _drop_lock(files[1], holder[0])
    # The recovery holds the lock itself while it reads the claims and settles the generation: a
    # stop that took the lock since owns them, and a recovery that cannot take it settles nothing.
    token = _take_lock(files[1])
    if token is None:
        return
    try:
        _settle_held_claims(files[1])
    finally:
        _drop_lock(files[1], token)
    _prune_claim_files(files[1])


def _settle_held_claims(marker):
    """Settle every claim of marker and make its generation even; the caller holds the lock."""
    try:
        claims = _marker_claims(marker)
    except OSError:
        return  # unresolved: _session_ownership says so to the readers
    for claim in claims:
        _settle_claim(claim, marker)
    _settle_generation(marker)


def _clear_incomplete_marker(marker, stamp):
    """Drop the incomplete marker unless a refused tool event touched it since stamp was read.

    The stop holds the lock of the marker for the whole claim: it creates the lock first, and
    removes it once the claim is unlinked or the marker is back. A stop that finds the lock held
    leaves the marker for the next. The marker is claimed by an atomic rename, to a name this call
    alone holds: a refusal from then on leaves a new marker, and one that touched the old marker
    earlier shows in the claim's stamp, which puts the marker back. Clearing by path alone would
    lose a refusal that arrived while the stop judged the worktrees. A claim that stays (an
    interruption, a failed restore) stands for the marker: the next stop puts the marker back.
    """
    token = _take_lock(marker)
    if token is None:
        return
    try:
        generation = _generation(marker) or _fresh_generation()
        _write_generation(
            marker, generation + 1 - generation % 2
        )  # odd: a claim is in progress
        _claim_and_clear(marker, stamp)
        _write_generation(
            marker, generation + 2 - generation % 2
        )  # even: a further step
        # What nothing reads any more goes with the claim, but never this marker's generation file:
        # a reader that read it absent before the claim and finds it absent again after it would
        # take the two reads for one quiet moment (the generation check could not see the claim).
        _prune_claim_files(marker)
    except OSError:
        pass  # a claim or an odd generation that stays stands for the marker: the next stop settles
    finally:
        _drop_lock(marker, token)


def _claim_and_clear(marker, stamp):
    """Rename marker to a claim of this call alone, then unlink the claim if its stamp is the one
    read, else put the marker back (_put_back: never over a newer refusal's marker). Raises OSError
    when a step fails: the claim stays.
    """
    claim = _new_claim(marker)
    os.replace(marker, claim)
    if _marker_stamp(claim) == stamp:
        claim.unlink()
    else:
        _put_back(claim, marker)


def _marker_release(common_dir):
    """A function that drops the session's incomplete marker as the stop read it, or None.

    Read before the worktrees are judged, so a refusal during the judging changes the stamp.
    """
    files = _session_files(common_dir)
    stamp = _marker_stamp(files[1]) if files is not None else None
    if stamp is None:
        return None
    return lambda: _clear_incomplete_marker(files[1], stamp)


def _public_change_reason(path, budget):
    """Return public dirty-path count or the existing worktree reader's failure."""
    try:
        public = _worktree(path, timeout=WORKTREE_COMMAND_TIMEOUT, budget=budget)
        return [f"{len(public)} public change(s)"] if public else []
    except (CheckpointError, OSError) as error:
        return [str(error)]


def _content_in_base(path, cfg, budget, base=None, head=None):
    """Whether the worktree's net change since its merge base is already in the remote base.

    A branch that landed through a squash or a train has neither a remote copy of its commits
    nor a pull request of its own head, yet nothing of it is unfinished. Its reversed patch then
    applies to the base: the configured one, or the base a merged pull request names. Read-only:
    the index lives in a temporary folder outside the repository.
    """
    remote, base = cfg.get("remote") or "origin", base or cfg.get("base") or "main"
    base_ref = f"refs/remotes/{remote}/{base}"
    base_oid = _resolve_ref(path, base_ref, budget)
    if not base_oid:
        return False
    head = head or _resolve_ref(path, "HEAD", budget)
    if not head:
        return False
    limits = {"timeout": LANDED_CHECK_TIMEOUT, "budget": budget}
    result = _git(path, "merge-base", base_oid, head, ref_check=True, **limits)
    if _optional_git_text("merge-base", result) is None:
        return False  # Unrelated histories share no base; another one may still match.
    fork = _git_oid("merge-base", result.stdout)
    patch = _git(path, "diff", "--binary", *WORKTREE_DIFF, fork, head, "--", **limits)
    landed = not patch or _reverse_applies(path, base_oid, patch, budget)
    return landed and _unmoved(path, {base_ref: base_oid, "HEAD": head}, budget)


def _reverse_applies(path, base_oid, patch, budget):
    """Whether patch applies in reverse to the resolved base on a temporary index."""
    with tempfile.TemporaryDirectory(prefix="praetor-landed-") as scratch:
        index = Path(scratch) / "index"
        change = Path(scratch) / "change.patch"
        change.write_bytes(patch)
        _git(
            path,
            "read-tree",
            base_oid,
            index=index,
            timeout=LANDED_CHECK_TIMEOUT,
            budget=budget,
        )
        check = ["apply", "--check", "--reverse", "--cached", str(change)]
        try:
            _git(path, *check, index=index, timeout=LANDED_CHECK_TIMEOUT, budget=budget)
        except CheckpointError:
            return False
    return True


def _landed(path, cfg, budget):
    """_content_in_base, failing closed: a check that cannot run leaves the worktree judged."""
    try:
        return _content_in_base(path, cfg, budget)
    except (CheckpointError, ValueError, OSError):
        return False


def _landed_by_pull_request(path, cfg, marks, budget):
    """Whether a merged pull request carried this HEAD, or put its change into the PR's base.

    Pull requests land on more bases than the configured one (an operations repository lands on
    its role branch), and that base may since have changed the same lines, so no reversed patch
    applies. Only a base that passes Git's name check reaches the remote-ref
    lookup and patch check. A process failure leaves the worktree unfinished.
    """
    merged = [mark[1:] for mark in marks if isinstance(mark, tuple)]
    if not merged:
        return False
    try:
        head = _resolve_ref(path, "HEAD", budget)
        if not head:
            return False
        if head in {oid for oid, _base in merged}:
            return _unmoved(path, {"HEAD": head}, budget)
        return any(
            _valid_ref_name(base, budget=budget)
            and _content_in_base(path, cfg, budget, base, head)
            for _oid, base in merged
        )
    except (CheckpointError, ValueError, OSError):
        return False


def _worktree_pr_needed(path, cfg, reasons, budget):
    """Check unpublished commits and base ahead; append reasons and return the PR check kind.

    "pushed": the branch is pushed and ahead of base, so it needs an open or merged pull
    request. "landed": its commits are on no remote and nothing else is unfinished, so a merged
    pull request of its head may show it landed (_landed_by_pull_request). "": no PR check.
    """
    try:
        count = _rev_list_count(path, "--remotes", budget=budget)
    except (CheckpointError, ValueError, OSError) as error:
        reasons.append(f"commit state not verified ({error})")
        return ""
    enabled = bool(cfg.get("enabled") and cfg.get("repository"))
    if count:
        kind = "landed" if enabled and not reasons else ""
        reasons.append(f"{count} commit(s) not on any remote")
        return kind
    if not enabled:
        return ""
    try:
        return "pushed" if _worktree_base_ahead(path, cfg, budget) else ""
    except (CheckpointError, ValueError, OSError) as error:
        reasons.append(f"pull request state not verified ({error})")
        return ""


def _judge_worktree(root, cfg, entry, path, budget):
    """Return one worktree's unfinished reasons and the kind of PR check it needs."""
    reasons = []
    try:
        reasons.extend(_public_change_reason(path, budget))
        if entry.get("gate_reason"):
            reasons.append(entry["gate_reason"])
        if not reasons and _landed(path, cfg, budget):
            return entry, [], ""
        needs_pr = _worktree_pr_needed(path, cfg, reasons, budget)
        return entry, reasons, needs_pr
    except _BudgetExhausted as error:
        reasons.append(str(error))
        return entry, reasons, ""


def _ordered_map(fn, items):
    """fn over items on at most WORKTREE_CHECK_WORKERS threads, results in item order.

    Plain threads, because the minimal Python of the devcontainer (python3-minimal) has
    neither concurrent.futures nor queue. The first exception a call raised is raised
    again after every thread has finished, as ThreadPoolExecutor.map does.
    """
    results, errors, lock, cursor = [None] * len(items), [], threading.Lock(), [0]

    def work():
        """Process claimed items until the bounded queue is exhausted."""
        for _ in range(len(items)):
            with lock:
                index, cursor[0] = cursor[0], cursor[0] + 1
            if index >= len(items):
                return
            try:
                results[index] = fn(items[index])
            except Exception as error:  # noqa: BLE001  re-raised below, after the join
                errors.append(error)
                return

    threads = [
        threading.Thread(target=work)
        for _ in range(min(WORKTREE_CHECK_WORKERS, len(items)))
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if errors:
        raise errors[0]
    return results


def _judge_worktree_candidates(root, cfg, candidates, budget):
    """Separate unfinished records from branches requiring bounded PR state reads.

    Pushed candidates come first, so landed ones never take the three explicit-head probes a
    pushed branch outside the listing needs; a detached HEAD names no branch to look up.
    """
    jobs = [(cfg, entry, path, budget) for entry, path in candidates]
    results = _ordered_map(lambda job: _judge_worktree(root, *job), jobs)
    records = [(entry, reasons) for entry, reasons, _ in results]
    pr_candidates = []
    for entry, _reasons, needs_pr in results:
        if needs_pr == "pushed" or (needs_pr == "landed" and entry.get("branch")):
            pr_candidates.append((entry, _reasons, needs_pr))
    pr_candidates.sort(key=lambda item: item[2] != "pushed")
    return records, pr_candidates


def _apply_pull_request_states(cfg, pr_candidates, states, budget):
    """Judge each candidate by its branch's PR states; return the unverified pushed count.

    A landed candidate keeps its unpublished-commit reason unless a merged pull request shows
    it landed; a failed lookup leaves that reason as it is.
    """
    pushed = [item for item in pr_candidates if item[2] == "pushed"]
    if states is None:
        return len(pushed)
    for entry, reasons, kind in pr_candidates:
        state = states.get(entry["branch"])
        if kind == "landed":
            try:
                if state and _landed_by_pull_request(
                    Path(entry["path"]), cfg, state, budget
                ):
                    reasons.clear()
            except _BudgetExhausted as error:
                reasons.append(str(error))
        elif state is None or "UNVERIFIED" in state:
            reasons.append("pull request state not verified")
        elif not state.intersection({"OPEN", "MERGED"}):
            reasons.append(
                "pushed branch ahead of base has no open or merged pull request"
            )
    return 0


def _git_common_dir(root):
    """Resolve repository common Git directory."""
    raw = _git(
        root,
        "rev-parse",
        "--path-format=absolute",
        "--git-common-dir",
        timeout=WORKTREE_COMMAND_TIMEOUT,
    )
    return Path(_git_text("rev-parse", raw, path=True)).resolve()


def _unfinished_worktree_records(root, cfg):
    """Observe recent worktrees; return records, skip note, unverified count, marker release.

    The release is a function that drops the session's incomplete marker, or None. It is given
    only for a clean conservative scan (every recent worktree judged, none unfinished or
    unverified); the caller runs it once the whole stop returned and is not due."""
    budget = HookBudget(WORKTREE_CHECK_BUDGET)
    common_dir = _git_common_dir(root)
    _recover_marker_claim(common_dir)
    owned, cause = _session_ownership(common_dir)
    release = _marker_release(common_dir) if owned is None else None
    candidates = _recent_unnamed_worktrees(
        root, common_dir, _open_worktree_text(root), time.time(), owned=owned
    )
    records, pr_candidates = _judge_worktree_candidates(root, cfg, candidates, budget)
    states, skipped = _pull_request_states(
        root, cfg, [item[0]["branch"] for item in pr_candidates], budget.expires
    )
    unverified_pushed = _apply_pull_request_states(cfg, pr_candidates, states, budget)
    unfinished = [(entry, reasons) for entry, reasons in records if reasons]
    if owned is None:
        for _entry, reasons in unfinished:
            reasons.append(OWNERSHIP_UNKNOWN_REASON)
            if cause:
                reasons.append(cause)
    # A worktree the scan could not resolve was never judged: it authorizes no marker release.
    if unfinished or unverified_pushed or getattr(candidates, "unresolved", 0):
        release = None
    return unfinished, skipped, unverified_pushed, release


def _add_unfinished_worktrees(root, cfg, result):
    """Append bounded stop actions for every recent unnamed worktree with unfinished work.

    Returns the marker release of _unfinished_worktree_records, or None."""
    if result.get("deferred"):
        return None
    records, skipped, unverified, release = _unfinished_worktree_records(root, cfg)
    result["unfinished_worktrees"] = [
        {"path": item[0]["path"], "branch": item[0]["branch"], "reasons": item[1]}
        for item in records[:MAX_UNFINISHED_WORKTREES]
    ]
    result["unfinished_worktrees_truncated"] = max(
        0, len(records) - MAX_UNFINISHED_WORKTREES
    )
    if skipped:
        result["pull_request_check_skipped"] = skipped
    for entry, reasons in records[:MAX_WORKTREE_ACTIONS]:
        reason_text = ", ".join(reasons)
        result["actions"].append(
            f"Unfinished worktree {entry['path']} ({entry['branch'] or 'detached'}): "
            f"{reason_text}; finish it (commit, push, PR) or name it in .workingdir/OPEN.md "
            "with id, branch, last step, next step"
        )
    more = max(0, len(records) - MAX_WORKTREE_ACTIONS)
    if more:
        result["actions"].append(
            f"Unfinished worktrees: and {more} more; name them in .workingdir/OPEN.md"
        )
    if unverified:
        result["actions"].append(
            f"Pull request lookup failed ({skipped}): {unverified} pushed "
            "branch(es) unverified; retry or name in .workingdir/OPEN.md"
        )
    return release


def _finish_stop(result, release):
    """Drop the incomplete marker once the whole stop returned and is not due."""
    if release is not None and not result["due"]:
        release()


def _branch(root, timeout=None, budget=None):
    """Read the full symbolic target. Shortening can add heads/ for an ambiguous name."""
    result = _git(
        root,
        "symbolic-ref",
        "--quiet",
        "HEAD",
        timeout=timeout,
        budget=budget,
        ref_check=True,
    )
    ref = _optional_git_text("symbolic-ref", result)
    if ref is None:
        return ""
    prefix = "refs/heads/"
    if not ref.startswith(prefix) or ref == prefix:
        raise CheckpointError("git symbolic-ref returned a malformed branch")
    return ref.removeprefix(prefix)


def _remote_url(root, remote):
    """Read the configured URL of the selected Git remote."""
    return _git_text("remote get-url", _git(root, "remote", "get-url", remote))


def _ssh_transport_disabled(url):
    """Recognize an explicitly disabled SSH transport."""
    if not (url.startswith("git@") or urlsplit(url).scheme == "ssh"):
        return False
    # A plain split, not shlex: the adopted bundle runs under the owner overlay's Python, which has
    # no shlex module, and only the first word (a program named false) matters here.
    words = os.environ.get("GIT_SSH_COMMAND", "").split()
    return bool(words) and Path(words[0]).name == "false"


def _push_transport_disabled(root, cfg):
    """Determine whether the selected remote's push transport is disabled."""
    try:
        url = _remote_url(root, cfg["remote"])
    except CheckpointError:
        return False
    if url.startswith(("git@", "ssh://")) or urlsplit(url).scheme == "ssh":
        return _ssh_transport_disabled(url)
    if urlsplit(url).scheme != "https" or os.environ.get("GIT_TERMINAL_PROMPT") != "0":
        return False
    return not _config_value(
        _git(root, "config", "--null", "--get", "credential.helper", ref_check=True)
    )


def _forge_token_absent():
    """Determine whether the job lacks explicit forge authentication configuration."""
    if os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"):
        return False
    config = os.environ.get("GH_CONFIG_DIR")
    return not config or not (Path(config) / "hosts.yml").is_file()


def _detached_job_deferral(root, cfg):
    """Explain deferral when a detached job cannot publish its checkpoint."""
    label = os.environ.get("PRAETOR_DETACHED_JOB")
    if (
        not label
        or not _push_transport_disabled(root, cfg)
        or not _forge_token_absent()
    ):
        return None
    return (
        f"detached job {label}: no push transport, no forge token; "
        "the launching session commits"
    )


def _validate_remote(url, repository, remote="origin"):
    """Require the remote URL to identify the configured repository."""
    mismatch = "configured remote does not match repository"
    if url.startswith("git@github.com:"):
        actual = url.removeprefix("git@github.com:")
        if actual.removesuffix(".git") == repository:
            return
    else:
        parsed = urlsplit(url)
        if (
            parsed.scheme not in {"https", "ssh"}
            or parsed.hostname != "github.com"
            or (parsed.scheme == "https" and parsed.username is not None)
            or parsed.password is not None
            or parsed.port is not None
            or parsed.query
            or parsed.fragment
            or (parsed.scheme == "ssh" and parsed.username != "git")
        ):
            raise CheckpointError(mismatch)
        if parsed.path in {f"/{repository}", f"/{repository}.git"}:
            return
        actual = parsed.path.removeprefix("/")
    owner, _, name = actual.partition("/")
    expected_owner, expected_name = repository.split("/", 1)
    if (
        owner not in {expected_owner, ".", ".."}
        and REPO_PART.fullmatch(owner)
        and name in {expected_name, f"{expected_name}.git"}
    ):
        mismatch += _remote_repair(remote, repository)
    raise CheckpointError(mismatch)


def _remote_repair(remote, repository):
    """Offer the repair only where Python can quote both shell arguments."""
    try:
        import shlex
    except ModuleNotFoundError:
        # Minimal Python lacks shlex. Keep the refusal without a command.
        return ""
    target = shlex.quote(f"git@github.com:{repository}.git")
    name = shlex.quote(remote)
    # shlex quotes for a POSIX shell only; cmd expands %NAME% even inside quotes.
    if not POSIX and not re.fullmatch(r"[A-Za-z0-9._/-]+", remote):
        return ""
    return f"; update {name} with: git remote set-url {name} {target}"


def _remote_refs(root, cfg, branch):
    """Read the remote branch and base object IDs within observation bounds."""
    branch_ref = f"refs/heads/{branch}"
    base_ref = f"refs/heads/{cfg['base']}"
    raw = _git(
        root, "ls-remote", "--heads", cfg["remote"], branch_ref, base_ref, network=True
    )
    expected = {os.fsencode(ref): ref for ref in (branch_ref, base_ref)}
    lines = raw.split(b"\n")
    if lines.pop():  # A nonempty tail is a truncated record.
        raise CheckpointError("git ls-remote branch/base response is malformed")
    refs = {}
    for line in lines:
        raw_oid, tab, name = line.partition(b"\t")
        oid = _git_oid("ls-remote", raw_oid + b"\n")
        if not tab or name not in expected:
            tail = tab and b"\t" not in name
            if tail and name.endswith(tuple(b"/" + ref for ref in expected)):
                continue  # ls-remote matches the tail of a ref name, too.
            raise CheckpointError("git ls-remote branch/base response is malformed")
        ref = expected[name]
        if ref in refs:
            raise CheckpointError(
                "git ls-remote branch/base response contains duplicate refs"
            )
        refs[ref] = oid
    return refs, branch_ref, base_ref


def _branch_publication(root, head, remote_oid):
    """Classify whether the remote branch contains the local checkpoint head."""
    if remote_oid == head:
        return "pushed", []
    if not remote_oid:
        return "due_push", [PUSH_ACTION]
    try:
        _git(root, "cat-file", "-e", f"{remote_oid}^{{commit}}")
    except CheckpointError as error:
        raise CheckpointError(
            "live branch object is unavailable locally; fetch the configured remote"
        ) from error
    if _git_flag("rev-parse", _git(root, "rev-parse", "--is-shallow-repository")):
        raise CheckpointError(
            "branch ancestry is unverified in shallow history; fetch missing history and review"
        )
    counts = _git(root, "rev-list", "--left-right", "--count", f"{head}...{remote_oid}")
    local_only, remote_only = _git_numbers("rev-list", counts, count=2)
    if remote_only == 0:
        return "due_push", [PUSH_ACTION]
    if local_only == 0:
        return "remote_ahead", [
            "Review and reconcile the live remote branch ahead of local HEAD before publication."
        ]
    return "diverged", [
        "Review and reconcile divergent local and live remote commits before publication."
    ]


def _publication(root, cfg, branch, head, observation=None):
    """Observe remote references and the branch's pull request publication state."""
    _validate_remote(_remote_url(root, cfg["remote"]), cfg["repository"], cfg["remote"])
    refs, branch_ref, base_ref = _remote_refs(root, cfg, branch)
    base_oid = refs.get(base_ref)
    if not base_oid:
        raise CheckpointError("configured remote base branch is missing")
    if observation is not None:
        observation.update(remote_head=refs.get(branch_ref, ""), base_head=base_oid)
    try:
        _git(root, "cat-file", "-e", f"{base_oid}^{{commit}}")
    except CheckpointError as error:
        raise CheckpointError(
            "live base object is unavailable locally; fetch the configured remote"
        ) from error
    status, actions = _branch_publication(root, head, refs.get(branch_ref))
    if status in {"remote_ahead", "diverged"}:
        return status, actions
    ahead = _git_numbers(
        "rev-list", _git(root, "rev-list", "--count", f"{base_oid}..{head}")
    )[0]
    if ahead <= 0:
        return "not_ahead", []
    if status == "due_push":
        return status, actions
    if not cfg["require_pr"]:
        return "pushed", []
    return _pull_request(root, cfg, branch, head, observation)


def _open_pull_requests(root, cfg, branch):
    """Read the bounded set of open pull requests for the checkpoint branch."""
    fields = "number,url,isDraft,headRefOid,headRefName,baseRefName"
    if cfg.get("require_checks", False):
        fields += ",statusCheckRollup"
    command = ["gh", "pr", "list", "--repo", cfg["repository"], "--base", cfg["base"]]
    command += ["--head", branch, "--state", "open", "--limit", "2", "--json", fields]
    raw = _run(command, root, network=True)
    try:
        return json.loads(raw)
    except json.JSONDecodeError as error:
        raise CheckpointError(
            f"gh returned malformed pull request data: {error}"
        ) from error


def _pull_request(root, cfg, branch, head, observation=None):
    """Classify the branch's open pull request and required follow-up actions."""
    repo = cfg["repository"]
    prs = _open_pull_requests(root, cfg, branch)
    if not isinstance(prs, list) or len(prs) > 1:
        raise CheckpointError("pull request result is ambiguous")
    if not prs:
        return "due_draft_pr", [PR_ACTION]
    pr = prs[0]
    if (
        not isinstance(pr, dict)
        or type(pr.get("number")) is not int
        or pr["number"] <= 0
        or type(pr.get("isDraft")) is not bool
        or pr.get("headRefOid") != head
        or pr.get("headRefName") != branch
        or pr.get("baseRefName") != cfg["base"]
        or pr.get("url") != f"https://github.com/{repo}/pull/{pr['number']}"
    ):
        raise CheckpointError("pull request does not match the exact branch head/base")
    actions = _review_checks(
        root, pr, cfg, observation if observation is not None else {}
    )
    return "present", actions


def _check_run_state(check):
    """Validate a hosted check run and normalize its conclusion."""
    status, conclusion = check.get("status"), check.get("conclusion")
    if not isinstance(status, str) or (
        conclusion is not None and not isinstance(conclusion, str)
    ):
        raise CheckpointError("hosted check status and conclusion must be strings")
    if status in {"QUEUED", "IN_PROGRESS", "WAITING", "PENDING", "REQUESTED"}:
        if conclusion not in {None, ""}:
            raise CheckpointError("unfinished hosted check has a terminal conclusion")
        return "pending"
    states = {
        "SUCCESS": "passed",
        "FAILURE": "failed",
        "CANCELLED": "failed",
        "TIMED_OUT": "failed",
        "ACTION_REQUIRED": "failed",
        "STARTUP_FAILURE": "failed",
        "STALE": "failed",
        "SKIPPED": "skipped",
        "NEUTRAL": "skipped",
    }
    if status != "COMPLETED" or conclusion not in states:
        raise CheckpointError("hosted check has an unknown status or conclusion")
    return states[conclusion]


def _check_observation(check):
    """Normalize a hosted check run or status context into a named state."""
    if not isinstance(check, dict):
        raise CheckpointError("hosted check must be an object")
    if check.get("__typename") == "CheckRun":
        name, state = check.get("name"), _check_run_state(check)
    elif check.get("__typename") == "StatusContext":
        name = check.get("context")
        if not isinstance(check.get("state"), str):
            raise CheckpointError("hosted status context state must be a string")
        state = {
            "SUCCESS": "passed",
            "FAILURE": "failed",
            "ERROR": "failed",
            "PENDING": "pending",
            "EXPECTED": "pending",
        }.get(check.get("state"))
    else:
        raise CheckpointError("hosted check has an unknown type")
    if (
        not isinstance(name, str)
        or not 1 <= len(name) <= 200
        or any(ord(char) < 32 for char in name)
        or state is None
    ):
        raise CheckpointError("hosted check has an invalid name or state")
    return name, state


def _rerun_key(check):
    """Return (workflow, job, start) for a check run a later run of the same job can supersede.

    GitHub judges a job by its latest run on a head, so a re-run in the same workflow replaces
    an earlier run of the same job; two workflows that share a job name never hide each other.
    A status context, or a run without a workflow name or a valid start time, has no key and is
    always judged.
    """
    workflow, started = check.get("workflowName"), check.get("startedAt")
    if (
        check.get("__typename") != "CheckRun"
        or not isinstance(workflow, str)
        or not workflow
        or not isinstance(started, str)
        or not START_TIME.fullmatch(started)
        or started.startswith("0001-")
    ):
        return None
    return workflow, check.get("name"), started


def _latest_runs(checks):
    """Drop each check run that a later run of the same job in the same workflow supersedes."""
    latest = {}
    for check in checks[:MAX_CHECKS]:
        key = _rerun_key(check) if isinstance(check, dict) else None
        if key is not None:
            latest[key[:2]] = max(latest.get(key[:2], key[2]), key[2])
    kept = []
    for check in checks[:MAX_CHECKS]:
        key = _rerun_key(check) if isinstance(check, dict) else None
        if key is None or key[2] == latest[key[:2]]:
            kept.append(check)
    return kept


def _failed_check_runs(checks):
    """Return the names of the latest check runs that concluded FAILURE."""
    if not isinstance(checks, list):
        return set()
    return {
        check.get("name")
        for check in _latest_runs(checks)
        if isinstance(check, dict)
        and check.get("__typename") == "CheckRun"
        and check.get("status") == "COMPLETED"
        and check.get("conclusion") == "FAILURE"
        and isinstance(check.get("name"), str)
    }


def _nodes(value, key, bound):
    """Return the nodes list of the connection value[key], at most bound long."""
    connection = value.get(key) if isinstance(value, dict) else None
    nodes = connection.get("nodes") if isinstance(connection, dict) else None
    if not isinstance(nodes, list) or len(nodes) > bound:
        raise CheckpointError("gh returned malformed check annotation data")
    return nodes


def _draft_marked_names(data):
    """Return the check names whose every failed run carries exactly the draft annotation."""
    try:
        commit = data["data"]["repository"]["object"]
    except (KeyError, TypeError) as error:
        raise CheckpointError("gh returned malformed check annotation data") from error
    marked = {}
    for suite in _nodes(commit, "checkSuites", MAX_DRAFT_SUITES):
        for run in _nodes(suite, "checkRuns", MAX_DRAFT_RUNS):
            name = run.get("name") if isinstance(run, dict) else None
            if not isinstance(name, str):
                raise CheckpointError("gh returned malformed check annotation data")
            carries = _carries_draft_marker(
                _nodes(run, "annotations", MAX_DRAFT_ANNOTATIONS)
            )
            marked[name] = marked.get(name, True) and carries
    return {name for name, carries in marked.items() if carries}


def _carries_draft_marker(notes):
    """Report whether an annotation of notes has exactly the draft title and message."""
    return any(
        isinstance(note, dict)
        and note.get("title") == DRAFT_GATE_TITLE
        and note.get("message") == DRAFT_GATE_MESSAGE
        for note in notes
    )


def _draft_gate_checks(root, cfg, pr, checks):
    """Return the failed checks of a draft that are a hosted gate refusing to run on it.

    Only a draft pull request is read, only check runs that concluded FAILURE, and only a name
    whose every failed run on the head carries exactly the draft annotation (DRAFT_GATE_TITLE,
    DRAFT_GATE_MESSAGE). A ready pull request, any other conclusion, another annotation, or one
    unmarked run of the name keeps the failure.
    """
    failed = _failed_check_runs(checks) if pr.get("isDraft") is True else set()
    if not failed:
        return frozenset()
    owner, name = cfg["repository"].split("/", 1)
    variables = {"owner": owner, "name": name, "oid": pr["headRefOid"]}
    command = ["gh", "api", "graphql", "-f", "query=" + DRAFT_GATE_QUERY]
    for key, value in variables.items():
        command += ["-f", f"{key}={value}"]
    raw = _run(command, root, network=True)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        raise CheckpointError(
            f"gh returned malformed check annotation data: {error}"
        ) from error
    return frozenset(_draft_marked_names(data) & failed)


def _review_state(checks, required, draft_gates=frozenset()):
    """Classify required check coverage, including deliberate draft gate refusals."""
    if not isinstance(checks, list) or len(checks) >= MAX_CHECKS:
        raise CheckpointError(
            "hosted check coverage is invalid or reaches its observation bound"
        )
    states = ("passed", "failed", "pending", "draft_pending", "skipped")
    counts = {name: 0 for name in states}
    passed = set()
    for check in _latest_runs(checks):
        name, state = _check_observation(check)
        if (
            state == "failed"
            and name in draft_gates
            and check.get("__typename") == "CheckRun"
            and check.get("conclusion") == "FAILURE"
        ):
            state = "draft_pending"
        counts[state] += 1
        if state == "passed":
            passed.add(name)
    missing = sorted(set(required) - passed)
    for status in ("failed", "pending", "draft_pending"):
        if counts[status]:
            return status, counts, missing
    if missing or not counts["passed"]:
        return "missing", counts, missing
    return "passed", counts, missing


def _review_checks(root, pr, cfg, result):
    """Record required check observations and return pending review actions."""
    if not cfg.get("require_checks", False):
        return []
    checks = pr.get("statusCheckRollup")
    status, counts, missing = _review_state(
        checks,
        cfg.get("required_checks", []),
        _draft_gate_checks(root, cfg, pr, checks),
    )
    result.update(
        review_status=status,
        check_counts=counts,
        required_checks_unpassed=missing,
        review_url=pr["url"],
        review_head=pr["headRefOid"],
    )
    actions = {
        "failed": (
            "Inspect and repair failed hosted checks; "
            "record blockers before claiming completion."
        ),
        "pending": (
            "Recheck pending hosted checks for this exact head before claiming completion."
        ),
        "draft_pending": (
            "Hosted gates do not run on a draft; mark it ready for review when the work is "
            "complete and recheck its hosted checks for this exact head before claiming completion."
        ),
        "missing": (
            "Verify missing required hosted checks; "
            "absent or skipped checks do not prove acceptance."
        ),
    }
    return [actions[status]] if status in actions else []


def _empty_result(include_paths):
    """Create the checkpoint result with optional path observations."""
    result = {
        "schema_version": 1,
        "enabled": False,
        "deferred": False,
        "due": False,
        "actions": [],
        "branch": "",
        "head": "",
        "changed_count": 0,
        "commit_due": False,
        "enforce_batch_scope": False,
        "publication_status": "disabled",
        "review_status": "not_requested",
    }
    if include_paths:
        result["public_paths"] = []
    return result


def _observe_worktree(root, cfg, event, include_paths, result, *, require_branch=True):
    """Record the branch, head and public changes and determine commit actions."""
    result["enabled"] = True
    result["review_status"] = (
        "not_observed" if cfg.get("require_checks", False) else "not_requested"
    )
    result["enforce_batch_scope"] = cfg.get("enforce_batch_scope", False)
    result["branch"] = _branch(root)
    head = _verified_head(root)
    result["head"] = head
    public = _worktree(root)
    result["changed_count"] = len(public)
    if include_paths:
        result["public_paths"] = sorted(public)
    result["commit_due"] = _commit_due(root, cfg, event, head, public)
    result["due"] = result["commit_due"]
    result["publication_status"] = "not_due"
    if result["due"] and require_branch:
        _require_checkpoint_branch(result["branch"], cfg)
    if result["due"]:
        result["actions"] = list(PUBLIC_ACTIONS)
    return head, public


def _verified_head(root):
    """Read HEAD and reject a malformed Git object ID."""
    return _resolve_ref(root, "HEAD")


def _commit_due(root, cfg, event, head, public):
    """Determine whether age, file count or the stop event requires a commit."""
    age = (
        time.time()
        - _git_numbers("show", _git(root, "show", "-s", "--format=%ct", head, "--"))[0]
        if head
        else cfg["commit_after_minutes"] * 60
    )
    due = bool(public) and (
        age >= cfg["commit_after_minutes"] * 60
        or len(public) >= cfg["commit_after_files"]
    )
    return due or (event == "stop" and cfg["on_stop"] and bool(public))


def _require_checkpoint_branch(branch, cfg):
    """Refuse checkpoint commits on protected or disallowed branches."""
    if not branch:
        raise CheckpointError("checkpoint due on detached HEAD")
    allowed = any(branch.startswith(prefix) for prefix in cfg["branch_prefixes"])
    if branch in {"main", "master", cfg["base"]} or not allowed:
        raise CheckpointError("checkpoint due on protected or nonallowed branch")


def _observe_publication(root, cfg, event, result):
    """Record publication actions for an eligible stop checkpoint."""
    if event != "stop" or not cfg["publish"] or not result["head"]:
        return
    branch = result["branch"]
    allowed = any(branch.startswith(prefix) for prefix in cfg["branch_prefixes"])
    if not branch:
        raise CheckpointError("publication cannot be verified on detached HEAD")
    if branch in {"main", "master", cfg["base"]} or not allowed:
        if result["due"]:
            raise CheckpointError("checkpoint due on protected or nonallowed branch")
        if branch == cfg["base"]:
            _observe_base(root, cfg, result)
        return
    status, actions = _publication(root, cfg, branch, result["head"], result)
    result["publication_status"] = status
    result["actions"].extend(actions)


def _observe_base(root, cfg, result):
    """Observe whether the checkpoint head matches the configured remote base."""
    _validate_remote(_remote_url(root, cfg["remote"]), cfg["repository"], cfg["remote"])
    refs, _, base_ref = _remote_refs(root, cfg, cfg["base"])
    if base_ref not in refs:
        raise CheckpointError("configured remote base branch is missing")
    status, _ = _branch_publication(root, result["head"], refs[base_ref])
    states = {
        "pushed": "base_current",
        "due_push": "base_local_ahead",
        "remote_ahead": "base_remote_ahead",
        "diverged": "base_diverged",
    }
    result.update(
        publication_status=states[status],
        review_status="not_applicable",
        remote_head=refs[base_ref],
        base_head=refs[base_ref],
    )
    if status != "pushed":
        result["actions"].append(
            "Review and reconcile the protected base with its live remote; "
            "use a review branch for local work."
        )


def _validate_stability(root, head, public, result):
    """Refuse observations whose branch, head or public changes moved mid-check."""
    if _branch(root) != result["branch"] or _verified_head(root) != head:
        raise CheckpointError(
            "branch or HEAD changed during checkpoint observation; retry"
        )
    if not result["due"] and _worktree(root) != public:
        raise CheckpointError(
            "working tree changed during checkpoint observation; retry"
        )


def _inspect_enabled_checkpoint(root, cfg, event, include_paths, result):
    """Observe enabled checkout state, publication, and stop-only linked worktrees."""
    deferral = _detached_job_deferral(root, cfg)
    head, public = _observe_worktree(
        root, cfg, event, include_paths, result, require_branch=deferral is None
    )
    if deferral is not None:
        result.update(
            deferred=True,
            deferral=deferral,
            due=False,
            actions=[],
            publication_status="deferred_detached_job",
        )
        _validate_stability(root, head, public, result)
        return result
    _observe_publication(root, cfg, event, result)
    release = _add_unfinished_worktrees(root, cfg, result) if event == "stop" else None
    result["due"] = bool(result["actions"])
    _validate_stability(root, head, public, result)
    _finish_stop(result, release)
    return result


def inspect_checkpoint(root: Path, event: str, include_paths: bool = False) -> dict:
    """Inspect checkpoint obligations and return bounded structured diagnostics."""
    result = _empty_result(include_paths)
    if event not in {"tool", "stop"}:
        result.update(error="event must be tool or stop", publication_status="error")
        return result
    try:
        cfg = _config(root)
        if not cfg.get("enabled", False):
            if event == "stop":
                release = _add_unfinished_worktrees(root, cfg, result)
                result["due"] = bool(result["actions"])
                _finish_stop(result, release)
            return result
        return _inspect_enabled_checkpoint(root, cfg, event, include_paths, result)
    except (CheckpointError, ValueError, OSError) as error:
        result["publication_status"] = "error"
        result["error"] = str(error)
        return result


def _prepare_native_session(args):
    """Bridge Go to the same bounded session implementation used by the Python adapter."""
    try:
        raw = sys.stdin.buffer.read(MAX_OUTPUT + 1)
        if len(raw) > MAX_OUTPUT:
            raise ValueError("oversized checkpoint session input")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise TypeError("checkpoint session input must be an object")
        session_hash = prepare_checkpoint_session(
            payload, args.root.resolve(), HookBudget(5), args.event == "stop"
        )
        print(
            "PRAETOR_CHECKPOINT_SESSION=" + session_hash
        )  # caveman:not-applicable structured-protocol
        return 0
    except (HookError, OSError, TypeError, ValueError) as error:
        print("checkpoint session: " + str(error)[:1000], file=sys.stderr)
        return 1


def main(argv=None):
    """Parse checkpoint arguments and emit the requested session or checkpoint result."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--event", choices=("tool", "stop"), required=True)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--marker", action="store_true")
    parser.add_argument("--include-paths", action="store_true")
    parser.add_argument("--prepare-session", action="store_true")
    args = parser.parse_args(argv)
    if args.prepare_session:
        return _prepare_native_session(args)
    result = inspect_checkpoint(args.root.resolve(), args.event, args.include_paths)
    line = json.dumps(result, sort_keys=True)
    print(
        "PRAETOR_CHECKPOINT_RESULT=" + line if args.marker else line
    )  # caveman:not-applicable structured-protocol
    return 0 if "error" not in result else 1


if __name__ == "__main__":
    sys.exit(main())

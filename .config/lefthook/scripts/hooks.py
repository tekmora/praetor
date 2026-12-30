#!/usr/bin/env python3
"""Git-stage entry points. Use exact index/ref snapshots for blocking checks."""

import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

sys.dont_write_bytecode = True

from checks import (
    checkpoint_checks,
    context_changed,
    file_checks,
    go_packages,
    gofmt_check,
    race_packages_arg,
    source_checks,
)
from common import (
    HookBudget,
    HookError,
    STOP_GRACE,
    changed,
    clean_env,
    git,
    paths,
    refuse_after,
    run,
    snapshot,
)
from privacy import check_private_history, check_private_index
from toolchain import make_program

SIGNOFF = re.compile(r"^Signed-off-by: [^<>\n]+ <[^<>\s]+@[^<>\s]+>$", re.MULTILINE)
OID = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


def guard():
    # sys.executable, here and wherever a hook starts Python: the interpreter python.sh
    # resolved for this hook is the one its children run under, so none names its own (#339).
    run([sys.executable, ".config/agent/hooks/block_evasion.py", "--environment"])


def pre_commit():
    guard()
    names = paths(git("diff", "--cached", "--name-only", "-z", "--no-renames", "--"))
    check_private_index()
    audit_live_state()
    git("diff", "--cached", "--check")
    if not names:
        print("Index: no changed files")
        return
    with snapshot() as directory:
        file_checks(directory, names)
        gofiles = [name for name in names if name.endswith(".go")]
        if gofiles:
            packages = go_packages(directory, gofiles)
            if packages:
                run(["go", "vet", *packages], cwd=directory, env=clean_env(), capture=False)
    print(f"Index: {len(names)} changed paths checked")


def fmt_check():
    """Run the gofmt check over every tracked Go file; `make fmt-check` and CI call this."""
    gofmt_check(Path.cwd(), paths(git("ls-files", "-z", "--", "*.go")))


def check_message(filename):
    # Lefthook restores partially staged worktree bytes before commit-msg.
    # Checking freshness here preserves partial commits without certifying the
    # temporary staged-only tree that Lefthook exposes during pre-commit.
    verify_live_state()
    # The subject and the HISS-14 Migration: footer are the commit message policy, which
    # forge check-message applies here and forge check-commits applies to every commit of a pull
    # request in CI (#61). CI checks the DCO trailer below in compliance.yml.
    run([praetorctl_path(), "forge", "check-message", filename], capture=False, timeout=30)
    message = Path(filename).read_text()
    lines = [line for line in message.splitlines() if not line.startswith("#")]
    if not SIGNOFF.search("\n".join(lines)):
        raise HookError("Commit requires a DCO trailer. Use git commit -s after reviewing your changes.")


# The values git passes as prepare-commit-msg's second argument. Git omits the argument for a
# commit with no message source, and Lefthook then renders "{2}" as its own placeholder text --
# measured with Lefthook 2.1.14: the literal "2" -- so testing for an empty source meant the help
# line was never added to a plain editor commit. Any value git does not document means no source.
GIT_MESSAGE_SOURCES = frozenset({"message", "template", "merge", "squash", "commit"})


def prepare_message(filename, source=""):
    if source not in GIT_MESSAGE_SOURCES and not Path(filename).read_text().strip():
        with Path(filename).open("a") as stream:
            stream.write("# Use type(scope): description; commit -s supplies your DCO sign-off.\n")


def push_updates(text):
    updates = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) != 4 or not OID.fullmatch(fields[1]) or not OID.fullmatch(fields[3]):
            raise HookError("Malformed pre-push ref input; expected local-ref oid remote-ref oid")
        if set(fields[1]) != {"0"}:
            updates.append(fields)
    return updates


# MAX_LS_REMOTE_LINES bounds the remote listing this hook reads (HISS-02).
MAX_LS_REMOTE_LINES = 64

# git log %G? signature status codes (git-log(1)). G is the only passing status.
# U (good signature, unknown validity) is refused with an explicit message rather
# than silently accepted: the allowed-signers file must list the key for a push to
# succeed, so the fix is always "add the key" or "configure gpg.ssh.allowedSignersFile".
SIGNATURE_GOOD = "G"
SIGNATURE_LABELS = {
    "G": "good (valid)",
    "B": "bad",
    "U": "good, unknown validity (key not in allowed signers)",
    "X": "good, expired signature",
    "Y": "good, expired key",
    "R": "good, revoked key",
    "E": "cannot be checked (missing key)",
    "N": "no signature",
}
MAX_SIGNATURE_COMMITS = 500


def remote_default_ref(remote):
    """Return the remote's own default branch ref, or None when it cannot be established.

    refs/remotes/<remote>/HEAD is a local symref set once at clone time. Git never updates it
    when the remote's default changes, it is inherited when a clone is cloned, and
    `git remote set-head` can point it anywhere. Trusting it made the push scan scope depend on
    a local ref nobody set deliberately: in one checkout it named a feature branch, the base
    resolved six merges stale, and the staged scan grew from 3 files to 36 -- enough for
    semgrep-core to exhaust the host memlock limit and refuse the push with an allocation error
    that named nothing relevant (#113).

    A push is already a network operation, so the remote is asked directly and the answer is
    authoritative. An offline or slow remote falls back to the local symref rather than failing
    the push, and says which answer it used.
    """
    branch = advertised_default_branch(remote)
    return None if branch is None else f"refs/remotes/{remote}/{branch}"


def advertised_default_branch(remote):
    """Return the branch the remote's HEAD symref names over ls-remote, or None when it names none."""
    result = run(["git", "ls-remote", "--symref", "--", remote, "HEAD"], allowed=(0, 1, 128))
    for line in result.decode(errors="replace").splitlines()[:MAX_LS_REMOTE_LINES]:
        fields = line.split()
        if len(fields) >= 3 and fields[0] == "ref:" and fields[2] == "HEAD" and fields[1].startswith("refs/heads/"):
            return fields[1].removeprefix("refs/heads/")
    return None


def new_branch_base(head, remote, include_checkpoints=False):
    """Prefer the remote's own default branch; otherwise check known refs or all history."""
    prefix = f"refs/remotes/{remote}/"
    records = git("for-each-ref", "--format=%(refname) %(objectname) %(symref)", prefix).decode().splitlines()
    candidates = [record.split() for record in records]
    default = remote_default_ref(remote)
    if default is None:
        # The local symref is the fallback, not the source of truth. Naming it keeps a stale
        # one visible instead of silently choosing the scan scope.
        default = next((row[2] for row in candidates if len(row) == 3 and row[0] == prefix + "HEAD"), None)
        if default:
            print(f"Push baseline: remote default unavailable; using local {default}")
    candidates.sort(key=lambda row: row[0] != default)
    for ref, oid, *symbolic in candidates:
        # A WIP checkpoint has never satisfied the strict gates. It cannot be a
        # trusted baseline for publishing a new strict branch or tag. Resolve
        # HEAD to its actual candidate; symbolic aliases cannot hide checkpoints.
        if symbolic or ref == prefix + "HEAD" or (not include_checkpoints and ref.startswith(prefix + "checkpoint/")):
            continue
        result = run(["git", "merge-base", "--all", head, oid], allowed=(0, 1))
        bases = result.decode().splitlines()
        if bases:
            return bases[0]
    return None


def push_base(head, old, remote, include_checkpoints=False):
    """Return the commit a pushed update is scanned against.

    A fast-forward is scanned against the ref it replaces. A new branch, and a force push of
    rewritten history (the replaced head is no longer an ancestor of the pushed one, including an
    unrelated root), are scanned against the merge base with the remote's default branch: diffing
    a rebased branch against its replaced head counts every commit the rebase picked up from the
    default branch as this push's work, and the range checks then judge code the push did not
    write (#1741). A replaced head that is missing locally is returned unchanged; the caller
    reports it and scans the full tree.
    """
    if set(old) == {"0"}:
        return new_branch_base(head, remote, include_checkpoints)
    common = run(["git", "merge-base", old, head], allowed=(0, 1, 128)).decode().strip()
    if common == old:
        return old
    if not common:
        try:
            run(["git", "cat-file", "-e", old + "^{commit}"])
        except HookError:
            return old
    base = new_branch_base(head, remote, include_checkpoints)
    print(f"Push baseline: {old[:12]} rewritten; scan base "
          f"{base[:12] if base else 'full tree'}")
    return base


def push_check_mode(destination):
    prefix = "refs/heads/checkpoint/"
    return "checkpoint" if destination.startswith(prefix) and len(destination) > len(prefix) else "strict"


def pre_push(remote):
    """Verify pushed ref updates before Git sends them to remote."""
    guard()
    updates = push_updates(sys.stdin.read())
    if updates:
        verify_live_state()
    if not updates:
        print("Push: no new commits (empty input or ref deletion)")
    targets, histories = push_targets(remote, updates)
    # A single head needs just one export. For distinct heads release each
    # export immediately so a batch cannot fill the host's temporary storage.
    if len(histories) > 1:
        for head, bases in histories.items():
            with snapshot(head) as directory:
                for history in bases:
                    check_outgoing_secrets(history, head, directory)
        histories.clear()
    for (head, base, mode), destination in targets.items():
        with snapshot(head) as directory:
            for history in histories.pop(head, ()):
                check_outgoing_secrets(history, head, directory)
            check_push_target(remote, destination, head, base, mode, directory)


def push_targets(remote, updates):
    """Resolve each destination once before running checks."""
    targets, histories = {}, {}
    for _, local, destination, old in updates:
        mode = push_check_mode(destination)
        head = git("--no-replace-objects", "rev-parse", "--verify", local + "^{commit}").decode().strip()
        base = push_base(head, old, remote, mode == "checkpoint")
        if base:
            kind = run(["git", "cat-file", "--batch-check=%(objecttype)"], data=(base + "\n").encode())
            if kind.strip().endswith(b" missing"):
                print(f"push baseline: {base[:12]}; local status: unavailable; scope: full tree.")
                base = None
        history_base = outgoing_base(remote, old)
        histories.setdefault(head, {})[history_base] = None
        key = (head, base, mode)
        targets.setdefault(key, destination)
    return targets, histories


def check_push_target(remote, destination, head, base, mode, directory):
    """Run source checks only after every outgoing history passed."""
    check_private_history(head, base)
    names = changed(base, head) if base else paths(git("ls-tree", "-r", "--name-only", "-z", head))
    # Say what is being scanned and which base produced it. A scope that is wrong because the
    # base is wrong otherwise surfaces only as whatever the scanner does when handed too much
    # work -- in #113 that was semgrep-core exhausting the host memlock limit and reporting an
    # allocation failure, which points at memory, the kernel and semgrep, and never at the
    # scope. One line here is the difference between a five-minute diagnosis and an hour.
    print(f"Push scope: {len(names)} file(s) versus "
          f"{base[:12] if base else 'the full tree'}")
    check_refactor_range(base, head)
    check_docstring_range(base, head)
    check_merge_range(base, head)
    check_commit_message_range(base, head, remote=remote)
    check_signature_range(base, head, remote=remote)
    check_whitespace_range(base, head)
    # A new commit needs its own receipt even if its tree matches the base.
    if not names and (mode == "checkpoint" or head == base):
        return
    check_pushed_snapshot(head, base, mode, names, directory)
    if mode == "checkpoint":
        print(f"WIP checkpoint: {destination}; local file/build/race checks passed. "
              "Full CI diagnostics remain required; no release receipt issued.")
    print(f"Push: {head[:12]} checked ({len(names)} changed paths)")


def outgoing_base(remote, old):
    """Trust the destination's advertised commits, never local tracking refs."""
    try:
        if set(old) == {"0"}:
            targets = git("remote", "get-url", "--push", "--all", "--", remote).splitlines()
            if len(targets) != 1:
                return None
            advertised = git("ls-remote", "--", os.fsdecode(targets[0]), "HEAD").split()
            if len(advertised) != 2 or advertised[1] != b"HEAD":
                return None
            old = advertised[0].decode("ascii")
        if not re.fullmatch(r"[a-fA-F0-9]{40}(?:[a-fA-F0-9]{24})?", old):
            return None
        return git("--no-replace-objects", "rev-parse", "--verify", old + "^{commit}").decode().strip()
    except (HookError, UnicodeError):
        # Lookup errors may name a credential-bearing URL. Scan all ancestry.
        return None


def check_outgoing_secrets(base, head, directory):
    """Scan all outgoing commits before expensive builds, even with no net change."""
    args = [praetorctl_path(), "security", "secrets", "--push-head=" + head]
    if base:
        args.append("--push-base=" + base)
    else:
        print("Outgoing secrets: no verified destination base, checking all ancestors.")
    args.extend(["--", "go", "tool", "-modfile=tools/go/go.mod", "gitleaks"])
    run(args, cwd=directory, env=clean_env(), capture=False, timeout=840)


def check_refactor_range(base, head):
    """Run the REF-02 assertion lock over the exact outgoing commit range.

    Without a pushed-range base the range would be the whole history, whose old refactor
    commits this push did not make, so the check is skipped with that reason; CI checks the
    pull request range against its base either way.
    """
    if not base:
        print("Refactor check: skipped, no pushed-range base; CI checks pull request range")
        return
    cli(["forge", "refactor-check", f"--base={base}", f"--head={head}"])


def check_docstring_range(base, head):
    """Run the diff-scoped docstring coverage check over the exact outgoing commit range.

    Without a pushed-range base the range would be the whole history, whose old functions
    this push did not touch, so the check is skipped with that reason; CI checks the pull
    request range against its base either way. Functions that a merge of the default branch
    brought are left out: they are not this push's work.
    """
    if not base:
        print("Docstring check: skipped, no pushed-range base; CI checks pull request range")
        return
    cli(["docstrings", "check", f"--base={base}", f"--head={head}", "--own-functions"])


def check_merge_range(base, head):
    """Refuse merge commits in the pushed range that drop first-parent work.

    Order: engine-dropped-hunk-gate-20261027.
    """
    if not base:
        print("Merge check: skipped, no pushed-range base; CI checks pull request range")
        return
    cli(["merge-check", f"--range={base}..{head}"])


def signature_excluded_log(args, other_refs):
    """Keep bounded tracking object IDs off Git's argv, preserving log timeout."""
    if not other_refs:
        return git("log", *args, "--")
    data = ("^" + "\n^".join(other_refs) + "\n").encode()
    return run(["git", "log", *args, "--stdin", "--"], data=data, timeout=180)


def signature_log_lines(base, head, remote):
    """Return bounded signature logs, retaining own commits even when published elsewhere.

    This clone can re-sign its own commits, not upstream ones. Both logs and the total count
    stop at MAX_SIGNATURE_COMMITS + 1; a truncated total gives only a lower exclusion bound.
    """
    limit = f"--max-count={MAX_SIGNATURE_COMMITS + 1}"

    def collect(refs, target):
        """Collect one snapshot without printing diagnostics from a discarded attempt."""
        other_refs = published_excludes(refs, target)
        args = [limit, "--format=%H %G?", f"{base}..{head}"]
        lines = signature_excluded_log(args, other_refs).decode().splitlines()
        email, total = None, None
        if other_refs:
            email = git("config", "--get", "user.email", allowed=(0, 1)).decode().strip()
            if email:
                own = git("log", limit, "--fixed-strings", f"--committer=<{email}>",
                          "--format=%H %G?", f"{base}..{head}", "--").decode().splitlines()
                lines = list({line.partition(" ")[0]: line for line in [*lines, *own]}.values())
            if len(lines) <= MAX_SIGNATURE_COMMITS:
                total = int(git("rev-list", "--count", limit, f"{base}..{head}", "--").decode().strip())
        return lines, email, total, other_refs

    lines, email, total, other_refs = with_stable_remote_refs(other_push_remotes(remote), collect, remote=remote)
    if email == "":
        print("Signature check: user.email unset; own published commits left out with upstream ones")
    if total is not None:
        qualifier = "at least " if total > MAX_SIGNATURE_COMMITS else ""
        print(f"Signature check: {qualifier}{max(0, total - len(lines))} published commit(s) in "
              f"{base[:12]}..{head[:12]} left out ({', '.join(other_refs)})")
    return lines


def check_signature_range(base, head, remote=None):
    """Refuse outgoing commits whose signature is not good.

    Every pushed commit must carry a valid signature (git %G? status "G"). An
    unsigned or unverifiable commit on a push branch is a single-barrier defect:
    forge rulesets guard only the default branch, not PR heads. Commits already
    published on another remote, or on the push target's default branch
    (target_default_ref), are left out unless their committer matches local
    user.email: this clone can re-sign its own commits, not upstream ones.

    The check activates only when commit.gpgsign is true in the repository or
    user config; repos that have not opted into signing are not blocked (CI and
    forge rulesets still cover the merge path).

    Without a pushed-range base the range covers the whole history, whose old
    commits this push did not create, so the check is skipped; CI and forge
    rulesets cover that path.
    """
    gpgsign = run(
        ["git", "config", "--get", "--type=bool", "commit.gpgsign"],
        allowed=(0, 1),
    ).decode().strip()
    if gpgsign != "true":
        print("Signature check: skipped, commit.gpgsign not set to true")
        return
    if not base:
        print("Signature check: skipped, no pushed-range base; "
              "CI and forge rulesets cover merge path")
        return
    lines = signature_log_lines(base, head, remote)
    if len(lines) > MAX_SIGNATURE_COMMITS:
        raise HookError(
            f"Signature check: range {base[:12]}..{head[:12]} exceeds "
            f"{MAX_SIGNATURE_COMMITS} commits; refresh remote baseline "
            "or split push"
        )
    bad = []
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise HookError(
                f"Signature check: unparseable git log line: {line!r}"
            )
        sha, status = parts
        if status != SIGNATURE_GOOD:
            label = SIGNATURE_LABELS.get(status, f"unknown status {status!r}")
            bad.append(f"  {sha[:12]}  {label}")
    if bad:
        raise HookError(
            f"Unsigned or unverifiable commits in {base[:12]}..{head[:12]}:\n"
            + "\n".join(bad)
            + "\n\nEvery pushed commit must be signed. "
            "Configure commit.gpgsign=true and verify that "
            "gpg.ssh.allowedSignersFile (or gpg trust) covers your signing key."
        )
    print(f"Signature check: {len(lines)} commit(s) in "
          f"{base[:12]}..{head[:12]} verified")


# MAX_REMOTES bounds the configured remotes evaluated by the hook (HISS-02).
MAX_REMOTES = 64
MAX_COMMIT_MESSAGE_COMMITS = 500
MAX_REF_SNAPSHOT_ATTEMPTS = 3


def configured_remotes():
    """Return the configured remote names, bounded (HISS-02)."""
    lines = git("remote").decode().splitlines()
    if len(lines) > MAX_REMOTES:
        raise HookError(
            f"Commit message check: configured remotes exceed {MAX_REMOTES}; clean remote list"
        )
    return [line.strip() for line in lines if line.strip()]


def url_remotes(remote):
    """Return the configured remotes whose url or pushurl is the given push target."""
    # git config --get-regexp exits 1 when no remote URL matches; allow only that code so a timeout or other
    # failure still propagates (no silent fallback). A push made to a repository URL is matched here.
    cfg = git("config", "--get-regexp", r"^remote\..*\.(pushurl|url)$", allowed=(0, 1)).decode()
    cfg_entries = cfg.splitlines()
    # A remote may declare several url and pushurl entries, so the entry count is not bounded by MAX_REMOTES;
    # bound it in its own right (HISS-02). MAX_REMOTES URLs each for url and pushurl is the generous ceiling.
    if len(cfg_entries) > 2 * MAX_REMOTES:
        raise HookError(
            f"Commit message check: remote URL entries exceed {2 * MAX_REMOTES}; clean remote list"
        )
    names = set()
    for entry in cfg_entries:
        parts = entry.strip().split(None, 1)
        if len(parts) == 2 and parts[1] == remote:
            key_parts = parts[0].split(".")
            if len(key_parts) >= 3 and key_parts[0] == "remote":
                names.add(".".join(key_parts[1:-1]))
    return names


def other_push_remotes(remote):
    """Return all configured remotes other than the push target."""
    if not remote:
        return []
    names = configured_remotes()
    targets = url_remotes(remote)
    return [r for r in names if r != remote and r not in targets]


def configured_remote_name(remote):
    """Return (name, reason): the one configured remote a push target names, by name or by URL, or None and why."""
    if remote in configured_remotes():
        return remote, ""
    matches = url_remotes(remote)
    if len(matches) == 1:
        return next(iter(matches)), ""
    return None, "several configured remotes share this URL" if matches else "remote not configured locally"


def redacted_remote(remote):
    """The push target as printed: a URL loses its user information, which can carry a token (githooks(5) passes the
    URL as given)."""
    return re.sub(r"(?<=://)[^/\s]*@", "", str(remote))


def target_unresolved(remote, reason):
    """Say why the push target's default branch adds no published commits, and add none (fail closed)."""
    print(f"Published commits: target default branch unresolved for {remote}: {reason}; "
          "target commits stay checked")


def target_tracking_ref(remote, name):
    """Return the local tracking ref of the push target's default branch: advertised by the remote, else its local
    HEAD symref (saying so), else None with the reason printed."""
    try:
        branch = advertised_default_branch(remote)
    except HookError:
        # A timed-out lookup names the raw URL in its error; say only which remote failed.
        print(f"Published commits: remote HEAD lookup failed for {name}")
        branch = None
    if branch is not None:
        return f"refs/remotes/{name}/{branch}"
    local = git("symbolic-ref", "-q", f"refs/remotes/{name}/HEAD", allowed=(0, 1, 128)).decode().strip()
    if not local:
        target_unresolved(name, f"remote HEAD symref unavailable and local refs/remotes/{name}/HEAD unset")
        return None
    if not local.startswith(f"refs/remotes/{name}/"):
        target_unresolved(name, f"local refs/remotes/{name}/HEAD names {local}, outside the remote")
        return None
    print(f"Published commits: remote HEAD symref unavailable for {name}; using local {local}")
    return local


def push_reaches_fetch_url(name, remote=None):
    """Require one fetch destination for all pushes, including a push made directly to a URL."""
    fetch = git("remote", "get-url", "--", name, allowed=(0, 2, 128)).decode().strip()
    pushes = git("remote", "get-url", "--push", "--all", "--", name, allowed=(0, 2, 128)).decode().splitlines()
    if not fetch or not pushes or len(pushes) > 2 * MAX_REMOTES:
        return False
    if remote is not None and remote != name and remote not in pushes:
        return False
    return all(url == fetch for url in pushes)


def target_default_ref(remote):
    """Resolve the configured remote name and its default-branch tracking ref once per range check.

    Only the default branch counts (issues #1965, #2128, #2076). The forge verifies
    its signatures and signs squash merges with a key this clone cannot verify.
    pin_target checks the local tracking ref on each snapshot.
    """
    if not remote:
        return None
    name, reason = configured_remote_name(remote)
    if name is None:
        target_unresolved(redacted_remote(remote), reason)
        return None
    if not push_reaches_fetch_url(name, remote):
        reason = (f"remote.{name}.pushurl differs from its fetch URL" if remote == name
                  else "push URL does not match the configured push and fetch URLs")
        target_unresolved(name, reason)
        return None
    ref = target_tracking_ref(remote, name)
    if ref is None:
        return None
    if ref.startswith(f"refs/remotes/{name}/checkpoint/"):
        target_unresolved(name, f"{ref} names checkpoint ref")
        return None
    return name, ref


class PinnedTarget(NamedTuple):
    """The configured remote, tracking ref and immutable commit for one snapshot."""

    name: str
    ref: str
    sha: str


def pin_target(resolved):
    """Read the target commit once per snapshot, leaving missing or symbolic refs checked."""
    if resolved is None:
        return None
    name, ref = resolved
    if git("symbolic-ref", "-q", ref, allowed=(0, 1, 128)).decode().strip():
        target_unresolved(name, f"{ref} is a symbolic ref")
        return None
    sha = git("rev-parse", "--verify", "-q", f"{ref}^{{commit}}", allowed=(0, 1)).decode().strip()
    if not sha:
        target_unresolved(name, f"local tracking ref {ref} missing")
        return None
    return PinnedTarget(name, ref, sha)


def other_remote_refs(remotes, target=None):
    """List other remotes' object IDs, reserving one slot for a pinned target before deduplication."""
    if not remotes:
        return []
    if len(remotes) > MAX_REMOTES:
        raise HookError(
            f"Commit message check: configured remotes exceed {MAX_REMOTES}; clean remote list"
        )
    patterns = [f"refs/remotes/{r}" for r in remotes]
    limit = MAX_COMMIT_MESSAGE_COMMITS - int(target is not None)
    output = git(
        "for-each-ref",
        f"--count={limit + 1}",
        "--format=%(objectname)",
        *patterns,
    ).decode()
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if len(lines) > limit:
        raise HookError(
            f"Commit message check: remote tracking refs exceed {MAX_COMMIT_MESSAGE_COMMITS}; "
            "refresh remote baseline or split push"
        )
    return list(dict.fromkeys(lines))


def published_excludes(refs, target):
    """Include the pinned commit once, without reading the live target ref again."""
    if target is None or target.sha in refs:
        return refs
    return [*refs, target.sha]


class CommitExcludeCleanupError(HookError):
    """A local source removal failure that a changed ref snapshot cannot resolve."""


def with_stable_remote_refs(remotes, action, remote=None):
    """Compare other remotes and the pinned target before and after each attempt.

    Resolve the default branch name once. A fetch moving either part of the snapshot
    discards the attempt's result or policy error and retries against fresh commits.
    """
    resolved = target_default_ref(remote)

    def read_refs():
        """Pin the target separately so an identical SHA on another remote cannot mask movement."""
        target = pin_target(resolved)
        return other_remote_refs(remotes, target=target), target

    for _ in range(MAX_REF_SNAPSHOT_ATTEMPTS):
        refs = read_refs()
        error = None
        result = None
        try:
            result = action(*refs)
        except CommitExcludeCleanupError:
            raise
        except HookError as exc:
            error = exc
        if read_refs() == refs:
            if error is not None:
                raise error
            return result
    raise HookError(
        "Remote tracking refs changed during a concurrent fetch; retry the push"
    )


# One deadline covers creation, writing, the command and removal. Reserve the
# runner's stop grace plus its final communicate wait before the watchdog fires.
COMMIT_EXCLUDE_TIMEOUT = 180
COMMIT_EXCLUDE_STOP_RESERVE = STOP_GRACE + 5


def refuse_commit_exclude_timeout():
    """Name a stalled source lifecycle before the shared watchdog refuses the hook."""
    try:
        sys.stderr.write(
            "Commit message check: exclude file lifecycle timed out "
            f"after {COMMIT_EXCLUDE_TIMEOUT:g} s\n"
        )
        sys.stderr.flush()
    except (OSError, ValueError, AttributeError):
        # A failing, closed (ValueError) or missing (None: AttributeError) diagnostic stream must still refuse the hook.
        pass

    return 1


def remove_commit_exclude_source(directory):
    """Remove the source under its caller's watchdog, naming any cleanup failure."""
    try:
        directory.cleanup()
    except OSError as exc:
        raise CommitExcludeCleanupError(
            f"Commit message check: exclude file cleanup: {exc}"
        ) from exc


def run_commit_excludes(cmd, other_refs):
    """Bound the entire temporary-source lifecycle, including stalled filesystem calls."""
    budget = HookBudget(COMMIT_EXCLUDE_TIMEOUT)
    timer = refuse_after(COMMIT_EXCLUDE_TIMEOUT, refuse_commit_exclude_timeout)
    try:
        directory = tempfile.TemporaryDirectory(prefix="praetor-commit-excludes-")
        try:
            path = Path(directory.name) / "revisions"
            path.write_text(
                "\n".join(other_refs) + "\n", encoding="utf-8", newline="\n"
            )
            timeout = (
                budget.timeout(COMMIT_EXCLUDE_TIMEOUT) - COMMIT_EXCLUDE_STOP_RESERVE
            )
            if timeout <= 0:
                raise HookError(
                    "Commit message check: exclude file lifecycle deadline before command"
                )
            run([*cmd, f"--exclude-file={path}"], capture=False, timeout=timeout)
        finally:
            remove_commit_exclude_source(directory)
    except OSError as exc:
        raise HookError(f"Commit message check: exclude file: {exc}") from exc
    finally:
        timer.cancel()


def check_commit_message_range(base, head, remote=None):
    """Run the commit message policy over the exact outgoing commit range (#1814).

    Without a base, CI checks the pull request range. Otherwise each attempt walks
    own commits once using the same pinned target commit as the range exclusion.
    With no local email the whole target stays in the range.
    """
    if not base:
        print(
            "Commit message check: skipped, no pushed-range base; CI checks pull request range"
        )
        return

    def check(refs, target):
        """Check unpublished messages and each own commit reached by this snapshot's target."""
        cmd = [praetorctl_path(), "forge", "check-commits"]
        own = own_target_commits(target.sha, base, head) if target else []
        if own is None:
            target_unresolved(target.name, "user.email unset, own commits on the target cannot be told apart")
        excludes = published_excludes(refs, target) if own is not None else refs
        args = [*cmd, f"--base={base}", f"--head={head}"]
        if excludes:
            run_commit_excludes(args, excludes)
        else:
            run(args, capture=False, timeout=180)
        if own:
            judge_own_target_commits(cmd, base, target.ref, own)

    with_stable_remote_refs(other_push_remotes(remote), check, remote=remote)


def judge_own_target_commits(cmd, base, ref, own):
    """Check each own commit alone along its first parent, starting at the pushed base for roots."""
    for commit, has_parent in own:
        print(f"Commit message check: own commit {commit[:12]} on {ref} judged alone")
        start = f"{commit}^" if has_parent else base
        run([*cmd, f"--base={start}", f"--head={commit}", "--first-parent"], capture=False, timeout=180)


def own_target_commits(target, base, head):
    """Pushed commits whose committer is the local user.email and that the target commit also reaches, oldest first,
    as (commit, has_parent); None when user.email is unset (own commits cannot be told apart).

    Commits both head and target reach are the ancestors of their merge bases, so the walk and its
    MAX_COMMIT_MESSAGE_COMMITS bound cover only own commits the target reaches."""
    email = git("config", "--get", "user.email", allowed=(0, 1)).decode().strip()
    if not email:
        return None
    shared = git("merge-base", "--all", head, target, allowed=(0, 1)).decode().split()
    if len(shared) > MAX_COMMIT_MESSAGE_COMMITS:
        raise HookError(f"Commit message check: merge bases of the pushed head and the target exceed "
                        f"{MAX_COMMIT_MESSAGE_COMMITS}; split push")
    if not shared:
        return []
    limit = f"--max-count={MAX_COMMIT_MESSAGE_COMMITS + 1}"
    mine = ("--fixed-strings", f"--committer=<{email}>")
    own = git("rev-list", limit, *mine, *shared, f"^{base}", "--").decode().split()
    if len(own) > MAX_COMMIT_MESSAGE_COMMITS:
        raise HookError(f"Commit message check: own commits on the target exceed {MAX_COMMIT_MESSAGE_COMMITS}; "
                        "split push")
    roots = set(git("rev-list", limit, "--max-parents=0", *mine, *shared, f"^{base}", "--").decode().split())
    return [(commit, commit not in roots) for commit in reversed(own)]


def check_whitespace_range(base, head):
    """Check every outgoing diff, accepting CRLF terminators while retaining whitespace errors."""
    git("-c", "core.whitespace=cr-at-eol", "--no-replace-objects", "log", "--check",
        "--no-color", "--no-ext-diff", "--no-textconv", "--format=commit %H",
        f"{base}..{head}" if base else head, "--")


def check_commits(base):
    """Re-run the commit checks that need no workstation over every commit of base..HEAD (#61).

    A commit made with its hooks skipped, by a core.hooksPath override or --no-verify, carries
    no proof that they ran, so CI runs this over every commit of a pull request: the pre-push
    private-state check (check_private_history, which bounds the range) and git's own whitespace
    and conflict-marker check, which the pre-commit hook runs on the index, on each commit's diff.
    `forge check-commits` re-runs the commit message policy. git log diffs no merge commit; a
    pull request carries none (the linear-history step).
    """
    base = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}").decode().strip()
    head = git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    check_private_history(head, base)
    check_whitespace_range(base, head)
    print(f"Commits: {base[:12]}..{head[:12]} carry no private state, whitespace error or "
          "conflict marker")


def check_pushed_snapshot(head, base, mode, names, directory):
    """Run file and source checks on the exported pushed head; a verified receipt for it skips only the gate run."""
    file_checks(directory, names)
    if mode == "checkpoint":
        checkpoint_checks(directory, names)
    else:
        gated = source_checks(directory, names, base=base,
                              receipt_check=lambda packages: verified_pushed_receipt(directory, head, packages))
        if gated:
            preserve_receipt(directory, head)
        if os.environ.get("PRAETOR_HOOK_SANDBOX") == "1":
            run([sys.executable, ".config/lefthook/scripts/sandbox.py", head], timeout=2400,
                capture=False)


def verified_pushed_receipt(directory, head, packages):
    """Reuse only the engine-verified gate receipt for this clean pushed-head snapshot.

    The engine binds the pinned signature, gate command, commit, immutable commit tree
    and race scope. File checks and source checks outside the signed gate still run.
    Missing, stale, malformed or unverifiable receipts leave the full gate mandatory.
    """
    verified = False
    try:
        root = Path(git("rev-parse", "--git-path", "praetor-receipts").decode().strip())
        receipt = (root / (head + ".json")).absolute()
        if receipt.is_file():
            tree = git("--no-replace-objects", "rev-parse", head + "^{tree}").decode().strip()
            run([praetorctl_path(), "forge", "verify-receipt", f"--path={directory}",
                 f"--receipt={receipt}", f"--head={head}", f"--tree={tree}",
                 race_packages_arg(packages)],
                cwd=directory, env=clean_env(), timeout=60)
            verified = True
    except (HookError, OSError) as error:
        print(f"Receipt reuse unavailable for {head}: {error}")  # caveman:not-applicable untrusted-passthrough
    if verified:
        print(f"receipt verified for {head}: gate skipped")
    else:
        print(f"no verified receipt for {head}: full gate")
    return verified


def preserve_receipt(directory, head):
    target = Path(git("rev-parse", "--git-path", "praetor-receipts").decode().strip())
    target.mkdir(parents=True, exist_ok=True)
    receipt = target / (head + ".json")
    shutil.copyfile(directory / ".standards-receipt.json", receipt)
    print(f"Verified receipt preserved at {receipt}")


def praetorctl_path():
    """Absolute path to the CLI built for the repository being hooked.

    CreateProcessW cannot resolve a bare relative path that uses forward slashes and lacks a
    ``./`` prefix, so ``bin/praetorctl`` raised FileNotFoundError on Windows before a single check
    ran. The path is therefore absolute, and the ``.exe`` suffix matches what the Makefile now
    produces for the host.

    It resolves from the working directory rather than from this file. The hook runs inside the
    repository being committed, which during the harness self-tests is a temporary fixture with
    its own ``bin/``; anchoring to this script's location would have pointed every fixture at the
    real repository's binary instead.
    """
    suffix = ".exe" if os.name == "nt" else ""
    return os.path.abspath(os.path.join("bin", "praetorctl" + suffix))


def cli(args):
    run([make_program(), "--always-make", "--no-print-directory", "-s", "hook-cli"],
        capture=False, timeout=180)
    run([praetorctl_path(), *args], capture=False, timeout=180)


def verify_live_state():
    """Check private workstation state outside the exported Git snapshot."""
    audit_live_state()
    run([praetorctl_path(), "state", "sync", "--verify", "."], capture=False, timeout=30)
    print('PRAETOR_STATE_RESULT={"schema_version":1,"verified":true}', flush=True)  # caveman:not-applicable protocol-marker


def audit_live_state():
    cli(["state", "audit", "."])


def refresh(names):
    if any(name in {"go.mod", "go.sum"} for name in names):
        # Module commands may rewrite go.sum, so warm the cache in an isolated clone.
        with snapshot("HEAD") as directory:
            run(["go", "mod", "download"], cwd=directory, env=clean_env(), capture=False)
    if any(name.endswith(".go") or name in {"go.mod", "go.sum"} for name in names):
        run([make_program(), "--no-print-directory", "-s", "hook-cli"], capture=False)
    if context_changed(names):
        cli(["compile-context", "--verify"])
    if ".standards.yaml" in names:
        print("governance configuration: changed. next: run make audit before next push.")


# WORKSTATION_REFRESH_TIMEOUT bounds the engine refresh a merge may start: one build per
# installed binary (binaryNames in internal/workstation/workstation.go),
# inside the engine's own five-minute workstation bound (cmd/standardsctl/workstation.go).
WORKSTATION_REFRESH_TIMEOUT = 330


def refresh_install():
    """Refresh this workstation's installed engine from the checkout after a merge (BUG-1004).

    Client wrappers run the installed praetorctl, so an install that stopped at an old commit
    kept serving stale agent context after main moved. The engine decides whether to rebuild
    (`workstation install --if-stale`, internal/workstation/refresh.go): only an existing
    install, only from a checkout of its own module on the update branch, only forward and only
    from a clean tree. A skip prints nothing; a rebuild prints one line, one more when older backups
    could not be removed and one more when the clean-up after the install failed.
    """
    run([make_program(), "--no-print-directory", "-s", "hook-cli"], capture=False)
    report = json.loads(run([praetorctl_path(), "workstation", "install", "--source", os.getcwd(),
                             "--if-stale"], timeout=WORKSTATION_REFRESH_TIMEOUT))
    if not isinstance(report, dict) or type(report.get("refreshed")) is not bool:
        raise HookError("workstation install --if-stale returned an invalid result")
    if report["refreshed"]:
        print(f"engine install: refreshed; {report.get('reason', '')}.")
        install = report.get("install") or {}
        problem = install.get("backup_problem")
        if problem:
            print(f"engine install: older backups stay: {'; '.join(str(problem).splitlines())}")
        problem = install.get("cleanup_problem")
        if problem:
            print(f"engine install: clean-up failed: {'; '.join(str(problem).splitlines())}")
    elif report.get("commits_behind", 0) > 0:
        head = git("rev-parse", "--short", "HEAD").decode().strip()
        print(f"engine install: NOT refreshed, {report['commits_behind']} commits behind {head}: "
              f"{report.get('reason', '')}; next: clean checkout, run make dev-install")


def post_stage(stage, args):
    if stage == "post-commit":
        cli(["state", "sync", ".", "--log=Git post-commit synchronization"])
        cadence_status()
    elif stage == "post-checkout":
        if len(args) == 3 and args[2] == "1" and set(args[0]) != {"0"}:
            refresh(changed(args[0], args[1]))
    elif stage == "post-merge":
        refresh(changed("ORIG_HEAD"))
        refresh_install()
    else:
        names = set()
        for line in sys.stdin.read().splitlines():
            pairs = line.split()
            if len(pairs) < 2 or not all(OID.fullmatch(oid) for oid in pairs[:2]):
                raise HookError("Malformed post-rewrite input")
            names.update(changed(pairs[0], pairs[1]))
        refresh(sorted(names))


def cadence_status():
    """Read the cadence without executing or claiming to have completed a scan."""
    count = int(git("rev-list", "--count", "HEAD"))
    path = Path(".workingdir/cadence.json")
    state = json.loads(path.read_text()) if path.exists() else {}
    last = state.get("last_commit_count", 0)
    if not isinstance(last, int) or last < 0:
        raise HookError("Invalid last_commit_count in .workingdir/cadence.json")
    delta = count - last if count >= last else count
    if not state or delta >= 20:
        print(f"Dedupe review due ({delta} commits since recorded audit); schedule make dedupe.")
    else:
        print(f"Dedupe cadence: {delta}/20 commits; no scan needed.")


def main(argv):
    if not argv:
        raise HookError("Expected hook name or 'changed <gate> <base>'")
    stage, *args = argv
    root = git("rev-parse", "--show-toplevel").decode().strip()
    os.chdir(root)
    if stage == "pre-commit":
        pre_commit()
    elif stage == "commit-msg":
        check_message(args[0])
    elif stage == "prepare-commit-msg":
        prepare_message(*args)
    elif stage == "pre-push":
        pre_push(args[0] if args else "origin")
    elif stage == "state-verify":
        verify_live_state()
    elif stage == "commits":
        base, = args
        check_commits(base)
    elif stage == "fmt-check":
        fmt_check()
    elif stage == "changed":
        gate, base = args
        base = git("rev-parse", "--verify", "--end-of-options", base + "^{commit}").decode().strip()
        head = git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()
        names = changed(base, head)
        with snapshot(head) as directory:
            if gate == "packages":
                print("\n".join(go_packages(directory, names, reverse=True)))  # caveman:not-applicable structured-protocol
            else:
                source_checks(directory, names, gate, base=base)
    elif stage in {"post-commit", "post-checkout", "post-merge", "post-rewrite"}:
        post_stage(stage, args)
    else:
        raise HookError(f"Unknown hook: {stage}")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (HookError, OSError, ValueError, IndexError) as error:
        print(f"praetor hooks: {error}", file=sys.stderr)
        sys.exit(1)

#!/usr/bin/env python3
"""Focused real-Git tests for the read-only checkpoint planner."""

import contextlib
import errno
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import checkpoint
import common


CONFIG = {
    "version": 1, "enabled": True, "commit_after_minutes": 1440,
    "commit_after_files": 1, "on_stop": True, "publish": False, "remote": "origin",
    "base": "main", "repository": "acme/demo",
    "branch_prefixes": ["checkpoint/"], "require_pr": True,
}


def git(root, *args, check=True):
    env = dict(os.environ)
    for key in tuple(env):
        if key.startswith("GIT_CONFIG_"):
            env.pop(key)
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
        env.pop(key, None)
    result = subprocess.run(["git", *args], cwd=root, env=env,
                            capture_output=True, timeout=20, check=False)
    if check and result.returncode:
        raise AssertionError(result.stderr.decode())
    return result


ROOT = Path(__file__).resolve().parents[3]


ADAPTER_SPEC = importlib.util.spec_from_file_location(
    "checkpoint_adapter", ROOT / ".config/agent/hooks/checkpoint.py"
)


ADAPTER = importlib.util.module_from_spec(ADAPTER_SPEC)
ADAPTER_SPEC.loader.exec_module(ADAPTER)


DETACHED_ENV_KEYS = {
    "GH_CONFIG_DIR",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GIT_SSH_COMMAND",
    "GIT_TERMINAL_PROMPT",
    "PRAETOR_CHECKPOINT_BUDGET",
    "PRAETOR_DETACHED_JOB",
}



def setUpModule():
    """Run every test without the detached-job environment of the process running them: a cheap-lane
    job sets PRAETOR_DETACHED_JOB and disables push transport, and the checkpoint then defers, which
    every test that expects a due checkpoint must not see. The detached-job tests set their own."""
    for key in DETACHED_ENV_KEYS:
        os.environ.pop(key, None)


class CheckpointAdapterTests(unittest.TestCase):
    def test_deferred_report_is_feedback_without_a_block(self):
        report = {
            "enabled": True,
            "due": False,
            "actions": [],
            "deferred": True,
            "deferral": "detached job lane-1: no push transport, no forge token; "
            "the launching session commits",
        }
        for payload in (
            {"hook_event_name": "Stop"},
            {"hook_event_name": "AfterAgent", "stop_hook_active": True},
        ):
            with self.subTest(payload=payload), mock.patch.object(
                ADAPTER, "verify_state"
            ), mock.patch.object(ADAPTER, "checkpoint", return_value=report):
                result = ADAPTER.respond(payload)
                self.assertEqual(
                    result,
                    {"systemMessage": "Praetor checkpoint deferred: " + report["deferral"]},
                )
                self.assertNotIn("decision", result)
                self.assertNotIn("continue", result)

    def test_due_report_still_blocks(self):
        report = {"enabled": True, "due": True, "actions": ["commit"]}
        for payload in (
            {"hook_event_name": "Stop"},
            {"hook_event_name": "AfterAgent", "stop_hook_active": True},
        ):
            with self.subTest(payload=payload), mock.patch.object(
                ADAPTER, "verify_state"
            ), mock.patch.object(ADAPTER, "checkpoint", return_value=report):
                result = ADAPTER.respond(payload)
                if payload.get("stop_hook_active"):
                    self.assertIs(result["continue"], False)
                else:
                    self.assertEqual(result["decision"], "block")


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="praetor-checkpoint-")
        self.root = Path(self.temp.name)
        self.external_paths = []
        git(self.root, "init", "-q", "-b", "main")
        git(self.root, "config", "user.name", "Checkpoint Test")
        git(self.root, "config", "user.email", "checkpoint@example.test")
        self.write_config()
        (self.root / "README.md").write_text("initial\n")
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "init")
        git(self.root, "switch", "-q", "-c", "checkpoint/test")

    def tearDown(self):
        for path in self.external_paths:
            shutil.rmtree(path, ignore_errors=True)
        self.temp.cleanup()

    def write_config(self, value=None):
        path = self.root / ".config" / "agent"
        path.mkdir(parents=True, exist_ok=True)
        (path / "checkpoint.json").write_text(json.dumps(value or CONFIG))

    def add_linked_worktree(self, branch="checkpoint/orphan"):
        suffix = "-linked-worktree" if branch == "checkpoint/orphan" else f"-linked-worktree-{branch.replace('/', '-')}"
        path = self.root.parent / (self.root.name + suffix)
        self.external_paths.append(path)
        git(self.root, "worktree", "add", "-q", "-b", branch, str(path), "HEAD")
        return path

    def observe_worktrees(self, *, open_prs=None, fail_gh=False):
        original = checkpoint._run
        calls = []

        def fake(argv, root, **kwargs):
            calls.append(argv)
            if argv[:3] == ["gh", "pr", "list"]:
                if fail_gh:
                    raise checkpoint.CheckpointError("fake gh unavailable")
                return json.dumps(open_prs or []).encode()
            return original(argv, root, **kwargs)

        with mock.patch.object(checkpoint, "_run", side_effect=fake):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        return result, calls

    def test_stop_linked_public_change_blocks_and_names_worktree(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        # git reports the worktree by its resolved path: /private/var/... for macOS's /var/...
        expected = str(path.resolve())
        self.assertTrue(any(expected in action for action in result["actions"]))
        self.assertEqual(result["unfinished_worktrees"][0]["path"], expected)

    def test_stop_linked_public_change_is_detected_when_head_is_remote_clean(self):
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        path = self.add_linked_worktree()
        git(path, "fetch", "-q", "origin")
        (path / "public.txt").write_text("unfinished\n")
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        self.assertEqual(
            result["unfinished_worktrees"][0]["reasons"],
            ["1 public change(s)", checkpoint.OWNERSHIP_UNKNOWN_REASON],
        )

    def test_stop_unowned_worktree_does_not_block(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        session_hash = "0123456789abcdef"
        sessions_dir = (self.root / ".git" / "praetor-checkpoint" / "sessions").resolve()
        sessions_dir.mkdir(parents=True, exist_ok=True)
        (sessions_dir / f"{session_hash}.json").write_text("[]\n")
        with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: session_hash}):
            result, _ = self.observe_worktrees()
        self.assertFalse(result["due"])
        self.assertEqual(result.get("unfinished_worktrees", []), [])

    def test_stop_owned_worktree_blocks_as_today(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        session_hash = "0123456789abcdef"
        sessions_dir = (self.root / ".git" / "praetor-checkpoint" / "sessions").resolve()
        sessions_dir.mkdir(parents=True, exist_ok=True)
        (sessions_dir / f"{session_hash}.json").write_text(json.dumps([str(path.resolve())]))
        with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: session_hash}):
            result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        self.assertEqual(result["unfinished_worktrees"][0]["path"], str(path.resolve()))
        self.assertNotIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, result["unfinished_worktrees"][0]["reasons"])

    def test_gate_pid_reused_by_other_process_is_not_skipped(self):
        self.assertFalse(checkpoint._live_gate_pid(os.getpid()))
        path = self.root / ".standards/worktrees" / f"gate-{os.getpid()}-1"
        self.assertEqual(checkpoint._gate_scratch_pid(path, {self.root}), os.getpid())
        self.assertFalse(checkpoint._is_gate_scratch(path, {self.root}))
        self.assertEqual(checkpoint._gate_scratch_pid(path / "nested", {self.root}), os.getpid())
        self.assertIsNone(checkpoint._gate_scratch_pid(path, {self.root / "foreign"}))
        self.assertIsNone(checkpoint._gate_scratch_pid(path.parent / "gate-x", {self.root}))

    def test_stop_dead_gate_scratch_worktree_blocks_even_when_unowned(self):
        (self.root / ".gitignore").write_text("/.standards/worktrees/\n")
        git(self.root, "add", ".gitignore")
        git(self.root, "commit", "-q", "-m", "ignore scratch")
        scratch = self.root / ".standards" / "worktrees" / "gate-2147483647-1"
        self.external_paths.append(scratch)
        git(self.root, "worktree", "add", "-q", "-b", "gate-2147483647-1", str(scratch), "HEAD")
        (scratch / "public.txt").write_text("unfinished\n")
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        self.assertIn("gate owner pid 2147483647 is not a live praetorctl gate run",
                      result["unfinished_worktrees"][0]["reasons"])
        session_hash = "0123456789abcdef"
        sessions_dir = (self.root / ".git" / "praetor-checkpoint" / "sessions").resolve()
        sessions_dir.mkdir(parents=True, exist_ok=True)
        (sessions_dir / f"{session_hash}.json").write_text(json.dumps([]))
        with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: session_hash}):
            result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        self.assertIn("gate owner pid 2147483647 is not a live praetorctl gate run",
                      result["unfinished_worktrees"][0]["reasons"])

    def test_stop_no_session_variable_names_ownership_unknown(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(checkpoint.SESSION_ENV, None)
            result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, result["unfinished_worktrees"][0]["reasons"])

    def test_stop_open_line_names_branch(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        state = self.root / ".workingdir" / "OPEN.md"
        state.parent.mkdir(parents=True)
        state.write_text("ORPHAN: checkpoint/orphan\n")
        result, _ = self.observe_worktrees()
        self.assertFalse(result["due"])
        self.assertEqual(result.get("unfinished_worktrees", []), [])

    def test_stop_open_line_names_directory_or_whole_path(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        state = self.root / ".workingdir" / "OPEN.md"
        state.parent.mkdir(parents=True)
        for token in (path.name, str(path)):
            state.write_text(f"ORPHAN: {token}\n")
            result, _ = self.observe_worktrees()
            self.assertFalse(result["due"], token)

    def test_open_longer_token_does_not_name_branch(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        state = self.root / ".workingdir" / "OPEN.md"
        state.parent.mkdir(parents=True)
        state.write_text("ORPHAN: prefix-checkpoint/orphan-suffix\n")
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])

    def test_stop_open_line_names_key_value_and_path_forms(self):
        # The inventory lines write "branch=<branch>" and a path under the dev root; a sentence
        # may end with the name. Each form names the worktree (engine-orphan-inventory-triage).
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        state = self.root / ".workingdir" / "OPEN.md"
        state.parent.mkdir(parents=True)
        for line in (
            "- [ ] ORPHAN-20261017 dev/other branch=checkpoint/orphan head=abc",
            f"- [ ] ORPHAN-20261017 dev/repo/worktrees/{path.name} branch=x",
            f"see worktrees/{path.name}.",
        ):
            state.write_text(line + "\n")
            result, _ = self.observe_worktrees()
            self.assertFalse(result["due"], line)

    def test_open_extended_or_dotted_name_does_not_name_worktree(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        state = self.root / ".workingdir" / "OPEN.md"
        state.parent.mkdir(parents=True)
        for line in (f"{path.name}.old", f"{path.name}x", f"old-{path.name}", "branch=checkpoint/orphan2"):
            state.write_text(line + "\n")
            result, _ = self.observe_worktrees()
            self.assertTrue(result["due"], line)

    def test_stop_branch_whose_change_landed_by_squash_is_not_due(self):
        # A train or squash merge lands the change under another commit: the branch keeps commits
        # on no remote and has no pull request of its own head, yet nothing of it is unfinished.
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        path = self.add_linked_worktree()
        (path / "new.txt").write_text("landed\n")
        git(path, "add", "new.txt")
        git(path, "commit", "-q", "-m", "unit")
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"], "before the squash lands")
        git(self.root, "switch", "-q", "main")
        (self.root / "new.txt").write_text("landed\n")
        git(self.root, "add", "new.txt")
        git(self.root, "commit", "-q", "-m", "train (unit)")
        git(self.root, "push", "-q", "origin", "main")
        git(self.root, "switch", "-q", "checkpoint/test")
        git(path, "fetch", "-q", "origin")
        result, _ = self.observe_worktrees()
        self.assertEqual(result.get("unfinished_worktrees", []), [])
        (path / "new.txt").write_text("changed after landing\n")
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"], "a public change after the landing is still unfinished")

    def landed_elsewhere(self, *, base_line):
        """A unit squash-landed on the non-default base `controller`; its remote branch is gone.

        base_line is what `controller` holds in new.txt after the landing, so a later edit there
        can keep the unit's reversed patch from applying.
        """
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        path = self.add_linked_worktree()
        (path / "new.txt").write_text("landed\n")
        git(path, "add", "new.txt")
        git(path, "commit", "-q", "-m", "unit")
        git(self.root, "switch", "-q", "-c", "controller", "main")
        (self.root / "new.txt").write_text(base_line)
        git(self.root, "add", "new.txt")
        git(self.root, "commit", "-q", "-m", "squash (unit)")
        git(self.root, "push", "-q", "origin", "controller")
        git(self.root, "switch", "-q", "checkpoint/test")
        git(path, "fetch", "-q", "origin")
        return git(path, "rev-parse", "HEAD").stdout.decode().strip()

    def merged_row(self, oid, base="controller", state="MERGED"):
        return {"headRefName": "checkpoint/orphan", "state": state,
                "headRefOid": oid, "baseRefName": base}

    def test_stop_squash_landed_on_another_base_is_judged_by_its_merged_pr(self):
        # Planted: the content landed on controller, not on the configured base main, under a
        # head the lander rebased. Only the merged pull request names controller.
        head = self.landed_elsewhere(base_line="landed\n")
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"], "no pull request names the base it landed on")
        rebased = "0" * 40
        self.assertNotEqual(rebased, head)
        result, calls = self.observe_worktrees(open_prs=[self.merged_row(rebased)])
        self.assertEqual(result.get("unfinished_worktrees", []), [])
        self.assertFalse(result["due"])
        listing = next(call for call in calls if call[:3] == ["gh", "pr", "list"])
        self.assertIn("headRefName,state,headRefOid,baseRefName", listing)

    def test_stop_worktree_head_of_a_merged_pr_landed_whatever_its_base_did_later(self):
        # controller changed the landed line afterwards, so no reversed patch applies, but the
        # merged pull request carried exactly this HEAD.
        head = self.landed_elsewhere(base_line="edited after the landing\n")
        for row in (
            self.merged_row("1" * 40),
            self.merged_row(head, state="OPEN"),
            self.merged_row(head, state="CLOSED"),
        ):
            result, _ = self.observe_worktrees(open_prs=[row])
            self.assertTrue(result["due"], row)
            self.assertIn("not on any remote", " ".join(result["unfinished_worktrees"][0]["reasons"]))
        result, _ = self.observe_worktrees(open_prs=[self.merged_row(head)])
        self.assertFalse(result["due"])
        self.assertEqual(result.get("unfinished_worktrees", []), [])

    def test_stop_landed_lookup_failure_keeps_the_unpublished_finding(self):
        self.landed_elsewhere(base_line="landed\n")
        result, _ = self.observe_worktrees(fail_gh=True)
        self.assertTrue(result["due"])
        reasons = " ".join(result["unfinished_worktrees"][0]["reasons"])
        self.assertIn("not on any remote", reasons)
        self.assertNotIn("pull request", reasons)
        self.assertFalse(any("pushed branch(es) unverified" in item for item in result["actions"]))

    def test_stop_detached_worktree_with_unpublished_commit_looks_up_no_pull_request(self):
        # A detached HEAD names no branch, so a lookup could only run a second unfiltered
        # listing and spend a probe (review-1695-checkpoint-r1 finding 1).
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        path = self.add_linked_worktree()
        (path / "new.txt").write_text("detached work\n")
        git(path, "add", "new.txt")
        git(path, "commit", "-q", "-m", "unit")
        git(path, "switch", "-q", "--detach")
        result, calls = self.observe_worktrees()
        self.assertTrue(result["due"])
        self.assertIn("not on any remote", " ".join(result["unfinished_worktrees"][0]["reasons"]))
        self.assertFalse(any(call[:3] == ["gh", "pr", "list"] for call in calls))

    def test_stop_landed_candidates_leave_the_probes_to_pushed_branches(self):
        # Three local-only branches and one pushed branch whose merged pull request is older
        # than the listing: the pushed branch is probed first and passes, as before the landed
        # lookup existed (review-1695-checkpoint-r1 finding 2).
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        for i in range(3):
            path = self.add_linked_worktree(f"checkpoint/local-{i}")
            (path / f"local-{i}.txt").write_text("local\n")
            git(path, "add", f"local-{i}.txt")
            git(path, "commit", "-q", "-m", f"local {i}")
        pushed = self.add_linked_worktree("checkpoint/pushed")
        (pushed / "pushed.txt").write_text("pushed\n")
        git(pushed, "add", "pushed.txt")
        git(pushed, "commit", "-q", "-m", "pushed")
        git(pushed, "push", "-q", "-u", "origin", "checkpoint/pushed")
        git(pushed, "fetch", "-q", "origin")
        original, probed = checkpoint._run, []

        def fake_run(argv, root, **kwargs):
            if argv[:3] == ["gh", "pr", "list"]:
                if "--head" not in argv:
                    return b"[]"
                branch = argv[argv.index("--head") + 1]
                probed.append(branch)
                rows = [{"headRefName": branch, "state": "MERGED"}] if branch == "checkpoint/pushed" else []
                return json.dumps(rows).encode()
            return original(argv, root, **kwargs)

        with mock.patch.object(checkpoint, "_run", side_effect=fake_run):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(probed[0], "checkpoint/pushed")
        flagged = {item["branch"] for item in result.get("unfinished_worktrees", [])}
        self.assertNotIn("checkpoint/pushed", flagged)
        self.assertEqual(flagged, {f"checkpoint/local-{i}" for i in range(3)})

    def test_stop_merged_pr_base_outside_ref_names_is_not_read(self):
        # Boundary: a base name that is no plain ref name never reaches git, and the worktree
        # stays judged; a listing row whose head or base is no string is malformed.
        self.landed_elsewhere(base_line="landed\n")
        for base in ("../controller", "-controller", "", "controller..main", "controller//main"):
            result, calls = self.observe_worktrees(open_prs=[self.merged_row("2" * 40, base)])
            self.assertTrue(result["due"], base)
            git_args = [" ".join(call) for call in calls if call[0] == "git"]
            self.assertFalse(base and any(base in args for args in git_args), base)
        for field, value in (("baseRefName", 7), ("headRefOid", None)):
            row = {"headRefName": "x", "state": "MERGED", field: value}
            with self.assertRaises(checkpoint.CheckpointError, msg=field):
                checkpoint._pull_request_rows(json.dumps([row]), "listing")

    def test_stop_worktree_commit_without_remote_blocks(self):
        path = self.add_linked_worktree()
        (path / "new.txt").write_text("commit\n")
        git(path, "add", "new.txt")
        git(path, "commit", "-q", "-m", "unpublished")
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        self.assertIn("commit", " ".join(result["unfinished_worktrees"][0]["reasons"]))

    def test_stop_pushed_ahead_branch_without_pr_blocks_but_merged_pr_passes(self):
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        path = self.add_linked_worktree()
        (path / "new.txt").write_text("commit\n")
        git(path, "add", "new.txt")
        git(path, "commit", "-q", "-m", "published")
        git(path, "push", "-q", "-u", "origin", "checkpoint/orphan")
        git(path, "fetch", "-q", "origin")
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        for state in ("OPEN", "MERGED"):
            result, _ = self.observe_worktrees(
                open_prs=[{"headRefName": "checkpoint/orphan", "state": state}]
            )
            self.assertFalse(result["due"], state)

    def test_stop_worktree_gh_failure_is_unverified_unfinished(self):
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        path = self.add_linked_worktree()
        (path / "new.txt").write_text("commit\n")
        git(path, "add", "new.txt")
        git(path, "commit", "-q", "-m", "published")
        git(path, "push", "-q", "-u", "origin", "checkpoint/orphan")
        git(path, "fetch", "-q", "origin")
        result, _ = self.observe_worktrees(fail_gh=True)
        self.assertTrue(result["due"])
        self.assertEqual(result.get("unfinished_worktrees", []), [])
        self.assertEqual(len(result["actions"]), 1)
        self.assertIn("fake gh unavailable", result["actions"][0])
        self.assertIn("1", result["actions"][0])
        self.assertEqual(result.get("pull_request_check_skipped"), "fake gh unavailable")

    def test_stop_worktree_pr_listing_retry_succeeds_without_unfinished_record(self):
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        path = self.add_linked_worktree()
        (path / "new.txt").write_text("commit\n")
        git(path, "add", "new.txt")
        git(path, "commit", "-q", "-m", "published")
        git(path, "push", "-q", "-u", "origin", "checkpoint/orphan")
        git(path, "fetch", "-q", "origin")
        attempts = [0]
        original = checkpoint._run

        def fake_run(argv, root, **kwargs):
            if argv[:3] == ["gh", "pr", "list"] and "--head" not in argv:
                attempts[0] += 1
                if attempts[0] < 3:
                    raise checkpoint.CheckpointError("transient listing failure")
                return json.dumps([{"headRefName": "checkpoint/orphan", "state": "MERGED"}]).encode()
            return original(argv, root, **kwargs)

        with mock.patch.object(checkpoint, "_run", side_effect=fake_run), mock.patch.object(
            checkpoint.time, "sleep"
        ) as sleep_mock:
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(attempts[0], 3)
        delays = [call.args[0] for call in sleep_mock.call_args_list if call.args and call.args[0] in (1, 2)]
        self.assertEqual(delays, [1, 2])
        self.assertEqual(result.get("unfinished_worktrees", []), [])
        self.assertEqual(result.get("actions", []), [])
        self.assertFalse(result["due"])

    def test_stop_worktree_pr_listing_failure_names_error_once_with_count(self):
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        for i in range(4):
            path = self.add_linked_worktree(f"checkpoint/orphan-{i}")
            (path / f"new-{i}.txt").write_text(f"commit {i}\n")
            git(path, "add", f"new-{i}.txt")
            git(path, "commit", "-q", "-m", f"published {i}")
            git(path, "push", "-q", "-u", "origin", f"checkpoint/orphan-{i}")
            git(path, "fetch", "-q", "origin")
        original = checkpoint._run

        def fake_run(argv, root, **kwargs):
            if argv[:3] == ["gh", "pr", "list"] and "--head" not in argv:
                raise checkpoint.CheckpointError("listing failed permanently")
            return original(argv, root, **kwargs)

        with mock.patch.object(checkpoint, "_run", side_effect=fake_run), mock.patch.object(
            checkpoint.time, "sleep"
        ):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertTrue(result["due"])
        self.assertEqual(len(result["actions"]), 1)
        self.assertIn("listing failed permanently", result["actions"][0])
        self.assertIn("4", result["actions"][0])
        self.assertEqual(result.get("pull_request_check_skipped"), "listing failed permanently")
        for item in result.get("unfinished_worktrees", []):
            self.assertNotIn("pull request", " ".join(item.get("reasons", [])))
        self.assertEqual(result.get("unfinished_worktrees", []), [])

    def test_stop_worktree_pr_listing_spent_deadline_no_retry_sleep(self):
        cfg = {"enabled": True, "repository": "acme/demo"}
        with mock.patch.object(
            checkpoint,
            "_run",
            side_effect=checkpoint.CheckpointError("listing deadline error"),
        ), mock.patch.object(checkpoint.time, "sleep") as sleep_mock:
            states, error = checkpoint._list_pull_requests(
                self.root, cfg, deadline=time.monotonic() + 0.5
            )
        self.assertFalse(any(call.args and call.args[0] in (1, 2) for call in sleep_mock.call_args_list))
        self.assertIsNone(states)
        self.assertEqual(error, "listing deadline error")

    def test_stop_worktree_probe_failure_keeps_unverified_unfinished(self):
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        path = self.add_linked_worktree()
        (path / "new.txt").write_text("commit\n")
        git(path, "add", "new.txt")
        git(path, "commit", "-q", "-m", "published")
        git(path, "push", "-q", "-u", "origin", "checkpoint/orphan")
        git(path, "fetch", "-q", "origin")
        original = checkpoint._run

        def fake_run(argv, root, **kwargs):
            if argv[:3] == ["gh", "pr", "list"]:
                if "--head" in argv:
                    raise checkpoint.CheckpointError("probe failure")
                return b"[]"
            return original(argv, root, **kwargs)

        with mock.patch.object(checkpoint, "_run", side_effect=fake_run):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertTrue(result["due"])
        self.assertEqual(len(result["unfinished_worktrees"]), 1)
        self.assertIn("pull request state not verified", " ".join(result["unfinished_worktrees"][0]["reasons"]))

    def test_stop_old_worktree_admin_is_not_judged(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        gitdir = Path(git(path, "rev-parse", "--absolute-git-dir").stdout.decode().strip())
        old = time.time() - checkpoint.WORKTREE_ACTIVITY_WINDOW - 10
        for item in (gitdir / "HEAD", gitdir / "index", gitdir / "logs" / "HEAD", gitdir):
            if item.exists():
                os.utime(item, (old, old))
        result, _ = self.observe_worktrees()
        self.assertFalse(result["due"])

    def test_stop_clean_remote_equal_worktree_is_not_due_and_root_is_omitted(self):
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        path = self.add_linked_worktree()
        git(path, "push", "-q", "-u", "origin", "checkpoint/orphan")
        git(path, "fetch", "-q", "origin")
        result, calls = self.observe_worktrees()
        self.assertFalse(result["due"])
        self.assertEqual(result.get("unfinished_worktrees", []), [])
        self.assertFalse(any(call[:2] == ["gh", "pr"] for call in calls))
        (self.root / "root-change.txt").write_text("root work\n")
        result, _ = self.observe_worktrees()
        reported = [str(Path(item["path"]).resolve()) for item in result.get("unfinished_worktrees", [])]
        self.assertNotIn(str(self.root.resolve()), reported)

    def test_missing_config_is_explicitly_disabled(self):
        (self.root / ".config" / "agent" / "checkpoint.json").unlink()
        result = checkpoint.inspect_checkpoint(self.root, "tool")
        self.assertEqual(result["publication_status"], "disabled")
        self.assertFalse(result["enabled"])

    def test_malformed_config_is_error(self):
        self.write_config({**CONFIG, "unexpected": True})
        result = checkpoint.inspect_checkpoint(self.root, "tool")
        self.assertEqual(result["publication_status"], "error")
        self.assertIn("unknown or missing", result["error"])

    def test_private_only_changes_are_empty(self):
        (self.root / ".workingdir").mkdir()
        (self.root / ".workingdir" / "private.json").write_text("private\n")
        (self.root / ".standards-receipt.json").write_text("private\n")
        result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(result["changed_count"], 0)
        self.assertFalse(result["due"])
        self.assertEqual(result["publication_status"], "not_due")

    def test_threshold_and_stop_policy(self):
        (self.root / "public.txt").write_text("change\n")
        tool = checkpoint.inspect_checkpoint(self.root, "tool")
        self.assertTrue(tool["commit_due"])
        self.assertTrue(tool["due"])
        self.assertTrue(any("commit -s" in item for item in tool["actions"]))
        self.write_config({**CONFIG, "on_stop": False, "commit_after_files": 1000})
        stop = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertFalse(stop["due"])

    def test_protected_branch_is_error_when_due(self):
        git(self.root, "switch", "-q", "main")
        (self.root / "public.txt").write_text("change\n")
        result = checkpoint.inspect_checkpoint(self.root, "tool")
        self.assertEqual(result["publication_status"], "error")
        self.assertIn("protected", result["error"])

    def test_publish_false_does_not_query_network(self):
        (self.root / "public.txt").write_text("change\n")
        original = checkpoint._run
        calls = []

        def capture(argv, root, **kwargs):
            calls.append(argv)
            return original(argv, root, **kwargs)

        checkpoint._run = capture
        try:
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        finally:
            checkpoint._run = original
        self.assertEqual(result["publication_status"], "not_due")
        self.assertFalse(any(argv[:2] == ["gh", "pr"] for argv in calls))
        self.assertFalse(any("ls-remote" in argv for argv in calls))

    def test_detached_head_is_error_when_due(self):
        (self.root / "public.txt").write_text("change\n")
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        git(self.root, "checkout", "-q", "--detach", head)
        result = checkpoint.inspect_checkpoint(self.root, "tool")
        self.assertEqual(result["publication_status"], "error")
        self.assertIn("detached", result["error"])

    def test_remote_parser_accepts_only_exact_github_forms(self):
        accepted = ("https://github.com/acme/demo", "https://github.com/acme/demo.git",
                    "git@github.com:acme/demo", "git@github.com:acme/demo.git",
                    "ssh://git@github.com/acme/demo", "ssh://git@github.com/acme/demo.git")
        rejected = ("https://evilgithub.com/acme/demo", "https://github.com/acme/demo/extra",
                    "https://user:pass@github.com/acme/demo", "ssh://git@github.com:22/acme/demo",
                    "https://github.com/acme/demo?token=x")
        for url in accepted:
            checkpoint._validate_remote(url, "acme/demo")
        for url in rejected:
            with self.assertRaises(checkpoint.CheckpointError):
                checkpoint._validate_remote(url, "acme/demo")

    def test_clean_ahead_checks_live_refs_and_requests_push(self):
        git(self.root, "remote", "add", "origin", "https://github.com/acme/demo.git")
        self.write_config({**CONFIG, "publish": True, "require_pr": False})
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "ahead")
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        base = git(self.root, "rev-parse", "HEAD~1").stdout.decode().strip()
        original = checkpoint._run

        def fake(argv, root, **kwargs):
            if argv[:2] == ["git", "ls-remote"]:
                return f"{base}\trefs/heads/main\n".encode()
            return original(argv, root, **kwargs)

        checkpoint._run = fake
        try:
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        finally:
            checkpoint._run = original
        self.assertEqual(result["publication_status"], "due_push")
        self.assertFalse(result["commit_due"])
        self.assertTrue(result["due"])
        self.assertEqual(result["actions"], [checkpoint.PUSH_ACTION])

    def test_clean_pushed_exact_pr_is_present(self):
        git(self.root, "remote", "add", "origin", "git@github.com:acme/demo.git")
        self.write_config({**CONFIG, "publish": True})
        (self.root / "ahead.txt").write_text("ahead\n")
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "ahead")
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        base = git(self.root, "rev-parse", "HEAD~1").stdout.decode().strip()
        original = checkpoint._run

        def fake(argv, root, **kwargs):
            if argv[:2] == ["git", "ls-remote"]:
                return f"{head}\trefs/heads/checkpoint/test\n{base}\trefs/heads/main\n".encode()
            if argv[:2] == ["gh", "pr"]:
                return json.dumps([{"number": 7, "url": "https://github.com/acme/demo/pull/7",
                                     "isDraft": True, "headRefOid": head,
                                     "headRefName": "checkpoint/test", "baseRefName": "main"}]).encode()
            return original(argv, root, **kwargs)

        checkpoint._run = fake
        try:
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        finally:
            checkpoint._run = original
        self.assertEqual(result["publication_status"], "present")
        self.assertFalse(result["due"])
        self.assertEqual(result["changed_count"], 0)

    def publication_fixture(self):
        git(self.root, "remote", "add", "origin", "https://github.com/acme/demo.git")
        self.write_config({**CONFIG, "publish": True, "require_pr": False})
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "local checkpoint")
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        base = git(self.root, "rev-parse", "main").stdout.decode().strip()
        git(self.root, "update-ref", "refs/remotes/origin/checkpoint/test", head)
        return head, base

    def remote_commit(self, name, parent):
        git(self.root, "switch", "-q", "-c", name, parent)
        git(self.root, "commit", "-q", "--allow-empty", "-m", name)
        tip = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        git(self.root, "switch", "-q", "checkpoint/test")
        return tip

    def observe_remote(self, base, remote):
        original = checkpoint._run
        before = git(self.root, "show-ref").stdout

        def fake(argv, root, **kwargs):
            if argv[:2] == ["git", "ls-remote"]:
                branch_line = f"{remote}\trefs/heads/checkpoint/test\n" if remote else ""
                return f"{base}\trefs/heads/main\n{branch_line}".encode()
            if argv[:2] == ["gh", "pr"]:
                self.fail("PR lookup is disabled in this fixture")
            return original(argv, root, **kwargs)

        with mock.patch.object(checkpoint, "_run", side_effect=fake):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(git(self.root, "show-ref").stdout, before)
        self.assertFalse(result["commit_due"])
        return result

    def test_live_branch_ancestry_controls_publication_action(self):
        head, base = self.publication_fixture()
        ahead = self.remote_commit("remote-future", head)
        fork = self.remote_commit("remote-fork", base)
        cases = ((None, "due_push"), (base, "due_push"), (head, "pushed"),
                 (ahead, "remote_ahead"), (fork, "diverged"))
        for remote, status in cases:
            with self.subTest(status=status, remote=remote):
                result = self.observe_remote(base, remote)
                self.assertEqual(result["publication_status"], status, result)
                self.assertEqual(result["due"], status != "pushed")
                self.assertEqual(checkpoint.PUSH_ACTION in result["actions"], status == "due_push")
                if status in {"remote_ahead", "diverged"}:
                    self.assertIn("reconcile", " ".join(result["actions"]))

    def test_remote_movement_is_visible_even_without_commits_above_base(self):
        head, _ = self.publication_fixture()
        ahead = self.remote_commit("remote-future", head)
        result = self.observe_remote(head, ahead)
        self.assertEqual(result["publication_status"], "remote_ahead", result)
        self.assertTrue(result["due"])
        self.assertNotIn(checkpoint.PUSH_ACTION, result["actions"])
        self.assertEqual(self.observe_remote(head, None)["publication_status"], "not_ahead")
        self.assertEqual(self.observe_remote(head, head)["publication_status"], "not_ahead")

    def test_missing_remote_object_and_shallow_history_require_review(self):
        head, base = self.publication_fixture()
        result = self.observe_remote(base, "f" * 40)
        self.assertEqual(result["publication_status"], "error", result)
        self.assertIn("live branch object is unavailable", result["error"])
        self.assertNotIn(checkpoint.PUSH_ACTION, result["actions"])
        (self.root / ".git" / "shallow").write_text(head + "\n")
        result = self.observe_remote(base, base)
        self.assertEqual(result["publication_status"], "error", result)
        self.assertIn("shallow", result["error"])
        self.assertNotIn(checkpoint.PUSH_ACTION, result["actions"])

    def test_unborn_branch_requests_initial_commit(self):
        git(self.root, "switch", "--orphan", "checkpoint/initial")
        self.write_config()
        result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result)
        self.assertEqual(result["head"], "")
        self.assertTrue(result["commit_due"])
        self.assertTrue(result["due"])

    def test_opposing_staged_and_unstaged_changes_still_count(self):
        (self.root / "README.md").write_text("staged change\n")
        git(self.root, "add", "README.md")
        (self.root / "README.md").write_text("initial\n")
        result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(result["changed_count"], 1)
        self.assertTrue(result["commit_due"])

    def test_staged_private_write_rejected_and_legacy_removal_allowed(self):
        private = self.root / ".workingdir/state.txt"
        private.parent.mkdir()
        private.write_text("PRIVATE_SENTINEL\n")
        git(self.root, "add", ".workingdir/state.txt")
        result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertIn("private .workingdir content is staged", result["error"])
        self.assertNotIn("PRIVATE_SENTINEL", json.dumps(result))
        git(self.root, "commit", "-q", "-m", "legacy private fixture")
        git(self.root, "rm", "--cached", ".workingdir/state.txt")
        result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result)

    def test_staged_receipt_does_not_replace_existing_privacy_gate(self):
        (self.root / ".standards-receipt.json").write_text("{}\n")
        git(self.root, "add", ".standards-receipt.json")
        result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result)
        self.assertFalse(result["due"])

    def test_policy_duplicate_keys_symlink_and_size_are_rejected(self):
        path = self.root / ".config/agent/checkpoint.json"
        path.write_text(json.dumps(CONFIG)[:-1] + ', "enabled": false}')
        self.assertIn("duplicate keys", checkpoint.inspect_checkpoint(self.root, "tool")["error"])
        path.unlink()
        path.symlink_to(self.root / "README.md")
        self.assertIn("error", checkpoint.inspect_checkpoint(self.root, "tool"))
        path.unlink()
        path.write_bytes(b" " * (checkpoint.MAX_OUTPUT + 1))
        self.assertIn("regular file", checkpoint.inspect_checkpoint(self.root, "tool")["error"])

    def test_policy_parent_symlink_is_rejected(self):
        directory = self.root / ".config/agent"
        target = self.root / "relocated"
        directory.rename(target)
        directory.symlink_to(target, target_is_directory=True)
        self.assertIn("error", checkpoint.inspect_checkpoint(self.root, "tool"))

    def test_pushed_missing_or_invalid_pr_never_reports_complete(self):
        git(self.root, "remote", "add", "origin", "https://github.com/acme/demo.git")
        self.write_config({**CONFIG, "publish": True})
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "publication fixture")
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        base = git(self.root, "rev-parse", "HEAD~1").stdout.decode().strip()
        original = checkpoint._run
        valid = {"number": 7, "url": "https://github.com/acme/demo/pull/7", "isDraft": True,
                 "headRefOid": head, "headRefName": "checkpoint/test", "baseRefName": "main"}
        cases = [([], "due_draft_pr"), ([{**valid, "headRefOid": base}], "error"),
                 ([valid, valid], "error"), ({}, "error"),
                 ([{**valid, "url": "https://example.test/pull/7"}], "error"),
                 ([{**valid, "baseRefName": "wrong"}], "error")]
        for prs, status in cases:
            def fake(argv, root, **kwargs):
                if argv[:2] == ["git", "ls-remote"]:
                    return f"{head}\trefs/heads/checkpoint/test\n{base}\trefs/heads/main\n".encode()
                if argv[:2] == ["gh", "pr"]:
                    return json.dumps(prs).encode()
                return original(argv, root, **kwargs)
            with self.subTest(prs=prs), mock.patch.object(checkpoint, "_run", side_effect=fake):
                result = checkpoint.inspect_checkpoint(self.root, "stop")
                self.assertEqual(result["publication_status"], status)
                if status == "due_draft_pr":
                    self.assertTrue(result["due"])
                    self.assertEqual(result["actions"], [checkpoint.PR_ACTION])
        def denied(argv, root, **kwargs):
            if "ls-remote" in argv:
                raise checkpoint.CheckpointError("authentication failed")
            return original(argv, root, **kwargs)
        with mock.patch.object(checkpoint, "_run", side_effect=denied):
            self.assertIn("authentication failed", checkpoint.inspect_checkpoint(self.root, "stop")["error"])

    def test_remote_ref_and_object_validation(self):
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        for raw in (b"malformed\n", f"{head}\trefs/heads/main\n".encode() * 2):
            with mock.patch.object(checkpoint, "_git", return_value=raw):
                with self.assertRaises(checkpoint.CheckpointError):
                    checkpoint._remote_refs(self.root, CONFIG, "checkpoint/test")
        with mock.patch.object(checkpoint, "_remote_url", return_value="https://github.com/acme/demo"), \
                mock.patch.object(checkpoint, "_remote_refs", return_value=(
                    {"refs/heads/main": "f" * 40}, "refs/heads/checkpoint/test", "refs/heads/main")):
            with self.assertRaisesRegex(checkpoint.CheckpointError, "fetch the configured remote"):
                checkpoint._publication(self.root, CONFIG, "checkpoint/test", head)
        self.assertIsNotNone(checkpoint.OID.fullmatch("a" * 64))
        self.assertIsNone(checkpoint.OID.fullmatch("a" * 41))

    def review_fixture(self):
        head, base = self.publication_fixture()
        self.write_config({**CONFIG, "publish": True, "require_checks": True,
                           "required_checks": ["gate"]})
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "require hosted checks")
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        return head, base

    def observe_review(self, head, base, checks, annotations=None, **overrides):
        """Observe a review; annotations is the GraphQL check-run answer, by default none."""
        if annotations is None:
            annotations = self.check_runs()
        original = checkpoint._run
        pr = {"number": 7, "url": "https://github.com/acme/demo/pull/7", "isDraft": True,
              "headRefOid": head, "headRefName": "checkpoint/test", "baseRefName": "main",
              "statusCheckRollup": checks, **overrides}
        self.graphql_calls = []

        def fake(argv, root, **kwargs):
            if argv[:2] == ["git", "ls-remote"]:
                return f"{head}\trefs/heads/checkpoint/test\n{base}\trefs/heads/main\n".encode()
            if argv[:3] == ["gh", "pr", "list"]:
                self.assertIn("statusCheckRollup", argv[-1])
                return json.dumps([pr]).encode()
            if argv[:3] == ["gh", "api", "graphql"]:
                self.graphql_calls.append(argv)
                self.assertTrue(kwargs.get("network"))
                return annotations if isinstance(annotations, bytes) else json.dumps(annotations).encode()
            return original(argv, root, **kwargs)

        with mock.patch.object(checkpoint, "_run", side_effect=fake):
            return checkpoint.inspect_checkpoint(self.root, "stop")

    def test_present_pr_requires_exact_head_checks_when_configured(self):
        head, base = self.review_fixture()
        check = {"__typename": "CheckRun", "name": "gate", "status": "COMPLETED"}
        cases = (("SUCCESS", "passed"), ("FAILURE", "failed"), ("CANCELLED", "failed"),
                 ("SKIPPED", "missing"), ("NEUTRAL", "missing"))
        for conclusion, status in cases:
            with self.subTest(conclusion=conclusion):
                result = self.observe_review(head, base, [{**check, "conclusion": conclusion}])
                self.assertEqual(result["publication_status"], "present", result)
                self.assertEqual(result["review_status"], status)
                self.assertEqual(result["review_head"], head)
                self.assertEqual(result["due"], status != "passed")
                self.assertFalse(result["commit_due"])
                self.assertNotIn(checkpoint.PUSH_ACTION, result["actions"])
        result = self.observe_review(head, base, [{**check, "conclusion": "SUCCESS"}], headRefOid=base)
        self.assertEqual(result["publication_status"], "error")
        self.assertNotEqual(result["review_status"], "passed")

    def test_review_empty_pending_and_missing_required_are_not_complete(self):
        head, base = self.review_fixture()
        pending = {"__typename": "CheckRun", "name": "gate", "status": "QUEUED", "conclusion": ""}
        success = {"__typename": "StatusContext", "context": "unrelated", "state": "SUCCESS"}
        for checks, status in (([], "missing"), ([pending], "pending"), ([success], "missing")):
            with self.subTest(status=status):
                result = self.observe_review(head, base, checks)
                self.assertEqual(result["review_status"], status, result)
                self.assertTrue(result["due"])
                self.assertEqual(result["required_checks_unpassed"], ["gate"])

    def test_review_mixed_duplicate_names_do_not_hide_failure(self):
        head, base = self.review_fixture()
        passed = {"__typename": "StatusContext", "context": "gate", "state": "SUCCESS"}
        failed = {**passed, "state": "ERROR"}
        result = self.observe_review(head, base, [passed, failed])
        self.assertEqual(result["review_status"], "failed", result)
        self.assertTrue(result["due"])
        self.assertEqual(result["check_counts"]["failed"], 1)

    def rerun(self, conclusion, started, workflow="CI", status="COMPLETED"):
        return {"__typename": "CheckRun", "name": "gate", "workflowName": workflow,
                "status": status, "conclusion": conclusion, "startedAt": started}

    def test_review_rerun_supersedes_earlier_run_of_same_job(self):
        head, base = self.review_fixture()
        early, late = "2026-10-06T15:14:18Z", "2026-10-06T15:24:47Z"
        cases = (
            ("passing rerun after failure", [self.rerun("FAILURE", early), self.rerun("SUCCESS", late)], "passed"),
            ("failing rerun after pass", [self.rerun("SUCCESS", early), self.rerun("FAILURE", late)], "failed"),
            ("running rerun after failure",
             [self.rerun("FAILURE", early), self.rerun("", late, status="IN_PROGRESS")], "pending"),
            ("listed newest first", [self.rerun("SUCCESS", late), self.rerun("FAILURE", early)], "passed"),
        )
        for label, checks, status in cases:
            with self.subTest(label):
                result = self.observe_review(head, base, checks)
                self.assertEqual(result["review_status"], status, result)
                self.assertEqual(result["due"], status != "passed")

    def test_review_rerun_never_hides_another_workflow_or_untimed_run(self):
        head, base = self.review_fixture()
        early, late = "2026-10-06T15:14:18Z", "2026-10-06T15:24:47Z"
        cases = (
            ("other workflow", [self.rerun("FAILURE", early, workflow="Other"), self.rerun("SUCCESS", late)]),
            ("no workflow name", [self.rerun("FAILURE", early, workflow=""), self.rerun("SUCCESS", late)]),
            ("not started", [self.rerun("FAILURE", "0001-01-01T00:00:00Z"), self.rerun("SUCCESS", late)]),
            ("malformed start", [self.rerun("FAILURE", "yesterday"), self.rerun("SUCCESS", late)]),
            ("same start", [self.rerun("FAILURE", late), self.rerun("SUCCESS", late)]),
        )
        for label, checks in cases:
            with self.subTest(label):
                result = self.observe_review(head, base, checks)
                self.assertEqual(result["review_status"], "failed", result)
                self.assertTrue(result["due"])

    DRAFT_NOTE = {"title": checkpoint.DRAFT_GATE_TITLE, "message": checkpoint.DRAFT_GATE_MESSAGE}
    EXIT_NOTE = {"title": "", "message": "Process completed with exit code 1."}

    @staticmethod
    def check_runs(*runs):
        """A GraphQL commit answer holding one check suite with runs of (name, annotations)."""
        nodes = [{"name": name, "annotations": {"nodes": notes}} for name, notes in runs]
        return {"data": {"repository": {"object": {
            "checkSuites": {"nodes": [{"checkRuns": {"nodes": nodes}}]}}}}}

    def test_review_draft_refusal_is_draft_pending(self):
        head, base = self.review_fixture()
        failed = {"__typename": "CheckRun", "name": "gate", "status": "COMPLETED",
                  "conclusion": "FAILURE"}
        marked = self.check_runs(("gate", [self.DRAFT_NOTE, self.EXIT_NOTE]))
        result = self.observe_review(head, base, [failed], annotations=marked)
        self.assertEqual(result["review_status"], "draft_pending", result)
        self.assertEqual(result["check_counts"]["draft_pending"], 1)
        self.assertEqual(result["check_counts"]["failed"], 0)
        self.assertEqual(result["required_checks_unpassed"], ["gate"])
        self.assertTrue(result["due"])
        argv = self.graphql_calls[0]
        self.assertIn(f"oid={head}", argv)
        self.assertIn("owner=acme", argv)
        self.assertIn("name=demo", argv)

    def test_review_draft_real_failure_stays_failed(self):
        head, base = self.review_fixture()
        failed = {"__typename": "CheckRun", "name": "gate", "status": "COMPLETED",
                  "conclusion": "FAILURE"}
        other_title = {**self.DRAFT_NOTE, "title": "Gate not run"}
        other_message = {**self.DRAFT_NOTE, "message": checkpoint.DRAFT_GATE_MESSAGE + " "}
        cases = (
            ("exit annotation only", self.check_runs(("gate", [self.EXIT_NOTE]))),
            ("other title", self.check_runs(("gate", [other_title]))),
            ("other message", self.check_runs(("gate", [other_message]))),
            ("one unmarked run", self.check_runs(("gate", [self.DRAFT_NOTE]), ("gate", [self.EXIT_NOTE]))),
            ("marker on another check", self.check_runs(("other", [self.DRAFT_NOTE]))),
            ("no failed run listed", self.check_runs()),
        )
        for label, answer in cases:
            with self.subTest(label):
                result = self.observe_review(head, base, [failed], annotations=answer)
                self.assertEqual(result["review_status"], "failed", result)
                self.assertEqual(result["check_counts"]["draft_pending"], 0)
        marked = self.check_runs(("gate", [self.DRAFT_NOTE]))
        for conclusion in ("CANCELLED", "TIMED_OUT", "STARTUP_FAILURE"):
            with self.subTest(conclusion=conclusion):
                result = self.observe_review(head, base, [{**failed, "conclusion": conclusion}])
                self.assertEqual(result["review_status"], "failed", result)
                self.assertEqual(self.graphql_calls, [])
        status = {"__typename": "StatusContext", "context": "gate", "state": "FAILURE"}
        result = self.observe_review(head, base, [status, failed], annotations=marked)
        self.assertEqual(result["review_status"], "failed", result)

    def test_review_checkpoint_push_run_beside_draft_run(self):
        # ci.yml runs on a push to checkpoint/** as well as on the branch's draft pull request.
        # The push event carries no pull request, so its run does the work and reports the same
        # job name in the same workflow as the draft run that stopped in its draft step. The
        # newest run of the job decides; a failed push run is never read as draft pending.
        head, base = self.review_fixture()
        early, late = "2026-10-07T18:00:01Z", "2026-10-07T18:00:02Z"
        draft_marked = self.check_runs(("gate", [self.DRAFT_NOTE, self.EXIT_NOTE]))
        push_failed = self.check_runs(("gate", [self.DRAFT_NOTE]), ("gate", [self.EXIT_NOTE]))
        cases = (
            ("draft run newest, push run passed",
             [self.rerun("SUCCESS", early), self.rerun("FAILURE", late)], draft_marked, "draft_pending"),
            ("draft run newest, push run running",
             [self.rerun("", early, status="IN_PROGRESS"), self.rerun("FAILURE", late)], draft_marked,
             "draft_pending"),
            ("draft run newest, push run failed",
             [self.rerun("FAILURE", early), self.rerun("FAILURE", late)], push_failed, "failed"),
            ("push run newest and passed",
             [self.rerun("FAILURE", early), self.rerun("SUCCESS", late)], draft_marked, "passed"),
            ("push run newest and failed",
             [self.rerun("FAILURE", early), self.rerun("FAILURE", late)], push_failed, "failed"),
        )
        for label, checks, answer, status in cases:
            with self.subTest(label):
                result = self.observe_review(head, base, checks, annotations=answer)
                self.assertEqual(result["review_status"], status, result)
                self.assertEqual(result["due"], status != "passed")

    def test_review_ready_pull_request_with_draft_marker_is_failed(self):
        head, base = self.review_fixture()
        failed = {"__typename": "CheckRun", "name": "gate", "status": "COMPLETED",
                  "conclusion": "FAILURE"}
        result = self.observe_review(head, base, [failed], isDraft=False)
        self.assertEqual(result["review_status"], "failed", result)
        self.assertEqual(self.graphql_calls, [])
        passed = {**failed, "conclusion": "SUCCESS"}
        result = self.observe_review(head, base, [passed])
        self.assertEqual(result["review_status"], "passed", result)
        self.assertEqual(self.graphql_calls, [])

    def test_review_draft_annotation_bounds_and_malformed_answers_fail_closed(self):
        head, base = self.review_fixture()
        failed = {"__typename": "CheckRun", "name": "gate", "status": "COMPLETED",
                  "conclusion": "FAILURE"}
        at_bound = self.check_runs(("gate", [self.EXIT_NOTE] * (checkpoint.MAX_DRAFT_ANNOTATIONS - 1)
                                    + [self.DRAFT_NOTE]))
        result = self.observe_review(head, base, [failed], annotations=at_bound)
        self.assertEqual(result["review_status"], "draft_pending", result)
        over = self.check_runs(("gate", [self.DRAFT_NOTE] * (checkpoint.MAX_DRAFT_ANNOTATIONS + 1)))
        invalid = (b"not json", {}, {"data": {"repository": None}},
                   {"data": {"repository": {"object": {"checkSuites": {"nodes": [{}]}}}}},
                   self.check_runs((None, [self.DRAFT_NOTE])), over)
        for answer in invalid:
            with self.subTest(answer=answer):
                result = self.observe_review(head, base, [failed], annotations=answer)
                self.assertEqual(result["publication_status"], "error", result)
                self.assertIn("error", result)

    def test_review_bounds_and_malformed_responses_fail_closed(self):
        head, base = self.review_fixture()
        passed = {"__typename": "StatusContext", "context": "gate", "state": "SUCCESS"}
        valid = self.observe_review(head, base, [passed] * (checkpoint.MAX_CHECKS - 1))
        self.assertEqual(valid["review_status"], "passed", valid)
        invalid = (None, {}, [passed] * checkpoint.MAX_CHECKS, [None],
                   [{**passed, "state": []}], [{**passed, "state": "NEW_UNKNOWN"}],
                   [{"__typename": "CheckRun", "name": "gate", "status": []}],
                   [{"__typename": "CheckRun", "name": "gate", "status": "IN_PROGRESS",
                     "conclusion": "SUCCESS"}])
        for checks in invalid:
            with self.subTest(checks=checks):
                result = self.observe_review(head, base, checks)
                self.assertEqual(result["publication_status"], "error", result)
                self.assertIn("error", result)

    def test_review_policy_is_strict_and_optional(self):
        invalid = ({"require_checks": "true"}, {"require_checks": True},
                   {"publish": True, "require_checks": True, "required_checks": []},
                   {"required_checks": ["gate"]}, {"required_checks": None},
                   {"publish": True, "require_checks": True, "required_checks": ["gate", "gate"]},
                   {"publish": True, "require_checks": True, "required_checks": ["gate\n"]},
                   {"publish": True, "require_checks": True, "required_checks": [str(i) for i in range(65)]})
        for extra in invalid:
            with self.subTest(extra=extra):
                self.write_config({**CONFIG, **extra})
                self.assertIn("error", checkpoint.inspect_checkpoint(self.root, "stop"))
        self.write_config(CONFIG)
        result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(result["review_status"], "not_requested")

    def test_clean_protected_base_observes_live_remote_without_push_advice(self):
        head, base = self.publication_fixture()
        future = self.remote_commit("remote-future", head)
        fork = self.remote_commit("remote-fork", base)
        git(self.root, "switch", "-q", "main")
        git(self.root, "merge", "--ff-only", "checkpoint/test")
        original = checkpoint._run
        cases = ((head, "base_current"), (base, "base_local_ahead"),
                 (future, "base_remote_ahead"), (fork, "base_diverged"))
        for remote, status in cases:
            def fake(argv, root, **kwargs):
                if argv[:2] == ["git", "ls-remote"]:
                    return f"{remote}\trefs/heads/main\n".encode()
                if argv[:2] == ["gh", "pr"]:
                    self.fail("base reconciliation must not query or create a PR")
                return original(argv, root, **kwargs)
            with self.subTest(status=status), mock.patch.object(checkpoint, "_run", side_effect=fake):
                result = checkpoint.inspect_checkpoint(self.root, "stop")
                self.assertEqual(result["publication_status"], status, result)
                self.assertEqual(result["due"], status != "base_current")
                self.assertNotIn(checkpoint.PUSH_ACTION, result["actions"])

    def inspect_with_env(self, **updates):
        env = {
            key: value
            for key, value in os.environ.items()
            if key not in DETACHED_ENV_KEYS and not key.startswith("GIT_CONFIG_")
        }
        env.update(updates)
        with mock.patch.dict(os.environ, env, clear=True):
            return checkpoint.inspect_checkpoint(self.root, "stop")

    def prepare_detached_job(self, remote):
        git(self.root, "remote", "add", "origin", remote)
        (self.root / "public.txt").write_text("change\n")

    def test_detached_job_without_ssh_transport_or_forge_token_defers(self):
        self.prepare_detached_job("git@github.com:acme/demo.git")
        result = self.inspect_with_env(
            PRAETOR_DETACHED_JOB="cheap-lane-7", GIT_SSH_COMMAND="/bin/false"
        )
        self.assertTrue(result["deferred"])
        self.assertFalse(result["due"])
        self.assertEqual(result["actions"], [])
        self.assertEqual(result["publication_status"], "deferred_detached_job")
        self.assertIn("detached job cheap-lane-7", result["deferral"])

    def test_detached_job_defers_on_a_branch_outside_the_checkpoint_prefixes(self):
        self.prepare_detached_job("git@github.com:acme/demo.git")
        git(self.root, "switch", "-q", "-c", "job-lane-probe")
        result = self.inspect_with_env(
            PRAETOR_DETACHED_JOB="cheap-lane-7", GIT_SSH_COMMAND="/bin/false"
        )
        self.assertNotIn("error", result)
        self.assertTrue(result["deferred"])
        self.assertFalse(result["due"])

    def test_same_branch_without_marker_still_refuses(self):
        self.prepare_detached_job("git@github.com:acme/demo.git")
        git(self.root, "switch", "-q", "-c", "job-lane-probe")
        result = self.inspect_with_env(GIT_SSH_COMMAND="/bin/false")
        self.assertFalse(result["deferred"])
        self.assertIn("nonallowed branch", result.get("error", ""))

    def test_detached_job_with_ssh_transport_keeps_commit_due(self):
        self.prepare_detached_job("git@github.com:acme/demo.git")
        result = self.inspect_with_env(PRAETOR_DETACHED_JOB="cheap-lane-7")
        self.assertFalse(result["deferred"])
        self.assertTrue(result["due"])
        self.assertNotIn("deferral", result)

    def test_detached_job_with_forge_token_keeps_commit_due(self):
        self.prepare_detached_job("ssh://git@github.com/acme/demo.git")
        gh_dir = self.root / ".gh"
        gh_dir.mkdir()
        (gh_dir / "hosts.yml").write_text("github.com:\n  oauth_token: secret\n")
        cases = (
            {"GH_TOKEN": "token-present"},
            {"GITHUB_TOKEN": "token-present"},
            {"GH_CONFIG_DIR": str(gh_dir)},
        )
        for env in cases:
            with self.subTest(env=env):
                result = self.inspect_with_env(
                    PRAETOR_DETACHED_JOB="cheap-lane-7",
                    GIT_SSH_COMMAND="/usr/bin/false -v",
                    **env,
                )
                self.assertFalse(result["deferred"])
                self.assertTrue(result["due"])
                self.assertNotIn("deferral", result)
        empty_dir = self.root / ".empty-gh"
        empty_dir.mkdir()
        deferred = self.inspect_with_env(
            PRAETOR_DETACHED_JOB="cheap-lane-7",
            GIT_SSH_COMMAND="/usr/bin/false -v",
            GH_CONFIG_DIR=str(empty_dir),
        )
        self.assertTrue(deferred["deferred"])
        self.assertFalse(deferred["due"])

    def test_no_job_marker_keeps_commit_due_without_publish_access(self):
        self.prepare_detached_job("git@github.com:acme/demo.git")
        result = self.inspect_with_env(GIT_SSH_COMMAND="/bin/false")
        self.assertFalse(result["deferred"])
        self.assertTrue(result["due"])

    def test_git_helper_ignores_environment_git_configuration(self):
        # #1370: GIT_CONFIG_COUNT/KEY/VALUE outrank repository configuration, and a cheap-lane
        # job carries them. Negative: a plain git call under that environment reads the
        # environment's value. Positive: the fixture helper reads the repository's own value.
        git(self.root, "config", "credential.helper", "store")
        injected = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "credential.helper", "GIT_CONFIG_VALUE_0": "lane"}
        with mock.patch.dict(os.environ, injected):
            raw = subprocess.run(["git", "config", "--get", "credential.helper"], cwd=self.root,
                                 capture_output=True, check=True, timeout=30)
            self.assertEqual(raw.stdout.decode().strip(), "lane")
            helper = git(self.root, "config", "--get", "credential.helper")
        self.assertEqual(helper.stdout.decode().strip(), "store")

    def test_detached_job_https_transport_depends_on_credential_helper(self):
        self.prepare_detached_job("https://github.com/acme/demo.git")
        git(self.root, "config", "credential.helper", "")
        deferred = self.inspect_with_env(
            PRAETOR_DETACHED_JOB="cheap-lane-https", GIT_TERMINAL_PROMPT="0"
        )
        self.assertTrue(deferred["deferred"])
        git(self.root, "config", "--replace-all", "credential.helper", "store")
        self.assertEqual(
            git(self.root, "config", "--get", "credential.helper")
            .stdout.decode()
            .strip(),
            "store",
        )
        due = self.inspect_with_env(
            PRAETOR_DETACHED_JOB="cheap-lane-https", GIT_TERMINAL_PROMPT="0"
        )
        self.assertFalse(due["deferred"])
        self.assertTrue(due["due"])


class PolicyRoot(unittest.TestCase):
    """A repository root holding one checkpoint policy, for the tests of its two readers."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="praetor-policy-")
        self.root = Path(self.temp.name)
        self.agent = self.root / ".config" / "agent"
        self.agent.mkdir(parents=True)
        self.policy = self.agent / "checkpoint.json"
        self.policy.write_bytes(json.dumps(CONFIG).encode())

    def tearDown(self):
        self.temp.cleanup()


class PolicyDescriptors(PolicyRoot):
    """Both readers close every descriptor they open, on every path (#1219).

    The descriptors are asked of the operating system once the reader is done, so the check
    holds however the reader closes them. Nothing else opens a file in between, so a number
    that still answers is a descriptor the reader left open.
    """

    def read(self, reader, fail_at=None):
        """Run reader over the root; return what it returned or raised, and what it opened.

        With fail_at set, the open with that index (0 is the first) fails instead.
        """
        opened, real_open = [], os.open

        def counted_open(path, flags, *args, **kwargs):
            if len(opened) == fail_at:
                raise PermissionError(errno.EACCES, "planted failure", os.fspath(path))
            opened.append(real_open(path, flags, *args, **kwargs))
            return opened[-1]

        with mock.patch.object(checkpoint.os, "open", counted_open):
            try:
                result = reader(self.root)
            except (OSError, checkpoint.CheckpointError) as error:
                result = error
        left_open = [number for number in sorted(set(opened)) if self.answers(number)]
        self.assertEqual(left_open, [], f"descriptors left open after {opened}")
        return result, opened

    @staticmethod
    def answers(descriptor):
        """Whether descriptor is open; one that is gets closed, so the test leaks nothing."""
        try:
            os.fstat(descriptor)
        except OSError:
            return False
        os.close(descriptor)
        return True

    @unittest.skipUnless(
        checkpoint.DESCRIPTOR_RELATIVE,
        "this platform has no descriptor-relative opens; its reader is the checked one",
    )
    def test_positive_relative_reader_closes_each_component_and_the_policy(self):
        result, opened = self.read(checkpoint._policy_bytes_relative)
        self.assertEqual(result, json.dumps(CONFIG).encode())
        self.assertEqual(len(opened), len(checkpoint.POLICY_PARTS) + 2)

    @unittest.skipUnless(
        checkpoint.DESCRIPTOR_RELATIVE,
        "this platform has no descriptor-relative opens; its reader is the checked one",
    )
    def test_negative_a_failing_later_open_closes_every_earlier_descriptor(self):
        for fail_at in range(1, len(checkpoint.POLICY_PARTS) + 2):
            with self.subTest(fail_at=fail_at):
                result, opened = self.read(checkpoint._policy_bytes_relative, fail_at=fail_at)
                self.assertIsInstance(result, PermissionError)
                self.assertEqual(len(opened), fail_at)

    def test_boundary_a_policy_that_cannot_be_wrapped_or_found_leaves_nothing_open(self):
        readers = [checkpoint._policy_bytes_checked]
        if checkpoint.DESCRIPTOR_RELATIVE:
            readers.append(checkpoint._policy_bytes_relative)
        self.policy.unlink()
        for reader in readers:
            with self.subTest(reader=reader.__name__, policy="absent"):
                self.assertIsNone(self.read(reader)[0])
        # A directory opens read-only on POSIX and cannot be wrapped in a stream; Windows
        # refuses to open it. Either way the reader raises and holds no descriptor.
        self.policy.mkdir()
        for reader in readers:
            with self.subTest(reader=reader.__name__, policy="directory"):
                self.assertIsInstance(self.read(reader)[0], OSError)


class CheckedPolicyRead(PolicyRoot):
    """The reader used where descriptor-relative opens are unavailable, exercised on every host.

    Windows selects it automatically; calling it directly keeps its refusals covered on the
    POSIX legs as well, where the descriptor-relative reader is the one in use.
    """

    def test_positive_reads_the_policy_bytes(self):
        self.assertEqual(checkpoint._policy_bytes_checked(self.root), json.dumps(CONFIG).encode())

    def test_negative_links_and_misplaced_components_are_refused(self):
        outside = self.root / "outside.json"
        outside.write_bytes(json.dumps(CONFIG).encode())
        self.policy.unlink()
        self.policy.symlink_to(outside)
        with self.assertRaises(OSError):
            checkpoint._policy_bytes_checked(self.root)
        self.policy.unlink()
        relocated = self.root / "relocated"
        self.agent.rename(relocated)
        self.agent.symlink_to(relocated, target_is_directory=True)
        with self.assertRaises(OSError):
            checkpoint._policy_bytes_checked(self.root)
        self.agent.unlink()
        self.agent.write_text("not a directory")
        with self.assertRaises(NotADirectoryError):
            checkpoint._policy_bytes_checked(self.root)

    def test_boundary_absence_size_and_replacement(self):
        self.policy.write_bytes(b" " * checkpoint.MAX_OUTPUT)
        self.assertEqual(len(checkpoint._policy_bytes_checked(self.root)), checkpoint.MAX_OUTPUT)
        self.policy.write_bytes(b" " * (checkpoint.MAX_OUTPUT + 1))
        with self.assertRaisesRegex(checkpoint.CheckpointError, "regular file"):
            checkpoint._policy_bytes_checked(self.root)
        other = os.stat(self.root)
        with mock.patch.object(checkpoint.os, "fstat", return_value=other):
            with self.assertRaisesRegex(checkpoint.CheckpointError, "replaced"):
                checkpoint._policy_bytes_checked(self.root)
        self.policy.unlink()
        self.assertIsNone(checkpoint._policy_bytes_checked(self.root))
        self.assertIsNone(checkpoint._policy_bytes_checked(self.root / "absent"))


# The top-level modules the minimal Python of the devcontainer (python3-minimal 3.14.4, image of
# 2026-10-17) imports, measured inside that image. The checkpoint bundle runs there on adoption,
# so a stdlib module it lacks (concurrent.futures and queue are two) fails every adopter's hook.
MINIMAL_PYTHON_MODULES = frozenset(
    "argparse ast contextlib errno hashlib json math os pathlib re selectors shutil signal stat"
    " subprocess sys tempfile threading time typing urllib".split()
)


class MinimalPythonBundle(unittest.TestCase):
    """The checkpoint bundle imports only modules python3-minimal provides, and runs its checks
    in parallel without concurrent.futures."""

    def bundle_imports(self, name):
        import ast

        tree = ast.parse((Path(__file__).parent / name).read_text())
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                found |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                found.add(node.module.split(".")[0])
        return found - {"checkpoint", "common"}

    def test_bundle_imports_only_minimal_python_modules(self):
        for name in ("checkpoint.py", "common.py"):
            with self.subTest(name=name):
                extra = self.bundle_imports(name) - MINIMAL_PYTHON_MODULES
                self.assertFalse(extra, f"{name} imports modules python3-minimal lacks: {sorted(extra)}")

    def test_ordered_map_keeps_order_and_bounds_threads(self):
        seen = []
        lock = __import__("threading").Lock()

        def double(value):
            with lock:
                seen.append(__import__("threading").current_thread().name)
            return value * 2

        items = list(range(25))
        self.assertEqual(checkpoint._ordered_map(double, items), [value * 2 for value in items])
        self.assertLessEqual(len(set(seen)), checkpoint.WORKTREE_CHECK_WORKERS)
        self.assertEqual(checkpoint._ordered_map(double, []), [])

    def test_ordered_map_raises_the_first_failure(self):
        def fail_on_three(value):
            if value == 3:
                raise ValueError("three")
            return value

        with self.assertRaisesRegex(ValueError, "three"):
            checkpoint._ordered_map(fail_on_three, list(range(6)))


class ThreadedBoundedOutput(unittest.TestCase):
    """The pipe reader Windows uses because select() there accepts only sockets."""

    def start(self, code):
        process = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(self.stop, process)
        return process

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.kill()
        process.wait(timeout=10)
        process.stdout.close()
        process.stderr.close()

    def test_positive_collects_stdout_and_bounds_both_streams(self):
        process = self.start("import os; os.write(1, b'pass'); os.write(2, b'note')")
        self.assertEqual(common._bounded_output_threaded(process, 10, 8), b"pass")

    def test_negative_limit_and_deadline_are_raised_while_running(self):
        process = self.start("import os, time; os.write(1, b'x' * 4096); time.sleep(30)")
        with self.assertRaisesRegex(common.HookError, "byte limit"):
            common._bounded_output_threaded(process, 10, 1024)
        process = self.start("import time; time.sleep(30)")
        with self.assertRaisesRegex(common.HookError, "timed out"):
            common._bounded_output_threaded(process, 0.2, 1024)

    def test_boundary_output_exactly_at_the_limit_is_accepted(self):
        process = self.start("import os; os.write(1, b'x' * 512); os.write(2, b'y' * 512)")
        self.assertEqual(common._bounded_output_threaded(process, 10, 1024), b"x" * 512)


def _oracle_name_held(open_text, name, chars):
    """Reference per-name regex rule kept as the equivalence oracle."""
    if not name:
        return False
    pattern = f"(?<![.{chars}])" + re.escape(name) + f"(?![{chars}]|\\.[{chars}])"
    return re.search(pattern, open_text) is not None


def _oracle_path_held(open_text, path):
    """Reference per-path regex rule kept as the equivalence oracle."""
    pattern = r"(?<!\S)" + re.escape(path) + r"(?![^\s.]|\.\S)"
    return bool(path) and re.search(pattern, open_text) is not None


def _oracle_named_worktree(open_text, entry):
    """Reference worktree-held check built from the per-name regex oracles."""
    branch = entry.get("branch", "").removeprefix("refs/heads/")
    return (
        _oracle_name_held(open_text, branch, checkpoint.BRANCH_NAME_CHARS)
        or _oracle_name_held(
            open_text, Path(entry["path"]).name, checkpoint.DIRECTORY_NAME_CHARS
        )
        or _oracle_path_held(open_text, entry["path"])
    )


def _compare_open_lookup(open_names, open_text, kind, candidate):
    """Return (new helper result, legacy regex oracle result) for one lookup kind."""
    if kind == "paths":
        return (
            checkpoint._held_path(open_names, candidate),
            _oracle_path_held(open_text, candidate),
        )
    chars = (
        checkpoint.BRANCH_NAME_CHARS
        if kind == "branches"
        else checkpoint.DIRECTORY_NAME_CHARS
    )
    return (
        checkpoint._held_name(open_names, kind, candidate),
        _oracle_name_held(open_text, candidate, chars),
    )


class _CountedPattern:
    """Proxy a compiled regex and count finditer scans."""

    def __init__(self, pattern):
        """Initialize with the underlying compiled regex."""
        self._pattern = pattern
        self.calls = 0

    def finditer(self, text):
        """Increment scan count and delegate to compiled finditer."""
        self.calls += 1
        return self._pattern.finditer(text)


EQUIVALENCE_CASES = (
    ("plain branch hit", "active feat/x here", "branches", "feat/x", True),
    ("plain directory hit", "active wt-dir here", "directories", "wt-dir", True),
    ("plain path hit", "active /work/wt here", "paths", "/work/wt", True),
    ("prefix x of x2", "active x2 here", "directories", "x", False),
    ("old in x.old", "active x.old here", "directories", "old", False),
    ("x in x.old", "active x.old here", "directories", "x", False),
    ("branch feat/x in feat/x2", "branch=feat/x2", "branches", "feat/x", False),
    ("branch feat/x in feat/x,", "branch=feat/x, next", "branches", "feat/x", True),
    ("name at text start", "feat/x trailing", "branches", "feat/x", True),
    ("name at text end", "leading feat/x", "branches", "feat/x", True),
    ("name as whole text", "feat/x", "branches", "feat/x", True),
    ("name followed by sentence dot", "see feat/x. Next.", "branches", "feat/x", True),
    ("dir followed by sentence dot", "see wt-dir. Next.", "directories", "wt-dir", True),
    ("name followed by .y", "see feat/x.y next", "branches", "feat/x", False),
    ("dir followed by .y", "see wt-dir.y next", "directories", "wt-dir", False),
    ("path with trailing dot then space", "see /work/wt. Next.", "paths", "/work/wt", True),
    ("path with double trailing dot", "see /work/wt.. Next.", "paths", "/work/wt", False),
    ("path followed by comma", "see /work/wt, next", "paths", "/work/wt", False),
    ("path inside longer path suffix", "see /work/wt/sub next", "paths", "/work/wt", False),
    ("path inside longer path prefix", "see /a/work/wt next", "paths", "/work/wt", False),
    ("empty branch name", "feat/x /work/wt", "branches", "", False),
    ("empty directory name", "feat/x /work/wt", "directories", "", False),
    ("empty path", "feat/x /work/wt", "paths", "", False),
    ("empty open text", "", "branches", "feat/x", False),
    ("dotted name release/1.2 whole", "see release/1.2. Next", "branches", "release/1.2", True),
    ("dotted name release/1.2 extended", "see release/1.2.3", "branches", "release/1.2", False),
    ("dotted name preceded by dot", "see .release/1.2", "branches", "release/1.2", False),
    ("non-char plus in branch", "branch=feat/c++ next", "branches", "feat/c++", True),
    ("spaced path with sentence dot", "see /work/my wt. Next", "paths", "/work/my wt", True),
    ("spaced path inside longer path", "see /work/my wt/sub", "paths", "/work/my wt", False),
)


class OpenWorktreeEquivalenceTests(unittest.TestCase):
    """Verify single-pass OPEN.md token sets match the per-name regex oracle."""

    def test_equivalence_table_matches_legacy_regex_oracle(self):
        """Every positive, negative, and boundary case equals the regex oracle."""
        for label, open_text, kind, candidate, expected in EQUIVALENCE_CASES:
            with self.subTest(label=label):
                open_names = checkpoint._open_worktrees(open_text)
                actual, oracle = _compare_open_lookup(
                    open_names, open_text, kind, candidate
                )
                self.assertEqual(oracle, expected)
                self.assertEqual(actual, oracle)

    def test_named_worktree_matches_oracle_across_entry_forms(self):
        """Worktree entry matching agrees with the legacy oracle for branch, dir, and path."""
        open_text = (
            "- [ ] U1 branch=release/1.2 active\n"
            "- [ ] U2 parked wt-alpha. Next.\n"
            "- [ ] U3 /work/trees/wt-beta.\n"
        )
        open_names = checkpoint._open_worktrees(open_text)
        entries = (
            ({"path": "/other/tree", "branch": "refs/heads/release/1.2"}, True),
            ({"path": "/other/tree", "branch": "refs/heads/release/1"}, False),
            ({"path": "/any/wt-alpha", "branch": ""}, True),
            ({"path": "/any/wt-alpha2", "branch": ""}, False),
            ({"path": "/work/trees/wt-beta", "branch": "refs/heads/unlisted"}, True),
            ({"path": "/work/trees/wt-beta/sub", "branch": "refs/heads/unlisted"}, False),
        )
        for entry, expected in entries:
            with self.subTest(entry=entry):
                oracle = _oracle_named_worktree(open_text, entry)
                actual = checkpoint._named_worktree(open_names, entry)
                self.assertEqual(oracle, expected)
                self.assertEqual(actual, oracle)


class StopScaleAndStepMarkerTests(unittest.TestCase):
    """Verify single-pass scaling on 950 KB OPEN.md and stop step markers on stderr."""

    def setUp(self):
        """Create an isolated local Git checkout with the default checkpoint policy."""
        self.temp = tempfile.TemporaryDirectory(prefix="praetor-stop-scale-")
        self.root = Path(self.temp.name)
        self.external_paths = []
        git(self.root, "init", "-q", "-b", "main")
        git(self.root, "config", "user.name", "Checkpoint Test")
        git(self.root, "config", "user.email", "checkpoint@example.test")
        cfg_dir = self.root / ".config" / "agent"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        (cfg_dir / "checkpoint.json").write_text(json.dumps(CONFIG))
        (self.root / "README.md").write_text("initial\n")
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "init")
        git(self.root, "switch", "-q", "-c", "checkpoint/test")

    def tearDown(self):
        """Remove external fixture paths and the primary temporary directory."""
        for path in self.external_paths:
            shutil.rmtree(path, ignore_errors=True)
        self.temp.cleanup()

    def _build_many_worktrees(self, count):
        """Create count synthetic worktree directories sharing one fresh admin dir."""
        container = Path(tempfile.mkdtemp(prefix="praetor-many-wt-")).resolve()
        self.external_paths.append(container)
        admin = container / "admin"
        admin.mkdir()
        (admin / "HEAD").write_text("ref: refs/heads/main\n")
        entries = []
        for i in range(count):
            wt = container / f"wt-{i:04d}"
            wt.mkdir()
            (wt / ".git").write_text(f"gitdir: {admin}\n")
            entries.append(
                {"path": str(wt), "branch": f"refs/heads/checkpoint/wt-{i:04d}"}
            )
        return entries

    def _write_large_open_ledger(self, entries):
        """Write ~950 KB OPEN.md naming three worktrees by branch, basename, and path."""
        state = self.root / ".workingdir" / "OPEN.md"
        state.parent.mkdir(parents=True, exist_ok=True)
        header = [
            "- [ ] HELD-0 branch=checkpoint/wt-0000 active\n",
            f"- [ ] HELD-1 dir={Path(entries[1]['path']).name}.\n",
            f"- [ ] HELD-2 {entries[2]['path']}.\n",
        ]
        filler = (
            "- [ ] PARKED-{i:05d} branch=archive/item-{i:05d} "
            "/work/archive-{i:05d} step=hold.\n"
        )
        text = "".join(header) + "".join(filler.format(i=i) for i in range(12500))
        state.write_text(text)
        return len(text.encode("utf-8"))

    def test_scan_once_on_950kb_open_ledger_and_600_worktrees(self):
        """Scan ~950 KB OPEN.md once per character class across 600 worktrees."""
        entries = self._build_many_worktrees(600)
        size = self._write_large_open_ledger(entries)
        self.assertGreaterEqual(size, 940000)
        self.assertLessEqual(size, checkpoint.OPEN_ITEMS_LIMIT)
        branch_re = _CountedPattern(checkpoint.BRANCH_NAME_TOKEN_RE)
        dir_re = _CountedPattern(checkpoint.DIRECTORY_NAME_TOKEN_RE)
        judged = []

        def fake_judge(_root, _cfg, candidates, _deadline):
            """Capture unnamed worktree candidates without spawning per-worktree Git."""
            judged.extend(candidates)
            return [], []

        with (
            mock.patch.object(checkpoint, "BRANCH_NAME_TOKEN_RE", branch_re),
            mock.patch.object(checkpoint, "DIRECTORY_NAME_TOKEN_RE", dir_re),
            mock.patch.object(checkpoint, "_listed_worktrees", return_value=entries),
            mock.patch.object(
                checkpoint, "_judge_worktree_candidates", side_effect=fake_judge
            ),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result)
        self.assertEqual(branch_re.calls, 1)
        self.assertEqual(dir_re.calls, 1)
        self.assertEqual(len(judged), 597)

    def test_stop_slow_pr_listing_leaves_step_name_on_stderr(self):
        """Interrupting pull request listing leaves its step marker last on stderr."""
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        linked = self.root.parent / (self.root.name + "-linked")
        self.external_paths.append(linked)
        git(self.root, "worktree", "add", "-q", "-b", "checkpoint/orphan", str(linked))
        (linked / "new.txt").write_text("commit\n")
        git(linked, "add", "new.txt")
        git(linked, "commit", "-q", "-m", "published")
        git(linked, "push", "-q", "-u", "origin", "checkpoint/orphan")
        git(linked, "fetch", "-q", "origin")
        stderr = io.StringIO()
        with (
            mock.patch.object(
                checkpoint,
                "_list_pull_requests",
                side_effect=RuntimeError("simulated budget kill"),
            ),
            contextlib.redirect_stderr(stderr),
            self.assertRaisesRegex(RuntimeError, "simulated budget kill"),
        ):
            checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(
            stderr.getvalue().splitlines(),
            [
                "checkpoint step: current checkout",
                "checkpoint step: open ledger",
                "checkpoint step: worktree listing",
                "checkpoint step: unfinished worktree scan",
                "checkpoint step: pull request listing",
            ],
        )

    def test_step_names_stay_silent_on_tool_and_minimal_on_clean_stop(self):
        """Emit no step lines on tool events and minimal phase markers on clean stop."""
        tool_out, tool_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(tool_out), contextlib.redirect_stderr(tool_err):
            rc = checkpoint.main(["--root", str(self.root), "--event", "tool", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(tool_err.getvalue(), "")
        clean_err = io.StringIO()
        with contextlib.redirect_stderr(clean_err):
            checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(
            clean_err.getvalue().splitlines(),
            [
                "checkpoint step: current checkout",
                "checkpoint step: open ledger",
                "checkpoint step: worktree listing",
            ],
        )
        disabled = dict(CONFIG, enabled=False)
        (self.root / ".config" / "agent" / "checkpoint.json").write_text(
            json.dumps(disabled)
        )
        disabled_err = io.StringIO()
        with contextlib.redirect_stderr(disabled_err):
            checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(
            disabled_err.getvalue().splitlines(),
            [
                "checkpoint step: open ledger",
                "checkpoint step: worktree listing",
            ],
        )

    def test_step_names_cover_all_stop_phases_at_most_once(self):
        """Emit each stop evaluation phase once in order with no timing numbers."""
        published_cfg = dict(CONFIG, publish=True)
        (self.root / ".config" / "agent" / "checkpoint.json").write_text(
            json.dumps(published_cfg)
        )
        git(self.root, "remote", "add", "origin", "https://github.com/acme/demo.git")
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        ls_remote = (
            f"{head}\trefs/heads/main\n{head}\trefs/heads/checkpoint/test\n".encode()
        )
        entries = self._build_many_worktrees(1)
        pr_candidates = [
            ({"path": "/w/a", "branch": "checkpoint/a"}, [], "pushed"),
            ({"path": "/w/b", "branch": "checkpoint/b"}, [], "pushed"),
            ({"path": "/w/c", "branch": "checkpoint/c"}, ["1 commit"], "landed"),
        ]
        records = [(item[0], item[1]) for item in pr_candidates]
        states = {"checkpoint/c": {("MERGED", "0" * 40, "main")}}
        real_run_bounded = checkpoint.run_bounded

        def fake_run_bounded(args, *pos, **kwargs):
            """Stub git ls-remote while running local git commands normally."""
            if args[:2] == ["git", "ls-remote"]:
                return ls_remote
            return real_run_bounded(args, *pos, **kwargs)

        full_err = io.StringIO()
        with (
            mock.patch.object(checkpoint, "run_bounded", side_effect=fake_run_bounded),
            mock.patch.object(checkpoint, "_listed_worktrees", return_value=entries),
            mock.patch.object(
                checkpoint,
                "_judge_worktree_candidates",
                return_value=(records, pr_candidates),
            ),
            mock.patch.object(
                checkpoint, "_list_pull_requests", return_value=(dict(states), "")
            ),
            mock.patch.object(
                checkpoint, "_probe_one_pull_request", return_value={"OPEN"}
            ),
            mock.patch.object(checkpoint, "_landed_by_pull_request", return_value=True),
            contextlib.redirect_stderr(full_err),
        ):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result, result)
        self.assertEqual(
            full_err.getvalue().splitlines(),
            [
                "checkpoint step: current checkout",
                "checkpoint step: publication check",
                "checkpoint step: open ledger",
                "checkpoint step: worktree listing",
                "checkpoint step: unfinished worktree scan",
                "checkpoint step: pull request listing",
                "checkpoint step: probes",
                "checkpoint step: landed check",
            ],
        )

    def _assert_stall_leaves(self, patcher, expected, message="stalled"):
        """Run a stop evaluation under patcher; stderr must hold exactly the expected markers.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        stderr = io.StringIO()
        with (
            patcher,
            contextlib.redirect_stderr(stderr),
            self.assertRaisesRegex(RuntimeError, message),
        ):
            checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(stderr.getvalue().splitlines(), expected)

    def _published_stall_cases(self):
        """Publish the fixture and return checkout and ls-remote stall patchers with their markers.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        published_cfg = dict(CONFIG, publish=True)
        (self.root / ".config" / "agent" / "checkpoint.json").write_text(
            json.dumps(published_cfg)
        )
        git(self.root, "remote", "add", "origin", "https://github.com/acme/demo.git")
        real_run_bounded = checkpoint.run_bounded

        def stall_ls_remote(args, *pos, **kwargs):
            """Simulate a stalled git ls-remote call."""
            if args[:2] == ["git", "ls-remote"]:
                raise RuntimeError("stalled ls-remote")
            return real_run_bounded(args, *pos, **kwargs)

        return [
            (
                mock.patch.object(
                    checkpoint,
                    "_observe_worktree",
                    side_effect=RuntimeError("stalled checkout"),
                ),
                ["checkpoint step: current checkout"],
            ),
            (
                mock.patch.object(checkpoint, "run_bounded", side_effect=stall_ls_remote),
                [
                    "checkpoint step: current checkout",
                    "checkpoint step: publication check",
                ],
            ),
        ]

    def test_negative_stalled_stop_phases_leave_exact_active_marker_on_stderr(self):
        """Stalling checkout, ls-remote, OPEN.md, or listing names that exact step.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        for patcher, expected in self._published_stall_cases():
            self._assert_stall_leaves(patcher, expected)
        (self.root / ".config" / "agent" / "checkpoint.json").write_text(
            json.dumps(CONFIG)
        )
        for target, expected in (
            (
                "_open_worktree_text",
                [
                    "checkpoint step: current checkout",
                    "checkpoint step: open ledger",
                ],
            ),
            (
                "listed_worktrees",
                [
                    "checkpoint step: current checkout",
                    "checkpoint step: open ledger",
                    "checkpoint step: worktree listing",
                ],
            ),
        ):
            patcher = mock.patch.object(
                checkpoint, target, side_effect=RuntimeError("stalled " + target)
            )
            self._assert_stall_leaves(patcher, expected, "stalled " + target)


class WorktreeListingTimeoutTests(unittest.TestCase):
    """Verify stop worktree listing uses a 10 s cap bounded by remaining stop budget."""

    def setUp(self):
        """Create sibling primary and dirty linked checkouts in one temp workspace.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        workspace = tempfile.TemporaryDirectory(prefix="praetor-wt-timeout-")
        self.addCleanup(workspace.cleanup)
        base = Path(workspace.name)
        self.root = base / "repo"
        self.linked = base / "linked"
        self.root.mkdir()
        git(self.root, "init", "-q", "-b", "main")
        git(self.root, "config", "user.name", "Checkpoint Test")
        git(self.root, "config", "user.email", "checkpoint@example.test")
        policy = self.root / ".config" / "agent" / "checkpoint.json"
        policy.parent.mkdir(parents=True)
        policy.write_text(json.dumps(CONFIG), encoding="utf-8")
        (self.root / "README.md").write_text("initial\n", encoding="utf-8")
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "init")
        git(self.root, "switch", "-q", "-c", "checkpoint/test")
        git(
            self.root,
            "worktree",
            "add",
            "-q",
            "-b",
            "checkpoint/slow",
            str(self.linked),
        )
        (self.linked / "public.txt").write_text("unfinished\n", encoding="utf-8")

    @contextlib.contextmanager
    def _slow_worktree_git(self, delay_seconds):
        """Prepend a stub git delaying worktree list by delay_seconds.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        real_git = shutil.which("git")
        self.assertIsNotNone(real_git, "git executable required on PATH")
        with tempfile.TemporaryDirectory(prefix="praetor-slow-git-") as stub_dir:
            driver = Path(stub_dir) / "driver.py"
            driver.write_text(
                "import os, sys, time\n"
                "if sys.argv[1:3] == ['worktree', 'list']:\n"
                f"    time.sleep({delay_seconds!r})\n"
                f"os.execv({real_git!r}, [{real_git!r}, *sys.argv[1:]])\n",
                encoding="utf-8",
            )
            stub = Path(stub_dir) / "git"
            python_q = common._shell_quote_path(sys.executable)
            driver_q = common._shell_quote_path(driver)
            stub.write_text(
                f'#!/bin/sh\nexec {python_q} {driver_q} "$@"\n',
                encoding="utf-8",
            )
            stub.chmod(0o755)
            path_value = f"{stub_dir}{os.pathsep}{os.environ.get('PATH', '')}"
            with (
                mock.patch.dict(os.environ, {"PATH": path_value}),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                yield

    @unittest.skipIf(
        os.name == "nt",
        "POSIX executable stub; Windows resolves git only as an executable image",
    )
    def test_positive_slow_worktree_listing_over_one_second_is_listed(self):
        """A git worktree list answering after 1.5 s succeeds and lists checkouts.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        with self._slow_worktree_git(1.5):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result, result)
        self.assertTrue(result["due"])
        self.assertEqual(
            result["unfinished_worktrees"][0]["path"], str(self.linked.resolve())
        )

    def test_negative_worktree_listing_past_bound_fails_closed_with_named_limit(self):
        """Exceeding the 10 s listing bound fails closed naming 10 s literally.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        observed_timeouts = []
        real_run_bounded = common.run_bounded

        def timeout_worktree_list(args, *pos, **kwargs):
            """Fail git worktree list with _command_timeout using the received cap."""
            if args[:3] == ["git", "worktree", "list"]:
                observed_timeouts.append(kwargs["timeout"])
                raise common._command_timeout(args, kwargs["timeout"])
            return real_run_bounded(args, *pos, **kwargs)

        with (
            mock.patch.object(common.time, "monotonic", return_value=100.0),
            mock.patch.object(common, "run_bounded", side_effect=timeout_worktree_list),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(observed_timeouts, [10.0])
        self.assertEqual(result["publication_status"], "error")
        self.assertFalse(result["due"])
        self.assertEqual(
            result["error"],
            "checkpoint command timed out after 10 s: git worktree list --porcelain",
        )

    def test_boundary_worktree_listing_bound_never_exceeds_remaining_budget(self):
        """Pass exactly 10.0 with > 10 s left and cap at <= 2 s when 2 s remain.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        timeouts = []
        real_run_bounded = common.run_bounded

        def record_timeout(args, *pos, **kwargs):
            """Record timeout passed to git worktree list and call run_bounded."""
            if args[:3] == ["git", "worktree", "list"]:
                timeouts.append(kwargs["timeout"])
            return real_run_bounded(args, *pos, **kwargs)

        with (
            mock.patch.object(common.time, "monotonic", return_value=100.0),
            mock.patch.object(common, "run_bounded", side_effect=record_timeout),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            ample_implicit = checkpoint.inspect_checkpoint(self.root, "stop")
            ample_explicit = checkpoint.inspect_checkpoint(
                self.root, "stop", budget=common.HookBudget(25.0)
            )
        self.assertNotIn("error", ample_implicit)
        self.assertNotIn("error", ample_explicit)
        self.assertEqual(timeouts, [10.0, 10.0])
        timeouts.clear()
        with (
            mock.patch.object(common, "run_bounded", side_effect=record_timeout),
            mock.patch.object(checkpoint, "STOP_EVALUATION_BUDGET", 2.0),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            implicit = checkpoint.inspect_checkpoint(self.root, "stop")
            explicit = checkpoint.inspect_checkpoint(
                self.root, "stop", budget=common.HookBudget(2.0)
            )
        self.assertNotIn("error", implicit)
        self.assertNotIn("error", explicit)
        self.assertEqual(len(timeouts), 2)
        for observed in timeouts[:4]:
            self.assertGreater(observed, 0.0)
            self.assertLessEqual(observed, 2.0)
        spent = checkpoint.inspect_checkpoint(
            self.root, "stop", budget=common.HookBudget(0.0)
        )
        self.assertEqual(spent["publication_status"], "error")
        self.assertIn("native hook budget spent", spent["error"])

    def test_positive_go_deadline_env_caps_stop_budget_with_margin(self):
        """Derive stop HookBudget as min(PRAETOR_CHECKPOINT_BUDGET, 30) - 0.5 s.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        timeouts = []
        real_run_bounded = common.run_bounded

        def record_timeout(args, *pos, **kwargs):
            """Record timeout passed to git worktree list and call run_bounded."""
            if args[:3] == ["git", "worktree", "list"]:
                timeouts.append(kwargs["timeout"])
            return real_run_bounded(args, *pos, **kwargs)

        with (
            mock.patch.dict(os.environ, {checkpoint.BUDGET_ENV: "6.000"}),
            mock.patch.object(common.time, "monotonic", return_value=100.0),
            mock.patch.object(common, "run_bounded", side_effect=record_timeout),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result, result)
        self.assertEqual(timeouts, [5.5])

    def test_negative_invalid_or_spent_go_deadline_env_fails_closed(self):
        """Reject malformed PRAETOR_CHECKPOINT_BUDGET values and spent margins.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        for bad in ("not-a-number", "nan", "inf", "-1"):
            with (
                mock.patch.dict(os.environ, {checkpoint.BUDGET_ENV: bad}),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                result = checkpoint.inspect_checkpoint(self.root, "stop")
            self.assertEqual(result["publication_status"], "error")
            self.assertEqual(result["error"], "invalid PRAETOR_CHECKPOINT_BUDGET")
        for exhausted in ("0.000", "0.250", "0.500"):
            with (
                mock.patch.dict(os.environ, {checkpoint.BUDGET_ENV: exhausted}),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                result = checkpoint.inspect_checkpoint(self.root, "stop")
            self.assertEqual(result["publication_status"], "error")
            self.assertIn("native hook budget spent", result["error"])

    def test_boundary_absent_or_large_go_deadline_env_caps_at_thirty_seconds(self):
        """Keep 30 s when unset and cap larger Go deadlines at 30 s minus margin.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        with mock.patch.object(common.time, "monotonic", return_value=100.0):
            for raw, expected in (("", 130.0), ("30.000", 129.5), ("45.000", 129.5)):
                with mock.patch.dict(os.environ, {checkpoint.BUDGET_ENV: raw}):
                    self.assertEqual(checkpoint._stop_budget().expires, expected)

    def _set_linked_admin_mtimes(self, mtime):
        """Set all linked-worktree Git admin mtimes to mtime, directory last.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        common_dir = checkpoint._git_common_dir(self.root)
        admin = checkpoint._gitdir(self.linked, common_dir)
        self.assertIsNotNone(admin)
        for rel in ("HEAD", "index", "logs/HEAD"):
            target = admin / rel
            if target.exists():
                os.utime(target, (mtime, mtime))
        os.utime(admin, (mtime, mtime))
        return common_dir, admin

    def test_positive_worktree_index_written_during_listing_is_selected(self):
        """Select a linked worktree whose index mtime advances during listing.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        _common_dir, admin = self._set_linked_admin_mtimes(990.0)
        listed_done = []
        real_listed = checkpoint._listed_worktrees

        def listing_updates_index(root, budget=None):
            """Simulate an index write landing mid-listing after start clock."""
            entries = real_listed(root, budget)
            os.utime(admin / "index", (1005.0, 1005.0))
            listed_done.append(True)
            return entries

        def controlled_wall_clock():
            """Return 1000.0 before listing finishes and 1006.0 once mtimes exist."""
            return 1006.0 if listed_done else 1000.0

        with (
            mock.patch.object(
                checkpoint, "_listed_worktrees", side_effect=listing_updates_index
            ),
            mock.patch.object(
                checkpoint.time, "time", side_effect=controlled_wall_clock
            ),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result, result)
        self.assertTrue(result["due"])
        self.assertEqual(
            result["unfinished_worktrees"][0]["path"], str(self.linked.resolve())
        )

    def test_negative_worktree_future_or_expired_mtime_after_sample_is_rejected(self):
        """Reject admin mtimes still in the future after sampling or past 24 h.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        common_dir, _admin = self._set_linked_admin_mtimes(1060.0)
        with (
            mock.patch.object(checkpoint.time, "time", return_value=1000.0),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertFalse(checkpoint._worktree_recent(self.linked, common_dir))
            future_res = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(future_res["unfinished_worktrees"], [])
        self._set_linked_admin_mtimes(
            1000.0 - checkpoint.WORKTREE_ACTIVITY_WINDOW - 1.0
        )
        with mock.patch.object(checkpoint.time, "time", return_value=1000.0):
            self.assertFalse(checkpoint._worktree_recent(self.linked, common_dir))

    def test_boundary_worktree_recent_exact_zero_and_window_edges(self):
        """Accept exact zero age and 24 h window edge; reject missing gitdir.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        # A base above the window keeps the edge mtime positive; a non-positive mtime reads as no evidence.
        base = 10.0 * checkpoint.WORKTREE_ACTIVITY_WINDOW
        common_dir, _admin = self._set_linked_admin_mtimes(base)
        with mock.patch.object(checkpoint.time, "time", return_value=base):
            self.assertTrue(checkpoint._worktree_recent(self.linked, common_dir))
        self._set_linked_admin_mtimes(base - checkpoint.WORKTREE_ACTIVITY_WINDOW)
        with mock.patch.object(checkpoint.time, "time", return_value=base):
            self.assertTrue(checkpoint._worktree_recent(self.linked, common_dir))
        self.assertFalse(
            checkpoint._worktree_recent(self.root / "missing-worktree", common_dir)
        )

    @unittest.skipIf(
        os.name == "nt",
        "POSIX executable stub; Windows resolves git only as an executable image",
    )
    def test_boundary_slow_git_with_two_seconds_left_times_out_at_remaining_budget(self):
        """A 5 s stub fails closed at <= 2 s when 2 s remain in the stop budget.

        Order: engine-stop-checkpoint-timeout-20261206.
        """
        with self._slow_worktree_git(5.0):
            started = time.monotonic()
            result = checkpoint.inspect_checkpoint(
                self.root, "stop", budget=common.HookBudget(2.0)
            )
            elapsed = time.monotonic() - started
        self.assertEqual(result["publication_status"], "error")
        self.assertLess(elapsed, 4.5)
        match = re.fullmatch(
            r"checkpoint command timed out after ([0-9.]+) s: git worktree list --porcelain",
            result.get("error", ""),
        )
        self.assertIsNotNone(match, result)
        self.assertLessEqual(float(match.group(1)), 2.0)


if __name__ == "__main__":
    unittest.main()

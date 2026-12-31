#!/usr/bin/env python3
"""Focused real-Git tests for the read-only checkpoint planner."""

import ast
import contextlib
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import checkpoint
import checkpoint_base
import checkpoint_landed
import checkpoint_policy
import checkpoint_tree
import common
import common_process
import common_session
from bundle_patch import FAMILIES, patched, readers


CONFIG = {
    "version": 1, "enabled": True, "commit_after_minutes": 1440,
    "commit_after_files": 1, "on_stop": True, "publish": False, "remote": "origin",
    "base": "main", "repository": "acme/demo",
    "branch_prefixes": ["checkpoint/"], "require_pr": True,
}


def git_fixture_env():
    """Keep fixture Git independent of inherited Git settings and external config."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    return env


def git(root, *args, check=True):
    """Run Git with inherited GIT_* cleared and system and global config disabled."""
    env = git_fixture_env()
    result = subprocess.run(["git", *args], cwd=root, env=env,
                            capture_output=True, timeout=20, check=False)
    if check and result.returncode:
        raise AssertionError(result.stderr.decode(errors="backslashreplace"))
    return result


ROOT = Path(__file__).resolve().parents[3]
DEADLINE_ENV = "PRAETOR_CHECKPOINT_DEADLINE_MS"
# A test that delays one Git command past the grant still has to get to it: this grant leaves
# room for the undelayed steps before it on a slow host, and the delay outlives the grant.
ROOMY_GRANT = 12
PAST_GRANT = 20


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
    "PRAETOR_DETACHED_JOB",
}



def setUpModule():
    """Run every test without the detached-job environment of the process running them: a cheap-lane
    job sets PRAETOR_DETACHED_JOB and disables push transport, and the checkpoint then defers, which
    every test that expects a due checkpoint must not see. The detached-job tests set their own."""
    for key in DETACHED_ENV_KEYS:
        os.environ.pop(key, None)


# Base names against git 2.56.1 check-ref-format (order
# engine-checkpoint-ref-name-git-20261210; lusoris/fae evidence review-lesson-7a2fd522): the old
# pattern disagreed with git on the last seven.
REF_NAMES = ("main", "release/v1", "main.", "a.lock", "a.lock/b", "rel/.x", "main/", "a/./b", "1.0+build")
OLD_RULE_DISAGREES = ("main.", "a.lock", "a.lock/b", "rel/.x", "main/", "a/./b", "1.0+build")


def git_accepts(name):
    """Ask Git inside its own repository. An infrastructure failure is no refusal."""
    if name == "HEAD" or name.startswith("-"):
        return False
    with tempfile.TemporaryDirectory() as root:
        git(root, "init", "-q")
        done = git(root, "check-ref-format", f"refs/heads/{name}", check=False)
    if done.returncode not in (0, 1) or done.stdout or done.stderr:
        raise AssertionError(f"unexpected git check-ref-format answer: {done!r}")
    return done.returncode == 0


def old_rule(name):
    """The pattern and substring checks checkpoint.py used before git judged the names."""
    import re
    return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}", name)) and ".." not in name and "//" not in name


class RefNameTests(unittest.TestCase):
    """Positive, negative and boundary: remote and base names are git's to judge."""

    def test_trace_does_not_change_git_refusals(self):
        """Inherited GIT_TRACE variables neither change an answer nor reach the ref readers."""
        env = git_fixture_env()
        env.update(GIT_TRACE="1", GIT_TRACE2_EVENT="1", GIT_TRACE_PERFORMANCE="1")
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertFalse(checkpoint_base._valid_ref_name("a.lock", remote=True))
            self.assertFalse(checkpoint_base._valid_ref_name("controller..main"))
            self.assertTrue(checkpoint_base._valid_ref_name("controller"))
            self.assertEqual(os.environ["GIT_TRACE"], "1")
            for command in ("ls-remote", "rev-parse", "symbolic-ref", "show-ref"):
                child = checkpoint_base._command_env(None, ["git", command])
                self.assertFalse(any(key.startswith("GIT_TRACE") for key in child))
            self.assertEqual(checkpoint_base._command_env(None, ["git", "diff"])["GIT_TRACE"], "1")

    def test_oracle_raises_on_unexpected_git_failure(self):
        """The oracle reports a failing Git instead of counting it as a refusal."""
        failed = subprocess.CompletedProcess([], 128, b"", b"fatal: bad config\n")
        with (
            mock.patch.object(sys.modules[__name__], "git", return_value=failed),
            self.assertRaisesRegex(AssertionError, "check-ref-format"),
        ):
            git_accepts("main")

    def test_names_agree_with_git(self):
        """Every planted name gets the answer Git gives."""
        for name in (*REF_NAMES, "HEAD", "-controller", "@{-1}", "\u00a0release"):
            with self.subTest(name=name):
                self.assertEqual(checkpoint_base._valid_ref_name(name), git_accepts(name))

    def test_old_rule_disagreed_on_the_planted_names(self):
        """The replaced pattern fails exactly the names listed for it."""
        self.assertEqual(tuple(n for n in REF_NAMES if old_rule(n) != git_accepts(n)), OLD_RULE_DISAGREES)

    def test_config_refuses_and_accepts_by_git(self):
        """Report Git's branch refusal as an invalid base and accept a valid base."""
        refused = dict(CONFIG, base="main.")
        with self.assertRaisesRegex(
            checkpoint.CheckpointError, "checkpoint base is not a valid Git name"
        ):
            checkpoint_policy._validate_thresholds_and_refs(refused)
        checkpoint_policy._validate_thresholds_and_refs(dict(CONFIG, base="1.0+build"))

    def test_policy_checks_remote_names_in_remote_tracking_refs(self):
        """HEAD and main. are valid remote names but invalid base names."""
        # Git 2.56.1 accepted the first group with remote add -- <name> .
        # It refused the second group. Checkpoint also refuses a leading dash.
        for name in ("HEAD", "main.", "release/v1", "1.0+build"):
            with self.subTest(remote=name):
                checkpoint_policy._validate_thresholds_and_refs(dict(CONFIG, remote=name))
        for name in ("a.lock", "rel/.x", "main/", "a..b", "a//b", "-controller"):
            with self.subTest(remote=name), self.assertRaises(checkpoint.CheckpointError):
                checkpoint_policy._validate_thresholds_and_refs(dict(CONFIG, remote=name))
        for name in ("HEAD", "main."):
            with self.subTest(base=name), self.assertRaises(checkpoint.CheckpointError):
                checkpoint_policy._validate_thresholds_and_refs(dict(CONFIG, base=name))

    def test_literal_refs_use_plain_check_with_no_output(self):
        """Bases are checked below refs/heads, remotes as a remote-tracking namespace."""
        for remote, ref in ((False, "refs/heads/topic"), (True, "refs/remotes/topic/x")):
            with self.subTest(remote=remote), patched("checkpoint", "_git") as run:
                run.return_value = subprocess.CompletedProcess([], 0, b"", b"")
                self.assertTrue(checkpoint_base._valid_ref_name("topic", remote=remote))
                self.assertEqual(run.call_args.args[1:], ("check-ref-format", ref))

    def test_unexpected_ref_status_or_output_is_a_process_failure(self):
        """Only a silent 0 or 1 is an answer; anything else is reported with its status."""
        for code, out, err in (
            (0, b"refs/heads/topic\n", b""),
            (0, b"", b"warning\n"),
            (1, b"unexpected", b""),
            (1, b"", b"failure\n"),
            (2, b"", b""),
            (128, b"", b"fatal: 'topic' is not a valid branch name\n"),
        ):
            result = subprocess.CompletedProcess([], code, out, err)
            with (
                self.subTest(result=result),
                patched("checkpoint", "_git", return_value=result),
                self.assertRaisesRegex(checkpoint.CheckpointError, f"check-ref-format exited {code}"),
            ):
                checkpoint_base._valid_ref_name("topic")

    def test_surrogates_refused_even_when_filesystem_accepts_them(self):
        """Windows encodes lone surrogates, so the refusal cannot rely on os.fsencode."""
        def surrogatepass(name):
            """Encode as Windows Python does."""
            return name.encode("utf-8", "surrogatepass")

        with (
            mock.patch.object(os, "fsencode", side_effect=surrogatepass),
            patched("checkpoint", "_git") as run,
        ):
            run.return_value = subprocess.CompletedProcess([], 0, b"", b"")
            for char in ("\ud800", "\udbff", "\udc00", "\udc7f", "\udd00", "\udfff"):
                with self.subTest(char=ascii(char)):
                    self.assertFalse(checkpoint_base._valid_ref_name("a" + char))
            run.assert_not_called()

    def test_byte_escapes_are_refused_where_names_are_no_bytes(self):
        """Windows would replace the escape and ask Git about another ref."""
        with (
            patched("checkpoint", "POSIX", False),
            patched("checkpoint", "_git") as run,
        ):
            run.return_value = subprocess.CompletedProcess([], 0, b"", b"")
            for name in ("release-\udc80", "release-\udcff"):
                with self.subTest(name=ascii(name)):
                    self.assertFalse(checkpoint_base._valid_ref_name(name))
            run.assert_not_called()
            self.assertTrue(checkpoint_base._valid_ref_name("release-\u00e9"))

    def test_filesystem_encoding_failure_never_reaches_git(self):
        """A name the platform cannot encode is refused before Git starts."""
        error = UnicodeEncodeError("ascii", "é", 0, 1, "outside ASCII")
        with (
            mock.patch.object(os, "fsencode", side_effect=error),
            patched("checkpoint", "_git") as run,
        ):
            self.assertFalse(checkpoint_base._valid_ref_name("é", remote=True))
            run.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "requires POSIX byte arguments")
    def test_branch_validation_preserves_surrogate_escaped_byte(self):
        """Pass both ends of the surrogate-escape range through to Git."""
        for name in ("release-\udc80", "release-\udcff"):
            with self.subTest(name=ascii(name)), mock.patch.dict(os.environ, git_fixture_env(), clear=True):
                self.assertTrue(git_accepts(name))
                self.assertTrue(checkpoint_base._valid_ref_name(name))

    def test_bounds(self):
        """Empty, long, non-text, option-like, HEAD and NUL names never reach Git."""
        with patched("checkpoint", "_git") as run:
            run.return_value = subprocess.CompletedProcess([], 0, b"", b"")
            for name in ("", "x" * 201, None, 7, "-controller", "HEAD", "a\0b"):
                with self.subTest(name=name):
                    self.assertFalse(checkpoint_base._valid_ref_name(name))
            run.assert_not_called()
        self.assertTrue(checkpoint_base._valid_ref_name("x" * 200))


class CheckpointAdapterTests(unittest.TestCase):
    STOP_PAYLOADS = (
        {"hook_event_name": "Stop"},
        {"hook_event_name": "AfterAgent", "stop_hook_active": True},
    )

    def stop_answer(self, payload, report):
        """The adapter's answer to one client's stop payload and this checkpoint report."""
        with mock.patch.object(ADAPTER, "verify_state"), mock.patch.object(
            ADAPTER, "checkpoint", return_value=report
        ):
            return ADAPTER.respond(payload)

    def test_deferred_report_is_feedback_without_a_block(self):
        """A deferred checkpoint is told to the client and blocks nothing."""
        report = {
            "enabled": True,
            "due": False,
            "actions": [],
            "deferred": True,
            "deferral": "detached job lane-1: no push transport, no forge token; "
            "the launching session commits",
        }
        for payload in self.STOP_PAYLOADS:
            with self.subTest(payload=payload):
                result = self.stop_answer(payload, report)
                self.assertEqual(
                    result,
                    {"systemMessage": "Praetor checkpoint deferred: " + report["deferral"]},
                )
                self.assertNotIn("decision", result)
                self.assertNotIn("continue", result)

    def test_due_report_still_blocks(self):
        """A due checkpoint blocks the stop in the form each client reads."""
        report = {"enabled": True, "due": True, "actions": ["commit"]}
        for payload in self.STOP_PAYLOADS:
            with self.subTest(payload=payload):
                result = self.stop_answer(payload, report)
                if payload.get("stop_hook_active"):
                    self.assertIs(result["continue"], False)
                else:
                    self.assertEqual(result["decision"], "block")

    def test_adapter_report_bounds_and_deferral(self):
        """Check action limits and deferral consistency at the result marker."""
        report = dict(schema_version=1, enabled=True, due=True, actions=["x" * 1024] * 16)

        def encoded(**changes):
            """Encode one report using the checkpoint job's wire format."""
            return (ADAPTER.MARKER + json.dumps(report | changes)).encode()

        self.assertEqual(ADAPTER._checkpoint_report(encoded()), report)
        deferred = dict(deferred=True, due=False, actions=[], deferral="detached")
        self.assertEqual(ADAPTER._checkpoint_report(encoded(**deferred)), report | deferred)
        for change in (dict(actions=["x"] * 17), dict(actions=["x" * 1025]),
                       dict(actions=[1]), dict(actions=[]), dict(deferred=True),
                       dict(deferred, deferral=""), dict(deferred, actions=["push"])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ADAPTER._checkpoint_report(encoded(**change))


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        # The grants in these tests are counted with this reserve, on every platform.
        # enterContext needs Python 3.11; the scripts support 3.10.
        grace = patched("common", "CHECKPOINT_GRACE", 0.05)
        grace.__enter__()
        self.addCleanup(grace.__exit__, None, None, None)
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

    def test_policy_reports_bounded_ref_check_process_failures(self):
        """A missing git or a timed-out name check names the process failure, not a bad name."""
        for error, expected in (
            (FileNotFoundError("private launch detail"),
             "git checkpoint process failed (FileNotFoundError)"),
            (subprocess.TimeoutExpired("git", 5, stderr=b"private command output"),
             "checkpoint command timed out after 5 s: git check-ref-format"),
        ):
            with self.subTest(error=type(error).__name__), patched(
                "common", "_spawn_bounded", side_effect=error
            ):
                result = checkpoint.inspect_checkpoint(self.root, "tool")
                self.assertEqual(result["publication_status"], "error")
                self.assertIn(expected, result["error"])
                self.assertNotIn("private", result["error"])

    def test_old_common_reports_incompatible_checkpoint_bundle(self):
        """A partial adoption reports how to repair the mismatched pair before spawning Git."""
        def earlier(args, cwd=None, *, timeout=10, max_output=1024, env=None, allowed=(0,)):
            self.fail("the old runner cannot capture ref diagnostics")

        with patched("checkpoint", "run_bounded", earlier):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
            self.assertEqual(result["publication_status"], "error")
            self.assertIn("common.py", result["error"])
            self.assertIn("capture_result", result["error"])
            self.assertIn("adopt", result["error"])
            with self.assertRaisesRegex(checkpoint.CheckpointError, "common.py"):
                checkpoint._git(self.root, "rev-parse", "HEAD")
        self.assertTrue(checkpoint_base._valid_ref_name("controller"))

    def test_name_check_ignores_malformed_script_checkout_config(self):
        """A broken configuration beside the script does not disturb the name check."""
        with tempfile.TemporaryDirectory() as checkout:
            git(checkout, "init", "-q")
            (Path(checkout) / ".git/config").write_text("[broken\n", encoding="utf-8")
            with (
                patched("checkpoint", "__file__", str(Path(checkout) / "checkpoint.py")),
                mock.patch.dict(os.environ, git_fixture_env(), clear=True),
            ):
                self.assertTrue(checkpoint_base._valid_ref_name("controller"))
                self.assertFalse(checkpoint_base._valid_ref_name("missing@{upstream}"))

    def test_name_check_failure_blocks_stop_with_first_error_line(self):
        """A failing name check keeps the stop due and shows only Git's first line."""
        failed = subprocess.CompletedProcess([], 128, b"", b"fatal: failure\nsecond line\n")
        output = io.StringIO()
        with (
            patched("checkpoint", "_git", return_value=failed),
            contextlib.redirect_stdout(output),
        ):
            status = checkpoint.main(["--event", "stop", "--root", str(self.root), "--json"])
        report = json.loads(output.getvalue())
        self.assertEqual(status, 1)
        self.assertEqual(report["publication_status"], "error")
        self.assertTrue(report["error"].endswith("git check-ref-format exited 128: fatal: failure"))

    def test_disabled_policy_survives_a_name_check_without_answer(self):
        """A disabled policy publishes nothing, so only a name Git refuses stops it."""
        failed = subprocess.CompletedProcess([], 128, b"", b"fatal: failure\n")
        refused = subprocess.CompletedProcess([], 1, b"", b"")
        for enabled, answer, stops in (
            (False, failed, False),
            (True, failed, True),
            (False, refused, True),
            (True, refused, True),
        ):
            with (
                self.subTest(enabled=enabled, status=answer.returncode),
                patched("checkpoint", "_git", return_value=answer),
            ):
                expected = self.assertRaises(checkpoint.CheckpointError) if stops else contextlib.nullcontext()
                with expected:
                    checkpoint_policy._validate_thresholds_and_refs(dict(CONFIG, enabled=enabled))

    def test_disabled_policy_without_name_answer_still_checks_linked_worktrees(self):
        """Stop names unfinished work of a linked worktree although no name check answers."""
        path = self.add_linked_worktree()
        (path / "work.txt").write_text("open\n", encoding="utf-8")
        git(path, "add", "work.txt")
        git(path, "commit", "-q", "-m", "unpublished work")
        self.write_config(dict(CONFIG, enabled=False))
        original = checkpoint._git

        def fake(root, *args, **kwargs):
            if args[0] == "check-ref-format":
                return subprocess.CompletedProcess([], 128, b"", b"fatal: failure\n")
            return original(root, *args, **kwargs)

        with patched("checkpoint", "_git", side_effect=fake):
            result, _ = self.observe_worktrees()
        self.assertEqual(result["publication_status"], "disabled")
        self.assertEqual(result["unfinished_worktrees"][0]["path"], str(path.resolve()))

    def add_remote(self):
        """Publish main to a bare repository beside the checkout and name it origin."""
        bare = self.root.parent / (self.root.name + "-remote.git")
        self.external_paths.append(bare)
        git(self.root, "init", "--bare", "-q", str(bare))
        git(self.root, "remote", "add", "origin", str(bare))
        git(self.root, "push", "-q", "-u", "origin", "main")
        return bare

    def commit_orphan(self, text, message):
        """Commit new.txt with this text in a linked worktree on checkpoint/orphan."""
        path = self.add_linked_worktree()
        (path / "new.txt").write_text(text)
        git(path, "add", "new.txt")
        git(path, "commit", "-q", "-m", message)
        return path

    def publish_orphan(self):
        """Commit on checkpoint/orphan, push the branch and read it back."""
        path = self.commit_orphan("commit\n", "published")
        git(path, "push", "-q", "-u", "origin", "checkpoint/orphan")
        git(path, "fetch", "-q", "origin")
        return path

    def commit_ahead(self):
        """Commit the checkout and return the new head with its parent."""
        git(self.root, "add", ".")
        git(self.root, "commit", "-q", "-m", "ahead")
        return tuple(
            git(self.root, "rev-parse", name).stdout.decode().strip() for name in ("HEAD", "HEAD~1")
        )

    def inspect_with(self, answers):
        """Inspect the stop event; commands that start with one of these pairs get its text."""
        original = checkpoint_base._run

        def fake(argv, root, **kwargs):
            """Answer a named command, run every other one."""
            answer = answers.get(tuple(argv[:2]))
            return original(argv, root, **kwargs) if answer is None else answer.encode()

        with patched("checkpoint", "_run", fake):
            return checkpoint.inspect_checkpoint(self.root, "stop")

    def observe_as_session(self, owned):
        """Observe the worktrees as a session whose record names these paths."""
        session_hash = "0123456789abcdef"
        sessions_dir = (self.root / ".git" / "praetor-checkpoint" / "sessions").resolve()
        sessions_dir.mkdir(parents=True, exist_ok=True)
        record = json.dumps([str(path.resolve()) for path in owned])
        (sessions_dir / f"{session_hash}.json").write_text(record)
        with mock.patch.dict(os.environ, {checkpoint_base.SESSION_ENV: session_hash}):
            return self.observe_worktrees()[0]

    def check_exhausted_budget(self, slow_git, seconds):
        """A judgement whose Git calls use up the budget reports an unverified state."""
        with patched("checkpoint", "run_bounded", slow_git):
            _, reasons, kind = checkpoint_landed._judge_worktree(
                self.root, {}, {}, self.root, common.HookBudget(seconds)
            )
        self.assertEqual(
            reasons,
            ["pull request state not verified (worktree check budget exhausted)"],
        )
        self.assertEqual(kind, "")

    def check_protected_branch(self, name):
        """The checkout stands on this branch and the checkpoint calls it protected."""
        result = checkpoint.inspect_checkpoint(self.root, "tool")
        self.assertEqual(result["branch"], name)
        self.assertIn("protected", result["error"])

    def add_linked_worktree(self, branch="checkpoint/orphan"):
        suffix = "-linked-worktree" if branch == "checkpoint/orphan" else f"-linked-worktree-{branch.replace('/', '-')}"
        path = self.root.parent / (self.root.name + suffix)
        self.external_paths.append(path)
        git(self.root, "worktree", "add", "-q", "-b", branch, str(path), "HEAD")
        return path

    def observe_worktrees(self, *, open_prs=None, fail_gh=False):
        original = checkpoint_base._run
        calls = []

        def fake(argv, root, **kwargs):
            calls.append(argv)
            if argv[:3] == ["gh", "pr", "list"]:
                if fail_gh:
                    raise checkpoint.CheckpointError("fake gh unavailable")
                return json.dumps(open_prs or []).encode()
            return original(argv, root, **kwargs)

        with patched("checkpoint", "_run", side_effect=fake):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        return result, calls

    def delayed_git(self, command, seconds):
        """Delay one Git command in a child, retaining real cleanup and timeout behavior."""
        spawn = common_process._spawn_bounded

        def delay(args, cwd, env):
            """Keep the current checkout fast when simulating slow linked diffs."""
            if args[:len(command)] == command and (command[1] != "diff" or cwd != self.root):
                driver = f"import os,sys,time; time.sleep({seconds}); os.execvp('git', sys.argv[1:])"
                return spawn([sys.executable, "-B", "-c", driver, *args], cwd, env)
            return spawn(args, cwd, env)

        return patched("common", "_spawn_bounded", delay)

    def slow_listing(self, seconds, delay=1.5):
        """Exercise a slow worktree listing under the specified grant."""
        with (
            self.delayed_git(["git", "worktree", "list"], delay),
            mock.patch.dict(os.environ, {"PRAETOR_CHECKPOINT_BUDGET": seconds}),
        ):
            return checkpoint.inspect_checkpoint(self.root, "stop")

    def test_slow_workers_keep_findings_and_stability(self):
        """Exhaust the scan under the scan ceiling and under the real grant."""
        paths = [self.add_linked_worktree(f"checkpoint/worker-{i}") for i in range(3)]
        for path in paths:
            (path / "dirty").touch()
        linked, active = {path.resolve() for path in paths}, checkpoint_base.run_bounded
        for grant in (False, True):
            limits, ceiling = [], ROOMY_GRANT if grant else 5

            def record(args, *, timeout, capture_result=False, limits=limits, **kwargs):
                """Note what each diff of a linked worktree may take."""
                if args[1] == "diff" and Path(kwargs["cwd"]).resolve() in linked:
                    limits.append(timeout)
                return active(args, timeout=timeout, capture_result=capture_result, **kwargs)

            with self.subTest(grant=grant), contextlib.ExitStack() as stack:
                if grant:
                    env = {checkpoint_base.BUDGET_ENV: str(ROOMY_GRANT)}
                    stack.enter_context(mock.patch.dict(os.environ, env))
                else:
                    stack.enter_context(patched("checkpoint", "WORKTREE_CHECK_BUDGET", ceiling))
                stack.enter_context(patched("checkpoint", "run_bounded", record))
                # The shared deadline has to end a diff, not the cap of one command.
                stack.enter_context(patched("checkpoint", "TIMEOUT", PAST_GRANT))
                stack.enter_context(self.delayed_git(["git", "diff"], PAST_GRANT))
                trace = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                start = time.monotonic()
                result = checkpoint.inspect_checkpoint(self.root, "stop")
                elapsed = time.monotonic() - start
                print(f"slow workers, grant={grant}: {elapsed:.3f} s", file=sys.__stderr__)
                # Within the grant; under the ceiling alone no delayed diff is waited for.
                self.assertLess(elapsed, ROOMY_GRANT + 0.2 if grant else PAST_GRANT)
                self.assertTrue(limits and max(limits) <= ceiling, limits)
                self.assertNotIn("error", result)
                self.assertTrue(result["due"])
                self.assertIn("checkout stability", trace.getvalue())
                actions = " ".join(result["actions"])
                self.assertIn("3 unread", actions)
                for path in paths:
                    self.assertIn(str(path.resolve()), actions)
                self.assertIn("budget exhausted", actions)

    def test_partial_report_fits_adapter(self):
        """A long path and a full set of findings must fit the fallback protocol."""
        result = dict(actions=[*checkpoint.PUBLIC_ACTIONS, checkpoint_base.PUSH_ACTION])
        records = [({"path": "deep/" * 250 + str(i), "branch": "topic"}, [checkpoint.BUDGET_REASON])
                   for i in range(25)]
        with patched("checkpoint", "_bounded_worktree_records", return_value=(records, "failed", ["a", "b", "c"])):
            checkpoint._add_unfinished_worktrees(self.root, CONFIG, result)
        budget = checkpoint_base._StopBudget(1)
        budget.phase = "checkout stability"
        with mock.patch.object(checkpoint._STOP, "budget", budget):
            checkpoint._report_failure(result, common.HookError("timed out"))
        self.assertLessEqual(len(result["actions"]), 16)
        self.assertTrue(all(len(item) <= 1024 for item in result["actions"]))
        self.assertIn("25 unread", " ".join(result["actions"]))
        self.assertIn("3 pushed", " ".join(result["actions"]))
        self.assertIn("checkout stability", result["actions"][-1])

    def test_stability_timeout_keeps_due_actions(self):
        """Even a stalled final check cannot hide a dirty linked checkout."""
        path = self.add_linked_worktree()
        (path / "dirty").touch()
        with patched("checkpoint", "_validate_stability", side_effect=common.HookError("timed out")):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result)
        self.assertTrue(result["due"])
        self.assertIn(str(path.resolve()), result["actions"][0])
        self.assertIn("checkout stability: timed out", result["actions"][-1])

    def test_overflow_without_publication_is_named_like_a_read_worktree(self):
        """A disabled policy reports an unread worktree and enforces it no more than a dirty one."""
        self.write_config(dict(CONFIG, enabled=False))
        self.add_linked_worktree()
        with patched("common", "MAX_WORKTREES", 1):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual((result["enabled"], result["due"]), (False, True))
        self.assertIn("1 unread", result["actions"][0])

    def test_pr_deadline_keeps_error_count_and_previous_finding(self):
        """A last failed lookup at the scan boundary leaves the other records intact."""
        entry = {"path": "dirty", "branch": "topic"}
        judged = ([(entry, ["public changes"])], [(entry, [], "pushed")] * 2)

        def expired(root, cfg, branches, deadline):
            """Finish the request exactly at the scan deadline."""
            clock.return_value = deadline
            return None, "listing timed out"

        with (
            mock.patch.object(time, "monotonic", return_value=100) as clock,
            mock.patch.dict(os.environ, {checkpoint_base.BUDGET_ENV: "2.0"}),
            patched("checkpoint", "_judge_worktree_candidates", return_value=judged),
            patched("checkpoint", "_pull_request_states", expired),
        ):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result)
        self.assertTrue(result["due"])
        self.assertIn("public changes", result["actions"][0])
        self.assertIn("listing timed out", result["actions"][-1])
        self.assertIn("2 pushed", result["actions"][-1])

    def test_final_success_at_expiry_is_refused(self):
        """No next Git call is needed to detect a late successful answer."""
        def late(args, *, capture_result=False, **kwargs):
            """Return success right at expiry."""
            clock.return_value = 101
            return b"late"

        with (
            mock.patch.object(time, "monotonic", return_value=100) as clock,
            patched("checkpoint", "run_bounded", late),
            self.assertRaises(checkpoint._BudgetExhausted),
        ):
            checkpoint._git(self.root, "diff", budget=common.HookBudget(1))

    @unittest.skipUnless(hasattr(os, "killpg"), "POSIX process groups")
    def test_stubborn_diff_leaves_report_time(self):
        """A Git process ignoring SIGTERM must be gone before the outer deadline."""
        spawn = common_process._spawn_bounded
        groups = []

        def stubborn(args, cwd, env):
            """Record the PID of a real session leader that needs SIGKILL."""
            if args[:2] != ["git", "diff"]:
                return spawn(args, cwd, env)
            driver = "import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(16)"
            child = spawn([sys.executable, "-B", "-c", driver], cwd, env)
            groups.append(child.pid)
            return child

        with (
            patched("common", "_spawn_bounded", stubborn),
            mock.patch.dict(os.environ, {checkpoint_base.BUDGET_ENV: "3"}),
        ):
            start = time.monotonic()
            result = checkpoint.inspect_checkpoint(self.root, "stop")
            elapsed = time.monotonic() - start
        print(f"stubborn diff: {elapsed:.3f} s", file=sys.stderr)
        self.assertIn("timed out", result["error"])
        self.assertLess(elapsed, 3.2)
        self.assertEqual(len(groups), 1)
        # macOS answers EPERM, not ESRCH, for a group that holds nothing but a dead process.
        self.assertFalse(common_process._signal_group(groups[0], 0), "the stubborn process still runs")

    def test_stop_preparation_uses_grant(self):
        """The native bridge passes the grant through without creating ownership data."""
        for value, lower, upper in (("1.5", 0, 1), ("9", 5, 8.5)):
            payload = io.BytesIO(b'{"session_id":"fixture"}')
            with (
                self.subTest(grant=value),
                mock.patch.dict(os.environ, {checkpoint_base.BUDGET_ENV: value}),
                mock.patch.object(sys, "stdin", mock.Mock(buffer=payload)),
                patched("checkpoint", "prepare_checkpoint_session",
                                  wraps=common.prepare_checkpoint_session) as prepare,
                patched("common", "run_bounded", side_effect=AssertionError("started Git")),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(checkpoint.main(["--event", "stop", "--prepare-session"]), 0)
                limit = prepare.call_args.args[2].timeout(30)
                self.assertTrue(lower < limit <= upper, limit)

    def test_adapter_grants_less_than_outer_timeout(self):
        """Measure the grant at the fallback job boundary without launching Lefthook."""
        raw = ADAPTER.MARKER + json.dumps(dict(schema_version=1, enabled=True, due=False, actions=[]))
        with (
            mock.patch.object(time, "time_ns", return_value=100_000_000_000),
            mock.patch.object(time, "monotonic", return_value=50),
            mock.patch.dict(os.environ, {DEADLINE_ENV: "999999"}),
            mock.patch.object(ADAPTER, "require_tool"),
            mock.patch.object(ADAPTER, "run_bounded", return_value=raw.encode()) as run,
        ):
            ADAPTER.checkpoint("stop", budget=common.HookBudget(7))
        options = run.call_args.kwargs
        grant = float(options["env"].get(checkpoint_base.BUDGET_ENV, 0))
        self.assertTrue(0 < grant < options["timeout"] <= 7, options["timeout"])
        self.assertEqual(options["env"].get(DEADLINE_ENV), str(100000 + int(grant * 1000)))

    def test_stop_lists_worktrees_once(self):
        """One process supplies every worktree field even with several candidates."""
        self.add_linked_worktree()
        self.add_linked_worktree("checkpoint/second")
        with patched("common", "_spawn_bounded", wraps=common_process._spawn_bounded) as start:
            result, _ = self.observe_worktrees()
        self.assertNotIn("error", result)
        self.assertEqual(sum(call.args[0][:3] == ["git", "worktree", "list"] for call in start.call_args_list), 1)

    def test_partial_pair_missing_listing_has_a_repair(self):
        """Refuse the older helper explicitly even if every other API is present."""
        with patched("common", "listed_worktrees"):
            del common.listed_worktrees
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertIn("listed_worktrees", result["error"])
        self.assertIn("restore", result["error"].lower())

    def test_timeout_marks_ownership_unread_even_after_another_tool(self):
        """A partial ownership record must never exclude an unobserved dirty tree."""
        path = self.add_linked_worktree()
        (path / "dirty").touch()
        payload = {"session_id": "partial", "tool_input": {"path": str(path)}}
        budget = common.HookBudget(10)
        with self.delayed_git(["git", "worktree", "list"], 3):
            with self.assertRaisesRegex(common.HookError, "timed out after 2 s"):
                common.record_tool_worktrees(payload, self.root, budget)
        self.assert_recorder_did_not_end("partial")
        payload["tool_input"] = {"path": str(self.root)}
        common.record_tool_worktrees(payload, self.root, budget)
        session = common.prepare_checkpoint_session(payload, self.root, budget, True)
        self.assert_unknown_ownership(session)

    def assert_unknown_ownership(self, session):
        """A missing observation keeps recent unfinished work visible at stop."""
        with mock.patch.dict(os.environ, {checkpoint_base.SESSION_ENV: session}):
            result, _ = self.observe_worktrees()
        self.assertNotIn("error", result)
        self.assertTrue(result["due"])
        self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, result["actions"][0])

    def test_missing_session_record_owns_nothing(self):
        """A valid session with no record owns none of the recent dirty worktrees."""
        (self.add_linked_worktree() / "dirty").touch()
        with mock.patch.dict(os.environ, {checkpoint_base.SESSION_ENV: common.session_hash_for("new")}):
            result, _ = self.observe_worktrees()
        self.assertNotIn("error", result)
        self.assertFalse(result["due"])

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "a mode does not keep this user out")
    def test_records_that_cannot_be_written_leave_ownership_unknown(self):
        """A recorder that left no trace is not read as a session that owns nothing."""
        path = self.add_linked_worktree()
        (path / "dirty").touch()
        payload = {"session_id": "closed", "tool_input": {"path": str(path)}}
        root = self.root.resolve()
        record = self.session_record("closed")
        for folder in (root / ".git" / "praetor-checkpoint", record.parent, record.with_suffix(".d")):
            folder.mkdir()
            folder.chmod(0o500)
            try:
                with self.assertRaises(PermissionError):
                    common.record_tool_worktrees(payload, root, common.HookBudget(10))
                session = common.prepare_checkpoint_session(payload, root, common.HookBudget(10), True)
                self.assert_unknown_ownership(session)
            finally:
                folder.chmod(0o700)
        before = sorted(record.parent.rglob("*"))
        self.assertEqual(common.session_worktrees(record), set())
        self.assertEqual(sorted(record.parent.rglob("*")), before, "the attempt leaves nothing behind")

    def test_probe_file_is_no_mark(self):
        """A probe that another evaluator has not removed yet, or never will, changes nothing."""
        path = self.add_linked_worktree()
        self.record_tool("probed", path)
        record = self.session_record("probed")
        owned = {str(path.resolve())}
        self.assertEqual(common.session_worktrees(record), owned)
        (record.with_suffix(".d") / f"{common.PROBE_PREFIX}1-2").touch()
        self.assertEqual(common.session_worktrees(record), owned)
        with mock.patch.object(Path, "unlink", side_effect=PermissionError("in use")):
            self.assertEqual(common.session_worktrees(record), owned)

    def test_dangling_link_in_the_records_leaves_ownership_unknown(self):
        """A recorder fails at a link without a target, so the missing record says nothing."""
        root = self.root.resolve()
        record = self.session_record("linked")
        for place in (root / ".git" / "praetor-checkpoint", record.parent, record.with_suffix(".d")):
            with self.subTest(place=place.name):
                try:
                    place.symlink_to(root / "nowhere", target_is_directory=True)
                except OSError as error:
                    self.skipTest(f"no link here: {error}")
                self.assertIsNone(common.session_worktrees(record))
                place.unlink()
                place.mkdir()
        self.assertEqual(common.session_worktrees(record), set())

    def test_interrupted_tool_leaves_unread_marker(self):
        """An interrupted recording cannot masquerade as an untouched session."""
        payload = {"session_id": "interrupted", "tool_input": {"path": str(self.root)}}
        with (
            patched("common", "_touched_paths", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            common.record_tool_worktrees(payload, self.root, common.HookBudget(5))
        self.assert_recorder_did_not_end("interrupted")

    def session_record(self, session_id):
        """The list of one session; its markers are in the folder of the same name."""
        sessions = self.root.resolve() / ".git" / "praetor-checkpoint" / "sessions"
        return sessions / f"{common.session_hash_for(session_id)}.json"

    def assert_recorder_did_not_end(self, session_id):
        """The file of the recorder stays, and the owned worktrees are unknown."""
        record = self.session_record(session_id)
        self.assertEqual(len(list(record.with_suffix(".d").glob("pending-*"))), 1)
        self.assertIsNone(common.session_worktrees(record))

    def record_tool(self, session_id, path, seconds=10):
        """Run one post-tool recorder that names path, on the resolved root that its callers hand it."""
        payload = {"session_id": session_id, "tool_input": {"path": str(path)}}
        common.record_tool_worktrees(payload, self.root.resolve(), common.HookBudget(seconds))

    def test_overlapping_recorders_keep_both_worktrees(self):
        """A recorder that starts and ends while another one lists loses nothing of either."""
        paths = [self.add_linked_worktree(), self.add_linked_worktree("checkpoint/second")]
        first, second = (str(path.resolve()) for path in paths)
        record, listing = self.session_record("overlap"), common_session._touched_paths
        seen = []

        def overlapped(payload, root, budget):
            """Let the second recorder run completely inside the listing of the first."""
            if not seen:
                seen.append("running")
                self.record_tool("overlap", second)
                seen.append(common.session_worktrees(record))
            return listing(payload, root, budget)

        with patched("common", "_touched_paths", side_effect=overlapped):
            self.record_tool("overlap", first)
        self.assertEqual(seen, ["running", None])
        self.assertEqual(common.session_worktrees(record), {first, second})
        self.assertEqual(json.loads(record.read_text()), sorted([first, second]))
        # The older list can lose a worktree to a late writer. The markers still name it.
        record.write_text(json.dumps([first]))
        self.assertEqual(common.session_worktrees(record), {first, second})
        self.record_tool("overlap", self.root)
        self.assertEqual(json.loads(record.read_text()), sorted([first, second]))

    def test_damaged_session_files_leave_ownership_unknown(self):
        """No marker that is unreadable, too much or a dangling link reads as no worktree."""
        path = self.add_linked_worktree()
        self.record_tool("damaged", path)
        record = self.session_record("damaged")
        marks = record.with_suffix(".d")
        marker = next(marks.glob("*.json"))
        self.assertEqual(len(common.session_worktrees(record)), 1)
        with patched("common", "MAX_WORKTREES", 0):
            self.assertIsNone(common.session_worktrees(record))
        for text in ("", "[]", "{"):
            marker.write_text(text)
            with self.subTest(text=text):
                self.assertIsNone(common.session_worktrees(record))
        marker.write_text(json.dumps("x" * common.MAX_RECORD_BYTES))
        self.assertIsNone(common.session_worktrees(record))
        self.record_tool("damaged", path)
        self.assertEqual(common.session_worktrees(record), {str(path.resolve())})

    def test_dangling_session_links_leave_ownership_unknown(self):
        """A link to nothing is damage, not a session without tools."""
        for suffix in (".json", ".d"):
            link = self.session_record("dangling" + suffix).with_suffix(suffix)
            link.parent.mkdir(parents=True, exist_ok=True)
            try:
                link.symlink_to(self.root / "absent", target_is_directory=suffix == ".d")
            except OSError as error:
                self.skipTest(f"symlink unavailable: {error}")
            with self.subTest(suffix=suffix):
                self.assertIsNone(common.session_worktrees(link.with_suffix(".json")))

    def test_recorder_waits_for_a_reader_of_the_shared_list(self):
        """Windows refuses to replace a file that is read. A refusal that lasts fails the recorder."""
        path, write = self.add_linked_worktree(), common._write_session_record
        for name, refusals in (("reader leaves", 2), ("reader stays", common.LIST_ATTEMPTS)):
            answers = [PermissionError("list is read")] * refusals

            def refuse(*args, answers=answers):
                """Refuse as often as the case says, then write."""
                if answers:
                    raise answers.pop()
                return write(*args)

            # The clock of common.py alone: subprocess polls a slow child with the shared time.sleep.
            clock = mock.Mock(wraps=time, sleep=mock.Mock())
            with (
                self.subTest(name=name),
                patched("common", "_write_session_record", side_effect=refuse),
                patched("common", "time", clock),
            ):
                if refusals < common.LIST_ATTEMPTS:
                    self.record_tool("waits", path)
                    record = self.root / ".git/praetor-checkpoint/sessions"
                    lists = [json.loads(p.read_text()) for p in record.glob("*.json")]
                    self.assertEqual(lists, [[str(path.resolve())]])
                else:
                    with self.assertRaises(PermissionError):
                        self.record_tool("refused", path)
                    owned = common.session_worktrees(self.session_record("refused"))
                    self.assertEqual(owned, {str(path.resolve())})
                pauses = [mock.call(common.LIST_PAUSE)] * min(refusals, common.LIST_ATTEMPTS - 1)
                self.assertEqual(clock.sleep.call_args_list, pauses)

    def refused_list(self):
        """Every replacement of a session list fails for good, as with a list Windows keeps open."""
        write = common_session._write_session_json

        def refuse(sessions_dir, target, value):
            """Refuse the list; a marker lies one folder below it and is written."""
            if target.parent == sessions_dir:
                raise PermissionError("list stays")
            return write(sessions_dir, target, value)

        return patched("common", "_write_session_json", refuse)

    def released_evaluator(self):
        """The evaluator of the last release, as an older linked checkout carries it."""
        folder = Path(tempfile.mkdtemp(prefix="praetor-released-"))
        self.external_paths.append(folder)
        fixtures = ROOT / "internal/adopt/testdata/checkpoint"
        shutil.copyfile(fixtures / "checkpoint/ref-name-git.checkpoint.py", folder / "checkpoint.py")
        shutil.copyfile(fixtures / "common/bounded-stop.common.py.txt", folder / "common.py")
        return folder / "checkpoint.py"

    def stop_through_adapter(self, checkout, session_id, evaluator):
        """The adapter of this repository stops in checkout, whose Lefthook job runs evaluator."""
        run = common.run_bounded

        def job(args, **options):
            """Run the evaluator where Lefthook would, with the environment of the adapter."""
            self.assertEqual(args[:2], ["lefthook", "run"])
            command = [sys.executable, "-B", str(evaluator), "--event", "stop", "--marker"]
            self.job_env = options.get("env")
            return run(command, allowed=(0, 1), **options)

        payload = {"hook_event_name": "Stop", "session_id": session_id, "cwd": str(checkout)}
        with (
            mock.patch.object(ADAPTER, "ROOT", self.root.resolve()),
            mock.patch.object(ADAPTER, "require_tool"),
            mock.patch.object(ADAPTER, "verify_state"),
            mock.patch.object(ADAPTER, "run_bounded", job),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            return ADAPTER.respond(payload)

    def checkouts_beside_foreign_work(self):
        """A clean linked checkout for the session and another session's unfinished one."""
        here = self.add_linked_worktree("checkpoint/here")
        foreign = self.add_linked_worktree("checkpoint/foreign")
        (foreign / "dirty").touch()
        return here, foreign

    def test_older_linked_evaluator_reads_a_session_without_tools_as_owning_nothing(self):
        """The released evaluator takes a missing list for unknown ownership, so it is written."""
        older, _ = self.checkouts_beside_foreign_work()
        self.assertEqual(self.stop_through_adapter(older, "fresh", self.released_evaluator()), {})
        self.assertEqual(json.loads(self.session_record("fresh").read_text()), [])

    def test_older_linked_evaluator_still_reads_a_missed_event_as_unknown(self):
        """No list is written over a gap: a recorder that did not end stays visible."""
        older, foreign = self.checkouts_beside_foreign_work()
        with (
            patched("common", "_touched_paths", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.record_tool("missed", foreign)
        result = self.stop_through_adapter(older, "missed", self.released_evaluator())
        self.assertEqual(result["decision"], "block")
        self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, result["reason"])
        self.assertFalse(self.session_record("missed").exists())

    def test_older_linked_evaluator_gets_no_session_for_markers_without_a_list(self):
        """A stop copies no marker into a list. With work marked there only, the older evaluator
        judges by recent activity."""
        older, foreign = self.checkouts_beside_foreign_work()
        owned = self.add_linked_worktree()
        (owned / "dirty").touch()
        with self.refused_list(), self.assertRaises(PermissionError):
            self.record_tool("marked", owned)
        result = self.stop_through_adapter(older, "marked", self.released_evaluator())
        self.assert_stop_names_unknown_ownership(result, owned)
        self.assertIn(str(foreign.resolve()), result["reason"])
        self.assertFalse(self.session_record("marked").exists())

    def test_older_linked_evaluator_gets_no_stale_list(self):
        """A list that stays behind the markers is not handed on: the ownership is unknown there."""
        older, _ = self.checkouts_beside_foreign_work()
        owned = self.add_linked_worktree()
        (owned / "dirty").touch()
        self.record_tool("stale", self.root)
        with self.refused_list():
            with self.assertRaises(PermissionError):
                self.record_tool("stale", owned)
            result = self.stop_through_adapter(older, "stale", self.released_evaluator())
        self.assertIn(str(owned.resolve()), result["reason"])
        self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, result["reason"])

    def session_in_older_checkout(self):
        """A pushed repository: an older checkout, a clean worktree and a dirty one to own."""
        self.add_remote()
        older, foreign = self.checkouts_beside_foreign_work()
        first = self.add_linked_worktree("checkpoint/first")
        owned = self.add_linked_worktree()
        (owned / "dirty").touch()
        return older, foreign, first, owned

    def assert_stop_names_unknown_ownership(self, answer, owned):
        """The stop is judged by recent activity, so the unrecorded work is in it."""
        reason = answer.get("reason", "")
        self.assertIn(str(owned.resolve()), reason)
        self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, reason)

    def test_older_linked_evaluator_gets_no_session_while_ownership_is_unknown(self):
        """An earlier tool wrote the list. It lacks what a later observation did not finish."""
        older, _, first, owned = self.session_in_older_checkout()
        evaluator, listing, answers = self.released_evaluator(), common_session._touched_paths, {}

        def stopping(*args):
            """Stop while the recorder still lists."""
            answers["running"] = self.stop_through_adapter(older, "running", evaluator)
            return listing(*args)

        for route in ("killed", "running", "damaged"):
            self.record_tool(route, first)
        with (
            patched("common", "_touched_paths", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.record_tool("killed", owned)
        answers["killed"] = self.stop_through_adapter(older, "killed", evaluator)
        with patched("common", "_touched_paths", side_effect=stopping):
            self.record_tool("running", owned, seconds=60)
        with self.refused_list(), self.assertRaises(PermissionError):
            self.record_tool("damaged", owned)
        marks = self.session_record("damaged").with_suffix(".d")
        name = json.dumps(str(owned.resolve()))
        next(m for m in marks.glob("*.json") if m.read_text() == name).write_text("{")
        answers["damaged"] = self.stop_through_adapter(older, "damaged", evaluator)
        self.assertEqual(sorted(answers), ["damaged", "killed", "running"])
        for route, answer in answers.items():
            with self.subTest(route=route):
                self.assert_stop_names_unknown_ownership(answer, owned)

    def test_older_linked_evaluator_stop_writes_over_no_list(self):
        """A list that is behind the markers stays as the recorders left it."""
        older, _, first, owned = self.session_in_older_checkout()
        self.record_tool("kept", first)
        with self.refused_list(), self.assertRaises(PermissionError):
            self.record_tool("kept", owned)
        record = self.session_record("kept")
        before = (record.read_bytes(), record.stat().st_mtime_ns)
        with patched("common", "_write_session_json", side_effect=AssertionError("a stop wrote")):
            answer = self.stop_through_adapter(older, "kept", self.released_evaluator())
        self.assert_stop_names_unknown_ownership(answer, owned)
        self.assertEqual((record.read_bytes(), record.stat().st_mtime_ns), before)

    def test_older_linked_evaluator_gets_the_session_back_with_the_next_tool_call(self):
        """A list that was refused once is written by the next recorder, and the stop uses it."""
        older, foreign, _, owned = self.session_in_older_checkout()
        with self.refused_list(), self.assertRaises(PermissionError):
            self.record_tool("again", owned)
        evaluator = self.released_evaluator()
        self.assert_stop_names_unknown_ownership(self.stop_through_adapter(older, "again", evaluator), owned)
        self.record_tool("again", self.root)
        reason = self.stop_through_adapter(older, "again", evaluator)["reason"]
        self.assertIn(str(owned.resolve()), reason)
        self.assertNotIn(str(foreign.resolve()), reason)
        self.assertNotIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, reason)

    def released_common(self):
        """common.py of the last release, as a recorder in an older checkout runs it."""
        path = self.released_evaluator().parent / "common.py"
        spec = importlib.util.spec_from_file_location("released_common", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def stop_while_an_earlier_recorder_adds(self, checkout, session_id, path, after):
        """Stop, and let a recorder of the last release add path right after read number `after` of
        the list. Returns the answer and whether the preparation read the list that often."""
        released, evaluator = self.released_common(), self.released_evaluator()
        read, reads = common_session._read_session_record, []

        def reading(record_file):
            """Read, then let the whole earlier recorder run."""
            found = read(record_file)
            reads.append(True)
            if len(reads) == after:
                payload = {"session_id": session_id, "tool_input": {"path": str(path)}}
                released.record_tool_worktrees(payload, self.root.resolve(), released.HookBudget(60))
            return found

        with patched("common", "_read_session_record", reading):
            answer = self.stop_through_adapter(checkout, session_id, evaluator)
        return answer, len(reads) >= after

    def test_older_linked_evaluator_keeps_what_an_earlier_recorder_adds_during_a_stop(self):
        """A recorder of the last release writes the list and no marker: a stop that replaced the
        list would drop its addition without trace."""
        older, _, first, owned = self.session_in_older_checkout()
        late = self.add_linked_worktree("checkpoint/late")
        (late / "dirty").touch()
        fired = 0
        for after in range(1, 9):
            session = f"late-{after}"
            self.record_tool(session, first)
            with self.refused_list(), self.assertRaises(PermissionError):
                self.record_tool(session, owned)  # marked, not listed
            answer, ran = self.stop_while_an_earlier_recorder_adds(older, session, late, after)
            if not ran:
                break
            fired += 1
            with self.subTest(after=after):
                self.assertIn(str(late.resolve()), json.loads(self.session_record(session).read_text()))
                self.assertIn(str(late.resolve()), answer.get("reason", ""))
        self.assertGreaterEqual(fired, 2)

    def test_older_linked_evaluator_gets_no_session_while_a_recorder_writes_the_list(self):
        """The later of two recorders is complete when the earlier one writes its older list over
        it: a stop in between finds a complete list that is about to lose a worktree."""
        older, _, first, owned = self.session_in_older_checkout()
        write, answers = common._write_session_record, []

        def overtaken(sessions_dir, record_file, paths):
            """Let the other recorder and a stop run between the read and the write of a list."""
            if not answers:
                answers.append(None)
                self.record_tool("overlap", owned)
                self.assertIn(str(owned.resolve()), json.loads(record_file.read_text()))
                answers[0] = self.stop_through_adapter(older, "overlap", self.released_evaluator())
            return write(sessions_dir, record_file, paths)

        with patched("common", "_write_session_record", overtaken):
            self.record_tool("overlap", first)
        self.assertNotIn(str(owned.resolve()), json.loads(self.session_record("overlap").read_text()))
        self.assert_stop_names_unknown_ownership(answers[0], owned)
        # The next stop compares the regressed list with the markers and passes on no session.
        self.assert_stop_names_unknown_ownership(
            self.stop_through_adapter(older, "overlap", self.released_evaluator()), owned
        )

    def inherited_values(self, own):
        """Values a client can have been started with: this session's, another one's, no hash."""
        self.record_tool("other", self.root)  # an empty list: that session owns nothing
        return {
            "own hash": common.session_hash_for(own),
            "foreign hash": common.session_hash_for("other"),
            "rubbish": "not-a-hash",
        }

    def test_older_linked_evaluator_gets_no_inherited_session_when_rejected(self):
        """The stop names no session, so a value the client was started with must not name one."""
        older, _, first, owned = self.session_in_older_checkout()
        self.record_tool("killed", first)
        with (
            patched("common", "_touched_paths", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.record_tool("killed", owned)
        evaluator = self.released_evaluator()
        for name, preset in self.inherited_values("killed").items():
            with self.subTest(preset=name), mock.patch.dict(os.environ, {checkpoint_base.SESSION_ENV: preset}):
                answer = self.stop_through_adapter(older, "killed", evaluator)
                self.assert_stop_names_unknown_ownership(answer, owned)
                self.assertEqual(self.job_env.get(checkpoint_base.SESSION_ENV), "")

    def test_a_failed_preparation_or_a_missing_id_gets_no_inherited_session(self):
        """In the adapter's own checkout as in an older one."""
        older, _, _, owned = self.session_in_older_checkout()
        current = ROOT / ".config/lefthook/scripts/checkpoint.py"
        routes = ((self.root, current), (older, self.released_evaluator()))
        failed = mock.patch.object(ADAPTER, "prepare_checkpoint_session", side_effect=OSError("no record"))
        cases = (("preparation fails", "fails", failed), ("no session id", "", contextlib.nullcontext()))
        for name, preset in self.inherited_values("fails").items():
            for case, session, context in cases:
                for checkout, evaluator in routes:
                    with (
                        self.subTest(preset=name, case=case, checkout=checkout.name),
                        mock.patch.dict(os.environ, {checkpoint_base.SESSION_ENV: preset}),
                        context,
                    ):
                        answer = self.stop_through_adapter(checkout, session, evaluator)
                        self.assertEqual(self.job_env.get(checkpoint_base.SESSION_ENV), "")
                        self.assert_stop_names_unknown_ownership(answer, owned)

    def test_an_accepted_session_replaces_an_inherited_one(self):
        """The hash of the payload's session is handed over, whatever the client was started with."""
        older, foreign, _, owned = self.session_in_older_checkout()
        self.record_tool("accepted", owned)
        for name, preset in self.inherited_values("fails").items():
            with self.subTest(preset=name), mock.patch.dict(os.environ, {checkpoint_base.SESSION_ENV: preset}):
                reason = self.stop_through_adapter(older, "accepted", self.released_evaluator())["reason"]
                self.assertEqual(self.job_env.get(checkpoint_base.SESSION_ENV), common.session_hash_for("accepted"))
                self.assertIn(str(owned.resolve()), reason)
                self.assertNotIn(str(foreign.resolve()), reason)

    def assert_stop_judges_the_session(self, checkout, evaluator, owned, foreign):
        """The stop names the session's own work and no other one's."""
        reason = self.stop_through_adapter(checkout, "sealed", evaluator).get("reason", "")
        self.assertIn(str(owned.resolve()), reason)
        self.assertNotIn(str(foreign.resolve()), reason)
        self.assertNotIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, reason)

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "a mode does not keep this user out")
    def test_a_list_that_is_there_is_read_from_a_read_only_store(self):
        """A list that reads in full with no recorder left open needs no write access."""
        older, foreign, _, owned = self.session_in_older_checkout()
        self.record_tool("sealed", owned)
        record = self.session_record("sealed")
        marks = record.with_suffix(".d")
        current = ROOT / ".config/lefthook/scripts/checkpoint.py"
        routes = ((self.root, current), (older, self.released_evaluator()))
        folders = (record.parent.parent, record.parent, marks)

        def sealed(check):
            """Run check while no file can be created in the store."""
            present = [folder for folder in folders if folder.exists()]
            for folder in present:
                folder.chmod(0o500)
            try:
                check()
            finally:
                for folder in present:
                    folder.chmod(0o700)

        def known():
            """Both evaluators judge the session's own work alone."""
            self.assertEqual(common.session_worktrees(record), {str(owned.resolve())})
            for checkout, evaluator in routes:
                with self.subTest(checkout=checkout.name):
                    self.assert_stop_judges_the_session(checkout, evaluator, owned, foreign)

        self.record_tool("idle", self.root)
        idle = self.session_record("idle")
        with self.subTest(records="a session that owns nothing"):
            folders += (idle.with_suffix(".d"),)
            sealed(lambda: self.assertEqual(self.stop_through_adapter(older, "idle", routes[1][1]), {}))
        with self.subTest(records="list and markers"):
            sealed(known)
        (marks / f"{common.PENDING_PREFIX}left").touch()
        with self.subTest(records="a recorder that did not end"):
            sealed(lambda: self.assertIsNone(common.session_worktrees(record)))
        shutil.rmtree(marks)
        with self.subTest(records="a list alone, as an earlier release leaves it"):
            sealed(known)

    def test_a_list_an_earlier_recorder_creates_during_a_stop_is_kept(self):
        """A stop creates an empty list only where none is, whenever another one appears."""
        older, _, _, owned = self.session_in_older_checkout()
        for after in range(1, 9):
            session = f"new-{after}"
            _, ran = self.stop_while_an_earlier_recorder_adds(older, session, owned, after)
            if not ran:
                break
            with self.subTest(after=after):
                listed = json.loads(self.session_record(session).read_text())
                self.assertEqual(listed, [str(owned.resolve())])

    def test_stop_in_the_adapters_own_checkout_writes_no_list(self):
        """Adapter and evaluator are of one version there, and a stop creates no ownership data."""
        self.checkouts_beside_foreign_work()
        evaluator = ROOT / ".config/lefthook/scripts/checkpoint.py"
        self.assertEqual(self.stop_through_adapter(self.root, "own", evaluator), {})
        self.assertFalse(self.session_record("own").exists())

    def test_a_list_that_cannot_be_written_leaves_ownership_known(self):
        """Every touched worktree is marked; only the copy for an earlier evaluator is missing."""
        self.add_remote()
        owned = self.add_linked_worktree()
        _, foreign = self.checkouts_beside_foreign_work()
        record = self.session_record("unlisted")
        with self.refused_list(), self.assertRaises(PermissionError):
            self.record_tool("unlisted", owned)
        self.assertEqual(common.session_worktrees(record), {str(owned.resolve())})
        self.record_tool("unlisted", self.root)
        self.assertEqual(json.loads(record.read_text()), [str(owned.resolve())])
        evaluator = ROOT / ".config/lefthook/scripts/checkpoint.py"
        self.assertEqual(self.stop_through_adapter(self.root, "unlisted", evaluator), {})
        (owned / "dirty").touch()
        reason = self.stop_through_adapter(self.root, "unlisted", evaluator)["reason"]
        self.assertIn(str(owned.resolve()), reason)
        self.assertNotIn(str(foreign.resolve()), reason)
        self.assertNotIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, reason)

    def test_only_marked_worktrees_end_an_observation(self):
        """A recorder stopped while it marks stays unknown; one stopped while it lists does not."""
        owned = self.add_linked_worktree()
        for step, ends in (("_mark_worktrees", False), ("_list_marked_worktrees", True)):
            with (
                self.subTest(step=step),
                patched("common", step, side_effect=KeyboardInterrupt),
                self.assertRaises(KeyboardInterrupt),
            ):
                self.record_tool(step, owned)
            with self.subTest(step=step):
                known = {str(owned.resolve())} if ends else None
                self.assertEqual(common.session_worktrees(self.session_record(step)), known)

    def test_recorder_compares_every_listed_worktree_beyond_the_limit(self):
        """The limit bounds what a stop judges. A call over it leaves no gap that stays for good."""
        paths = [self.add_linked_worktree(), self.add_linked_worktree("checkpoint/second")]
        record, beyond = self.session_record("overflow"), str(paths[1].resolve())
        with patched("common", "MAX_WORKTREES", 1):
            self.assertEqual(len(common.listed_worktrees(self.root, common.HookBudget(10)).unread), 2)
            self.record_tool("overflow", paths[1])
            self.assertEqual(common.session_worktrees(record), {beyond})
        self.record_tool("overflow", self.root)
        self.assertEqual(common.session_worktrees(record), {beyond})

    def test_a_listing_over_the_byte_bound_leaves_ownership_unknown(self):
        """What a call did not list stays unknown: no later call can tell what that one touched."""
        path = self.add_linked_worktree()
        with patched("common", "SESSION_INPUT_LIMIT", 16), self.assertRaises(common.HookError):
            self.record_tool("cut", path)
        self.assert_recorder_did_not_end("cut")
        self.record_tool("cut", path)
        self.assertIsNone(common.session_worktrees(self.session_record("cut")))

    def test_unread_worktrees_of_other_sessions_do_not_block(self):
        """Beyond the limit only possible work of this session, a gate and unnamed paths stay."""
        judged, beyond = self.add_linked_worktree(), self.add_linked_worktree("checkpoint/second")
        cases = (("nothing", [], None), ("judged", [judged], None), ("beyond", [beyond], 1))
        with patched("common", "MAX_WORKTREES", 2):
            for name, owned, unread in cases:
                with self.subTest(owned=name):
                    result = self.observe_as_session(owned)
                    self.assertEqual(result.get("unread_worktrees"), unread)
                    self.assertEqual(result["due"], bool(owned))
            ledger = self.root / ".workingdir" / "OPEN.md"
            ledger.parent.mkdir(exist_ok=True)
            ledger.write_text(f"- [ ] unit | worktree: `{beyond.name}` | next: push\n")
            self.assertFalse(self.observe_as_session([beyond])["due"])  # named in OPEN.md

    def test_unread_gate_checkout_of_another_session_stays(self):
        """The gate path alone keeps an unread scratch checkout due, whoever started it."""
        gate = {"path": str(self.root / ".standards" / "worktrees" / "gate-2147483647-1")}
        other = {"path": str(self.root / "other")}
        self.assertEqual(checkpoint_tree._possibly_owned([gate, other], set(), set()), [gate])
        for owned in (None, {"/elsewhere"}):
            with self.subTest(owned=owned):
                left = checkpoint_tree._possibly_owned([gate, other], set(), owned)
                self.assertEqual(left, [gate, other])

    def test_scan_deadline_between_candidates_keeps_the_rest_unread(self):
        """The worktrees after the one that used up the time are named, not judged."""
        paths = [self.add_linked_worktree(), self.add_linked_worktree("checkpoint/second")]
        budget, looked = common.HookBudget(30), []

        def spend(_entry, path, **_options):
            """Judge the first worktree and leave no time for the second."""
            looked.append(path)
            budget.expires = 0
            return True

        with patched("checkpoint", "_unfinished_candidate", side_effect=spend):
            candidates, unread = checkpoint._recent_unnamed_worktrees(
                self.root, self.root / ".git", checkpoint._open_worktrees(""), budget
            )
        self.assertEqual(looked, [paths[0].resolve()])
        self.assertEqual([path for _entry, path in candidates], looked)
        self.assertEqual([Path(path).resolve() for path in unread], [paths[1].resolve()])

    def unread_without_time(self, listed, owned):
        """The worktrees named as unread when no time was left to look at any of the listed ones."""
        with (
            patched("common", "listed_worktrees", return_value=listed),
            patched("checkpoint", "_resolve_worktrees", return_value=[]),
        ):
            candidates, unread = checkpoint._recent_unnamed_worktrees(
                self.root, self.root / ".git", checkpoint._open_worktrees(""), common.HookBudget(30), owned
            )
        self.assertEqual(candidates, [])
        return unread

    def test_unread_worktrees_leave_out_what_the_listing_excludes(self):
        """This checkout and entries without files are not unread work, though nothing was resolved."""
        linked = self.add_linked_worktree()
        listed = common.listed_worktrees(self.root, common.HookBudget(30))
        self.assertEqual(len(listed), 2)
        listed += [{"path": "/bare.git", "bare": True}, {"path": "/gone", "prunable": "gitdir file points to nothing"}]
        self.assertEqual([Path(p).resolve() for p in self.unread_without_time(listed, None)], [linked.resolve()])

    def test_unread_gate_below_an_unread_checkout_stays(self):
        """A gate checkout stays, also when its own checkout was not looked at and nobody of this session owns it.
        Git lists it by the new path of a checkout that was moved, and that one by the old path."""
        linked = str(self.add_linked_worktree())
        gates = [f"{at}/.standards/worktrees/gate-2147483647-1" for at in (linked, linked + "-moved")]
        listed = common.listed_worktrees(self.root, common.HookBudget(30))
        listed += [{"path": gate} for gate in gates]
        self.assertEqual(self.unread_without_time(listed, set()), gates)
        listed.unread, listed[:] = list(listed), []  # beyond the limit of the listing
        self.assertEqual(self.unread_without_time(listed, set()), gates)

    def test_stop_grace_fits_the_way_children_are_stopped(self):
        """A signal needs 50 ms; taskkill.exe has to start first and gets half a second."""
        for groups, expected in ((True, 0.05), (False, 0.5)):
            with self.subTest(process_groups=groups), contextlib.ExitStack() as stack:
                if groups or hasattr(os, "killpg"):  # Windows has none that could be taken away
                    stack.enter_context(mock.patch.object(os, "killpg", create=True))
                if not groups and hasattr(os, "killpg"):
                    del os.killpg
                spec = importlib.util.spec_from_file_location("common_copy", common_session.__file__)
                loaded = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(loaded)
                self.assertEqual(loaded.CHECKPOINT_GRACE, expected)

    def test_unreadable_session_record_keeps_recent_worktrees(self):
        """Malformed data and failed reads both leave ownership unknown."""
        (self.add_linked_worktree() / "dirty").touch()
        session = common.session_hash_for("broken")
        record = self.root / ".git" / "praetor-checkpoint" / "sessions" / f"{session}.json"
        record.parent.mkdir(parents=True)
        record.write_text("invalid")
        for kind in ("malformed", "directory"):
            if kind == "directory":
                record.unlink()
                record.mkdir()
            with self.subTest(kind=kind):
                self.assert_unknown_ownership(session)

    def test_827_worktrees_and_named_overflow(self):
        """Resolve synthetic admin directories and judge the last of 827 entries."""
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory, f"w{i}") for i in range(827)]
            for path in paths:
                (path / ".git").mkdir(parents=True)
            listing = b"".join(b"worktree " + os.fsencode(path) + b"\0\0" for path in paths)
            for limit in (None, 825):
                with self.subTest(limit=limit), contextlib.ExitStack() as stack:
                    if limit:
                        stack.enter_context(patched("common", "MAX_WORKTREES", limit))
                    stack.enter_context(patched("common", "run_bounded", return_value=listing))
                    judge = stack.enter_context(patched("checkpoint", "_judge_worktree", side_effect=self.synthetic_judge))
                    start = time.monotonic()
                    result = checkpoint.inspect_checkpoint(self.root, "stop")
                    elapsed = time.monotonic() - start
                    print(f"827 synthetic worktrees: {judge.call_count} judged in {elapsed:.3f} s", file=sys.stderr)
                    self.assertEqual(judge.call_count, limit or 827)
                    self.assertTrue(result["due"])
                    self.assertIn("w826", " ".join(result["actions"]))
                    if limit:
                        self.assertIn("2 unread", " ".join(result["actions"]))

    @staticmethod
    def synthetic_judge(root, cfg, entry, path, budget):
        """Only the final directory has unfinished work."""
        return entry, ["dirty"] if path.name == "w826" else [], ""

    def test_shared_listing_preserves_fields_and_record_limit(self):
        """Both callers see the same bounded records, including the final unterminated one."""
        raw = (b"worktree /a b\0HEAD head\0branch refs/heads/x\0\0"
               b"worktree /b\0detached\0prunable reason\0\0worktree /c\0bare")
        with patched("common", "run_bounded", return_value=raw):
            budget = common.HookBudget(5)
            entries = common.listed_worktrees(self.root, budget)
            self.assertEqual(entries, [
                {"path": "/a b", "HEAD": "head", "branch": "refs/heads/x"},
                {"path": "/b", "detached": True, "prunable": True},
                {"path": "/c", "bare": True},
            ])
            with patched("common", "MAX_WORKTREES", 2):
                self.assertEqual(common.listed_worktrees(self.root, budget), entries[:2])

    def test_slow_listing_within_stop_budget(self):
        """A listing taking longer than one second still finds the dirty checkout."""
        path = self.add_linked_worktree()
        (path / "dirty").touch()
        result = self.slow_listing("15")
        self.assertNotIn("error", result)
        self.assertEqual(result["unfinished_worktrees"][0]["path"], str(path.resolve()))

    def test_slow_listing_exceeds_stop_budget(self):
        """The refusal identifies the phase when the listing outlives the grant."""
        # The native hooks also hand over the session and the wall time at which the grant ends; adopted older ones
        # do not.
        for native in (False, True):
            with self.subTest(native=native), mock.patch.dict(os.environ):
                if native:
                    os.environ[DEADLINE_ENV] = str(time.time_ns() // 1_000_000 + ROOMY_GRANT * 1000)
                    os.environ[checkpoint_base.SESSION_ENV] = "0123456789abcdef"
                trace = io.StringIO()
                with contextlib.redirect_stderr(trace):
                    start = time.monotonic()
                    result = self.slow_listing(str(ROOMY_GRANT), delay=PAST_GRANT)
                    elapsed = time.monotonic() - start
                # The shared deadline ends it 1.1 s before the grant; a cap of the listing's own, far sooner.
                self.assertTrue(ROOMY_GRANT - 1.5 < elapsed < ROOMY_GRANT + 0.2, elapsed)
                self.assertEqual(trace.getvalue().splitlines()[-1], "checkpoint step: worktree listing")
                self.assertEqual(result["publication_status"], "error")
                self.assertRegex(result["error"], "worktree listing.*timed out")
                self.assertTrue(result["due"])
                self.assertIn("worktree listing", result["actions"][0])

    def test_invalid_or_spent_stop_budget_starts_no_git(self):
        """Invalid, non-finite and spent grants fail before even the first name check."""
        for raw in ("", "bad", "inf", "nan", "-1", "0", "0.5"):
            with (
                self.subTest(raw=raw),
                mock.patch.dict(os.environ, {"PRAETOR_CHECKPOINT_BUDGET": raw}),
                patched("common", "_spawn_bounded", side_effect=AssertionError("started Git")),
            ):
                result = checkpoint.inspect_checkpoint(self.root, "stop")
                self.assertEqual(result["publication_status"], "error")
                self.assertIn("PRAETOR_CHECKPOINT_BUDGET", result["error"])

    def test_invalid_stop_deadline_refuses_before_git(self):
        """Reject expired, malformed and beyond-grant wall times before any command."""
        for raw in ("", "bad", "nan", "-1", "99999", "100000", "100600", "103001", "9" * 1000):
            with (
                self.subTest(deadline=raw),
                mock.patch.object(time, "time_ns", return_value=100_000_000_000),
                mock.patch.dict(os.environ, {checkpoint_base.BUDGET_ENV: "3", DEADLINE_ENV: raw}),
                patched("common", "_spawn_bounded", side_effect=AssertionError("started Git")),
            ):
                result = checkpoint.inspect_checkpoint(self.root, "stop")
                self.assertIn(DEADLINE_ENV, result["error"])

    def test_stop_deadline_charges_startup_once(self):
        """The wall clock sets the initial remainder, then only monotonic time counts."""
        for raw, expected in (("103000", 2.4), ("101500", 0.9)):
            with (
                self.subTest(deadline=raw),
                mock.patch.dict(os.environ, {checkpoint_base.BUDGET_ENV: "3", DEADLINE_ENV: raw}),
                mock.patch.object(time, "time_ns", return_value=100_000_000_000) as wall,
                mock.patch.object(time, "monotonic", return_value=50) as clock,
            ):
                budget = checkpoint._stop_budget()
                self.assertAlmostEqual(budget.timeout(30), expected)
                clock.return_value += 0.25
                for step in (0, 200_000_000_000):
                    wall.return_value = step
                    self.assertAlmostEqual(budget.timeout(30), expected - 0.25)

    def test_stop_grant_default_and_cap(self):
        """Both standalone and granted stops reserve reporting and child cleanup."""
        with mock.patch.object(time, "monotonic", return_value=100):
            for raw, expected in ((None, 129.4), ("300", 129.4), ("2.25", 101.65)):
                with self.subTest(raw=raw), mock.patch.dict(os.environ):
                    os.environ.pop(DEADLINE_ENV, None)
                    if raw is None:
                        os.environ.pop("PRAETOR_CHECKPOINT_BUDGET", None)
                    else:
                        os.environ["PRAETOR_CHECKPOINT_BUDGET"] = raw
                    self.assertAlmostEqual(checkpoint._stop_budget().expires, expected)

    def test_stop_commands_share_one_deadline(self):
        """A duration-only caller still bounds configuration, workers and final stability."""
        self.add_linked_worktree()
        seen = []
        active = checkpoint_base.run_bounded

        def record(args, *, timeout, capture_result=False, **kwargs):
            """Observe each effective timeout and its end at the process boundary."""
            seen.append((args[1], timeout, time.monotonic() + timeout))
            return active(args, timeout=timeout, capture_result=capture_result, **kwargs)

        # Some twenty Git children run here, so twice the grant. With the caps of single commands
        # above it, each limit is what is left of the grant.
        grant, caps = 2 * ROOMY_GRANT, 60
        with (
            mock.patch.dict(os.environ, {"PRAETOR_CHECKPOINT_BUDGET": str(grant)}),
            patched("checkpoint", "TIMEOUT", caps),
            patched("checkpoint", "REF_CHECK_TIMEOUT", caps),
            patched("checkpoint", "WORKTREE_CHECK_BUDGET", caps),
            patched("checkpoint", "run_bounded", record),
            patched("common", "run_bounded", record),
            patched("checkpoint", "_landed", return_value=True),
        ):
            os.environ.pop(DEADLINE_ENV, None)
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result)
        self.assertEqual(seen[0][0], "check-ref-format")
        self.assertIn("worktree", [name for name, _, _ in seen])
        self.assertGreaterEqual(sum(name == "diff" for name, _, _ in seen), 9)
        self.assertTrue(all(1 < limit <= grant for _, limit, _ in seen), seen)
        stability = max(i for i, (name, _, _) in enumerate(seen) if name == "symbolic-ref")
        ends = [end for _, _, end in seen]
        # One deadline until the stability check, which gets back the half second held for it.
        self.assertLess(max(ends[:stability]) - min(ends[:stability]), 0.8, seen)
        self.assertGreater(ends[stability], ends[stability - 1] + 0.3, seen)
        for phase in (seen[:stability], seen[stability:]):
            limits = [limit for _, limit, _ in phase]
            self.assertEqual(limits, sorted(limits, reverse=True))

    def test_open_index_preserves_literal_names_and_boundaries(self):
        """Dotted tokens, non-ASCII names and paths with spaces keep literal boundaries."""
        names = checkpoint._open_worktrees("branch=fix/a.b. topic+é. /tmp/two words. dir-x")
        for branch, held in (("fix/a.b", True), ("fix/a", False), ("a.b", False),
                             ("topic+é", True), ("topic+é2", False)):
            with self.subTest(branch=branch):
                self.assertEqual(checkpoint_tree._held_name(names, "branches", branch), held)
        self.assertTrue(checkpoint_tree._held_path(names, "/tmp/two words"))
        self.assertFalse(checkpoint_tree._held_path(names, "/tmp/two word"))
        self.assertTrue(checkpoint_tree._held_name(names, "directories", "dir-x"))

    def test_open_ledger_opened_once_per_stop(self):
        """Multiple candidates share one bounded OPEN.md read."""
        self.add_linked_worktree()
        self.add_linked_worktree("checkpoint/second")
        ledger = self.root / ".workingdir" / "OPEN.md"
        ledger.parent.mkdir()
        ledger.write_text("checkpoint/orphan checkpoint/second")
        opened = []
        original = Path.open

        def counted(path, *args, **kwargs):
            """Count only opens of this ledger, including a duplicate read."""
            if path == ledger:
                opened.append(path)
            return original(path, *args, **kwargs)

        with mock.patch.object(Path, "open", counted):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result)
        self.assertEqual(result["unfinished_worktrees"], [])
        self.assertEqual(opened, [ledger])

    def test_recent_clock_follows_admin_stat(self):
        """The listing can update the index after stop began."""
        path = self.add_linked_worktree()
        (path / "dirty").touch()
        admin = checkpoint_tree._gitdir(path, self.root / ".git")
        now = int(time.time()) + 60
        os.utime(admin / "index", (now, now))
        original = Path.stat
        sampled = False

        def stat(item, *args, **kwargs):
            """Advance the clock when the evaluator observes the new index."""
            nonlocal sampled
            info = original(item, *args, **kwargs)
            if item == admin / "index":
                sampled = True
            return info

        with (
            mock.patch.object(Path, "stat", stat),
            mock.patch.object(time, "time", side_effect=lambda: now if sampled else now - 60),
        ):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(result["unfinished_worktrees"][0]["path"], str(path.resolve()))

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
        """An uncommitted public file in a pushed worktree is unfinished work."""
        self.add_remote()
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
        """A worktree no session recorded as its own stays out of the stop."""
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        result = self.observe_as_session([])
        self.assertFalse(result["due"])
        self.assertEqual(result.get("unfinished_worktrees", []), [])

    def test_stop_owned_worktree_blocks_as_today(self):
        """A worktree the session recorded keeps the stop due."""
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        result = self.observe_as_session([path])
        self.assertTrue(result["due"])
        self.assertEqual(result["unfinished_worktrees"][0]["path"], str(path.resolve()))
        self.assertNotIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, result["unfinished_worktrees"][0]["reasons"])

    def test_gate_pid_reused_by_other_process_is_not_skipped(self):
        self.assertFalse(checkpoint_tree._live_gate_pid(os.getpid()))
        path = self.root / ".standards/worktrees" / f"gate-{os.getpid()}-1"
        self.assertEqual(checkpoint_tree._gate_scratch_pid(path, {self.root}), os.getpid())
        self.assertFalse(checkpoint_tree._is_gate_scratch(path, {self.root}))
        self.assertEqual(checkpoint_tree._gate_scratch_pid(path / "nested", {self.root}), os.getpid())
        self.assertIsNone(checkpoint_tree._gate_scratch_pid(path, {self.root / "foreign"}))
        self.assertIsNone(checkpoint_tree._gate_scratch_pid(path.parent / "gate-x", {self.root}))

    def test_gate_identity_needs_the_program_and_its_gate_command(self):
        """Either name of the command owns a scratch worktree; any other command line does not (#2170)."""
        reader = "_windows_argv" if os.name == "nt" else "_proc_argv"
        for argv, live in (
            (["/usr/bin/praetorctl", "gate", "run"], True),
            (["/tmp/go-build1/b001/exe/standardsctl", "gate", "run"], True),
            (["praetorctl.exe", "gate"], True),
            (["STANDARDSCTL.EXE", "gate", "run"], os.name == "nt"),
            (["Praetorctl", "gate"], os.name == "nt"),
            (["praetorctl"], False),
            (["praetorctl", "state", "gate"], False),
            (["praetorctl-old", "gate"], False),
            (["go", "gate"], False),
            ([], False),
        ):
            with self.subTest(argv=argv), patched("checkpoint", reader, return_value=argv):
                self.assertIs(checkpoint_tree._live_gate_pid(1), live)

    @unittest.skipUnless(os.name == "nt" or Path("/proc/self/stat").is_file(), "needs /proc or Windows")
    def test_gate_scratch_older_than_its_process_is_not_skipped(self):
        """A gate that got the number of an ended one does not own what that one left behind."""
        folder = self.root / ".standards/worktrees"
        now, hour, pid = time.time_ns(), 3600 * 10**9, os.getpid()
        with patched("checkpoint", "_live_gate_pid", return_value=True):
            for created, owned in ((now, True), (now + hour, True), (now - 24 * hour, False), (1, False)):
                with self.subTest(created=created):
                    path = folder / f"gate-{pid}-{created}"
                    self.assertIs(checkpoint_tree._is_gate_scratch(path, {self.root}), owned)
            unread = folder / f"gate-2147483647-{now}"
            self.assertFalse(checkpoint_tree._is_gate_scratch(unread, {self.root}))

    def test_process_start_is_read_within_the_slack(self):
        """A child started now carries this moment; the bound holds on either side of the slack."""
        reader = "_read_windows_process" if os.name == "nt" else "_proc_start_ns"
        slack = checkpoint_tree.GATE_START_SLACK_NS
        self.assertEqual(slack, 0 if os.name == "nt" else 2 * 10**9)
        for start, ran in ((100, True), (100 + slack, True), (101 + slack, False), (0, False)):
            with self.subTest(start=start), patched("checkpoint", reader, return_value=start):
                self.assertIs(checkpoint_tree._started_by(1, 100), ran)
        if os.name != "nt" and not Path("/proc/self/stat").is_file():
            return
        before = time.time_ns()
        with subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE) as child:
            try:
                self.assertTrue(checkpoint_tree._started_by(child.pid, time.time_ns()))
                self.assertFalse(checkpoint_tree._started_by(child.pid, before - 4 * 10**9))
            finally:
                child.communicate(b"\n", timeout=30)

    @unittest.skipUnless(os.name == "nt", "reads a command line from Windows")
    def test_windows_command_line_is_read_and_bounded(self):
        """Another process's arguments arrive split; an unused pid or one over the bound has none."""
        words = ["-c", "import sys; sys.stdin.read()", "two words", "gr\u00fcn"]
        with subprocess.Popen([sys.executable, *words], stdin=subprocess.PIPE) as child:
            try:
                self.assertEqual(checkpoint_tree._windows_argv(child.pid)[1:], words)
                with patched("checkpoint", "MAX_GATE_CMDLINE", 16):
                    self.assertEqual(checkpoint_tree._windows_argv(child.pid), [])
            finally:
                child.stdin.close()
                child.wait(timeout=30)
        self.assertEqual(checkpoint_tree._windows_argv(2147483647), [])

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
        with mock.patch.dict(os.environ, {checkpoint_base.SESSION_ENV: session_hash}):
            result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        self.assertIn("gate owner pid 2147483647 is not a live praetorctl gate run",
                      result["unfinished_worktrees"][0]["reasons"])

    def test_stop_no_session_variable_names_ownership_unknown(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(checkpoint_base.SESSION_ENV, None)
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
        """A branch whose change landed by squash is finished."""
        # A train or squash merge lands the change under another commit: the branch keeps commits
        # on no remote and has no pull request of its own head, yet nothing of it is unfinished.
        self.add_remote()
        path = self.commit_orphan("landed\n", "unit")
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
        self.add_remote()
        path = self.commit_orphan("landed\n", "unit")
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

    def test_stop_merged_pr_nul_base_does_not_hide_later_landing(self):
        """A NUL in an earlier merged base is refused before git and does not hide a later base that landed."""
        self.landed_elsewhere(base_line="landed\n")
        # A set of marks can visit either base first. Pass the bad mark first to
        # reproduce the failure deterministically while keeping real content checks.
        marks = [("MERGED", "1" * 40, "a\x00b"), ("MERGED", "2" * 40, "controller")]
        path = self.external_paths[-1]
        with patched("checkpoint", "_git", wraps=checkpoint._git) as calls:
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            self.assertTrue(checkpoint_landed._landed_by_pull_request(path, CONFIG, marks, budget))
        self.assertTrue(any("refs/heads/controller" in call.args for call in calls.call_args_list))
        self.assertFalse(any("a\x00b" in arg for call in calls.call_args_list for arg in call.args[1:]))

    def test_invalid_merged_bases_do_not_hide_later_landing(self):
        """Git rejects literal shorthand and control characters before the landed base."""
        self.landed_elsewhere(base_line="landed\n")
        for bad in ("missing@{upstream}", "bad\rname", "bad\x1bname", "bad\x7fname", "bad\nname"):
            marks = [("MERGED", "1" * 40, bad), ("MERGED", "2" * 40, "controller")]
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            # Run inside a repository so Git would try to resolve upstream shorthand.
            with (
                self.subTest(bad=ascii(bad)),
                patched("checkpoint", "__file__", str(self.root / "checkpoint.py")),
                mock.patch.dict(os.environ, git_fixture_env(), clear=True),
            ):
                self.assertFalse(git_accepts(bad))
                self.assertTrue(
                    checkpoint_landed._landed_by_pull_request(self.external_paths[-1], CONFIG, marks, budget)
                )
        self.assertTrue(checkpoint_base._valid_ref_name("a\x80b"))

    def test_merged_base_name_check_timeout_keeps_stop_due(self):
        """A name check that times out leaves the worktree unfinished."""
        self.landed_elsewhere(base_line="landed\n")
        spawn = common_process._spawn_bounded

        def timeout_controller(args, *rest):
            """Time out only the name check of the merged base."""
            if args == ["git", "check-ref-format", "refs/heads/controller"]:
                raise subprocess.TimeoutExpired(args, 5)
            return spawn(args, *rest)

        with patched("common", "_spawn_bounded", side_effect=timeout_controller) as run:
            result, _ = self.observe_worktrees(open_prs=[self.merged_row("1" * 40)])
        self.assertIn(["git", "check-ref-format", "refs/heads/controller"],
                      [call.args[0] for call in run.call_args_list])
        self.assertTrue(result["due"])
        self.assertEqual(result["unfinished_worktrees"][0]["branch"], "checkpoint/orphan")

    def test_file_named_like_the_head_commit_is_no_revision(self):
        """A file named like a commit ID does not make the revision ambiguous."""
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        (self.root / head).write_text("a path, not a commit\n")
        result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertNotIn("error", result)
        self.assertEqual(checkpoint_base._rev_list_count(self.root, head), 0)

    def test_unencodable_merged_base_does_not_hide_later_landing(self):
        """A base that cannot be encoded is skipped; the next merged base still proves the landing."""
        self.landed_elsewhere(base_line="landed\n")
        marks = [("MERGED", "1" * 40, "\ud800"), ("MERGED", "2" * 40, "controller")]
        budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
        with patched("checkpoint", "_git", wraps=checkpoint._git) as calls:
            self.assertTrue(
                checkpoint_landed._landed_by_pull_request(
                    self.external_paths[-1], CONFIG, marks, budget
                )
            )
        self.assertFalse(any("\ud800" in arg for call in calls.call_args_list for arg in call.args[1:]))

    def test_unencodable_policy_names_refused_by_field(self):
        """A configured name that cannot be encoded is refused and named by its field."""
        for field in ("remote", "base"):
            with self.subTest(field=field):
                self.write_config(dict(CONFIG, **{field: "\ud800"}))
                result = checkpoint.inspect_checkpoint(self.root, "tool")
                self.assertEqual(
                    result["error"], f"checkpoint {field} is not a valid Git name"
                )

    def test_landing_requires_exact_tracking_ref_even_with_shadow_tag(self):
        """A tag named like the tracking ref is no proof; Git compares object IDs only."""
        cfg = dict(CONFIG, base="1.0+build")
        ref = "refs/remotes/origin/1.0+build"
        (self.root / "new.txt").write_text("unpublished\n")
        git(self.root, "add", "new.txt")
        git(self.root, "commit", "-q", "-m", "unpublished")
        git(self.root, "update-ref", "refs/tags/" + ref, "HEAD")
        budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
        for target, landed in ((None, False), ("main", False), ("HEAD", True)):
            with self.subTest(target=target):
                if target:
                    git(self.root, "update-ref", ref, target)
                with patched(
                    "checkpoint", "_git", wraps=checkpoint._git
                ) as calls:
                    self.assertEqual(
                        checkpoint_landed._content_in_base(self.root, cfg, budget), landed
                    )
                for call in calls.call_args_list:
                    if call.args[1] in {"merge-base", "diff", "read-tree", "apply"}:
                        self.assertNotIn(ref, call.args)
                        self.assertNotIn("HEAD", call.args)

    def test_base_without_common_history_does_not_hide_a_landing(self):
        """Merged bases are judged one by one: an unrelated one is no match, a failing Git is no proof."""
        self.landed_elsewhere(base_line="landed\n")
        path = self.external_paths[-1]
        orphan = git(path, "commit-tree", "-m", "unrelated", "HEAD^{tree}").stdout.decode().strip()
        git(path, "update-ref", "refs/remotes/origin/release/\u00e9", orphan)
        marks = [("MERGED", "1" * 40, "release/\u00e9"), ("MERGED", "2" * 40, "controller")]
        for order in (marks, marks[::-1]):
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            self.assertTrue(checkpoint_landed._landed_by_pull_request(path, CONFIG, order, budget))
        budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
        self.assertFalse(checkpoint_landed._landed_by_pull_request(path, CONFIG, marks[:1], budget))
        real = checkpoint._git

        def broken(root, *args, **kwargs):
            """Fail merge-base the way a damaged repository does."""
            if args[0] == "merge-base":
                return subprocess.CompletedProcess(args, 128, b"", b"fatal: bad object\n")
            return real(root, *args, **kwargs)

        with patched("checkpoint", "_git", side_effect=broken):
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            self.assertFalse(checkpoint_landed._landed_by_pull_request(path, CONFIG, marks[1:], budget))

    def test_fetch_during_the_pull_request_check_is_not_verified(self):
        """A tracking ref that moves between the counts leaves the worktree unfinished."""
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        branch = checkpoint._branch(self.root)
        later = git(self.root, "commit-tree", "-p", head, "-m", "later", "HEAD^{tree}").stdout.decode().strip()
        for moved in (branch, "main"):
            for name in (branch, "main"):
                git(self.root, "update-ref", f"refs/remotes/origin/{name}", head)
            real = checkpoint_base._rev_list_count

            def fetch(path, *refs, moved=moved, **kwargs):
                """Move one tracking ref while the commits are counted."""
                git(self.root, "update-ref", f"refs/remotes/origin/{moved}", later)
                return real(path, *refs, **kwargs)

            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            cfg = dict(CONFIG, remote="origin", base="main")
            self.assertFalse(checkpoint_tree._worktree_base_ahead(self.root, cfg, budget))
            with (
                self.subTest(moved=moved),
                patched("checkpoint", "_rev_list_count", side_effect=fetch),
                self.assertRaisesRegex(checkpoint.CheckpointError, "moved during the worktree check"),
            ):
                checkpoint_tree._worktree_base_ahead(self.root, cfg, budget)

    def test_head_moved_after_its_merged_pull_request_matched_is_no_proof(self):
        """A merged pull request proves the HEAD it carried, not a commit made after the match."""
        head, marks = "1" * 40, [("MERGED", "1" * 40, "controller")]
        budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
        for answers, landed in (([head, head], True), ([head, "2" * 40], False)):
            with patched("checkpoint", "_resolve_ref", side_effect=answers):
                self.assertIs(checkpoint_landed._landed_by_pull_request(self.root, CONFIG, marks, budget), landed)

    def test_base_moved_during_the_landing_check_is_no_proof(self):
        """A fetched revert of the landed change leaves the worktree unfinished."""
        self.landed_elsewhere(base_line="landed\n")
        path, real = self.external_paths[-1], checkpoint_landed._reverse_applies
        ref = "refs/remotes/origin/controller"
        landed = git(path, "rev-parse", ref).stdout.decode().strip()
        marks = [("MERGED", "2" * 40, "controller")]

        def fetch(*args):
            """Move the tracking ref while the landing patch is being checked."""
            git(path, "update-ref", ref, f"{landed}~1")
            return real(*args)

        with patched("checkpoint", "_reverse_applies", side_effect=fetch) as late:
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            self.assertFalse(checkpoint_landed._landed_by_pull_request(path, CONFIG, marks, budget))
        late.assert_called_once()

    def test_commit_made_during_the_landing_check_is_no_proof(self):
        """The proof covers the commit it read; a newer HEAD leaves the worktree unfinished."""
        self.landed_elsewhere(base_line="landed\n")
        path, real = self.external_paths[-1], checkpoint_landed._reverse_applies
        marks = [("MERGED", "2" * 40, "controller")]

        def advance(*args):
            """Commit while the landing patch is being checked."""
            (path / "late.txt").write_text("late\n", encoding="utf-8")
            git(path, "add", "late.txt")
            git(path, "commit", "-q", "-m", "late")
            return real(*args)

        budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
        self.assertTrue(checkpoint_landed._landed_by_pull_request(path, CONFIG, marks, budget))
        with patched("checkpoint", "_reverse_applies", side_effect=advance) as late:
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            self.assertFalse(checkpoint_landed._landed_by_pull_request(path, CONFIG, marks, budget))
        late.assert_called_once()

    def test_first_diff_exhausts_budget_and_stops_judgement(self):
        """A first diff that uses the whole budget ends the judgement, with or without an error."""
        for command_error in (False, True):
            with self.subTest(command_error=command_error):
                self.check_first_diff_expiry(command_error)

    def check_first_diff_expiry(self, command_error):
        """Judge a worktree whose first diff takes all the time there is."""
        calls = []

        def slow_git(args, *, timeout, capture_result=False, **kwargs):
            """Spend the whole timeout of every call."""
            calls.append((args[1], timeout))
            clock.return_value += timeout
            if command_error:
                raise common.HookError("git diff timed out")
            return b""

        with mock.patch.object(time, "monotonic", return_value=100) as clock:
            self.check_exhausted_budget(slow_git, 0.25)
        self.assertEqual(calls, [("diff", 0.25)])

    def test_landing_diff_expiry_does_not_start_commit_count(self):
        """Once the landing diff has used the budget no further Git call starts."""
        calls = []

        def slow_git(args, *, timeout, capture_result=False, **kwargs):
            """Answer every reader at once and spend the timeout of the landing diff."""
            calls.append(args[1])
            if args[1] == "diff" and "--binary" in args:
                clock.return_value += timeout
            if args[1] in {"show-ref", "rev-parse", "merge-base"}:
                oid = b"a" * 40 + b"\n"
                return (
                    subprocess.CompletedProcess(args, 0, oid, b"")
                    if capture_result
                    else oid
                )
            return b"0\n" if args[1] == "rev-list" else b""

        with mock.patch.object(time, "monotonic", return_value=100) as clock:
            self.check_exhausted_budget(slow_git, 0.5)
        self.assertEqual(calls[-1], "diff")
        self.assertNotIn("rev-list", calls)

    def test_traced_invalid_base_does_not_hide_later_landing(self):
        """Trace output does not turn an invalid base into a failure."""
        self.landed_elsewhere(base_line="landed\n")
        marks = [("MERGED", "1" * 40, "controller..main"), ("MERGED", "2" * 40, "controller")]
        with mock.patch.dict(os.environ, dict(git_fixture_env(), GIT_TRACE="1"), clear=True):
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            path = self.external_paths[-1]
            self.assertTrue(checkpoint_landed._landed_by_pull_request(path, CONFIG, marks, budget))

    def test_expired_merged_base_budget_starts_no_git(self):
        """An expired budget starts no process."""
        marks = [("MERGED", "1" * 40, "controller")]
        with patched("common", "_spawn_bounded") as spawn:
            budget = common.HookBudget(0)
            with self.assertRaisesRegex(
                checkpoint._BudgetExhausted, "budget exhausted"
            ):
                checkpoint_landed._landed_by_pull_request(self.root, CONFIG, marks, budget)
            spawn.assert_not_called()

    def test_reverse_patch_draws_from_same_budget_with_per_command_cap(self):
        """Each step gets the smaller of its own cap and the time left."""
        calls = []

        def git_step(args, *, timeout, capture_result=False, **kwargs):
            calls.append((args[1], timeout))
            clock.return_value += timeout - 0.125
            return b""

        with (
            mock.patch.object(time, "monotonic", return_value=100) as clock,
            patched("checkpoint", "run_bounded", git_step),
        ):
            cap = checkpoint_base.LANDED_CHECK_TIMEOUT
            budget = common.HookBudget(cap + 0.25)
            self.assertTrue(checkpoint_landed._reverse_applies(self.root, "base", b"patch", budget))
        self.assertEqual(calls, [("read-tree", cap), ("apply", 0.375)])

    def test_merged_base_spends_only_remaining_worktree_time(self):
        """Simulate a slow diff returning success exactly at expiry after the PR read."""
        entry = {"branch": "topic", "path": str(self.root)}
        reasons = ["1 commit(s) not on any remote"]
        marks = [("MERGED", "1" * 40, "1.0+build"), ("MERGED", "2" * 40, "controller")]
        calls = []

        def listing(root, cfg, branches, deadline):
            clock.return_value = deadline - 0.5
            return {"topic": marks}, ""

        def slow_git(args, *, timeout, capture_result=False, **kwargs):
            calls.append((args[1], timeout))
            if args[1] == "merge-base":
                clock.return_value += 0.25
            if capture_result:
                value = b"" if args[1] == "check-ref-format" else b"0" * 40 + b"\n"
                return subprocess.CompletedProcess(args, 0, value, b"")
            if args[1] == "diff":
                clock.return_value += timeout
                return b""
            return b"0" * 40 + b"\n"

        judged = ([(entry, reasons)], [(entry, reasons, "landed")])
        with (
            mock.patch.object(time, "monotonic", return_value=100) as clock,
            patched("checkpoint", "_git_common_dir", return_value=self.root),
            patched("checkpoint", "_recent_unnamed_worktrees", return_value=([], [])),
            patched("checkpoint", "_judge_worktree_candidates", return_value=judged),
            patched("checkpoint", "_pull_request_states", side_effect=listing),
            patched("checkpoint", "run_bounded", slow_git),
        ):
            unfinished, _, _ = checkpoint._unfinished_worktree_records(self.root, CONFIG)
        self.assertEqual(
            calls,
            [
                ("show-ref", 0.5),
                ("check-ref-format", 0.5),
                ("show-ref", 0.5),
                ("merge-base", 0.5),
                ("diff", 0.25),
            ],
        )
        self.assertEqual(clock.return_value, 100 + checkpoint.WORKTREE_CHECK_BUDGET)
        self.assertEqual(unfinished, [(entry, reasons)])
        self.assertIn("not on any remote", reasons[0])
        self.assertIn("budget exhausted", reasons[1])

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
        """A detached head is unfinished without a pull request lookup."""
        # A detached HEAD names no branch, so a lookup could only run a second unfiltered
        # listing and spend a probe (review-1695-checkpoint-r1 finding 1).
        self.add_remote()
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
        """Landed branches spend none of the bounded lookups."""
        # Three local-only branches and one pushed branch whose merged pull request is older
        # than the listing: the pushed branch is probed first and passes, as before the landed
        # lookup existed (review-1695-checkpoint-r1 finding 2).
        self.add_remote()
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
        original, probed = checkpoint_base._run, []

        def fake_run(argv, root, **kwargs):
            if argv[:3] == ["gh", "pr", "list"]:
                if "--head" not in argv:
                    return b"[]"
                branch = argv[argv.index("--head") + 1]
                probed.append(branch)
                rows = [{"headRefName": branch, "state": "MERGED"}] if branch == "checkpoint/pushed" else []
                return json.dumps(rows).encode()
            return original(argv, root, **kwargs)

        with patched("checkpoint", "_run", side_effect=fake_run):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertEqual(probed[0], "checkpoint/pushed")
        flagged = {item["branch"] for item in result.get("unfinished_worktrees", [])}
        self.assertNotIn("checkpoint/pushed", flagged)
        self.assertEqual(flagged, {f"checkpoint/local-{i}" for i in range(3)})

    def test_stop_merged_pr_base_outside_ref_names_is_not_read(self):
        # Boundary: an invalid base never reaches a ref lookup, and the worktree
        # stays judged; a listing row whose head or base is no string is malformed.
        self.landed_elsewhere(base_line="landed\n")
        for base in ("../controller", "-controller", "", "controller..main", "controller//main"):
            result, calls = self.observe_worktrees(open_prs=[self.merged_row("2" * 40, base)])
            self.assertTrue(result["due"], base)
            # Only git's own name check reads it (_valid_ref_name); no other git call does.
            git_args = [" ".join(call) for call in calls if call[0] == "git" and "check-ref-format" not in call]
            self.assertFalse(base and any(base in args for args in git_args), base)
        for field, value in (("baseRefName", 7), ("headRefOid", None)):
            row = {"headRefName": "x", "state": "MERGED", field: value}
            with self.assertRaises(checkpoint.CheckpointError, msg=field):
                checkpoint_landed._pull_request_rows(json.dumps([row]), "listing")

    def test_stop_worktree_commit_without_remote_blocks(self):
        path = self.add_linked_worktree()
        (path / "new.txt").write_text("commit\n")
        git(path, "add", "new.txt")
        git(path, "commit", "-q", "-m", "unpublished")
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        self.assertIn("commit", " ".join(result["unfinished_worktrees"][0]["reasons"]))

    def test_stop_pushed_ahead_branch_without_pr_blocks_but_merged_pr_passes(self):
        """A pushed branch needs an open or merged pull request."""
        self.add_remote()
        self.publish_orphan()
        result, _ = self.observe_worktrees()
        self.assertTrue(result["due"])
        for state in ("OPEN", "MERGED"):
            result, _ = self.observe_worktrees(
                open_prs=[{"headRefName": "checkpoint/orphan", "state": state}]
            )
            self.assertFalse(result["due"], state)

    def test_stop_worktree_gh_failure_is_unverified_unfinished(self):
        """A failing lookup leaves the branch unverified, never finished."""
        self.add_remote()
        self.publish_orphan()
        result, _ = self.observe_worktrees(fail_gh=True)
        self.assertTrue(result["due"])
        self.assertEqual(result.get("unfinished_worktrees", []), [])
        self.assertEqual(len(result["actions"]), 1)
        self.assertIn("fake gh unavailable", result["actions"][0])
        self.assertIn("1", result["actions"][0])
        self.assertEqual(result.get("pull_request_check_skipped"), "fake gh unavailable")

    def test_stop_worktree_pr_listing_retry_succeeds_without_unfinished_record(self):
        """The listing is tried again before a branch counts as unfinished."""
        self.add_remote()
        self.publish_orphan()
        attempts = [0]
        original = checkpoint_base._run

        def fake_run(argv, root, **kwargs):
            if argv[:3] == ["gh", "pr", "list"] and "--head" not in argv:
                attempts[0] += 1
                if attempts[0] < 3:
                    raise checkpoint.CheckpointError("transient listing failure")
                return json.dumps([{"headRefName": "checkpoint/orphan", "state": "MERGED"}]).encode()
            return original(argv, root, **kwargs)

        with patched("checkpoint", "_run", side_effect=fake_run), mock.patch.object(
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
        """One listing failure is named once for all branches it leaves open."""
        self.add_remote()
        for i in range(4):
            path = self.add_linked_worktree(f"checkpoint/orphan-{i}")
            (path / f"new-{i}.txt").write_text(f"commit {i}\n")
            git(path, "add", f"new-{i}.txt")
            git(path, "commit", "-q", "-m", f"published {i}")
            git(path, "push", "-q", "-u", "origin", f"checkpoint/orphan-{i}")
            git(path, "fetch", "-q", "origin")
        original = checkpoint_base._run

        def fake_run(argv, root, **kwargs):
            if argv[:3] == ["gh", "pr", "list"] and "--head" not in argv:
                raise checkpoint.CheckpointError("listing failed permanently")
            return original(argv, root, **kwargs)

        with patched("checkpoint", "_run", side_effect=fake_run), mock.patch.object(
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

    PACED = "checkpoint command timed out after 8 s: gh pr list"

    def stop_with_listing(self, answer):
        """Inspect the stop event; the pull request listing answers with rows or fails with a text."""
        original = checkpoint_base._run

        def fake(argv, root, **kwargs):
            """Answer the forge call, run every other command."""
            if argv[:3] != ["gh", "pr", "list"]:
                return original(argv, root, **kwargs)
            if isinstance(answer, str):
                raise checkpoint.CheckpointError(answer)
            return json.dumps(answer).encode()

        with patched("checkpoint", "_run", side_effect=fake), mock.patch.object(checkpoint.time, "sleep"):
            return checkpoint.inspect_checkpoint(self.root, "stop")

    def test_failed_lookup_names_the_branch_and_the_row_it_asks_for_settles_it(self):
        """The action names the branch and the cause; that name in OPEN.md is the way out it promises."""
        self.add_remote()
        self.publish_orphan()
        paced = self.stop_with_listing(self.PACED)
        dead = self.stop_with_listing("gh: could not resolve host")
        self.assertEqual(len(paced["actions"]), 1)
        self.assertIn("1 pushed branch(es) unverified: checkpoint/orphan;", paced["actions"][0])
        self.assertIn("slow or paces requests", paced["actions"][0])
        self.assertIn("no answer from the forge", dead["actions"][0])
        named = paced["actions"][0].split("unverified: ")[1].split(";")[0]
        ledger = self.root / ".workingdir" / "OPEN.md"
        ledger.parent.mkdir(exist_ok=True)
        ledger.write_text(f"- [ ] unit-1 | branch {named} | next: retry the lookup\n")
        self.assertEqual(self.stop_with_listing(self.PACED)["actions"], [])

    def test_failed_lookup_names_the_branches_that_fit_and_counts_the_rest(self):
        """A long list stays within the action, control characters do not reach it, and other names stand as they are."""
        action = checkpoint._unverified_action(["a", "prüfung", 'c"d', "e\n", "f"], "x" * 5000)
        self.assertIn('5 pushed branch(es) unverified: a, prüfung, c"d, e\\n, f;', action)
        many = checkpoint._unverified_action([f"checkpoint/{n:03}" + "x" * 80 for n in range(9)], "")
        self.assertIn("checkpoint/004", many)
        self.assertIn(" and 4 more;", many)
        self.assertEqual(len(action), common.MAX_ACTION_LENGTH)
        hidden = "checkpoint/" + "\u200b" * 80
        escaped = checkpoint._unverified_action([hidden + "/" + "\u200b" * 80, "checkpoint/other"], "")
        self.assertIn("unverified: checkpoint/" + r"\u200b" * 31 + ", checkpoint/other; retry", escaped)

    def test_an_older_lookup_that_ends_later_undoes_nothing(self):
        """The lookup that began last counts, in whatever order two sessions write."""
        entry = {"branch": "checkpoint/orphan", "HEAD": "a" * 40}
        pushed, now = [(entry, [], "pushed")], time.time_ns()
        folder = self.root / ".git"

        def seen(*states):
            """Begin one lookup for each state, the first one last, end them in the order given, and ask."""
            for age in range(len(states)):
                checkpoint_landed._claim_pulls((folder, now - age), pushed)
            for age, state in enumerate(states):
                checkpoint_landed._remember_pulls((folder, now - age), CONFIG, pushed, {entry["branch"]: {state}})
            return checkpoint_landed._still_known(folder, CONFIG, entry)

        self.assertFalse(seen("CLOSED", "OPEN"))
        now += 10
        self.assertTrue(seen("OPEN", "CLOSED"))
        now += 10
        self.assertTrue(seen("MERGED"))
        self.assertEqual(len(list((folder / "praetor-checkpoint" / "pulls").glob("*.json"))), 1)

    def test_an_older_lookup_cannot_write_after_a_newer_one_that_could_not(self):
        """The newer lookup finds no pull request and its write fails; the older one, which saw it open, ends later."""
        entry = {"branch": "checkpoint/orphan", "HEAD": "a" * 40}
        pushed, now = [(entry, [], "pushed")], time.time_ns()
        folder = self.root / ".git"
        records = folder / "praetor-checkpoint" / "pulls"
        for failure in (OSError("full"), ValueError("bound")):
            older, newer = (folder, now), (folder, now + 5)
            now += 10
            checkpoint_landed._claim_pulls(older, pushed)
            checkpoint_landed._claim_pulls(newer, pushed)
            with patched("checkpoint", "_fill_claim", side_effect=failure):
                checkpoint_landed._remember_pulls(newer, CONFIG, pushed, {entry["branch"]: set()})
            checkpoint_landed._remember_pulls(older, CONFIG, pushed, {entry["branch"]: {"OPEN"}})
            self.assertFalse(checkpoint_landed._still_known(folder, CONFIG, entry))
            self.assertEqual([file.stat().st_size for file in records.glob("*.json")], [0])

    def test_a_claim_made_behind_a_newer_completed_lookup_is_given_up(self):
        """The older lookup took its time first and makes its claim only after the newer one ended without a record."""
        entry = {"branch": "checkpoint/orphan", "HEAD": "a" * 40}
        pushed, now, folder = [(entry, [], "pushed")], time.time_ns(), self.root / ".git"
        older, newer = (folder, now), (folder, now + 5)
        checkpoint_landed._claim_pulls(newer, pushed)
        with patched("checkpoint", "_fill_claim", side_effect=OSError("full")):
            checkpoint_landed._remember_pulls(newer, CONFIG, pushed, {entry["branch"]: set()})
        checkpoint_landed._claim_pulls(older, pushed)
        checkpoint_landed._remember_pulls(older, CONFIG, pushed, {entry["branch"]: {"OPEN"}})
        self.assertFalse(checkpoint_landed._still_known(folder, CONFIG, entry))

    def test_of_two_lookups_of_one_moment_the_one_without_a_pull_request_counts(self):
        """Two processes read the same clock value, and claim and end in every order; one saw the pull request open."""
        entry = {"branch": "checkpoint/orphan", "HEAD": "a" * 40}
        pushed, now, states = [(entry, [], "pushed")], time.time_ns(), {"OPEN": {"OPEN"}, "none": set()}

        def run(step, pid, *more):
            """One step of the lookup that has pid."""
            with mock.patch("os.getpid", return_value=pid):
                step((self.root / ".git", now), *more)

        orders = ([0, 1, 2, 3], [0, 1, 3, 2], [1, 0, 2, 3], [1, 0, 3, 2], [0, 2, 1, 3], [1, 3, 0, 2])
        for pids in ((1001, 1002), (1002, 1001), (999, 1000), (1000, 999)):
            for order in orders:
                now += 10
                for number in order:
                    pid, seen = pids[number % 2], ("OPEN", "none")[number % 2]
                    if number < 2:
                        run(checkpoint_landed._claim_pulls, pid, pushed)
                    else:
                        run(checkpoint_landed._remember_pulls, pid, CONFIG, pushed, {entry["branch"]: states[seen]})
                with self.subTest(pids=pids, order=order):
                    self.assertFalse(checkpoint_landed._still_known(self.root / ".git", CONFIG, entry))

    def test_stop_checks_that_overlap_report_the_branch_as_unverified(self):
        """The older check makes its claim only after a newer one found no pull request and could not write that."""
        self.add_remote()
        self.publish_orphan()
        original, rows = checkpoint_landed._claim_pulls, [{"headRefName": "checkpoint/orphan", "state": "OPEN"}]
        newer = []

        def late(memory, candidates):
            """Let a whole newer check run between the start of the older one and its claim."""
            if not newer:
                newer.append(True)
                with patched("checkpoint", "_fill_claim", side_effect=OSError("full")):
                    self.stop_with_listing([])
            original(memory, candidates)

        with patched("checkpoint", "_claim_pulls", side_effect=late):
            self.assertEqual(self.stop_with_listing(rows)["actions"], [])
        self.assertIn("1 pushed branch(es) unverified: checkpoint/orphan;", self.stop_with_listing(self.PACED)["actions"][0])

    def test_a_record_that_a_newer_read_removes_meanwhile_gives_way_to_that_one(self):
        """The file is gone when it is opened, and the newer one stands in its place."""
        entry = {"branch": "checkpoint/orphan", "HEAD": "a" * 40}
        pushed, now, folder = [(entry, [], "pushed")], time.time_ns(), self.root / ".git"

        def read(moment, state):
            """One completed lookup."""
            checkpoint_landed._claim_pulls((folder, moment), pushed)
            checkpoint_landed._remember_pulls((folder, moment), CONFIG, pushed, {entry["branch"]: state})

        for newer, known in (({"OPEN"}, True), (set(), False)):
            now += 10
            read(now, {"OPEN"})
            filled, started = checkpoint_landed._is_filled, []

            def late(file, newer=newer, filled=filled, started=started):
                """Choose the older file, and let the newer read end behind that."""
                answer = filled(file)
                if not started:
                    started.append(True)
                    read(now + 5, newer)
                return answer

            with patched("checkpoint", "_is_filled", side_effect=late):
                self.assertEqual(checkpoint_landed._still_known(folder, CONFIG, entry), known)

    def test_a_branch_is_settled_by_the_form_the_action_shows(self):
        """A name that is too long or does not print is copied from the action into OPEN.md."""
        for branch in ("checkpoint/" + "x" * 230, "checkpoint/a\u200bb", "checkpoint/plain"):
            shown = checkpoint._unverified_action([branch], "").split("unverified: ")[1].split(";")[0]
            entry = {"branch": branch, "path": "/tmp/elsewhere"}
            for text, held in ((f"- [ ] unit | branch {shown} | next: retry\n", True), (f"- [ ] unit | branch {shown}x\n", False), ("", False)):
                with self.subTest(branch=branch, text=text):
                    self.assertEqual(checkpoint_tree._named_worktree(checkpoint_tree._open_worktrees(text), entry), held)

    def test_a_lookup_makes_its_file_before_it_asks(self):
        """A file made behind the answer would come after a newer lookup has removed the older ones."""
        self.add_remote()
        self.publish_orphan()
        original, seen = checkpoint_base._run, []

        def fake(argv, root, **kwargs):
            """Note the files that are there when the forge is asked."""
            if argv[:3] != ["gh", "pr", "list"]:
                return original(argv, root, **kwargs)
            seen.append([file.stat().st_size for file in (self.root / ".git" / "praetor-checkpoint" / "pulls").glob("*.json")])
            return json.dumps([{"headRefName": "checkpoint/orphan", "state": "OPEN"}]).encode()

        with patched("checkpoint", "_run", side_effect=fake):
            self.assertEqual(checkpoint.inspect_checkpoint(self.root, "stop")["actions"], [])
        self.assertEqual(seen, [[0]])

    def test_a_completed_lookup_removes_any_number_of_older_files(self):
        """Files that killed lookups left do not keep an older record, and one that goes meanwhile hides no other."""
        entry = {"branch": "checkpoint/orphan", "HEAD": "a" * 40}
        pushed, now, folder = [(entry, [], "pushed")], time.time_ns(), self.root / ".git"
        checkpoint_landed._claim_pulls((folder, now), pushed)
        checkpoint_landed._remember_pulls((folder, now), CONFIG, pushed, {entry["branch"]: {"OPEN"}})
        for age in range(1, 251):
            checkpoint_landed._claim_pulls((folder, now + age), pushed)
        gone = folder / "praetor-checkpoint" / "pulls" / "gone.json"
        listed = list(gone.parent.glob("*.json"))
        with mock.patch.object(Path, "glob", return_value=[gone, *listed]):
            self.assertTrue(checkpoint_landed._still_known(folder, CONFIG, entry))
        last = (folder, now + 300)
        checkpoint_landed._claim_pulls(last, pushed)
        with patched("checkpoint", "_fill_claim", side_effect=OSError("full")):
            checkpoint_landed._remember_pulls(last, CONFIG, pushed, {entry["branch"]: set()})
        self.assertFalse(checkpoint_landed._still_known(folder, CONFIG, entry))
        self.assertEqual(len(list(gone.parent.glob("*.json"))), 1)

    def test_a_lookup_without_an_answer_undoes_nothing(self):
        """A running or a failed newer lookup leaves the last completed read, and the failed one no file."""
        entry = {"branch": "checkpoint/orphan", "HEAD": "a" * 40}
        pushed, now = [(entry, [], "pushed")], time.time_ns()
        folder = self.root / ".git"
        checkpoint_landed._claim_pulls((folder, now), pushed)
        checkpoint_landed._remember_pulls((folder, now), CONFIG, pushed, {entry["branch"]: {"OPEN"}})
        for states in ({}, {entry["branch"]: {"UNVERIFIED"}}):
            checkpoint_landed._claim_pulls((folder, now + 1), pushed)
            self.assertTrue(checkpoint_landed._still_known(folder, CONFIG, entry))
            checkpoint_landed._remember_pulls((folder, now + 1), CONFIG, pushed, states)
            self.assertTrue(checkpoint_landed._still_known(folder, CONFIG, entry))
            self.assertEqual(len(list((folder / "praetor-checkpoint" / "pulls").glob("*.json"))), 1)

    def test_failed_lookup_reuses_a_completed_read_of_the_same_head_alone(self):
        """A pull request read once stands for a day while the branch keeps its head."""
        self.add_remote()
        path = self.publish_orphan()
        rows = [{"headRefName": "checkpoint/orphan", "state": "OPEN"}]
        self.assertEqual(self.stop_with_listing(rows)["actions"], [])
        self.assertEqual(self.stop_with_listing(self.PACED)["actions"], [])
        (memory,) = (self.root / ".git" / "praetor-checkpoint" / "pulls").glob("*.json")
        kept = json.loads(memory.read_text())
        now = kept[3]
        for change in (now - checkpoint_base.PULL_REQUEST_MEMORY - 60, now + 3600, 10**400, "1", None):
            memory.write_text(json.dumps([*kept[:3], change]))
            self.assertEqual(len(self.stop_with_listing(self.PACED)["actions"]), 1, change)
        for text in (json.dumps(["other/repo", *kept[1:]]), "[1]", "{", json.dumps([kept[0], "other", *kept[2:]])):
            memory.write_text(text)
            self.assertEqual(len(self.stop_with_listing(self.PACED)["actions"]), 1, text)
        memory.write_text(json.dumps(kept))
        self.assertEqual(self.stop_with_listing(self.PACED)["actions"], [])
        (path / "new.txt").write_text("changed\n")
        git(path, "commit", "-q", "-am", "second")
        git(path, "push", "-q", "origin", "checkpoint/orphan")
        self.assertEqual(len(self.stop_with_listing(self.PACED)["actions"]), 1)

    def test_a_branch_without_a_pull_request_is_never_remembered(self):
        """A missing pull request stays due, and one that was closed is forgotten."""
        self.add_remote()
        self.publish_orphan()
        rows = [{"headRefName": "checkpoint/orphan", "state": "OPEN"}]
        for answer in ([dict(rows[0], state="CLOSED")], []):
            self.assertEqual(self.stop_with_listing(rows)["actions"], [])
            self.assertIn("no open or merged pull request", self.stop_with_listing(answer)["actions"][0])
            self.assertEqual(len(self.stop_with_listing(self.PACED)["actions"]), 1, answer)

    def test_a_record_that_cannot_be_written_is_removed(self):
        """An earlier answer never outlives a newer one that could not be kept."""
        self.add_remote()
        self.publish_orphan()
        rows = [{"headRefName": "checkpoint/orphan", "state": "OPEN"}]
        self.assertEqual(self.stop_with_listing(rows)["actions"], [])
        folder = self.root / ".git" / "praetor-checkpoint" / "pulls"
        stale = folder / "0.json"
        stale.write_text("[]")
        os.utime(stale, (1, 1))
        with patched("checkpoint", "_fill_claim", side_effect=OSError("full")):
            self.assertEqual(self.stop_with_listing([dict(rows[0], state="MERGED")])["actions"], [])
        self.assertEqual([file.stat().st_size for file in folder.glob("*.json")], [0])
        self.assertEqual(len(self.stop_with_listing(self.PACED)["actions"]), 1)

    def test_failed_lookup_reads_the_cause_behind_the_exit_status(self):
        """gh names its reason on standard error alone; the action says it in words of its own."""
        for said, wanted in (
            ("HTTP 429: You have exceeded a secondary rate limit", "slow or paces requests"),
            ("To get started with GitHub CLI, please run:  gh auth login", "gh is not signed in"),
            ("error connecting to example.invalid", "no answer from the forge"),
        ):
            script = f"import sys; sys.stderr.write({said!r}); sys.exit(1)"
            with patched("checkpoint", "_pull_request_argv", side_effect=lambda *_: [sys.executable, "-c", script]), \
                    mock.patch.object(checkpoint.time, "sleep"):
                states, cause = checkpoint_landed._list_pull_requests(self.root, CONFIG, time.monotonic() + 60)
            self.assertIsNone(states)
            action = checkpoint._unverified_action(["checkpoint/x"], cause)
            self.assertIn(wanted, action)
            self.assertNotIn("example.invalid", action)
        self.assertIn("time of this check ran out", checkpoint._unverified_action(["x"], checkpoint_base.BUDGET_REASON))

    def test_the_listing_gets_more_time_with_each_try(self):
        """A slow forge gets three tries of growing length."""
        asked = []

        def fake(_argv, _root, **kwargs):
            """Note the limit and time out."""
            asked.append(kwargs["timeout"])
            raise checkpoint.CheckpointError(self.PACED)

        with patched("checkpoint", "_run", side_effect=fake), mock.patch.object(checkpoint.time, "sleep"):
            checkpoint_landed._list_pull_requests(self.root, CONFIG, time.monotonic() + 60)
        self.assertEqual(asked, [2, 4, 8])

    def test_a_target_branch_needs_no_pull_request_and_an_unpushed_one_still_stops(self):
        """target_branches names the branches pull requests merge into, beside base."""
        self.add_remote()
        path = self.publish_orphan()
        self.assertEqual(len(self.stop_with_listing([])["actions"]), 1)
        self.write_config(dict(CONFIG, target_branches=["checkpoint/orphan"]))
        git(self.root, "commit", "-q", "-am", "name the target branch")
        self.assertEqual(self.stop_with_listing([])["actions"], [])
        self.assertEqual(self.stop_with_listing(self.PACED)["actions"], [])
        (path / "new.txt").write_text("changed\n")
        git(path, "commit", "-q", "-am", "second")
        self.assertIn("not on any remote", self.stop_with_listing([])["actions"][0])
        for bad in ("main", [""], ["a..b"], [1], [f"b{n}" for n in range(17)]):
            self.write_config(dict(CONFIG, target_branches=bad))
            self.assertIn("target_branches", checkpoint.inspect_checkpoint(self.root, "stop")["error"])

    def test_target_branches_follow_the_rules_of_the_other_policy_names(self):
        """One spelling for one branch, and a disabled policy that no unanswered check stops.

        Escaped bytes are a spelling of a name where Git names are bytes. Windows names are text,
        so they are refused there; POSIX off stands for it on every platform.
        """
        def settled(*names):
            """The names a policy keeps."""
            policy = dict(CONFIG, target_branches=list(names))
            checkpoint_policy._validate_target_branches(policy)
            return policy["target_branches"]

        self.assertEqual(settled("checkpoint/é", "release"), ["checkpoint/é", "release"])
        if checkpoint_base.POSIX:
            self.assertEqual(settled("checkpoint/\udcc3\udca9", "release"), ["checkpoint/é", "release"])
        with patched("checkpoint", "POSIX", False), \
                self.assertRaisesRegex(checkpoint.CheckpointError, "valid branch names"):
            settled("checkpoint/\udcc3\udca9", "release")
        with patched("checkpoint", "_valid_ref_name", side_effect=checkpoint.CheckpointError("no answer")):
            checkpoint_policy._validate_target_branches(dict(CONFIG, enabled=False, target_branches=["release"]))
            with self.assertRaisesRegex(checkpoint.CheckpointError, "no answer"):
                checkpoint_policy._validate_target_branches(dict(CONFIG, enabled=True, target_branches=["release"]))

    def test_stop_worktree_pr_listing_spent_deadline_no_retry_sleep(self):
        cfg = {"enabled": True, "repository": "acme/demo"}
        with patched(
            "checkpoint",
            "_run",
            side_effect=checkpoint.CheckpointError("listing deadline error"),
        ), mock.patch.object(checkpoint.time, "sleep") as sleep_mock:
            states, error = checkpoint_landed._list_pull_requests(
                self.root, cfg, deadline=time.monotonic() + 0.5
            )
        self.assertFalse(any(call.args and call.args[0] in (1, 2) for call in sleep_mock.call_args_list))
        self.assertIsNone(states)
        self.assertEqual(error, "listing deadline error")

    def test_stop_worktree_probe_failure_keeps_unverified_unfinished(self):
        """A failing single lookup keeps its branch unverified and due."""
        self.add_remote()
        self.publish_orphan()
        original = checkpoint_base._run

        def fake_run(argv, root, **kwargs):
            if argv[:3] == ["gh", "pr", "list"]:
                if "--head" in argv:
                    raise checkpoint.CheckpointError("probe failure")
                return b"[]"
            return original(argv, root, **kwargs)

        with patched("checkpoint", "_run", side_effect=fake_run):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
        self.assertTrue(result["due"])
        self.assertEqual(len(result["unfinished_worktrees"]), 1)
        self.assertIn("pull request state not verified", " ".join(result["unfinished_worktrees"][0]["reasons"]))

    def test_stop_old_worktree_admin_is_not_judged(self):
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        gitdir = Path(git(path, "rev-parse", "--absolute-git-dir").stdout.decode().strip())
        old = time.time() - checkpoint_base.WORKTREE_ACTIVITY_WINDOW - 10
        for item in (gitdir / "HEAD", gitdir / "index", gitdir / "logs" / "HEAD", gitdir):
            if item.exists():
                os.utime(item, (old, old))
        result, _ = self.observe_worktrees()
        self.assertFalse(result["due"])

    def test_stop_clean_remote_equal_worktree_is_not_due_and_root_is_omitted(self):
        """A worktree equal to its remote is finished and the root is not listed."""
        self.add_remote()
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

    def test_protected_base_keeps_trailing_nonbreaking_space(self):
        """A trailing U+00A0 belongs to the branch name, so the base stays protected."""
        name = "checkpoint/release\u00a0"
        git(self.root, "switch", "-q", "-c", name)
        self.write_config(dict(CONFIG, base=name))
        self.check_protected_branch(name)

    @unittest.skipUnless(os.name == "posix", "requires POSIX byte arguments")
    def test_protected_base_matches_in_either_json_spelling(self):
        """The surrogate-escaped bytes of a name are the name: both spellings protect the same branch."""
        name = "checkpoint/\u00e9"
        git(self.root, "switch", "-q", "-c", name)
        for base in (name, "checkpoint/\udcc3\udca9"):
            with self.subTest(base=ascii(base)):
                self.write_config(dict(CONFIG, base=base))
                self.check_protected_branch(name)

    @unittest.skipUnless(os.name == "posix", "requires POSIX byte arguments")
    def test_current_branch_preserves_non_utf8_bytes(self):
        """A branch name that is no UTF-8 is read back unchanged."""
        name = os.fsdecode(b"checkpoint/release-\xff")
        # macOS refuses a file of that name, so only HEAD holds it, as on an unborn branch.
        git(self.root, "symbolic-ref", "HEAD", f"refs/heads/{name}")
        self.assertEqual(checkpoint._branch(self.root), name)

    @unittest.skipUnless(os.name == "posix", "requires POSIX byte arguments")
    def test_failed_fixture_command_shows_non_utf8_text(self):
        """A fixture command that fails on such a name reports Git's message, not a decoding error."""
        with self.assertRaisesRegex(AssertionError, r"missing-(\\xff|\\377)"):
            git(self.root, "switch", "-q", os.fsdecode(b"missing-\xff"))

    def test_current_branch_ignores_ambiguous_short_name(self):
        """A tag of the same name does not change the current branch."""
        git(self.root, "update-ref", "refs/tags/checkpoint/test", "HEAD")
        self.assertEqual(checkpoint._branch(self.root), "checkpoint/test")

    def test_text_readers_keep_whitespace_and_reject_truncation(self):
        """Only Git's final newline is removed; a cut or repeated record is refused."""
        with patched("checkpoint", "_git", return_value=b" address \n"):
            self.assertEqual(checkpoint._remote_url(self.root, "origin"), " address ")
        path = self.root / "folder \u00a0"
        with patched(
            "checkpoint", "_git", return_value=os.fsencode(path) + b"\n"
        ):
            self.assertEqual(checkpoint._git_common_dir(self.root), path.resolve())
        for raw in (b"", b"address", b"address\n\n", b"a\0b\n"):
            with (
                self.subTest(raw=raw),
                patched("checkpoint", "_git", return_value=raw),
                self.assertRaisesRegex(
                    checkpoint.CheckpointError, "git remote get-url"
                ),
            ):
                checkpoint._remote_url(self.root, "origin")

    def test_show_ref_failure_is_not_an_unborn_head(self):
        """A failing show-ref is an error, not a repository without commits."""
        failed = subprocess.CompletedProcess([], 128, b"", b"fatal: bad config\n")
        with (
            patched("checkpoint", "_git", return_value=failed),
            self.assertRaisesRegex(
                checkpoint.CheckpointError, "git show-ref exited 128"
            ),
        ):
            checkpoint._verified_head(self.root)

    def test_malformed_git_scalar_answers_are_refused(self):
        """Object IDs, counts and flags must have Git's exact form."""
        for raw in (b" " + b"a" * 40 + b"\n", b"a" * 40, b"A" * 64 + b"\n", b""):

            def answer(args, *, capture_result=False, value=raw, **kwargs):
                """Return the malformed answer in the form the caller asked for."""
                return (
                    subprocess.CompletedProcess(args, 0, value, b"")
                    if capture_result
                    else value
                )

            with (
                self.subTest(oid=raw),
                patched("checkpoint", "run_bounded", answer),
                self.assertRaisesRegex(checkpoint.CheckpointError, "git show-ref"),
            ):
                checkpoint._verified_head(self.root)
        for raw in (b"+1\n", b" 1\n", b"1\n\n", b"1", b"1_0\n", b"9" * 5000 + b"\n"):
            with (
                self.subTest(count=raw),
                patched("checkpoint", "_git", return_value=raw),
                self.assertRaisesRegex(checkpoint.CheckpointError, "git rev-list"),
            ):
                checkpoint_base._rev_list_count(self.root, "--remotes")
        for raw in (b"false \n", b"false", b"FALSE\n", b"0\n"):
            with (
                self.subTest(flag=raw),
                patched("checkpoint", "_git", side_effect=[b"", raw]),
                self.assertRaisesRegex(checkpoint.CheckpointError, "git rev-parse"),
            ):
                checkpoint._branch_publication(self.root, "a" * 40, "b" * 40)
        for raw in (b"1 0\n", b"1\t0", b"1\t0\n\n", b"1\t+0\n"):
            with (
                self.subTest(pair=raw),
                patched(
                    "checkpoint", "_git", side_effect=[b"", b"false\n", raw]
                ),
                self.assertRaisesRegex(checkpoint.CheckpointError, "git rev-list"),
            ):
                checkpoint._branch_publication(self.root, "a" * 40, "b" * 40)

    def test_protected_branch_is_error_when_due(self):
        git(self.root, "switch", "-q", "main")
        (self.root / "public.txt").write_text("change\n")
        result = checkpoint.inspect_checkpoint(self.root, "tool")
        self.assertEqual(result["publication_status"], "error")
        self.assertIn("protected", result["error"])

    def test_publish_false_does_not_query_network(self):
        (self.root / "public.txt").write_text("change\n")
        original = checkpoint_base._run
        calls = []

        def capture(argv, root, **kwargs):
            calls.append(argv)
            return original(argv, root, **kwargs)

        with patched("checkpoint", "_run", capture):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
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
        """A commit the live remote lacks asks for a push."""
        git(self.root, "remote", "add", "origin", "https://github.com/acme/demo.git")
        self.write_config({**CONFIG, "publish": True, "require_pr": False})
        _, base = self.commit_ahead()
        result = self.inspect_with({("git", "ls-remote"): f"{base}\trefs/heads/main\n"})
        self.assertEqual(result["publication_status"], "due_push")
        self.assertFalse(result["commit_due"])
        self.assertTrue(result["due"])
        self.assertEqual(result["actions"], [checkpoint_base.PUSH_ACTION])

    def test_clean_pushed_exact_pr_is_present(self):
        """A pull request on the exact pushed head satisfies the publication."""
        git(self.root, "remote", "add", "origin", "git@github.com:acme/demo.git")
        self.write_config({**CONFIG, "publish": True})
        (self.root / "ahead.txt").write_text("ahead\n")
        head, base = self.commit_ahead()
        pull_request = {"number": 7, "url": "https://github.com/acme/demo/pull/7",
                        "isDraft": True, "headRefOid": head,
                        "headRefName": "checkpoint/test", "baseRefName": "main"}
        result = self.inspect_with({
            ("git", "ls-remote"): f"{head}\trefs/heads/checkpoint/test\n{base}\trefs/heads/main\n",
            ("gh", "pr"): json.dumps([pull_request]),
        })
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
        original = checkpoint_base._run
        before = git(self.root, "show-ref").stdout

        def fake(argv, root, **kwargs):
            if argv[:2] == ["git", "ls-remote"]:
                branch_line = f"{remote}\trefs/heads/checkpoint/test\n" if remote else ""
                return f"{base}\trefs/heads/main\n{branch_line}".encode()
            if argv[:2] == ["gh", "pr"]:
                self.fail("PR lookup is disabled in this fixture")
            return original(argv, root, **kwargs)

        with patched("checkpoint", "_run", side_effect=fake):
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
                self.assertEqual(checkpoint_base.PUSH_ACTION in result["actions"], status == "due_push")
                if status in {"remote_ahead", "diverged"}:
                    self.assertIn("reconcile", " ".join(result["actions"]))

    def test_remote_movement_is_visible_even_without_commits_above_base(self):
        head, _ = self.publication_fixture()
        ahead = self.remote_commit("remote-future", head)
        result = self.observe_remote(head, ahead)
        self.assertEqual(result["publication_status"], "remote_ahead", result)
        self.assertTrue(result["due"])
        self.assertNotIn(checkpoint_base.PUSH_ACTION, result["actions"])
        self.assertEqual(self.observe_remote(head, None)["publication_status"], "not_ahead")
        self.assertEqual(self.observe_remote(head, head)["publication_status"], "not_ahead")

    def test_missing_remote_object_and_shallow_history_require_review(self):
        head, base = self.publication_fixture()
        result = self.observe_remote(base, "f" * 40)
        self.assertEqual(result["publication_status"], "error", result)
        self.assertIn("live branch object is unavailable", result["error"])
        self.assertNotIn(checkpoint_base.PUSH_ACTION, result["actions"])
        (self.root / ".git" / "shallow").write_text(head + "\n")
        result = self.observe_remote(base, base)
        self.assertEqual(result["publication_status"], "error", result)
        self.assertIn("shallow", result["error"])
        self.assertNotIn(checkpoint_base.PUSH_ACTION, result["actions"])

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
        original = checkpoint_base._run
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
            with self.subTest(prs=prs), patched("checkpoint", "_run", side_effect=fake):
                result = checkpoint.inspect_checkpoint(self.root, "stop")
                self.assertEqual(result["publication_status"], status)
                if status == "due_draft_pr":
                    self.assertTrue(result["due"])
                    self.assertEqual(result["actions"], [checkpoint_base.PR_ACTION])
        def denied(argv, root, **kwargs):
            if "ls-remote" in argv:
                raise checkpoint.CheckpointError("authentication failed")
            return original(argv, root, **kwargs)
        with patched("checkpoint", "_run", side_effect=denied):
            self.assertIn("authentication failed", checkpoint.inspect_checkpoint(self.root, "stop")["error"])

    def test_remote_ref_and_object_validation(self):
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        for raw in (b"malformed\n", f"{head}\trefs/heads/main\n".encode() * 2):
            with patched("checkpoint", "_git", return_value=raw):
                with self.assertRaises(checkpoint.CheckpointError):
                    checkpoint._remote_refs(self.root, CONFIG, "checkpoint/test")
        with patched("checkpoint", "_remote_url", return_value="https://github.com/acme/demo"), \
                patched("checkpoint", "_remote_refs", return_value=(
                    {"refs/heads/main": "f" * 40}, "refs/heads/checkpoint/test", "refs/heads/main")):
            with self.assertRaisesRegex(checkpoint.CheckpointError, "fetch the configured remote"):
                checkpoint._publication(self.root, CONFIG, "checkpoint/test", head)
        self.assertIsNotNone(checkpoint_base.OID.fullmatch("a" * 64))
        self.assertIsNone(checkpoint_base.OID.fullmatch("a" * 41))

    def test_remote_refs_preserve_git_name_bytes(self):
        """Git advertises non-ASCII whitespace as part of the name."""
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        for name in ("\u00a0release", "release\u2028next"):
            with self.subTest(name=name), mock.patch.dict(os.environ, git_fixture_env(), clear=True):
                git(self.root, "branch", name)
                cfg = dict(CONFIG, base=name, remote=".")
                refs, branch, base = checkpoint._remote_refs(self.root, cfg, "checkpoint/test")
                self.assertEqual(base, "refs/heads/" + name)
                self.assertEqual(refs, {branch: head, base: head})

    @unittest.skipUnless(os.name == "posix", "requires POSIX byte arguments")
    def test_remote_refs_preserve_non_utf8_bytes(self):
        """A remote branch name that is no UTF-8 still matches the configured base."""
        oid = b"a" * 40
        cfg = dict(CONFIG, base="release-\udcff")
        raw = oid + b"\trefs/heads/release-\xff\n"
        with patched("checkpoint", "_git", return_value=raw):
            refs, _, base = checkpoint._remote_refs(self.root, cfg, "topic")
        self.assertEqual(refs[base], oid.decode())

    def test_remote_refs_require_git_delimiters_and_exact_oids(self):
        """A listing with another delimiter, a bad ID or a repeated ref is refused."""
        oid, ref = b"a" * 64, b"refs/heads/main"
        record = oid + b"\t" + ref + b"\n"
        for raw in (oid + b" " + ref + b"\n", oid + b"\t\t" + ref + b"\n",
                    b"z" * 40 + b"\t" + ref + b"\n", record * 2, record + b"\n",
                    record[:-1], record.replace(b"main", b"other")):
            with self.subTest(raw=raw), patched("checkpoint", "_git", return_value=raw):
                with self.assertRaises(checkpoint.CheckpointError):
                    checkpoint._remote_refs(self.root, CONFIG, "topic")
        tail = oid + b"\trefs/heads/archive/refs/heads/main\n"
        for raw, expected in ((b"", {}), (record, {"refs/heads/main": oid.decode()}), (tail, {}),
                              (tail + record, {"refs/heads/main": oid.decode()})):
            with patched("checkpoint", "_git", return_value=raw):
                self.assertEqual(checkpoint._remote_refs(self.root, CONFIG, "topic")[0], expected)

    def test_remote_refs_skip_names_that_only_end_like_the_request(self):
        """Git itself answers a request with every ref whose name ends in it."""
        git(self.root, "branch", "archive/refs/heads/main", "HEAD")
        cfg = dict(CONFIG, remote=str(self.root), base="main")
        self.assertIn(b"refs/heads/archive/refs/heads/main\n",
                      git(self.root, "ls-remote", "--heads", ".", "refs/heads/main").stdout)
        refs, _, base = checkpoint._remote_refs(self.root, cfg, "topic")
        self.assertEqual(list(refs), [base])

    def test_remote_refs_keep_a_requested_name_that_ends_like_the_other(self):
        """The tail rule never drops the branch or base itself, whichever one ends in the other."""
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        nested = "checkpoint/refs/heads/main"
        for name in (nested, "archive/refs/heads/main"):
            git(self.root, "branch", name, "HEAD")
        for branch, base in ((nested, "main"), ("main", nested)):
            with self.subTest(branch=branch, base=base):
                cfg = dict(CONFIG, remote=str(self.root), base=base)
                refs, branch_ref, base_ref = checkpoint._remote_refs(self.root, cfg, branch)
                self.assertEqual(refs, {branch_ref: head, base_ref: head})
                status, _ = checkpoint._branch_publication(self.root, head, refs.get(branch_ref))
                self.assertNotEqual(status, "due_push")

    def test_remote_refs_refuse_a_record_with_two_tabs(self):
        """A malformed record is no tail match, although its text ends like a request."""
        raw = b"1" * 40 + b"\trefs/heads/a\tb/refs/heads/main\n"
        with (
            patched("checkpoint", "_git", return_value=raw),
            self.assertRaisesRegex(checkpoint.CheckpointError, "malformed"),
        ):
            checkpoint._remote_refs(self.root, dict(CONFIG, base="main"), "topic")

    def test_remote_refs_refuse_a_requested_name_twice(self):
        """A repeated exact record is refused, also where the names end in each other."""
        nested, oid = b"refs/heads/checkpoint/refs/heads/main", b"1" * 40
        raw = b"".join(oid + b"\t" + name + b"\n" for name in (nested, b"refs/heads/main", nested))
        with (
            patched("checkpoint", "_git", return_value=raw),
            self.assertRaisesRegex(checkpoint.CheckpointError, "duplicate refs"),
        ):
            checkpoint._remote_refs(self.root, dict(CONFIG, base="main"), "checkpoint/refs/heads/main")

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
        original = checkpoint_base._run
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

        with patched("checkpoint", "_run", side_effect=fake):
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
                self.assertNotIn(checkpoint_base.PUSH_ACTION, result["actions"])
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

    DRAFT_NOTE = {"title": checkpoint_base.DRAFT_GATE_TITLE, "message": checkpoint_base.DRAFT_GATE_MESSAGE}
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
        other_message = {**self.DRAFT_NOTE, "message": checkpoint_base.DRAFT_GATE_MESSAGE + " "}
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
        at_bound = self.check_runs(("gate", [self.EXIT_NOTE] * (checkpoint_base.MAX_DRAFT_ANNOTATIONS - 1)
                                    + [self.DRAFT_NOTE]))
        result = self.observe_review(head, base, [failed], annotations=at_bound)
        self.assertEqual(result["review_status"], "draft_pending", result)
        over = self.check_runs(("gate", [self.DRAFT_NOTE] * (checkpoint_base.MAX_DRAFT_ANNOTATIONS + 1)))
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
        valid = self.observe_review(head, base, [passed] * (checkpoint_base.MAX_CHECKS - 1))
        self.assertEqual(valid["review_status"], "passed", valid)
        invalid = (None, {}, [passed] * checkpoint_base.MAX_CHECKS, [None],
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
        original = checkpoint_base._run
        cases = ((head, "base_current"), (base, "base_local_ahead"),
                 (future, "base_remote_ahead"), (fork, "base_diverged"))
        for remote, status in cases:
            def fake(argv, root, **kwargs):
                if argv[:2] == ["git", "ls-remote"]:
                    return f"{remote}\trefs/heads/main\n".encode()
                if argv[:2] == ["gh", "pr"]:
                    self.fail("base reconciliation must not query or create a PR")
                return original(argv, root, **kwargs)
            with self.subTest(status=status), patched("checkpoint", "_run", side_effect=fake):
                result = checkpoint.inspect_checkpoint(self.root, "stop")
                self.assertEqual(result["publication_status"], status, result)
                self.assertEqual(result["due"], status != "base_current")
                self.assertNotIn(checkpoint_base.PUSH_ACTION, result["actions"])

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


class ConfigValueTests(unittest.TestCase):
    """The reader of one `git config --null` value."""

    def test_multiline_credential_helper_is_a_value(self):
        """Git returns a helper of several lines whole; unset and empty stay apart from it."""
        with tempfile.TemporaryDirectory() as root, mock.patch.dict(os.environ, git_fixture_env(), clear=True):
            git(root, "init", "-q")

            def read():
                """Ask Git the way the transport check does."""
                return checkpoint_base._config_value(
                    checkpoint._git(root, "config", "--null", "--get", "credential.helper", ref_check=True))

            self.assertIsNone(read())
            for value in ("", "store", "!f() {\n  echo username=x\n}; f"):
                git(root, "config", "credential.helper", value)
                self.assertEqual(read(), value.encode())

    def test_malformed_config_answers_are_refused(self):
        """A cut value, two values or a failing Git are errors, not a missing helper."""
        for code, out, err in ((0, b"store", b""), (0, b"", b""), (0, b"a\0b\0", b""), (1, b"", b"fatal\n"), (128, b"", b"fatal\n")):
            with self.subTest(code=code, out=out), self.assertRaises(checkpoint.CheckpointError):
                checkpoint_base._config_value(subprocess.CompletedProcess([], code, out, err))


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

        with mock.patch.object(checkpoint_base.os, "open", counted_open):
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
        checkpoint_policy.DESCRIPTOR_RELATIVE,
        "this platform has no descriptor-relative opens; its reader is the checked one",
    )
    def test_positive_relative_reader_closes_each_component_and_the_policy(self):
        result, opened = self.read(checkpoint_policy._policy_bytes_relative)
        self.assertEqual(result, json.dumps(CONFIG).encode())
        self.assertEqual(len(opened), len(checkpoint_policy.POLICY_PARTS) + 2)

    @unittest.skipUnless(
        checkpoint_policy.DESCRIPTOR_RELATIVE,
        "this platform has no descriptor-relative opens; its reader is the checked one",
    )
    def test_negative_a_failing_later_open_closes_every_earlier_descriptor(self):
        for fail_at in range(1, len(checkpoint_policy.POLICY_PARTS) + 2):
            with self.subTest(fail_at=fail_at):
                result, opened = self.read(checkpoint_policy._policy_bytes_relative, fail_at=fail_at)
                self.assertIsInstance(result, PermissionError)
                self.assertEqual(len(opened), fail_at)

    def test_boundary_a_policy_that_cannot_be_wrapped_or_found_leaves_nothing_open(self):
        readers = [checkpoint_policy._policy_bytes_checked]
        if checkpoint_policy.DESCRIPTOR_RELATIVE:
            readers.append(checkpoint_policy._policy_bytes_relative)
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
        self.assertEqual(checkpoint_policy._policy_bytes_checked(self.root), json.dumps(CONFIG).encode())

    def test_negative_links_and_misplaced_components_are_refused(self):
        outside = self.root / "outside.json"
        outside.write_bytes(json.dumps(CONFIG).encode())
        self.policy.unlink()
        self.policy.symlink_to(outside)
        with self.assertRaises(OSError):
            checkpoint_policy._policy_bytes_checked(self.root)
        self.policy.unlink()
        relocated = self.root / "relocated"
        self.agent.rename(relocated)
        self.agent.symlink_to(relocated, target_is_directory=True)
        with self.assertRaises(OSError):
            checkpoint_policy._policy_bytes_checked(self.root)
        self.agent.unlink()
        self.agent.write_text("not a directory")
        with self.assertRaises(NotADirectoryError):
            checkpoint_policy._policy_bytes_checked(self.root)

    def test_boundary_absence_size_and_replacement(self):
        self.policy.write_bytes(b" " * checkpoint.MAX_OUTPUT)
        self.assertEqual(len(checkpoint_policy._policy_bytes_checked(self.root)), checkpoint.MAX_OUTPUT)
        self.policy.write_bytes(b" " * (checkpoint.MAX_OUTPUT + 1))
        with self.assertRaisesRegex(checkpoint.CheckpointError, "regular file"):
            checkpoint_policy._policy_bytes_checked(self.root)
        other = os.stat(self.root)
        with mock.patch.object(checkpoint_base.os, "fstat", return_value=other):
            with self.assertRaisesRegex(checkpoint.CheckpointError, "replaced"):
                checkpoint_policy._policy_bytes_checked(self.root)
        self.policy.unlink()
        self.assertIsNone(checkpoint_policy._policy_bytes_checked(self.root))
        self.assertIsNone(checkpoint_policy._policy_bytes_checked(self.root / "absent"))


# The statements that set the time limit of the worktree listing, as source. A change to one of them shows
# here under any condition; a run shows a limit only under the environment it runs with. A limit added in
# another place can stay unseen by both. It makes a slow listing end as unverified, never as verified.
LISTING_LIMIT = {
    "calls": [
        "_recent_unnamed_worktrees: "
        "listed = common.listed_worktrees(root, budget, cap=WORKTREE_CHECK_BUDGET)"
    ],
    "ceiling": ["WORKTREE_CHECK_BUDGET = 22"],
    "child": ["budget.timeout(cap)"],
    "rebound": [],
    "deadlines": [
        "__init__: self.expires = time.monotonic() + seconds",
        "_bounded_worktree_records: budget.expires = deadline",
        "_bounded_worktree_records: budget.expires = min(deadline - STABILITY_RESERVE, "
        "time.monotonic() + WORKTREE_CHECK_BUDGET - 2 * common.CHECKPOINT_GRACE)",
        "charge_startup: self.expires = min(self.expires, now + remaining - reserve)",
    ],
}


# The names that carry the limit, by function on the path.
LISTING_NAMES = {
    "_recent_unnamed_worktrees": {"budget"},
    "listed_worktrees": {"budget", "cap"},
    "run_bounded": {"timeout"},
}


def bundle_source(family):
    """Return the text of the script family names, followed by the text of its modules."""
    texts = [(Path(__file__).parent / f"{name}.py").read_text(encoding="utf-8") for name in FAMILIES[family]]
    return "\n".join(texts)


def listing_limit(planner, shared):
    """Read `LISTING_LIMIT` off the sources of checkpoint.py and common.py with their modules. A
    statement counts with the innermost function around it; `rebound` names a function on the path that sets one of its limit names again."""
    found = {key: [] for key in LISTING_LIMIT}
    for source in (planner, shared):
        tree = ast.parse(source)
        functions = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)]
        settings = (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.NamedExpr)
        for node in (item for item in ast.walk(tree) if isinstance(item, settings)):
            line = ast.unparse(node)
            around = [item for item in functions if item.lineno <= node.lineno <= item.end_lineno]
            owner = max(around, key=lambda item: item.lineno).name if around else "<module>"
            stored = (item for item in ast.walk(node) if isinstance(getattr(item, "ctx", None), ast.Store))
            targets = [ast.unparse(item) for item in stored]
            if any(target.endswith(".expires") for target in targets):
                found["deadlines"].append(f"{owner}: {line}")
            if "WORKTREE_CHECK_BUDGET" in targets:
                found["ceiling"].append(line)
            if LISTING_NAMES.get(owner, set()) & set(targets):
                found["rebound"].append(f"{owner}: {line}")
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
        if source is planner:
            named = [node for node in calls if ast.unparse(node.func).endswith("listed_worktrees")]
            for function in functions:
                found["calls"] += [f"{function.name}: {ast.unparse(line)}" for line in function.body
                                   if any(node in named for node in ast.walk(line))]
        else:
            listing = next(node for node in functions if node.name == "listed_worktrees")
            for node in ast.walk(listing):
                if isinstance(node, ast.Call) and ast.unparse(node.func) == "run_bounded":
                    found["child"] += [ast.unparse(word.value) for word in node.keywords if word.arg == "timeout"]
    return {key: sorted(lines) for key, lines in found.items()}


class ListingLimit(unittest.TestCase):
    """The stop listing takes the shared deadline and no limit of its own at the places `LISTING_LIMIT` names."""

    planner = bundle_source("checkpoint")
    shared = bundle_source("common")

    def test_listing_takes_the_shared_deadline_alone(self):
        """Positive: the shipped scripts hold the one path of the limit."""
        self.maxDiff = None
        self.assertEqual(listing_limit(self.planner, self.shared), LISTING_LIMIT)

    def test_a_limit_of_its_own_shows_under_any_condition(self):
        """Negative: a cap, a deadline or a child limit under a variable no test sets is found at those places."""
        when = 'os.environ.get("PRAETOR_UNSET_IN_EVERY_TEST")'
        cap, top = "cap=WORKTREE_CHECK_BUDGET", "class CheckpointError("
        call = "    listed = common.listed_worktrees(root, budget, cap=WORKTREE_CHECK_BUDGET)\n"
        child = "        timeout=budget.timeout(cap),\n        max_output=SESSION_INPUT_LIMIT,\n"
        bounds = '        raise HookError("invalid checkpoint process bounds")\n'
        scan = "        time.monotonic() + WORKTREE_CHECK_BUDGET - 2 * common.CHECKPOINT_GRACE,\n"
        for name, old, new in (
            ("cap", cap, f"cap=5 if {when} else WORKTREE_CHECK_BUDGET"),
            ("smaller cap", cap, "cap=11"),
            ("own budget", "worktrees(root, budget,", f"worktrees(root, HookBudget(5) if {when} else budget,"),
            ("budget set again", call, f"    if {when}:\n        budget = HookBudget(5)\n" + call),
            ("deadline moved", call, f"    if {when}:\n        budget.expires -= 5\n" + call),
            ("second call", call, f"    if {when}:\n    " + call.replace(cap, "cap=5") + call),
            ("scan ceiling", scan, scan.replace("WORKTREE", f"(5 if {when} else 0) + WORKTREE")),
            ("ceiling set again", top, f"if {when}:\n    WORKTREE_CHECK_BUDGET = 5\n\n\n" + top),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.planner.count(old), 1)
                self.assertNotEqual(listing_limit(self.planner.replace(old, new), self.shared), LISTING_LIMIT)
        for name, old, new in (
            ("child limit", child, child.replace("budget", f"5 if {when} else budget", 1)),
            ("runner limit", bounds, bounds + f"    if {when}:\n        timeout = min(timeout, 5)\n"),
        ):
            with self.subTest(name=name):
                self.assertEqual(self.shared.count(old), 1)
                self.assertNotEqual(listing_limit(self.planner, self.shared.replace(old, new)), LISTING_LIMIT)


# The top-level modules the minimal Python of the devcontainer (python3-minimal 3.14.4, image of
# 2026-10-17) imports, measured inside that image. The checkpoint bundle runs there on adoption,
# so a stdlib module it lacks (concurrent.futures and queue are two) fails every adopter's hook.
MINIMAL_PYTHON_MODULES = frozenset(
    "argparse ast contextlib errno hashlib json math os pathlib re selectors shutil signal stat"
    " subprocess sys tempfile threading time typing urllib".split()
)


def facade_patches(source):
    """Return "line: call" of every mock.patch in source that names a global of a bundle module.

    Such a patch reaches one module. `patched` reaches each one that reads the name, and refuses
    a name none reads."""
    modules = {name for family in FAMILIES.values() for name in family}
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        call, target = ast.unparse(node.func), node.args[0]
        if call.endswith("patch.object") or call in ("setattr", "mock.patch.multiple"):
            single = isinstance(target, ast.Name) and target.id in modules
        else:
            parts = str(target.value).split(".") if isinstance(target, ast.Constant) else []
            single = call.endswith("patch") and len(parts) == 2 and parts[0] in modules
        if single:
            found.append(f"{node.lineno}: {ast.unparse(node)}")
    return found


class BundlePatch(unittest.TestCase):
    """A test replaces a name of the checkpoint scripts where their code reads it."""

    def test_the_suites_patch_no_single_bundle_module(self):
        """Positive: every suite that patches the scripts does so through `patched`."""
        for path in (
            Path(__file__),
            Path(__file__).with_name("test_hooks.py"),
            Path(__file__).with_name("test_spelling.py"),
        ):
            with self.subTest(suite=path.name):
                self.assertEqual(facade_patches(path.read_text(encoding="utf-8")), [])

    def test_a_patch_on_one_module_is_found(self):
        """Negative: each form that binds a global of one bundle module is reported. Boundary: a
        patch on a module the scripts share with everyone, as common.os.replace, is not."""
        for planted in (
            'mock.patch.object(common, "run_bounded")',
            'mock.patch.object(checkpoint_base, "_git", return_value=b"")',
            'mock.patch("common.git")',
            'setattr(checkpoint, "_run", None)',
        ):
            with self.subTest(planted=planted):
                self.assertEqual(facade_patches(planted), ["1: " + ast.unparse(ast.parse(planted))])
        self.assertEqual(facade_patches('mock.patch.object(common.os, "replace")'), [])
        self.assertEqual(facade_patches('mock.patch("common.os.replace")'), [])

    def test_patched_reaches_every_reader_and_restores_it(self):
        """Positive: all modules that read a name see the one replacement, and get their own back."""
        modules = readers("checkpoint", "_git")
        self.assertGreater(len(modules), 1)
        shipped = checkpoint_base._git
        with patched("checkpoint", "_git", return_value=b"x") as replacement:
            self.assertTrue(all(module._git is replacement for module in modules))
        self.assertTrue(all(module._git is shipped for module in modules))

    def test_patched_reaches_a_name_read_as_an_attribute(self):
        """Boundary: common.py only hands CHECKPOINT_GRACE on, but the checkpoint modules read
        it there, so its binding is replaced beside the one common_session.py reads."""
        with patched("common", "CHECKPOINT_GRACE", 7):
            self.assertEqual((common.CHECKPOINT_GRACE, common_session.CHECKPOINT_GRACE), (7, 7))
        self.assertNotEqual(common.CHECKPOINT_GRACE, 7)

    def test_patched_refuses_a_name_no_module_reads(self):
        """Negative: a name the scripts only hand on, or do not have, cannot be replaced."""
        with self.assertRaisesRegex(AssertionError, "reads no_such_name"):
            with patched("common", "no_such_name"):
                self.fail("the patch was applied")
        self.assertTrue(hasattr(common_process, "run_bounded"))
        self.assertNotIn(common_process, readers("common", "run_bounded"))


class MinimalPythonBundle(unittest.TestCase):
    """The checkpoint bundle imports only modules python3-minimal provides, and runs its checks
    in parallel without concurrent.futures."""

    def bundle_imports(self, name):
        """Return the modules a bundled script imports, without the optional shlex and ctypes imports."""
        tree = ast.parse((Path(__file__).parent / name).read_text())
        # Only the optional migration hint can run without shlex, and only the command line
        # Windows gives without ctypes. Exercise both below, and still reject any
        # unconditional import of either.
        optional = {
            node.body[0]
            for node in tree.body
            if isinstance(node, ast.Try)
            and len(node.body) == 1
            and isinstance(node.body[0], ast.Import)
            and [alias.name for alias in node.body[0].names] in (["shlex"], ["ctypes"])
            and any(
                isinstance(handler.type, ast.Name)
                and handler.type.id == "ModuleNotFoundError"
                for handler in node.handlers
            )
        }
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and node not in optional:
                found |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                found.add(node.module.split(".")[0])
        return found - set(FAMILIES["checkpoint"]) - set(FAMILIES["common"])

    def test_bundle_imports_only_minimal_python_modules(self):
        for name in (f"{module}.py" for family in FAMILIES.values() for module in family):
            with self.subTest(name=name):
                extra = self.bundle_imports(name) - MINIMAL_PYTHON_MODULES
                self.assertFalse(extra, f"{name} imports modules python3-minimal lacks: {sorted(extra)}")

    def test_minimal_python_refuses_mismatch_without_unsafe_advice(self):
        """Without shlex the refusal carries no repair command."""
        path = Path(__file__).with_name("checkpoint_publication.py")
        spec = importlib.util.spec_from_file_location("minimal_publication", path)
        publication = importlib.util.module_from_spec(spec)
        with mock.patch.dict(sys.modules, {"shlex": None}):
            spec.loader.exec_module(publication)
        for remote in ("origin", "team$HOME"):
            with self.subTest(remote=remote):
                with self.assertRaises(checkpoint.CheckpointError) as failure:
                    publication._validate_remote("git@github.com:old/demo.git", "new/demo", remote)
                self.assertEqual(
                    str(failure.exception), "configured remote does not match repository"
                )

    def test_minimal_python_reads_no_windows_command_line(self):
        """Without ctypes the module loads, and a pid only Windows could name stays unproven."""
        path = Path(__file__).with_name("checkpoint_tree.py")
        spec = importlib.util.spec_from_file_location("minimal_tree", path)
        tree = importlib.util.module_from_spec(spec)
        with mock.patch.dict(sys.modules, {"ctypes": None}):
            spec.loader.exec_module(tree)
        self.assertIsNone(tree.ctypes)
        self.assertEqual(tree._windows_argv(os.getpid()), [])
        self.assertIsNone(tree._read_windows_process(os.getpid(), tree._windows_start_ns))

    def test_ordered_map_keeps_order_and_bounds_threads(self):
        seen = []
        lock = __import__("threading").Lock()

        def double(value):
            with lock:
                seen.append(__import__("threading").current_thread().name)
            return value * 2

        items = list(range(25))
        self.assertEqual(checkpoint_landed._ordered_map(double, items), [value * 2 for value in items])
        self.assertLessEqual(len(set(seen)), checkpoint_base.WORKTREE_CHECK_WORKERS)
        self.assertEqual(checkpoint_landed._ordered_map(double, []), [])

    def test_ordered_map_raises_the_first_failure(self):
        def fail_on_three(value):
            if value == 3:
                raise ValueError("three")
            return value

        with self.assertRaisesRegex(ValueError, "three"):
            checkpoint_landed._ordered_map(fail_on_three, list(range(6)))


class CapturedResult(unittest.TestCase):
    """What run_bounded hands a reader that asks for the status and both streams."""

    CHILD = "import os, sys; os.write(1, b'out'); os.write(2, b'note'); sys.exit(int(sys.argv[1]))"

    def child(self, status, **options):
        return common.run_bounded([sys.executable, "-c", self.CHILD, str(status)], **options)

    def test_positive_holds_the_status_and_both_streams(self):
        result = self.child(0, capture_result=True)
        self.assertIsInstance(result, common.ProcessResult)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"out", b"note"))

    def test_negative_a_refused_status_is_returned_to_the_reader(self):
        result = self.child(3, capture_result=True)
        self.assertEqual((result.returncode, result.stderr), (3, b"note"))

    def test_boundary_without_capture_only_an_allowed_status_returns_stdout(self):
        self.assertEqual(self.child(3, allowed=(3,)), b"out")
        with self.assertRaisesRegex(common.HookError, "exited 3; checkpoint unverified"):
            self.child(3)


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

    def test_positive_collects_both_streams(self):
        """Keep stdout and stderr distinct when both fit the limit."""
        process = self.start("import os; os.write(1, b'pass'); os.write(2, b'note')")
        self.assertEqual(common_process._bounded_output_threaded(process, 10, 8), (b"pass", b"note"))

    def test_negative_limit_and_deadline_are_raised_while_running(self):
        process = self.start("import os, time; os.write(1, b'x' * 4096); time.sleep(30)")
        with self.assertRaisesRegex(common.HookError, "byte limit"):
            common_process._bounded_output_threaded(process, 10, 1024)
        process = self.start("import time; time.sleep(30)")
        with self.assertRaisesRegex(common.HookError, "timed out"):
            common_process._bounded_output_threaded(process, 0.2, 1024)

    def test_boundary_output_exactly_at_the_limit_is_accepted(self):
        """Accept two streams that together fill the output limit exactly."""
        process = self.start("import os; os.write(1, b'x' * 512); os.write(2, b'y' * 512)")
        self.assertEqual(common_process._bounded_output_threaded(process, 10, 1024), (b"x" * 512, b"y" * 512))


if __name__ == "__main__":
    unittest.main()

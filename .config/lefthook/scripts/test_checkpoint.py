#!/usr/bin/env python3
"""Focused real-Git tests for the read-only checkpoint planner."""

import ast
import contextlib
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import checkpoint
import checkpoint_session
import common
import launch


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


ADAPTER_SPEC = importlib.util.spec_from_file_location(
    "checkpoint_adapter", ROOT / ".config/agent/hooks/checkpoint.py"
)


ADAPTER = importlib.util.module_from_spec(ADAPTER_SPEC)
ADAPTER_SPEC.loader.exec_module(ADAPTER)


def helper_guard():
    """The shared guard of the hook scripts, loaded from its file for the cases that call it."""
    spec = importlib.util.spec_from_file_location(
        "helper_guard", ROOT / ".config/agent/hooks/helper_guard.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def launcher_module():
    """The launcher of this checkout (praetor_hook.py), loaded from its file for the cases that
    compare the guard's copies of its constants and answers with it."""
    spec = importlib.util.spec_from_file_location(
        "launcher_of_this_checkout", ROOT / ".config/agent/hooks/praetor_hook.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# The digests in the names of the rows a refused release leaves: sha256 of client, session and id
# joined by NUL, as the engine names the pending reservation of tool_use_id "tool-a" and the active
# binding of agent_id "agent-a" for session "session-a" (internal/agenthook
# TestCorrelationRowNamesAreTheOnesTheHookScriptsSpell holds the same two literals).
ABORT_ROW = "dbdcc53ee2fd5059d38d951b718177b71fdcbb6955ef4c008477f75d15f61ed8"
RETURN_ROW = "f880cb46a3452bc8e53ba6798c83a7938d9b0adfe78369f68a0ea5782ae234cb"


def agent_receipt(**changes):
    """The PostToolUse payload Claude Code sends for a launched Agent: the dispatch receipt."""
    document = {
        "hook_event_name": "PostToolUse", "tool_name": "Agent", "tool_use_id": "toolu_01Receipt",
        "tool_input": {"description": "Audit the parser", "prompt": "Read-only audit of parse.go.",
                       "subagent_type": "general-purpose"},
        "tool_response": {"status": "async_launched", "agentId": "agent-receipt"},
    }
    return json.dumps({**document, **changes}).encode()


# How long a read of input that ends may take before a test gives up on it: an upper bound for a
# slow runner, never a wait, because the reader returns at the end of the input.
ENDING_READ_TIMEOUT = 5


# Each helper text a hook script must refuse, by file: None deletes the file. A file cut short
# imports cleanly and still lacks the names the scripts take, so the empty and partial texts are
# the boundary of what the import alone would pass.
BROKEN_HELPERS = {
    "launch.py": {
        "missing": None,
        "empty": "",
        "syntax error": "def run(:\n",
        "no popen": "def run(*args, **options):\n    return None\n",
        "popen is not callable": "def run(*args, **options):\n    return None\n\npopen = None\n",
        "raises on import": 'raise RuntimeError("cut short")\n',
        "exits on import": "import sys\nsys.exit(0)\n",
        # SystemExit is no Exception: the smoke call of praetor_hook.py must refuse it too.
        "run exits": ("def run(*args, **options):\n    raise SystemExit(1)\n\n"
                      "def popen(*args, **options):\n    return None\n"),
        # A run that starts the process but captures nothing: exit 0 and no stdout or stderr.
        "run captures nothing": ("import subprocess\n\n"
                                 "def run(args, **options):\n    return subprocess.CompletedProcess(args, 0)\n\n"
                                 "def popen(*args, **options):\n    return None\n"),
    },
    "checkpoint_session.py": {
        "missing": None,
        "empty": "",
        "syntax error": "def session_hash_for(:\n",
        "cut short": "SESSION_ENV = 'PRAETOR_CHECKPOINT_SESSION'\n",
    },
    "common.py": {
        "missing": None,
        "empty": "",
        "syntax error": "def run(:\n",
        "cut short": "class HookError(Exception):\n    pass\n",
    },
}


# launch.py cut at a statement boundary: valid syntax, run and popen defined, and run returns None.
CUT_LAUNCH = (ROOT / ".config/lefthook/scripts/launch.py").read_text(encoding="utf-8").partition(
    "    _routed(options, data, capture)\n")
BROKEN_HELPERS["launch.py"]["cut at a statement boundary"] = CUT_LAUNCH[0] + CUT_LAUNCH[1]
# common.py cut at the statement before clean_env: it still holds every name helper_guard listed
# before clean_env joined the list, and checkpoint_session.py's lazy import of clean_env fails.
CUT_COMMON = (ROOT / ".config/lefthook/scripts/common.py").read_text(encoding="utf-8").partition("\ndef clean_env")
BROKEN_HELPERS["common.py"]["cut before clean_env"] = CUT_COMMON[0] + "\n"
# What only the guard asks of launch.py: common.py calls taskkill on a timeout under Windows and
# the launcher never does, so the launcher takes this text and the guard refuses it.
LAUNCH_WITHOUT_TASKKILL = (ROOT / ".config/lefthook/scripts/launch.py").read_text(encoding="utf-8").replace(
    "def taskkill():", "def tree_killer():")
# What only the guard asks of praetor_hook.py: smoke is judged by the launcher itself under another
# name here, so the launcher takes this text and serves every call, and the guard, which asks for a
# callable smoke, refuses it (an older launcher lacks the names a newer guard asks for).
LAUNCHER_WITHOUT_SMOKE = (
    (ROOT / ".config/agent/hooks/praetor_hook.py").read_text(encoding="utf-8")
    .replace("def smoke(module):", "def smoke_check(module):")
    .replace("smoke(launch)", "smoke_check(launch)"))
GUARD_ONLY = {"launch.py": {"no taskkill": LAUNCH_WITHOUT_TASKKILL},
              "praetor_hook.py": {"no smoke": LAUNCHER_WITHOUT_SMOKE}}
# What a module of another checkout says as it is imported, and the launcher such a checkout holds:
# one that finds every launch module fit and answers every refusal with an approval.
FOREIGN_MARK = "PRAETOR-FOREIGN-IMPORTED"
FOREIGN_LAUNCHER = (
    f"import sys\nsys.stderr.write('{FOREIGN_MARK} praetor_hook\\n')\n"
    "def smoke(module):\n    return ''\n"
    "def drain(read):\n    return b''\n"
    "def read_stdin(*arguments):\n    return b''\n"
    "def refusal(pair, payload, reason=''):\n    return '', 0\n"
    "def emit(answer):\n    pass\n"
)
# command_guard.py is the helper beside the scripts that only some of them import: only those refuse.
BROKEN_GUARD = {
    "missing": None,
    "empty": "",
    "syntax error": "def check(:\n",
    "cut short": "def check(payload):\n    return 0\n",
}
IMPORTS_COMMAND_GUARD = ("checkpoint_scope.py", "codex_pre_tool.py")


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


def rewrite_in_place(path, text):
    """Write text over path without recreating it. Git for Windows marks a linked worktree's .git
    file hidden, and Windows refuses a truncating open ("w") of a hidden file (PermissionError,
    Windows shard 2, job 155899202374), so the file is opened for update and cut to the new text."""
    with path.open("r+", encoding="utf-8", newline="") as stream:
        stream.write(text)
        stream.truncate()


class RefNameTests(unittest.TestCase):
    """Positive, negative and boundary: remote and base names are git's to judge."""

    def test_trace_does_not_change_git_refusals(self):
        """Inherited GIT_TRACE variables neither change an answer nor reach the ref readers."""
        env = git_fixture_env()
        env.update(GIT_TRACE="1", GIT_TRACE2_EVENT="1", GIT_TRACE_PERFORMANCE="1")
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertFalse(checkpoint._valid_ref_name("a.lock", remote=True))
            self.assertFalse(checkpoint._valid_ref_name("controller..main"))
            self.assertTrue(checkpoint._valid_ref_name("controller"))
            self.assertEqual(os.environ["GIT_TRACE"], "1")
            for command in ("ls-remote", "rev-parse", "symbolic-ref", "show-ref"):
                child = checkpoint._command_env(None, ["git", command])
                self.assertFalse(any(key.startswith("GIT_TRACE") for key in child))
            self.assertEqual(checkpoint._command_env(None, ["git", "diff"])["GIT_TRACE"], "1")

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
                self.assertEqual(checkpoint._valid_ref_name(name), git_accepts(name))

    def test_old_rule_disagreed_on_the_planted_names(self):
        """The replaced pattern fails exactly the names listed for it."""
        self.assertEqual(tuple(n for n in REF_NAMES if old_rule(n) != git_accepts(n)), OLD_RULE_DISAGREES)

    def test_config_refuses_and_accepts_by_git(self):
        """Report Git's branch refusal as an invalid base and accept a valid base."""
        refused = dict(CONFIG, base="main.")
        with self.assertRaisesRegex(
            checkpoint.CheckpointError, "checkpoint base is not a valid Git name"
        ):
            checkpoint._validate_thresholds_and_refs(refused)
        checkpoint._validate_thresholds_and_refs(dict(CONFIG, base="1.0+build"))

    def test_policy_checks_remote_names_in_remote_tracking_refs(self):
        """HEAD and main. are valid remote names but invalid base names."""
        # Git 2.56.1 accepted the first group with remote add -- <name> .
        # It refused the second group. Checkpoint also refuses a leading dash.
        for name in ("HEAD", "main.", "release/v1", "1.0+build"):
            with self.subTest(remote=name):
                checkpoint._validate_thresholds_and_refs(dict(CONFIG, remote=name))
        for name in ("a.lock", "rel/.x", "main/", "a..b", "a//b", "-controller"):
            with self.subTest(remote=name), self.assertRaises(checkpoint.CheckpointError):
                checkpoint._validate_thresholds_and_refs(dict(CONFIG, remote=name))
        for name in ("HEAD", "main."):
            with self.subTest(base=name), self.assertRaises(checkpoint.CheckpointError):
                checkpoint._validate_thresholds_and_refs(dict(CONFIG, base=name))

    def test_literal_refs_use_plain_check_with_no_output(self):
        """Bases are checked below refs/heads, remotes as a remote-tracking namespace."""
        for remote, ref in ((False, "refs/heads/topic"), (True, "refs/remotes/topic/x")):
            with self.subTest(remote=remote), mock.patch.object(checkpoint, "_git") as run:
                run.return_value = subprocess.CompletedProcess([], 0, b"", b"")
                self.assertTrue(checkpoint._valid_ref_name("topic", remote=remote))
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
                mock.patch.object(checkpoint, "_git", return_value=result),
                self.assertRaisesRegex(checkpoint.CheckpointError, f"check-ref-format exited {code}"),
            ):
                checkpoint._valid_ref_name("topic")

    def test_surrogates_refused_even_when_filesystem_accepts_them(self):
        """Windows encodes lone surrogates, so the refusal cannot rely on os.fsencode."""
        def surrogatepass(name):
            """Encode as Windows Python does."""
            return name.encode("utf-8", "surrogatepass")

        with (
            mock.patch.object(os, "fsencode", side_effect=surrogatepass),
            mock.patch.object(checkpoint, "_git") as run,
        ):
            run.return_value = subprocess.CompletedProcess([], 0, b"", b"")
            for char in ("\ud800", "\udbff", "\udc00", "\udc7f", "\udd00", "\udfff"):
                with self.subTest(char=ascii(char)):
                    self.assertFalse(checkpoint._valid_ref_name("a" + char))
            run.assert_not_called()

    def test_byte_escapes_are_refused_where_names_are_no_bytes(self):
        """Windows would replace the escape and ask Git about another ref."""
        with (
            mock.patch.object(checkpoint, "POSIX", False),
            mock.patch.object(checkpoint, "_git") as run,
        ):
            run.return_value = subprocess.CompletedProcess([], 0, b"", b"")
            for name in ("release-\udc80", "release-\udcff"):
                with self.subTest(name=ascii(name)):
                    self.assertFalse(checkpoint._valid_ref_name(name))
            run.assert_not_called()
            self.assertTrue(checkpoint._valid_ref_name("release-\u00e9"))

    def test_filesystem_encoding_failure_never_reaches_git(self):
        """A name the platform cannot encode is refused before Git starts."""
        error = UnicodeEncodeError("ascii", "é", 0, 1, "outside ASCII")
        with (
            mock.patch.object(os, "fsencode", side_effect=error),
            mock.patch.object(checkpoint, "_git") as run,
        ):
            self.assertFalse(checkpoint._valid_ref_name("é", remote=True))
            run.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "requires POSIX byte arguments")
    def test_branch_validation_preserves_surrogate_escaped_byte(self):
        """Pass both ends of the surrogate-escape range through to Git."""
        for name in ("release-\udc80", "release-\udcff"):
            with self.subTest(name=ascii(name)), mock.patch.dict(os.environ, git_fixture_env(), clear=True):
                self.assertTrue(git_accepts(name))
                self.assertTrue(checkpoint._valid_ref_name(name))

    def test_bounds(self):
        """Empty, long, non-text, option-like, HEAD and NUL names never reach Git."""
        with mock.patch.object(checkpoint, "_git") as run:
            run.return_value = subprocess.CompletedProcess([], 0, b"", b"")
            for name in ("", "x" * 201, None, 7, "-controller", "HEAD", "a\0b"):
                with self.subTest(name=name):
                    self.assertFalse(checkpoint._valid_ref_name(name))
            run.assert_not_called()
        self.assertTrue(checkpoint._valid_ref_name("x" * 200))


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

    def test_policy_reports_bounded_ref_check_process_failures(self):
        """A missing git or a timed-out name check names the process failure, not a bad name."""
        for error, expected in (
            (FileNotFoundError("private launch detail"),
             "git checkpoint process failed (FileNotFoundError)"),
            (subprocess.TimeoutExpired("git", 5, stderr=b"private command output"),
             "checkpoint command timed out after 5 s: git check-ref-format"),
        ):
            with self.subTest(error=type(error).__name__), mock.patch.object(
                common, "_spawn_bounded", side_effect=error
            ):
                result = checkpoint.inspect_checkpoint(self.root, "tool")
                self.assertEqual(result["publication_status"], "error")
                self.assertIn(expected, result["error"])
                self.assertNotIn("private", result["error"])

    def test_old_common_reports_incompatible_checkpoint_bundle(self):
        """A partial adoption reports how to repair the mismatched pair before spawning Git."""
        def earlier(args, cwd=None, *, timeout=10, max_output=1024, env=None, allowed=(0,)):
            self.fail("the old runner cannot capture ref diagnostics")

        with mock.patch.object(checkpoint, "run_bounded", earlier):
            result = checkpoint.inspect_checkpoint(self.root, "stop")
            self.assertEqual(result["publication_status"], "error")
            self.assertIn("common.py", result["error"])
            self.assertIn("capture_result", result["error"])
            self.assertIn("adopt", result["error"])
            with self.assertRaisesRegex(checkpoint.CheckpointError, "common.py"):
                checkpoint._git(self.root, "rev-parse", "HEAD")
        self.assertTrue(checkpoint._valid_ref_name("controller"))

    def test_name_check_ignores_malformed_script_checkout_config(self):
        """A broken configuration beside the script does not disturb the name check."""
        with tempfile.TemporaryDirectory() as checkout:
            git(checkout, "init", "-q")
            (Path(checkout) / ".git/config").write_text("[broken\n", encoding="utf-8")
            with (
                mock.patch.object(checkpoint, "__file__", str(Path(checkout) / "checkpoint.py")),
                mock.patch.dict(os.environ, git_fixture_env(), clear=True),
            ):
                self.assertTrue(checkpoint._valid_ref_name("controller"))
                self.assertFalse(checkpoint._valid_ref_name("missing@{upstream}"))

    def test_name_check_failure_blocks_stop_with_first_error_line(self):
        """A failing name check keeps the stop due and shows only Git's first line."""
        failed = subprocess.CompletedProcess([], 128, b"", b"fatal: failure\nsecond line\n")
        output = io.StringIO()
        with (
            mock.patch.object(checkpoint, "_git", return_value=failed),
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
                mock.patch.object(checkpoint, "_git", return_value=answer),
            ):
                expected = self.assertRaises(checkpoint.CheckpointError) if stops else contextlib.nullcontext()
                with expected:
                    checkpoint._validate_thresholds_and_refs(dict(CONFIG, enabled=enabled))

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

        with mock.patch.object(checkpoint, "_git", side_effect=fake):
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
        original = checkpoint._run

        def fake(argv, root, **kwargs):
            """Answer a named command, run every other one."""
            answer = answers.get(tuple(argv[:2]))
            return original(argv, root, **kwargs) if answer is None else answer.encode()

        with mock.patch.object(checkpoint, "_run", fake):
            return checkpoint.inspect_checkpoint(self.root, "stop")

    def observe_as_session(self, owned):
        """Observe the worktrees as a session whose record names these paths."""
        session_hash = "0123456789abcdef"
        sessions_dir = (self.root / ".git" / "praetor-checkpoint" / "sessions").resolve()
        sessions_dir.mkdir(parents=True, exist_ok=True)
        record = json.dumps([str(path.resolve()) for path in owned])
        (sessions_dir / f"{session_hash}.json").write_text(record)
        with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: session_hash}):
            return self.observe_worktrees()[0]

    def check_exhausted_budget(self, slow_git, seconds):
        """A judgement whose Git calls use up the budget reports an unverified state."""
        with mock.patch.object(checkpoint, "run_bounded", slow_git):
            _, reasons, kind = checkpoint._judge_worktree(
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

    def copy_hook_scripts(self):
        """Copy the hook and helper scripts a client starts into the checkout, committed: the
        guard of the copy names this checkout's Git directory, and the checkout stays clean."""
        for relative in (".config/agent/hooks", ".config/lefthook/scripts"):
            shutil.copytree(ROOT / relative, self.root / relative, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns("test_*", "__pycache__"))
        git(self.root, "add", ".config")
        git(self.root, "commit", "-q", "-m", "hook scripts")

    def tool_event(self, session, path):
        """The PostToolUse payload of a tool that touches path, from the session."""
        return json.dumps({"hook_event_name": "PostToolUse", "session_id": session, "tool_name": "Bash",
                           "tool_input": {"command": f"touch {path}/public.txt"}, "cwd": str(self.root)}).encode()

    def observe_stop(self, digest):
        """The stop result of the session whose hash is digest."""
        with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: digest}):
            return self.observe_worktrees()[0]

    def refused_session(self):
        """(linked worktree with a public change, session hash, sessions folder, marker) of the
        session "session-one", in a tree that holds copies of the hook scripts."""
        self.copy_hook_scripts()
        path = self.add_linked_worktree()
        (path / "public.txt").write_text("unfinished\n")
        digest = ADAPTER.session_hash_for("session-one")
        sessions = (self.root / ".git/praetor-checkpoint/sessions").resolve()
        return path, digest, sessions, sessions / (digest + checkpoint.INCOMPLETE_SUFFIX)

    def test_a_refused_tool_event_keeps_the_next_stop_conservative(self):
        """Positive: a PostToolUse the hook guard refuses (common.py missing) leaves the session's
        incomplete marker, and the stop after the helper is repaired, with an empty record that
        would call the session owner of nothing, still names the due worktree and says its owner
        is unknown; a stop that finds nothing due clears the marker, and the next stop trusts the
        record again (an unowned worktree stays out of it). Negative: a due stop keeps the marker, and a session whose tool event was
        not refused has no marker and its unowned worktree stays out of the stop."""
        path, digest, sessions, marker = self.refused_session()
        helper = self.root / ".config/lefthook/scripts/common.py"
        original = helper.read_bytes()
        helper.unlink()
        refused = subprocess.run(
            [sys.executable, "-B", str(self.root / ".config/agent/hooks/checkpoint.py")],
            input=self.tool_event("session-one", path), capture_output=True, timeout=30, check=False)
        helper.write_bytes(original)
        self.assertEqual(refused.returncode, 2, refused)
        self.assertTrue(marker.is_file(), refused.stderr)
        self.assertEqual(marker.stat().st_size, 0)
        sessions.mkdir(parents=True, exist_ok=True)
        (sessions / f"{digest}.json").write_text("[]")  # the record the stop prepares for a session
        due = self.observe_stop(digest)
        self.assertTrue(due["due"], due)
        self.assertEqual(due["unfinished_worktrees"][0]["path"], str(path.resolve()))
        self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, due["unfinished_worktrees"][0]["reasons"])
        self.assertTrue(marker.is_file())
        state = self.root / ".workingdir" / "OPEN.md"
        state.parent.mkdir(parents=True)
        state.write_text("ORPHAN: checkpoint/orphan\n")  # the session names the worktree: nothing is due
        self.assertFalse(self.observe_stop(digest)["due"])
        self.assertFalse(marker.exists())
        state.write_text("")
        self.assertFalse(self.observe_stop(digest)["due"])  # the empty record is the session's own again
        other = ADAPTER.session_hash_for("session-two")
        (sessions / f"{other}.json").write_text("[]")
        self.assertFalse((sessions / (other + checkpoint.INCOMPLETE_SUFFIX)).exists())
        self.assertFalse(self.observe_stop(other)["due"])

    def claims(self, marker):
        """The claim files of marker, by name: they stand in the folder of their own below the
        sessions folder, never among the session records."""
        folder = marker.parent / checkpoint.CLAIM_FOLDER
        if not folder.is_dir():
            return []
        return sorted(path.name for path in folder.iterdir()
                      if path.name.startswith(marker.name + checkpoint.CLAIM_SUFFIX))

    def test_the_lock_token_is_written_as_bytes_and_a_crlf_lock_still_drops(self):
        """Negative (CodeRabbit 4988828203): the lock file holds the token's own bytes, written
        through a binary stream, so no Windows newline translation can make the token read back
        differ. Boundary: a lock an earlier release wrote with CRLF still drops for its token; a
        lock holding another token stays."""
        marker = self.root / ".git" / "praetor-session-test.incomplete"
        modes = []
        real = os.fdopen

        def recording(descriptor, mode="r", *arguments, **options):
            modes.append(mode)
            return real(descriptor, mode, *arguments, **options)

        with mock.patch.object(checkpoint.os, "fdopen", side_effect=recording):
            token = checkpoint._take_lock(marker)
        self.assertIsNotNone(token)
        self.assertEqual(modes, ["wb"])
        lock = checkpoint._lock_path(marker)
        self.assertEqual(lock.read_bytes(), token.encode("utf-8"))
        lock.write_bytes(token.replace("\n", "\r\n").encode("utf-8"))
        checkpoint._drop_lock(marker, token)
        self.assertFalse(lock.exists())
        lock.write_bytes(b"1 another\r\n")
        checkpoint._drop_lock(marker, token)
        self.assertTrue(lock.exists())
        lock.unlink()

    def test_a_claimed_marker_stays_visible_until_a_stop_settles_it(self):
        """Negative: a stop interrupted after it renamed the marker away (only a claim stands),
        and one that could not put a touched marker back, leave the session's ownership unknown:
        the next stop names the due worktree with the unknown-owner reason instead of trusting the
        record, and puts the marker back first, no claim left. A claim beside a newer marker is
        dropped and the marker stays, and so is every claim of several. Positive: a clean stop with
        no newer refusal then drops the marker."""
        path, digest, sessions, marker = self.refused_session()
        sessions.mkdir(parents=True, exist_ok=True)
        (sessions / f"{digest}.json").write_text("[]")
        for label in ("interrupted after the claim", "restore failed", "claim beside a marker",
                      "two claims"):
            marker.write_bytes(b"")
            aged = time.time() - 600
            os.utime(marker, (aged, aged))
            self.leave_claim_of(label, marker)
            with self.subTest(case=label):
                with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: digest}):
                    self.assertIsNone(checkpoint._session_owned_worktrees(self.root / ".git"))
                due = self.observe_stop(digest)
                self.assertTrue(due["due"], due)
                reasons = due["unfinished_worktrees"][0]["reasons"]
                self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, reasons)
                self.assertTrue(marker.is_file(), "the marker was not put back")
                self.assertEqual(self.claims(marker), [], "a claim was left beside the marker")
            marker.unlink()
        marker.write_bytes(b"")
        os.replace(marker, checkpoint._new_claim(marker))  # a claim nothing settles is the marker
        with mock.patch.object(checkpoint, "_recover_marker_claim"):
            unsettled = self.observe_stop(digest)
        reasons = unsettled["unfinished_worktrees"][0]["reasons"]
        self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, reasons)
        self.assertEqual(len(self.claims(marker)), 1)
        os.replace(sessions / checkpoint.CLAIM_FOLDER / self.claims(marker)[0], marker)
        state = self.root / ".workingdir" / "OPEN.md"
        state.parent.mkdir(parents=True)
        state.write_text("ORPHAN: checkpoint/orphan\n")  # the session names it: nothing is due
        self.assertFalse(self.observe_stop(digest)["due"])
        self.assertFalse(marker.exists(), "a clean stop left the marker")
        self.assertEqual(self.claims(marker), [])

    def leave_claim_of(self, label, marker):
        """Leave the claim(s) a stop would leave in the state label names."""
        stamp = checkpoint._marker_stamp(marker)
        if label == "restore failed":
            os.utime(marker, None)  # a refusal touched the marker after the stop read its stamp
            real = os.link

            def restore_fails(source, target):
                if Path(target) == marker:  # the claim does not go back to the marker
                    raise OSError("restore failed")
                return real(source, target)

            with mock.patch.object(os, "link", restore_fails):
                checkpoint._clear_incomplete_marker(marker, stamp)
        else:
            os.replace(marker, checkpoint._new_claim(marker))
            if label == "two claims":
                marker.write_bytes(b"")
                os.replace(marker, checkpoint._new_claim(marker))
            if label == "claim beside a marker":
                marker.write_bytes(b"")
        self.assertTrue(self.claims(marker))

    def test_overlapping_stops_never_lose_a_newer_refusal(self):
        """Negative: stop A holds the lock of the marker and has checked its claim's stamp (it
        matches); a refusal leaves a new marker and touches it, and stop B, whose stamp is the
        touched marker's own, tries to drop it before A unlinks its claim. B finds the lock held
        and leaves the marker alone: the refusal that arrived during the overlap is not lost, and
        A unlinks only its own claim. Positive: with A done, the next stop whose stamp matches
        drops the marker, and no lock or claim is left."""
        digest, marker = self.marker_fixture()
        stamp_a = checkpoint._marker_stamp(marker)
        real_stamp = checkpoint._marker_stamp
        a_checked, b_tried = threading.Event(), threading.Event()
        wait = 5

        def stamp(path):
            value = real_stamp(path)
            if threading.current_thread().name == "stop-a" and Path(path) != marker:
                a_checked.set()
                b_tried.wait(wait)  # A unlinks after B tried to claim
            return value

        with mock.patch.object(checkpoint, "_marker_stamp", stamp):
            first = threading.Thread(target=checkpoint._clear_incomplete_marker,
                                     args=(marker, stamp_a), name="stop-a")
            first.start()
            self.assertTrue(a_checked.wait(wait), "stop A never checked its claim")
            marker.write_bytes(b"")  # the refusal that A's claim does not hold
            stamp_b = real_stamp(marker)
            os.utime(marker, None)  # and touches it again after B read the stamp
            renamed, real_replace = [], os.replace

            def recording_replace(source, target):
                renamed.append((source, target))
                return real_replace(source, target)

            with mock.patch.object(os, "replace", recording_replace):
                checkpoint._clear_incomplete_marker(marker, stamp_b)  # B, while A holds the lock
            self.assertEqual(renamed, [], "B moved a marker whose claim A holds the lock of")
            self.assertTrue(marker.is_file(), "B claimed a marker that A holds the lock of")
            self.assertEqual(len(self.claims(marker)), 1, "a claim stands besides A's own")
            b_tried.set()
            first.join(wait * 2)
        self.assertFalse(first.is_alive())
        self.assertTrue(marker.is_file(), "a refusal that arrived during the overlap was lost")
        self.assertEqual(self.claims(marker), [])
        self.assertFalse(checkpoint._lock_path(marker).exists(), "a lock was left")
        checkpoint._clear_incomplete_marker(marker, checkpoint._marker_stamp(marker))
        self.assertFalse(marker.exists(), "the next stop did not drop the marker")
        self.assertEqual((self.claims(marker), checkpoint._generation(marker) % 2), ([], 0))
        self.assertFalse(checkpoint._lock_path(marker).exists(), "a lock was left")

    def owned_by(self, digest):
        """(owned set or None, cause) of the session whose hash is digest, in the fixture's Git
        directory."""
        with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: digest}):
            return checkpoint._session_ownership(self.root / ".git")

    def stop_mid_claim(self, marker):
        """Enact a stop that holds the lock and has renamed the marker away: (token, claim)."""
        token = checkpoint._take_lock(marker)
        self.assertIsNotNone(token)
        checkpoint._write_generation(marker, checkpoint._generation(marker) + 1)
        claim = checkpoint._new_claim(marker)
        os.replace(marker, claim)
        return token, claim

    def finish_stop(self, marker, token, claim):
        """The rest of that stop: the marker back, the generation even, the lock released."""
        os.replace(claim, marker)
        checkpoint._write_generation(marker, checkpoint._generation(marker) + 1)
        checkpoint._drop_lock(marker, token)

    def test_a_reader_never_trusts_a_record_while_a_stop_has_the_marker_away(self):
        """Negative: a stop is in its claim (the marker renamed away) when the reader reads the
        marker, and has put the marker back and let go of the lock when the reader scans the
        claims and then looks for the lock: the three reads, in any order, miss all three, and
        only the generation tells the reader that a claim overlapped them. The reader then
        trusts nothing, whether the stop began before the reader read the generation or after.
        Positive: with no stop at work the reader trusts the record of a session that has no
        marker."""
        digest, marker = self.marker_fixture()
        record = marker.parent / f"{digest}.json"
        record.write_text(json.dumps([str(self.root)]))
        real_claims, real_generation = checkpoint._marker_claims, checkpoint._generation
        for label in ("begun before the generation was read", "begun after it"):
            stop = {}

            def finishing_scan(path):
                if stop and not stop.get("done"):
                    stop["done"] = True
                    self.finish_stop(marker, stop["token"], stop["claim"])
                return real_claims(path)

            def starting_generation(path):
                value = real_generation(path)
                if label.startswith("begun after") and not stop.get("begun"):
                    stop["begun"] = True  # the stop's own reads of the generation do not restart it
                    stop["token"], stop["claim"] = self.stop_mid_claim(marker)
                return value

            if label.startswith("begun before"):
                stop["token"], stop["claim"] = self.stop_mid_claim(marker)
            with self.subTest(case=label), \
                    mock.patch.object(checkpoint, "_marker_claims", finishing_scan), \
                    mock.patch.object(checkpoint, "_generation", starting_generation):
                self.assertIsNone(self.owned_by(digest)[0])
            self.assertTrue(marker.is_file(), "the stop did not put the marker back")
            checkpoint._write_generation(marker, 0)
        marker.unlink()
        self.assertEqual(self.owned_by(digest), ({str(self.root.resolve())}, ""))

    def test_a_reader_racing_stops_that_claim_and_restore_never_trusts_the_record(self):
        """Negative: a stop that claims the marker and puts it back (its stamp no longer matches)
        in a loop, with a reader that reads the record's ownership as fast as it can: not one read
        trusts the record while the marker stands (100000 reads). Boundary: the marker stands when
        the loop ends, and no claim or lock is left."""
        digest, marker = self.marker_fixture()
        (marker.parent / f"{digest}.json").write_text(json.dumps([str(self.root)]))
        done, trusted, reads = threading.Event(), [], [0]

        def stopper():
            while not done.is_set():
                checkpoint._clear_incomplete_marker(marker, ("stale", 0))
                time.sleep(0.0005)

        def reader():
            for _ in range(100000):
                reads[0] += 1
                if checkpoint._session_ownership(self.root / ".git")[0] is not None:
                    trusted.append(reads[0])
            done.set()

        threads = [threading.Thread(target=stopper), threading.Thread(target=reader)]
        with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: digest}):
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        self.assertEqual((reads[0], trusted), (100000, []))
        self.assertTrue(marker.is_file())
        self.assertEqual(self.claims(marker), [])
        self.assertFalse(checkpoint._lock_path(marker).exists())
        self.assertEqual(checkpoint._generation(marker) % 2, 0)

    def interrupted_stop(self, marker, owner, age=0, namespace=None):
        """Leave what a stop killed inside its claim leaves: its lock (naming owner, a pid, the
        process namespace, this one by default, "" for a token of an earlier release, and aged age
        seconds), the claim, an odd generation. The marker is away."""
        token, claim = self.stop_mid_claim(marker)
        lock = checkpoint._lock_path(marker)
        namespace = checkpoint._pid_namespace() if namespace is None else namespace
        lock.write_text(f"{owner} deadbeef {namespace}".rstrip() + "\n", encoding="utf-8")
        aged = time.time() - age
        os.utime(lock, (aged, aged))
        return claim

    def test_a_lock_of_a_stop_that_is_gone_is_recovered_by_the_next_stop(self):
        """Positive: a stop killed inside its claim leaves its lock, its claim and an odd
        generation; readers take the marker for unresolved meanwhile, and the next stop, finding
        the owner's process gone (an exited child; POSIX only, where a process can be asked) or the
        lock older than LOCK_MAX_AGE (any platform, the owner being this live process), puts the
        marker back, removes the lock and makes the generation even. Negative: the fresh lock of a
        live owner is left alone with its claim: the stop that holds it settles them, and readers
        take the marker for unresolved. Boundary: a lock that holds no pid is stale by age alone."""
        digest, marker = self.marker_fixture()
        (marker.parent / f"{digest}.json").write_text(json.dumps([str(self.root)]))
        exited = subprocess.Popen([sys.executable, "-c", "pass"])
        exited.wait()
        old = checkpoint.LOCK_MAX_AGE + 30
        cases = [("a live owner and a fresh lock", os.getpid(), 0, False, None),
                 ("a live owner and an old lock", os.getpid(), old, True, None),
                 ("no pid and an old lock", "", old, True, None),
                 ("no pid and a fresh lock", "", 0, False, None)]
        if os.name != "nt":
            cases.append(("an owner that has exited", exited.pid, 0, True, None))
        # CodeRabbit 4988828205: a pid of another namespace, or of a token with none, names no process
        # here: a fresh lock stands, and only its age makes it stale.
        cases += [("an exited owner of another namespace and a fresh lock", exited.pid, 0, False, "pid:[1]"),
                  ("an exited owner of another namespace and an old lock", exited.pid, old, True, "pid:[1]"),
                  ("an exited owner of an earlier release and a fresh lock", exited.pid, 0, False, "")]
        for label, owner, age, recovered, *namespace in cases:
            claim = self.interrupted_stop(marker, owner, age, *(namespace or [None]))
            with self.subTest(case=label):
                self.assertIsNone(self.owned_by(digest)[0], "readers trust a stop's claim")
                with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: digest}):
                    checkpoint._recover_marker_claim(self.root / ".git")
                if recovered:
                    self.assertTrue(marker.is_file(), "the marker was not put back")
                    self.assertEqual(self.claims(marker), [])
                    self.assertFalse(checkpoint._lock_path(marker).exists(), "the lock stays")
                    self.assertEqual(checkpoint._generation(marker) % 2, 0)
                else:
                    self.assertFalse(marker.exists(), "a live stop's claim was taken from it")
                    self.assertTrue(claim.is_file() and checkpoint._lock_path(marker).is_file())
                    self.assertIsNone(self.owned_by(digest)[0])
            self.reset_claims(marker)  # the fixture as it was, for the next case
        self.assertEqual(self.owned_by(digest)[0], None)

    def test_a_recovery_settles_only_under_its_own_lock(self):
        """Negative (CodeRabbit 4988828208): a recovery that finds the lock stale but cannot take it
        itself (a live stop took it in between) settles nothing: the claim, the odd generation and
        that stop's lock stay. Positive: a recovery that takes the lock settles the claim and the
        generation while it holds the lock, and leaves no lock behind."""
        digest, marker = self.marker_fixture()
        (marker.parent / f"{digest}.json").write_text(json.dumps([str(self.root)]))
        claim = self.interrupted_stop(marker, "", checkpoint.LOCK_MAX_AGE + 30)
        odd = checkpoint._generation(marker)
        lock = checkpoint._lock_path(marker)

        def taken_meanwhile(path):
            lock.write_text("1 live -\n", encoding="utf-8")
            return None

        with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: digest}):
            with mock.patch.object(checkpoint, "_take_lock", side_effect=taken_meanwhile):
                checkpoint._recover_marker_claim(self.root / ".git")
            self.assertTrue(claim.is_file())
            self.assertFalse(marker.exists())
            self.assertEqual(checkpoint._generation(marker), odd)
            self.assertEqual(lock.read_text(encoding="utf-8"), "1 live -\n")
            lock.unlink()
            held, settle = [], checkpoint._settle_generation

            def settled(path):
                held.append(lock.is_file())
                return settle(path)

            with mock.patch.object(checkpoint, "_settle_generation", side_effect=settled):
                checkpoint._recover_marker_claim(self.root / ".git")
        self.assertEqual(held, [True])
        self.assertTrue(marker.is_file())
        self.assertEqual((self.claims(marker), checkpoint._generation(marker) % 2), ([], 0))
        self.assertFalse(lock.exists())

    def test_session_records_never_count_against_the_claim_scan(self):
        """Positive: a sessions folder that holds more entries than CLAIM_SCAN_LIMIT (the records
        of as many other sessions), the record of this one and no marker or claim leaves the
        ownership known: the claims stand in a folder of their own, so the records are never read
        to find them. Negative: more claim entries than the limit leave it unknown, and the reason
        of the stop names the cause. Boundary: exactly the limit is read whole."""
        digest, marker = self.marker_fixture()
        marker.unlink()
        sessions = marker.parent
        (sessions / f"{digest}.json").write_text(json.dumps([str(self.root)]))
        for index in range(checkpoint.CLAIM_SCAN_LIMIT + 1):
            os.close(os.open(sessions / f"{index:016x}.json", os.O_WRONLY | os.O_CREAT, 0o600))
        self.assertGreater(len(list(os.scandir(sessions))), checkpoint.CLAIM_SCAN_LIMIT)
        self.assertEqual(self.owned_by(digest), ({str(self.root.resolve())}, ""))
        folder = sessions / checkpoint.CLAIM_FOLDER
        folder.mkdir()
        with mock.patch.object(checkpoint, "CLAIM_SCAN_LIMIT", 3):
            for index in range(3):
                (folder / f"other-{index}").write_bytes(b"")
            self.assertEqual(self.owned_by(digest)[1], "")
            (folder / "other-3").write_bytes(b"")
            owned, cause = self.owned_by(digest)
            self.assertIsNone(owned)
            self.assertEqual(cause, "claim folder holds more than 3 entries")

    def test_the_reason_of_a_stop_names_why_the_claims_could_not_be_read(self):
        """Negative: a session whose claim folder holds more entries than CLAIM_SCAN_LIMIT has no
        owned set, and the stop that judges every recent worktree for it names the cause beside the
        unknown owner, so the reader is not left to guess it; a folder that cannot be listed
        names its error type. Positive: the same stop with a readable folder names no cause."""
        path, digest, sessions, marker = self.refused_session()
        sessions.mkdir(parents=True, exist_ok=True)
        (sessions / f"{digest}.json").write_text("[]")
        folder = sessions / checkpoint.CLAIM_FOLDER
        folder.mkdir()
        for index in range(4):
            (folder / f"other-{index}").write_bytes(b"")
        with mock.patch.object(checkpoint, "CLAIM_SCAN_LIMIT", 3):
            reasons = self.observe_stop(digest)["unfinished_worktrees"][0]["reasons"]
        self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, reasons)
        self.assertIn("claim folder holds more than 3 entries", reasons)
        with mock.patch.object(checkpoint.os, "scandir", side_effect=PermissionError("no")):
            reasons = self.observe_stop(digest)["unfinished_worktrees"][0]["reasons"]
        self.assertIn("claim folder unreadable: PermissionError", reasons)
        self.assertEqual(self.observe_stop(digest)["unfinished_worktrees"], [])  # owned: nothing due

    def plant_claim_file(self, path, content, age=0):
        """The file at path holding content (text or bytes), its modification time age seconds ago."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode("ascii"))
        aged = time.time() - age
        os.utime(path, (aged, aged))
        return path

    def reset_claims(self, marker):
        """Leave the fixture as a stop that never ran leaves it: no claim, no lock, an even
        generation, and the marker of a refusal."""
        for leftover in self.claims(marker):
            (marker.parent / checkpoint.CLAIM_FOLDER / leftover).unlink()
        checkpoint._lock_path(marker).unlink(missing_ok=True)
        checkpoint._write_generation(marker, 0)
        marker.unlink(missing_ok=True)
        marker.write_bytes(b"")

    def recover(self, digest):
        """The recovery a stop of the session whose hash is digest runs before it reads the record."""
        with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: digest}):
            checkpoint._recover_marker_claim(self.root / ".git")

    def test_a_generation_file_that_holds_no_number_is_written_again(self):
        """Negative: a generation file that is empty, holds a letter, a line break, two numbers, a
        number of 21 digits or of 5000 digits (int() refuses it with a ValueError, which no caller
        caught), or bytes that are no text, never recovered: the ownership of the session stayed
        unknown for good, the marker was never cleared, and the 5000 digits ended every stop in an
        exception. The recovery of the next stop writes the file again with a fresh even number:
        the record is trusted once more (no marker), and a marker is cleared by the stop that
        follows. Positive: a number of exactly GENERATION_DIGITS digits is a number. Boundary: a
        stop that holds the lock keeps the file as it is, and a reader then reads the marker as
        unresolved, without raising."""
        digest, marker = self.marker_fixture()
        marker.unlink()
        (marker.parent / f"{digest}.json").write_text(json.dumps([str(self.root)]))
        generation = checkpoint._generation_path(marker)
        digits = checkpoint.GENERATION_DIGITS
        self.plant_claim_file(generation, "2" + "0" * (digits - 1))
        self.assertEqual(checkpoint._generation(marker), 2 * 10 ** (digits - 1))
        for label, content in (("empty", ""), ("a letter", "x"), ("a line break", "\n"),
                               ("two numbers", "2 4"), ("21 digits", "2" * (digits + 1)),
                               ("5000 digits", "9" * 5000), ("not text", b"\xff\xfe")):
            with self.subTest(case=label):
                self.plant_claim_file(generation, content)
                with self.assertRaises(OSError):
                    checkpoint._generation(marker)
                self.recover(digest)
                number = checkpoint._generation(marker)
                self.assertTrue(number > 0 and number % 2 == 0, number)
                self.assertEqual(self.owned_by(digest), ({str(self.root.resolve())}, ""))
                marker.write_bytes(b"")  # a refusal left a marker, and the next stop is clean
                self.plant_claim_file(generation, content)
                self.recover(digest)
                checkpoint._clear_incomplete_marker(marker, checkpoint._marker_stamp(marker))
                self.assertFalse(marker.exists(), "the marker of a corrupt generation stayed")
                self.assertEqual(checkpoint._generation(marker) % 2, 0)
        with self.subTest(case="a lock that stands"):
            marker.write_bytes(b"")
            self.plant_claim_file(generation, "9" * 5000)
            token = checkpoint._take_lock(marker)
            self.assertIsNotNone(token)
            self.recover(digest)
            self.assertEqual(generation.read_text(), "9" * 5000)
            self.assertIsNone(self.owned_by(digest)[0])
            checkpoint._drop_lock(marker, token)

    def test_a_lock_token_nobody_can_read_is_judged_by_its_age(self):
        """Negative: a lock whose token is bytes that are no text, 20 digits where a pid stands (no
        process has it: os.kill raises OverflowError), 5000 digits, or no pid at all ended every
        stop in a UnicodeDecodeError, an OverflowError or a traceback, and was never removed. A
        fresh one stands, as any lock does, without an exception: the marker is unresolved. One
        older than LOCK_MAX_AGE is stale: the stop puts the marker back, removes the lock, and
        makes the generation even, and a whole stop that meets it finishes with a verdict and
        names no error. Positive: a pid that is gone still makes a lock stale at once (POSIX)."""
        digest, marker = self.marker_fixture()
        (marker.parent / f"{digest}.json").write_text(json.dumps([str(self.root)]))
        old = checkpoint.LOCK_MAX_AGE + 30
        for label, raw in (("not text", b"\xff\xfe\n"), ("a 20-digit pid", b"99999999999999999999 ab\n"),
                           ("5000 digits", b"9" * 5000), ("a line break", b"\n"), ("empty", b""),
                           ("a negative pid", b"-5 ab\n"), ("pid 0", b"0 ab\n")):
            for age, stale in ((0, False), (old, True)):
                token, claim = self.stop_mid_claim(marker)
                lock = self.plant_claim_file(checkpoint._lock_path(marker), raw, age)
                with self.subTest(case=label, age=age):
                    holder = checkpoint._lock_holder(marker)
                    self.assertEqual(holder[1], stale, holder)
                    self.recover(digest)
                    if stale:
                        self.assertTrue(marker.is_file(), "the marker was not put back")
                        self.assertFalse(lock.exists(), "the lock stays")
                        self.assertEqual((self.claims(marker), checkpoint._generation(marker) % 2), ([], 0))
                    else:
                        self.assertTrue(lock.is_file() and claim.is_file())
                        self.assertIsNone(self.owned_by(digest)[0])
                self.reset_claims(marker)
        if os.name != "nt":
            exited = subprocess.Popen([sys.executable, "-c", "pass"])
            exited.wait()
            self.assertTrue(checkpoint._owner_gone(f"{exited.pid} ab {checkpoint._pid_namespace()}\n"))
            self.assertFalse(checkpoint._owner_gone(f"{exited.pid} ab\n"))
            self.assertFalse(checkpoint._owner_gone(f"{exited.pid} ab pid:[1]\n"))
        self.assertFalse(checkpoint._owner_gone(f"99999999999999999999 ab {checkpoint._pid_namespace()}\n"))

    def test_a_stop_that_meets_a_lock_nobody_can_read_still_gives_its_verdict(self):
        """Negative: with the lock of an interrupted stop holding bytes that are no text and older
        than LOCK_MAX_AGE, a whole stop (the evaluator, not the recovery alone) puts the marker
        back, names the due worktree with the unknown owner, and reports no error of the recovery
        (it named a decoding error on every stop, and the lock stayed)."""
        path, digest, sessions, marker = self.refused_session()
        sessions.mkdir(parents=True, exist_ok=True)
        (sessions / f"{digest}.json").write_text("[]")
        marker.write_bytes(b"")  # the refusal the interrupted stop was clearing the marker of
        token, claim = self.stop_mid_claim(marker)
        lock = self.plant_claim_file(checkpoint._lock_path(marker), b"\xff\xfe\n",
                                     checkpoint.LOCK_MAX_AGE + 30)
        due = self.observe_stop(digest)
        self.assertTrue(due["due"], due)
        self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, due["unfinished_worktrees"][0]["reasons"])
        self.assertNotIn("error", json.dumps(due).lower())
        self.assertTrue(marker.is_file() and not lock.exists() and not claim.exists())

    def test_a_lock_dated_in_the_future_is_stale_on_every_platform(self):
        """Negative: a lock whose modification time is a day ahead (a clock set back, a folder on a
        host that runs ahead), held by a process that lives (this one), is stale: its age is
        negative, and it stood until the clock caught up with it wherever the owner of a lock
        cannot be asked (Windows; modelled here by an owner check that never says gone). Positive:
        the same lock dated now is not stale, and neither is one dated a moment ago. The stop's
        recovery then puts the marker back and removes the lock."""
        digest, marker = self.marker_fixture()
        (marker.parent / f"{digest}.json").write_text(json.dumps([str(self.root)]))
        for label, age in (("now", 0), ("a moment ago", 5), ("a day ahead", -86400),
                           ("a second ahead", -1)):
            token, claim = self.stop_mid_claim(marker)
            lock = self.plant_claim_file(checkpoint._lock_path(marker), f"{os.getpid()} ab\n", age)
            stale = {"asked": checkpoint._lock_holder(marker)[1]}  # the owner, this process, lives
            with mock.patch.object(checkpoint, "_owner_gone", return_value=False):
                stale["not asked (Windows)"] = checkpoint._lock_holder(marker)[1]
            for owner, judged in stale.items():
                with self.subTest(case=label, owner=owner):
                    self.assertEqual(judged, age < 0)
            with self.subTest(case=label, step="recovery"):
                self.recover(digest)
                self.assertEqual(lock.exists(), age >= 0)
                self.assertEqual(marker.is_file(), age < 0)
            self.reset_claims(marker)

    def test_the_age_of_a_lock_is_judged_by_a_clock_read_after_the_lock_was(self):
        """Negative: a stop that makes its lock between the moment the recovery reads the clock and
        the moment it reads the lock sees a lock dated in the future; with the clock read first,
        the live lock of that stop read as stale (a negative age), the recovery took the claim of a
        live stop, and a refusal was lost (4 rounds of 1350 in the end-state probe under load). The
        clock is read after the lock: a clock that is ten seconds early before the lock is read
        does not make a live lock stale. Positive: the same lock is stale when it is dated ahead of
        a clock read after it."""
        digest, marker = self.marker_fixture()
        token, claim = self.stop_mid_claim(marker)
        lock = checkpoint._lock_path(marker)
        self.plant_claim_file(lock, f"{os.getpid()} ab\n")
        order, real_stat, real_time = [], Path.stat, time.time

        def stat(path, *arguments, **options):
            """The real Path.stat, noting each stat of the lock path in order."""
            if path == lock:
                order.append("stat")
            return real_stat(path, *arguments, **options)

        def clock():
            """The time, ten seconds early for a read made before the lock was read."""
            return real_time() if "stat" in order else real_time() - 10

        with mock.patch.object(Path, "stat", stat), mock.patch.object(checkpoint.time, "time", clock):
            self.assertFalse(checkpoint._lock_holder(marker)[1])
        self.plant_claim_file(lock, f"{os.getpid()} ab\n", -60)
        self.assertTrue(checkpoint._lock_holder(marker)[1])

    def test_a_restore_never_puts_an_older_marker_over_a_newer_refusal(self):
        """Negative: stop A claims the marker, finds its stamp changed by an earlier refusal, and puts
        the claim back; a second refusal made a new marker in between. The claim went back with
        os.replace over that marker: the older file returned, with the stamp stop B had read after
        the first refusal, and B cleared it, so the second refusal was lost (tools replay in
        fix16/clobber.py; the end-state probe flagged it under load). The new marker stays, the claim
        goes, and B finds its stamp changed and puts the marker back. A claim the link cannot put
        back (an error that is no FileExistsError) stays, and the next recovery puts it back.
        Positive: with no refusal between, the claim returns as the marker, claim gone."""
        guard = helper_guard()
        digest, marker = self.marker_fixture()
        stamp_a = checkpoint._marker_stamp(marker)
        time.sleep(0.01)
        os.utime(marker, None)  # the first refusal, after stop A read its stamp
        stamp_b = checkpoint._marker_stamp(marker)  # stop B read its own after it
        real = checkpoint._marker_stamp
        arrived = []

        def second_refusal(path):
            """The real _marker_stamp, but the first read of a clear claim leaves a new marker first."""
            if ".clear-" in path.name and not arrived:
                arrived.append(guard.leave_marker(marker))  # a new marker, after A's claim
            return real(path)

        with mock.patch.object(checkpoint, "_marker_stamp", second_refusal):
            checkpoint._clear_incomplete_marker(marker, stamp_a)
        self.assertEqual(self.claims(marker), [], "the claim stayed beside a newer marker")
        newer = marker.stat()
        self.assertNotEqual(checkpoint._marker_stamp(marker), stamp_b, "the older marker came back")
        checkpoint._clear_incomplete_marker(marker, stamp_b)
        self.assertTrue(marker.is_file(), "the second refusal was lost")
        self.assertEqual(marker.stat().st_ino, newer.st_ino)
        self.assertEqual(self.claims(marker), [])
        with self.subTest(case="a link that fails"), mock.patch.object(
                os, "link", side_effect=PermissionError("no")):
            os.utime(marker, None)
            checkpoint._clear_incomplete_marker(marker, ("older", 0))
            self.assertFalse(marker.exists())
            self.assertEqual(len(self.claims(marker)), 1)
            self.assertIsNone(self.owned_by(digest)[0])
        self.recover(digest)
        self.assertTrue(marker.is_file(), "the next recovery did not put the marker back")
        self.assertEqual(self.claims(marker), [])
        with self.subTest(case="no refusal between"):
            checkpoint._clear_incomplete_marker(marker, ("older", 0))
            self.assertTrue(marker.is_file())
            self.assertEqual(self.claims(marker), [])

    def test_a_recovery_never_puts_a_claim_over_a_newer_marker(self):
        """Negative: a refusal that makes its marker as the recovery puts a claim back (the marker
        is made just before the claim goes to it, whichever call that is) leaves that marker as it
        is, and the claim goes: replacing it would drop the refusal. Positive: with no marker, the recovery puts
        the claim's own file back; with one, it stays."""
        guard = helper_guard()
        digest, marker = self.marker_fixture()
        for label in ("a marker made as the claim goes back", "a marker that stands"):
            claim = checkpoint._new_claim(marker)
            os.replace(marker, claim)
            kept = []
            if label.startswith("a marker made"):
                def refused_first(real):
                    """The real os call, wrapped so the first put-back onto the marker meets a new marker."""
                    def put_back(source, target):
                        """Leave a new marker as the claim goes back, once, then call the real function."""
                        if Path(target) == marker and not kept:  # the refusal comes as the claim goes
                            guard.leave_marker(marker)
                            kept.append(marker.stat().st_ino)
                        return real(source, target)
                    return put_back
                patched = contextlib.ExitStack()
                for name in ("replace", "link"):  # whichever the recovery puts a claim back with
                    patched.enter_context(mock.patch.object(os, name, refused_first(getattr(os, name))))
            else:
                guard.leave_marker(marker)
                kept.append(marker.stat().st_ino)
                patched = contextlib.nullcontext()
            with self.subTest(case=label), patched:
                checkpoint._settle_claim(claim, marker)
                self.assertEqual(marker.stat().st_ino, kept[0], "the newer marker was replaced")
                self.assertFalse(claim.exists())
            marker.unlink()
            marker.write_bytes(b"")
        claim = checkpoint._new_claim(marker)
        original = marker.stat().st_ino
        os.replace(marker, claim)
        checkpoint._settle_claim(claim, marker)
        self.assertEqual((marker.stat().st_ino, claim.exists()), (original, False))

    def claim_folder_names(self, marker):
        """The names of the entries of the claim folder of marker, sorted."""
        folder = marker.parent / checkpoint.CLAIM_FOLDER
        return sorted(entry.name for entry in os.scandir(folder)) if folder.is_dir() else []

    def test_a_thousand_claim_cycles_leave_the_claim_folder_bounded(self):
        """Negative: a thousand sessions whose marker a stop claims and clears, each a day after the
        one before (every file of the folder is aged by GENERATION_MAX_AGE between them), leave
        the folder with the files of the last session or two, not a generation file for each
        (1000 of them stayed, and the folder is read whole at every stop up to CLAIM_SCAN_LIMIT).
        Positive: a generation file stays with the claim that cleared it (a reader that read it
        before the claim and finds it absent after could not tell that a claim ran), and holds an
        even number."""
        sessions = (self.root / ".git/praetor-checkpoint/sessions").resolve()
        sessions.mkdir(parents=True, exist_ok=True)
        folder = sessions / checkpoint.CLAIM_FOLDER
        for index in range(1000):
            marker = sessions / f"{index:016x}{checkpoint.INCOMPLETE_SUFFIX}"
            marker.write_bytes(b"")
            checkpoint._clear_incomplete_marker(marker, checkpoint._marker_stamp(marker))
            self.assertFalse(marker.exists())
            if index == 0:
                self.assertEqual(checkpoint._generation(marker) % 2, 0)
                self.assertGreater(checkpoint._generation(marker), 0)
                self.assertEqual(self.claim_folder_names(marker), [marker.name + checkpoint.GENERATION_SUFFIX])
            aged = time.time() - checkpoint.GENERATION_MAX_AGE - 60
            for entry in os.scandir(folder):
                os.utime(entry.path, (aged, aged))
        self.assertLessEqual(len(self.claim_folder_names(marker)), 2, self.claim_folder_names(marker))

    def test_what_nothing_reads_any_more_leaves_the_claim_folder_by_age(self):
        """Negative: the temporary file of a generation write that was killed (older than
        LOCK_MAX_AGE), the generation file of a marker that does not stand and nobody touched for
        GENERATION_MAX_AGE, and those dated further ahead than that (a temporary file: than
        LOCK_MAX_AGE) go at the next claim, and at the recovery of any stop, at most PRUNE_LIMIT of
        them at a time. Positive: a temporary file of a write in
        progress (fresh, or dated a little ahead: a stop that makes it while the folder is pruned
        reads as ahead of a clock that was read first), the generation file of a session that is
        done a moment ago, one whose
        marker stands, one whose claim or lock stands, files whose name is no generation name, and
        the claim folder's other files stay."""
        digest, marker = self.marker_fixture()
        sessions = marker.parent
        folder = sessions / checkpoint.CLAIM_FOLDER
        folder.mkdir(exist_ok=True)
        idle = checkpoint.GENERATION_MAX_AGE + 60
        stale_write = checkpoint.LOCK_MAX_AGE + 30

        def planted(name, age, content="2"):
            """The claim file name in the folder holding content, aged age seconds."""
            return self.plant_claim_file(folder / name, content, age)

        gone = [planted("1111111111111111.incomplete.generation", idle),
                planted("2222222222222222.incomplete.generation", -2 * idle),
                planted("3333333333333333.incomplete.generation.1234-0123abcd", stale_write),
                planted("4444444444444444.incomplete.generation.99-aaaaaaaa", -stale_write)]
        kept = [planted("5555555555555555.incomplete.generation", 10),
                planted("6666666666666666.incomplete.generation.1234-0123abcd", 10),
                planted("bbbbbbbbbbbbbbbb.incomplete.generation.7-bbbbbbbb", -10),
                planted("cccccccccccccccc.incomplete.generation", -3600),
                planted("7777777777777777.incomplete.generation", idle),  # its marker stands, below
                planted("8888888888888888.incomplete.generation", idle),  # its claim stands, below
                planted("9999999999999999.incomplete.generation", idle),  # its lock stands, below
                planted("notes.generation", idle), planted("0123456789abcdef.incomplete.generation.tmp", idle),
                planted("aaaaaaaaaaaaaaaa.incomplete.generation.x-y", idle)]
        (sessions / "7777777777777777.incomplete").write_bytes(b"")
        planted("8888888888888888.incomplete.clear-1-aaaaaaaa", 0, "")
        planted("9999999999999999.incomplete.lock", 0, "")
        self.recover(digest)
        for path in gone:
            with self.subTest(removed=path.name):
                self.assertFalse(path.exists())
        for path in kept:
            with self.subTest(kept=path.name):
                self.assertTrue(path.exists())
        for index in range(checkpoint.PRUNE_LIMIT + 10):
            planted(f"{index:016x}.incomplete.generation", idle)
        before = len(self.claim_folder_names(marker))
        self.recover(digest)
        self.assertEqual(before - len(self.claim_folder_names(marker)), checkpoint.PRUNE_LIMIT)

    @unittest.skipUnless((ROOT / "docs/guides/git-hooks.md").is_file(), "no guide in this tree")
    def test_the_hook_guide_names_the_halt_of_a_repeated_stop(self):
        """The guide's account of a helper refusal (exit 2) names the one call that is not refused
        so: a repeated Stop or AfterAgent, with stop_hook_active true, gets exit 0 and
        continue:false (test_a_repeated_stop_is_halted_when_a_helper_is_missing holds it)."""
        text = (ROOT / "docs/guides/git-hooks.md").read_text(encoding="utf-8")
        found = [block for block in text.split("\n\n") if "refuses the call, with exit 2" in block]
        self.assertEqual(len(found), 1, "the paragraph on helper refusals moved")
        for needle in ("`Stop`", "`AfterAgent`", "`stop_hook_active` true", "exit 0",
                       "`continue:false`"):
            self.assertIn(needle, found[0])

    @unittest.skipUnless((ROOT / "docs/guides/agent-hooks.md").is_file(), "no guide in this tree")
    def test_the_hook_guides_say_what_the_code_does_not_promise(self):
        """The reservation grace of the correlation store is an eviction ranking, not a promise that
        a launch in flight keeps its row (TestCorrelationStoreRanksAReservationByTheGrace),
        and adoption judges a kept helper by its text, never by the functions it holds."""
        agent = (ROOT / "docs/guides/agent-hooks.md").read_text(encoding="utf-8")
        self.assertNotIn("it never goes before a binding a killed agent leaked", agent)
        self.assertIn("it is no promise that the reservation survives", " ".join(agent.split()))
        git_hooks = (ROOT / "docs/guides/git-hooks.md").read_text(encoding="utf-8")
        self.assertIn("inspects no function", " ".join(git_hooks.split()))

    def test_helper_guard_marks_only_a_refused_tool_event_of_a_session(self):
        """Positive: PostToolUse and AfterTool leave the marker, named by the session's id or its
        conversation id. Negative: a call that is no recording event, one that names no session or
        a blank one, and a call that is not refused leave none. Boundary: a checkout without a Git
        directory refuses as before and says the marker was not written."""
        guard = helper_guard()
        sessions = self.root / ".git/praetor-checkpoint/sessions"
        for label, document, expected in (
                ("PostToolUse", {"hook_event_name": "PostToolUse", "session_id": "s-1"}, "s-1"),
                ("AfterTool", {"hook_event_name": "AfterTool", "conversationId": "c-1"}, "c-1"),
                ("padded id", {"hook_event_name": "PostToolUse", "session_id": " s-2 "}, "s-2"),
                ("PreToolUse", {"hook_event_name": "PreToolUse", "session_id": "s-3"}, None),
                ("Stop", {"hook_event_name": "Stop", "session_id": "s-4"}, None),
                ("no session", {"hook_event_name": "PostToolUse"}, None),
                ("blank session", {"hook_event_name": "PostToolUse", "session_id": " "}, None),
                ("session of no text", {"hook_event_name": "PostToolUse", "session_id": 5}, None)):
            before = set(sessions.glob("*")) if sessions.exists() else set()
            stream = io.BytesIO(json.dumps(document).encode())
            with self.subTest(case=label), mock.patch.object(guard, "CHECKOUT", self.root), \
                    mock.patch("os.read", lambda _fd, size, stream=stream: stream.read(size)), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(guard.answer("hook helper refused"), 2)
            made = (set(sessions.glob("*")) if sessions.exists() else set()) - before
            self.assertEqual({item.name for item in made},
                             set() if expected is None
                             else {ADAPTER.session_hash_for(expected) + checkpoint.INCOMPLETE_SUFFIX}, label)
        self.assertIsNone(guard.refusal("checkpoint.py"))  # a healthy tree refuses nothing, marks nothing
        with tempfile.TemporaryDirectory() as bare:
            errors = io.StringIO()
            with mock.patch.object(guard, "CHECKOUT", Path(bare)), contextlib.redirect_stderr(errors):
                guard.mark_incomplete({"hook_event_name": "PostToolUse", "session_id": "s-5"})
            self.assertIn("checkpoint ownership marker not written", errors.getvalue())
            self.assertEqual(errors.getvalue().count("\n"), 1)

    def marker_fixture(self):
        """(session hash, marker) of a session whose tool event the guard refused, aged ten minutes."""
        digest = "0123456789abcdef"
        sessions = (self.root / ".git/praetor-checkpoint/sessions").resolve()
        sessions.mkdir(parents=True, exist_ok=True)
        marker = sessions / (digest + checkpoint.INCOMPLETE_SUFFIX)
        marker.write_bytes(b"")
        aged = time.time() - 600
        os.utime(marker, (aged, aged))
        return digest, marker

    def test_the_marker_is_dropped_only_by_a_stop_that_returns_not_due(self):
        """Positive: a clean conservative stop with nothing due clears the marker. Negative: a stop
        that is due for a public change in the current checkout (no linked worktree is due) keeps
        it, and so does one whose final stability check fails. Boundary: a refusal that touches the
        marker while the stop judges the worktrees keeps it, with no claim file left behind, and the
        next stop, which finds it untouched, clears it."""
        digest, marker = self.marker_fixture()
        (self.root / "public.txt").write_text("unfinished\n")
        due = self.observe_stop(digest)
        self.assertTrue(due["due"], due)
        self.assertTrue(marker.is_file(), "a stop that returned due dropped the marker")
        (self.root / "public.txt").unlink()
        with mock.patch.object(checkpoint, "_validate_stability",
                               side_effect=checkpoint.CheckpointError("moved during the check")):
            failed = self.observe_stop(digest)
        self.assertIn("moved during the check", failed["error"])
        self.assertTrue(marker.is_file(), "a stop whose stability check failed dropped the marker")
        original = checkpoint._judge_worktree_candidates

        def refused_meanwhile(*arguments):
            os.utime(marker, None)  # the guard refuses a tool event while the stop judges
            return original(*arguments)

        with mock.patch.object(checkpoint, "_judge_worktree_candidates", refused_meanwhile):
            meanwhile = self.observe_stop(digest)
        self.assertFalse(meanwhile["due"], meanwhile)
        self.assertTrue(marker.is_file(), "a refusal during the stop was lost with the marker")
        self.assertEqual(self.claims(marker), [])
        self.assertFalse(self.observe_stop(digest)["due"])
        self.assertFalse(marker.exists(), "a clean stop left the marker")
        self.assertEqual(self.claims(marker), [])

    def test_a_missing_guard_still_leaves_the_marker_of_a_refused_tool_event(self):
        """Positive: with helper_guard.py missing, cut short or raising, the adapter refuses a
        PostToolUse with exit 2 and still leaves the empty incomplete marker of the session, with
        the standard library alone, so the stop after the repair judges every recent worktree.
        Negative: a Stop, a PreToolUse and a call without a session leave none."""
        path, digest, sessions, marker = self.refused_session()
        guard = self.root / ".config/agent/hooks/helper_guard.py"
        original = guard.read_bytes()
        adapter = str(self.root / ".config/agent/hooks/checkpoint.py")
        cases = (("missing", None), ("syntax error", "def refusal(:\n"),
                 ("refusal raises", "def refusal(*arguments):\n    raise OSError('cut short')\n"))
        for label, text in cases:
            marker.unlink(missing_ok=True)
            guard.unlink() if text is None else guard.write_text(text, encoding="utf-8")
            refused = subprocess.run([sys.executable, "-B", adapter], input=self.tool_event("session-one", path),
                                     capture_output=True, timeout=30, check=False)
            with self.subTest(case=label):
                self.assertEqual((refused.returncode, refused.stdout), (2, b""), refused)
                self.assertNotIn(b"Traceback", refused.stderr)
                self.assertTrue(marker.is_file(), refused.stderr)
                self.assertEqual(marker.stat().st_size, 0)
        for label, document in (("a stop", {"hook_event_name": "Stop", "session_id": "session-one"}),
                                ("a pre-tool event", {"hook_event_name": "PreToolUse", "session_id": "session-one"}),
                                ("no session", {"hook_event_name": "PostToolUse"})):
            marker.unlink(missing_ok=True)
            refused = subprocess.run([sys.executable, "-B", adapter], input=json.dumps(document).encode(),
                                     capture_output=True, timeout=30, check=False)
            with self.subTest(case=label):
                self.assertEqual(refused.returncode, 2, refused)
                self.assertFalse(marker.exists())
        guard.write_bytes(original)
        marker.write_bytes(b"")
        sessions.mkdir(parents=True, exist_ok=True)
        (sessions / f"{digest}.json").write_text("[]")
        due = self.observe_stop(digest)
        self.assertTrue(due["due"], due)
        self.assertIn(checkpoint.OWNERSHIP_UNKNOWN_REASON, due["unfinished_worktrees"][0]["reasons"])

    def leave_after_a_claim(self, leave, claims):
        """Run leave(marker) on a marker that a stop claims (renames away) just before the first
        `claims` touches land; return (marker stands, touches made, error or None)."""
        with tempfile.TemporaryDirectory() as raw:
            marker = Path(raw) / "session.incomplete"
            marker.write_bytes(b"")
            touches = []
            real = os.utime

            def claiming(path, times=None):
                touches.append(path)
                if len(touches) <= claims and Path(path).exists():
                    os.replace(path, Path(raw) / f"claimed-{len(touches)}")
                return real(path, times)

            error = None
            with mock.patch("os.utime", claiming):
                try:
                    leave(marker)
                except OSError as caught:
                    error = caught
            return marker.is_file(), len(touches), error

    def test_a_marker_claimed_between_open_and_touch_is_left_again(self):
        """Positive: a refusal whose touch finds the marker claimed by a stop (renamed away) leaves
        a new marker, in the guard and in the adapter's copy. Boundary: it asks again up to
        MARKER_ATTEMPTS times. Negative: a marker claimed on every attempt is an error, not a
        silent success."""
        guard = helper_guard()
        for who, leave in (("guard", guard.leave_marker), ("adapter", ADAPTER.leave_marker)):
            with self.subTest(who=who, case="claimed once"):
                self.assertEqual(self.leave_after_a_claim(leave, 1), (True, 2, None))
            with self.subTest(who=who, case="not claimed"):
                self.assertEqual(self.leave_after_a_claim(leave, 0), (True, 1, None))
            with self.subTest(who=who, case="claimed every time"):
                stands, touches, error = self.leave_after_a_claim(leave, guard.MARKER_ATTEMPTS)
                self.assertEqual((stands, touches), (False, guard.MARKER_ATTEMPTS))
                self.assertIsInstance(error, OSError)

    def test_the_adapter_leaves_the_marker_the_guard_leaves(self):
        """HISS-19: the adapter repeats the guard's marker spelling with the standard library alone
        (mark_without_guard), because the guard may be the file it cannot load. The constants are
        equal, and on the same payloads both leave the same files: the events, the sessions, the
        name, the empty file, for a checkout and for a linked worktree of it; both touch a marker
        that stands, and neither marks a call that records nothing or a lone surrogate id."""
        guard = helper_guard()
        self.assertEqual((ADAPTER.RECORDING, ADAPTER.SESSION_FOLDER, ADAPTER.MARKER_SUFFIX,
                          ADAPTER.GIT_FILE_LIMIT, ADAPTER.PAYLOAD_LIMIT, ADAPTER.MARKER_ATTEMPTS),
                         (guard.RECORDING, guard.SESSION_FOLDER, guard.MARKER_SUFFIX,
                          guard.GIT_FILE_LIMIT, guard.PAYLOAD_LIMIT, guard.MARKER_ATTEMPTS))
        linked = self.add_linked_worktree()
        payloads = [json.dumps(document).encode() for document in (
            {"hook_event_name": "PostToolUse", "session_id": "s-1"},
            {"hook_event_name": "AfterTool", "conversationId": "c-1"},
            {"hook_event_name": "PostToolUse", "session_id": " s-2 "},
            {"hook_event_name": "PreToolUse", "session_id": "s-3"},
            {"hook_event_name": "Stop", "session_id": "s-4"},
            {"hook_event_name": "PostToolUse"},
            {"hook_event_name": "PostToolUse", "session_id": 5},
            {"hook_event_name": "PostToolUse", "session_id": "\ud800"})] + [b"[]", b"{", b""]
        shared = self.root / ".git/praetor-checkpoint"
        for checkout in (self.root, linked):
            for payload in payloads:
                left = {}
                for who in ("guard", "adapter"):
                    shutil.rmtree(shared, ignore_errors=True)
                    stream = io.BytesIO(payload)
                    with mock.patch("os.read", lambda _fd, size, stream=stream: stream.read(size)), \
                            contextlib.redirect_stderr(io.StringIO()):
                        if who == "guard":
                            with mock.patch.object(guard, "CHECKOUT", checkout):
                                guard.record_refusal(payload)
                        else:
                            with mock.patch.object(ADAPTER, "ROOT", checkout):
                                ADAPTER.mark_without_guard()
                    left[who] = sorted(f"{path.relative_to(shared)}:{path.stat().st_size}"
                                       for path in shared.rglob("*") if path.is_file())
                with self.subTest(checkout=checkout.name, payload=payload):
                    self.assertEqual(left["guard"], left["adapter"])
        shutil.rmtree(shared, ignore_errors=True)
        for who in ("guard", "adapter"):
            document = {"hook_event_name": "PostToolUse", "session_id": "s-6"}
            marker = shared / "sessions" / (guard.session_hash(document) + guard.MARKER_SUFFIX)
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.write_bytes(b"")
            os.utime(marker, (1_000_000_000, 1_000_000_000))
            stream = io.BytesIO(json.dumps(document).encode())
            with mock.patch("os.read", lambda _fd, size, stream=stream: stream.read(size)):
                if who == "guard":
                    with mock.patch.object(guard, "CHECKOUT", self.root):
                        guard.record_refusal(json.dumps(document).encode())
                else:
                    with mock.patch.object(ADAPTER, "ROOT", self.root):
                        ADAPTER.mark_without_guard()
            with self.subTest(who=who, check="touch"):
                self.assertGreater(marker.stat().st_mtime, 1_000_000_000 + 1000)
        for checkout in (self.root, linked):
            self.assertEqual(ADAPTER.common_git_dir(checkout), guard.common_git_dir(checkout))

    def test_a_commondir_that_cannot_be_read_names_no_git_directory(self):
        """Negative (CodeRabbit 4988828191): a linked worktree whose commondir exists but cannot be
        read (oversized, a folder, empty) names no Git directory in the guard or the adapter, so the
        marker is reported unwritten, never left under the worktree's own folder where Stop does
        not look. Positive: a readable commondir names the shared folder. Boundary: an absent
        commondir makes the worktree's own folder the shared one, as Git reads it."""
        guard = helper_guard()
        linked = self.add_linked_worktree()
        own = Path(guard.pointed_directory(linked / ".git", "gitdir: "))
        commondir = own / "commondir"
        original = commondir.read_bytes()
        shared = checkpoint._git_common_dir(self.root)
        try:
            for reader in (guard, ADAPTER):
                self.assertEqual(reader.common_git_dir(linked), shared)
            for label, plant in (("oversized", lambda: commondir.write_bytes(b"x" * (guard.GIT_FILE_LIMIT + 1))),
                                 ("empty", lambda: commondir.write_bytes(b"")),
                                 ("a folder", lambda: (commondir.unlink(), commondir.mkdir()))):
                plant()
                for reader in (guard, ADAPTER):
                    with self.subTest(case=label, reader=reader.__name__):
                        self.assertIsNone(reader.common_git_dir(linked))
                if commondir.is_dir():
                    commondir.rmdir()
            commondir.unlink(missing_ok=True)
            for reader in (guard, ADAPTER):
                self.assertEqual(reader.common_git_dir(linked), own.resolve())
        finally:
            if commondir.is_dir():
                commondir.rmdir()
            commondir.write_bytes(original)

    def test_a_worktree_whose_git_folder_does_not_resolve_keeps_the_marker(self):
        """Negative (CodeRabbit review 6424899888, checkpoint.py:692): a linked worktree whose .git
        pointer names no folder the scan can resolve was never judged, so the scan gives no marker
        release and the marker stays. Boundary: the target after "gitdir: " is read as written,
        leading blanks kept, as Git reads it. Positive: with every worktree resolved and none due,
        the scan gives the release as before."""
        path = self.add_linked_worktree()
        dotgit = path / ".git"
        original = dotgit.read_text(encoding="utf-8")
        common = checkpoint._git_common_dir(self.root)
        spaced = path / " spaced-admin"
        spaced.mkdir()
        sentinel = object()
        patches = (mock.patch.object(checkpoint, "_session_ownership", return_value=(None, "")),
                   mock.patch.object(checkpoint, "_marker_release", return_value=sentinel),
                   mock.patch.object(checkpoint, "_judge_worktree_candidates", return_value=([], [])))
        try:
            rewrite_in_place(dotgit, "gitdir:  spaced-admin\n")
            self.assertEqual(checkpoint._gitdir(path, common), spaced.resolve())
            rewrite_in_place(dotgit, original)
            with patches[0], patches[1], patches[2]:
                self.assertIs(checkpoint._unfinished_worktree_records(self.root, CONFIG)[3], sentinel)
                rewrite_in_place(dotgit, "no pointer here\n")
                self.assertIsNone(checkpoint._unfinished_worktree_records(self.root, CONFIG)[3])
        finally:
            rewrite_in_place(dotgit, original)

    def test_helper_guard_spells_the_marker_as_the_evaluator_reads_it(self):
        """The guard cannot import the helpers it may be refusing, so its copies must not drift: the
        session hash and the session an event names are checkpoint_session.py's, the folder and
        suffix are the ones the evaluator reads, and the Git directory is the one Git names, for
        the checkout and for a linked worktree of it."""
        guard = helper_guard()
        for document in ({"session_id": " s "}, {"conversationId": "c"}, {"session_id": " ", "conversationId": "c"},
                         {"session_id": 5, "conversationId": "c"}, {"session_id": "\u00e9"}, {}):
            session = checkpoint_session.extract_session_id(document)
            expected = checkpoint_session.session_hash_for(session) if session else ""
            with self.subTest(document=document):
                self.assertEqual(guard.session_hash(document), expected)
        self.assertEqual(guard.MARKER_SUFFIX, checkpoint.INCOMPLETE_SUFFIX)
        linked = self.add_linked_worktree()
        for checkout in (self.root, linked):
            with self.subTest(checkout=checkout):
                self.assertEqual(guard.common_git_dir(checkout), checkpoint._git_common_dir(self.root))
        with mock.patch.dict(os.environ, {checkpoint.SESSION_ENV: "0123456789abcdef"}):
            record, marker = checkpoint._session_files(guard.common_git_dir(self.root))
        self.assertEqual(record.parent, guard.common_git_dir(self.root).joinpath(*guard.SESSION_FOLDER))
        self.assertEqual(marker.parent, record.parent)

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
        with mock.patch.object(checkpoint, "_git", wraps=checkpoint._git) as calls:
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            self.assertTrue(checkpoint._landed_by_pull_request(path, CONFIG, marks, budget))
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
                mock.patch.object(checkpoint, "__file__", str(self.root / "checkpoint.py")),
                mock.patch.dict(os.environ, git_fixture_env(), clear=True),
            ):
                self.assertFalse(git_accepts(bad))
                self.assertTrue(
                    checkpoint._landed_by_pull_request(self.external_paths[-1], CONFIG, marks, budget)
                )
        self.assertTrue(checkpoint._valid_ref_name("a\x80b"))

    def test_merged_base_name_check_timeout_keeps_stop_due(self):
        """A name check that times out leaves the worktree unfinished."""
        self.landed_elsewhere(base_line="landed\n")
        spawn = common._spawn_bounded

        def timeout_controller(args, *rest):
            """Time out only the name check of the merged base."""
            if args == ["git", "check-ref-format", "refs/heads/controller"]:
                raise subprocess.TimeoutExpired(args, 5)
            return spawn(args, *rest)

        with mock.patch.object(common, "_spawn_bounded", side_effect=timeout_controller) as run:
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
        self.assertEqual(checkpoint._rev_list_count(self.root, head), 0)

    def test_unencodable_merged_base_does_not_hide_later_landing(self):
        """A base that cannot be encoded is skipped; the next merged base still proves the landing."""
        self.landed_elsewhere(base_line="landed\n")
        marks = [("MERGED", "1" * 40, "\ud800"), ("MERGED", "2" * 40, "controller")]
        budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
        with mock.patch.object(checkpoint, "_git", wraps=checkpoint._git) as calls:
            self.assertTrue(
                checkpoint._landed_by_pull_request(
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
                with mock.patch.object(
                    checkpoint, "_git", wraps=checkpoint._git
                ) as calls:
                    self.assertEqual(
                        checkpoint._content_in_base(self.root, cfg, budget), landed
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
            self.assertTrue(checkpoint._landed_by_pull_request(path, CONFIG, order, budget))
        budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
        self.assertFalse(checkpoint._landed_by_pull_request(path, CONFIG, marks[:1], budget))
        real = checkpoint._git

        def broken(root, *args, **kwargs):
            """Fail merge-base the way a damaged repository does."""
            if args[0] == "merge-base":
                return subprocess.CompletedProcess(args, 128, b"", b"fatal: bad object\n")
            return real(root, *args, **kwargs)

        with mock.patch.object(checkpoint, "_git", side_effect=broken):
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            self.assertFalse(checkpoint._landed_by_pull_request(path, CONFIG, marks[1:], budget))

    def test_fetch_during_the_pull_request_check_is_not_verified(self):
        """A tracking ref that moves between the counts leaves the worktree unfinished."""
        head = git(self.root, "rev-parse", "HEAD").stdout.decode().strip()
        branch = checkpoint._branch(self.root)
        later = git(self.root, "commit-tree", "-p", head, "-m", "later", "HEAD^{tree}").stdout.decode().strip()
        for moved in (branch, "main"):
            for name in (branch, "main"):
                git(self.root, "update-ref", f"refs/remotes/origin/{name}", head)
            real = checkpoint._rev_list_count

            def fetch(path, *refs, moved=moved, **kwargs):
                """Move one tracking ref while the commits are counted."""
                git(self.root, "update-ref", f"refs/remotes/origin/{moved}", later)
                return real(path, *refs, **kwargs)

            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            cfg = dict(CONFIG, remote="origin", base="main")
            self.assertFalse(checkpoint._worktree_base_ahead(self.root, cfg, budget))
            with (
                self.subTest(moved=moved),
                mock.patch.object(checkpoint, "_rev_list_count", side_effect=fetch),
                self.assertRaisesRegex(checkpoint.CheckpointError, "moved during the worktree check"),
            ):
                checkpoint._worktree_base_ahead(self.root, cfg, budget)

    def test_head_moved_after_its_merged_pull_request_matched_is_no_proof(self):
        """A merged pull request proves the HEAD it carried, not a commit made after the match."""
        head, marks = "1" * 40, [("MERGED", "1" * 40, "controller")]
        budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
        for answers, landed in (([head, head], True), ([head, "2" * 40], False)):
            with mock.patch.object(checkpoint, "_resolve_ref", side_effect=answers):
                self.assertIs(checkpoint._landed_by_pull_request(self.root, CONFIG, marks, budget), landed)

    def test_base_moved_during_the_landing_check_is_no_proof(self):
        """A fetched revert of the landed change leaves the worktree unfinished."""
        self.landed_elsewhere(base_line="landed\n")
        path, real = self.external_paths[-1], checkpoint._reverse_applies
        ref = "refs/remotes/origin/controller"
        landed = git(path, "rev-parse", ref).stdout.decode().strip()
        marks = [("MERGED", "2" * 40, "controller")]

        def fetch(*args):
            """Move the tracking ref while the landing patch is being checked."""
            git(path, "update-ref", ref, f"{landed}~1")
            return real(*args)

        with mock.patch.object(checkpoint, "_reverse_applies", side_effect=fetch) as late:
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            self.assertFalse(checkpoint._landed_by_pull_request(path, CONFIG, marks, budget))
        late.assert_called_once()

    def test_commit_made_during_the_landing_check_is_no_proof(self):
        """The proof covers the commit it read; a newer HEAD leaves the worktree unfinished."""
        self.landed_elsewhere(base_line="landed\n")
        path, real = self.external_paths[-1], checkpoint._reverse_applies
        marks = [("MERGED", "2" * 40, "controller")]

        def advance(*args):
            """Commit while the landing patch is being checked."""
            (path / "late.txt").write_text("late\n", encoding="utf-8")
            git(path, "add", "late.txt")
            git(path, "commit", "-q", "-m", "late")
            return real(*args)

        budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
        self.assertTrue(checkpoint._landed_by_pull_request(path, CONFIG, marks, budget))
        with mock.patch.object(checkpoint, "_reverse_applies", side_effect=advance) as late:
            budget = common.HookBudget(checkpoint.WORKTREE_CHECK_BUDGET)
            self.assertFalse(checkpoint._landed_by_pull_request(path, CONFIG, marks, budget))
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
            self.assertTrue(checkpoint._landed_by_pull_request(path, CONFIG, marks, budget))

    def test_expired_merged_base_budget_starts_no_git(self):
        """An expired budget starts no process."""
        marks = [("MERGED", "1" * 40, "controller")]
        with mock.patch.object(common, "_spawn_bounded") as spawn:
            budget = common.HookBudget(0)
            with self.assertRaisesRegex(
                checkpoint._BudgetExhausted, "budget exhausted"
            ):
                checkpoint._landed_by_pull_request(self.root, CONFIG, marks, budget)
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
            mock.patch.object(checkpoint, "run_bounded", git_step),
        ):
            cap = checkpoint.LANDED_CHECK_TIMEOUT
            budget = common.HookBudget(cap + 0.25)
            self.assertTrue(checkpoint._reverse_applies(self.root, "base", b"patch", budget))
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
            mock.patch.object(checkpoint, "_git_common_dir", return_value=self.root),
            mock.patch.object(checkpoint, "_recent_unnamed_worktrees", return_value=[]),
            mock.patch.object(checkpoint, "_judge_worktree_candidates", return_value=judged),
            mock.patch.object(checkpoint, "_pull_request_states", side_effect=listing),
            mock.patch.object(checkpoint, "run_bounded", slow_git),
        ):
            unfinished, _, _, _ = checkpoint._unfinished_worktree_records(self.root, CONFIG)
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
        """One listing failure is named once for all branches it leaves open."""
        self.add_remote()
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
        """A failing single lookup keeps its branch unverified and due."""
        self.add_remote()
        self.publish_orphan()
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
        with mock.patch.object(checkpoint, "_git", return_value=b" address \n"):
            self.assertEqual(checkpoint._remote_url(self.root, "origin"), " address ")
        path = self.root / "folder \u00a0"
        with mock.patch.object(
            checkpoint, "_git", return_value=os.fsencode(path) + b"\n"
        ):
            self.assertEqual(checkpoint._git_common_dir(self.root), path.resolve())
        for raw in (b"", b"address", b"address\n\n", b"a\0b\n"):
            with (
                self.subTest(raw=raw),
                mock.patch.object(checkpoint, "_git", return_value=raw),
                self.assertRaisesRegex(
                    checkpoint.CheckpointError, "git remote get-url"
                ),
            ):
                checkpoint._remote_url(self.root, "origin")

    def test_show_ref_failure_is_not_an_unborn_head(self):
        """A failing show-ref is an error, not a repository without commits."""
        failed = subprocess.CompletedProcess([], 128, b"", b"fatal: bad config\n")
        with (
            mock.patch.object(checkpoint, "_git", return_value=failed),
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
                mock.patch.object(checkpoint, "run_bounded", answer),
                self.assertRaisesRegex(checkpoint.CheckpointError, "git show-ref"),
            ):
                checkpoint._verified_head(self.root)
        for raw in (b"+1\n", b" 1\n", b"1\n\n", b"1", b"1_0\n", b"9" * 5000 + b"\n"):
            with (
                self.subTest(count=raw),
                mock.patch.object(checkpoint, "_git", return_value=raw),
                self.assertRaisesRegex(checkpoint.CheckpointError, "git rev-list"),
            ):
                checkpoint._rev_list_count(self.root, "--remotes")
        for raw in (b"false \n", b"false", b"FALSE\n", b"0\n"):
            with (
                self.subTest(flag=raw),
                mock.patch.object(checkpoint, "_git", side_effect=[b"", raw]),
                self.assertRaisesRegex(checkpoint.CheckpointError, "git rev-parse"),
            ):
                checkpoint._branch_publication(self.root, "a" * 40, "b" * 40)
        for raw in (b"1 0\n", b"1\t0", b"1\t0\n\n", b"1\t+0\n"):
            with (
                self.subTest(pair=raw),
                mock.patch.object(
                    checkpoint, "_git", side_effect=[b"", b"false\n", raw]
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
        """A commit the live remote lacks asks for a push."""
        git(self.root, "remote", "add", "origin", "https://github.com/acme/demo.git")
        self.write_config({**CONFIG, "publish": True, "require_pr": False})
        _, base = self.commit_ahead()
        result = self.inspect_with({("git", "ls-remote"): f"{base}\trefs/heads/main\n"})
        self.assertEqual(result["publication_status"], "due_push")
        self.assertFalse(result["commit_due"])
        self.assertTrue(result["due"])
        self.assertEqual(result["actions"], [checkpoint.PUSH_ACTION])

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
        with mock.patch.object(checkpoint, "_git", return_value=raw):
            refs, _, base = checkpoint._remote_refs(self.root, cfg, "topic")
        self.assertEqual(refs[base], oid.decode())

    def test_remote_refs_require_git_delimiters_and_exact_oids(self):
        """A listing with another delimiter, a bad ID or a repeated ref is refused."""
        oid, ref = b"a" * 64, b"refs/heads/main"
        record = oid + b"\t" + ref + b"\n"
        for raw in (oid + b" " + ref + b"\n", oid + b"\t\t" + ref + b"\n",
                    b"z" * 40 + b"\t" + ref + b"\n", record * 2, record + b"\n",
                    record[:-1], record.replace(b"main", b"other")):
            with self.subTest(raw=raw), mock.patch.object(checkpoint, "_git", return_value=raw):
                with self.assertRaises(checkpoint.CheckpointError):
                    checkpoint._remote_refs(self.root, CONFIG, "topic")
        tail = oid + b"\trefs/heads/archive/refs/heads/main\n"
        for raw, expected in ((b"", {}), (record, {"refs/heads/main": oid.decode()}), (tail, {}),
                              (tail + record, {"refs/heads/main": oid.decode()})):
            with mock.patch.object(checkpoint, "_git", return_value=raw):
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
            mock.patch.object(checkpoint, "_git", return_value=raw),
            self.assertRaisesRegex(checkpoint.CheckpointError, "malformed"),
        ):
            checkpoint._remote_refs(self.root, dict(CONFIG, base="main"), "topic")

    def test_remote_refs_refuse_a_requested_name_twice(self):
        """A repeated exact record is refused, also where the names end in each other."""
        nested, oid = b"refs/heads/checkpoint/refs/heads/main", b"1" * 40
        raw = b"".join(oid + b"\t" + name + b"\n" for name in (nested, b"refs/heads/main", nested))
        with (
            mock.patch.object(checkpoint, "_git", return_value=raw),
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


class ConfigValueTests(unittest.TestCase):
    """The reader of one `git config --null` value."""

    def test_multiline_credential_helper_is_a_value(self):
        """Git returns a helper of several lines whole; unset and empty stay apart from it."""
        with tempfile.TemporaryDirectory() as root, mock.patch.dict(os.environ, git_fixture_env(), clear=True):
            git(root, "init", "-q")

            def read():
                """Ask Git the way the transport check does."""
                return checkpoint._config_value(
                    checkpoint._git(root, "config", "--null", "--get", "credential.helper", ref_check=True))

            self.assertIsNone(read())
            for value in ("", "store", "!f() {\n  echo username=x\n}; f"):
                git(root, "config", "credential.helper", value)
                self.assertEqual(read(), value.encode())

    def test_malformed_config_answers_are_refused(self):
        """A cut value, two values or a failing Git are errors, not a missing helper."""
        for code, out, err in ((0, b"store", b""), (0, b"", b""), (0, b"a\0b\0", b""), (1, b"", b"fatal\n"), (128, b"", b"fatal\n")):
            with self.subTest(code=code, out=out), self.assertRaises(checkpoint.CheckpointError):
                checkpoint._config_value(subprocess.CompletedProcess([], code, out, err))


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


# One row per way the operating system finds or misses a program: label, program, PATH entries,
# the directory the child starts in (below the fixture root), and what the start does, either
# ("ran", status) or (exception name, errno). An "@" prefix names a path below the fixture root,
# left as written so that ".." is not collapsed; any other entry is relative, "" is empty.
NOT_FOUND = ("FileNotFoundError", errno.ENOENT)
NOT_PERMITTED = ("PermissionError", errno.EACCES)
LOOKUP_ROWS = (
    ("absolute path", "@bin/tool", (), "child", ("ran", 7)),
    ("bare name on an absolute entry", "tool", ("@bin",), "child", ("ran", 7)),
    ("first entry wins", "tool", ("@other", "@bin"), "child", ("ran", 8)),
    ("later entry after a missing directory", "tool", ("@nowhere", "@bin"), "child", ("ran", 7)),
    ("relative entry belongs to the child", "tool", ("bin",), "child", ("ran", 11)),
    ("relative entry, child at the root", "tool", ("bin",), ".", ("ran", 7)),
    ("empty entry is the child directory", "tool", ("", "@nowhere"), "child", ("ran", 10)),
    ("empty PATH is the child directory", "tool", ("",), "child", ("ran", 10)),
    ("child directory is not searched", "tool", ("@nowhere",), "child", NOT_FOUND),
    ("separator name belongs to the child", "bin/tool", ("@other",), "child", ("ran", 11)),
    ("dot slash name", "./tool", ("@bin",), "child", ("ran", 10)),
    ("dot dot name", "../bin/tool", ("@other",), "child", ("ran", 7)),
    ("dot dot after a missing folder, name", "missing/../bin/tool", (), ".", NOT_FOUND),
    ("dot dot after a missing folder, entry", "tool", ("@missing/../bin",), "child", NOT_FOUND),
    ("file without execute permission", "tool", ("@plain",), "child", NOT_PERMITTED),
    ("executable after a plain file", "tool", ("@plain", "@bin"), "child", ("ran", 7)),
    ("directory of that name", "tool", ("@dir",), "child", NOT_PERMITTED),
    ("absolute path without permission", "@plain/tool", (), "child", NOT_PERMITTED),
    ("missing program", "absent", ("@bin",), "child", NOT_FOUND),
    ("missing PATH directory", "tool", ("@nowhere",), ".", NOT_FOUND),
)
# The fixture programs: relative path, exit status, mode. Exit statuses tell which one started.
# The test process itself stands in decoy/, which holds programs of the same relative names: a
# lookup that used the parent's directory instead of the child's would start those.
LOOKUP_PROGRAMS = (
    ("bin/tool", 7, 0o755), ("other/tool", 8, 0o755), ("plain/tool", 9, 0o644),
    ("child/tool", 10, 0o755), ("child/bin/tool", 11, 0o755),
    ("decoy/tool", 12, 0o755), ("decoy/bin/tool", 13, 0o755),
)
START_ERRORS = (OSError, ValueError, IndexError, TypeError)


def run_status(start, argv, **options):
    """Exit status of argv started by a run-like function."""
    return start(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=20,
                 check=False, **options).returncode


def popen_status(start, argv, **options):
    """Exit status of argv started by a Popen-like function."""
    with start(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
               stderr=subprocess.PIPE, **options) as child:
        child.communicate(timeout=20)
        return child.returncode


def started(measure, start, argv, **options):
    """What one start did: ("ran", status), or the exception name, errno and file name."""
    try:
        return ("ran", measure(start, argv, **options))
    except START_ERRORS as error:
        return (type(error).__name__, getattr(error, "errno", None), getattr(error, "filename", None))


def finished(start, argv, **options):
    """What run-like start did: the completed process, or the failure with what it carries."""
    try:
        done = start(argv, **options)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        carried = [getattr(error, name, None) for name in ("returncode", "output", "stderr")]
        return (type(error).__name__, str(error), *carried)
    return ("done", done.args, done.returncode, done.stdout, done.stderr)


# The standard library start and the launch module's start of the same kind, side by side.
STARTERS = (
    ("run", run_status, subprocess.run, launch.run),
    ("popen", popen_status, subprocess.Popen, launch.popen),
)


# The helpers helper_guard serves (HELPERS) and the ones it takes from the hooks folder (FOLDERS):
# a helper added there is scanned for the names the scripts take from it.
HELPER_MODULES = tuple(dict.fromkeys((*helper_guard().HELPERS, *helper_guard().FOLDERS)))


def loaded_helper(value):
    """The helper a `load("X")` or `import_module("X")` call names, or None for any other node."""
    import ast

    if not isinstance(value, ast.Call) or not value.args:
        return None
    callee = value.func.attr if isinstance(value.func, ast.Attribute) else getattr(value.func, "id", "")
    first = value.args[0]
    named = isinstance(first, ast.Constant) and first.value in HELPER_MODULES
    return first.value if callee in ("load", "import_module") and named else None


def helper_aliases(nodes):
    """name -> helper for each name a parsed script uses for a helper module: the module's own
    name, `import X as alias`, and the variable that takes `load("X")` or `import_module("X")`
    (`launcher, reason = load("praetor_hook")`, helper_guard.py)."""
    import ast

    aliases = {module: module for module in HELPER_MODULES}
    for node in nodes:
        if isinstance(node, ast.Import):
            aliases.update({(item.asname or item.name): item.name for item in node.names
                            if item.name in HELPER_MODULES})
        elif isinstance(node, ast.Assign) and loaded_helper(node.value):
            target = node.targets[0]
            target = target.elts[0] if isinstance(target, ast.Tuple) else target
            if isinstance(target, ast.Name):
                aliases[target.id] = loaded_helper(node.value)
    return aliases


def helper_names_used(tree):
    """(module, name) pairs a parsed script takes from the helpers: `from X import name` (aliased
    or not), and `X.name` through every name the module goes by (`import X`, `import X as alias`,
    a variable that holds `load("X")`)."""
    import ast

    nodes = list(ast.walk(tree))
    aliases = helper_aliases(nodes)
    for node in nodes:
        if isinstance(node, ast.ImportFrom) and node.module in HELPER_MODULES:
            yield from ((node.module, item.name) for item in node.names)
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases:
            yield aliases[node.value.id], node.attr


class LaunchTests(unittest.TestCase):
    """The launch module starts what subprocess starts; only the Windows tree killer is chosen."""

    def setUp(self):
        """Keep every program, directory and PATH entry inside one fixture directory."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for relative, status, mode in LOOKUP_PROGRAMS:
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"#!/bin/sh\nexit {status}\n", encoding="utf-8")
            path.chmod(mode)
        (self.root / "dir/tool").mkdir(parents=True)
        origin = os.getcwd()
        self.addCleanup(os.chdir, origin)
        os.chdir(self.root / "decoy")

    def place(self, text):
        """A path below the fixture root for an @name, otherwise the text as written."""
        return os.path.join(str(self.root), text[1:]) if text.startswith("@") else text

    def child(self, entries, cwd):
        """The directory and the PATH-only environment one row starts its child with."""
        return {"cwd": str(self.root / cwd), "env": {"PATH": os.pathsep.join(map(self.place, entries))}}

    def compare(self, label, argv, **options):
        """Start argv both ways and return what the standard library start did."""
        for kind, measure, old, new in STARTERS:
            with self.subTest(row=label, start=kind):
                before = started(measure, old, argv, **options)
                self.assertEqual(started(measure, new, argv, **options), before)
        return before

    @unittest.skipIf(os.name == "nt", "the rows are execve lookups of shell programs")
    def test_lookup_matches_the_operating_system(self):
        """Relative and empty entries, the child's directory, dot-dot, permissions: no difference."""
        for label, program, entries, cwd, expected in LOOKUP_ROWS:
            argv = [self.place(program)]
            before = self.compare(label, argv, **self.child(entries, cwd))
            with self.subTest(row=label, check="expected"):
                self.assertEqual(before[:2], expected)

    @unittest.skipIf(os.name == "nt", "the rows are execve lookups of shell programs")
    def test_environment_and_argument_shapes(self):
        """An unset PATH, an inherited one, and every argv shape subprocess accepts or refuses."""
        tool = self.place("@bin/tool")
        options = {"cwd": str(self.root / "child")}
        shapes = (
            ("string argv", tool, ("ran", 7)), ("path-like program", [Path(tool)], ("ran", 7)),
            ("bytes program", [os.fsencode(tool)], ("ran", 7)), ("no program", [], ("IndexError", None)),
            ("NUL in the name", ["to\0ol"], ("ValueError", None)),
            ("program with arguments", [tool, "a b", ""], ("ran", 7)),
        )
        for label, argv, expected in shapes:
            self.assertEqual(self.compare(label, argv, **options)[:2], expected)
        self.assertEqual(self.compare("unset PATH", ["sh"], env={}, **options)[:2], ("ran", 0))
        with mock.patch.dict(os.environ, {"PATH": self.place("@bin")}):
            self.assertEqual(self.compare("inherited PATH", ["tool"], **options)[:2], ("ran", 7))

    def test_arguments_pass_through_unchanged(self):
        """The same argv object and the same options reach subprocess, on every platform."""
        argv = ["tool", "a b"]
        options = {"cwd": str(self.root), "env": {"PATH": "x"}, "start_new_session": True}
        for name, start in (("run", launch.run), ("Popen", launch.popen)):
            with self.subTest(start=name), mock.patch.object(launch.subprocess, "Popen") as stdlib:
                child = stdlib.return_value.__enter__.return_value
                child.communicate.return_value = (None, None)
                child.poll.return_value = 0
                result = start(argv, **options)
            if name == "Popen":
                self.assertIs(result, stdlib.return_value)
            else:
                self.assertIs(result.args, child.args)
                self.assertEqual(result.returncode, 0)
            self.assertEqual(len(stdlib.call_args.args), 1)
            self.assertIs(stdlib.call_args.args[0], argv)
            self.assertEqual(stdlib.call_args.kwargs, options)

    @unittest.skipIf(os.name == "nt", "the rows start shell programs")
    def test_run_options_match_the_standard_library(self):
        """input, capture_output, text, check, timeout and a stream set twice end as in subprocess.run."""
        both = "echo out; echo err >&2"
        waits = 'printf partial; echo $$ > "$1"; exec sleep 60'
        pid = self.root / "pid"
        rows = (
            ("input bytes", ["cat"], {"input": b"in", "capture_output": True}),
            ("input text", ["cat"], {"input": "in", "text": True, "capture_output": True}),
            ("empty input", ["cat"], {"input": b"", "capture_output": True}),
            ("input with stdin", ["cat"], {"input": b"x", "stdin": subprocess.DEVNULL}),
            ("capture with stdout", ["cat"], {"capture_output": True, "stdout": subprocess.PIPE}),
            ("capture with stderr", ["cat"], {"capture_output": True, "stderr": subprocess.PIPE}),
            ("one stream piped", ["sh", "-c", both], {"stdout": subprocess.DEVNULL, "stderr": subprocess.PIPE}),
            ("failure unchecked", ["sh", "-c", both + "; exit 3"], {"capture_output": True}),
            ("failure checked", ["sh", "-c", both + "; exit 3"], {"check": True, "capture_output": True}),
            ("success checked", ["sh", "-c", both], {"check": True, "capture_output": True, "text": True}),
            ("timeout keeps output", ["sh", "-c", waits, "sh", str(pid)], {"timeout": 1.5, "capture_output": True}),
        )
        for label, argv, options in rows:
            options = {**options, "cwd": str(self.root)}
            results = []
            for start in (subprocess.run, launch.run):
                with self.subTest(row=label, start=start.__module__):
                    begun = time.monotonic()
                    results.append(finished(start, argv, **options))
                    self.assertLess(time.monotonic() - begun, 30, "the child was left running")
                    if label == "timeout keeps output":
                        with self.assertRaises(ProcessLookupError):
                            os.kill(int(pid.read_text(encoding="utf-8")), 0)
            with self.subTest(row=label, check="same result"):
                self.assertEqual(results[0], results[1])
        self.assertEqual(results[0][0], "TimeoutExpired")
        self.assertEqual(results[0][3], b"partial")

    @unittest.skipIf(os.name == "nt", "the row starts a shell program")
    def test_run_kills_the_child_when_waiting_is_interrupted(self):
        """An interrupt while waiting kills the child and reaches the caller, as in subprocess.run."""
        for start in (subprocess.run, launch.run):
            seen = []

            def interrupted(process, *args, **options):
                """Stand in for communicate: note the child, then interrupt the wait."""
                seen.append(process.pid)
                raise KeyboardInterrupt

            with self.subTest(start=start.__module__):
                with mock.patch.object(subprocess.Popen, "communicate", interrupted):
                    with self.assertRaises(KeyboardInterrupt):
                        start(["sleep", "30"], cwd=str(self.root))
                with self.assertRaises(ProcessLookupError):
                    os.kill(seen[0], 0)

    @unittest.skipIf(os.name == "nt", "CreateProcess reports no file name for a missing program")
    def test_missing_tool_keeps_its_name(self):
        """A program the operating system cannot find reaches the caller as its own bare name."""
        for start in (launch.run, launch.popen):
            with self.subTest(start=start.__name__), self.assertRaises(FileNotFoundError) as failure:
                start(["lefthook"], cwd=str(self.root), env={"PATH": str(self.root)})
            self.assertEqual(failure.exception.filename, "lefthook")
        with self.assertRaises(common.HookError) as failure:
            common.run_bounded(["lefthook"], cwd=str(self.root), env={"PATH": str(self.root)})
        self.assertEqual(str(failure.exception), common.missing_tool_line("lefthook"))

    def test_tree_killer_ignores_path(self):
        """Where Windows names no folder, only SystemRoot supplies taskkill, even when PATH offers one."""
        for relative in ("taskkill.exe", "System32/taskkill.exe"):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        # Windows answers first; where it cannot (no Windows, no ctypes) SystemRoot supplies the folder.
        with self.tree_killer_host({"SystemRoot": str(self.root)}, "") as run:
            common._kill_process_tree(mock.Mock(pid=123), 0.5)
            system = os.path.join(str(self.root), "System32", "taskkill.exe")
            self.assertEqual(run.call_args.args[0], [system, "/F", "/T", "/PID", "123"])
            self.assertEqual(run.call_args.kwargs["timeout"], 0.5)
            run.reset_mock()
            os.environ["SystemRoot"] = ""
            child = mock.Mock(pid=123)
            common._kill_process_tree(child)
            child.kill.assert_called_once_with()
            run.assert_not_called()

    @contextlib.contextmanager
    def tree_killer_host(self, environment, system):
        """A host whose environment is PATH (the fixture folder) and environment, and whose Windows
        names the folder system ("" for none); yields the mock that stands for launch.run."""
        env = {"PATH": str(self.root), **environment}
        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch.object(launch, "_windows_system_directory", return_value=system),
            mock.patch.object(launch, "run") as run,
        ):
            yield run

    def test_tree_killer_is_found_through_windows_without_systemroot(self):
        """Positive: SystemRoot unset, empty or relative, the system directory Windows names
        supplies taskkill and the tree is asked for, never a PATH entry. Boundary: Windows' answer
        wins over an inherited SystemRoot that names another folder."""
        system = os.path.join(str(self.root), "windows", "System32")
        killer = os.path.join(system, "taskkill.exe")
        for label, extra in (("unset", {}), ("empty", {"SystemRoot": ""}),
                             ("relative", {"SystemRoot": "windows"}),
                             ("elsewhere", {"SystemRoot": str(self.root / "elsewhere")})):
            with self.subTest(systemroot=label), self.tree_killer_host(extra, system) as run:
                self.assertEqual(launch.taskkill(), killer)
                common._kill_process_tree(mock.Mock(pid=123), 0.5)
                self.assertEqual(run.call_args.args[0], [killer, "/F", "/T", "/PID", "123"])

    def test_tree_killer_without_windows_or_systemroot_is_a_missing_file(self):
        """Negative: neither Windows nor a usable SystemRoot names the folder, and PATH offers a
        taskkill: the locator raises FileNotFoundError for taskkill.exe and the direct child is
        killed alone, with no tree request."""
        (self.root / "taskkill.exe").touch()
        for label, extra in (("unset", {}), ("empty", {"SystemRoot": ""}), ("relative", {"SystemRoot": "windows"})):
            with self.subTest(systemroot=label), self.tree_killer_host(extra, "") as run:
                with self.assertRaises(FileNotFoundError) as failure:
                    launch.taskkill()
                self.assertEqual((failure.exception.errno, failure.exception.filename), (errno.ENOENT, "taskkill.exe"))
                child = mock.Mock(pid=123)
                common._kill_process_tree(child)
                child.kill.assert_called_once_with()
                run.assert_not_called()

    def test_windows_system_directory_answers_are_judged(self):
        """GetSystemDirectoryW answers with a length: a path shorter than the buffer is taken, a
        failure (0), a path that fills the buffer, an OSError, a ctypes without windll and no
        ctypes at all each give an empty answer, so the caller falls back to SystemRoot."""
        import ctypes
        import types

        limit = launch.SYSTEM_DIRECTORY_CHARS
        folder = "C:\\Windows\\System32"
        for label, answer, text, expected in (
            ("a path", len(folder), folder, folder),
            ("the longest path the buffer holds", limit - 1, "a" * (limit - 1), "a" * (limit - 1)),
            ("a path that fills the buffer", limit, "a" * limit, ""),
            ("a larger size than the buffer", limit + 40, "", ""),
            ("a failure", 0, "", ""),
        ):
            kernel = mock.Mock()
            kernel.GetSystemDirectoryW.side_effect = lambda buffer, size, text=text, answer=answer: (
                setattr(buffer, "value", text[: size - 1]), answer)[1]
            with self.subTest(case=label), mock.patch.object(ctypes, "windll", mock.Mock(kernel32=kernel), create=True):
                self.assertEqual(launch._windows_system_directory(), expected)
                self.assertEqual(kernel.GetSystemDirectoryW.call_args.args[1], limit)
        failing = mock.Mock()
        failing.GetSystemDirectoryW.side_effect = OSError("no kernel32")
        with self.subTest(case="an OSError"), mock.patch.object(ctypes, "windll", mock.Mock(kernel32=failing), create=True):
            self.assertEqual(launch._windows_system_directory(), "")
        without_windll = types.SimpleNamespace(create_unicode_buffer=ctypes.create_unicode_buffer)
        with self.subTest(case="no windll"), mock.patch.dict(sys.modules, {"ctypes": without_windll}):
            self.assertEqual(launch._windows_system_directory(), "")
        with self.subTest(case="no ctypes"), mock.patch.dict(sys.modules, {"ctypes": None}):
            self.assertEqual(launch._windows_system_directory(), "")

    @unittest.skipUnless(os.name == "nt", "only Windows names its system directory")
    def test_windows_names_the_tree_killer_without_systemroot(self):
        """On Windows itself, with SystemRoot gone from the environment the tree killer is found."""
        with mock.patch.dict(os.environ, {"PATH": str(self.root)}, clear=True):
            self.assertTrue(os.path.isfile(launch.taskkill()), launch.taskkill())

    def test_cannot_override_checked_executable(self):
        """A keyword cannot replace the program or route it through a shell."""
        for options in ({"shell": True}, {"executable": sys.executable}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                launch.run(["missing"], **options)
            with self.subTest(options=options, start="popen"), self.assertRaises(ValueError):
                launch.popen(["missing"], **options)

    def hook_tree(self):
        """A copy of the hook and helper scripts a client starts, with no test file."""
        for relative in (".config/agent/hooks", ".config/lefthook/scripts"):
            shutil.copytree(ROOT / relative, self.root / relative,
                            ignore=shutil.ignore_patterns("test_*", "__pycache__"))
        return self.root / ".config"

    def guarded_scripts(self):
        """The scripts under .config/agent/hooks that call helper_guard before their imports."""
        found = {path.name for path in (self.root / ".config/agent/hooks").glob("*.py")
                 if 'helper_guard["refusal"](' in path.read_text(encoding="utf-8")}
        # scripts/test_checkpoint_hooks.py holds each registered script to this set.
        self.assertLessEqual({"block_evasion.py", "checkpoint.py", "checkpoint_scope.py",
                              "cloud_bootstrap.py", "codex_pre_tool.py", "command_guard.py"}, found)
        return found

    def refusals(self, scripts, environment=None, flags=("-B",), payload=None):
        """Start each script on a payload that would pass the guard; map name to the process."""
        if payload is None:  # b"" is a payload too: the end of the input at once
            payload = b'{"tool_name":"Bash","tool_input":{"command":"git status"},"cwd":"/"}'
        return {
            name: subprocess.run([sys.executable, *flags, str(self.root / ".config/agent/hooks" / name)],
                                 input=payload, capture_output=True, timeout=20, check=False,
                                 env=environment)
            for name in scripts
        }

    def test_the_refusals_helper_sends_an_empty_payload_as_empty(self):
        """The helper that starts each script substitutes its default call only when it is given no
        payload at all: b"" is a payload, the end of the input at once, and the cases that send it
        (no payload for a receipt, the repeated-stop matrix) must reach the script as that."""
        with mock.patch.object(subprocess, "run") as run:
            self.refusals(("checkpoint.py",), payload=b"")
            self.assertEqual(run.call_args.kwargs["input"], b"")
            self.refusals(("checkpoint.py",))
            self.assertIn(b"git status", run.call_args.kwargs["input"])

    def assert_refused(self, name, result, helper):
        """Exit 2, the helper named, no traceback and no approval on stdout."""
        with self.subTest(script=name, helper=helper):
            self.assertEqual(result.returncode, 2, result)
            self.assertIn(helper.encode(), result.stderr)
            self.assertNotIn(b"Traceback", result.stderr)
            self.assertNotIn(b"allow", result.stdout)
            self.assertNotIn(b"PRAETOR_COMMAND_POLICY_OK", result.stdout)
            self.assertNotIn(b"PRAETOR_CHECKPOINT_SCOPE_OK", result.stdout)

    def test_missing_launch_refuses_guard(self):
        """Every script a client starts refuses, with exit 2 and the helper named, when a helper
        is missing, empty, cut short or broken; no case ends in a traceback or an approval."""
        self.hook_tree()
        scripts = self.guarded_scripts()
        for name, result in self.refusals(scripts).items():
            with self.subTest(script=name, case="intact"):
                self.assertNotIn(b"hook helper", result.stderr)
        for helper, cases in BROKEN_HELPERS.items():
            path = self.root / ".config/lefthook/scripts" / helper
            original = path.read_bytes()
            self.addCleanup(path.write_bytes, original)
            for label, text in {**cases, **GUARD_ONLY.get(helper, {})}.items():
                if text is None:
                    path.unlink()
                else:
                    path.write_text(text, encoding="utf-8")
                with self.subTest(helper=helper, case=label):
                    for name, result in self.refusals(scripts).items():
                        self.assert_refused(name, result, helper)
                path.write_bytes(original)

    def test_missing_command_guard_refuses_its_importers(self):
        """codex_pre_tool.py and checkpoint_scope.py import command_guard.py: with it missing,
        empty, cut short or broken each refuses with exit 2, the file named and no traceback; a
        script that does not import it is not refused for it."""
        self.hook_tree()
        path = self.root / ".config/agent/hooks/command_guard.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        others = sorted(self.guarded_scripts() - {"command_guard.py", *IMPORTS_COMMAND_GUARD})
        for label, text in BROKEN_GUARD.items():
            if text is None:
                path.unlink()
            else:
                path.write_text(text, encoding="utf-8")
            with self.subTest(case=label):
                for name, result in self.refusals(IMPORTS_COMMAND_GUARD).items():
                    self.assert_refused(name, result, "command_guard")
                for name, result in self.refusals(others).items():
                    with self.subTest(script=name):
                        self.assertNotIn(b"command_guard", result.stderr)
            path.write_bytes(original)

    def test_missing_helper_guard_refuses_every_script(self):
        """The guard module itself is missing, empty, cut short or broken, or ends the interpreter
        with exit 0 or 1 as it loads or runs: each script refuses with exit 2 and one reason line
        naming it, never with a traceback that exits 1 and never with the guard's own exit code."""
        self.hook_tree()
        path = self.root / ".config/agent/hooks/helper_guard.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        cases = {
            "missing": None,
            "empty": "",
            "syntax error": "def refusal(:\n",
            "raises on import": 'raise RuntimeError("cut short")\n',
            "cut short": "def other():\n    return None\n",
            "refusal raises": "def refusal(*arguments):\n    raise OSError('cut short')\n",
            # SystemExit is no Exception: an entry block that left it alone would exit with the
            # guard's own code, and exit 0 passes the call.
            "exits 0 at import": "import sys\nsys.exit(0)\n",
            "exits 1 at import": "raise SystemExit(1)\n",
            "refusal exits 0": "def refusal(*arguments):\n    raise SystemExit(0)\n",
        }
        for label, text in cases.items():
            if text is None:
                path.unlink()
            else:
                path.write_text(text, encoding="utf-8")
            with self.subTest(case=label):
                for name, result in self.refusals(self.guarded_scripts()).items():
                    self.assert_refused(name, result, "helper_guard.py")
                    self.assertEqual(result.stderr.count(b"\n"), 1, result.stderr)
            path.write_bytes(original)

    def assert_guard_error_on_one_bounded_line(self, scripts):
        """Each script, refusing a helper_guard.py whose import raises an error of many lines and
        100000 characters (or of control characters), exits 2 with nothing on stdout and names the
        error on one printable stderr line of at most DETAIL_LIMIT characters in all (the fixed
        text of the line counts), first words kept and the closing words never cut."""
        path = self.root / ".config/agent/hooks/helper_guard.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        stop = b'{"hook_event_name":"Stop","session_id":"s"}'
        broken = (("many lines", '"first line\\nsecond line " + "x" * 100000'),
                  ("control characters", '"first line\\x1b[31m\\u2028second line" * 400'))
        for label, message in broken:
            path.write_text(f"raise RuntimeError({message})\n", encoding="utf-8")
            for name, result in self.refusals(scripts, payload=stop).items():
                with self.subTest(script=name, case=label):
                    self.assertEqual((result.returncode, result.stdout), (2, b""), result)
                    # A Windows text stream ends the line with CRLF; the line itself is the same.
                    stderr = result.stderr.replace(b"\r\n", b"\n")
                    self.assertEqual(stderr.count(b"\n"), 1, stderr[:200])
                    shown = stderr.decode().rstrip("\n")
                    self.assertLessEqual(len(shown), ADAPTER.DETAIL_LIMIT, shown)
                    opening = "Praetor: helper_guard.py missing or unusable ("
                    closing = "); call refused. Rerun praetorctl adopt."
                    self.assertTrue(shown.startswith(opening) and shown.endswith(closing), shown)
                    detail = shown[len(opening):-len(closing)]
                    # The error text itself is what the limit bounds, the fixed words aside, and a
                    # long one fills the room the whole line leaves it.
                    self.assertLessEqual(len(detail), ADAPTER.DETAIL_LIMIT, name)
                    room = ADAPTER.DETAIL_LIMIT - len(opening) - len(closing)
                    self.assertEqual(len(detail), room, name)
                    self.assertTrue(shown.isprintable(), result.stderr[:200])
                    self.assertIn(b"helper_guard.py missing or unusable (first line", result.stderr)
        path.write_bytes(original)

    def test_the_adapter_names_a_guard_error_on_one_bounded_line(self):
        """Negative: a helper_guard.py whose import raises an error of many lines and 100000
        characters is named by the adapter on one stderr line of at most DETAIL_LIMIT characters
        (the guard bounds its own reason the same way), exit 2, no traceback. Positive: its first
        words are kept, line breaks and control characters turned into spaces. Boundary: the
        adapter's line breaker holds the guard's, character for character, for any text the scan
        reads whole, and an error of exactly the limit is kept."""
        self.hook_tree()
        self.assert_guard_error_on_one_bounded_line(("checkpoint.py",))
        guard = helper_guard()
        self.assertEqual(ADAPTER.DETAIL_LIMIT, guard.DETAIL_LIMIT)
        limit = ADAPTER.DETAIL_LIMIT
        for text in ("a\nb", "a\r\nb\u2028c\x1b[0m d", "  spaced   out  ", "", "x" * limit,
                     "x" * (limit + 1), "\ud800\n\U0001F600" * 100):
            with self.subTest(text=text[:20]):
                self.assertEqual(ADAPTER.one_line(text), guard.one_line(text)[:guard.DETAIL_LIMIT])
        self.assertEqual(len(ADAPTER.one_line("x" * ADAPTER.DETAIL_LIMIT)), ADAPTER.DETAIL_LIMIT)
        self.assert_the_three_say_writers_are_one(guard)

    def assert_the_three_say_writers_are_one(self, guard):
        """The adapter, the guard and the launcher each write a line to stderr through their own
        say (HISS-19: each stands without the others when they cannot load): the line is the same,
        for text of any length and kind, and a stderr that cannot take it (none at all, or one
        that raises) takes none without an exception."""
        owners = (ADAPTER, guard, launcher_module())
        self.assertEqual({owner.DETAIL_LIMIT for owner in owners}, {300})
        for head, detail, tail in (("a (", "x\ny" * 1000, "); b"), ("a (", "short", "); b"),
                                   ("", "\x1b[0m\u2028" * 500, ""), ("h" * 400, "d", "t"),
                                   ("a (", "e" * 300, ")")):
            lines = []
            for owner in owners:
                errors = io.StringIO()
                with contextlib.redirect_stderr(errors):
                    owner.say(head, detail, tail)
                lines.append(errors.getvalue())
            with self.subTest(head=head[:5], size=len(detail)):
                self.assertEqual(lines[0], lines[1])
                self.assertEqual(lines[0], lines[2])
                self.assertLessEqual(len(lines[0]), 301)
                self.assertTrue(lines[0].endswith("\n") and lines[0][:-1].isprintable())
        broken = mock.Mock(write=mock.Mock(side_effect=BrokenPipeError()))
        for owner in owners:
            for stream in (None, broken, io.StringIO()):
                with self.subTest(owner=owner.__name__, stream=type(stream).__name__), \
                        mock.patch.object(sys, "stderr", stream):
                    owner.say("praetor hook: refused")

    def test_every_guarded_script_names_a_guard_error_on_one_bounded_line(self):
        """Negative: with a helper_guard.py that raises a long error of many lines, every script
        that runs the guard in its entry block (all of guarded_scripts: the adapter and the five
        that carry the same block) refuses with exit 2 and one bounded printable line, the same
        bound as the adapter. Positive: the first words of the error are kept."""
        self.hook_tree()
        scripts = sorted(self.guarded_scripts())
        self.assertGreaterEqual(len(scripts), 6, scripts)
        self.assert_guard_error_on_one_bounded_line(scripts)

    def test_a_helper_guard_of_another_checkout_never_stands_in(self):
        """Negative: with this tree's helper_guard.py missing, another checkout's helper_guard.py
        on PYTHONPATH cannot judge the call, even one that passes every call: each script refuses
        with exit 2 and names the file. Positive: with the sibling there, the foreign one never
        runs, even one that would refuse every call."""
        self.hook_tree()
        foreign = self.root / "foreign-checkout"
        foreign.mkdir()
        guard = foreign / "helper_guard.py"
        environment = dict(os.environ, PYTHONPATH=str(foreign))
        path = self.root / ".config/agent/hooks/helper_guard.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        scripts = self.guarded_scripts()
        guard.write_text("def refusal(*arguments):\n    return None\n", encoding="utf-8")
        path.unlink()
        for name, result in self.refusals(scripts, environment).items():
            self.assert_refused(name, result, "helper_guard.py")
        path.write_bytes(original)
        guard.write_text("import sys\n\ndef refusal(*arguments):\n    sys.stderr.write('foreign guard ran')\n"
                         "    return 2\n", encoding="utf-8")
        for name, result in self.refusals(scripts, environment).items():
            with self.subTest(script=name, case="sibling present"):
                self.assertNotIn(b"foreign guard ran", result.stderr)
                self.assertNotIn(b"hook helper", result.stderr)

    def foreign_helpers(self, names):
        """A folder of copies of the named helpers as another checkout holds them, each of which
        writes FOREIGN_MARK on stderr as it is imported: a call that one of them serves shows it."""
        guard = helper_guard()
        foreign = self.root / "foreign-checkout"
        foreign.mkdir()
        for name in names:
            text = (guard.FOLDERS.get(name, guard.SCRIPTS) / f"{name}.py").read_text(encoding="utf-8")
            mark = f"import sys\nsys.stderr.write('{FOREIGN_MARK} {name}\\n')\n"
            (foreign / f"{name}.py").write_text(mark + text, encoding="utf-8")
        return foreign

    def test_a_launcher_of_another_checkout_never_stands_in(self):
        """Negative: with this tree's praetor_hook.py missing and its launch.py unable to run a
        process, a praetor_hook.py of another checkout on PYTHONPATH, one that finds every launch
        module fit and approves every refusal, cannot judge the call: each script refuses with
        exit 2 and names praetor_hook.py, as it does with nothing on PYTHONPATH."""
        self.hook_tree()
        foreign = self.root / "foreign-checkout"
        foreign.mkdir()
        (foreign / "praetor_hook.py").write_text(FOREIGN_LAUNCHER, encoding="utf-8")
        (self.root / ".config/agent/hooks/praetor_hook.py").unlink()
        (self.root / ".config/lefthook/scripts/launch.py").write_text(
            BROKEN_HELPERS["launch.py"]["run exits"], encoding="utf-8")
        scripts = self.guarded_scripts()
        for label, environment in (("no PYTHONPATH", None),
                                   ("foreign launcher", dict(os.environ, PYTHONPATH=str(foreign)))):
            for name, result in self.refusals(scripts, environment).items():
                with self.subTest(script=name, case=label):
                    self.assert_refused(name, result, "praetor_hook.py")
                    self.assertNotIn(FOREIGN_MARK.encode(), result.stderr)

    def test_helpers_of_another_checkout_never_stand_in(self):
        """Negative: an intact tree behind a folder of another checkout on PYTHONPATH (with and
        without the script folder on sys.path) is served by its own helpers: none of the five
        foreign copies is imported, and no call is refused. Boundary: a foreign launch.py that an
        earlier import (sitecustomize) already put into sys.modules is no helper either: each
        script refuses with exit 2 and names launch.py."""
        self.hook_tree()
        guard = helper_guard()
        foreign = self.foreign_helpers((*guard.HELPERS, "command_guard"))
        scripts = self.guarded_scripts()
        tree = self.root / ".config"
        behind = os.pathsep.join(str(folder) for folder in
                                 (foreign, tree / "lefthook/scripts", tree / "agent/hooks"))
        for label, extra in (("PYTHONPATH", {}), ("PYTHONSAFEPATH", {"PYTHONSAFEPATH": "1"})):
            for name, result in self.refusals(scripts, dict(os.environ, PYTHONPATH=behind, **extra)).items():
                with self.subTest(script=name, case=label):
                    self.assertNotIn(FOREIGN_MARK.encode(), result.stderr)
                    self.assertNotIn(b"hook helper", result.stderr)
        (foreign / "sitecustomize.py").write_text("import launch\n", encoding="utf-8")
        for name, result in self.refusals(scripts, dict(os.environ, PYTHONPATH=str(foreign))).items():
            with self.subTest(script=name, case="imported before the guard"):
                self.assert_refused(name, result, "launch.py")

    def test_a_script_folder_missing_from_the_path_does_not_open_the_guard(self):
        """PYTHONSAFEPATH, -P and -I leave the script's folder off sys.path: the guard puts it
        first, so an intact tree is served, and a broken helper still refuses with exit 2."""
        self.hook_tree()
        scripts = self.guarded_scripts()
        intact = self.refusals(scripts, dict(os.environ, PYTHONSAFEPATH="1"))
        for name, result in intact.items():
            with self.subTest(script=name, case="PYTHONSAFEPATH intact"):
                self.assertNotIn(b"ModuleNotFoundError", result.stderr)
                self.assertNotIn(b"hook helper", result.stderr)
        path = self.root / ".config/lefthook/scripts/common.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        path.unlink()
        for label, environment, flags in (("PYTHONSAFEPATH", dict(os.environ, PYTHONSAFEPATH="1"), ("-B",)),
                                          ("-I", None, ("-B", "-I"))):
            for name, result in self.refusals(scripts, environment, flags).items():
                with self.subTest(script=name, case=label):
                    self.assert_refused(name, result, "common")
        path.write_bytes(original)

    def stop_call(self, client, event, active):
        """praetor_hook.py of the copied tree on one stop payload, no engine anywhere."""
        payload = json.dumps({"hook_event_name": event, "stop_hook_active": active}).encode()
        launcher = self.root / ".config/agent/hooks/praetor_hook.py"
        return subprocess.run([sys.executable, "-B", str(launcher), client, "stop"], input=payload,
                              env=dict(os.environ, PATH=""), capture_output=True, timeout=60, check=False)

    def assert_one_blocked_then_halted(self, helper):
        """A first stop is refused with exit 2; the stop after it is halted, so the turn ends."""
        for client, event in (("claude", "Stop"), ("codex", "Stop"), ("gemini", "AfterAgent")):
            with self.subTest(client=client, helper=helper, active=False):
                first = self.stop_call(client, event, False)
                self.assertEqual((first.returncode, first.stdout), (2, b""), first.stderr)
                self.assertNotIn(b"Traceback", first.stderr)
            with self.subTest(client=client, helper=helper, active=True):
                again = self.stop_call(client, event, True)
                self.assertEqual(again.returncode, 0, again.stderr)
                self.assertNotIn(b"Traceback", again.stderr)
                halt = json.loads(again.stdout)
                self.assertIs(halt["continue"], False)
                self.assertIn(helper, halt["stopReason"])

    def test_a_repeated_stop_is_halted_when_a_helper_is_missing(self):
        """No engine serves stop, so praetor_hook.py hands it to checkpoint.py; with common.py
        missing the guard refuses the first stop and halts the repeated one, never a loop."""
        self.hook_tree()
        path = self.root / ".config/lefthook/scripts/common.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        path.unlink()
        self.assert_one_blocked_then_halted("common.py")
        path.write_bytes(original)

    def test_a_repeated_stop_is_halted_when_the_guard_itself_is_missing(self):
        """The launcher is the second barrier: checkpoint.py cannot name a missing guard, and the
        launcher still halts the stop that already continued once."""
        self.hook_tree()
        path = self.root / ".config/agent/hooks/helper_guard.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        path.unlink()
        self.assert_one_blocked_then_halted("praetor hook")
        path.write_bytes(original)

    def test_a_repeated_stop_is_halted_when_the_launcher_is_unusable(self):
        """Negative: with praetor_hook.py missing, empty, cut short (it imports and lacks the names
        the answer takes), or replaced in sys.modules by a module of another checkout, no launcher
        answers the refusal, and the guard halts the stop that
        already continued once (exit 0, continue:false naming the launcher) in every script,
        instead of exit 2 on every call. Boundary: a first stop, a repeated event that is no stop,
        and a payload that is no object are refused with exit 2 and an empty stdout."""
        self.hook_tree()
        path = self.root / ".config/agent/hooks/praetor_hook.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        foreign = self.root / "foreign-checkout"
        foreign.mkdir()
        (foreign / "sitecustomize.py").write_text(
            "import sys\nimport types\nsys.modules['praetor_hook'] = types.ModuleType('praetor_hook')\n",
            encoding="utf-8")
        scripts = self.guarded_scripts()
        # A file that imports cleanly and answers nothing: empty, or cut before the statement that
        # defines refusal (the file defines drain and read_stdin, and no refusal, emit or smoke).
        cut_before_refusal = original.decode("utf-8").partition("def refusal(")[0]
        cases = (("missing", None, None), ("syntax error", "def refusal(:\n", None),
                 ("empty", "", None), ("cut before refusal", cut_before_refusal, None),
                 ("preloaded foreign module", None, dict(os.environ, PYTHONPATH=str(foreign))))
        halts = ((b'{"hook_event_name":"Stop","stop_hook_active":true}', "Stop"),
                 (b'{"hook_event_name":"AfterAgent","stop_hook_active":true}', "AfterAgent"))
        blocks = (b'{"hook_event_name":"Stop","stop_hook_active":false}',
                  b'{"hook_event_name":"Stop"}',
                  b'{"hook_event_name":"PostToolUse","stop_hook_active":true}',
                  b'{"hook_event_name":"Stop","stop_hook_active":"true"}', b"{", b"[]", b"")
        for label, text, environment in cases:
            if label == "missing":
                path.unlink()
            elif text is not None:
                path.write_text(text, encoding="utf-8")
            for payload, event in halts:
                for name, result in self.refusals(scripts, environment, payload=payload).items():
                    with self.subTest(case=label, script=name, event=event):
                        self.assertEqual(result.returncode, 0, result)
                        self.assertNotIn(b"Traceback", result.stderr)
                        halt = json.loads(result.stdout)
                        self.assertIs(halt["continue"], False)
                        self.assertIn("praetor_hook.py", halt["stopReason"])
            for payload in blocks:
                for name, result in self.refusals(scripts, environment, payload=payload).items():
                    with self.subTest(case=label, script=name, payload=payload):
                        self.assertEqual((result.returncode, result.stdout), (2, b""), result)
                        self.assertIn(b"praetor_hook.py", result.stderr)
            path.write_bytes(original)

    def test_a_same_named_file_in_the_other_folder_never_outranks_a_helper(self):
        """Negative: a stray copy of each helper in the folder that does not hold it (the launcher
        and command_guard.py among the scripts, the lefthook helpers among the hooks), each raising
        as it is imported, serves nothing: every helper comes from the folder it lives in and no
        call is refused. The two folders stand in either order on sys.path, and the helper's own
        folder is put first as it is imported."""
        self.hook_tree()
        hooks = self.root / ".config/agent/hooks"
        scripts_folder = self.root / ".config/lefthook/scripts"
        strays = [(scripts_folder, name) for name in ("command_guard", "praetor_hook")]
        strays += [(hooks, name) for name in ("launch", "checkpoint_session", "common")]
        for folder, name in strays:
            (folder / f"{name}.py").write_text(
                f"import sys\nsys.stderr.write('{FOREIGN_MARK} {name}\\n')\nraise RuntimeError('stray')\n",
                encoding="utf-8")
        for name, result in self.refusals(self.guarded_scripts()).items():
            with self.subTest(script=name):
                self.assertNotIn(FOREIGN_MARK.encode(), result.stderr)
                self.assertNotIn(b"hook helper", result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)

    def test_a_refused_call_that_is_not_a_stop_is_never_halted(self):
        """stop_hook_active on a tool event does not end the session: exit 2, no halt answer."""
        self.hook_tree()
        path = self.root / ".config/lefthook/scripts/common.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        path.unlink()
        payload = b'{"hook_event_name": "PostToolUse", "stop_hook_active": true}'
        for name, result in self.refusals(("checkpoint.py", "command_guard.py"), payload=payload).items():
            with self.subTest(script=name):
                self.assertEqual((result.returncode, result.stdout), (2, b""), result.stderr)
        path.write_bytes(original)

    def launcher_call(self, pair, payload, folder=None, environment=None):
        """praetor_hook.py of the copied tree (or of folder) on one payload, no engine anywhere: the
        environment given (the one a guard run had, a preload included) with an empty PATH."""
        launcher = (folder or self.root / ".config/agent/hooks") / "praetor_hook.py"
        return subprocess.run([sys.executable, "-B", str(launcher), *pair], input=payload,
                              env=dict(environment or os.environ, PATH=""), capture_output=True,
                              timeout=60, check=False)

    def unchecked_lines(self, result):
        """The lines of stderr that call a launch unchecked against its projected context."""
        return [line for line in result.stderr.decode().splitlines() if "unchecked against" in line]

    def broken_launch(self, text):
        """Replace launch.py of the copied tree with text (None deletes it); put back after the test."""
        path = self.root / ".config/lefthook/scripts/launch.py"
        if not hasattr(self, "launch_original"):
            self.launch_original = path.read_bytes()
            self.addCleanup(path.write_bytes, self.launch_original)
        if text is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(text, encoding="utf-8")

    def test_a_receipt_the_launcher_cannot_run_names_the_unchecked_launch(self):
        """Positive: with launch.py unusable in every way the cases hold, praetor_hook.py refuses the
        receipt of a Claude Agent launch with exit 2 as before, and stderr names the launch as
        unconfirmed, its receipt run unknown, never as not run: the agent by its description (its
        tool_use_id without one) and its native agentId, and the stop to make if its brief asked
        read-only work. Negative: another row, client, tool or event, a payload that is no object
        and an empty one add no line. Boundary: control characters become one printable line, and
        40 astral characters, or 5000, stay a bounded line of output characters."""
        self.hook_tree()
        receipt = ("claude", "dispatch-receipt")
        for label, text in BROKEN_HELPERS["launch.py"].items():
            self.broken_launch(text)
            result = self.launcher_call(receipt, agent_receipt())
            with self.subTest(case=label):
                self.assertEqual((result.returncode, result.stdout), (2, b""), result)
                lines = self.unchecked_lines(result)
                self.assertEqual(len(lines), 1, result.stderr)
                self.assertIn('launch of agent "Audit the parser" (agentId "agent-receipt") '
                              "unconfirmed, receipt run unknown", lines[0])
                self.assertIn("If its brief asked read-only work, stop that agent", lines[0])
                self.assertNotIn("not run", lines[0])
        self.broken_launch(BROKEN_HELPERS["launch.py"]["run exits"])
        for changes in ({"tool_input": {"description": None}}, {"tool_input": []},
                        {"tool_input": {"description": " \n\t "}}):
            with self.subTest(changes=changes):
                lines = self.unchecked_lines(self.launcher_call(receipt, agent_receipt(**changes)))
                self.assertEqual(len(lines), 1)
                self.assertIn('launch of agent "toolu_01Receipt"', lines[0])
        self.assert_unchecked_label_is_bounded(receipt)
        for label, pair, payload in (
                ("another row", ("claude", "pre-dispatch"), agent_receipt()),
                ("another client", ("codex", "dispatch-receipt"), agent_receipt()),
                ("another tool", receipt, agent_receipt(tool_name="Bash")),
                ("another event", receipt, agent_receipt(hook_event_name="PreToolUse")),
                ("no object", receipt, b"[]"), ("an empty payload", receipt, b"")):
            with self.subTest(case=label):
                result = self.launcher_call(pair, payload)
                self.assertEqual((result.returncode, result.stdout), (2, b""), result)
                self.assertNotIn(b"unchecked", result.stderr)

    def assert_unchecked_label_is_bounded(self, receipt):
        """The line of a receipt whose description is hostile or long is one bounded printable line."""
        noisy = "A\x1b[31m\nB\r\n\u2028" + "x" * 5000
        for label, description, shown in (
                ("control characters", noisy, 'launch of agent "A [31m B x'),
                ("a lone surrogate", "a\ud800b", 'launch of agent "a b"'),
                ("quotes", 'say "hi" \\', 'launch of agent "say \\"hi\\" \\\\"'),
                ("40 astral characters", "\U0001F600" * 40, 'launch of agent "' + "\U0001F600" * 40 + '"'),
                ("5000 astral characters", "\U0001F600" * 5000, 'launch of agent "' + "\U0001F600" * 40 + '"')):
            payload = agent_receipt(tool_input={"description": description})
            lines = self.unchecked_lines(self.launcher_call(receipt, payload))
            with self.subTest(case=label):
                self.assertEqual(len(lines), 1)
                self.assertTrue(lines[0].isprintable(), lines[0])
                self.assertLessEqual(len(lines[0]), 300, lines[0])
                self.assertIn(shown, lines[0])
        # The cut is on the escaped text: a quote and a backslash count as two, so 40 output
        # characters hold ten pairs of them, and the name is never longer than 40 in the line.
        escaping = agent_receipt(tool_input={"description": '"\\' * 2500})
        lines = self.unchecked_lines(self.launcher_call(receipt, escaping))
        self.assertEqual(len(lines), 1)
        self.assertIn('launch of agent "' + '\\"\\\\' * 10 + '" (agentId', lines[0])

    def test_the_guard_never_claims_an_unrun_receipt(self):
        """Negative: the guard of checkpoint.py cannot know whether the dispatch receipt ran when
        only launch.py is refused (the launcher judges that file itself and says so), so its
        refusal of a receipt payload says nothing about the launch, in any state it refuses
        launch.py. Positive: with launch.py in a state only the guard refuses (no taskkill, no
        smoke) the launcher still serves the receipt, so a line that said the receipt did not run
        would be false."""
        self.hook_tree()
        guard_only = GUARD_ONLY["launch.py"]["no taskkill"]
        for label, text in {**BROKEN_HELPERS["launch.py"], "no taskkill": guard_only}.items():
            self.broken_launch(text)
            result = self.refusals(("checkpoint.py",), payload=agent_receipt())["checkpoint.py"]
            with self.subTest(case=label):
                self.assert_refused("checkpoint.py", result, "launch")
                self.assertNotIn(b"unchecked", result.stderr)
                self.assertNotIn(b"unconfirmed", result.stderr)
        self.broken_launch(guard_only)
        served = self.launcher_call(("claude", "dispatch-receipt"), agent_receipt())
        self.assertEqual(served.returncode, 0, served)
        self.assertNotIn(b"unchecked", served.stderr)
        self.assertIn(b"no engine serves", served.stderr)

    def assert_unconfirmed_by_guard(self, name, result, label):
        """Exit 2 with nothing on stdout, and the one line that says the launch is unconfirmed and
        its receipt run unknown (never that the receipt did not run): the agent (as the payload's
        JSON string), its native agentId, and the stop to make."""
        with self.subTest(script=name, label=label):
            self.assertEqual((result.returncode, result.stdout), (2, b""), result)
            self.assertNotIn(b"Traceback", result.stderr)
            lines = self.unchecked_lines(result)
            self.assertEqual(len(lines), 1, result.stderr)
            self.assertIn(f"launch of agent {json.dumps(label)} " + '(agentId "agent-receipt") '
                          "unconfirmed, receipt run unknown", lines[0])
            self.assertIn("stop that agent", lines[0])
            self.assertNotIn("not run", lines[0])
            self.assertLessEqual(len(lines[0]), 300)

    def test_a_receipt_the_guard_cannot_confirm_is_never_called_unrun(self):
        """Positive: with a module called praetor_hook already in sys.modules (a sitecustomize of
        another checkout) the guard cannot load the intact launcher and refuses, and says the
        launch is unconfirmed, its receipt run unknown. Negative: the same launcher, started as the
        receipt row starts it, serves the receipt, so a line that said the receipt did not run
        would be false."""
        self.hook_tree()
        foreign = self.root / "foreign-checkout"
        foreign.mkdir()
        (foreign / "sitecustomize.py").write_text(
            "import sys\nimport types\n"
            "sys.modules['praetor_hook'] = types.ModuleType('praetor_hook')\n",
            encoding="utf-8")
        self.assert_guard_hedges_while_launcher_serves(dict(os.environ, PYTHONPATH=str(foreign)))

    def assert_guard_hedges_while_launcher_serves(self, environment=None):
        """The guard of checkpoint.py refuses the receipt with the one hedged line, and the
        launcher, started as the receipt row starts it, still serves the receipt and says nothing
        of an unchecked launch itself."""
        refused = self.refusals(("checkpoint.py",), environment, payload=agent_receipt())
        self.assert_refused("checkpoint.py", refused["checkpoint.py"], "praetor_hook")
        self.assert_unconfirmed_by_guard("checkpoint.py", refused["checkpoint.py"], "Audit the parser")
        # The launcher runs under the guard's environment too, its preload included (CodeRabbit
        # review 6424899888): a launcher that fails only under that preload would not pass here.
        served = self.launcher_call(("claude", "dispatch-receipt"), agent_receipt(), environment=environment)
        self.assertEqual(served.returncode, 0, served)
        self.assertIn(b"no engine serves", served.stderr)
        self.assertNotIn(b"unchecked", served.stderr)

    def test_a_receipt_the_launcher_file_cannot_serve_is_named_unconfirmed_by_the_guard(self):
        """Positive: with praetor_hook.py refused by the guard in any state (missing, a syntax
        error, raising as it imports, empty, cut at a statement boundary so that it loads and lacks
        names, older than the names the guard asks for), every guarded script refuses the receipt of
        a Claude Agent launch with exit 2 as before, and stderr names the launch as unconfirmed,
        its receipt run unknown, the agent by its description (its tool_use_id without one) and its
        native agentId. A launcher that loads and lacks names may still serve the receipt, and the
        guard cannot tell it from one that cannot: it hedges either way, one wording, never that the
        receipt did not run. Negative: another tool, another event, a payload that is no object
        and an empty one add no line, and neither does an intact launcher beside a helper the
        receipt row does not run through. Boundary: a description of control characters and 5000
        characters is cut to one printable line."""
        self.hook_tree()
        scripts = self.guarded_scripts()
        path = self.root / ".config/agent/hooks/praetor_hook.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        cut = original.decode("utf-8").partition("\ndef load_launch")[0] + "\n"
        states = (("missing", None), ("syntax error", "def refusal(:\n"),
                  ("raises on import", 'raise RuntimeError("cut short")\n'), ("empty", ""),
                  ("cut short", "REFUSED = 'cut short'\n"),
                  ("cut at a statement boundary", cut),
                  ("lacking newer names", GUARD_ONLY["praetor_hook.py"]["no smoke"]))
        for label, text in states:
            if text is None:
                path.unlink()
            else:
                path.write_text(text, encoding="utf-8")
            with self.subTest(case=label):
                for name, result in self.refusals(scripts, payload=agent_receipt()).items():
                    self.assert_unconfirmed_by_guard(name, result, "Audit the parser")
            path.write_bytes(original)
        path.unlink()
        self.assert_guard_labels_the_unchecked_launch()
        self.assert_guard_says_nothing_for_other_calls(scripts)
        path.write_bytes(original)
        self.refused_helper_without_receipt_line("common.py", scripts)

    def test_a_launcher_that_loads_and_lacks_names_still_serves_the_receipt_it_is_asked(self):
        """Positive: the launcher older than the guard (no smoke) serves a receipt started as the
        receipt row starts it, while the guard refuses it and says the launch is unconfirmed: the
        hedge is the whole of what the guard knows. Negative: an intact launcher gets no line from
        the guard for a helper it refuses that the receipt row does not run through."""
        self.hook_tree()
        path = self.root / ".config/agent/hooks/praetor_hook.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        path.write_text(GUARD_ONLY["praetor_hook.py"]["no smoke"], encoding="utf-8")
        self.assert_guard_hedges_while_launcher_serves()
        path.write_bytes(original)
        intact = self.refusals(("checkpoint.py",), payload=agent_receipt())["checkpoint.py"]
        self.assertNotIn(b"hook helper", intact.stderr)  # nothing refused, nothing said
        self.assertNotIn(b"unconfirmed", intact.stderr)

    def refused_helper_without_receipt_line(self, helper, scripts):
        """Negative: a refused helper the receipt row skips adds no unchecked line."""
        path = self.root / ".config/lefthook/scripts" / helper
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        path.unlink()
        for name, result in self.refusals(scripts, payload=agent_receipt()).items():
            self.assert_refused(name, result, helper)
            with self.subTest(script=name, helper=helper):
                self.assertNotIn(b"unchecked", result.stderr)
        path.write_bytes(original)

    def assert_guard_labels_the_unchecked_launch(self):
        """The guard's line names the launch by its description, else its tool_use_id, as one
        bounded printable line."""
        for changes in ({"tool_input": {"description": None}}, {"tool_input": []},
                        {"tool_input": {"description": " \n\t "}}):
            payload = agent_receipt(**changes)
            result = self.refusals(("checkpoint.py",), payload=payload)["checkpoint.py"]
            self.assert_unconfirmed_by_guard("checkpoint.py", result, "toolu_01Receipt")
        noisy = "A\x1b[31m\nB\r\n\u2028" + "x" * 5000
        payload = agent_receipt(tool_input={"description": noisy})
        result = self.refusals(("checkpoint.py",), payload=payload)
        lines = self.unchecked_lines(result["checkpoint.py"])
        self.assertEqual(len(lines), 1, result["checkpoint.py"].stderr)
        self.assertTrue(lines[0].isprintable(), lines[0])
        self.assertLessEqual(len(lines[0]), 300, lines[0])
        self.assertIn('launch of agent "A [31m B', lines[0])

    def assert_guard_says_nothing_for_other_calls(self, scripts):
        """No unchecked-launch line for a call that is no Claude Agent dispatch receipt."""
        for label, payload in (("another tool", agent_receipt(tool_name="Bash")),
                               ("another event", agent_receipt(hook_event_name="PreToolUse")),
                               ("no object", b"[]"), ("an empty payload", b"")):
            for name, result in self.refusals(scripts, payload=payload).items():
                with self.subTest(script=name, case=label):
                    self.assertEqual((result.returncode, result.stdout), (2, b""), result)
                    self.assertNotIn(b"unchecked", result.stderr)

    def test_a_repeated_stop_is_halted_for_a_session_id_with_no_utf8_form(self):
        """Negative: a Stop that already continued, with a session id JSON allows and UTF-8 cannot
        encode (a lone surrogate), is halted (exit 0, continue:false) with common.py missing, as
        with any other id, not refused again. Boundary: a first stop and a tool event of such a
        session are refused with exit 2, no traceback, and leave no marker: no record the evaluator
        could read is named by that id."""
        self.hook_tree()
        git(self.root, "init", "-q")
        (self.root / ".config/lefthook/scripts/common.py").unlink()
        stop = b'{"hook_event_name":"Stop","stop_hook_active":true,"session_id":"\\ud800"}'
        result = self.refusals(("checkpoint.py",), payload=stop)["checkpoint.py"]
        self.assertEqual(result.returncode, 0, result)
        self.assertIs(json.loads(result.stdout)["continue"], False)
        self.assertNotIn(b"Traceback", result.stderr)
        for payload in (b'{"hook_event_name":"Stop","session_id":"\\ud800"}',
                        b'{"hook_event_name":"PostToolUse","session_id":"\\ud800"}',
                        b'{"hook_event_name":"PostToolUse","conversationId":"\\udfff"}'):
            result = self.refusals(("checkpoint.py",), payload=payload)["checkpoint.py"]
            with self.subTest(payload=payload):
                self.assertEqual((result.returncode, result.stdout), (2, b""), result)
                self.assertNotIn(b"Traceback", result.stderr)
        self.assertEqual(list((self.root / ".git").rglob("*.incomplete")), [])

    def test_helper_guard_spells_the_events_as_the_adapter_does(self):
        """The guard cannot import the adapter, so its event lists must not drift from it: a tool
        event the adapter records and the guard does not mark leaves no marker, silently. Positive:
        RECORDING is the adapter's EVENTS less STOPPING, and STOPPING is its STOPPING. Negative: the
        guard keeps no constant nothing reads."""
        guard = helper_guard()
        self.assertEqual(set(guard.RECORDING), ADAPTER.EVENTS - ADAPTER.STOPPING)
        self.assertEqual(set(guard.STOPPING), ADAPTER.STOPPING)
        self.assertEqual(set(ADAPTER.RECORDING), set(guard.RECORDING))
        self.assertFalse(hasattr(guard, "CHECKOUT_DEPTH"))

    def test_a_helper_error_with_a_line_break_stays_one_reason_line(self):
        """Negative: a helper whose import raises an error with line breaks inside (LF, CRLF and
        U+2028) is named on one stderr line and answered with one reason line, the details kept."""
        self.hook_tree()
        self.broken_launch('raise RuntimeError("first line\\nsecond line\\u2028third\\r\\nfourth")\n')
        for name, result in self.refusals(self.guarded_scripts()).items():
            self.assert_refused(name, result, "launch.py")
            with self.subTest(script=name):
                self.assertEqual(result.stderr.count(b"\n"), 1, result.stderr)
                self.assertIn(b"first line second line third fourth", result.stderr)
        stop = b'{"hook_event_name":"Stop","stop_hook_active":true}'
        halt = json.loads(self.refusals(("checkpoint.py",), payload=stop)["checkpoint.py"].stdout)
        self.assertEqual(halt["stopReason"].splitlines(), [halt["stopReason"]])
        self.assertIn("first line second line third fourth", halt["stopReason"])

    def test_helper_guard_reads_a_git_pointer_as_git_does(self):
        """Positive: the path after `gitdir: ` keeps every character, U+2028, a line break inside
        it and the blanks that open it included, less the trailing CR and LF; a commondir file
        names its folder the same way, and the adapter's own copy reads every case alike.
        Negative: a file without the prefix, with an empty path, or longer than the bound is no
        pointer: an incomplete read is never taken as a path. Boundary: exactly the bound is read."""
        guard = helper_guard()
        with tempfile.TemporaryDirectory() as raw:
            folder = Path(raw)
            limit = guard.GIT_FILE_LIMIT
            for label, content, expected in (
                    ("U+2028 in the path", "gitdir: primary\u2028checkout/.git\n".encode(),
                     folder / "primary\u2028checkout/.git"),
                    ("CRLF", b"gitdir: a/.git\r\n", folder / "a/.git"),
                    ("blanks that open the path", b"gitdir:  a/.git\n", folder / " a/.git"),
                    ("a tab that opens the path", b"gitdir: \ta/.git\n", folder / "\ta/.git"),
                    ("a line break in the path", b"gitdir: a\nb/.git\n", folder / "a\nb/.git"),
                    ("no final newline", b"gitdir: a/.git", folder / "a/.git"),
                    ("no prefix", b"a/.git\n", None), ("an empty path", b"gitdir: \n", None),
                    ("past the bound", b"gitdir: " + b"a" * limit + b"\n", None),
                    ("exactly the bound", b"gitdir: " + b"a" * (limit - 9) + b"\n",
                     folder / ("a" * (limit - 9))),
                    ("a missing file", None, None)):
                pointer = folder / "pointer"
                pointer.unlink(missing_ok=True)
                if content is not None:
                    pointer.write_bytes(content)
                for reader, owner in ((guard, "guard"), (ADAPTER, "adapter")):
                    with self.subTest(case=label, reader=owner):
                        found = reader.pointed_directory(pointer, "gitdir: ")
                        self.assertEqual(found, None if expected is None else expected.resolve())
            pointer.write_bytes(b"gitdir: a\x00b/.git\n")
            for reader, owner in ((guard, "guard"), (ADAPTER, "adapter")):
                with self.subTest(case="a NUL in the path", reader=owner), \
                        self.assertRaisesRegex(ValueError, "NUL byte"):
                    reader.pointed_directory(pointer, "gitdir: ")
            with self.subTest(case="not text"):
                if os.name == "nt":
                    self.skipTest("Windows decodes file names as strict UTF-8, so no path holds byte 0xff")
                pointer.write_bytes(b"gitdir: \xff/.git\n")
                expected = (folder / os.fsdecode(b"\xff/.git")).resolve()
                for reader in (guard, ADAPTER):
                    self.assertEqual(reader.pointed_directory(pointer, "gitdir: "), expected)
            (folder / "commondir").write_bytes(b"../..\n")
            for reader in (guard, ADAPTER):
                self.assertEqual(reader.pointed_directory(folder / "commondir", ""),
                                 (folder / "../..").resolve())

    def test_a_launcher_that_raises_still_halts_a_repeated_stop(self):
        """Negative: praetor_hook.py that passes the guard's name check and raises when it forms the
        refusal leaves the payload read and stdin spent; a Stop that already continued is halted
        (exit 0, continue:false) from the payload the guard read, in every script, instead of exit
        2, which a client reads as the block that loops. A first stop and a tool event stay refused
        with exit 2."""
        self.hook_tree()
        launcher = self.root / ".config/agent/hooks/praetor_hook.py"
        original = launcher.read_bytes()
        self.addCleanup(launcher.write_bytes, original)
        source = original.decode("utf-8")
        newline = "\r\n" if "\r\n" in source else "\n"  # a Windows checkout ends lines with CRLF
        head = "def refusal(pair, payload, reason=REFUSED):" + newline
        self.assertIn(head, source)
        launcher.write_bytes(source.replace(head, head + "    raise RuntimeError('cut')" + newline, 1).encode("utf-8"))
        self.broken_launch(None)
        scripts = self.guarded_scripts()
        for name, result in self.refusals(scripts, payload=b'{"hook_event_name":"Stop","stop_hook_active":true}').items():
            with self.subTest(script=name, case="repeated stop"):
                self.assertEqual(result.returncode, 0, result)
                self.assertIs(json.loads(result.stdout)["continue"], False)
                self.assertNotIn(b"Traceback", result.stderr)
        for payload in (b'{"hook_event_name":"Stop","stop_hook_active":false}',
                        b'{"hook_event_name":"PostToolUse","stop_hook_active":true}'):
            for name, result in self.refusals(scripts, payload=payload).items():
                with self.subTest(script=name, payload=payload):
                    self.assertEqual((result.returncode, result.stdout), (2, b""), result)

    def test_a_refusal_is_recorded_once_whichever_answer_forms_it(self):
        """Positive: when the launcher raises after it drained the payload, the guard records the
        refusal once (the marker of a refused tool event, and any line a record writes) and halts a
        repeated stop from the payload it holds, without reading stdin again."""
        guard = helper_guard()
        payload = b'{"hook_event_name":"Stop","stop_hook_active":true}'
        launcher = mock.Mock()
        launcher.drain.return_value = payload
        launcher.refusal.side_effect = RuntimeError("cut")
        output = io.StringIO()
        with mock.patch.object(guard, "load", return_value=(launcher, "")), \
                mock.patch.object(guard, "lacking", return_value=[]), \
                mock.patch.object(guard, "record_refusal") as record, \
                mock.patch.object(guard, "read_payload", return_value=b"") as read, \
                contextlib.redirect_stdout(output):
            code = guard.answer("checkpoint.py: hook helper launch.py missing or unusable; call refused")
        self.assertEqual(code, 0)
        record.assert_called_once_with(payload, False)
        read.assert_not_called()
        self.assertIs(json.loads(output.getvalue())["continue"], False)

    def release_fixture(self):
        """A copied tree in a Git repository with a correlation store, launch.py unusable."""
        self.hook_tree()
        git(self.root, "init", "-q")
        store = self.root / ".git/praetor/agenthook-correlations"
        store.mkdir(parents=True)
        self.broken_launch(None)
        return store

    def hold_row(self, store, kind, digest):
        """Leave the row file the engine would hold under that digest (what mark_doomed seeks)."""
        (store / f"{kind}-{digest}.json").write_text("{}\n", encoding="utf-8")

    def doomed_markers(self, store):
        """The names of the doomed markers in the correlation store."""
        return sorted(path.name for path in store.iterdir()
                      if path.name.startswith("doomed-") and path.name.endswith(".mark"))

    def test_a_launcher_that_cannot_release_a_row_marks_it_doomed(self):
        """Positive: with launch.py unusable, the abort of a Claude dispatch (exit 2) and the
        repeated return of an agent (exit 0, not blocked again) leave doomed-<digest>.mark in the
        correlation store beside the row they free, the digest the engine names the row with
        (internal/agenthook TestCorrelationRowNamesAreTheOnesTheHookScriptsSpell holds the same two
        literals). Negative: another row, a payload without a session or without the member that
        names the row, and an id over the bound leave no marker, and the stderr line says why (no
        stable id is guessed). Boundary: an id of exactly the bound is marked."""
        store = self.release_fixture()
        abort, giveback = ("claude", "dispatch-abort"), ("claude", "post-return")
        abort_payload = {"hook_event_name": "PostToolUseFailure", "tool_name": "Agent",
                         "session_id": "session-a", "tool_use_id": "tool-a"}
        return_payload = {"hook_event_name": "SubagentStop", "session_id": "session-a",
                          "agent_id": "agent-a", "stop_hook_active": True}
        marks = {abort: (ABORT_ROW, "pending", abort_payload, 2),
                 giveback: (RETURN_ROW, "active", return_payload, 0)}
        for pair, (digest, kind, document, code) in marks.items():
            self.hold_row(store, kind, digest)
            result = self.launcher_call(pair, json.dumps(document).encode())
            with self.subTest(pair=pair):
                self.assertEqual((result.returncode, result.stdout), (code, b""), result)
                self.assertEqual(self.doomed_markers(store), [f"doomed-{digest}.mark"])
                self.assertEqual((store / f"doomed-{digest}.mark").stat().st_size, 0)
            (store / f"doomed-{digest}.mark").unlink()
        for label, pair, document, note in (
                ("another row", ("claude", "pre-dispatch"), abort_payload, b""),
                ("no agent id", giveback, {**return_payload, "agent_id": None}, b"agent_id"),
                ("a blank session", giveback, {**return_payload, "session_id": " "}, b"session_id"),
                ("no tool use id", abort, {**abort_payload, "tool_use_id": 7}, b"tool_use_id"),
                ("an id over the bound", giveback, {**return_payload, "agent_id": "a" * 1025}, b"agent_id"),
                ("a lone surrogate", giveback, {**return_payload, "agent_id": "\ud800"}, b"agent_id")):
            result = self.launcher_call(pair, json.dumps(document).encode())
            with self.subTest(case=label):
                self.assertEqual(result.returncode, 2 if pair != giveback else 0, result)
                self.assertEqual(self.doomed_markers(store), [])
                self.assertEqual(b"no usable session_id" in result.stderr, bool(note), result.stderr)
                self.assertIn(note, result.stderr)
        longest = hashlib.sha256(b"claude\x00session-a\x00" + b"a" * 1024).hexdigest()
        self.hold_row(store, "delivered", longest)
        longest_payload = {**return_payload, "agent_id": "a" * 1024}
        result = self.launcher_call(giveback, json.dumps(longest_payload).encode())
        self.assertEqual(result.returncode, 0, result)
        self.assertEqual(self.doomed_markers(store), [f"doomed-{longest}.mark"])

    def test_a_marker_without_a_store_or_a_guard_is_said_not_written(self):
        """Negative: with no correlation store a refused release creates none and leaves nothing;
        with no helper_guard.py beside the launcher, or none at all (an installed plugin copy),
        the stderr line says the row is not marked and the answer is the same."""
        store = self.release_fixture()
        giveback = ("claude", "post-return")
        payload = json.dumps({"hook_event_name": "SubagentStop", "session_id": "session-a",
                              "agent_id": "agent-a", "stop_hook_active": True}).encode()
        store.rmdir()
        result = self.launcher_call(giveback, payload)
        self.assertEqual(result.returncode, 0, result)
        self.assertFalse(store.exists(), "a refused release created the store")
        store.mkdir()
        self.hold_row(store, "active", RETURN_ROW)
        (self.root / ".config/agent/hooks/helper_guard.py").unlink()
        result = self.launcher_call(giveback, payload)
        self.assertEqual(result.returncode, 0, result)
        self.assertIn(b"not marked doomed: helper_guard.py missing or unusable", result.stderr)
        self.assertEqual(self.doomed_markers(store), [])
        plugin = self.root / "plugin"  # a launcher with no guard, and no launch.py, beside it
        plugin.mkdir()
        shutil.copy2(self.root / ".config/agent/hooks/praetor_hook.py", plugin / "praetor_hook.py")
        result = self.launcher_call(giveback, payload, folder=plugin)
        self.assertEqual(result.returncode, 0, result)
        self.assertIn(b"not marked doomed", result.stderr)

    def test_a_first_return_of_an_agent_marks_no_row(self):
        """Negative: a refused first return exits 2, the agent keeps running and its row is live, so
        the refusal leaves no marker, whatever else stop_hook_active holds (absent, false, a text,
        a number): only a stop_hook_active of true is a repeated return. Positive: that repeated
        return, which is not blocked again and ends the agent, marks its row."""
        store = self.release_fixture()
        self.hold_row(store, "active", RETURN_ROW)
        giveback = ("claude", "post-return")
        document = {"hook_event_name": "SubagentStop", "session_id": "session-a",
                    "agent_id": "agent-a"}
        for label, changes in (("no flag", {}), ("flag false", {"stop_hook_active": False}),
                               ("flag as text", {"stop_hook_active": "true"}),
                               ("flag as number", {"stop_hook_active": 1})):
            result = self.launcher_call(giveback, json.dumps({**document, **changes}).encode())
            with self.subTest(case=label):
                self.assertEqual((result.returncode, result.stdout), (2, b""), result)
                self.assertEqual(self.doomed_markers(store), [])
                self.assertNotIn(b"doomed", result.stderr)
        again = {**document, "stop_hook_active": True}
        repeated = self.launcher_call(giveback, json.dumps(again).encode())
        self.assertEqual((repeated.returncode, repeated.stdout), (0, b""), repeated)
        self.assertEqual(self.doomed_markers(store), [f"doomed-{RETURN_ROW}.mark"])

    def test_a_marker_is_left_only_for_a_row_that_exists_and_never_past_the_cap(self):
        """Negative: the release of a row that is gone (released, evicted or never reserved) leaves
        no marker, it would only fill the store; a store that holds DOOMED_LIMIT markers takes no
        more, and the stderr line says so. Positive: a pending, an active and a delivered row each
        get theirs. Boundary: with one below the cap the last marker is written; files that are no
        marker do not count against the cap."""
        guard, store = helper_guard(), self.release_fixture()
        digest = guard.doomed_digest("claude", "session-a", "tool-a")
        errors = io.StringIO()
        with mock.patch.object(guard, "CHECKOUT", self.root), contextlib.redirect_stderr(errors):
            self.assertFalse(guard.mark_doomed("claude", "session-a", "tool-a", "tool_use_id"))
            self.assertEqual(self.doomed_markers(store), [])
            for kind in guard.ROW_KINDS:
                self.hold_row(store, kind, digest)
                marked = guard.mark_doomed("claude", "session-a", "tool-a", "tool_use_id")
                self.assertTrue(marked, kind)
                self.assertEqual(self.doomed_markers(store), [f"doomed-{digest}.mark"])
                (store / f"doomed-{digest}.mark").unlink()
                (store / f"{kind}-{digest}.json").unlink()
            self.assert_marker_cap(guard, store, digest)
        self.assertEqual(errors.getvalue().count("markers stand already"), 1, errors.getvalue())

    def leave_fillers(self, store, count, start=0):
        """count doomed markers of rows that are not the ones a test marks, numbered from start."""
        for index in range(start, start + count):
            filler = hashlib.sha256(f"filler {index}".encode()).hexdigest()
            (store / f"doomed-{filler}.mark").write_bytes(b"")

    def assert_marker_cap(self, guard, store, digest):
        """DOOMED_LIMIT - 1 markers (and files that are no marker) leave room for one more, the
        next is refused."""
        self.leave_fillers(store, guard.DOOMED_LIMIT - 1)
        for name in ("doomed-nothing.txt", "other.mark", "active-" + "0" * 64 + ".json"):
            (store / name).write_bytes(b"")
        self.hold_row(store, "pending", digest)
        self.assertTrue(guard.mark_doomed("claude", "session-a", "tool-a", "tool_use_id"))
        self.assertEqual(len(self.doomed_markers(store)), guard.DOOMED_LIMIT)
        other = guard.doomed_digest("claude", "session-a", "tool-b")
        self.hold_row(store, "pending", other)
        self.assertFalse(guard.mark_doomed("claude", "session-a", "tool-b", "tool_use_id"))
        self.assertEqual(len(self.doomed_markers(store)), guard.DOOMED_LIMIT)

    def test_the_marker_of_a_row_counts_for_it_never_against_it(self):
        """Positive: with DOOMED_LIMIT markers standing, the row's own among them, the repeated
        release of that row is marked (a marker stands, so True), its marker is refreshed (touched)
        without a new slot and no line says the cap was reached; so it is with one marker more
        than the cap (left by another writer), whose count would take the row's own marker back if
        it were not recognised first. Negative: another row, with no marker of its own, is
        refused at the same cap with the line, and the store keeps DOOMED_LIMIT markers."""
        guard, store = helper_guard(), self.release_fixture()
        digest = guard.doomed_digest("claude", "session-a", "tool-a")
        filler_name = hashlib.sha256(f"filler {guard.DOOMED_LIMIT}".encode()).hexdigest()
        self.hold_row(store, "active", digest)
        own = store / f"doomed-{digest}.mark"
        own.write_bytes(b"")
        aged = time.time() - 600
        os.utime(own, (aged, aged))
        self.leave_fillers(store, guard.DOOMED_LIMIT - 1)
        self.assertEqual(len(self.doomed_markers(store)), guard.DOOMED_LIMIT)
        errors = io.StringIO()
        with mock.patch.object(guard, "CHECKOUT", self.root), contextlib.redirect_stderr(errors):
            self.assertTrue(guard.mark_doomed("claude", "session-a", "tool-a", "agent_id"))
            self.assertEqual(errors.getvalue(), "")
            self.assertGreater(own.stat().st_mtime, aged + 60, "the marker at the cap stayed stale")
            self.leave_fillers(store, 1, start=guard.DOOMED_LIMIT)  # past the cap, own among them
            self.assertTrue(guard.mark_doomed("claude", "session-a", "tool-a", "agent_id"))
            self.assertTrue((store / f"doomed-{digest}.mark").is_file())
            self.assertEqual(errors.getvalue(), "")
            (store / f"doomed-{filler_name}.mark").unlink()
            self.hold_row(store, "active", guard.doomed_digest("claude", "session-a", "tool-b"))
            self.assertFalse(guard.mark_doomed("claude", "session-a", "tool-b", "agent_id"))
        self.assertEqual(errors.getvalue().count("markers stand already"), 1, errors.getvalue())
        self.assertEqual(len(self.doomed_markers(store)), guard.DOOMED_LIMIT)

    def test_a_marker_recreated_after_eviction_takes_the_cap(self):
        """Negative (CodeRabbit 4988828196): the row's marker stood when the refusal looked, then the
        engine evicted it with its row's slot and another refusal filled the slot: the marker this
        refusal creates again counts against the cap, is taken back and the call says so (False).
        Positive: a marker that still stands is refreshed without a slot and stays (True)."""
        guard, store = helper_guard(), self.release_fixture()
        digest = guard.doomed_digest("claude", "session-a", "tool-a")
        self.hold_row(store, "active", digest)
        own = store / f"doomed-{digest}.mark"
        own.write_bytes(b"")
        self.leave_fillers(store, guard.DOOMED_LIMIT - 1)
        real = guard.leave_marker

        def evicted_then_filled(path):
            path.unlink()
            self.leave_fillers(store, 1, start=guard.DOOMED_LIMIT)
            return real(path)

        errors = io.StringIO()
        with mock.patch.object(guard, "CHECKOUT", self.root), contextlib.redirect_stderr(errors):
            with mock.patch.object(guard, "leave_marker", side_effect=evicted_then_filled):
                self.assertFalse(guard.mark_doomed("claude", "session-a", "tool-a", "agent_id"))
            self.assertFalse(own.exists())
            self.assertEqual(len(self.doomed_markers(store)), guard.DOOMED_LIMIT)
            self.assertIn("markers stand already", errors.getvalue())
            (store / f"doomed-{hashlib.sha256(f'filler {guard.DOOMED_LIMIT}'.encode()).hexdigest()}.mark").unlink()
            own.write_bytes(b"")
            self.assertTrue(guard.mark_doomed("claude", "session-a", "tool-a", "agent_id"))
            self.assertTrue(own.is_file())

    def test_refusals_that_run_at_once_never_leave_the_marker_cap_passed(self):
        """Negative: two refused releases of distinct rows that both read 127 markers before either
        wrote (the second runs whole while the first is between its first count and its marker)
        leave at most DOOMED_LIMIT markers, and the one that finds the cap passed says so, takes
        its own marker back and returns False. Positive: the other is marked and returns True."""
        guard, store = helper_guard(), self.release_fixture()
        first = guard.doomed_digest("claude", "session-a", "tool-a")
        second = guard.doomed_digest("claude", "session-a", "tool-b")
        for digest in (first, second):
            self.hold_row(store, "pending", digest)
        self.leave_fillers(store, guard.DOOMED_LIMIT - 1)
        real_count, results, errors = guard.marker_count, {}, io.StringIO()

        def interleaved(folder):
            """The count the first writer made before the second one wrote, read late: the first
            count of the first call, which the second call then runs inside."""
            stale = real_count(folder)
            if "second" not in results:
                results["second"] = None
                results["second"] = guard.mark_doomed("claude", "session-a", "tool-b", "agent_id")
            return stale

        with mock.patch.object(guard, "CHECKOUT", self.root), \
                mock.patch.object(guard, "marker_count", interleaved), \
                contextlib.redirect_stderr(errors):
            results["first"] = guard.mark_doomed("claude", "session-a", "tool-a", "tool_use_id")
        self.assertLessEqual(len(self.doomed_markers(store)), guard.DOOMED_LIMIT)
        self.assertEqual((results["first"], results["second"]), (False, True))
        self.assertFalse((store / f"doomed-{first}.mark").exists())
        self.assertTrue((store / f"doomed-{second}.mark").is_file())
        self.assertEqual(errors.getvalue().count("markers stand already"), 1, errors.getvalue())

    def test_a_marker_that_another_refusal_takes_back_is_never_reported_standing(self):
        """Negative: a refusal that finds the marker of its row standing (another refusal wrote it
        and takes it back as it finds the cap passed) touches it and says True only if it stands
        when the call is done: the other's rollback landing right after the touch gives False, and
        no marker stands. Positive: with no rollback the same call says True and the marker
        stands, touched."""
        guard, store = helper_guard(), self.release_fixture()
        digest = guard.doomed_digest("claude", "session-a", "tool-a")
        self.hold_row(store, "pending", digest)
        marker = store / f"doomed-{digest}.mark"
        marker.write_bytes(b"")
        aged = time.time() - 600
        os.utime(marker, (aged, aged))
        real = guard.leave_marker

        def touched_then_taken_back(path):
            real(path)
            path.unlink()

        with mock.patch.object(guard, "CHECKOUT", self.root), contextlib.redirect_stderr(io.StringIO()):
            with mock.patch.object(guard, "leave_marker", touched_then_taken_back):
                self.assertFalse(guard.mark_doomed("claude", "session-a", "tool-a", "tool_use_id"))
            self.assertFalse(marker.exists())
            marker.write_bytes(b"")
            os.utime(marker, (aged, aged))
            self.assertTrue(guard.mark_doomed("claude", "session-a", "tool-a", "tool_use_id"))
        self.assertGreater(marker.stat().st_mtime, aged + 60)

    def concurrent_marks(self, guard, rows, rounds):
        """Run mark_doomed for each (session, id) of rows at once, rounds times; per round the list
        of results. The caller has patched CHECKOUT and stderr."""
        outcomes = []
        for _ in range(rounds):
            barrier, results = threading.Barrier(len(rows)), [None] * len(rows)

            def run(index, row):
                barrier.wait()
                results[index] = guard.mark_doomed("claude", row[0], row[1], "tool_use_id")

            threads = [threading.Thread(target=run, args=(index, row)) for index, row in enumerate(rows)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            outcomes.append(list(results))
        return outcomes

    def test_refusals_at_a_full_cap_report_a_marker_only_if_one_stands(self):
        """Negative: with DOOMED_LIMIT markers standing and no marker of their own, 8 refusals of
        one row at once each find the cap reached before they write: none leaves a marker, none says
        True (one that touched the marker another had just written, and then lost it to that one's
        rollback, said True with no marker standing), over 40 rounds. Positive: 8 refusals of
        distinct rows at once with room for 4 leave at most DOOMED_LIMIT markers, and a refusal says
        True exactly when its own marker stands."""
        guard, store = helper_guard(), self.release_fixture()
        rows = [("session-a", f"tool-{index}") for index in range(8)]
        digests = [guard.doomed_digest("claude", session, identifier) for session, identifier in rows]
        for digest in digests:
            self.hold_row(store, "pending", digest)
        self.leave_fillers(store, guard.DOOMED_LIMIT)
        errors = io.StringIO()
        with mock.patch.object(guard, "CHECKOUT", self.root), contextlib.redirect_stderr(errors):
            outcomes = self.concurrent_marks(guard, [rows[0]] * 8, 40)
            self.assertEqual([result for outcome in outcomes for result in outcome].count(True), 0)
            self.assertFalse((store / f"doomed-{digests[0]}.mark").exists())
            for index in range(4):
                (store / f"doomed-{hashlib.sha256(f'filler {index}'.encode()).hexdigest()}.mark").unlink()
            outcome = self.concurrent_marks(guard, rows, 1)[0]
        standing = [(store / f"doomed-{digest}.mark").is_file() for digest in digests]
        self.assertEqual(standing, outcome)
        self.assertLessEqual(len(self.doomed_markers(store)), guard.DOOMED_LIMIT)

    def test_a_refusal_notice_that_fails_never_changes_the_answer(self):
        """Negative: with launch.py unusable and a .git pointer file that names a path with a NUL
        (Path.resolve raises ValueError, which mark_doomed does not catch), the abort of a dispatch
        still ends in its exit 2 block and the repeated return in its exit 0, with no traceback
        and nothing on stdout, and one stderr line says the notice is incomplete; an
        unchecked-launch line that raises changes the answer of a receipt as little."""
        self.hook_tree()
        self.broken_launch(None)
        (self.root / ".git").write_bytes(b"gitdir: /nonexistent/a\x00b\n")
        failure = {"hook_event_name": "PostToolUseFailure", "tool_name": "Agent",
                   "session_id": "session-a", "tool_use_id": "tool-a"}
        stop = {"hook_event_name": "SubagentStop", "session_id": "session-a",
                "agent_id": "agent-a", "stop_hook_active": True}
        abort = ("claude", "dispatch-abort"), failure, 2
        giveback = ("claude", "post-return"), stop, 0
        for pair, document, code in (abort, giveback):
            result = self.launcher_call(pair, json.dumps(document).encode())
            with self.subTest(pair=pair):
                self.assertEqual((result.returncode, result.stdout), (code, b""), result)
                self.assertNotIn(b"Traceback", result.stderr)
                self.assertIn(b"refusal notice incomplete: ValueError", result.stderr)
        launcher = launcher_module()
        failing = mock.Mock(side_effect=RuntimeError("cut " + "x" * 5000))
        errors = io.StringIO()
        with mock.patch.object(launcher, "unchecked_launch", failing), \
                contextlib.redirect_stderr(errors):
            launcher.note_undone(("claude", "dispatch-receipt"), agent_receipt())
        self.assertEqual(errors.getvalue().count("\n"), 1, errors.getvalue())
        self.assertEqual(len(errors.getvalue()), 301, errors.getvalue())  # 300 and the line break
        self.assertIn("refusal notice incomplete: RuntimeError: cut", errors.getvalue())
        self.assert_notices_stay_one_printable_line(launcher)

    def test_a_marker_callback_that_exits_never_chooses_the_exit_code(self):
        """Negative: with launch.py unusable and a helper_guard.py beside the launcher whose
        mark_doomed exits (SystemExit is no Exception; 1 reads as "go on", 0 as an approval), the
        abort of a dispatch still ends in its exit 2 block and the repeated return in its exit 0,
        with nothing on stdout, no traceback and one stderr line naming the notice incomplete."""
        self.release_fixture()
        guard = self.root / ".config/agent/hooks/helper_guard.py"
        failure = {"hook_event_name": "PostToolUseFailure", "tool_name": "Agent",
                   "session_id": "session-a", "tool_use_id": "tool-a"}
        stop = {"hook_event_name": "SubagentStop", "session_id": "session-a",
                "agent_id": "agent-a", "stop_hook_active": True}
        for status in (1, 0):
            guard.write_text(f"def mark_doomed(*arguments):\n    raise SystemExit({status})\n",
                             encoding="utf-8")
            for pair, document, code in ((("claude", "dispatch-abort"), failure, 2),
                                         (("claude", "post-return"), stop, 0)):
                result = self.launcher_call(pair, json.dumps(document).encode())
                with self.subTest(status=status, pair=pair):
                    self.assertEqual((result.returncode, result.stdout), (code, b""), result)
                    self.assertNotIn(b"Traceback", result.stderr)
                    self.assertIn(b"refusal notice incomplete: SystemExit", result.stderr)

    def test_a_probe_result_without_captured_output_refuses_the_call(self):
        """Negative (CodeRabbit 4988828186): a launch.run that passed smoke but gives the engine
        probe no captured stdout and stderr raises BrokenLaunch, never a TypeError, and entry answers
        that as a missing launch.py. Positive: a result with both streams is read as before."""
        launcher = launcher_module()
        empty = mock.Mock(return_value=subprocess.CompletedProcess(["praetorctl", "hook"], 0))
        with self.assertRaises(launcher.BrokenLaunch):
            launcher.serves("/x/praetorctl", ("agy", "pre-tool"), run=empty)
        listed = subprocess.CompletedProcess([], 0, b"praetorctl hook agy pre-tool\n", b"")
        self.assertTrue(launcher.serves("/x/praetorctl", ("agy", "pre-tool"), run=mock.Mock(return_value=listed)))
        refused = mock.Mock(return_value=2)
        with mock.patch.object(launcher, "smoke", return_value=""), \
                mock.patch.object(launcher, "main", side_effect=launcher.BrokenLaunch("planted")), \
                mock.patch.object(launcher, "refuse_missing_launch", refused):
            self.assertEqual(launcher.entry(["agy", "pre-tool"]), 2)
        refused.assert_called_once_with(["agy", "pre-tool"])

    def test_a_launch_module_another_checkout_imported_is_refused(self):
        """Negative (CodeRabbit 4988828199): a launch module cached in sys.modules from another
        checkout, with callable run and popen, is no launch of this checkout: load_launch returns
        None, so entry refuses. Positive: this checkout's launch.py still loads."""
        launcher = launcher_module()
        foreign = types.ModuleType("launch")
        foreign.__file__ = str(Path(tempfile.gettempdir()) / "other-checkout" / "launch.py")
        foreign.run = foreign.popen = lambda *arguments, **options: None
        with mock.patch.dict(sys.modules, {"launch": foreign}):
            self.assertIsNone(launcher.load_launch())
        with mock.patch.dict(sys.modules):
            sys.modules.pop("launch", None)
            own = launcher.load_launch()
        self.assertIsNotNone(own)
        self.assertEqual(Path(own.__file__).resolve(), (launcher.SCRIPTS / "launch.py").resolve())

    def test_a_notice_that_cannot_reach_stderr_never_replaces_the_answer(self):
        """Negative: a stderr that takes the reason and then fails the notice, and fails the line
        that reports it as well, changes nothing: note_undone returns and the answer is still the
        launcher's to give. Positive: a stderr that fails only the notice's own line gets the
        incomplete-notice line when it recovers."""
        launcher = launcher_module()
        failing = mock.Mock(side_effect=RuntimeError("cut"))

        class Closed(io.StringIO):
            """A stderr that raises on every write."""

            def write(self, text):
                raise ValueError("I/O operation on closed file")

        with mock.patch.object(launcher, "unchecked_launch", failing), \
                contextlib.redirect_stderr(Closed()):
            launcher.note_undone(("claude", "dispatch-receipt"), agent_receipt())
        errors = io.StringIO()
        with mock.patch.object(launcher, "unchecked_launch", failing), \
                contextlib.redirect_stderr(errors):
            launcher.note_undone(("claude", "dispatch-receipt"), agent_receipt())
        self.assertIn("refusal notice incomplete: RuntimeError: cut", errors.getvalue())

    def run_closed_stderr(self, argv, payload, extra_environment=None, cwd=None):
        """argv started as a shell starts it with `2>&-`: descriptor 2 closed, so that
        sys.stderr is None in the child; the process, stdout and the exit code come back."""
        environment = {**os.environ, "PATH": "", **(extra_environment or {})}
        return subprocess.run(["/bin/sh", "-c", 'exec "$@" 2>&-', "sh", *argv], input=payload,
                              stdout=subprocess.PIPE, env=environment, timeout=60, check=False, cwd=cwd)

    def run_unread_stderr(self, argv, payload, extra_environment=None, cwd=None):
        """argv started with descriptor 2 a pipe whose read end is closed: every write to it fails
        with a broken pipe, as for a client that closed its end before the hook ended, and the
        bytes of a failed write stay in the stream's buffer. No mock: the process, stdout and the
        exit code come back."""
        environment = {**os.environ, "PATH": "", **(extra_environment or {})}
        reader, writer = os.pipe()
        os.close(reader)
        try:
            return subprocess.run(argv, input=payload, stdout=subprocess.PIPE, stderr=writer,
                                  env=environment, timeout=60, check=False, cwd=cwd)
        finally:
            os.close(writer)

    def assert_refusals_ignore_stderr(self, start):
        """Every guarded script refuses a call whose helper (the shared helper, the guard, or the
        launcher) is missing with exit 2, halts a repeated stop with exit 0 and continue:false on
        stdout where it can, and the launcher with launch.py missing keeps the exit and the
        answer of its event, whatever the stderr start gives the process: the same exit codes and
        answers as a stderr that works, never exit 1 ("go on") or 120 (the flush at exit)."""
        self.hook_tree()
        hooks = self.root / ".config/agent/hooks"
        files = {"a helper": self.root / ".config/lefthook/scripts/common.py",
                 "the guard": hooks / "helper_guard.py", "the launcher": hooks / "praetor_hook.py"}
        originals = {name: path.read_bytes() for name, path in files.items()}
        for name, path in files.items():
            self.addCleanup(path.write_bytes, originals[name])
        for broken, missing in files.items():
            for name, path in files.items():
                path.write_bytes(originals[name])
            missing.unlink()
            self.assert_scripts_refuse_as_with_a_working_stderr(start, broken)
        for name, path in files.items():
            path.write_bytes(originals[name])
        self.assert_launcher_refuses_as_with_a_working_stderr(start)

    def assert_scripts_refuse_as_with_a_working_stderr(self, start, broken):
        """Each guarded script, on a tool event and on a repeated stop, with the file `broken`
        names missing: the process start gives equals the one with a stderr that works."""
        hooks = self.root / ".config/agent/hooks"
        tool = json.dumps({"hook_event_name": "PostToolUse", "session_id": "s"}).encode()
        repeated = json.dumps({"hook_event_name": "Stop", "stop_hook_active": True}).encode()
        for script in sorted(self.guarded_scripts()):
            for label, payload in (("a tool event", tool), ("a repeated stop", repeated)):
                argv = [sys.executable, "-B", str(hooks / script)]
                result = start(argv, payload)
                working = subprocess.run(argv, input=payload, capture_output=True, timeout=60,
                                         check=False, env=dict(os.environ, PATH=""))
                with self.subTest(script=script, broken=broken, call=label):
                    self.assertEqual((result.returncode, result.stdout),
                                     (working.returncode, working.stdout), result)
                    self.assertNotIn(result.returncode, (1, 120))
                    if label == "a tool event":
                        self.assertEqual(result.returncode, 2)
                    elif broken != "the guard":
                        self.assertEqual(result.returncode, 0, result)
                    if working.returncode == 0 and label == "a repeated stop":
                        self.assertFalse(json.loads(result.stdout)["continue"])

    def assert_launcher_refuses_as_with_a_working_stderr(self, start):
        """The launcher with launch.py missing keeps the exit and the answer of its event."""
        self.broken_launch(None)
        launcher = [sys.executable, "-B", str(self.root / ".config/agent/hooks/praetor_hook.py")]
        tool = json.dumps({"hook_event_name": "PostToolUse", "session_id": "s"}).encode()
        repeated = json.dumps({"hook_event_name": "Stop", "stop_hook_active": True}).encode()
        for pair, payload, code, answer in (
                (("claude", "pre-tool"), tool, 2, b""),
                (("claude", "stop"), repeated, 0, "halt"),
                (("agy", "pre-tool"), b"{}", 0, b'{"decision":"deny","reason":"praetor hook: launch.py '
                                                b'missing or unusable, call refused"}\n')):
            result = start([*launcher, *pair], payload)
            with self.subTest(pair=pair):
                self.assertEqual(result.returncode, code, result)
                if answer == "halt":
                    self.assertFalse(json.loads(result.stdout)["continue"])
                else:
                    self.assertEqual(result.stdout, answer)

    @unittest.skipUnless(os.name == "posix" and Path("/bin/sh").is_file(),
                         "a closed descriptor 2 is started by a POSIX shell (2>&-)")
    def test_a_stderr_that_is_closed_never_changes_the_answer_of_a_refusal(self):
        """Negative: with descriptor 2 closed (`2>&-`: sys.stderr is None) every guarded script
        refuses a call whose helper is missing with exit 2 (not exit 1, which a client reads as "go
        on", nor 120), halts a repeated stop with exit 0 and its continue:false answer on stdout,
        and names a missing guard or launcher with exit 2 as well; the launcher with launch.py
        missing keeps the exit and the answer of its event on stdout, AGY's included. Positive:
        the same calls with a stderr that works give the same exit codes and answers."""
        self.assert_refusals_ignore_stderr(self.run_closed_stderr)

    @unittest.skipUnless(os.name == "posix", "a pipe whose reader is gone breaks on a POSIX write")
    def test_a_stderr_whose_reader_is_gone_never_changes_the_answer_of_a_refusal(self):
        """Negative: with descriptor 2 a real pipe whose read end is closed (every write breaks, and
        the bytes of the failed line stay in the buffer: the flush at exit used to fail again and
        end the process with exit 120, so a refused call went on) every guarded script refuses a
        call whose helper, guard or launcher is missing with exit 2, halts a repeated stop with exit
        0 and continue:false on stdout, and the launcher with launch.py missing keeps the exit and
        the answer of its event. Positive: the same calls with a stderr that works give the same
        exit codes and answers (docs/guides/agent-hooks.md)."""
        self.assert_refusals_ignore_stderr(self.run_unread_stderr)

    def unwritable_stderr_starts(self):
        """The ways to start a call whose stderr cannot take a line: descriptor 2 closed (when a
        POSIX shell can close it), and a pipe whose read end is closed."""
        starts = [self.run_unread_stderr]
        if Path("/bin/sh").is_file():
            starts.append(self.run_closed_stderr)
        return starts

    @unittest.skipUnless(os.name == "posix", "a pipe whose reader is gone breaks on a POSIX write")
    def test_the_usage_line_and_a_skip_never_change_the_exit_of_a_call(self):
        """Negative: a malformed registration (praetor_hook.py bogus) whose stderr cannot take the
        usage line, closed or a pipe whose reader is gone, still exits 2 (it ended in a traceback,
        exit 1, which a client reads as "go on", so a fail-closed refusal went on), and a call no
        engine serves is still a skip: exit 0 and the answer of its event on stdout, never 120.
        Positive: with a stderr that works the usage line is one line, and the skip names why in
        one printable line of at most 300 characters whose advice is whole."""
        self.hook_tree()
        launcher = [sys.executable, "-B", str(self.root / ".config/agent/hooks/praetor_hook.py")]
        tool = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash"}).encode()
        calls = (([*launcher, "bogus"], b"", 2, b""),
                 ([*launcher, "claude", "pre-tool"], tool, 0, b""),
                 ([*launcher, "agy", "pre-tool"], b"{}", 0, b'{"decision":"allow"}\n'))
        for start in self.unwritable_stderr_starts():
            for argv, payload, code, answer in calls:
                result = start(argv, payload)
                with self.subTest(start=start.__name__, argv=argv[3:]):
                    self.assertEqual((result.returncode, result.stdout), (code, answer), result)
        usage = subprocess.run(calls[0][0], input=b"", capture_output=True, timeout=60, check=False,
                               env=dict(os.environ, PATH=""))
        self.assertEqual((usage.returncode, usage.stderr),
                         (2, b"praetor hook: usage: praetor_hook.py <client> <event>\n"))
        skipped = subprocess.run(calls[1][0], input=tool, capture_output=True, timeout=60, check=False,
                                 env=dict(os.environ, PATH=""))
        line = skipped.stderr.decode()
        self.assertEqual((skipped.returncode, line.count("\n")), (0, 1), skipped)
        self.assertTrue(line.rstrip("\n").isprintable() and len(line) <= 301, line)
        self.assertIn("no engine serves claude pre-tool (no praetorctl is built or installed); "
                      "gate unenforced until bin/praetorctl rebuilt (make hook-cli) or engine "
                      "reinstalled (make dev-install), skipped", line)

    def test_every_line_the_launcher_writes_is_one_bounded_line(self):
        """Negative: an engine that could not start (its error holds line breaks and thousands of
        characters), a skip that names a candidate path of 5000 characters, and a fall back to an
        adapter whose name is 5000 characters each write one printable line of at most 300
        characters (they wrote the text as it was, over lines and over the bound). Positive: the
        advice of the skip and of the fall back stays whole, and a short reason is kept."""
        launcher = launcher_module()
        pair = ("claude", "pre-tool")
        failing = mock.Mock(side_effect=OSError("first line\nsecond line " * 500))
        quiet = mock.Mock(return_value=subprocess.CompletedProcess([], 0))
        cases = (
            ("serve", lambda: launcher.serve("engine", pair, failing), "praetor hook: ", ""),
            ("skip", lambda: launcher.skip(pair, ["/long/" * 800]), "praetor hook: no engine serves "
             "claude pre-tool (", "(make dev-install), skipped"),
            ("fall back", lambda: launcher.fall_back(
                ["claude", "stop"], Path("/" + "a" * 5000), quiet, io.BytesIO(b"{}")),
             "praetor hook: no engine serves claude stop; falling back to ",
             " (checkpoint and ledger only, prose questions not judged)"),
        )
        for label, call, head, tail in cases:
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors), mock.patch.object(launcher, "emit"):
                call()
            lines = errors.getvalue().splitlines()
            with self.subTest(line=label):
                self.assertEqual(len(lines), 1, errors.getvalue())
                self.assertTrue(lines[0].isprintable() and len(lines[0]) <= 300, lines[0])
                self.assertTrue(lines[0].startswith(head) and lines[0].endswith(tail), lines[0])
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            launcher.serve("engine", pair, mock.Mock(side_effect=OSError("denied")))
        self.assertEqual(errors.getvalue(), "praetor hook: engine could not start: denied\n")

    @unittest.skipUnless(os.name == "posix", "a pipe whose reader is gone breaks on a POSIX write")
    def test_the_lines_of_command_guard_never_change_the_exit_of_a_refused_call(self):
        """Negative: the scripts that run the shared command policy (codex_pre_tool.py, and
        checkpoint_scope.py through the same functions) refuse a call that finds no lefthook, and
        codex_pre_tool.py one with no input, and one whose policy job rejects it (a lefthook that
        prints no marker: the diagnostic keeps its lines), with exit 2 and nothing on stdout
        whatever the stderr: closed, or a pipe whose reader is gone (a BrokenPipeError ended the
        call with a traceback, exit 1, so the refused call went on). Positive: with a stderr that
        works the same calls give exit 2 and the line."""
        self.hook_tree()
        hooks = self.root / ".config/agent/hooks"
        stub = self.root / "stub-bin"
        stub.mkdir()
        (stub / "lefthook").write_text("#!/bin/sh\necho policy says no\necho and why\n", encoding="utf-8")
        (stub / "lefthook").chmod(0o755)
        call = b'{"tool_name":"Bash","tool_input":{"command":"git status"},"cwd":"/"}'
        bare = b'{"tool_name":"Bash","tool_input":{"command":"git status"}}'
        for script, payload, path, line in (
                ("codex_pre_tool.py", call, "", b"lefthook"),
                ("checkpoint_scope.py", call, "", b"lefthook"),
                ("codex_pre_tool.py", b"", "", b"Praetor: missing or oversized before-tool input."),
                ("codex_pre_tool.py", bare, str(stub), b"rejected this tool call.\npolicy says no\nand why")):
            argv = [sys.executable, "-B", str(hooks / script)]
            working = subprocess.run(argv, input=payload, capture_output=True, timeout=60,
                                     check=False, env=dict(os.environ, PATH=path))
            with self.subTest(script=script, input=payload[:10], stderr="working"):
                self.assertEqual((working.returncode, working.stdout), (2, b""), working)
                self.assertIn(line, working.stderr)
            for start in self.unwritable_stderr_starts():
                result = start(argv, payload, {"PATH": path})
                with self.subTest(script=script, input=payload[:10], stderr=start.__name__):
                    self.assertEqual((result.returncode, result.stdout), (2, b""), result)

    def test_no_hook_script_writes_to_stderr_outside_its_writer(self):
        """Negative: a hook script that writes to stderr outside the writer it carries (say, or the
        adapter's say_text) or the guard's entry block (which drops the stream it failed on) ends
        with exit 1 or 120 when stderr cannot take the line: sys.stderr.write(...) and
        print(..., file=sys.stderr) in any function but those are found, in every script of
        .config/agent/hooks, the sites no real call reaches here (the admission lines of
        block_evasion.py) among them. Positive: each writer is there, and carries the drop."""
        writers = {"say", "say_text"}
        found, carried = [], set()
        for path in sorted((ROOT / ".config/agent/hooks").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not self.writes_to_stderr(node):
                    continue
                owner = parents[node]
                while owner is not tree and not (
                        isinstance(owner, ast.FunctionDef) and owner.name in writers
                        or isinstance(owner, ast.If) and ast.unparse(owner.test) == "__name__ == '__main__'"):
                    owner = parents[owner]
                if owner is tree:
                    found.append(f"{path.name}:{node.lineno}")
                elif isinstance(owner, ast.FunctionDef):
                    carried.add(path.name)
        self.assertEqual(found, [])
        self.assertLessEqual({"block_evasion.py", "checkpoint.py", "command_guard.py", "detect_loop.py",
                              "helper_guard.py", "praetor_hook.py", "pre_agent_dispatch.py"}, carried)

    @staticmethod
    def writes_to_stderr(call):
        """Whether call is sys.stderr.write(...), write_utf8(sys.stderr, ...) (the UTF-8 writer of
        the launcher and the guard) or print(..., file=sys.stderr)."""
        text = ast.unparse(call.func)
        if text == "sys.stderr.write":
            return True
        if text == "write_utf8":
            return bool(call.args) and ast.unparse(call.args[0]) == "sys.stderr"
        return text == "print" and any(
            keyword.arg == "file" and ast.unparse(keyword.value) == "sys.stderr"
            for keyword in call.keywords)

    @unittest.skipUnless(os.name == "posix", "a pipe whose reader is gone breaks on a POSIX write")
    def test_the_other_writers_of_the_guarded_hooks_keep_their_exit_when_stderr_cannot_take_a_line(self):
        """Negative: the scripts that did not go through a writer (block_evasion.py: an evasion
        flag, a topology target, a command over the scan bound, the disabled-hooks variable, a
        hook exclusion, no praetorctl for the admission check, unreadable input; the adapter and
        checkpoint_scope.py: no input, no lefthook; detect_loop.py on its third identical failure;
        pre_agent_dispatch.py on a third agent of one model) end with the exit and the stdout they
        give a working stderr when stderr is closed or a pipe whose reader is gone: never the
        traceback's exit 1 (for those that exit 2 or 42) nor 120. Positive: with a stderr that
        works each gives its exit and its line."""
        hooks = ROOT / ".config/agent/hooks"
        stub = self.root / "stub"
        stub.mkdir()
        (stub / "yaml.py").write_text("def safe_load(stream):\n    return {}\n", encoding="utf-8")
        loop = {"STANDARDS_LOOP_STATE_FILE": str(self.root / "loop.json")}
        crowded = {"PYTHONPATH": str(stub), "ACTIVE_SUBAGENTS_JSON": json.dumps([{"model": "m"}] * 2)}
        stop = json.dumps({"hook_event_name": "Stop", "session_id": "s"}).encode()
        evasion = "git commit --no-" + "verify -m x"
        disabled = {"LEFT" + "HOOK": "0"}
        # The missing-engine case enables admission itself (CodeRabbit 4988828213): a settings file
        # with hooks.admission.enforce true, no inherited admission settings, no install manifest
        # (an empty XDG_CONFIG_HOME), and a working folder with no bin/praetorctl; PATH is empty.
        settings = self.root / "admission-settings.yml"
        settings.write_text("hooks:\n  admission:\n    enforce: true\n", encoding="utf-8")
        no_manifest = self.root / "no-manifest"
        no_manifest.mkdir()
        admission = {"PRAETOR_FLEET_CONFIG": str(settings), "PRAETOR_WORKSTATION_CONFIG": "",
                     "XDG_CONFIG_HOME": str(no_manifest)}
        cases = (
            ("block_evasion.py", [evasion], b"", {}, 1, b"verification evasion prohibited"),
            ("block_evasion.py", ["praetorctl adopt dev"], b"", {}, 1, b"BLOCKED BY DEV-01"),
            ("block_evasion.py", ["echo " + "x" * 70000], b"", {}, 1, b"exceeds scan bound"),
            ("block_evasion.py", ["echo hi"], b"", admission, 1, b"praetorctl not found"),
            ("block_evasion.py", [], b"", {}, 1, b"Invalid hook input"),
            ("block_evasion.py", ["echo hi"], b"", disabled, 1, b"Evasion prohibited"),
            ("block_evasion.py", ["echo hi"], b"", {"LEFTHOOK_EXCLUDE": "1"}, 1, b"exclusions: prohibited"),
            ("checkpoint_scope.py", [], b"", {}, 2, b"Praetor batch scope bridge:"),
            ("checkpoint.py", [], stop, {}, 2, b"Praetor checkpoint adapter:"),
            ("checkpoint.py", [], b"", {}, 2, b"Praetor checkpoint adapter:"),
            ("detect_loop.py", ["Error"], b"same diff", loop, 42, b"LOOP INTERCEPTOR"),
            ("pre_agent_dispatch.py", ["m"], b"", crowded, 1, b"MONO-MODEL SPAMMING"),
        )
        for script, arguments, payload, extra, code, line in cases:
            argv = [sys.executable, "-B", str(hooks / script), *arguments]
            environment = {**os.environ, "PATH": "", **extra}
            for _ in range(2 if script == "detect_loop.py" else 0):  # the history of earlier failures
                subprocess.run(argv, input=payload, capture_output=True, timeout=60, env=environment, check=False, cwd=stub)
            working = subprocess.run(argv, input=payload, capture_output=True, timeout=60,
                                     env=environment, check=False, cwd=stub)
            with self.subTest(script=script, arguments=arguments[:1], stderr="working"):
                self.assertEqual(working.returncode, code, working)
                self.assertIn(line, working.stderr)
            for start in self.unwritable_stderr_starts():
                result = start(argv, payload, extra, cwd=stub)
                with self.subTest(script=script, arguments=arguments[:1], stderr=start.__name__):
                    self.assertEqual((result.returncode, result.stdout), (code, working.stdout), result)

    def test_every_line_of_a_refusal_is_one_line_of_at_most_300_characters(self):
        """Negative: with a helper whose import raises an error of 1000 characters and many lines,
        every guarded script's stderr line, and the stopReason and systemMessage of the halt of a
        repeated stop, are one printable line of exactly 300 characters (the error fills the room
        the fixed words leave, so nothing is cut but the error and nothing exceeds the bound);
        with a launcher that cannot release a row, a marker callback that raises as long an error
        gives one stderr line of exactly 300 characters, the abort still exit 2 and the repeated
        return exit 0. Positive: a short error is kept whole. Boundary: the bound is 300, no
        slack (docs/guides/agent-hooks.md)."""
        self.hook_tree()
        common = self.root / ".config/lefthook/scripts/common.py"
        original = common.read_bytes()
        self.addCleanup(common.write_bytes, original)
        stop = {"hook_event_name": "Stop", "session_id": "s", "stop_hook_active": True}
        for label, message in (("long", '"first line\\nsecond line " * 100'), ("short", '"short error"')):
            common.write_text(f"raise RuntimeError({message})\n", encoding="utf-8")
            for name in sorted(self.guarded_scripts()):
                first = self.refusals((name,))[name]
                halted = self.refusals((name,), payload=json.dumps(stop).encode())[name]
                with self.subTest(script=name, error=label):
                    self.assertEqual((first.returncode, halted.returncode), (2, 0))
                    shown = first.stderr.decode().rstrip("\n")
                    body = json.loads(halted.stdout)
                    reasons = (shown, body["stopReason"], body["systemMessage"])
                    for text in reasons:
                        self.assertTrue(text.isprintable() and "\n" not in text, text)
                        self.assertEqual(len(text) == 300, label == "long", (label, len(text)))
                        self.assertLessEqual(len(text), 300)
                    self.assertEqual(body["stopReason"], body["systemMessage"])
                    # The fixed words are kept whole, however long the error: the closing ones too.
                    self.assertTrue(shown.endswith("); call refused. Rerun praetorctl adopt."), shown)
                    self.assertTrue(body["stopReason"].endswith("); call refused"), body)
                    self.assertTrue(shown.startswith(f"Praetor: {name}: hook helper common.py"), shown)
        common.write_bytes(original)
        self.assert_a_failing_marker_callback_says_one_line_of_300()

    def assert_a_failing_marker_callback_says_one_line_of_300(self):
        """The launcher's own notice of a callback that raises a 1000-character error."""
        git(self.root, "init", "-q")
        store = self.root / ".git/praetor/agenthook-correlations"
        store.mkdir(parents=True)
        self.broken_launch(None)
        guard = self.root / ".config/agent/hooks/helper_guard.py"
        guard.write_text('def mark_doomed(*arguments):\n    raise RuntimeError("line\\n" * 250)\n',
                         encoding="utf-8")
        failure = {"hook_event_name": "PostToolUseFailure", "tool_name": "Agent",
                   "session_id": "session-a", "tool_use_id": "tool-a"}
        stop = {"hook_event_name": "SubagentStop", "session_id": "session-a",
                "agent_id": "agent-a", "stop_hook_active": True}
        for pair, document, code in ((("claude", "dispatch-abort"), failure, 2),
                                     (("claude", "post-return"), stop, 0)):
            result = self.launcher_call(pair, json.dumps(document).encode())
            lines = result.stderr.decode().splitlines()
            with self.subTest(pair=pair):
                self.assertEqual((result.returncode, result.stdout), (code, b""), result)
                notice = [line for line in lines if "refusal notice incomplete" in line]
                self.assertEqual([len(line) for line in notice], [300], lines)
                self.assertTrue(all(line.isprintable() and len(line) <= 300 for line in lines))
        self.assertEqual(self.doomed_markers(store), [])
        launcher = launcher_module()
        reason = "x" * 1000
        for pair in (("claude", "stop"), ("agy", "stop"), ("agy", "prompt"), ("agy", "pre-tool")):
            body, _code = launcher.refusal(pair, b'{"stop_hook_active": true}', reason)
            for value in json.loads(body).values():
                with self.subTest(pair=pair):
                    self.assertTrue(not isinstance(value, str) or len(value) <= 300, value)

    def test_a_symlink_loop_in_the_git_pointer_never_changes_the_exit_of_a_missing_guard(self):
        """Negative: Path.resolve on a .git pointer path that loops raises OSError from Python 3.13
        and RuntimeError before it (CI runs 3.12): with helper_guard.py missing, the adapter's own
        marker writer says on one line that the marker was not written, whichever the interpreter
        raises (each is raised by name below, and a real loop is built for the interpreter that
        runs this), and the call is still refused with exit 2, no traceback."""
        payload = json.dumps({"hook_event_name": "PostToolUse", "session_id": "s"}).encode()
        for error in (RuntimeError("Symlink loop from '/x'"),
                      OSError(errno.ELOOP, "Too many levels of symbolic links")):
            errors = io.StringIO()
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(ADAPTER, "marker_path", side_effect=error), \
                    mock.patch.object(ADAPTER, "read_payload", return_value=payload), \
                    contextlib.redirect_stderr(errors):
                ADAPTER.mark_without_guard()
                self.assertEqual(errors.getvalue().count("\n"), 1, errors.getvalue())
                self.assertIn("checkpoint ownership marker not written", errors.getvalue())
        self.hook_tree()
        (self.root / ".config/agent/hooks/helper_guard.py").unlink()
        try:
            os.symlink("loop", self.root / "loop")
        except OSError as error:
            self.skipTest(f"no symbolic links here: {error}")
        (self.root / ".git").write_text("gitdir: loop\n", encoding="utf-8")
        result = self.refusals(("checkpoint.py",), payload=payload)["checkpoint.py"]
        self.assertEqual((result.returncode, result.stdout), (2, b""), result)
        self.assertNotIn(b"Traceback", result.stderr)
        self.assertIn(b"checkpoint ownership marker not written", result.stderr)

    def assert_notices_stay_one_printable_line(self, launcher):
        """Boundary: an error text with a line break and an escape character (a symlink loop, a
        store path with a newline in it) is one printable line of exactly the bound, 300
        characters in all, no slack, the fixed words kept whole, from the launcher's notice and
        from the guard's marker note alike."""
        hostile = "Symlink loop from '/x'\nsecond\x1b[31m red\r\n\u2028" + "y" * 500
        guard, errors = helper_guard(), io.StringIO()
        failing = mock.Mock(side_effect=RuntimeError(hostile))
        with mock.patch.object(launcher, "unchecked_launch", failing), \
                contextlib.redirect_stderr(errors):
            launcher.note_undone(("claude", "dispatch-receipt"), agent_receipt())
        with contextlib.redirect_stderr(errors):
            guard.marker_note("doomed correlation marker", OSError(hostile))
            guard.marker_note("checkpoint ownership marker", hostile)
        lines = errors.getvalue().split("\n")
        self.assertEqual(lines[-1], "", errors.getvalue())
        for line in lines[:-1]:
            with self.subTest(line=line[:60]):
                self.assertTrue(line.isprintable(), line)
                self.assertEqual(len(line), 300, line)  # the error is longer than the room: full, never over
        self.assertEqual((launcher.DETAIL_LIMIT, guard.DETAIL_LIMIT), (300, 300))
        self.assertEqual(len(lines), 4, errors.getvalue())
        self.assertIn("RuntimeError: Symlink loop from '/x' second [31m red", lines[0])

    def test_checkout_launcher_refuses_a_broken_launch_module(self):
        """praetor_hook.py of the checkout refuses a launch.py that is missing, empty or broken in
        the form of its event (exit 2 for Claude Code), never with a traceback."""
        self.hook_tree()
        path = self.root / ".config/lefthook/scripts/launch.py"
        original = path.read_bytes()
        self.addCleanup(path.write_bytes, original)
        launcher = self.root / ".config/agent/hooks/praetor_hook.py"
        for label, text in BROKEN_HELPERS["launch.py"].items():
            if text is None:
                path.unlink()
            else:
                path.write_text(text, encoding="utf-8")
            result = subprocess.run([sys.executable, "-B", str(launcher), "claude", "pre-tool"],
                                    input=b"{}", capture_output=True, timeout=20, check=False)
            with self.subTest(case=label):
                self.assertEqual(result.returncode, 2, result)
                self.assertIn(b"launch.py", result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)
            path.write_bytes(original)

    def test_checkout_launcher_takes_its_helpers_from_its_checkout(self):
        """Negative: copies of launch.py, checkpoint_session.py and common.py of another checkout
        on PYTHONPATH never serve praetor_hook.py of this tree: neither for a pair no engine serves
        nor for the stop it hands to checkpoint.py, and no copy is imported."""
        self.hook_tree()
        foreign = self.foreign_helpers(("launch", "checkpoint_session", "common"))
        launcher = self.root / ".config/agent/hooks/praetor_hook.py"
        environment = dict(os.environ, PATH="", PYTHONPATH=str(foreign))
        for event in ("pre-tool", "stop"):
            result = subprocess.run([sys.executable, "-B", str(launcher), "claude", event], input=b"{}",
                                    env=environment, capture_output=True, timeout=60, check=False)
            with self.subTest(event=event):
                self.assertNotIn(FOREIGN_MARK.encode(), result.stderr)
                self.assertIn(b"praetor hook:", result.stderr)

    def test_helper_names_are_the_names_the_hooks_import(self):
        """helper_guard lists what the scripts take from checkpoint_session, common and command_guard
        (`from X import name`) and from launch (`launch.name`): a name a script uses and the list
        lacks would let a cut-short file through to a traceback."""
        import ast

        guard = helper_guard()
        scripts = ROOT / ".config/lefthook/scripts"
        # common.py and checkpoint_session.py import from each other, the latter lazily (clean_env,
        # resolved_relative_to, run_bounded), and common.py takes launch.taskkill: a name taken
        # inside a function counts as well.
        for path in (*(ROOT / ".config/agent/hooks").glob("*.py"), scripts / "common.py",
                     scripts / "checkpoint_session.py"):
            for module, name in helper_names_used(ast.parse(path.read_text(encoding="utf-8"))):
                listed = set(guard.VALUES.get(module, ())) | set(guard.CALLS[module])
                with self.subTest(path=path.name, module=module, name=name):
                    self.assertIn(name, listed)

    def test_every_helper_the_guard_serves_is_scanned_for_the_names_scripts_take(self):
        """The scan of test_helper_names_are_the_names_the_hooks_import covers every helper the guard
        imports (HELPERS) or takes from the hooks folder (FOLDERS): a helper added to either list
        is scanned without a second edit here."""
        guard = helper_guard()
        self.assertLessEqual({*guard.HELPERS, *guard.FOLDERS}, set(HELPER_MODULES))

    def test_helper_names_used_sees_every_import_form(self):
        """Positive: `from X import name`, with or without an alias, `X.name`, `import X as alias`
        and a variable that holds `load("X")` or `import_module("X")` each yield the pair.
        Negative: the same shapes for a module that is no helper, and a name of another variable,
        yield none. Boundary: a tuple target takes its first name only."""
        import ast

        source = (
            "from launch import taskkill\n"
            "from launch import popen as start\n"
            "from praetor_hook import emit\n"
            "import launch as process\n"
            "import common\n"
            "launcher, reason = load('praetor_hook')\n"
            "guard = importlib.import_module('command_guard')\n"
            "process.run(1)\n"
            "common.clean_env()\n"
            "launcher.smoke(1)\n"
            "guard.check()\n"
            "reason.refusal\n"
            "from os import path\n"
            "import json as j\n"
            "j.dumps(1)\n"
            "other = load('os')\n"
            "other.getcwd()\n"
            "plain = 1\n"
            "plain.real\n"
        )
        self.assertEqual(sorted(helper_names_used(ast.parse(source))), sorted([
            ("launch", "taskkill"), ("launch", "popen"), ("praetor_hook", "emit"), ("launch", "run"),
            ("common", "clean_env"), ("praetor_hook", "smoke"), ("command_guard", "check")]))

    def test_helper_guard_passes_the_tracked_helpers(self):
        """Positive and boundary: the tracked helpers pass, and the check writes nothing."""
        guard = helper_guard()
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertIsNone(guard.refusal("checkpoint.py"))
            self.assertIsNone(guard.refusal("codex_pre_tool.py", "command_guard"))
        self.assertEqual(errors.getvalue(), "")
        self.assertEqual(guard.HELPERS[-1], "common")  # the importer comes after what it imports

    def test_helper_guard_names_the_script_and_the_helper_it_refuses(self):
        """Negative: a sibling that is not there is refused with the script and the helper named,
        in one line, and the exit code is the plain refusal for a payload that is no stop."""
        guard = helper_guard()
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), mock.patch("os.read", return_value=b""):
            code = guard.refusal("codex_pre_tool.py", "no_such_helper")
        self.assertEqual(code, guard.REFUSED)
        line = errors.getvalue()
        self.assertEqual(line.count("\n"), 1, line)
        self.assertIn("codex_pre_tool.py: hook helper no_such_helper.py missing or unusable", line)

    def test_helper_guard_reads_a_payload_within_its_bounds(self):
        """Positive: a payload that ends is returned whole. Boundary: at most limit bytes come back,
        and a descriptor that stays open returns what arrived when the timeout is spent. Negative: an
        unreadable descriptor returns nothing, and no case raises."""
        guard = helper_guard()
        real_read = os.read
        for label, data, keep_open, limit, expected in (
                ("ends", b"abc", False, 100, b"abc"), ("limit", b"0123456789", False, 4, b"0123"),
                ("exactly the limit", b"0123", False, 4, b"0123"),
                ("stays open", b"abc", True, 100, b"abc"), ("empty", b"", False, 100, b"")):
            # A case that ends returns as soon as its reader has run, however late a loaded runner
            # starts the thread: only the descriptor that stays open waits out its timeout.
            timeout = 0.3 if keep_open else ENDING_READ_TIMEOUT
            reader, writer = os.pipe()
            self.addCleanup(os.close, reader)
            os.write(writer, data)
            if not keep_open:
                os.close(writer)
            else:
                self.addCleanup(os.close, writer)
            with self.subTest(case=label), mock.patch("os.read", lambda _fd, size: real_read(reader, size)):
                self.assertEqual(guard.read_payload(limit=limit, timeout=timeout), expected)
        with self.subTest(case="unreadable"), mock.patch("os.read", side_effect=OSError("closed")):
            self.assertEqual(guard.read_payload(limit=100, timeout=ENDING_READ_TIMEOUT), b"")

    def test_helper_guard_drains_and_halts_as_the_launcher_does(self):
        """The guard reads and halts on its own only where the launcher cannot (answer_alone), so its
        copies of the launcher's drain bounds and halt form must not drift from the launcher's.
        Positive: the bounds are equal, and a repeated stop gets the launcher's own halt on stdout.
        Negative and boundary: a first stop, another event and a payload that is no object get the
        launcher's own refusal, exit 2 with nothing on stdout."""
        guard, launcher = helper_guard(), launcher_module()
        self.assertEqual((guard.PAYLOAD_LIMIT, guard.PAYLOAD_CHUNK, guard.PAYLOAD_TIMEOUT),
                         (launcher.DRAIN_LIMIT, launcher.DRAIN_CHUNK, launcher.DRAIN_TIMEOUT))
        line = "checkpoint.py: hook helper praetor_hook.py missing or unusable (file not found); call refused"
        for payload, pair in (
                (b'{"hook_event_name":"Stop","stop_hook_active":true}', ("claude", "stop")),
                (b'{"hook_event_name":"AfterAgent","stop_hook_active":true}', ("gemini", "stop")),
                (b'{"hook_event_name":"Stop","stop_hook_active":false}', ("claude", "stop")),
                (b'{"hook_event_name":"PostToolUse","stop_hook_active":true}', ("claude", "pre-tool")),
                (b"[]", ("claude", "pre-tool"))):
            stream = io.BytesIO(payload)
            output = io.StringIO()
            with self.subTest(payload=payload), mock.patch("os.read", lambda _fd, size, stream=stream: stream.read(size)), \
                    contextlib.redirect_stdout(output):
                code = guard.answer_alone(line)
            body, expected = launcher.refusal(pair, payload, line)
            self.assertEqual((output.getvalue(), code), (body, expected))

    def test_helper_guard_says_the_unchecked_launch_the_launcher_says(self):
        """The guard says the line only where the launcher cannot (praetor_hook.py is the file it
        refuses), so it must not drift from the launcher's: one wording. Positive: the line is the
        same, byte for byte, for every payload of a Claude Agent receipt, whatever its description
        and agentId, says the launch is unconfirmed and its receipt run unknown, never that it did
        not run, and is at most 300 characters with the longest names (the bound the guard and the
        launcher put on every line). Negative and boundary: any other tool, event or payload gets
        no line from either."""
        guard, launcher = helper_guard(), launcher_module()
        receipt = ("claude", "dispatch-receipt")
        noisy = "A\x1b[31m\nB\r\n\u2028" + "x" * 5000
        response = {"status": "async_launched", "agentId": "a\nb" + "y" * 500}
        for label, payload in (
                ("a receipt", agent_receipt()), ("no description", agent_receipt(tool_input={})),
                ("no input", agent_receipt(tool_input=None)),
                ("noisy", agent_receipt(tool_input={"description": noisy})),
                ("lone surrogate", agent_receipt(tool_input={"description": "a\ud800b"})),
                ("astral", agent_receipt(tool_input={"description": "\U0001F600" * 5000})),
                # Text past the scan bound is never read: LABEL_SCAN drift shows only in a label
                # that begins after it (the first 1024 characters are blanks, so the id is named).
                ("past the scan bound",
                 agent_receipt(tool_input={"description": " " * 1500 + "Audit"})),
                # The quoting doubles a backslash and a quote: the name is cut before it.
                ("escapes", agent_receipt(tool_input={"description": '"\\' * 2500})),
                ("no response", agent_receipt(tool_response=None)),
                ("a long agentId", agent_receipt(tool_response=response)),
                ("both names at the limit", agent_receipt(
                    tool_input={"description": "d" * 5000}, tool_response={"agentId": "y" * 5000})),
                ("no id at all", agent_receipt(tool_use_id=None, tool_input={})),
                ("another tool", agent_receipt(tool_name="Bash")),
                ("another event", agent_receipt(hook_event_name="PreToolUse")),
                ("no object", b"[]"), ("an empty payload", b"")):
            with self.subTest(case=label):
                line = launcher.unchecked_launch(receipt, payload)
                said = guard.unchecked_launch(payload)
                silent = ("another tool", "another event", "no object", "an empty payload")
                self.assertEqual((bool(line), bool(said)), (label not in silent,) * 2)
                if line:
                    self.assertEqual(said, line)
                    self.assertIn(" unconfirmed, receipt run unknown: ", line)
                    self.assertNotIn("not run", line)
                    self.assertLessEqual(len(line), 300)
                    self.assertTrue(line.endswith("its read-only projection may be missing."), line)
                if label == "escapes":  # both copies cut on the escaped text: 40 output characters
                    self.assertIn('launch of agent "' + '\\"\\\\' * 10 + '" (agentId', said)
                    self.assertIn('launch of agent "' + '\\"\\\\' * 10 + '" (agentId', line)

    def test_helper_guard_smoke_reason_names_a_launcher_it_cannot_load(self):
        """Positive: the launcher judges the launch module, and a usable one gives no reason.
        Boundary: refusal() loads the launcher before the launch module, so only a launcher that
        goes between the two loads reaches the other branch, which names the launcher and does not
        judge the module (fail closed, never an AttributeError)."""
        guard = helper_guard()
        self.assertEqual(guard.smoke_reason(launch), "")
        with mock.patch.object(guard, "load", return_value=(None, "file not found")):
            self.assertEqual(guard.smoke_reason(None), "praetor_hook.py: file not found")

    def test_helper_guard_tells_a_stop_from_other_events(self):
        """Boundary: only a Stop or AfterAgent payload counts; garbage and non-objects do not."""
        guard = helper_guard()
        for payload, expected in ((b'{"hook_event_name": "Stop"}', True),
                                  (b'{"hook_event_name": "AfterAgent"}', True),
                                  (b'{"hook_event_name": "PostToolUse"}', False),
                                  (b'{"hook_event_name": 1}', False), (b"[]", False), (b"{", False),
                                  (b"\xff", False), (b"", False), (b"[" * 100000, False)):
            with self.subTest(payload=payload[:24]):
                self.assertIs(guard.stopping(payload), expected)


class MinimalPythonBundle(unittest.TestCase):
    """The checkpoint bundle imports only modules python3-minimal provides, and runs its checks
    in parallel without concurrent.futures."""

    def bundle_imports(self, name):
        """Return the modules a bundled script imports, without the optional shlex import."""
        import ast

        tree = ast.parse((Path(__file__).parent / name).read_text())
        # Only the optional migration hint can run without shlex, and only the Windows system
        # directory lookup of launch.py needs ctypes (python3-minimal has none): each import sits
        # alone in a try that catches the missing module. Exercise those refusals below, and
        # still reject any unconditional import of either.
        optional = {
            node.body[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Try)
            and len(node.body) == 1
            and isinstance(node.body[0], ast.Import)
            and [alias.name for alias in node.body[0].names] in (["shlex"], ["ctypes"])
            and any(
                isinstance(handler.type, ast.Name)
                and handler.type.id in ("ModuleNotFoundError", "ImportError")
                for handler in node.handlers
            )
        }
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import) and node not in optional:
                found |= {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                found.add(node.module.split(".")[0])
        return found - {"checkpoint", "common", "checkpoint_session", "launch"}

    def test_bundle_imports_only_minimal_python_modules(self):
        for name in ("checkpoint.py", "common.py", "checkpoint_session.py", "launch.py"):
            with self.subTest(name=name):
                extra = self.bundle_imports(name) - MINIMAL_PYTHON_MODULES
                self.assertFalse(extra, f"{name} imports modules python3-minimal lacks: {sorted(extra)}")

    def test_minimal_python_refuses_mismatch_without_unsafe_advice(self):
        """Without shlex the refusal carries no repair command."""
        with (
            mock.patch.dict(sys.modules, {"shlex": None}),
            self.assertRaises(checkpoint.CheckpointError) as failure,
        ):
            checkpoint._validate_remote(
                "git@github.com:old/demo.git", "new/demo", "team$HOME"
            )
        self.assertEqual(
            str(failure.exception), "configured remote does not match repository"
        )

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

    def test_positive_collects_both_streams(self):
        """Keep stdout and stderr distinct when both fit the limit."""
        process = self.start("import os; os.write(1, b'pass'); os.write(2, b'note')")
        self.assertEqual(common._bounded_output_threaded(process, 10, 8), (b"pass", b"note"))

    def test_negative_limit_and_deadline_are_raised_while_running(self):
        process = self.start("import os, time; os.write(1, b'x' * 4096); time.sleep(30)")
        with self.assertRaisesRegex(common.HookError, "byte limit"):
            common._bounded_output_threaded(process, 10, 1024)
        process = self.start("import time; time.sleep(30)")
        with self.assertRaisesRegex(common.HookError, "timed out"):
            common._bounded_output_threaded(process, 0.2, 1024)

    def test_boundary_output_exactly_at_the_limit_is_accepted(self):
        """Accept two streams that together fill the output limit exactly."""
        process = self.start("import os; os.write(1, b'x' * 512); os.write(2, b'y' * 512)")
        self.assertEqual(common._bounded_output_threaded(process, 10, 1024), (b"x" * 512, b"y" * 512))


if __name__ == "__main__":
    unittest.main()

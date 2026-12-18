#!/usr/bin/env python3
"""Real Lefthook lifecycle integration and bounded native continuation tests."""

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(".config/agent/hooks/checkpoint.py")
SPEC = importlib.util.spec_from_file_location("checkpoint_adapter", ROOT / SCRIPT)
ADAPTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ADAPTER)
GUARD_SPEC = importlib.util.spec_from_file_location("command_guard_adapter", ROOT / ".config/agent/hooks/command_guard.py")
GUARD = importlib.util.module_from_spec(GUARD_SPEC)
GUARD_SPEC.loader.exec_module(GUARD)
BOOTSTRAP_SPEC = importlib.util.spec_from_file_location("cloud_bootstrap", ROOT / ".config/agent/hooks/cloud_bootstrap.py")
BOOTSTRAP = importlib.util.module_from_spec(BOOTSTRAP_SPEC)
BOOTSTRAP_SPEC.loader.exec_module(BOOTSTRAP)
SCOPE_SPEC = importlib.util.spec_from_file_location("checkpoint_scope", ROOT / ".config/lefthook/scripts/checkpoint_scope.py")
SCOPE = importlib.util.module_from_spec(SCOPE_SPEC)
SCOPE_SPEC.loader.exec_module(SCOPE)
PLANNER_SPEC = importlib.util.spec_from_file_location("checkpoint_planner", ROOT / ".config/lefthook/scripts/checkpoint.py")
PLANNER = importlib.util.module_from_spec(PLANNER_SPEC)
PLANNER_SPEC.loader.exec_module(PLANNER)
# Every child this suite starts goes through the harness driver's run_child: a child that a
# signal ends is started once more, and both attempts are reported with the child's path
# and version (#809).
DRIVER_SPEC = importlib.util.spec_from_file_location("portability_selftest",
                                                     ROOT / "scripts/portability_selftest.py")
DRIVER = importlib.util.module_from_spec(DRIVER_SPEC)
DRIVER_SPEC.loader.exec_module(DRIVER)
run_child = DRIVER.run_child
# The fixture CLI under the name hooks.praetorctl_path() resolves: with the host's executable
# suffix. An extensionless bin/praetorctl was never found by the hooks on Windows, so every state
# verification there failed and Stop reported the ledger unverifiable.
PRAETORCTL = "bin/praetorctl" + (".exe" if os.name == "nt" else "")
# How each client runs a registered command hook, per its own docs or shipped source (the table
# in docs/guides/agent-hooks.md cites each one). Claude Code spawns an exec-form registration
# (`args` present) directly, with no shell and ${CLAUDE_PROJECT_DIR} substituted per element,
# from whatever directory the session's cwd has drifted to. Gemini CLI runs the command string
# through bash (PowerShell on Windows) in the workspace root that holds .gemini/settings.json.
# Codex runs it through the login shell in the session cwd on Linux and macOS, and through
# %COMSPEC% /C on Windows.
CLAUDE_PROJECT_DIR = "${CLAUDE_PROJECT_DIR}"
# What each registration's timeout must leave, past the adapter's own backstop, for the client to
# start the interpreter and read the answer.
STARTUP_MARGIN = 2
# Each adapter's budget, the stop of the step that overran it, and its backstop, by script name.
BUDGETS = {
    "command_guard.py": (GUARD.GUARD_BUDGET, GUARD.GUARD_STOP, GUARD.GUARD_LIMIT),
    "checkpoint_scope.py": (GUARD.GUARD_BUDGET, GUARD.GUARD_STOP, GUARD.GUARD_LIMIT),
    "codex_pre_tool.py": (GUARD.GUARD_BUDGET, GUARD.GUARD_STOP, GUARD.GUARD_LIMIT),
    "checkpoint.py": (ADAPTER.HOOK_BUDGET, ADAPTER.HOOK_STOP, ADAPTER.HOOK_LIMIT),
    "cloud_bootstrap.py": (BOOTSTRAP.BOOTSTRAP_BUDGET, BOOTSTRAP.BOOTSTRAP_STOP, BOOTSTRAP.BOOTSTRAP_LIMIT),
}
# Seconds per unit of each client's `timeout` field: Claude Code and Codex write seconds, Gemini
# CLI milliseconds (see docs/guides/agent-hooks.md).
TIMEOUT_UNITS = {".claude/settings.json": 1, ".codex/hooks.json": 1, ".gemini/settings.json": 1000}


def codex_command(action):
    """The process Codex's hook runner starts for one registered action on this host.

    Linux and macOS: the login shell with -lc and the `command` string. Windows: %COMSPEC% /C
    with the `commandWindows` override, else `command`, passed raw inside one pair of quotes
    (build_command in codex-rs/hooks/src/engine/command_runner.rs). On Windows the result is a
    command line, not an argv, because Codex passes it raw and argv quoting would change it.
    """
    if os.name != "nt":
        return ["/bin/sh", "-c", action["command"]]
    line = action.get("commandWindows", action["command"])
    return '"' + os.environ.get("COMSPEC", "cmd.exe") + '" /C "' + line + '"'


CLAUDE_WINDOWS_GAP = ("the Claude launcher registrations are shell command lines with "
                      "${CLAUDE_PROJECT_DIR}; this harness runs them through /bin/sh, which a Windows "
                      "runner does not provide; see docs/guides/agent-hooks.md")


def gemini_argv(command):
    """The argv Gemini CLI's hook runner spawns for one command string on this host."""
    if os.name != "nt":
        return ["bash", "-c", command]
    shell = shutil.which("pwsh") or "powershell"
    return [shell, "-NoProfile", "-NonInteractive", "-Command",
            command + "; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }"]


def engine_row(action):
    """Whether a registered action calls the agent-hook engine instead of a Python adapter.

    Those rows run `praetorctl hook <client> <event>`, directly or through the skew-guard
    launcher praetor_hook.py; internal/agenthook/registrations_test.go and
    scripts/test_praetor_hook.py check them, so the adapter checks here leave them out.
    """
    text = " ".join([action["command"], *action.get("args", [])])
    return text.startswith("praetorctl hook ") or "praetor_hook.py" in text


def adapter_actions(hooks):
    """Every registered action of one client's `hooks` table that runs a Python adapter."""
    return [action for groups in hooks.values() for group in groups for action in group["hooks"]
            if not engine_row(action)]


class CheckpointRemote(unittest.TestCase):
    """Origin validation after the move from cordanaLLM to tekmora."""

    def test_old_owner_origin_refused_with_migration_hint(self):
        """An origin under the former owner is refused and names the set-url repair."""
        for prefix in ("git@github.com:", "https://github.com/", "ssh://git@github.com/"):
            with self.subTest(prefix=prefix):
                with self.assertRaises(PLANNER.CheckpointError) as failure:
                    PLANNER._validate_remote(prefix + "cordanaLLM/praetor.git", "tekmora/praetor")
                self.assertIn(
                    "git remote set-url origin git@github.com:tekmora/praetor.git",
                    str(failure.exception),
                )

    def test_migration_hint_quotes_literal_remote_names(self):
        """The repair command quotes a remote name the shell would expand."""
        for remote, quoted in (
            ("team$HOME", "'team$HOME'"),
            ("team's", "'team'\"'\"'s'"),
            ("%USERNAME%", "%USERNAME%"),
        ):
            hint = f"git remote set-url {quoted} git@github.com:new/demo.git"
            for posix in (True, False):
                with (
                    self.subTest(remote=remote, posix=posix),
                    mock.patch.object(PLANNER, "POSIX", posix),
                    self.assertRaises(PLANNER.CheckpointError) as failure,
                ):
                    PLANNER._validate_remote(
                        "git@github.com:old/demo.git", "new/demo", remote
                    )
                self.assertEqual(hint in str(failure.exception), posix)
                self.assertEqual("set-url" in str(failure.exception), posix)

    def test_exact_origin_accepted(self):
        """The configured repository itself passes."""
        PLANNER._validate_remote("git@github.com:tekmora/praetor.git", "tekmora/praetor")

    def test_other_repository_refused_without_migration_hint(self):
        """Another repository name or host gets the plain refusal, never a repair hint."""
        for url in ("git@github.com:cordanaLLM/other.git", "https://other.example/cordanaLLM/praetor.git"):
            with self.subTest(url=url):
                with self.assertRaises(PLANNER.CheckpointError) as failure:
                    PLANNER._validate_remote(url, "tekmora/praetor")
                self.assertEqual(str(failure.exception), "configured remote does not match repository")


class MissingHookTools(unittest.TestCase):
    def test_tool_disappearing_after_lookup_keeps_restore_diagnostic(self):
        """Disappearing tool preserves restore diagnostics without leaking raw OS errors."""
        error = FileNotFoundError(2, "No such file or directory", "lefthook")
        diagnostic = io.StringIO()
        with (
            mock.patch.object(GUARD, "require_tool"),
            mock.patch.object(GUARD, "session_root", return_value=ROOT),
            mock.patch.object(GUARD.launch, "run", side_effect=error),
            contextlib.redirect_stderr(diagnostic),
        ):
            self.assertEqual(GUARD.check(b"{}"), 2)
        self.assertIn("lefthook not found on PATH", diagnostic.getvalue())
        self.assertIn("Restore: go -C", diagnostic.getvalue())
        self.assertNotIn("[Errno 2]", diagnostic.getvalue())
        with mock.patch("common._spawn_bounded", side_effect=error):
            for job in (ADAPTER.verify_state, lambda: ADAPTER.checkpoint("tool")):
                with self.assertRaisesRegex(ADAPTER.HookError, "Restore: go -C"):
                    job()

    def test_missing_lefthook_fails_closed_with_pinned_restore(self):
        """Missing lefthook fails closed across hooks and displays pinned restore remedy."""
        for script, payload in (
            ("command_guard.py", {}),
            ("checkpoint.py", {"hook_event_name": "Stop"}),
            ("checkpoint.py", {"hook_event_name": "PostToolUse"}),
        ):
            with self.subTest(script=script, payload=payload):
                result = run_child(
                    [sys.executable, "-B", str(ROOT / ".config/agent/hooks" / script)],
                    input=json.dumps(payload),
                    text=True,
                    capture_output=True,
                    env={**os.environ, "PATH": ""},
                    timeout=15,
                    check=False,
                )
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("lefthook not found on PATH", result.stderr)
                self.assertIn("Restore: go -C", result.stderr)
                self.assertIn(os.path.join("tools", "lefthook"), result.stderr)
                self.assertIn(
                    "install github.com/evilmartians/lefthook/v2", result.stderr
                )
                self.assertIn("read-back: lefthook version", result.stderr)
                self.assertNotIn("[Errno 2]", result.stderr)

    def test_missing_lefthook_never_starts_a_shared_job(self):
        """Missing lefthook halts early without invoking subprocesses or shared jobs."""
        with (
            mock.patch.dict(os.environ, {"PATH": ""}),
            mock.patch.object(GUARD, "session_root", return_value=ROOT),
            mock.patch.object(GUARD.launch, "run") as run,
            mock.patch.object(ADAPTER, "run_bounded") as bounded,
        ):
            self.assertEqual(GUARD.check(b"{}"), 2)
            for job in (ADAPTER.verify_state, lambda: ADAPTER.checkpoint("tool")):
                with self.assertRaisesRegex(
                    ADAPTER.HookError, "lefthook not found on PATH"
                ):
                    job()
            run.assert_not_called()
            bounded.assert_not_called()

    @unittest.skipIf(
        os.name == "nt", "POSIX executable stub; Windows has no shebang execution"
    )
    def test_stub_lefthook_preserves_success_marker(self):
        """Executable stub emitting policy success marker satisfies command guard check."""
        with tempfile.TemporaryDirectory(prefix="praetor-hook-tool-") as directory:
            stub = Path(directory) / "lefthook"
            stub.write_text(f"#!{sys.executable}\nprint('PRAETOR_COMMAND_POLICY_OK')\n")
            stub.chmod(0o755)
            with (
                mock.patch.dict(os.environ, {"PATH": directory}),
                mock.patch.object(GUARD, "session_root", return_value=ROOT),
            ):
                self.assertEqual(GUARD.check(b"{}"), 0)

    def test_restore_without_pin_names_manifest_and_quotes_spaces(self):
        """Unpinned advice restores the manifest before the install and quotes spaced paths."""
        from common import missing_tool_line

        with tempfile.TemporaryDirectory(prefix="praetor hook tool ") as directory:
            root = Path(directory)
            missing = missing_tool_line("lefthook", root)
            self.assertIn("restore tools/lefthook/go.mod from version control "
                          "(git restore -- tools/lefthook/go.mod) and run:", missing)
            self.assertLess(missing.index("git restore --"), missing.index("go -C"))
            self.assertIn("or install lefthook at the floor in .config/lefthook/tool-floors.txt", missing)
            self.assertNotIn("praetorctl adopt", missing)
            pin = root / "tools/lefthook/go.mod"
            pin.parent.mkdir(parents=True)
            pin.write_text("module fixture\n")
            import shlex

            restore = (
                missing_tool_line("lefthook", root)
                .split("Restore: ")[1]
                .split("; read-back:")[0]
            )
            self.assertEqual(
                shlex.split(restore),
                ["go", "-C", str(pin.parent), "install", BOOTSTRAP.LEFTHOOK],
            )


class LifecycleOutput(unittest.TestCase):
    def setUp(self):
        self.state = mock.patch.object(ADAPTER, "verify_state")
        self.state_probe = self.state.start()
        self.addCleanup(self.state.stop)

    def test_stop_requires_state_verification_before_checkpoint_observation(self):
        for event in ("Stop", "AfterAgent"):
            with mock.patch.object(ADAPTER, "checkpoint", return_value={
                    "enabled": False, "due": False, "actions": []}) as observe:
                self.state_probe.side_effect = ValueError("state snapshot is stale")
                result = ADAPTER.respond({"hook_event_name": event})
                self.assertEqual(result["decision"], "block")
                self.assertIn("state snapshot is stale", result["reason"])
                self.assertIn("state sync", result["reason"])
                observe.assert_not_called()
        self.state_probe.assert_called()

    def test_tool_feedback_does_not_claim_state_verification(self):
        with mock.patch.object(ADAPTER, "checkpoint", return_value={
                "enabled": True, "due": False, "actions": []}):
            for event in ("PostToolUse", "AfterTool"):
                self.assertEqual(ADAPTER.respond({"hook_event_name": event}), {})
        self.state_probe.assert_not_called()

    def test_stop_requires_checkpoint_and_repeat_reports_blocked(self):
        report = {"enabled": True, "due": True, "actions": ["commit"]}
        with mock.patch.object(ADAPTER, "checkpoint", return_value=report):
            for event in ("Stop", "AfterAgent"):
                first = ADAPTER.respond({"hook_event_name": event})
                self.assertEqual(first["decision"], "block")
                repeated = ADAPTER.respond({"hook_event_name": event, "stop_hook_active": True})
                self.assertIs(repeated["continue"], False)
                self.assertIn("Checkpoint remains incomplete", repeated["systemMessage"])

    def test_tool_feedback_preserves_original_tool_result(self):
        with mock.patch.object(ADAPTER, "checkpoint", return_value={
                "enabled": True, "due": True, "actions": ["commit"]}):
            for event in ("PostToolUse", "AfterTool"):
                result = ADAPTER.respond({"hook_event_name": event})
                self.assertNotIn("decision", result)
                self.assertNotIn("continue", result)
                self.assertEqual(result["hookSpecificOutput"]["hookEventName"], event)
                self.assertIn("additionalContext", result["hookSpecificOutput"])

    def test_clean_disabled_and_failed_checks_remain_distinct(self):
        for event in ("Stop", "AfterAgent", "PostToolUse", "AfterTool"):
            for enabled in (True, False):
                with mock.patch.object(ADAPTER, "checkpoint", return_value={
                        "enabled": enabled, "due": False, "actions": []}):
                    self.assertEqual(ADAPTER.respond({"hook_event_name": event}), {})
            with mock.patch.object(ADAPTER, "checkpoint", side_effect=ValueError("probe failed")):
                result = ADAPTER.respond({"hook_event_name": event})
                if event in ("Stop", "AfterAgent"):
                    self.assertEqual(result["decision"], "block")
                    self.assertIn("could not be verified", result["reason"])
                else:
                    self.assertIn("could not be verified", result["hookSpecificOutput"]["additionalContext"])

    def test_one_budget_runs_from_the_checkout_lookup_to_the_last_job(self):
        """Single hook budget spans checkout lookup through subsequent job invocations."""
        budget = ADAPTER.HookBudget(ADAPTER.HOOK_BUDGET)
        with mock.patch.object(ADAPTER, "session_root", return_value=ROOT) as lookup, \
                mock.patch.object(ADAPTER, "checkpoint", return_value={
                    "enabled": True, "due": False, "actions": []}) as observe:
            self.assertEqual(ADAPTER.respond({"hook_event_name": "Stop", "cwd": "/w"}, budget), {})
        self.assertIs(lookup.call_args.args[2], budget)
        self.assertIs(self.state_probe.call_args.args[1], budget)
        self.assertIs(observe.call_args.args[2], budget)
        with (
            mock.patch.object(ADAPTER, "run_bounded", return_value=b"") as run,
            self.assertRaises(ValueError),
        ):
            ADAPTER.checkpoint("tool", ROOT, budget)
        self.assertLessEqual(run.call_args.kwargs["timeout"], ADAPTER.CHECKPOINT_TIMEOUT)
        self.assertEqual(run.call_args.kwargs["grace"], ADAPTER.JOB_GRACE)
        with self.assertRaisesRegex(ADAPTER.HookError, "budget spent"):
            ADAPTER.checkpoint("tool", ROOT, ADAPTER.HookBudget(0))

    def test_an_unresolvable_session_checkout_leaves_every_event_unverified(self):
        with mock.patch.object(ADAPTER, "session_root", side_effect=ADAPTER.HookError("git timed out")), \
                mock.patch.object(ADAPTER, "checkpoint") as observe:
            for event in ("Stop", "AfterAgent", "PostToolUse", "AfterTool"):
                with self.subTest(event=event):
                    result = ADAPTER.respond({"hook_event_name": event, "cwd": "/elsewhere"})
                    if event in ("Stop", "AfterAgent"):
                        self.assertEqual(result["decision"], "block")
                        self.assertIn("git timed out", result["reason"])
                    else:
                        self.assertIn("git timed out", result["hookSpecificOutput"]["additionalContext"])
        observe.assert_not_called()
        self.state_probe.assert_not_called()

    def test_backstop_answers_for_an_adapter_still_blocked_at_its_limit(self):
        """A wait no process bound reaches still blocks a stop before the client gives up."""
        script = ("import importlib.util, sys, time\n"
                  f"spec = importlib.util.spec_from_file_location('adapter', {str(ROOT / SCRIPT)!r})\n"
                  "adapter = importlib.util.module_from_spec(spec)\n"
                  "spec.loader.exec_module(adapter)\n"
                  "adapter.HOOK_LIMIT = 0.3\n"
                  "adapter.session_root = lambda *_args: time.sleep(30)\n"
                  "sys.exit(adapter.main())\n")
        for payload, field in (({"hook_event_name": "Stop"}, "reason"),
                               ({"hook_event_name": "AfterAgent", "stop_hook_active": True}, "stopReason"),
                               ({"hook_event_name": "PostToolUse"}, "hookSpecificOutput")):
            with self.subTest(payload=payload):
                started = time.monotonic()
                result = run_child([sys.executable, "-B", "-c", script], input=json.dumps(payload),
                                   text=True, capture_output=True, timeout=20, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertLess(time.monotonic() - started, 10)
                answer = json.loads(result.stdout)
                self.assertIn("no answer within 0.3 s", json.dumps(answer[field]))
                if "stop_hook_active" in payload:
                    self.assertIs(answer["continue"], False)
                elif field == "reason":
                    self.assertEqual(answer["decision"], "block")

    def test_missing_execution_marker_and_invalid_input_rejected(self):
        """Missing execution markers and malformed input payloads are rejected."""
        with (
            mock.patch.object(ADAPTER, "run_bounded", return_value=b"skipped job exited zero\n"),
            self.assertRaisesRegex(ValueError, "execution result"),
        ):
            ADAPTER.checkpoint("stop")
        for payload in ([], {}, {"hook_event_name": "Stop", "stop_hook_active": "yes"}):
            with self.assertRaises(TypeError if isinstance(payload, list) else ValueError):
                ADAPTER.respond(payload)

    def test_process_output_and_time_limits_are_enforced_while_running(self):
        import sys
        with self.assertRaisesRegex(ADAPTER.HookError, "byte limit"):
            ADAPTER.run_bounded([sys.executable, "-c", "import os,time; os.write(1,b'x'*4096); time.sleep(10)"],
                                timeout=2, max_output=1024)
        with self.assertRaisesRegex(ADAPTER.HookError, "timed out"):
            ADAPTER.run_bounded([sys.executable, "-c", "import time; time.sleep(10)"],
                                timeout=0.05)
        output = ADAPTER.run_bounded([sys.executable, "-c", "import os; os.write(1,b'pass'); os.write(2,b'note')"],
                                     timeout=2, max_output=8)
        self.assertEqual(output, b"pass")


class StateResult(unittest.TestCase):
    def test_state_requires_one_positive_execution_result(self):
        """State verification demands exactly one positive verified execution result."""
        marker = ADAPTER.STATE_MARKER
        valid = marker + '{"schema_version":1,"verified":true}\n'
        with mock.patch.object(ADAPTER, "run_bounded", return_value=valid.encode()) as run:
            self.assertIsNone(ADAPTER.verify_state())
        self.assertEqual(run.call_args.kwargs["timeout"], 20)
        for raw in (b"skipped job exited zero\n", (valid * 2).encode(),
                    (marker + "null\n").encode(), (marker + "{\n").encode(),
                    (marker + '{"schema_version":true,"verified":true}').encode(),
                    (marker + '{"schema_version":1,"verified":false}').encode(),
                    (marker + '{"schema_version":1,"verified":1}').encode()):
            with (
                mock.patch.object(ADAPTER, "run_bounded", return_value=raw),
                self.assertRaises(ValueError),
            ):
                ADAPTER.verify_state()


class NativeLefthook(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="praetor-state-hook-cli-")
        cls.addClassCleanup(cls.build.cleanup)
        cls.binary = Path(cls.build.name) / Path(PRAETORCTL).name
        run_child(["go", "build", "-o", str(cls.binary), "./cmd/standardsctl"],
                  cwd=ROOT, capture_output=True, timeout=180, check=True)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="praetor-checkpoint-hooks-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        SCOPE.ROOT = self.root
        self.config_temp = tempfile.TemporaryDirectory(prefix="praetor-checkpoint-config-")
        self.addCleanup(self.config_temp.cleanup)
        self.config_home = Path(self.config_temp.name)
        env_patcher = mock.patch.dict(os.environ, self.subprocess_env())
        env_patcher.start()
        self.addCleanup(env_patcher.stop)
        self.git("init", "-q", "-b", "checkpoint/fixture")
        self.git("config", "user.name", "Checkpoint Fixture")
        self.git("config", "user.email", "fixture@example.test")
        for path in (".config/lefthook", ".config/agent/hooks"):
            shutil.copytree(ROOT / path, self.root / path)
        shutil.copy(ROOT / "lefthook.yml", self.root / "lefthook.yml")
        # The engine's stop row skips a workspace without the standards manifest (Governed).
        shutil.copy(ROOT / ".standards.yaml", self.root / ".standards.yaml")
        policy = json.loads((ROOT / ".config/agent/checkpoint.json").read_text())
        policy["publish"] = False
        policy["require_checks"] = False
        policy["required_checks"] = []
        policy["commit_after_files"] = 1
        policy["enforce_batch_scope"] = True
        (self.root / ".config/agent/checkpoint.json").write_text(json.dumps(policy))
        (self.root / ".gitignore").write_text("/.workingdir/\n/bin/\n/.claude/worktrees/\n/.standards/worktrees/\n")
        (self.root / "Makefile").write_text(f".PHONY: hook-cli\nhook-cli:\n\ttest -x {PRAETORCTL}\n")
        (self.root / "bin").mkdir()
        os.link(self.binary, self.root / PRAETORCTL)
        (self.root / "README.md").write_text("fixture\n")
        self.git("add", ".")
        self.git("commit", "-q", "-s", "-m", "chore: initialize fixture")
        self.state("init")
        self.state("sync")

    def subprocess_env(self, overrides=None):
        """Isolate user configuration so outer host settings and manifests never leak in."""
        env = dict(os.environ)
        config_path = str(self.config_home)
        env["XDG_CONFIG_HOME"] = config_path
        env["HOME"] = config_path
        env["AppData"] = config_path
        env["APPDATA"] = config_path
        env["USERPROFILE"] = config_path
        for key in ("PRAETOR_FLEET_CONFIG", "PRAETOR_WORKSTATION_CONFIG"):
            env.pop(key, None)
        for key in ("GOPATH", "GOMODCACHE", "GOCACHE"):
            if key in os.environ:
                env[key] = os.environ[key]
        if overrides:
            env.update(overrides)
        return env

    def state(self, action, root=None):
        root = self.root if root is None else root
        result = run_child([str(root / PRAETORCTL), "state", action, "."],
                           cwd=root, env=self.subprocess_env(), text=True,
                           capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def linked_worktree(self, location, branch=None):
        """A linked worktree of the fixture with the CLI and the ledger a new worktree needs."""
        branch_name = branch if branch is not None else ("checkpoint/" + location.parent.name)
        self.git("worktree", "add", "-q", "-b", branch_name, str(location))
        (location / "bin").mkdir()
        os.link(self.binary, location / PRAETORCTL)
        self.state("init", location)
        self.state("sync", location)
        return location

    def git(self, *args):
        env = self.subprocess_env()
        for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
            env.pop(name, None)
        result = run_child(["git", *args], cwd=self.root, env=env,
                           capture_output=True, timeout=20, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout

    def invoke(self, payload):
        result = run_child([sys.executable, "-B", str(self.root / SCRIPT)], cwd=self.root,
                           input=json.dumps(payload), text=True, capture_output=True,
                           env=self.subprocess_env(),
                           timeout=60, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def registered_process(self, settings, action, cwd, project=None):
        """The argv, cwd and environment the client owning `settings` runs `action` with."""
        root = str(self.root if project is None else project)
        if settings == ".claude/settings.json" and "args" not in action:
            # A launcher registration is one shell command line; Claude Code expands
            # ${CLAUDE_PROJECT_DIR} in it, and so does the shell here.
            if os.name == "nt":
                self.skipTest(CLAUDE_WINDOWS_GAP)
            return ["/bin/sh", "-c", action["command"]], cwd, {"CLAUDE_PROJECT_DIR": root}
        if settings == ".claude/settings.json":
            program = shutil.which(action["command"])
            self.assertIsNotNone(program, f"{action['command']} is not on PATH")
            return ([program, *(arg.replace(CLAUDE_PROJECT_DIR, root) for arg in action["args"])],
                    cwd, {"CLAUDE_PROJECT_DIR": root})
        if settings == ".gemini/settings.json":
            return gemini_argv(action["command"]), self.root, {"GEMINI_PROJECT_DIR": root}
        return codex_command(action), cwd, {}

    def run_registered(self, settings, key, payload, entry=0, cwd=None, project=None, env=None):
        spec = json.loads((ROOT / settings).read_text())
        action = spec["hooks"][key][entry]["hooks"][0]
        if cwd is None:
            cwd = self.root / "nested path with spaces"
            cwd.mkdir(exist_ok=True)
        argv, directory, extra = self.registered_process(settings, action, cwd, project)
        return run_child(argv, cwd=directory, env=self.subprocess_env({**extra, **(env or {})}),
                         input=json.dumps(payload), text=True,
                         capture_output=True, timeout=60, check=False)

    def foreign_repository(self):
        """A second Git repository whose own .config/agent/hooks must never be the one run."""
        foreign = Path(tempfile.mkdtemp(prefix="praetor-foreign-repo-"))
        self.addCleanup(shutil.rmtree, foreign, True)
        run_child(["git", "init", "-q", str(foreign)], env=self.subprocess_env(),
                  capture_output=True, timeout=20, check=True)
        return foreign

    def test_native_settings_units_and_registered_commands(self):
        claude = json.loads((ROOT / ".claude/settings.json").read_text())["hooks"]
        gemini = json.loads((ROOT / ".gemini/settings.json").read_text())["hooks"]
        self.assertEqual(claude["PreToolUse"][0]["hooks"][0]["timeout"], 15)
        self.assertEqual(claude["PostToolUse"][0]["hooks"][0]["timeout"], 60)
        self.assertEqual(claude["Stop"][0]["hooks"][0]["timeout"], 90)
        self.assertEqual(gemini["BeforeTool"][0]["hooks"][0]["timeout"], 15000)
        self.assertEqual(gemini["AfterTool"][0]["hooks"][0]["timeout"], 60000)
        self.assertEqual(gemini["AfterAgent"][0]["hooks"][0]["timeout"], 90000)
        codex = json.loads((ROOT / ".codex/hooks.json").read_text())["hooks"]
        self.assertEqual(codex["PreToolUse"][0]["hooks"][0]["timeout"], 15)
        self.assertIn("codex_pre_tool.py", codex["PreToolUse"][0]["hooks"][0]["command"])
        # Stop reaches the engine (prose-question check, ledger, checkpoint) through the launcher.
        self.assertEqual(codex["Stop"][0]["hooks"][0]["timeout"], 90)
        for hook, pair in ((claude["Stop"][0]["hooks"][0], "claude stop"),
                           (gemini["AfterAgent"][0]["hooks"][0], "gemini stop"),
                           (codex["Stop"][0]["hooks"][0], "codex stop")):
            self.assertIn("praetor_hook.py", hook["command"])
            self.assertTrue(hook["command"].endswith(" " + pair), hook["command"])
            self.assertNotIn("checkpoint.py", hook["command"])

    def test_every_adapter_answers_before_its_client_gives_up(self):
        """A client lets a call through once its hook outlives the registered timeout.

        Each adapter's budget plus the stop of the step that overran fits under its backstop,
        and the backstop under every registration's timeout with room to start the interpreter.
        The session checkout lookup stops within its own short grace, inside either stop.
        """
        self.assertLessEqual(2 * GUARD.SESSION_GIT_GRACE, min(GUARD.GUARD_STOP, ADAPTER.HOOK_STOP))
        checked = set()
        for settings, unit in TIMEOUT_UNITS.items():
            hooks = json.loads((ROOT / settings).read_text())["hooks"]
            for action in adapter_actions(hooks):
                script = re.search(r"([a-z_]+\.py)", " ".join([action["command"], *action.get("args", [])]))[1]
                budget, stop, limit = BUDGETS[script]
                with self.subTest(settings=settings, script=script):
                    self.assertLessEqual(budget + stop, limit)
                    self.assertLessEqual(limit + STARTUP_MARGIN, action["timeout"] / unit)
                checked.add(script)
        self.assertEqual(checked, set(BUDGETS))

    def test_every_registered_script_refuses_a_broken_installation(self):
        """A script a client registers calls helper_guard in its entry block, or is the launcher
        that refuses in the form of its event; `test_missing_launch_refuses_guard` in
        .config/lefthook/scripts/test_checkpoint.py then runs each of them without a helper."""
        registered = set()
        for settings in TIMEOUT_UNITS:
            hooks = json.loads((ROOT / settings).read_text())["hooks"]
            for groups in hooks.values():
                for group in groups:
                    for action in group["hooks"]:
                        line = " ".join([action["command"], *action.get("args", [])])
                        registered.update(re.findall(r"\.config/agent/hooks/([a-z_]+\.py)", line))
        self.assertLessEqual({"checkpoint_scope.py", "codex_pre_tool.py", "command_guard.py",
                              "praetor_hook.py"}, registered)
        for name in sorted(registered):
            source = (ROOT / ".config/agent/hooks" / name).read_text(encoding="utf-8")
            with self.subTest(script=name):
                if name == "praetor_hook.py":
                    self.assertIn("refuse_missing_launch", source)
                else:
                    self.assertIn('if __name__ == "__main__":', source)
                    # The guard of the script's own folder, run from its file path and never found by
                    # a search of sys.path (another checkout's helper_guard.py could answer), under a
                    # catch-all for Exception and SystemExit (a guard that exits 0 must not pass the
                    # call) that refuses with exit 2, then the exit. helper_guard.py itself puts
                    # the folders first on sys.path (PYTHONSAFEPATH, -P and -I leave them off).
                    self.assertRegex(source, r"\nif __name__ == \"__main__\":[^\n]*\n"
                                     r"    try:\n        import runpy\n\n"
                                     r"(        #[^\n]*\n)*"
                                     r'        helper_guard = runpy\.run_path\(str\(Path\(__file__\)\.resolve\(\)\.with_name\("helper_guard\.py"\)\)\)\n'
                                     r'        code = helper_guard\["refusal"\]\("' + re.escape(name) + r'"[^)]*\)\n'
                                     r"    except \(Exception, SystemExit\) as error:[^\n]*\n"
                                     # The error of a guard that cannot load is named on one bounded
                                     # line (detail, or the adapter's one_line), never as it is, and
                                     # the fixed words of the line (head, tail) are reserved before
                                     # the error is cut: the whole line is bounded.
                                     r"(        #[^\n]*\n)*"
                                     r"(        (head|tail|room|shown|detail) = [^\n]*\n)*"
                                     # The line is written by the script's own try (a stderr that
                                     # cannot take it takes none and is dropped, so that its flush at
                                     # exit cannot end the call with 120, and exit 2 stays), or, in
                                     # the adapter, by its say, which does the same.
                                     r"(        try:\n            sys\.stderr\.write\(head \+ detail \+ tail \+ "
                                     r'"\\n"\)\n'
                                     r"            sys\.stderr\.flush\(\)\n"
                                     r"        except \(OSError, ValueError, AttributeError\):[^\n]*\n"
                                     r"            sys\.stderr = None[^\n]*\n"
                                     r'|        say\("Praetor: helper_guard\.py missing or unusable \(", error,\n'
                                     r'            "\); call refused\. Rerun praetorctl adopt\."\)\n)'
                                     r"(        mark_without_guard\(\)\n)?"
                                     r"        code = 2\n    if code is not None:\n        sys\.exit\(code\)\n")
                    if name == "checkpoint.py":  # the one script that records a tool event's worktree
                        self.assertIn("        mark_without_guard()\n        code = 2\n", source)
                    else:
                        self.assertNotIn("mark_without_guard", source)
                    self.assertNotIn("BaseException", source)
                    self.assertNotRegex(source, r"(?m)^\s*(import helper_guard|from helper_guard import)")

    def test_claude_and_gemini_registrations_need_no_shell_substitution(self):
        claude = json.loads((ROOT / ".claude/settings.json").read_text())["hooks"]
        gemini = json.loads((ROOT / ".gemini/settings.json").read_text())["hooks"]
        claude_actions = adapter_actions(claude)
        gemini_actions = adapter_actions(gemini)
        # Stop is an engine row now (praetor_hook.py ... stop), no longer a Python adapter. Claude alone also
        # registers the cloud session bootstrap at SessionStart.
        self.assertEqual(len(claude_actions), 4)
        self.assertEqual(len(gemini_actions), 3)
        for action in claude_actions:
            self.assertEqual(action["command"], "python3")
            self.assertEqual(action["args"][0], "-B")
            self.assertTrue(action["args"][1].startswith(CLAUDE_PROJECT_DIR + "/.config/agent/hooks/"))
        for action in gemini_actions:
            self.assertNotIn("args", action)
            self.assertRegex(action["command"], r"^python3 -B \.config/agent/hooks/[a-z_]+\.py$")
        engine_rows = [action for groups in gemini.values() for group in groups for action in group["hooks"]
                       if engine_row(action)]
        self.assertTrue(engine_rows)
        for action in engine_rows:
            self.assertRegex(action["command"], r"^python3 -B \.config/agent/hooks/praetor_hook\.py [a-z]+ [a-z-]+$")
        self.assertFalse((ROOT / ".claude/mcp.json").exists())
        self.assertFalse((ROOT / ".gemini/mcp_config.json").exists())
        server = json.loads((ROOT / ".gemini/settings.json").read_text())["mcpServers"]["praetor-dev"]
        self.assertEqual([server["command"], *server["args"]], ["python3", "scripts/dev_mcp.py", "serve"])

    def test_claude_registrations_run_from_any_session_cwd(self):
        outside = Path(tempfile.mkdtemp(prefix="praetor-outside-repo-"))
        self.addCleanup(shutil.rmtree, outside, True)
        allowed = {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                   "tool_input": {"command": "git status"}}
        denied = {**allowed, "tool_input": {"command": "git commit --no-verify"}}
        for cwd in (outside, self.foreign_repository()):
            with self.subTest(cwd=cwd.name):
                result = self.run_registered(".claude/settings.json", "PreToolUse", allowed, cwd=cwd)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                result = self.run_registered(".claude/settings.json", "PreToolUse", denied, cwd=cwd)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("shared hook policy rejected", result.stderr)
                stop = self.run_registered(".claude/settings.json", "Stop", {"hook_event_name": "Stop"}, cwd=cwd)
                self.assertEqual(stop.returncode, 0, stop.stderr)
                self.assertEqual(stop.stdout, "")

    def test_registered_guards_and_checkpoint_lifecycle(self):
        for settings, key, tool in ((".claude/settings.json", "PreToolUse", "Bash"),
                                    (".gemini/settings.json", "BeforeTool", "run_shell_command"),
                                    (".codex/hooks.json", "PreToolUse", "Bash")):
            allowed = {"hook_event_name": key, "tool_name": tool,
                       "tool_input": {"command": "git status"}}
            denied = {**allowed, "tool_input": {"command": "git commit --no-verify"}}
            with self.subTest(settings=settings):
                self.assertEqual(self.run_registered(settings, key, allowed).returncode, 0)
                self.assertEqual(self.run_registered(settings, key, denied).returncode, 2)

        (self.root / "README.md").write_text("dirty\n")
        self.state("sync")
        for settings, key, event in ((".claude/settings.json", "PostToolUse", "PostToolUse"),
                                     (".gemini/settings.json", "AfterTool", "AfterTool"),
                                     (".codex/hooks.json", "PostToolUse", "PostToolUse")):
            with self.subTest(settings=settings, key=key):
                result = self.run_registered(settings, key, {"hook_event_name": event})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("additionalContext", json.loads(result.stdout)["hookSpecificOutput"])
        for settings, key in ((".claude/settings.json", "Stop"),
                              (".gemini/settings.json", "AfterAgent"),
                              (".codex/hooks.json", "Stop")):
            with self.subTest(settings=settings, key=key):
                stop = self.run_registered(settings, key, {"hook_event_name": key})
                self.assertEqual(stop.returncode, 2, stop.stderr)
                self.assertIn("Praetor checkpoint due:", stop.stderr)
        (self.root / "README.md").write_text("fixture\n")
        (self.root / ".workingdir").mkdir(exist_ok=True)
        (self.root / ".workingdir/private.txt").write_text("private\n")
        self.state("sync")
        for settings, key, event in ((".claude/settings.json", "Stop", "Stop"),
                                     (".gemini/settings.json", "AfterAgent", "AfterAgent"),
                                     (".codex/hooks.json", "Stop", "Stop")):
            with self.subTest(settings=settings, key=key):
                result = self.run_registered(settings, key, {"hook_event_name": event})
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, "")

    def test_registered_stop_commands_deny_a_closing_question_end_to_end(self):
        """The registered command line with a closing-question payload."""
        (self.root / ".workingdir").mkdir(exist_ok=True)
        self.state("sync")
        rows = ((".claude/settings.json", "Stop", "last_assistant_message"),
                (".gemini/settings.json", "AfterAgent", "prompt_response"),
                (".codex/hooks.json", "Stop", "last_assistant_message"))
        for settings, key, field in rows:
            with self.subTest(settings=settings, state="clean"):
                payload = {"hook_event_name": key, field: "Fixed it.\n\nShould I push?"}
                asked = self.run_registered(settings, key, payload)
                self.assertEqual(asked.returncode, 2, asked.stdout + asked.stderr)
                self.assertIn("asks the operator in prose", asked.stderr)
                self.assertNotIn("Also failing", asked.stderr)
                statement = self.run_registered(settings, key, {**payload, field: "Fixed it. Tests pass."})
                self.assertEqual((statement.returncode, statement.stdout), (0, ""), statement.stderr)
        (self.root / "README.md").write_text("dirty\n")
        self.state("sync")
        for settings, key, field in rows:
            with self.subTest(settings=settings, state="due"):
                payload = {"hook_event_name": key, field: "Fixed it.\n\nShould I push?"}
                both = self.run_registered(settings, key, payload)
                self.assertEqual(both.returncode, 2, both.stdout + both.stderr)
                self.assertIn("asks the operator in prose", both.stderr)
                self.assertIn("Praetor checkpoint due:", both.stderr)

    def test_native_adapter_rejects_malformed_event_names_without_typeerror(self):
        for payload in ({"hook_event_name": None}, {"hook_event_name": 7},
                        {"hook_event_name": []}, {"hook_event_name": {}},
                        {"hook_event_name": "Unknown"}, {"hook_event_name": "Stop",
                         "stop_hook_active": "yes"}):
            with self.assertRaises(ValueError):
                ADAPTER.respond(payload)

    def test_actual_job_and_adapter_observe_dirty_work_without_staging(self):
        (self.root / "README.md").write_text("changed\n")
        (self.root / ".workingdir").mkdir(exist_ok=True)
        (self.root / ".workingdir/secret.txt").write_text("PRIVATE_SENTINEL\n")
        self.state("sync")
        head = self.git("rev-parse", "HEAD")
        index = self.git("ls-files", "--stage")
        result = self.invoke({"hook_event_name": "Stop"})
        self.assertEqual(result["decision"], "block")
        self.assertIn("Praetor checkpoint due:", result["reason"])
        self.assertNotIn("could not be verified", result["reason"])
        self.assertNotIn("PRIVATE_SENTINEL", json.dumps(result))
        self.assertEqual(index, self.git("ls-files", "--stage"))
        self.assertEqual(head, self.git("rev-parse", "HEAD"))
        self.assertEqual((self.root / "README.md").read_text(), "changed\n")

    def test_private_only_and_unrelated_receipt_do_not_require_commit(self):
        (self.root / ".workingdir").mkdir(exist_ok=True)
        (self.root / ".workingdir/state.txt").write_text("local\n")
        (self.root / ".standards-receipt.json").write_text("unrelated\n")
        self.state("sync")
        self.assertEqual(self.invoke({"hook_event_name": "Stop"}), {})

    def test_stop_rejects_stale_missing_and_malformed_state_before_cadence(self):
        state_path = self.root / ".workingdir/STATE.md"
        before = state_path.read_bytes()
        (self.root / "README.md").write_text("unrecorded change\n")
        result = self.invoke({"hook_event_name": "Stop"})
        self.assertEqual(result["decision"], "block")
        self.assertIn("Praetor state could not be verified", result["reason"])
        self.assertEqual(state_path.read_bytes(), before)
        self.state("sync")
        self.assertIn("Praetor checkpoint due", self.invoke({"hook_event_name": "Stop"})["reason"])
        (self.root / ".workingdir/OPEN.md").unlink()
        missing = self.invoke({"hook_event_name": "AfterAgent"})
        self.assertIn("Praetor state could not be verified", missing["reason"])
        self.assertFalse((self.root / ".workingdir/OPEN.md").exists())
        self.state("init")
        (self.root / ".workingdir/BUGS.md").write_text("malformed ledger\n")
        malformed = self.invoke({"hook_event_name": "AfterAgent", "stop_hook_active": True})
        self.assertIs(malformed["continue"], False)
        self.assertIn("Praetor state could not be verified", malformed["stopReason"])

    def test_native_batch_scope_allows_existing_and_private_but_blocks_new(self):
        (self.root / "README.md").write_text("dirty\n")
        existing = {"hook_event_name": "PreToolUse", "tool_name": "Edit",
                    "tool_input": {"file_path": str(self.root / "README.md")}, "cwd": str(self.root)}
        self.assertEqual(SCOPE.check(existing), 0)
        new = {**existing, "tool_input": {"file_path": str(self.root / "new.go")}}
        self.assertEqual(SCOPE.check(new), 2)
        private = {**existing, "tool_input": {"file_path": str(self.root / ".workingdir/state")}}
        self.assertEqual(SCOPE.check(private), 0)

    def test_native_batch_scope_handles_deleted_and_ambiguous_paths(self):
        (self.root / "README.md").unlink()
        deleted = {"hook_event_name": "BeforeTool", "tool_name": "replace",
                   "tool_input": {"file_path": str(self.root / "README.md")}, "cwd": str(self.root)}
        self.assertEqual(SCOPE.check(deleted), 0)
        malformed = {**deleted, "tool_input": {"file_path": ["README.md", "other"]}}
        with self.assertRaises(ValueError):
            SCOPE.check(malformed)
        oversized = json.dumps(deleted) + " " * (1 << 20)
        result = run_child([sys.executable, "-B", str(self.root / ".config/agent/hooks/checkpoint_scope.py")],
                           cwd=self.root, env=self.subprocess_env(), input=oversized, text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 2)

    def test_native_batch_scope_binds_repository_and_rejects_traversal(self):
        (self.root / "README.md").write_text("dirty\n")
        nested = self.root / "nested"
        nested.mkdir()
        relative_existing = {"hook_event_name": "PreToolUse", "tool_name": "Write",
                             "tool_input": {"file_path": str(self.root / "README.md")},
                             "cwd": str(nested)}
        self.assertEqual(SCOPE.check(relative_existing), 0)
        with self.assertRaises(ValueError):
            SCOPE.check({**relative_existing, "tool_input": {"file_path": "../README.md"}})
        outside = Path(self.temp.name).parent
        with self.assertRaises(ValueError):
            SCOPE.check({**relative_existing, "cwd": str(outside)})
        link = nested / "link"
        link.symlink_to(self.root)
        with self.assertRaises(ValueError):
            SCOPE.check({**relative_existing, "tool_input": {"file_path": "link/README.md"}})

    def test_native_batch_scope_accepts_a_repository_root_reached_through_a_symlinked_ancestor(self):
        """A ROOT reached through a symlinked ancestor must still match its own cwd.

        macOS presents /var (any temp root, including this fixture's, sits under it) as a
        symlink to /private/var, so a payload's `cwd` resolves one hop further than a
        caller-supplied ROOT that kept the original spelling -- exactly what this fixture's own
        `self.root = Path(self.temp.name)` plus `SCOPE.ROOT = self.root` in setUp reproduced on
        a macOS runner (#135 second pass, mirrors #282's Go-side ResolveExistingPath collapse).
        The alias sits one level above the fixture root, not on the root itself, so this only
        exercises the ancestor-symlink class and leaves the root's own-symlink checks in
        checkpoint.py's _policy_bytes walk (a deliberate, unrelated confinement control) alone.
        """
        aliased_root = self.aliased_root()
        SCOPE.ROOT = aliased_root
        (self.root / "README.md").write_text("dirty\n")
        payload = {"hook_event_name": "PreToolUse", "tool_name": "Edit",
                  "tool_input": {"file_path": str(aliased_root / "README.md")},
                  "cwd": str(aliased_root)}
        self.assertEqual(SCOPE.check(payload), 0)

    def aliased_root(self):
        """The fixture root spelled through a symlink to its parent, as macOS and Windows do.

        macOS reaches every temp root through /var -> /private/var and Windows through an 8.3
        short name, so the spelling a client hands over and the resolved one differ above the
        checkout; this alias reproduces that split on any host.
        """
        alias = Path(tempfile.mkdtemp(prefix="praetor-ancestor-alias-"))
        # Symlinking the shared temp root itself (self.root.parent) needs privileges this
        # sandbox does not have; replacing a directory this call just created and owns with a
        # symlink to the same target does not.
        alias.rmdir()
        alias.symlink_to(self.root.parent)
        self.addCleanup(alias.unlink)
        return alias / self.root.name

    def test_registered_file_guard_matches_the_checkout_by_identity_not_spelling(self):
        """An absolute client path spelled through a symlinked ancestor still names this checkout.

        The guard's ROOT comes from Path(__file__).resolve() while the client sends the path as
        the session spells it, so on macOS and Windows every absolute path in a due checkout
        was refused as outside the repository. A symlink below the root must still be refused.
        """
        aliased = self.aliased_root()
        (self.root / "README.md").write_text("dirty\n")
        (self.root / "nested").mkdir()
        (self.root / "nested/link").symlink_to(self.root)
        for relative, code, message in (("README.md", 0, ""),
                                        ("new.go", 2, "rejects new public file path"),
                                        ("nested/link/README.md", 2, "must not traverse a symlink")):
            with self.subTest(path=relative):
                payload = self.scope_payload(str(aliased / relative), tool_name="Edit",
                                             cwd=str(aliased))
                result = self.run_registered(".claude/settings.json", "PreToolUse", payload,
                                             entry=1, cwd=aliased)
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertIn(message, result.stderr)

    def scope_payload(self, path="new.go", **changes):
        return {"hook_event_name": "PreToolUse", "tool_name": "Write",
                "tool_input": {"file_path": path}, "cwd": str(self.root), **changes}

    def scope_bridge(self, raw):
        return run_child([sys.executable, "-B", str(self.root / ".config/agent/hooks/checkpoint_scope.py")],
                         cwd=self.root, env=self.subprocess_env(), input=raw, capture_output=True, timeout=20)

    def test_registered_file_guards_block_new_paths_before_write(self):
        (self.root / "README.md").write_text("dirty\n")
        before = self.git("rev-parse", "HEAD")
        for settings, event, tools in ((".claude/settings.json", "PreToolUse", ("Edit", "Write")),
                                       (".gemini/settings.json", "BeforeTool", ("replace", "write_file"))):
            for tool in tools:
                payload = self.scope_payload(tool_name=tool, hook_event_name=event)
                denied = self.run_registered(settings, event, payload, entry=1)
                self.assertEqual(denied.returncode, 2, denied.stdout + denied.stderr)
                self.assertFalse((self.root / "new.go").exists())
                for allowed in ("README.md", ".workingdir/evidence.json"):
                    payload["tool_input"]["file_path"] = allowed
                    result = self.run_registered(settings, event, payload, entry=1)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(before, self.git("rev-parse", "HEAD"))

    def test_scope_passes_out_of_repository_paths_and_cwds_until_a_checkpoint_is_due(self):
        """Scope permits external repository paths and working dirs until checkpoint is due."""
        outside = Path(tempfile.mkdtemp(prefix="praetor-scope-outside-"))
        self.addCleanup(shutil.rmtree, outside, True)
        memory = str(outside / "memory" / "notes.md")
        not_due = (self.scope_payload(memory), self.scope_payload(memory, cwd=str(outside)),
                   self.scope_payload("notes.md", cwd=str(outside)),
                   self.scope_payload("notes.md", cwd=str(self.foreign_repository())))
        for payload in not_due:
            with self.subTest(path=payload["tool_input"]["file_path"], cwd=payload["cwd"]):
                self.assertEqual(SCOPE.check(payload), 0)
        (self.root / "README.md").write_text("dirty\n")
        for payload in not_due:
            with (
                self.subTest(due=True, path=payload["tool_input"]["file_path"], cwd=payload["cwd"]),
                self.assertRaises(ValueError),
            ):
                SCOPE.check(payload)
        (self.root / "README.md").write_text("fixture\n")
        for change in ({"tool_input": {"file_path": ""}}, {"tool_input": {"file_path": "a\x00b"}},
                       {"cwd": "relative"}):
            with self.subTest(shape=change), self.assertRaises(ValueError):
                SCOPE.check(self.scope_payload(**change))

    def test_registered_file_guard_fails_closed_per_call_for_a_foreign_repository_cwd(self):
        (self.root / "README.md").write_text("dirty\n")
        foreign = self.foreign_repository()
        payload = self.scope_payload(str(self.root / "README.md"), tool_name="Edit", cwd=str(foreign))
        denied = self.run_registered(".claude/settings.json", "PreToolUse", payload, entry=1, cwd=foreign)
        self.assertEqual(denied.returncode, 2, denied.stdout + denied.stderr)
        self.assertIn("outside the configured repository", denied.stderr)
        payload["cwd"] = str(self.root)
        allowed = self.run_registered(".claude/settings.json", "PreToolUse", payload, entry=1, cwd=foreign)
        self.assertEqual(allowed.returncode, 0, allowed.stdout + allowed.stderr)

    def claude_worktree_calls(self, worktree, cwd, project=None):
        """Run the Claude Edit guard (new and dirty path) and Stop hook for a session in `cwd`."""
        edit = self.scope_payload(str(worktree / "new.go"), tool_name="Edit", cwd=str(cwd))
        new = self.run_registered(".claude/settings.json", "PreToolUse", edit, entry=1,
                                  cwd=cwd, project=project)
        edit["tool_input"]["file_path"] = str(worktree / "README.md")
        dirty = self.run_registered(".claude/settings.json", "PreToolUse", edit, entry=1,
                                    cwd=cwd, project=project)
        self.assertEqual(dirty.returncode, 0, dirty.stdout + dirty.stderr)
        if os.name == "nt":
            # The pre-edit rows above ran; only the shell-line Stop launcher cannot start here.
            return new, None
        stop = self.run_registered(".claude/settings.json", "Stop",
                                   {"hook_event_name": "Stop", "cwd": str(cwd)},
                                   cwd=cwd, project=project)
        return new, stop

    def test_claude_hooks_judge_a_linked_worktree_session_by_that_worktree(self):
        """Claude keeps ${CLAUDE_PROJECT_DIR} on the start checkout after entering a worktree.

        The payload cwd follows the session into the worktree (hooks reference, "Worktrees are
        different"), so the guard must judge that worktree's own batch and ledger, never the
        start checkout's, whether the worktree sits under .claude/worktrees or elsewhere.
        """
        external = Path(tempfile.mkdtemp(prefix="praetor-linked-worktree-"))
        self.addCleanup(shutil.rmtree, external, True)
        worktrees = (self.linked_worktree(self.root / ".claude/worktrees/agent/tree"),
                     self.linked_worktree(external / "tree"))
        (self.root / "README.md").write_text("main checkout is due\n")
        self.state("sync")
        for worktree in worktrees:
            with self.subTest(worktree=str(worktree)):
                open_items = worktree / ".workingdir" / "OPEN.md"
                names = [self.root, *(other for other in worktrees if other != worktree)]
                for index, other in enumerate(names):
                    branch = run_child(["git", "branch", "--show-current"], cwd=other,
                                       env=self.subprocess_env(),
                                       capture_output=True, timeout=20, check=True).stdout.decode().strip()
                    with open_items.open("a", encoding="utf-8") as stream:
                        stream.write(
                            f"\n- [ ] TEST-ORPHAN-{index} {branch} {other} "
                            "last step fixture setup next step verify hook isolation\n"
                        )
                self.state("sync", worktree)
                nested = worktree / "nested"
                nested.mkdir()
                new, stop = self.claude_worktree_calls(worktree, nested)
                self.assertEqual(new.returncode, 0, new.stdout + new.stderr)
                if stop is not None:
                    self.assertEqual((stop.returncode, stop.stdout), (0, ""), stop.stderr)
                (worktree / "README.md").write_text("worktree is due\n")
                self.state("sync", worktree)
                new, stop = self.claude_worktree_calls(worktree, nested)
                self.assertEqual(new.returncode, 2, new.stdout + new.stderr)
                self.assertIn("rejects new public file path", new.stderr)
                if stop is not None:
                    self.assertEqual(stop.returncode, 2, stop.stdout + stop.stderr)
                    self.assertIn("Praetor checkpoint due:", stop.stderr)

    def test_claude_hooks_started_in_a_worktree_judge_the_checkout_the_session_moved_to(self):
        worktree = self.linked_worktree(self.root / ".claude/worktrees/agent/tree")
        (self.root / "README.md").write_text("main checkout is due\n")
        self.state("sync")
        new, stop = self.claude_worktree_calls(self.root, self.root, project=worktree)
        self.assertEqual(new.returncode, 2, new.stdout + new.stderr)
        if stop is not None:
            self.assertEqual(stop.returncode, 2, stop.stdout + stop.stderr)
            self.assertIn("Praetor checkpoint due:", stop.stderr)

    def submodule(self, name):
        """A registered submodule: a .git file pointing into the fixture's .git/modules."""
        source = self.foreign_repository()
        run_child(["git", "-C", str(source), "-c", "user.name=Fixture",
                   "-c", "user.email=fixture@example.test", "commit", "-q", "--allow-empty",
                   "-m", "chore: seed submodule"], env=self.subprocess_env(), capture_output=True, timeout=20, check=True)
        self.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(source), name)
        module = self.root / name
        self.assertTrue((module / ".git").is_file(), "submodule has no gitfile")
        return module

    def test_session_root_selects_only_a_linked_worktree_of_the_same_repository(self):
        session_root = ADAPTER.session_root
        budget = ADAPTER.HookBudget(ADAPTER.HOOK_BUDGET)
        worktree = self.linked_worktree(self.root / ".claude/worktrees/agent/tree")
        (worktree / "nested").mkdir()
        outside = Path(tempfile.mkdtemp(prefix="praetor-session-outside-"))
        self.addCleanup(shutil.rmtree, outside, True)
        foreign = self.foreign_repository()
        nested_git = self.root / "vendored"
        run_child(["git", "init", "-q", str(nested_git)], env=self.subprocess_env(), capture_output=True, timeout=20, check=True)
        module = self.submodule("module")
        for cwd in (str(worktree), str(worktree / "nested")):
            with self.subTest(cwd=cwd):
                self.assertEqual(session_root(self.root, cwd, budget), worktree.resolve())
        self.assertEqual(session_root(worktree, str(self.root), budget), self.root.resolve())
        kept = (None, 7, [], "", "relative/dir", "a\x00b", str(self.root / "missing"),
                str(self.root / "README.md"), str(self.root), str(self.root / "bin"),
                str(outside), str(foreign), str(nested_git), str(module))
        for cwd in kept:
            with self.subTest(cwd=cwd):
                self.assertIs(session_root(self.root, cwd, budget), self.root)

    def test_session_root_refuses_to_guess_when_git_cannot_answer_in_time(self):
        worktree = self.linked_worktree(self.root / ".claude/worktrees/agent/tree")
        common = sys.modules[ADAPTER.session_root.__module__]
        with self.assertRaisesRegex(ADAPTER.HookError, "budget spent"):
            ADAPTER.session_root(self.root, str(worktree), ADAPTER.HookBudget(0))
        stalled = mock.patch.object(common, "run_bounded",
                                    side_effect=ADAPTER.HookError("checkpoint command timed out"))
        with stalled, self.assertRaisesRegex(ADAPTER.HookError, "timed out"):
            ADAPTER.session_root(self.root, str(worktree), ADAPTER.HookBudget(10))
        with mock.patch.object(common, "run_bounded", return_value=b"one line\n"), \
                self.assertRaisesRegex(ADAPTER.HookError, "no checkout identity"):
            ADAPTER.session_root(self.root, str(worktree), ADAPTER.HookBudget(10))

    @unittest.skipIf(os.name == "nt", "the stand-in git is a POSIX shell script; Windows resolves "
                     "git only as an executable image, and the budget arithmetic above is "
                     "platform-neutral")
    def test_registered_hooks_fail_closed_before_the_client_timeout_when_git_stalls(self):
        stall = Path(tempfile.mkdtemp(prefix="praetor-stalled-git-"))
        self.addCleanup(shutil.rmtree, stall, True)
        (stall / "git").write_text("#!/bin/sh\nexec sleep 60\n")
        (stall / "git").chmod(0o755)
        nested = self.root / "nested"
        nested.mkdir()
        path = {"PATH": str(stall) + os.pathsep + os.environ["PATH"]}
        bash = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": str(nested),
                "tool_input": {"command": "git status"}}
        edit = self.scope_payload(str(nested / "new.go"), tool_name="Edit", cwd=str(nested))
        stop = {"hook_event_name": "Stop", "cwd": str(nested)}
        for key, entry, payload in (("PreToolUse", 0, bash), ("PreToolUse", 1, edit), ("Stop", 0, stop)):
            with self.subTest(key=key, entry=entry):
                started = time.monotonic()
                result = self.run_registered(".claude/settings.json", key, payload, entry=entry,
                                             cwd=nested, env=path)
                self.assertLess(time.monotonic() - started, 15 - STARTUP_MARGIN)
                if key == "Stop":
                    # The engine fails closed (exit 2, stderr is the block reason) when it
                    # cannot resolve the workspace root.
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn("resolve workspace root", result.stderr)
                else:
                    self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                    self.assertIn("policy unavailable", result.stderr)

    def test_scope_policy_disabled_legacy_missing_and_not_due(self):
        clean = self.scope_bridge(json.dumps(self.scope_payload()).encode())
        self.assertEqual(clean.returncode, 0, clean.stderr)
        path = self.root / ".config/agent/checkpoint.json"
        original = json.loads(path.read_text())
        for field in ("enabled", "enforce_batch_scope", "legacy", "missing"):
            policy = dict(original)
            if field == "legacy":
                policy.pop("enforce_batch_scope")
            elif field == "missing":
                path.unlink()
            else:
                policy[field] = False
            if field != "missing":
                path.write_text(json.dumps(policy))
            result = self.scope_bridge(json.dumps(self.scope_payload()).encode())
            self.assertEqual(result.returncode, 0, (field, result.stderr))
        path.write_text(json.dumps({**original, "enforce_batch_scope": "true"}))
        self.assertEqual(self.scope_bridge(json.dumps(self.scope_payload()).encode()).returncode, 2)

    def test_scope_rejects_ambiguous_inputs_and_missing_job(self):
        valid = json.dumps(self.scope_payload()).encode()
        malformed = [b"", b"null", b"{", b"[" * 2000 + b"]" * 2000,
                     valid[:-1] + b',"tool_name":"Edit"}', b" " * ((1 << 20) + 1)]
        for change in ({"tool_name": []}, {"tool_name": "Bash"}, {"cwd": "."},
                       {"tool_input": {"file_path": ["a", "b"]}}):
            malformed.append(json.dumps(self.scope_payload(**change)).encode())
        for raw in malformed:
            self.assertEqual(self.scope_bridge(raw).returncode, 2)
        config = self.root / ".config/lefthook/praetor.yml"
        config.write_text(config.read_text().replace("agent-checkpoint-pre-edit:", "missing-scope-job:"))
        self.assertEqual(self.scope_bridge(valid).returncode, 2)

    def test_scope_uses_root_relative_names_and_rejects_nested_git(self):
        (self.root / "README.md").write_text("dirty\n")
        nested = self.root / "nested"
        nested.mkdir()
        payload = self.scope_payload("README.md", cwd=str(nested))
        self.assertEqual(self.scope_bridge(json.dumps(payload).encode()).returncode, 2)
        payload["tool_input"]["file_path"] = ".workingdir/state"
        self.assertEqual(self.scope_bridge(json.dumps(payload).encode()).returncode, 2)
        (nested / "owned.go").write_text("dirty\n")
        payload["tool_input"]["file_path"] = "owned.go"
        self.assertEqual(self.scope_bridge(json.dumps(payload).encode()).returncode, 0)
        self.git("init", "-q", str(nested))
        self.assertEqual(self.scope_bridge(json.dumps(payload).encode()).returncode, 2)

    def test_normal_checkpoint_output_omits_path_inventory(self):
        (self.root / "README.md").write_text("dirty\n")
        result = SCOPE.inspect_checkpoint(self.root, "tool")
        self.assertNotIn("public_paths", result)
        scoped = SCOPE.inspect_checkpoint(self.root, "tool", include_paths=True)
        self.assertEqual(scoped["public_paths"], ["README.md"])

    def test_adapter_records_worktree_touched_by_bash_and_edit_not_prefix(self):
        self.assert_adapter_records_worktree_touched_by_bash_and_edit_not_prefix()

    def test_adapter_records_worktree_touched_through_symlink(self):
        with tempfile.TemporaryDirectory(prefix="praetor-checkpoint-alias-") as directory:
            alias = Path(directory) / "alias"
            try:
                os.symlink(self.root, alias, target_is_directory=True)
            except OSError as error:
                self.skipTest(f"directory symlink unavailable: {error}")
            self.root = alias
            self.assert_adapter_records_worktree_touched_by_bash_and_edit_not_prefix()

    def assert_adapter_records_worktree_touched_by_bash_and_edit_not_prefix(self):
        w_a = self.linked_worktree(self.root / ".claude/worktrees/agent-a", branch="checkpoint/agent-a")
        w_ab = self.linked_worktree(self.root / ".claude/worktrees/agent-ab", branch="checkpoint/agent-ab")
        session_id = "test-session-1234"
        session_hash = ADAPTER.session_hash_for(session_id)
        sessions_dir = self.root / ".git" / "praetor-checkpoint" / "sessions"
        record_file = sessions_dir / f"{session_hash}.json"

        # 1. Payload without session id writes no record
        payload_no_session = {
            "hook_event_name": "PostToolUse",
            "cwd": str(self.root),
            "tool_name": "Bash",
            "tool_input": {"command": f"cd {w_a} && ls"},
        }
        self.invoke(payload_no_session)
        self.assertFalse(record_file.exists())

        # 2. Bash command naming w_ab: records w_ab, but NOT w_a (prefix sharing rejected)
        payload_ab = {
            "hook_event_name": "PostToolUse",
            "session_id": session_id,
            "cwd": str(self.root),
            "tool_name": "Bash",
            "tool_input": {"command": f"cd {w_ab} && ls"},
        }
        self.invoke(payload_ab)
        self.assertTrue(record_file.exists())
        data = json.loads(record_file.read_text())
        self.assertIn(str(w_ab.resolve()), data)
        self.assertNotIn(str(w_a.resolve()), data)
        raw_text = record_file.read_text()
        self.assertNotIn(session_id, raw_text)
        self.assertNotIn(session_id, str(record_file))

        # 3. Edit tool with file_path under w_a: records w_a
        payload_a_edit = {
            "hook_event_name": "PostToolUse",
            "session_id": session_id,
            "cwd": str(self.root),
            "tool_name": "Edit",
            "tool_input": {"file_path": str(w_a / "sub" / "file.txt")},
        }
        self.invoke(payload_a_edit)
        data = json.loads(record_file.read_text())
        self.assertIn(str(w_a.resolve()), data)
        self.assertIn(str(w_ab.resolve()), data)

    def engine_checkpoint(self, event, session=None, tool_input=None):
        payload = {"cwd": str(self.root), "tool_name": "Bash"}
        if session is not None:
            payload["session_id"] = session
        if tool_input is not None:
            payload["tool_input"] = tool_input
        self.state("sync")
        return run_child([str(self.binary), "hook", "claude", event],
                         cwd=self.root, env=self.subprocess_env(),
                         input=json.dumps(payload), text=True, capture_output=True,
                         timeout=60, check=False)

    def test_go_stop_session_excludes_other_live_session_worktree(self):
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        own = self.linked_worktree(self.root / ".claude/worktrees/clean", "checkpoint/clean")
        other = self.linked_worktree(self.root / ".claude/worktrees/other", "checkpoint/other")
        (other / "README.md").write_text("other session dirty\n")
        self.invoke({"hook_event_name": "PostToolUse", "session_id": "other-session",
                     "tool_name": "Bash", "tool_input": {"command": str(other)}})
        result = self.engine_checkpoint("post-tool", "own-session", {"command": str(own)})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        result = self.engine_checkpoint("stop", "own-session")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        record = self.root / ".git/praetor-checkpoint/sessions" / (ADAPTER.session_hash_for("own-session") + ".json")
        self.assertEqual(json.loads(record.read_text()), [str(own.resolve())])

    def test_go_tool_records_owned_worktree_and_stop_blocks_it(self):
        own = self.linked_worktree(self.root / ".claude/worktrees/own", "checkpoint/own")
        (own / "README.md").write_text("owned dirty\n")
        result = self.engine_checkpoint("post-tool", "  owned-session\t", {"command": str(own)})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        record = self.root / ".git/praetor-checkpoint/sessions" / (ADAPTER.session_hash_for("owned-session") + ".json")
        self.assertEqual(json.loads(record.read_text()), [str(own.resolve())])
        self.assertNotIn("owned-session", record.read_text())
        result = self.engine_checkpoint("stop", "owned-session")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn(str(own.resolve()), result.stderr)  # resolved: Windows temp paths come back in 8.3 short form
        self.assertNotIn("ownership unknown", result.stderr)

    def test_go_stop_without_session_names_recent_activity_fallback(self):
        other = self.linked_worktree(self.root / ".claude/worktrees/fallback", "checkpoint/fallback")
        (other / "README.md").write_text("dirty\n")
        session_hash = "0123456789abcdef"
        sessions = self.root / ".git/praetor-checkpoint/sessions"
        ADAPTER._write_session_record(sessions, sessions / (session_hash + ".json"), set())
        with mock.patch.dict(os.environ, {"PRAETOR_CHECKPOINT_SESSION": session_hash}):
            result = self.engine_checkpoint("stop")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("worktree ownership unknown: judged by recent activity", result.stderr)

    def test_dead_gate_worktrees_block_here_and_under_other_linked_checkout(self):
        other = self.linked_worktree(self.root / ".claude/worktrees/other", "checkpoint/other")
        for index, parent in enumerate((self.root, other)):
            gate = self.linked_worktree(parent / ".standards/worktrees/gate-2147483647-1", f"checkpoint/dead-{index}")
            (gate / "README.md").write_text("dead gate dirty\n")
        result = self.engine_checkpoint("stop", "empty-session")
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("gate-2147483647-1", result.stderr)
        self.assertIn("gate owner pid 2147483647 is not a live praetorctl gate run", result.stderr)
        self.assertIn(str((other / ".standards/worktrees").resolve()), result.stderr)  # resolved, as above

    @unittest.skipUnless(Path("/proc/self/cmdline").is_file(), "live gate identity requires Linux /proc")
    def test_live_gate_worktrees_skip_here_and_under_other_linked_checkout(self):
        scratch = self.root / ".workingdir/gate-process"
        scratch.mkdir(parents=True)
        executable = scratch / "praetorctl"
        shutil.copy(sys.executable, executable)
        (scratch / "gate").write_text(
            "import os, time\nfrom pathlib import Path\n"
            "Path('pid.tmp').write_text(str(os.getpid()))\n"
            "Path('pid.tmp').replace('pid')\n"
            "for _ in range(1200):\n"
            "    if Path('done').exists(): break\n"
            "    time.sleep(0.05)\n")
        results = []
        runner = threading.Thread(target=lambda: results.append(run_child(
            [str(executable), "gate"], cwd=scratch, timeout=70, check=False)))
        runner.start()
        try:
            for _ in range(200):
                if (scratch / "pid").is_file():
                    break
                time.sleep(0.01)
            pid = int((scratch / "pid").read_text())
            other = self.linked_worktree(self.root / ".claude/worktrees/other", "checkpoint/other")
            for index, parent in enumerate((self.root, other)):
                gate = self.linked_worktree(parent / f".standards/worktrees/gate-{pid}-1", f"checkpoint/live-{index}")
                (gate / "README.md").write_text("live gate dirty\n")
            result = self.engine_checkpoint("stop", "live-session")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        finally:
            (scratch / "done").write_text("done\n")
            runner.join(timeout=5)
        self.assertFalse(runner.is_alive())
        self.assertEqual(results[0].returncode, 0)

    def test_session_record_byte_bound_preserves_previous_record(self):
        """Oversized session record write is refused and preserves existing record on disk."""
        from checkpoint_session import _write_session_record
        sessions = self.root / ".git/praetor-checkpoint/sessions"
        record = sessions / "0123456789abcdef.json"
        _write_session_record(sessions, record, {"/existing"})
        previous = record.read_bytes()
        with (
            mock.patch("checkpoint_session.MAX_RECORD_BYTES", 16),
            self.assertRaisesRegex(ValueError, "exceeds byte bound"),
        ):
            _write_session_record(sessions, record, {"/" + "a" * 16})
        self.assertEqual(record.read_bytes(), previous)
        self.assertEqual(sorted(sessions.iterdir()), [record])

    def test_adapter_record_bounds_max_worktrees(self):
        session_id = "test-session-bound"
        session_hash = ADAPTER.session_hash_for(session_id)
        sessions_dir = self.root / ".git" / "praetor-checkpoint" / "sessions"
        record_file = sessions_dir / f"{session_hash}.json"
        many_paths = {f"/path/to/worktree-{i:04d}" for i in range(ADAPTER.MAX_WORKTREES + 50)}
        ADAPTER._write_session_record(sessions_dir, record_file, many_paths)
        data = json.loads(record_file.read_text())
        self.assertLessEqual(len(data), ADAPTER.MAX_WORKTREES)
        self.assertEqual(len(data), ADAPTER.MAX_WORKTREES)
        self.assertEqual(data, sorted(data))


if __name__ == "__main__":
    unittest.main()

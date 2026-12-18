#!/usr/bin/env python3
"""The tracked hook launcher never lets a skewed or missing engine block a client."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path(".config/agent/hooks/praetor_hook.py")
# The AGY plugin directory and the launcher copy it carries (AGY runs hooks from there).
PLUGIN = Path(".agents/plugins/praetor")
SPEC = importlib.util.spec_from_file_location("praetor_hook", ROOT / SCRIPT)
LAUNCHER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LAUNCHER)
EXE = ".exe" if os.name == "nt" else ""
PAIR = ["claude", "pre-dispatch"]
AGY = ["agy", "pre-dispatch"]
ALLOW = {"decision": "allow"}
# The pair list of the engine installed on the measured host (f41e74d8), which predates the
# subagent rows: its `praetorctl hook` output, verbatim.
OLD_LISTING = b"""praetor hook: unsupported hook client or event: arguments must match ^[a-z-]+$
usage: praetorctl hook <client> <event>
  praetorctl hook claude pre-tool
  praetorctl hook claude pre-edit
  praetorctl hook claude post-tool
  praetorctl hook claude stop
  praetorctl hook codex pre-tool
  praetorctl hook codex post-tool
  praetorctl hook codex stop
  praetorctl hook gemini pre-tool
  praetorctl hook gemini pre-edit
  praetorctl hook gemini post-tool
  praetorctl hook gemini stop
  praetorctl hook lefthook pre-tool
  praetorctl hook lefthook environment
  praetorctl hook agy pre-tool
  praetorctl hook agy stop
"""
# An engine that predates the stop rows serves none of them.
NO_STOP = b"".join(line + b"\n" for line in OLD_LISTING.splitlines() if not line.endswith(b" stop"))
NEW_LISTING = OLD_LISTING + (b"  praetorctl hook claude pre-dispatch\n  praetorctl hook codex post-return\n"
                             b"  praetorctl hook agy pre-dispatch\n")


def copy_launcher(root):
    """Install both files used by a repository-scoped registration."""
    helper = Path(".config/lefthook/scripts/launch.py")
    (root / helper.parent).mkdir(parents=True, exist_ok=True)
    shutil.copy(ROOT / helper, root / helper)
    shutil.copy(ROOT / SCRIPT, root / SCRIPT)


# The client files that hand a row to the launcher, and the pair each row names, so the cases
# below follow the registrations and no list kept here.
CLIENT_FILES = (".claude/settings.json", ".codex/hooks.json", ".gemini/settings.json",
                ".agents/plugins/praetor/hooks.json")
TRACKED_ROW = re.compile(r'praetor_hook\.py\\?"? ([a-z-]+) ([a-z-]+)')
REFUSED = "praetor hook: launch.py missing or unusable, call refused"
# Texts of a launch.py that sits beside the launcher and cannot serve it.
UNUSABLE_LAUNCH = {
    "empty": "",
    "syntax error": "def run(:\n",
    "no popen": "def run(*args, **options):\n    return None\n",
    "popen is not callable": "def run(*args, **options):\n    return None\n\npopen = None\n",
    "run is not callable": "run = 1\n\ndef popen(*args, **options):\n    return None\n",
    "raises on import": 'raise RuntimeError("cut short")\n',
    "exits on import": "import sys\nsys.exit(0)\n",
    "run exits": "def run(*args, **options):\n    raise SystemExit(1)\n\ndef popen(*args, **options):\n    return None\n",
    "run returns none": "def run(*args, **options):\n    return None\n\ndef popen(*args, **options):\n    return None\n",
}
# What each AGY event reads when the launcher cannot run: the engine's own refusal of it.
AGY_REFUSALS = {
    "pre-tool": {"decision": "deny", "reason": REFUSED},
    "pre-dispatch": {"decision": "deny", "reason": REFUSED},
    "stop": {"decision": "continue", "reason": REFUSED},
    "prompt": {"injectSteps": [{"ephemeralMessage": REFUSED}]},
}


def tracked_pairs():
    """Every (client, event) the tracked client files hand to the launcher."""
    found = set()
    for name in CLIENT_FILES:
        found.update(TRACKED_ROW.findall((ROOT / name).read_text(encoding="utf-8")))
    return sorted(found)


class FakeEngines:
    """subprocess.run stand-in: each engine path answers the probe with its listing and a
    served call with its exit code; every call is recorded."""

    def __init__(self, listings, exits=None, errors=None):
        self.listings, self.exits, self.errors, self.calls = listings, exits or {}, errors or {}, []
        self.inputs = []

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        self.inputs.append(kwargs.get("input"))
        error = self.errors.get((argv[0], len(argv)))
        if error is not None:
            raise error
        if argv[1:] == ["hook"]:
            return subprocess.CompletedProcess(argv, 2, b"", self.listings[argv[0]])
        return subprocess.CompletedProcess(argv, self.exits.get(argv[0], 0))

    def served(self):
        return [call for call in self.calls if len(call) == 4]


class Launcher(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="praetor-launcher-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.local = str(self.root / "bin" / ("praetorctl" + EXE))
        self.installed = str(self.root / "installed" / ("praetorctl" + EXE))

    def build_local(self, checkout=True):
        Path(self.local).parent.mkdir()
        Path(self.local).write_bytes(b"")
        if checkout:
            (self.root / ".git").mkdir()

    def launch(self, argv, engines, installed=True, stdin=b"{}"):
        """Run the launcher in process; the exit code and stderr are returned, stdout is kept
        in self.stdout."""
        which = (lambda name: self.installed) if installed else (lambda name: None)
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = LAUNCHER.main(argv, root=self.root, which=which, run=engines, stdin=io.BytesIO(stdin))
        self.stdout = stdout.getvalue()
        return code, stderr.getvalue()

    def test_checkout_engine_that_serves_the_pair_answers_with_its_own_exit(self):
        self.build_local()
        for exit_code in (0, 2):
            engines = FakeEngines({self.local: NEW_LISTING, self.installed: NEW_LISTING},
                                  exits={self.local: exit_code})
            code, _ = self.launch(PAIR, engines)
            self.assertEqual(code, exit_code)
            self.assertEqual(engines.served(), [[self.local, "hook", *PAIR]])

    def test_stale_checkout_engine_falls_back_to_the_installed_one(self):
        self.build_local()
        engines = FakeEngines({self.local: OLD_LISTING, self.installed: NEW_LISTING},
                              exits={self.installed: 2})
        code, _ = self.launch(PAIR, engines)
        self.assertEqual(code, 2)
        self.assertEqual(engines.served(), [[self.installed, "hook", *PAIR]])

    def test_engine_older_than_the_row_is_never_handed_the_call(self):
        engines = FakeEngines({self.installed: OLD_LISTING})
        code, stderr = self.launch(PAIR, engines)
        self.assertEqual(code, 0)
        self.assertEqual(engines.served(), [])
        self.assertIn("no engine serves claude pre-dispatch (checked " + self.installed, stderr)
        self.assertIn("make dev-install", stderr)
        self.assertTrue(stderr.endswith(", skipped\n"), stderr)
        self.assertEqual(self.stdout, "", "a native client goes on after exit 0 with no output")

    def test_agy_skip_prints_the_allow_answer_the_engine_gives(self):
        for pair, answer in ((AGY, ALLOW), (["agy", "pre-tool"], ALLOW), (["agy", "stop"], {})):
            with self.subTest(pair=pair):
                engines = FakeEngines({self.installed: OLD_LISTING if pair == AGY else b""})
                code, stderr = self.launch(pair, engines)
                self.assertEqual(code, 0)
                self.assertEqual(engines.served(), [])
                self.assertEqual(json.loads(self.stdout), answer)
                self.assertIn(f"no engine serves {' '.join(pair)} (checked " + self.installed, stderr)
                self.assertTrue(stderr.endswith(", skipped\n"), stderr)

    def test_agy_without_any_engine_still_gets_its_answer(self):
        code, stderr = self.launch(AGY, FakeEngines({}), installed=False)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(self.stdout), ALLOW)
        self.assertIn("no praetorctl is built or installed", stderr)

    def test_agy_engine_that_serves_the_pair_answers_itself(self):
        engines = FakeEngines({self.installed: NEW_LISTING})
        code, _ = self.launch(AGY, engines)
        self.assertEqual(code, 0)
        self.assertEqual(engines.served(), [[self.installed, "hook", *AGY]])
        self.assertEqual(self.stdout, "", "the engine's own answer is the only stdout")

    def test_agy_event_without_an_answer_shape_fails_closed(self):
        for pair in (["agy", "post-tool"], ["agy", "pre-invocation"], ["agy", "future-event"]):
            with self.subTest(pair=pair):
                engines = FakeEngines({self.installed: NEW_LISTING})
                code, stderr = self.launch(pair, engines)
                self.assertEqual(code, 2)
                self.assertIn("usage: praetor_hook.py <client> <event>", stderr)
                self.assertEqual((engines.calls, self.stdout), ([], ""))

    def adapter(self):
        path = self.root / ".config" / "agent" / "hooks" / "checkpoint.py"
        path.parent.mkdir(parents=True)
        path.write_text("")
        return str(path)

    def test_stop_without_an_engine_falls_back_to_the_checkpoint_adapter(self):
        adapter = self.adapter()
        for pair in (["claude", "stop"], ["codex", "stop"], ["gemini", "stop"]):
            for exit_code in (0, 2):
                with self.subTest(pair=pair, exit=exit_code):
                    engines = FakeEngines({self.installed: NO_STOP},
                                          exits={sys.executable: exit_code})
                    code, stderr = self.launch(pair, engines)
                    self.assertEqual(code, exit_code, "the adapter's verdict reaches the client")
                    self.assertEqual(engines.calls[-1], [sys.executable, "-B", adapter])
                    self.assertEqual(stderr.count("\n"), 1, stderr)
                    self.assertIn("falling back to checkpoint.py", stderr)
                    self.assertEqual(self.stdout, "")

    def test_a_repeated_stop_the_adapter_refuses_is_halted_not_looped(self):
        """The adapter exits 2 on a first stop (the client continues the turn once) and the launcher
        halts the stop after it, whatever the adapter's reason; the adapter reads the payload the
        launcher passes it, and a stop that is not repeated or an exit other than 2 is untouched."""
        self.adapter()
        for pair in (["claude", "stop"], ["codex", "stop"], ["gemini", "stop"]):
            with self.subTest(pair=pair):
                engines = FakeEngines({self.installed: NO_STOP}, exits={sys.executable: 2})
                code, _ = self.launch(pair, engines, stdin=b'{"stop_hook_active": false}')
                self.assertEqual((code, self.stdout), (2, ""))
                code, stderr = self.launch(pair, engines, stdin=b'{"stop_hook_active": true}')
                self.assertEqual(code, 0, stderr)
                halt = json.loads(self.stdout)
                self.assertIs(halt["continue"], False)
                self.assertIn("refused a repeated stop", halt["stopReason"])
                self.assertEqual(engines.inputs[-1], b'{"stop_hook_active": true}')
                for exit_code in (0, 1):
                    engines = FakeEngines({self.installed: NO_STOP}, exits={sys.executable: exit_code})
                    code, _ = self.launch(pair, engines, stdin=b'{"stop_hook_active": true}')
                    self.assertEqual(code, exit_code)

    def test_stop_fallback_waits_for_the_adapters_own_backstop(self):
        seen = []

        def run(argv, **kwargs):
            seen.append(kwargs["timeout"])
            return subprocess.CompletedProcess(argv, 0)

        LAUNCHER.serve("checkpoint.py", ["claude", "stop"], run, ["python3", "checkpoint.py"])
        self.assertEqual(seen.pop(), LAUNCHER.STOP_FALLBACK_TIMEOUT)
        self.assertGreater(LAUNCHER.STOP_FALLBACK_TIMEOUT, LAUNCHER.STOP_RUN_TIMEOUT)

    def test_stop_fallback_is_not_taken_when_an_engine_serves_or_the_pair_is_not_stop(self):
        self.adapter()
        engines = FakeEngines({self.installed: NEW_LISTING}, exits={self.installed: 2})
        code, stderr = self.launch(["claude", "stop"], engines)
        self.assertEqual((code, stderr), (2, ""))
        self.assertEqual(engines.served(), [[self.installed, "hook", "claude", "stop"]])
        engines = FakeEngines({self.installed: OLD_LISTING})
        code, stderr = self.launch(PAIR, engines)
        self.assertEqual(code, 0)
        self.assertIn("gate unenforced", stderr)
        self.assertNotIn(sys.executable, [call[0] for call in engines.calls])

    def test_stop_without_engine_or_adapter_and_agy_stop_stay_stated_skips(self):
        engines = FakeEngines({})
        code, stderr = self.launch(["claude", "stop"], engines, installed=False)
        self.assertEqual(code, 0)
        self.assertIn("gate unenforced", stderr)
        self.adapter()
        code, stderr = self.launch(["agy", "stop"], FakeEngines({self.installed: NO_STOP}))
        self.assertEqual((code, self.stdout), (0, "{}\n"))
        self.assertIn("gate unenforced", stderr)

    def test_missing_engine_is_a_stated_skip(self):
        stdin = io.BytesIO(b'{"payload": true}')
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            code = LAUNCHER.main(PAIR, root=self.root, which=lambda name: None, run=FakeEngines({}), stdin=stdin)
        self.assertEqual(code, 0)
        self.assertIn("no praetorctl is built or installed", stderr.getvalue())
        self.assertEqual(stdin.read(), b"", "the unread payload must be drained")

    def test_malformed_registration_fails_closed_without_probing(self):
        for argv in ([], ["claude"], ["Claude", "pre-dispatch"], ["claude", "pre dispatch"],
                     ["claude", "pre-dispatch", "--x"], ["claude", ""], ["claude", "pre-dispatch\n"]):
            with self.subTest(argv=argv):
                engines = FakeEngines({self.installed: NEW_LISTING})
                code, stderr = self.launch(argv, engines)
                self.assertEqual(code, 2)
                self.assertIn("usage: praetor_hook.py <client> <event>", stderr)
                self.assertEqual(engines.calls, [])

    def test_only_an_exact_listing_line_counts(self):
        for listing in (b"  praetorctl hook claude pre-dispatch-x\n", b"  praetorctl hook claude pre-dispatch --x\n",
                        b"praetorctl hook claude\n", b"  praetorctl hook codex pre-dispatch\n",
                        b"x" * LAUNCHER.PROBE_LIMIT + b"\n  praetorctl hook claude pre-dispatch\n"):
            with self.subTest(listing=listing[-48:]):
                self.assertFalse(LAUNCHER.serves(self.installed, PAIR, FakeEngines({self.installed: listing})))
        self.assertTrue(LAUNCHER.serves(self.installed, PAIR, FakeEngines({self.installed: b"praetorctl hook claude pre-dispatch"})))

    def test_probe_failures_mean_not_served(self):
        for error in (subprocess.TimeoutExpired("praetorctl", LAUNCHER.PROBE_TIMEOUT), PermissionError("denied")):
            with self.subTest(error=type(error).__name__):
                engines = FakeEngines({}, errors={(self.installed, 2): error})
                code, stderr = self.launch(PAIR, engines)
                self.assertEqual(code, 0)
                self.assertEqual(engines.served(), [])
                self.assertIn("skipped", stderr)

    def test_engine_that_hangs_or_vanishes_is_a_fault_not_a_block(self):
        for error in (subprocess.TimeoutExpired("praetorctl", LAUNCHER.RUN_TIMEOUT), FileNotFoundError("gone")):
            with self.subTest(error=type(error).__name__):
                engines = FakeEngines({self.installed: NEW_LISTING}, errors={(self.installed, 4): error})
                code, stderr = self.launch(PAIR, engines)
                self.assertEqual(code, 1)
                self.assertIn("praetor hook: " + self.installed, stderr)
                self.assertEqual(self.stdout, "")

    def test_stop_pair_waits_the_stop_timeout_and_every_other_pair_the_run_timeout(self):
        seen = []

        def run(argv, **kwargs):
            seen.append(kwargs["timeout"])
            return subprocess.CompletedProcess(argv, 0)

        for pair, want in ((["claude", "stop"], LAUNCHER.STOP_RUN_TIMEOUT),
                           (["codex", "stop"], LAUNCHER.STOP_RUN_TIMEOUT),
                           (["claude", "pre-dispatch"], LAUNCHER.RUN_TIMEOUT)):
            LAUNCHER.serve("praetorctl", pair, run)
            self.assertEqual(seen.pop(), want, pair)
        self.assertNotEqual(LAUNCHER.STOP_RUN_TIMEOUT, LAUNCHER.RUN_TIMEOUT)

    def test_agy_engine_that_hangs_or_vanishes_is_an_allow_not_a_block(self):
        for error in (subprocess.TimeoutExpired("praetorctl", LAUNCHER.RUN_TIMEOUT), FileNotFoundError("gone")):
            with self.subTest(error=type(error).__name__):
                engines = FakeEngines({self.installed: NEW_LISTING}, errors={(self.installed, 4): error})
                code, stderr = self.launch(AGY, engines)
                self.assertEqual(code, 0)
                self.assertEqual(json.loads(self.stdout), ALLOW)
                self.assertIn("praetor hook: " + self.installed, stderr)

    def test_engine_beside_a_tree_that_is_no_checkout_is_not_asked(self):
        self.build_local(checkout=False)
        self.assertEqual(LAUNCHER.candidates(self.root, lambda name: None), [])
        (self.root / ".git").write_text("gitdir: elsewhere\n")  # a linked worktree
        self.assertEqual(LAUNCHER.candidates(self.root, lambda name: None), [self.local])

    def test_one_engine_reached_twice_is_probed_once(self):
        self.build_local()
        engines = FakeEngines({self.local: OLD_LISTING})
        with contextlib.redirect_stderr(io.StringIO()):
            code = LAUNCHER.main(PAIR, root=self.root, which=lambda name: self.local, run=engines, stdin=io.BytesIO())
        self.assertEqual(code, 0)
        self.assertEqual(engines.calls, [[self.local, "hook"]])

    def test_drain_is_bounded_in_size_and_time(self):
        stream = io.BytesIO(b"x" * (LAUNCHER.DRAIN_LIMIT + 10))
        LAUNCHER.drain(stream.read)
        self.assertEqual(stream.tell(), LAUNCHER.DRAIN_LIMIT)
        for size in (0, 1, LAUNCHER.DRAIN_CHUNK + 1):
            with self.subTest(size=size):
                stream = io.BytesIO(b"x" * size)
                LAUNCHER.drain(stream.read)
                self.assertEqual(stream.tell(), size)
        blocked = threading.Event()

        def stuck(limit):
            blocked.wait(5)
            return b""

        LAUNCHER.drain(stuck, timeout=0.05)
        blocked.set()

        def closed(limit):
            raise OSError("bad file descriptor")

        LAUNCHER.drain(closed)

    def test_client_holding_stdin_open_still_gets_a_clean_exit(self):
        # A client may keep the pipe open after its payload; the drain then gives up while
        # its reader still blocks. Reading through sys.stdin.buffer made CPython abort at
        # shutdown with exit 134 here instead of exiting 0.
        script = self.root / "tree" / SCRIPT
        script.parent.mkdir(parents=True)
        copy_launcher(self.root / "tree")
        python = Path(sys.executable)
        if (python.parent / ("praetorctl" + EXE)).exists():
            self.skipTest("python3 shares a directory with an installed praetorctl")
        env = {"PATH": str(python.parent)}
        env.update({name: os.environ[name] for name in ("SYSTEMROOT",) if name in os.environ})
        with subprocess.Popen([sys.executable, "-B", str(script), *PAIR], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as proc:
            try:
                code = proc.wait(timeout=LAUNCHER.DRAIN_TIMEOUT + 30)
            finally:
                proc.stdin.close()
            stderr = proc.stderr.read()
        self.assertEqual(code, 0, stderr)
        self.assertIn(b"no praetorctl is built or installed", stderr)
        self.assertNotIn(b"Fatal Python error", stderr)


class MissingLaunchModule(unittest.TestCase):
    """A launcher without its launch.py refuses in the form of the event that asked."""

    def setUp(self):
        """Put the plugin's launcher alone in a directory: no launch.py beside it."""
        temp = tempfile.TemporaryDirectory(prefix="praetor-launcher-alone-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.script = self.root / "praetor_hook.py"
        shutil.copy(ROOT / PLUGIN / "praetor_hook.py", self.script)

    def call(self, pair, payload=b"{}"):
        """The launcher run on its own, as an installed plugin without its helper runs it."""
        return subprocess.run([sys.executable, "-B", str(self.script), *pair], cwd=self.root,
                              env=dict(os.environ, PATH=""), input=payload, capture_output=True,
                              timeout=30, check=False)

    def test_tracked_rows_are_found(self):
        """The client files name the rows these cases walk; none is missed by the pattern."""
        pairs = set(tracked_pairs())
        self.assertEqual({client for client, _ in pairs}, {"agy", "claude", "codex", "gemini"})
        for client in ("claude", "codex", "gemini"):
            self.assertLessEqual({(client, "pre-tool"), (client, "pre-dispatch"), (client, "stop")}, pairs)
        self.assertLessEqual({("claude", "post-return"), ("codex", "post-return"),
                              ("agy", "pre-tool"), ("agy", "pre-dispatch")}, pairs)

    def test_every_tracked_event_is_refused_in_its_own_form(self):
        """AGY reads a JSON decision with exit 0; every other client reads exit 2 and stderr."""
        self.assert_every_event_refused()

    def test_an_unusable_launch_module_is_refused_in_the_same_form(self):
        """A launch.py that is empty, does not parse, raises, exits on import or lacks a callable
        run or popen is no better than none: no traceback, no exit 1 that a client reads as go on."""
        for label, text in UNUSABLE_LAUNCH.items():
            (self.root / "launch.py").write_text(text, encoding="utf-8")
            with self.subTest(launch=label):
                self.assert_every_event_refused()

    def assert_every_event_refused(self):
        """Run every tracked pair against the launcher as it stands and check its own form."""
        for client, event in tracked_pairs():
            with self.subTest(pair=(client, event)):
                result = self.call([client, event])
                self.assertIn(REFUSED.encode(), result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)
                if client == "agy":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout), AGY_REFUSALS[event])
                else:
                    self.assertEqual((result.returncode, result.stdout), (2, b""), result.stderr)

    def test_every_agy_event_has_its_own_answer(self):
        """Each event the launcher knows for AGY, tracked or not, gets the engine's refusal."""
        self.assertEqual({pair[1] for pair in LAUNCHER.PROCEED if pair[0] == "agy"}, set(AGY_REFUSALS))
        for event, answer in AGY_REFUSALS.items():
            with self.subTest(event=event):
                result = self.call(["agy", event], b'{"executionNum": 1}')
                self.assertEqual((result.returncode, json.loads(result.stdout)), (0, answer))
                self.assertTrue(result.stdout.endswith(b"}\n"))

    def test_a_repeated_stop_is_not_continued_again(self):
        """Block once, as the engine does: a second stop must not trap the agent in a loop."""
        agy = self.call(["agy", "stop"], b'{"executionNum": 2}')
        self.assertEqual((agy.returncode, json.loads(agy.stdout)), (0, {}))
        for client in ("claude", "codex", "gemini"):
            with self.subTest(client=client):
                first = self.call([client, "stop"], b'{"stop_hook_active": false}')
                self.assertEqual((first.returncode, first.stdout), (2, b""))
                again = self.call([client, "stop"], b'{"stop_hook_active": true}')
                self.assertEqual(again.returncode, 0, again.stderr)
                halt = json.loads(again.stdout)
                self.assertEqual((halt["continue"], halt["stopReason"]), (False, REFUSED))
        for client in ("claude", "codex"):
            with self.subTest(client=client, event="post-return"):
                again = self.call([client, "post-return"], b'{"stop_hook_active": true}')
                self.assertEqual((again.returncode, again.stdout), (0, b""))
                self.assertIn(REFUSED.encode(), again.stderr)

    def test_an_unreadable_continuation_flag_counts_as_a_first_stop(self):
        """Only a JSON true, or an executionNum above 1, marks a repeat; anything else blocks."""
        for payload in (b"", b"{", b"[]", b"\xff", b'{"stop_hook_active": "true"}',
                        b'{"stop_hook_active": 1}', b"[" * 100000):
            with self.subTest(payload=payload[:16]):
                result = self.call(["claude", "stop"], payload)
                self.assertEqual((result.returncode, result.stdout), (2, b""), result.stderr)
                self.assertNotIn(b"Traceback", result.stderr)
        for payload in (b'{"executionNum": true}', b'{"executionNum": "2"}', b'{"executionNum": 0}'):
            with self.subTest(payload=payload):
                answer = json.loads(self.call(["agy", "stop"], payload).stdout)
                self.assertEqual(answer["decision"], "continue")

    def test_a_malformed_registration_fails_closed(self):
        """A pair outside the engine's grammar, or an AGY event with no answer shape, exits 2."""
        for argv in ([], ["claude"], ["claude", "pre-tool", "x"], ["Claude", "pre-tool"],
                     ["claude", "pre_tool"], ["agy", "post-tool"], ["agy", ""]):
            with self.subTest(argv=argv):
                result = self.call(argv)
                self.assertEqual((result.returncode, result.stdout), (2, b""), result.stderr)
                self.assertIn(REFUSED.encode(), result.stderr)

    def test_installed_plugin_uses_its_own_helper(self):
        """An outside plugin denies a missing helper even when no engine is installed."""
        for installed, decision in ((False, "deny"), (True, "allow")):
            if installed:
                shutil.copyfile(ROOT / PLUGIN / "launch.py", self.root / "launch.py")
            result = self.call(["agy", "pre-tool"])
            with self.subTest(installed=installed):
                self.assertEqual(result.returncode, 0, result.stderr)
                answer = json.loads(result.stdout)
                self.assertEqual(answer["decision"], decision)
                if not installed:
                    self.assertIn("launch.py", answer["reason"])
                self.assertNotIn(b"Traceback", result.stderr)


class EmittedSuites(unittest.TestCase):
    """The suites that travel with the hook policy pass where this repository's plugin is absent."""

    SUITES = ((".config/lefthook/scripts/test_checkpoint.py", []),
              (".config/lefthook/scripts/test_hooks.py", ["HookSourceTests"]))

    def test_suites_pass_in_a_copy_without_the_plugin_directory(self):
        """Copy .config without .agents and run the suites there: an adopter has no plugin."""
        with tempfile.TemporaryDirectory(prefix="praetor-emitted-suites-") as temp:
            tree = Path(temp) / "adopter"
            shutil.copytree(ROOT / ".config", tree / ".config", ignore=shutil.ignore_patterns("__pycache__"))
            self.assertFalse((tree / PLUGIN).exists())
            for suite, selection in self.SUITES:
                with self.subTest(suite=suite):
                    result = subprocess.run([sys.executable, "-B", str(tree / suite), *selection],
                                            cwd=tree, capture_output=True, timeout=900, check=False)
                    self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace")[-3000:])


class TrackedRegistrations(unittest.TestCase):
    """The tracked strings, run through a POSIX shell the way the clients run them, against
    the engine built from this tree and against a stand-in for the engine that predates it."""

    @classmethod
    def setUpClass(cls):
        cls.shell = shutil.which("sh")
        if os.name == "nt" or cls.shell is None:
            raise unittest.SkipTest("the tracked strings are written for a POSIX shell; on Windows "
                                    "Codex and AGY run hooks through cmd.exe and Gemini CLI through "
                                    "PowerShell, so an sh run here would not show what they do")
        cls.build = tempfile.TemporaryDirectory(prefix="praetor-launcher-cli-")
        cls.addClassCleanup(cls.build.cleanup)
        cls.engine = Path(cls.build.name) / ("praetorctl" + EXE)
        subprocess.run(["go", "build", "-o", str(cls.engine), "./cmd/standardsctl"],
                       cwd=ROOT, capture_output=True, timeout=300, check=True)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="praetor-launcher-tree-")
        self.addCleanup(temp.cleanup)
        self.tree = Path(temp.name) / "checkout"
        (self.tree / SCRIPT.parent).mkdir(parents=True)
        copy_launcher(self.tree)
        self.copy_plugin(self.tree / PLUGIN)
        subprocess.run(["git", "init", "-q", str(self.tree)], capture_output=True, timeout=20, check=True)
        self.temp = Path(temp.name)
        self.stubs = Path(temp.name) / "stubs"
        self.stubs.mkdir()
        self.log = Path(temp.name) / "old-engine.log"
        tools = {str(Path(shutil.which(name)).parent) for name in ("python3", "git")}
        if any((Path(directory) / "praetorctl").exists() for directory in tools):
            self.skipTest("python3 or git shares a directory with an installed praetorctl")
        self.path = os.pathsep.join([str(self.stubs), *sorted(tools)])

    def old_engine_on_path(self):
        stub = self.stubs / "praetorctl"
        stub.write_text("#!/bin/sh\n"
                        f"echo \"$*\" >> '{self.log}'\n"
                        f"cat >&2 <<'LISTING'\n{OLD_LISTING.decode()}LISTING\n"
                        "exit 2\n")
        stub.chmod(0o755)

    def run_row(self, settings, native, matcher, payload):
        groups = json.loads((ROOT / settings).read_text())["hooks"][native]
        command = next(group["hooks"][0]["command"] for group in groups if group.get("matcher") == matcher)
        env = {"PATH": self.path, "HOME": str(self.tree), "CLAUDE_PROJECT_DIR": str(self.tree)}
        return subprocess.run([self.shell, "-c", command], cwd=self.tree, env=env, input=payload,
                              capture_output=True, timeout=60, check=False)

    @staticmethod
    def copy_plugin(target):
        target.mkdir(parents=True)
        for name in ("hooks.json", "praetor_hook.py", "launch.py"):
            shutil.copy(ROOT / PLUGIN / name, target / name)

    def run_agy_row(self, plugin, payload):
        """The tracked AGY row, run the way AGY documents it: `sh -c` from the directory that
        holds hooks.json."""
        groups = json.loads((ROOT / PLUGIN / "hooks.json").read_text())["praetor-subagent-register"]["PreToolUse"]
        command = next(group["hooks"][0]["command"] for group in groups if group.get("matcher") == "invoke_subagent")
        env = {"PATH": self.path, "HOME": str(self.temp)}
        return subprocess.run([self.shell, "-c", command], cwd=plugin, env=env, input=payload,
                              capture_output=True, timeout=60, check=False)

    def agy_payload(self, workspace, subagents=({"Prompt": "x"},)):
        return json.dumps({"conversationId": "c", "workspacePaths": [str(workspace)],
                           "toolCall": {"name": "invoke_subagent", "args": {"Subagents": list(subagents)}}}).encode()

    def installed_plugin(self):
        """The plugin as AGY installs it for a user: a copy outside any checkout."""
        plugin = self.temp / "home" / ".gemini" / "config" / "plugins" / "praetor"
        self.copy_plugin(plugin)
        return plugin

    def rows(self):
        return ((".claude/settings.json", "PreToolUse", "^Agent$"),
                (".claude/settings.json", "SubagentStop", "^.+$"),
                (".codex/hooks.json", "PreToolUse", "^spawn_agent$"),
                (".gemini/settings.json", "BeforeTool", "^invoke_agent$"))

    def test_real_engine_lists_the_tracked_pairs(self):
        self.assertTrue(LAUNCHER.serves(str(self.engine), PAIR))
        self.assertTrue(LAUNCHER.serves(str(self.engine), ["claude", "dispatch-abort"]))
        self.assertFalse(LAUNCHER.serves(str(self.engine), ["claude", "future-event"]))

    def test_engine_older_than_the_rows_blocks_nothing(self):
        self.old_engine_on_path()
        for settings, native, matcher in self.rows():
            with self.subTest(row=(settings, native)):
                result = self.run_row(settings, native, matcher, b'{"tool_name": "Agent"}')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b"no engine serves", result.stderr)
        self.assertEqual(set(self.log.read_text().split("\n")) - {""}, {"hook"},
                         "the old engine must only ever be probed")

    def test_no_engine_at_all_blocks_nothing(self):
        for settings, native, matcher in self.rows():
            with self.subTest(row=(settings, native)):
                result = self.run_row(settings, native, matcher, b"{}")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b"no praetorctl is built or installed", result.stderr)

    def test_agy_row_against_an_engine_older_than_the_row_allows(self):
        self.old_engine_on_path()
        for plugin in (self.tree / PLUGIN, self.installed_plugin()):
            with self.subTest(plugin=plugin):
                result = self.run_agy_row(plugin, self.agy_payload(self.tree))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), ALLOW)
                self.assertIn(b"no engine serves agy pre-dispatch", result.stderr)
        self.assertEqual(set(self.log.read_text().split("\n")) - {""}, {"hook"},
                         "the old engine must only ever be probed")

    def test_agy_row_without_any_engine_allows(self):
        result = self.run_agy_row(self.tree / PLUGIN, self.agy_payload(self.tree))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ALLOW)
        self.assertIn(b"no praetorctl is built or installed", result.stderr)

    def test_agy_row_reaches_a_current_engine_outside_a_checkout(self):
        shutil.copy(self.engine, self.stubs / "praetorctl")
        result = self.run_agy_row(self.installed_plugin(), self.agy_payload(self.tree, subagents=()))
        self.assertEqual(result.returncode, 0, result.stderr)
        answer = json.loads(result.stdout)
        self.assertEqual(answer["decision"], "deny", answer)
        self.assertIn("Subagents must contain 1..64 entries", answer["reason"])

    def test_checkout_engine_enforces_the_agy_row_over_an_old_installed_one(self):
        self.old_engine_on_path()
        (self.tree / "bin").mkdir()
        shutil.copy(self.engine, self.tree / "bin" / self.engine.name)
        result = self.run_agy_row(self.tree / PLUGIN, self.agy_payload(self.tree, subagents=()))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["decision"], "deny", result.stdout)
        self.assertFalse(self.log.exists(), "the checkout engine must answer before PATH is probed")

    def test_launcher_answers_are_the_engine_skip_answers(self):
        listing = subprocess.run([str(self.engine), "hook"], capture_output=True, timeout=30, check=False)
        served = {tuple(line.split()[2:]) for line in (listing.stdout + listing.stderr).decode().splitlines()
                  if line.strip().startswith("praetorctl hook agy ")}
        self.assertEqual(served, {pair for pair in LAUNCHER.PROCEED if pair[0] == "agy"})
        outside = self.temp / "no-repository"
        outside.mkdir()
        for pair, answer in LAUNCHER.PROCEED.items():
            with self.subTest(pair=pair):
                result = subprocess.run([str(self.engine), "hook", *pair], cwd=outside, input=self.agy_payload(outside),
                                        capture_output=True, timeout=30, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                if pair == ("agy", "prompt"):
                    # The engine adds the clock line to every prompt, inside a repository or not, so this
                    # row never skips; without an engine the launcher gives the empty prompt answer.
                    steps = json.loads(result.stdout)["injectSteps"]
                    self.assertTrue(steps[0]["ephemeralMessage"].startswith("clock: "), steps)
                    self.assertEqual(json.loads(answer), {})
                    continue
                self.assertEqual(json.loads(result.stdout), json.loads(answer))

    def test_checkout_engine_still_enforces_over_an_old_installed_one(self):
        self.old_engine_on_path()
        (self.tree / "bin").mkdir()
        shutil.copy(self.engine, self.tree / "bin" / self.engine.name)
        payload = json.dumps({"cwd": str(self.tree), "tool_name": "Agent", "tool_input": {}}).encode()
        result = self.run_row(".claude/settings.json", "PreToolUse", "^Agent$", payload)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(b"session_id must be nonempty text", result.stderr)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
#
# SPDX-License-Identifier: EUPL-1.2

"""Tests for the HISS-21 portability driver.

The case that matters is the third one: a suite that exits zero having run nothing must
fail, because that is the state the driver exists to catch. A test proving the driver
passes a healthy suite proves almost nothing on its own.
"""

import ast
import contextlib
import functools
import importlib.util
import io
import itertools
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import ClassVar
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]

_spec = importlib.util.spec_from_file_location(
    "portability_selftest", ROOT / "scripts" / "portability_selftest.py"
)
driver = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(driver)


SUITE_TEMPLATE = textwrap.dedent("""
    import unittest
    class T(unittest.TestCase):
    {body}
    if __name__ == "__main__":
        unittest.main(verbosity=2)
""")


def write_suite(directory, name, body):
    """Materialise a throwaway unittest module and return its path relative to directory."""
    path = Path(directory) / name
    path.write_text(
        SUITE_TEMPLATE.format(body=textwrap.indent(body, "    ")), encoding="utf-8"
    )
    return Path(name)


@contextlib.contextmanager
def driver_over(directory, suites):
    """Point the driver at fixture suites inside a temporary root."""
    original_root, original_suites = driver.ROOT, driver.SUITES
    driver.ROOT, driver.SUITES = Path(directory), tuple(suites)
    try:
        yield
    finally:
        driver.ROOT, driver.SUITES = original_root, original_suites


def run_driver(directory, suites, argv):
    """Invoke the driver against fixtures and return (exit_code, captured_output)."""
    buffer = io.StringIO()
    with driver_over(directory, suites), contextlib.redirect_stdout(buffer):
        code = driver.main(argv)
    return code, buffer.getvalue()


HANGING_SUITE = textwrap.dedent("""
    import os, pathlib, subprocess, sys, time
    pathlib.Path('parent.pid').write_text(str(os.getpid()))
    grandchild = (
        "import pathlib, threading, time; "
        "threading.Timer(4, lambda: pathlib.Path('orphan').write_text('alive')).start(); "
        "time.sleep(300)"
    )
    child = subprocess.Popen([sys.executable, '-c', grandchild])
    pathlib.Path('grandchild.pid').write_text(str(child.pid))
    print('suite stdout', flush=True)
    print('suite stderr', file=sys.stderr, flush=True)
    time.sleep(300)
""")

SUITE_TIMEOUT_WORKER = textwrap.dedent("""
    import importlib.util, json, pathlib
    spec = importlib.util.spec_from_file_location('driver', {driver_path!r})
    driver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(driver)
    driver.ROOT = pathlib.Path.cwd()
    driver.SUITE_TIMEOUT_SECONDS = 2
    result = driver.run_suite(pathlib.Path('hang.py'))
    pathlib.Path('result.json').write_text(json.dumps(result))
""")


def cleanup_suite_fixture(root):
    """Remove both fixture processes even when exercising a broken runner on Windows."""
    for name in ("grandchild.pid", "parent.pid"):
        if not (root / name).exists():
            continue
        pid = int((root / name).read_text())
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        else:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass


def run_suite_worker(root, worker):
    """Bound even a broken Windows runner without inheriting its output pipes."""
    subprocess.run(
        [sys.executable, "-B", "-c", worker],
        cwd=root,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=18,
        check=True,
    )
    return json.loads((root / "result.json").read_text())


class PortabilityDriver(unittest.TestCase):
    @unittest.skipIf(
        os.name == "nt",
        "the guard sits on the POSIX killpg path; Windows uses taskkill",
    )
    def test_stop_suite_refuses_a_group_kill_for_unsafe_pids(self):
        """pid 0 or 1, a non-integer, a bool or our own group never reach os.killpg."""

        class Leader:
            def __init__(self, pid):
                self.pid = pid

            def poll(self):
                return 0

            def kill(self):
                raise AssertionError("an exited leader is not killed again")

            def wait(self, timeout=None):
                return 0

        for pid in (0, 1, True, "12", None, os.getpgrp()):
            with (
                self.subTest(pid=pid),
                mock.patch.object(driver.os, "killpg") as killpg,
                self.assertRaisesRegex(OSError, "refusing to kill the process group"),
            ):
                driver.stop_suite(Leader(pid))
            killpg.assert_not_called()

    def test_suite_timeout_with_inherited_grandchild_output(self):
        """A pipe-holding grandchild cannot outlive the suite's bound or stall the driver."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "hang.py").write_text(HANGING_SUITE, encoding="utf-8")
            worker = SUITE_TIMEOUT_WORKER.format(driver_path=driver.__file__)
            started = time.monotonic()
            try:
                result = run_suite_worker(root, worker)
                self.assertLess(time.monotonic() - started, 20)
                self.assertFalse(result[0], result)
                self.assertIn("hang.py", result[5])
                self.assertIn("2", result[5])
                self.assertIn("timeout", result[5].lower())
                self.assertTrue(
                    (root / "grandchild.pid").is_file(), "fixture never forked"
                )
                time.sleep(max(0, 6 - (time.monotonic() - started)))
                self.assertFalse(
                    (root / "orphan").exists(), "grandchild survived tree cleanup"
                )
                self.assertIn("suite stdout", result[5])
                self.assertIn("suite stderr", result[5])
            finally:
                cleanup_suite_fixture(root)

    def test_output_handles_do_not_delay_failed_tree_cleanup(self):
        """A failed tree killer leaves output handles open; file reads must still return."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "hang.py").write_text(HANGING_SUITE, encoding="utf-8")
            worker = SUITE_TIMEOUT_WORKER.format(driver_path=driver.__file__)
            unavailable = (
                "def unavailable(*args, **kwargs):\n"
                "    raise OSError('tree killer unavailable')\n"
                "driver.run_child = unavailable\n"
                "driver.os.killpg = unavailable\n"
            )
            worker = worker.replace(
                "result = driver.run_suite", unavailable + "result = driver.run_suite"
            )
            started = time.monotonic()
            try:
                result = run_suite_worker(root, worker)
                self.assertLess(time.monotonic() - started, 20)
                self.assertFalse(result[0], result)
                for text in (
                    "hang.py",
                    "timeout after 2s",
                    "tree cleanup failed",
                    "tree killer unavailable",
                    "suite stdout",
                    "suite stderr",
                ):
                    self.assertIn(text, result[5])
            finally:
                cleanup_suite_fixture(root)

    def test_suite_name_is_flushed_before_start(self):
        with tempfile.TemporaryDirectory() as temp:
            suite = write_suite(temp, "ok.py", "def test_a(self): pass\n")
            with driver_over(temp, [suite]), mock.patch("builtins.print") as printing:

                def started(path):
                    printing.assert_called_with("[RUN] ok.py", flush=True)
                    return True, 1, 0, [], [], "", []

                with mock.patch.object(driver, "run_suite", side_effect=started):
                    self.assertEqual(driver.main([]), 0)

    def test_windows_tree_cleanup_is_bounded_and_reports_errors(self):
        for error in (
            None,
            OSError("taskkill unavailable"),
            subprocess.TimeoutExpired("taskkill", 5),
        ):
            with self.subTest(error=error):
                process = mock.Mock(pid=1234)
                process.poll.return_value = None
                with (
                    mock.patch.object(driver.os, "name", "nt"),
                    mock.patch.object(
                        driver, "run_child", side_effect=error
                    ) as killing,
                ):
                    if error is None:
                        driver.stop_suite(process)
                    else:
                        with self.assertRaises(type(error)):
                            driver.stop_suite(process)
                killing.assert_called_once_with(
                    ["taskkill", "/T", "/F", "/PID", "1234"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=driver.SUITE_CLEANUP_SECONDS,
                    check=True,
                )
                process.kill.assert_called_once_with()
                process.wait.assert_called_once_with(
                    timeout=driver.SUITE_CLEANUP_SECONDS
                )

    def test_passing_suite_is_accepted(self):
        """Positive: suites that pass and clear the floor exit zero."""
        with tempfile.TemporaryDirectory() as temp:
            suite = write_suite(
                temp, "ok.py", "def test_a(self): pass\ndef test_b(self): pass\n"
            )
            code, output = run_driver(temp, [suite], ["--min-executed", "2"])
        self.assertEqual(code, 0, output)
        self.assertIn("2 executed", output)

    def test_failing_suite_is_rejected(self):
        """Negative: a real assertion failure fails the platform."""
        with tempfile.TemporaryDirectory() as temp:
            suite = write_suite(temp, "bad.py", "def test_a(self): self.fail('boom')\n")
            code, output = run_driver(temp, [suite], ["--min-executed", "1"])
        self.assertEqual(code, 1, output)
        self.assertIn("harness self-tests failed", output)

    def test_suite_that_ran_nothing_is_rejected(self):
        """The defect this driver exists for: every suite exits zero, nothing executed.

        unittest reports `OK (skipped=1)` and exit status 0 for a fully-skipped suite. Without
        the floor the platform reads as green while having checked nothing at all.
        """
        with tempfile.TemporaryDirectory() as temp:
            suite = write_suite(
                temp, "skipped.py", "def test_a(self): self.skipTest('no cgo')\n"
            )
            code, output = run_driver(temp, [suite], ["--min-executed", "1"])
        self.assertEqual(code, 1, output)
        self.assertIn("below the floor", output)
        self.assertIn("0 tests executed", output)

    def test_skip_reason_is_printed(self):
        """A skip must name what is absent, or the operator cannot tell coverage was lost."""
        with tempfile.TemporaryDirectory() as temp:
            suite = write_suite(
                temp,
                "mixed.py",
                "def test_a(self): pass\ndef test_b(self): self.skipTest('race needs cgo')\n",
            )
            code, output = run_driver(temp, [suite], ["--min-executed", "1"])
        self.assertEqual(code, 0, output)
        self.assertIn("race needs cgo", output)
        self.assertIn("1 executed, 1 skipped, 2 collected", output)

    def test_floor_boundary_is_inclusive(self):
        """Boundary: executed == floor passes, executed == floor - 1 fails."""
        with tempfile.TemporaryDirectory() as temp:
            suite = write_suite(
                temp, "two.py", "def test_a(self): pass\ndef test_b(self): pass\n"
            )
            at_floor, _ = run_driver(temp, [suite], ["--min-executed", "2"])
            below_floor, _ = run_driver(temp, [suite], ["--min-executed", "3"])
        self.assertEqual(at_floor, 0)
        self.assertEqual(below_floor, 1)

    def test_suite_without_a_summary_line_is_rejected(self):
        """A suite that dies before unittest reports has run nothing, whatever it exits."""
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "silent.py"
            path.write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
            code, output = run_driver(
                temp, [Path("silent.py")], ["--min-executed", "0"]
            )
        self.assertEqual(code, 1, output)

    def test_missing_suite_is_rejected(self):
        """A suite that is not on disk must fail rather than be counted as nothing to do."""
        with tempfile.TemporaryDirectory() as temp:
            code, output = run_driver(
                temp, [Path("absent.py")], ["--min-executed", "0"]
            )
        self.assertEqual(code, 1, output)
        self.assertIn("missing", output)

    def test_nested_summary_does_not_shadow_the_real_one(self):
        """The count must come from the suite's own summary, not a child's.

        These suites drive the real hooks, and a hook can run a nested unittest suite whose
        summary is echoed into this stream. Reading the first "Ran N tests" made the driver
        report "2 executed" for a run of 66 -- a number nothing measured, presented as one
        something did, which is the precise failure this driver exists to prevent.
        """
        with tempfile.TemporaryDirectory() as temp:
            body = (
                "def test_noisy(self):\n"
                "    print('-' * 70)\n"
                "    print('Ran 2 tests in 0.001s')\n"
                "    print()\n"
                "    print('OK (skipped=1)')\n"
                "def test_b(self): pass\n"
                "def test_c(self): pass\n"
            )
            suite = write_suite(temp, "nested.py", body)
            code, output = run_driver(temp, [suite], ["--min-executed", "3"])
        self.assertEqual(code, 0, output)
        self.assertIn("3 executed, 0 skipped, 3 collected", output)

    def test_suites_match_the_makefile(self):
        """The driver must run exactly what `make hooks-test` runs, or the matrix tests less.

        Two lists of the same suites drift; this pins them together (HISS-19).
        """
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        target = re.search(r"^hooks-test:\n((?:\t.*\n)+)", makefile, re.MULTILINE)
        self.assertIsNotNone(target, "hooks-test target not found in Makefile")
        declared = re.findall(r"python3 -B (\S+\.py)", target.group(1))
        # The Makefile names suites with slashes; str() of a Path uses the host separator, so on
        # Windows this compared ".config\\lefthook\\..." with ".config/lefthook/..." and failed.
        self.assertEqual([s.as_posix() for s in driver.SUITES], declared)

    def test_failing_test_names_survive_the_tail(self):
        """A failure is named even when later output pushes it out of the printed tail.

        The driver printed only a failing suite's last 25 lines. unittest reports each failure
        block in order and the hook suites print a lefthook banner per case, so an early failure
        was routinely cut off and the log said a suite failed without saying which test.
        """
        with tempfile.TemporaryDirectory() as temp:
            body = (
                "def test_a_fails_early(self): self.fail('early')\n"
                "def test_b_errors(self):\n"
                '    """A docstring replaces the name on the outcome line."""\n'
                "    print('printed before the failure')\n"
                "    raise RuntimeError('boom')\n"
                "def test_c_noisy(self): print('\\n'.join(['noise'] * 60))\n"
            )
            suite = write_suite(temp, "named.py", body)
            code, output = run_driver(temp, [suite], ["--min-executed", "1"])
        self.assertEqual(code, 1, output)
        self.assertIn("failed FAIL test_a_fails_early", output)
        self.assertIn("failed ERROR test_b_errors", output)
        self.assertNotIn("failed FAIL test_c_noisy", output)

    def test_every_failing_case_prints_its_own_traceback(self):
        """Every failure's own block reaches the log, not only the run's last 25 lines.

        A macOS run failed four cases in one suite and published one traceback (#135). The
        mechanism is block count times block length, not noise: unittest's printErrors emits
        every failure block after the last case has run, and run_suite composes
        stdout + stderr, so a case's own prints land ahead of the blocks and can never push
        one out of a tail. Four blocks of roughly eight lines each plus the summary cannot
        fit in 25 lines, and the first one falls out.

        Fail-before measured against origin/main's driver on this very fixture: 'marker
        alpha' absent, bravo, charlie and delta present. With failure_blocks: all four
        present. The earlier fixture here -- two failures and one noisy passing case --
        passed against both drivers and proved only that the function exists.
        """
        with tempfile.TemporaryDirectory() as temp:
            body = (
                "def test_a(self): self.fail('marker alpha')\n"
                "def test_b(self): self.fail('marker bravo')\n"
                "def test_c(self): self.fail('marker charlie')\n"
                "def test_d(self): self.fail('marker delta')\n"
            )
            suite = write_suite(temp, "blocks.py", body)
            code, output = run_driver(temp, [suite], ["--min-executed", "1"])
        self.assertEqual(code, 1, output)
        for marker in (
            "marker alpha",
            "marker bravo",
            "marker charlie",
            "marker delta",
        ):
            self.assertIn(marker, output)
        # Boundary: the blocks are bounded, so a suite that prints nothing parseable still
        # publishes its tail rather than nothing at all.
        self.assertEqual(driver.failure_blocks("no unittest output here"), [])

    def test_failure_blocks_bounds(self):
        """Boundary: both bounds hold at the limit and one past it, in count and in length.

        The two constants are what keeps a noisy suite from burying the log, and neither was
        exercised anywhere in the repository: the case above proves the mechanism at four
        blocks of roughly eight lines, well inside both. A driver that dropped either bound,
        or that kept N-1 or N+1, passes every other case in this file.

        Replayed both directions here: at the limit nothing is dropped, one past it the
        surplus is, and the block that survives is cut to the length bound rather than to the
        whole block.
        """
        rule = "\n" + driver.CASE_RULE + "\n"

        def compose(count):
            return "preamble" + "".join(
                f"{rule}FAIL: case_{n} (m.T.case_{n})\nbody\n" for n in range(count)
            )

        at_limit = driver.failure_blocks(compose(driver.MAX_FAILURE_BLOCKS))
        self.assertEqual(len(at_limit), driver.MAX_FAILURE_BLOCKS)
        self.assertIn(f"case_{driver.MAX_FAILURE_BLOCKS - 1}", at_limit[-1])
        over_limit = driver.failure_blocks(compose(driver.MAX_FAILURE_BLOCKS + 1))
        self.assertEqual(len(over_limit), driver.MAX_FAILURE_BLOCKS)
        self.assertNotIn(f"case_{driver.MAX_FAILURE_BLOCKS}", "\n".join(over_limit))

        def one_block(lines):
            return "preamble" + rule + "\n".join(f"line {n}" for n in range(lines))

        exact = driver.failure_blocks(one_block(driver.MAX_FAILURE_BLOCK_LINES))
        self.assertEqual(len(exact[0].splitlines()), driver.MAX_FAILURE_BLOCK_LINES)
        self.assertIn(f"line {driver.MAX_FAILURE_BLOCK_LINES - 1}", exact[0])
        cut = driver.failure_blocks(one_block(driver.MAX_FAILURE_BLOCK_LINES + 1))
        self.assertEqual(len(cut[0].splitlines()), driver.MAX_FAILURE_BLOCK_LINES)
        self.assertNotIn(f"line {driver.MAX_FAILURE_BLOCK_LINES}", cut[0])
        # Negative: a block is cut at the summary rule, so the run's trailing summary is never
        # counted against either bound.
        summary = (
            "preamble"
            + rule
            + "FAIL: case_z (m.T.case_z)\nbody\n"
            + "-" * 70
            + "\nRan 1 test in 0.1s\n\nFAILED"
        )
        self.assertEqual(
            driver.failure_blocks(summary), ["FAIL: case_z (m.T.case_z)\nbody"]
        )

    def test_passing_suite_names_no_failures(self):
        """Negative: a green suite prints no failure lines, even if its output mentions FAIL."""
        with tempfile.TemporaryDirectory() as temp:
            body = "def test_a(self): print('FAIL: not a unittest block')\n"
            suite = write_suite(temp, "quiet.py", body)
            code, output = run_driver(temp, [suite], ["--min-executed", "1"])
        self.assertEqual(code, 0, output)
        self.assertNotIn("failed ", output)
        # Negative: a suite whose children all exited reports no signal exit.
        self.assertNotIn("signal exits", output)
        self.assertNotIn("::warning", output)


# A child that counts its attempts in the file argv[1] names, prints one line to each stream,
# kills itself with SIGTERM on its first argv[2] attempts and then exits with code argv[3].
STUB_CHILD = textwrap.dedent("""
    import os, signal, sys
    from pathlib import Path
    count = Path(sys.argv[1])
    attempt = len(count.read_text()) + 1 if count.exists() else 1
    count.write_text("x" * attempt)
    print(f"out {attempt}", flush=True)
    print(f"err {attempt}", file=sys.stderr, flush=True)
    if attempt <= int(sys.argv[2]):
        os.kill(os.getpid(), signal.SIGTERM)
    sys.exit(int(sys.argv[3]))
""")
# A child that counts its attempts in the file argv[1] names, echoes its standard input, kills
# itself with SIGTERM on its first attempt and then exits 0 only when standard input was not
# empty: the scope bridge, which reads its payload from standard input, behaves this way.
STDIN_CHILD = textwrap.dedent("""
    import os, signal, sys
    from pathlib import Path
    count = Path(sys.argv[1])
    attempt = len(count.read_text()) + 1 if count.exists() else 1
    count.write_text("x" * attempt)
    data = sys.stdin.read()
    print(f"read {data!r}", flush=True)
    if attempt == 1:
        os.kill(os.getpid(), signal.SIGTERM)
    sys.exit(0 if data else 2)
""")
NO_SIGNAL_EXIT = (
    "Windows ends no process by a signal: os.kill there leaves the signal number "
    "as an ordinary exit code, which run_child returns without a retry"
)
DRIVER_PATH = Path(driver.__file__)
PRINTER_PATH = ROOT / "scripts" / "print_test_output.py"


def stub_argv(directory, crashes, code):
    """Return the argv of one stub child and the file that counts its attempts."""
    counter = Path(directory) / f"attempts-{crashes}-{code}"
    return [
        sys.executable,
        "-B",
        "-c",
        STUB_CHILD,
        str(counter),
        str(crashes),
        str(code),
    ], counter


def attempts(counter):
    return len(counter.read_text()) if counter.exists() else 0


def report_block(outcome):
    """A child report as run_child prints it, for driver cases that need no real crash."""
    return "\n".join(
        [driver.CHILD_REPORT_START, f"  outcome: {outcome}", driver.CHILD_REPORT_END]
    )


class ChildRetry(unittest.TestCase):
    """run_child starts a child again once after a signal and reports both attempts (#809)."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="praetor-child-retry-")
        self.addCleanup(temp.cleanup)
        self.temp = temp.name
        self.python = os.path.realpath(sys.executable)

    def run_stub(self, crashes, code, **options):
        """Run one stub child; return (result or raised error, attempts, captured stderr)."""
        argv, counter = stub_argv(self.temp, crashes, code)
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            try:
                outcome = driver.run_child(
                    argv, capture_output=True, text=True, timeout=60, **options
                )
            except (AssertionError, subprocess.CalledProcessError) as error:
                outcome = error
        return outcome, attempts(counter), stderr.getvalue()

    def assert_reports_both_attempts(self, text, second):
        self.assertIn("attempt 1: killed by SIGTERM (return code -15)", text)
        self.assertIn(f"attempt 2: {second}", text)
        for line in ("out 1", "err 1", "out 2", "err 2"):
            self.assertIn(line, text)
        self.assertIn(f"child: Python launcher, {self.python}, Python 3.", text)
        self.assertIn(f"test: {self.id()}", text)

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_a_child_a_signal_ends_once_passes_on_the_retry_and_both_attempts_are_reported(
        self,
    ):
        result, count, stderr = self.run_stub(crashes=1, code=0)
        self.assertEqual(result.returncode, 0, stderr)
        self.assertEqual(result.stdout, "out 2\n")
        self.assertEqual(count, 2)
        reports = driver.child_reports(stderr)
        self.assertEqual(len(reports), 1, stderr)
        self.assertIn("outcome: the retry exited 0", reports[0])
        self.assert_reports_both_attempts(reports[0], "exited (return code 0)")

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_a_child_a_signal_ends_twice_fails_its_test_with_both_attempts(self):
        error, count, stderr = self.run_stub(crashes=99, code=0)
        self.assertIsInstance(error, driver.ChildCrashed)
        self.assertIsInstance(error, AssertionError)
        self.assertEqual(count, 2, "a crash is retried once, never twice")
        message = str(error)
        self.assertIn("a signal ended both attempts (#809)", message)
        self.assertIn("outcome: a signal ended the retry too", message)
        self.assert_reports_both_attempts(
            message, "killed by SIGTERM (return code -15)"
        )
        # The report reaches the suite's stream once; the failure message carries no markers,
        # so the driver does not repeat it a second time from the traceback.
        self.assertEqual(len(driver.child_reports(stderr)), 1, stderr)
        self.assertEqual(driver.child_reports(message), [])
        # check=True changes nothing: the crash is the failure, not an exit code.
        error, count, _ = self.run_stub(crashes=99, code=1, check=True)
        self.assertIsInstance(error, driver.ChildCrashed)
        self.assertEqual(count, 2)

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_the_retry_sends_the_same_standard_input_again(self):
        counter = Path(self.temp) / "attempts-stdin"
        argv = [sys.executable, "-B", "-c", STDIN_CHILD, str(counter)]
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = driver.run_child(
                argv, input="payload\n", capture_output=True, text=True, timeout=30
            )
        self.assertEqual(attempts(counter), 2, stderr.getvalue())
        self.assertEqual(
            (result.returncode, result.stdout),
            (0, "read 'payload\\n'\n"),
            "the retry must read the same input as the first attempt",
        )

    def test_a_nonzero_exit_without_a_signal_is_returned_at_once(self):
        result, count, stderr = self.run_stub(crashes=0, code=1)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "out 1\n")
        self.assertEqual(count, 1, "an exit is the child's answer and is never retried")
        self.assertEqual(stderr, "")
        error, count, stderr = self.run_stub(crashes=0, code=3, check=True)
        self.assertIsInstance(error, subprocess.CalledProcessError)
        self.assertEqual((error.returncode, count, stderr), (3, 1, ""))
        result, count, stderr = self.run_stub(crashes=0, code=0, check=True)
        self.assertEqual((result.returncode, count, stderr), (0, 1, ""))

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_a_retry_that_exits_nonzero_is_the_answer_and_is_still_reported(self):
        result, count, stderr = self.run_stub(crashes=1, code=2)
        self.assertEqual((result.returncode, count), (2, 2))
        reports = driver.child_reports(stderr)
        self.assertEqual(len(reports), 1, stderr)
        self.assertIn("outcome: the retry exited 2", reports[0])
        self.assert_reports_both_attempts(reports[0], "exited (return code 2)")
        error, count, stderr = self.run_stub(crashes=1, code=4, check=True)
        self.assertIsInstance(error, subprocess.CalledProcessError)
        self.assertEqual(
            (error.returncode, count, len(driver.child_reports(stderr))), (4, 2, 1)
        )

    def test_a_child_without_a_timeout_is_refused_before_it_starts(self):
        argv, counter = stub_argv(self.temp, 0, 0)
        for options in ({}, {"timeout": None}):
            with (
                self.subTest(options=options),
                self.assertRaisesRegex(ValueError, "HISS-02"),
            ):
                driver.run_child(argv, capture_output=True, **options)
        self.assertEqual(attempts(counter), 0)

    def test_signal_names_and_exits(self):
        for code in (None, 0, 1, 255):
            self.assertIsNone(driver.exit_signal(code))
        if os.name == "nt":
            self.assertIsNone(driver.exit_signal(-15))
            return
        self.assertEqual(driver.exit_signal(-15), "SIGTERM")
        self.assertEqual(driver.exit_signal(-11), "SIGSEGV")
        self.assertEqual(driver.exit_signal(-200), "signal 200")

    def test_the_child_is_named_by_kind_resolved_path_and_version(self):
        self.assertRegex(
            driver.child_identity(sys.executable),
            rf"^Python launcher, {re.escape(self.python)}, Python 3\.\d+",
        )
        missing = "praetor-no-such-program"
        self.assertEqual(
            driver.child_identity(missing), f"{missing}, {missing} (not on PATH)"
        )
        shell = shutil.which("sh")
        if shell is not None:
            self.assertTrue(
                driver.child_identity("sh").startswith(
                    f"sh, {os.path.realpath(shell)}, "
                )
            )

    def test_a_child_started_outside_a_test_is_said_to_be(self):
        found = []
        # A thread's stack holds no test frame.
        worker = threading.Thread(
            target=lambda: found.append(driver.calling_test()), daemon=True
        )
        worker.start()
        worker.join(30)
        self.assertEqual(found, ["not started by a test"])
        self.assertEqual(driver.calling_test(), self.id())

    def test_quoted_output_is_bounded_to_its_tail(self):
        self.assertEqual(driver.quoted(None), " (not captured)")
        self.assertEqual(driver.quoted(b""), " (empty)")
        self.assertEqual(driver.quoted(b"a\nb\xff"), "\n      a\n      b�")
        lines = "".join(f"line {n}\n" for n in range(driver.MAX_CHILD_LINES + 1))
        quoted = driver.quoted(lines).splitlines()[1:]
        self.assertEqual(len(quoted), driver.MAX_CHILD_LINES)
        self.assertEqual(quoted[-1].strip(), f"line {driver.MAX_CHILD_LINES}")
        self.assertNotIn("line 0", quoted)
        long = driver.quoted("x" * (driver.MAX_CHILD_OUTPUT + 1))
        self.assertEqual(len(long.strip()), driver.MAX_CHILD_OUTPUT)


class ChildReportsInTheLog(unittest.TestCase):
    """The driver repeats every child report under the suite that printed it, pass or fail."""

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_a_suite_reports_a_pass_after_a_retry_and_a_crash_that_failed(self):
        with tempfile.TemporaryDirectory() as temp:
            once, _ = stub_argv(temp, 1, 0)
            always, _ = stub_argv(temp, 99, 0)
            body = (
                f"def child(self, argv):\n"
                f"    import importlib.util\n"
                f"    spec = importlib.util.spec_from_file_location(\n"
                f"        'd', {str(DRIVER_PATH)!r})\n"
                f"    module = importlib.util.module_from_spec(spec)\n"
                f"    spec.loader.exec_module(module)\n"
                f"    return module.run_child(argv, capture_output=True, timeout=60)\n"
                f"def test_crash_then_pass(self):\n"
                f"    self.assertEqual(self.child({once!r}).returncode, 0)\n"
                f"def test_crash_twice(self):\n"
                f"    self.child({always!r})\n"
            )
            suite = write_suite(temp, "children.py", body)
            code, output = run_driver(temp, [suite], ["--min-executed", "1"])
        self.assertEqual(code, 1, output)
        self.assertIn("failed FAIL test_crash_twice", output)
        self.assertNotIn("failed FAIL test_crash_then_pass", output)
        self.assertIn("signal exits of a child: 2, the first 2 reported below", output)
        self.assertIn("outcome: the retry exited 0", output)
        self.assertIn("outcome: a signal ended the retry too", output)
        self.assertIn("test: __main__.T.test_crash_then_pass", output)
        # One line per argv, whatever the arguments hold: the stub's -c script spans lines.
        self.assertIn("  argv: [", output)
        self.assertIn("\\nimport os, signal, sys\\n", output)
        self.assertIn(
            "::warning title=Self-test child ended by a signal::children.py: 2", output
        )

    def test_a_passing_suite_still_publishes_its_child_reports(self):
        with tempfile.TemporaryDirectory() as temp:
            block = report_block("the retry exited 0")
            body = (
                f"def test_a(self):\n"
                f"    import sys\n"
                f"    print({block!r}, file=sys.stderr)\n"
            )
            suite = write_suite(temp, "retried.py", body)
            code, output = run_driver(temp, [suite], ["--min-executed", "1"])
        self.assertEqual(code, 0, output)
        self.assertIn("[PASS] retried.py", output)
        self.assertIn(block, output)
        self.assertIn(
            "::warning title=Self-test child ended by a signal::retried.py: 1", output
        )

    def test_child_reports_are_bounded(self):
        """Boundary: at the limit every report is printed, one past it the surplus is not."""
        for count in (driver.MAX_CHILD_REPORTS, driver.MAX_CHILD_REPORTS + 1):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as temp:
                blocks = "\n".join(
                    report_block(f"the retry exited {n}") for n in range(count)
                )
                body = (
                    f"def test_a(self):\n"
                    f"    import sys\n"
                    f"    print({blocks!r}, file=sys.stderr)\n"
                )
                suite = write_suite(temp, "many.py", body)
                code, output = run_driver(temp, [suite], ["--min-executed", "1"])
                self.assertEqual(code, 0, output)
                shown = driver.MAX_CHILD_REPORTS
                self.assertIn(
                    f"signal exits of a child: {count}, the first {shown} reported "
                    "below",
                    output,
                )
                self.assertEqual(output.count(driver.CHILD_REPORT_START), shown)
                self.assertIn(f"exited {shown - 1}", output)
                self.assertNotIn(f"exited {shown}\n", output)
        # Negative: an unterminated report is not a report.
        self.assertEqual(
            driver.child_reports(driver.CHILD_REPORT_START + "\n  outcome: x\n"), []
        )


# The self-test suites that start every child through run_child, never directly (#809).
CHILD_SUITES = (Path("scripts/test_checkpoint_hooks.py"),)
DIRECT_START = re.compile(r"\bsubprocess\b|\bos\.(?:system|popen|spawn\w*|exec\w*)\(")
MAX_CHILD_AST_NODES = 100_000
MAX_CHILD_IMPORT_NAMES = 256
SUBPROCESS_START_FUNCTIONS = frozenset({
    "run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput",
})
OS_START_FUNCTIONS = frozenset({
    "system", "popen", "spawnl", "spawnle", "spawnlp", "spawnlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe", "execl", "execle",
    "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
    "posix_spawn", "posix_spawnp", "startfile",
})


def child_ast_nodes(text):
    """Read at most the AST node limit plus one sentinel, refusing oversized trees."""
    nodes = list(itertools.islice(ast.walk(ast.parse(text)), MAX_CHILD_AST_NODES + 1))
    if len(nodes) > MAX_CHILD_AST_NODES:
        raise ValueError("child suite exceeds AST node limit")
    return nodes


def imports_subprocess(node):
    """Inspect import names under a scalar bound, refusing an oversized import."""
    if not isinstance(node, (ast.Import, ast.ImportFrom)):
        return False
    if len(node.names) > MAX_CHILD_IMPORT_NAMES:
        raise ValueError("child suite exceeds import name limit")
    if isinstance(node, ast.ImportFrom):
        return node.module == "subprocess"
    return any(
        alias.name.split(".")[0] == "subprocess"
        for alias in node.names[:MAX_CHILD_IMPORT_NAMES]
    )


def imports_os_starter(node):
    """Recognize OS starter imports under a scalar bound, refusing oversized imports."""
    if not isinstance(node, ast.ImportFrom) or node.module != "os":
        return False
    if len(node.names) > MAX_CHILD_IMPORT_NAMES:
        raise ValueError("child suite exceeds import name limit")
    return any(
        alias.name in OS_START_FUNCTIONS
        or alias.name.startswith(("spawn", "exec"))
        or alias.name == "*"
        for alias in node.names[:MAX_CHILD_IMPORT_NAMES]
    )


def subprocess_callable(node):
    """Recognize process-starting references wherever used, including alias bindings."""
    return (
        isinstance(node, ast.Attribute)
        and node.attr in SUBPROCESS_START_FUNCTIONS
        and bool(DIRECT_START.search(ast.unparse(node) + "("))
    )


def os_callable(node, os_names):
    """Recognize OS process starters on os and its explicit import aliases."""
    return (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id in os_names
        and (node.attr in OS_START_FUNCTIONS or node.attr.startswith(("spawn", "exec")))
    )


def os_import_aliases(node):
    """Collect OS module aliases from one import within the checked name bound."""
    if not isinstance(node, ast.Import):
        return set()
    return {
        alias.asname or alias.name
        for alias in node.names[:MAX_CHILD_IMPORT_NAMES]
        if alias.name == "os"
    }


def direct_child_start(node, os_names):
    """Recognize one process reference, binding or call, allowing any callable AST shape."""
    if subprocess_callable(node) or os_callable(node, os_names):
        return True
    if (
        isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
        and isinstance(node.value, ast.Attribute)
        and DIRECT_START.search(ast.unparse(node.value) + "(")
    ):
        return True
    return isinstance(node, ast.Call) and bool(
        DIRECT_START.search(ast.unparse(node.func) + "(")
    )


def starts_child(text):
    """Find process imports, calls and callback references while allowing a mocked module."""
    nodes = child_ast_nodes(text)
    os_names = {"os"}
    for node in nodes:
        if imports_subprocess(node) or imports_os_starter(node):
            return True
        os_names.update(os_import_aliases(node))
    return any(direct_child_start(node, os_names) for node in nodes)


class ChildSuites(unittest.TestCase):
    def test_os_process_start_references_are_rejected(self):
        """An os process start passed as a callback, partial, alias or binding counts as a direct start."""
        for line in (
            "from os import system",
            "from os import execv as e",
            "from os import *",
            "from os import system as start\nstart(cmd)",
            "from os import getpid, posix_spawn",
            "from os import spawn_custom",
            "from os import exec_custom",
            "executor.submit(os.system, cmd)",
            "threading.Thread(target=os.execv)",
            "functools.partial(os.spawnlp, 0)",
            "import os as o\nexecutor.submit(o.popen, cmd)",
            "start = os.posix_spawn\nexecutor.submit(start, argv)",
            "threading.Thread(target=os.posix_spawnp)",
            "executor.submit(os.startfile, path)",
            "import os as o\nstart: object = o.execve\nthreading.Thread(target=start)",
            "import os as o\nfunctools.partial(start := o.spawnv, 0)",
            "import os as o\no.system(cmd)",
            "executor.submit(os.spawn_custom, argv)",
            "executor.submit(os.exec_custom, argv)",
        ):
            with self.subTest(line=line):
                self.assertTrue(starts_child(line), line)

    def test_os_non_process_references_are_allowed(self):
        """os attributes that start no process, and other modules' system names, are not starts."""
        for line in (
            "from os import getpid",
            "from os import path",
            "from os.path import join",
            "os.path.join(a, b)",
            'os.environ.get("X")',
            "executor.submit(os.getpid)",
            "import os as o\nexecutor.submit(o.getpid)",
            "import other as o\nexecutor.submit(o.system, cmd)",
            "executor.submit(other.os.system, cmd)",
        ):
            with self.subTest(line=line):
                self.assertFalse(starts_child(line), line)

    def test_every_child_of_an_adopting_suite_starts_through_run_child(self):
        """Child test suites invoke child processes through the shared run_child helper."""
        for suite in CHILD_SUITES:
            with self.subTest(suite=suite.as_posix()):
                self.assertIn(suite, driver.SUITES)
                text = (ROOT / suite).read_text(encoding="utf-8")
                self.assertFalse(
                    starts_child(text), "start the child through run_child"
                )
                self.assertIn("run_child = DRIVER.run_child", text)
        # Negative: the pattern finds each way a suite could start a child past the helper.
        for line in (
            "import subprocess",
            "from subprocess import run as start",
            "subprocess.run(argv)",
            "GUARD.subprocess.run(argv)",
            "spawn = GUARD.subprocess.run\nspawn(argv)",
            "spawn: object = GUARD.subprocess.run\nspawn(argv)",
            "os.system('x')",
            "os.execv(path, argv)",
            "os.spawnlp(0, 'sh')",
            "executor.submit(GUARD.subprocess.run, argv)",
            "threading.Thread(target=subprocess.run)",
            "functools.partial(subprocess.Popen, argv)",
            "executor.submit(GUARD.subprocess.check_output, argv)",
            "executor.submit(GUARD.subprocess.call, argv)",
            "executor.submit(GUARD.subprocess.check_call, argv)",
            "executor.submit(GUARD.subprocess.getoutput, command)",
            "executor.submit(GUARD.subprocess.getstatusoutput, command)",
            "spawn = GUARD.subprocess.run\nexecutor.submit(spawn, argv)",
            "spawn: object = GUARD.subprocess.Popen\nthreading.Thread(target=spawn)",
            "spawn = GUARD.subprocess.run\nstart = spawn\nfunctools.partial(start, argv)",
        ):
            with self.subTest(line=line):
                self.assertTrue(starts_child(line), line)
        for line in (
            "result = run_child(argv, timeout=20)",
            'mock.patch.object(GUARD.subprocess, "run", side_effect=error)',
            'mock.patch.object(GUARD.subprocess, "Popen", side_effect=error)',
            "executor.submit(run_child, argv)",
            "threading.Thread(target=run_child)",
            "functools.partial(run_child, argv)",
            "inspect(subprocess.PIPE)",
        ):
            with self.subTest(line=line):
                self.assertFalse(starts_child(line), line)

    def test_child_ast_node_limit_fails_closed(self):
        """The node limit accepts its boundary and rejects one extra node."""
        with mock.patch(__name__ + ".MAX_CHILD_AST_NODES", 2, create=True):
            self.assertFalse(starts_child("pass"))
            with self.assertRaisesRegex(ValueError, "AST node limit"):
                starts_child("pass\npass")

    def test_child_import_name_limit_fails_closed(self):
        """The import limit accepts its boundary and rejects one extra alias."""
        with mock.patch(__name__ + ".MAX_CHILD_IMPORT_NAMES", 2, create=True):
            self.assertFalse(starts_child("import a, b"))
            with self.assertRaisesRegex(ValueError, "import name limit"):
                starts_child("import a, b, subprocess")
            self.assertFalse(
                imports_os_starter(ast.parse("from os import getpid, path").body[0])
            )
            self.assertTrue(
                imports_os_starter(ast.parse("from os import getpid, system").body[0])
            )
            with self.assertRaisesRegex(ValueError, "import name limit"):
                imports_os_starter(
                    ast.parse("from os import getpid, path, system").body[0]
                )


# Rewrites the page's table from its rendering instead of comparing.
UPDATE_TABLE_ENV = "PRAETOR_UPDATE_HOOK_TOOLCHAIN_TABLE"


def runner_commands(log):
    """Return the workflow commands GitHub's runner acts on: it trims a line and honours stop-commands.

    The older form ``##[name]`` counts anywhere in a line.
    """
    commands, token = [], None
    for line in (raw.strip() for raw in log.splitlines()):
        if token is not None:
            token = None if line == f"::{token}::" else token
        elif line.startswith("::stop-commands::"):
            token = line.removeprefix("::stop-commands::")
        elif line.startswith("::") or "##[" in line:
            commands.append(line)
    return commands


class TestOutputIsText(unittest.TestCase):
    """A fixture that prints a workflow command must not annotate the job it runs in."""

    HOLD = "::error title=Gate held%3A review open::check-run read failed"

    def printer(self, *arguments):
        """Run the printer and return (exit code, log with one command of the step after it)."""
        done = driver.run_child(
            [sys.executable, "-B", str(PRINTER_PATH), *arguments],
            capture_output=True,
            encoding="utf-8",
            timeout=60,
        )
        self.assertNotIn(self.HOLD, done.stderr, "the runner reads the second stream too, in no order with the first")
        return done.returncode, done.stdout + "::error::the step's own\n"

    def setUp(self):
        """The signals act as usual in these tests, whatever the caller ignores, as nohup and a background job of a shell do."""
        for name, usual in (("SIGINT", signal.default_int_handler), ("SIGTERM", signal.SIG_DFL), ("SIGHUP", signal.SIG_DFL)):
            number = getattr(signal, name, None)
            if number:
                self.addCleanup(signal.signal, number, signal.signal(number, usual) or signal.SIG_DFL)

    @staticmethod
    @functools.cache
    def loaded():
        """The printer as a module, for what a test replaces in it."""
        spec = importlib.util.spec_from_file_location("print_test_output_under_test", PRINTER_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def printed(self, text, as_command):
        """Print text from a file, or from a command that writes it to both of its streams."""
        with tempfile.TemporaryDirectory() as temp:
            stream = Path(temp) / "run.json"
            stream.write_text(text, encoding="utf-8")
            if not as_command:
                return self.printer(str(stream))
            code = "import sys; [o.write(open(sys.argv[1], encoding='utf-8').read()) for o in (sys.stdout, sys.stderr)]"
            return self.printer("--", sys.executable, "-c", code, str(stream))

    def test_a_planted_command_is_printed_and_not_obeyed(self):
        """The hold annotation inside test output stays readable text, in every form the job may hand it over."""
        event = json.dumps({"Action": "output", "Package": "p", "Output": f"        {self.HOLD}\n"})
        dropped = json.dumps({"Action": "run", "Package": "p", "Output": "not printed"})
        for name, text in {
            "go test event": f"{event}\n{dropped}\n",
            "plain line": f"{self.HOLD}\n",
            "no line end": self.HOLD,
            "its own stop and resume": f"::stop-commands::x\n::x::\n{self.HOLD}\n",
            "broken event": '{"Action": \n' + self.HOLD + "\n",
        }.items():
            for as_command in (False, True):
                with self.subTest(name=name, as_command=as_command):
                    code, log = self.printed(text, as_command)
                    self.assertEqual(code, 0)
                    self.assertIn(self.HOLD, log)
                    self.assertEqual("not printed" in log, as_command and "not printed" in text)
                    self.assertEqual(runner_commands(log), ["::error::the step's own"])

    def test_nothing_a_test_wrote_is_left_out(self):
        """A line that is JSON and no go test event is output of a test, however deep it nests."""
        lines = ['{"level":"error","msg":"disk full"}', '{"Action":"deny","reason":"no grant"}', '{"Action":"fail","reason":"disk full"}', '{"Action":["run"]}', "{}", '{"a":' * 100_000, "last line"]
        for as_command in (False, True):
            code, log = self.printed("\n".join(lines), as_command)
            self.assertEqual((code, [line for line in lines if line not in log]), (0, []))

    def test_the_result_of_the_command_is_the_result(self):
        """The exit code passes through, and commands work again after a failure and after a command that is not there."""
        for code in (0, 1, 3):
            got, log = self.printer("--", sys.executable, "-c", f"print({self.HOLD!r}); raise SystemExit({code})")
            self.assertEqual((got, runner_commands(log)), (code, ["::error::the step's own"]))
        got, log = self.printer("--", str(ROOT / "no-such-command"))
        self.assertEqual((got, runner_commands(log)), (127, ["::error::the step's own"]))
        self.assertIn("did not start", log)

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_a_command_a_signal_ended_fails_the_step(self):
        """A crash is no success: the code is the one a shell gives."""
        got, log = self.printer("--", sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGTERM)")
        self.assertEqual((got, runner_commands(log)), (128 + signal.SIGTERM, ["::error::the step's own"]))

    @unittest.skipUnless(os.name == "nt", "only Windows starts npm through a batch file")
    def test_a_batch_file_is_found_by_its_short_name(self):
        """npm is npm.cmd on Windows, and a start by its short name finds no program."""
        with tempfile.TemporaryDirectory() as temp:
            (Path(temp) / "planted-shim.cmd").write_text("@exit /b 7\r\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"PATH": temp + os.pathsep + os.environ["PATH"]}):
                self.assertEqual(self.printer("--", "planted-shim", "x")[0], 7)

    def test_a_command_that_hangs_is_ended_before_its_step(self):
        """The limit ends the command, fails the step, lets commands work again and lies below every step's own."""
        printer = self.loaded()
        with tempfile.TemporaryDirectory() as temp, open(Path(temp) / "log", "w+", encoding="utf-8") as log:
            with mock.patch.object(printer, "LIMIT_S", 1):
                code = printer.run([sys.executable, "-c", f"import time; print({self.HOLD!r}, flush=True); time.sleep(60)"], log)
            log.seek(0)
            text = log.read()
        self.assertEqual((code, runner_commands(text + "::error::own\n")), (printer.TIMED_OUT, ["::error::own"]))
        self.assertIn("was ended after 1 s", text)
        workflow = (ROOT / ".github/workflows/portability.yml").read_text(encoding="utf-8")
        steps = [step for step in workflow.split("\n      - name: ") if "print_test_output.py -- " in step]
        limits = [int(found) * 60 for step in steps for found in re.findall(r"(?m)^        timeout-minutes: (\d+)$", step)]
        self.assertEqual((len(steps), len(limits)), (8, 2))
        self.assertLess(printer.LIMIT_S, min(limits))

    def test_what_a_hanging_command_started_is_ended_with_it(self):
        """A process the command started writes nothing behind the resume, where its line would be a command again."""
        late = f"import time; time.sleep(4); print({self.HOLD!r}, flush=True)"
        code = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {late!r}]); time.sleep(60)"
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp, open(Path(temp) / "log", "w+", encoding="utf-8") as log:
            with mock.patch.object(self.loaded(), "LIMIT_S", 2):
                self.assertEqual(self.loaded().run([sys.executable, "-c", code], log), 124)
            time.sleep(4)
            log.seek(0)
            self.assertEqual(runner_commands(log.read()), [])

    def test_a_stop_of_the_printer_ends_the_command(self):
        """The command has a process group of its own, so Ctrl-C reaches the printer alone, and the printer passes it on."""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp, open(Path(temp) / "log", "w+", encoding="utf-8") as log:
            started = []

            def interrupted(command, **options):
                process = subprocess.Popen(command, **options)
                started.append((process, process.wait))
                process.wait = mock.Mock(side_effect=[KeyboardInterrupt, None])
                return process

            fake = mock.Mock(wraps=subprocess, Popen=interrupted, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)
            with mock.patch.object(self.loaded(), "subprocess", fake), self.assertRaises(KeyboardInterrupt):
                self.loaded().run([sys.executable, "-c", "import time; time.sleep(60)"], log)
            self.assertNotEqual(started[0][1](timeout=20), 0)

    def ended_by(self, number, command, log, **replaced):
        """Run command with parts of the script replaced; the signal has to end the run the way Python ends for it."""
        before = signal.getsignal(number)
        with contextlib.ExitStack() as stack:
            for name, value in replaced.items():
                stack.enter_context(mock.patch.object(self.loaded(), name, value))
            with self.assertRaises(KeyboardInterrupt if number == signal.SIGINT else SystemExit) as ended:
                self.loaded().run(command, log)
        if number != signal.SIGINT:
            self.assertEqual(ended.exception.code, 128 + number)
        self.assertEqual(signal.getsignal(number), before)

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_a_signal_while_the_command_starts_or_ends_leaves_nothing_behind(self):
        """The command is a process before the script knows it, and it takes a moment to end. A signal then must not cut that short, or be forgotten."""
        started, sleep = [], [sys.executable, "-c", "import time; time.sleep(5)"]

        def starting(*numbers):
            """A subprocess module whose Popen starts the command and then gets these signals before it returns."""
            def start(*arguments, **options):
                """Popen itself."""
                started.append(subprocess.Popen(*arguments, **options))
                for number in numbers:
                    os.kill(os.getpid(), number)
                return started[-1]
            return mock.Mock(wraps=subprocess, Popen=start, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)

        def missing(number):
            """A subprocess module whose Popen gets the signal and finds no program."""
            return mock.Mock(wraps=subprocess, Popen=lambda *_a, **_o: os.kill(os.getpid(), number) or self.no_program(),
                             TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)

        def ending(number):
            """The end of a command that gets the signal before it has ended anything."""
            def end(process):
                """stop_suite itself."""
                os.kill(os.getpid(), number)
                driver.stop_suite(process)
            return end

        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            other = signal.SIGHUP if number == signal.SIGTERM else signal.SIGTERM
            with self.subTest(number=number), tempfile.TemporaryFile("w+") as log:
                self.ended_by(number, sleep, log, subprocess=starting(number, other), stop_suite=ending(other))  # the first one counts
                self.assertEqual(started[-1].poll(), -signal.SIGKILL, "the command lives on")
                self.ended_by(number, sleep, log, subprocess=starting(), stop_suite=ending(number), LIMIT_S=0.2)
                self.assertEqual(started[-1].poll(), -signal.SIGKILL, "the command lives on behind its time limit")
                self.ended_by(number, ["no-such-program"], log, subprocess=missing(number))

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_a_signal_between_the_wait_and_the_end_leaves_nothing_behind(self):
        """The signal comes when the time is up, before the script has ended anything, and in the last moment of a command that leaves a child."""
        driver_end, driver_wait = self.loaded().end, self.loaded().wait
        body = "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)', sys.argv[1]]); time.sleep(float(sys.argv[2]))"

        def end_later(number):
            """The end of a command, with a signal in front of it."""
            def end(process):
                """end, with the signal in front of it."""
                os.kill(os.getpid(), number)
                return driver_end(process)
            return end

        def wait_later(number):
            """The wait for a command, with a signal behind it."""
            def wait(process, signals):
                """wait, with the signal behind it."""
                code = driver_wait(process, signals)
                os.kill(os.getpid(), number)
                return code
            return wait

        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            for name, sleep, replaced in (("time is up", 60, {"end": end_later(number), "LIMIT_S": 1, "GLANCE_S": 1}), ("last moment", 0, {"wait": wait_later(number)})):
                with self.subTest(number=number, name=name), tempfile.TemporaryDirectory() as temp, open(Path(temp) / "log", "w+", encoding="utf-8") as log:
                    self.ended_by(number, [sys.executable, "-c", body, str(Path(temp) / "mark"), str(sleep)], log, **replaced)
                    self.assertEqual(self.with_argument(str(Path(temp) / "mark")), [], "a process of the command lives on")
                    log.seek(0)
                    text = log.read()
                    self.assertRegex(text, r"\n::[0-9a-f]{32}::\n\Z")
                    self.assertEqual("was ended after" in text, name == "time is up")

    @staticmethod
    def with_argument(mark):
        """The processes that have mark among their arguments, a moment after they were ended."""
        time.sleep(0.2)
        listed = subprocess.run(["ps", "-axww", "-o", "pid=,stat=,args="], capture_output=True, text=True, timeout=30, check=True).stdout
        return [line for line in listed.splitlines() if mark in line and line.split()[1][0] != "Z"]

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_the_search_reads_an_argument_behind_eighty_columns(self):
        """A live child is found whatever COLUMNS says; ps on Linux cuts its lines there without -ww, and nothing would ever be left."""
        with tempfile.TemporaryDirectory() as temp:
            mark = str(Path(temp) / ("x" * 100) / "mark")
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)", mark])
            try:
                with mock.patch.dict(os.environ, COLUMNS="80"):
                    self.assertEqual(len(self.with_argument(mark)), 1)
            finally:
                child.kill()
                child.wait(timeout=30)

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_a_signal_while_the_log_is_stopped_waits(self):
        """The handlers stand before the log stops taking commands, so no signal can leave it stopped."""
        class Log:
            """A log that sends a signal when the stop has been written."""

            def __init__(self, stream, number):
                """Wrap the stream and keep the signal for the first stop."""
                self.stream, self.number = stream, number

            def __getattr__(self, name):
                """Everything but write is the stream's own."""
                return getattr(self.stream, name)

            def write(self, text):
                """write itself."""
                self.stream.write(text)
                if text.startswith("::stop-commands::"):
                    os.kill(os.getpid(), self.number)

        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            with self.subTest(number=number), tempfile.TemporaryFile("w+") as stream:
                outside = mock.Mock()
                before = signal.signal(number, outside)
                try:
                    self.ended_by(number, [sys.executable, "-c", "import time; time.sleep(3)"], Log(stream, number))
                finally:
                    signal.signal(number, before)
                outside.assert_not_called()
                stream.seek(0)
                self.assertRegex(stream.read(), r"\n::[0-9a-f]{32}::\n\Z")

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_ctrl_c_stops_the_shell_that_called_the_script(self):
        """A shell goes on behind a command that only returns a code, and stops behind one that died of SIGINT. An ignored signal stays ignored."""
        body = ("import pathlib, sys, time\nbegan, released = map(pathlib.Path, sys.argv[1:])\nbegan.touch()\n"
                "for _ in range(6000):\n    if released.exists(): break\n    time.sleep(0.01)")
        for before, said in (("", ""), ("trap '' INT; ", "WENT-ON 0")):
            with self.subTest(before=before), tempfile.TemporaryDirectory() as temp:
                began, released, log = (Path(temp) / name for name in ("began", "released", "log"))
                call = shlex.join([sys.executable, "-B", str(PRINTER_PATH), "--", sys.executable, "-c", body, str(began), str(released)])
                with open(log, "wb") as out, subprocess.Popen(["bash", "-c", f"{before}{call}; echo WENT-ON $?"], stdout=out, start_new_session=True) as shell:
                    try:
                        limit = time.monotonic() + 30
                        while not began.exists() and time.monotonic() < limit:
                            time.sleep(0.02)
                        # The command waits for the release, so the shell runs for sure when the signal comes, however late that is.
                        self.assertEqual((began.exists(), shell.poll()), (True, None))
                        self.signal_group(shell.pid, signal.SIGINT)
                        if said:
                            released.touch()
                        shell.wait(timeout=30)
                    finally:
                        self.signal_group(shell.pid, signal.SIGKILL)
                text = log.read_text(encoding="utf-8")
                self.assertEqual([line for line in text.splitlines() if "WENT-ON" in line], [said] if said else [])
                self.assertRegex(text, r"\n::[0-9a-f]{32}::\n")

    def signal_group(self, pid, number):
        """Signal the process group of a child that leads its own."""
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1 or pid == os.getpgrp():
            self.fail(f"no process group of its own: {pid!r}")
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pid, number)

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_a_signal_that_the_caller_ignores_ends_nothing(self):
        """nohup and its like stay in force for each of the signals, for this script and for the command."""
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            def start(*arguments, _number=number, **options):
                """Popen, with the signal before it returns."""
                process = subprocess.Popen(*arguments, **options)
                os.kill(os.getpid(), _number)
                return process

            before = signal.signal(number, signal.SIG_IGN)
            fake = mock.Mock(wraps=subprocess, Popen=start, TimeoutExpired=subprocess.TimeoutExpired, SubprocessError=subprocess.SubprocessError)
            command = [sys.executable, "-c", f"import signal; raise SystemExit(5 if signal.getsignal({int(number)}) == signal.SIG_IGN else 6)"]
            try:
                with self.subTest(number=number), tempfile.TemporaryFile("w+") as log, mock.patch.object(self.loaded(), "subprocess", fake):
                    try:
                        code = self.loaded().run(command, log)
                    except (KeyboardInterrupt, SystemExit) as ended:
                        self.fail(f"the ignored signal ended the script: {ended!r}")
                    self.assertEqual(code, 5)
                    self.assertEqual(signal.getsignal(number), signal.SIG_IGN)
            finally:
                signal.signal(number, before)

    @staticmethod
    def no_program():
        """What Popen raises for a program that is not there."""
        raise FileNotFoundError(2, "No such file or directory")

    @unittest.skipIf(os.name == "nt", NO_SIGNAL_EXIT)
    def test_a_signal_to_the_printer_ends_the_command(self):
        """The runner stops a step with SIGTERM. The command ends too, and the log takes workflow commands again."""
        code = "import pathlib, sys, time\nwhile True:\n    pathlib.Path(sys.argv[1]).open('a').write('x'); time.sleep(0.05)"
        for number in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(number=number), tempfile.TemporaryDirectory() as temp:
                beat, log = Path(temp) / "beat", Path(temp) / "log"
                with open(log, "wb") as out, subprocess.Popen(
                        [sys.executable, "-B", str(PRINTER_PATH), "--", sys.executable, "-c", code, str(beat)], stdout=out, stderr=out) as printer:
                    limit = time.monotonic() + 30
                    while not (beat.exists() and beat.stat().st_size) and time.monotonic() < limit:
                        time.sleep(0.05)
                    printer.send_signal(number)
                    self.assertEqual(printer.wait(timeout=30), 128 + number)
                size = beat.stat().st_size
                time.sleep(0.5)
                self.assertEqual((beat.stat().st_size, size > 0), (size, True))
                text = log.read_text(encoding="utf-8")
                self.assertIn(f"\n::{text.partition('::stop-commands::')[2].splitlines()[0]}::\n", text)

    def test_output_is_in_the_log_while_the_command_still_runs(self):
        """A line is there before the command ends, and a child it leaves behind does not hold the step."""
        code = ("import os, subprocess, sys, time; print('FAILED (failures=1)', flush=True);"
                " subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)']);"
                " limit = time.monotonic() + 40\n"
                "while not os.path.exists(sys.argv[1]) and time.monotonic() < limit: time.sleep(0.05)\n"
                "raise SystemExit(1)")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp, ThreadPoolExecutor(1) as pool:
            path, seen = Path(temp) / "log", Path(temp) / "seen"
            with open(path, "wb") as log:
                running = pool.submit(driver.run_child, [sys.executable, "-B", str(PRINTER_PATH), "--", sys.executable, "-c", code, str(seen)],
                                      stdout=log, stderr=log, timeout=60)
                limit = time.monotonic() + 30
                while b"FAILED (failures=1)" not in path.read_bytes() and time.monotonic() < limit:
                    time.sleep(0.05)
                early, runs = path.read_text(encoding="utf-8"), not running.done()
                seen.touch()
                released = time.monotonic()
                done = running.result(timeout=60)
                elapsed = time.monotonic() - released
        self.assertIn("FAILED (failures=1)", early)
        self.assertTrue(runs, "the command had ended before the line was read")
        self.assertEqual(done.returncode, 1, early)
        self.assertLess(elapsed, 15)

    def test_no_two_logs_share_the_token(self):
        """A test that knows the token could end the stop."""
        logs = {self.printer("--", sys.executable, "-c", "pass")[1] for _ in range(2)}
        self.assertEqual(len(logs), 2)

    def test_the_planted_command_would_be_obeyed_without_the_printer(self):
        """The planted line is a workflow command: without the printer the runner would act on it."""
        self.assertEqual(runner_commands(f"   {self.HOLD}\n"), [self.HOLD])

    def test_a_missing_file_or_argument_fails(self):
        """A file that is not there and a call without an argument end with an error, never with empty output."""
        for arguments, code in ((["/nonexistent/run.json"], 1), ([], 2), (["--"], 2), (["a", "b"], 2)):
            done = driver.run_child(
                [sys.executable, "-B", str(PRINTER_PATH), *arguments],
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(done.returncode, code, done.stderr)

    def test_the_driver_keeps_its_own_commands_only(self):
        """A failing suite that prints the hold annotation makes the driver fail and gives the runner no command."""
        with tempfile.TemporaryDirectory() as temp:
            body = f"def test_a(self):\n    self.fail({chr(10) + self.HOLD!r})\n"
            suite = write_suite(temp, "held.py", body)
            code, output = run_driver(temp, [suite], ["--min-executed", "1"])
        self.assertEqual(code, 1, output)
        self.assertIn(self.HOLD, output)
        self.assertEqual(
            runner_commands(output),
            ["::error::harness self-tests failed on this platform: held.py"],
        )

    def test_the_driver_prints_names_reasons_and_child_reports_as_text(self):
        """A skip reason, a failed subtest's name and a child report come from the suite and are no command."""
        old, crash = "##[error]Gate held: review open", report_block(f"\n{self.HOLD}\n")
        with tempfile.TemporaryDirectory() as temp:
            body = (f"def test_skipped(self):\n    self.skipTest({old + ' reason'!r})\n"
                    f"def test_named(self):\n    with self.subTest({old + ' name'!r}):\n        self.fail('x')\n"
                    f"def test_child(self):\n    import sys\n    print({crash!r}, file=sys.stderr)\n")
            code, output = run_driver(temp, [write_suite(temp, "held.py", body)], ["--min-executed", "1"])
        self.assertEqual(code, 1, output)
        for text in ("skipped test_skipped", old + " reason", old + " name", self.HOLD):
            self.assertIn(text, output)
        self.assertEqual([line.split("::")[1] for line in runner_commands(output)],
                         ["warning title=Self-test child ended by a signal", "error"], output)


class HookToolchainTable(unittest.TestCase):
    """The HISS-21 page's tool table is the rendering of the declared list, never prose (#341)."""

    def test_hook_toolchain_table_matches_the_declarations(self):
        page = (ROOT / driver.PAGE).read_text(encoding="utf-8").replace("\r\n", "\n")
        table, before, after = driver.marked_table(page)
        rendered = driver.current_toolchain_table()
        if os.environ.get(UPDATE_TABLE_ENV) == "1":
            (ROOT / driver.PAGE).write_text(
                before + rendered + after, encoding="utf-8", newline="\n"
            )
            return
        self.assertEqual(
            table,
            rendered,
            f"{driver.PAGE.as_posix()} differs from the declared "
            f"hook toolchain; regenerate it with {UPDATE_TABLE_ENV}=1 "
            "python3 -B scripts/test_portability_selftest.py",
        )

    def test_the_table_names_every_declared_tool_once(self):
        # The page carries exactly this rendering (the case above), and the DeclaredPrograms
        # cases of .config/lefthook/scripts/test_hooks.py hold the declarations to what the
        # hook scripts start, so a program a hook starts cannot be missing from the page.
        toolchain = driver.hook_toolchain()
        declared = [*toolchain.RESOLVED, *toolchain.BY_NAME, *toolchain.tool_floors()]
        rows = driver.current_toolchain_table().splitlines()[2:]
        self.assertEqual(
            [re.match(r"\| `([^`]+)` \|", row).group(1) for row in rows], declared
        )
        self.assertEqual(len(declared), len(set(declared)))
        self.assertIn("sh", declared)

    def test_the_workflow_requires_only_declared_tools_and_every_one_a_hook_needs(self):
        toolchain = driver.hook_toolchain()
        asserted = driver.asserted_tools(
            (ROOT / driver.WORKFLOW).read_text(encoding="utf-8")
        )
        declared = [*toolchain.RESOLVED, *toolchain.BY_NAME, *toolchain.tool_floors()]
        self.assertEqual([tool for tool in asserted if tool not in declared], [])
        self.assertEqual(len(asserted), len(set(asserted)))
        # No hook starts without its interpreter, make and the shell that runs every job.
        self.assertEqual(
            [tool for tool in (*toolchain.RESOLVED, "sh") if tool not in asserted], []
        )
        self.assertNotIn(str(ROOT / driver.HOOK_SCRIPTS), sys.path)

    def test_requirements_are_read_from_the_policy_declarations(self):
        class Policy:
            RESOLVED: ClassVar = {
                "python": (("python3",), ("py", "-3")),
                "make": (("make",),),
            }
            PYTHON_FLOOR = "3.10"
            BY_NAME = ("git",)

            @staticmethod
            def tool_floors():
                return {"shellcheck": "0.11.0", "hadolint": None}

        required = driver.declared_requirements(Policy)
        self.assertEqual(
            required,
            {
                "python": "the first of `python3`, `py -3` on `PATH` that states Python 3.10 or newer",
                "make": "the first of `make` on `PATH` that states GNU Make",
                "git": "found on `PATH` under this name",
                "shellcheck": "version 0.11.0 or newer",
                "hadolint": "installed; no version floor",
            },
        )
        self.assertEqual(
            list(required), ["python", "make", "git", "shellcheck", "hadolint"]
        )
        # Every program the real policy resolves has a stated proof.
        self.assertEqual(
            sorted(driver.PROOFS), sorted(driver.hook_toolchain().RESOLVED)
        )

    def test_table_rows_follow_the_requirements_and_the_required_list(self):
        required = {
            "python": "states Python 3.10 or newer",
            "sh": "found on `PATH`",
            "hadolint": "installed; no version floor",
        }
        table = driver.toolchain_table(required, ["python", "sh"])
        self.assertEqual(
            table.splitlines()[2:],
            [
                "| `python` | states Python 3.10 or newer | asserted on every leg |",
                "| `sh` | found on `PATH` | asserted on every leg |",
                "| `hadolint` | installed; no version floor | reported, not asserted |",
            ],
        )
        # Negative: nothing required, so nothing is claimed as asserted.
        self.assertNotIn("asserted on every leg", driver.toolchain_table(required, []))
        # Boundary: no declaration leaves the header alone.
        self.assertEqual(len(driver.toolchain_table({}, ["python"]).splitlines()), 2)

    def test_the_required_list_is_read_from_one_workflow_line(self):
        step = "        env:\n          REQUIRED: python,make,yamllint\n"
        self.assertEqual(driver.asserted_tools(step), ["python", "make", "yamllint"])
        for workflow in (
            "jobs: {}\n",
            step + step,
            "REQUIRED: python\n",
            "          REQUIRED: python make\n",
        ):
            with self.subTest(workflow=workflow), self.assertRaises(ValueError):
                driver.asserted_tools(workflow)

    def test_a_page_without_the_marked_block_is_refused(self):
        block = (
            f"intro\n{driver.TABLE_START}\n| a |\n| b |\n{driver.TABLE_END}\noutro\n"
        )
        table, before, after = driver.marked_table(block)
        self.assertEqual(table, "| a |\n| b |")
        self.assertEqual(before + table + after, block)
        for page in (
            "no markers\n",
            f"{driver.TABLE_START}\n| a |\n",
            f"| a |\n{driver.TABLE_END}\n",
        ):
            with self.subTest(page=page), self.assertRaises(ValueError):
                driver.marked_table(page)


# Where each floor of .config/lefthook/tool-floors.txt takes its version from.
HOOK_LINT_INPUT = ".config/hook-lint/requirements.in"
HOOK_LINT_LOCK = ".config/hook-lint/requirements.txt"
ACTIONLINT_FILE = ".github/actionlint.yaml"
SHELLCHECK_PIN = re.compile(r"^ +SHELLCHECK_VERSION: (\S+)$", re.MULTILINE)
LOCK_PYTHON = re.compile(r"--python-version=(\d+\.\d+)\b")
# Files that would install a linter in this repository: the workflows and the container.
INSTALL_SOURCES = (
    ".github/workflows/*.yml",
    ".devcontainer/devcontainer.json",
    ".devcontainer/Dockerfile.praetor",
)


def floor_gap(toolchain, tool, installed, floors):
    """Return why installed does not meet tool's floor, or "" when it does."""
    floor = floors.get(tool)
    if floor is None:
        return f"{tool} has no floor"
    version = installed.removeprefix("v")
    if re.fullmatch(r"\d+(\.\d+)*", version) is None:
        return f"{tool} version {installed} is not a version"
    if toolchain.below(version, floor):
        return f"{tool} {installed} is below the declared floor {floor}"
    return ""


class HookToolFloorSources(unittest.TestCase):
    """A floor needs a source in this repository, and that source is held to the floor (#343)."""

    def text(self, relative):
        return (ROOT / relative).read_text(encoding="utf-8")

    def test_the_versions_this_repository_installs_meet_the_floors(self):
        toolchain = driver.hook_toolchain()
        floors = toolchain.tool_floors()
        self.assertEqual(
            sorted(floors), ["actionlint", "hadolint", "shellcheck", "yamllint"]
        )
        # The lint lock input is read by the reader the floors file is read by.
        parsed = [
            toolchain.requirement(line)
            for line in self.text(HOOK_LINT_INPUT).splitlines()
        ]
        pins = {
            name: version
            for name, operator, version in filter(None, parsed)
            if operator == "=="
        }
        self.assertEqual(floor_gap(toolchain, "yamllint", pins["yamllint"], floors), "")
        released = SHELLCHECK_PIN.findall(self.text(driver.WORKFLOW))
        self.assertEqual(len(released), 1, released)
        self.assertEqual(floor_gap(toolchain, "shellcheck", released[0], floors), "")
        self.assertIn(f"actionlint v{floors['actionlint']}", self.text(ACTIONLINT_FILE))
        # The interpreter floor is the release the lint lock is compiled for.
        self.assertEqual(
            LOCK_PYTHON.findall(self.text(HOOK_LINT_LOCK)), [toolchain.PYTHON_FLOOR]
        )

    def test_a_linter_without_a_source_has_no_floor(self):
        # Nothing here installs hadolint or names a version of it, so its line declares no
        # floor. Once a file below does, derive the floor from that file.
        floors = driver.hook_toolchain().tool_floors()
        self.assertEqual(
            [tool for tool, floor in floors.items() if floor is None], ["hadolint"]
        )
        named = [
            path.relative_to(ROOT).as_posix()
            for pattern in INSTALL_SOURCES
            for path in sorted(ROOT.glob(pattern))
            if "hadolint" in path.read_text(encoding="utf-8")
        ]
        self.assertEqual(named, [])
        self.assertGreater(len(list(ROOT.glob(INSTALL_SOURCES[0]))), 3)

    def test_floor_gaps_are_named(self):
        toolchain = driver.hook_toolchain()
        floors = {"shellcheck": "0.11.0", "yamllint": "1.38.0", "hadolint": None}
        cases = (
            ("shellcheck", "0.11.0", ""),
            ("shellcheck", "v0.11.0", ""),
            ("yamllint", "1.39.0", ""),
            ("shellcheck", "0.9.0", "below the declared floor 0.11.0"),
            ("yamllint", "1.37.9", "below the declared floor 1.38.0"),
            ("hadolint", "2.14.0", "has no floor"),
            ("actionlint", "1.7.12", "has no floor"),
            ("shellcheck", "stable", "is not a version"),
        )
        for tool, installed, want in cases:
            with self.subTest(tool=tool, installed=installed):
                gap = floor_gap(toolchain, tool, installed, floors)
                self.assertEqual(gap == "", want == "", gap)
                self.assertIn(want, gap)


if __name__ == "__main__":
    unittest.main(verbosity=2)

# SPDX-FileCopyrightText: 2026 lusoris <lusoris@pm.me>
# SPDX-License-Identifier: EUPL-1.2
"""Pre-push hands the existing affected-package calculation to the signed gate."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import checks


class RacePackages(unittest.TestCase):
    def test_go_package_selection(self):
        """Only production imports can carry a change past the importing package."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/scope\n\ngo 1.27\n")
            self.seed_packages(root)
            # Production chain a -> b -> e. Only c's external tests import e.
            # A change in c also reaches b's internal tests, but cannot continue to e.
            for name in ("d", "e", "a/testdata"):
                (root / name).mkdir()
            files = {
                "d/d.go": 'package d\nimport _ "example.test/scope/c"\n',
                "e/e.go": 'package e\nimport _ "example.test/scope/b"\n',
                "c/c_test.go": 'package c_test\nimport _ "example.test/scope/e"\n',
                "b/b_test.go": 'package b\nimport _ "example.test/scope/c"\n',
                "a/a_test.go": 'package a\nimport _ "embed"\n//go:embed fixture.txt\nvar fixture string\n',
                "a/fixture.txt": "fixture",
                "a/external_test.go": 'package a_test\nimport _ "embed"\n'
                                      '//go:embed external.txt\nvar external string\n',
                "a/external.txt": "fixture",
                "a/testdata/input.json": "{}",
                "a/embedded_test.go": "package a\n",
                "a/embedded.go": 'package a\nimport _ "embed"\n'
                                 '//go:embed embedded_test.go\nvar source string\n',
            }
            for name, text in files.items():
                (root / name).write_text(text)
            cases = [
                (["a/a_test.go"], "a"),
                (["a/external_test.go"], "a"),
                (["a/fixture.txt"], "a"),
                (["a/external.txt"], "a"),
                (["a/testdata/input.json"], "a"),
                (["a/embedded_test.go"], "abce"),
                (["a/a.go"], "abce"),
                (["c/c.go"], "bcd"),
                (["a/a_test.go", "c/c.go"], "abcd"),
                (["a/a_test.go", "a/a.go"], "abce"),
                (["a/a.go", "c/c.go"], "abcde"),
                (["a/deleted_test.go"], "abce"),
                (["b/unknown_test.go"], "bce"),
                (["a/a_test.go", "go.mod"], "abcde"),
            ]
            for names, expected in cases:
                with self.subTest(names=names):
                    self.assertEqual(checks.go_packages(root, names, reverse=True),
                                     ["example.test/scope/" + name for name in expected])
            self.assertEqual(checks.go_packages(root, ["a/a.go"]), ["example.test/scope/a"])
            with patch("checks.run", side_effect=checks.HookError("listing failed")), \
                    self.assertRaisesRegex(checks.HookError, "listing failed"):
                checks.go_packages(root, ["a/a_test.go"], reverse=True)
            incomplete = json.dumps({"Dir": str(root / "a"), "ImportPath": "example.test/scope/a",
                                     "TestEmbedPatterns": ["fixture.txt"]}).encode()
            with patch("checks.run", return_value=incomplete), \
                    self.assertRaisesRegex(checks.HookError, "Incomplete Go test embed listing"):
                checks.go_packages(root, ["a/fixture.txt"], reverse=True)

    def test_push_scope_reaches_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "go.mod").write_text("module example.test/scope\n\ngo 1.27\n")
            self.seed_packages(root)
            cases = [(["apps/x/app.ts", "apps/x/App.svelte", "apps/x/app.css", "docs/new.md"], "none"),
                     (["a/a.go"], "example.test/scope/a,example.test/scope/b"),
                     (["a/testdata/input.json"], "example.test/scope/a,example.test/scope/b"),
                     (["a/guide.md"], "example.test/scope/a,example.test/scope/b"),
                     (["a/assets/deleted.json"], "example.test/scope/a,example.test/scope/b"),
                     (["go.mod"], "example.test/scope/a,example.test/scope/b,example.test/scope/c")]
            for names, expected in cases:
                with self.subTest(names=names):
                    self.assert_gate_scope(root, names, expected)

    @staticmethod
    def seed_packages(root):
        """Create an embedding package, its importer and an unrelated package."""
        for name in ("a", "b", "c"):
            (root / name).mkdir()
        (root / "a/assets").mkdir()
        (root / "a/assets/remaining.json").write_text("{}")
        (root / "a/guide.md").write_text("embedded")
        (root / "a/a.go").write_text('package a\nimport "embed"\n'
                                     '//go:embed guide.md assets/*\nvar Data embed.FS\n')
        (root / "b/b.go").write_text('package b\nimport _ "example.test/scope/a"\n')
        (root / "c/c.go").write_text("package c\n")

    def assert_gate_scope(self, root, names, expected):
        actual_run = checks.run
        calls = []
        def process(argv, **kwargs):
            if argv[:2] == ["go", "list"]:
                return actual_run(argv, **kwargs)
            calls.append(argv)
            return json.dumps({"timeout_seconds": 1500}).encode()
        governance = [[*checks.CLI, "audit"]]
        with patch("checks.governance_commands", return_value=governance), \
                patch("checks.parallel"), patch("checks.local_package_patterns", return_value=["./a"]), \
                patch("checks.golangci_lint_command", return_value=["lint"]), \
                patch("checks.run", side_effect=process):
            self.assertTrue(checks.source_checks(root, names))
        launched = next(cmd for cmd in calls if cmd[3:5] == ["gate", "run"])
        self.assertIn("--race-packages=" + expected, launched)
        verify = next(cmd for cmd in calls if cmd[3:5] == ["gate", "verify"])
        self.assertEqual(verify, [*checks.CLI, "gate", "verify", "--path=."])


if __name__ == "__main__":
    unittest.main()

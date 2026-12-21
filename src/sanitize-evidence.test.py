#!/usr/bin/env python3
"""Focused tests for bounded, path-safe failed-check evidence."""

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).with_name("sanitize-evidence.py")
sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location("sanitize_evidence", SOURCE)
SANITIZER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SANITIZER)

MERGE_BASE = "a" * 40


class SafeEvidenceReadTests(unittest.TestCase):
    def test_reads_regular_files_and_rejects_traversal_and_oversize(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "evidence"
            root.mkdir()
            (root / "check.log").write_bytes(b"safe")
            self.assertEqual(
                SANITIZER.read_regular_beneath(str(root), "check.log", 4), b"safe"
            )
            self.assertIsNone(
                SANITIZER.read_regular_beneath(str(root), "../outside.log", 100)
            )
            self.assertIsNone(
                SANITIZER.read_regular_beneath(str(root), "a\\..\\outside.log", 100)
            )
            self.assertIsNone(
                SANITIZER.read_regular_beneath(str(root), "/outside.log", 100)
            )
            self.assertIsNone(
                SANITIZER.read_regular_beneath(str(root), "check.log", 3)
            )

    def test_rejects_symlinks_and_unexpected_file_types(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "evidence"
            outside = Path(temporary) / "outside.log"
            root.mkdir()
            outside.write_text("outside", encoding="utf-8")
            try:
                os.symlink(outside, root / "linked.log")
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation is unavailable")
            self.assertIsNone(
                SANITIZER.read_regular_beneath(str(root), "linked.log", 100)
            )

            if hasattr(os, "mkfifo"):
                os.mkfifo(root / "pipe.log")
                self.assertIsNone(
                    SANITIZER.read_regular_beneath(str(root), "pipe.log", 100)
                )


class FailedCheckSanitizerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.aqa = self.root / "aqa"
        self.aqa.mkdir()
        self.output = self.root / "output"
        self.output.mkdir()

    def tearDown(self):
        self.temporary.cleanup()

    @staticmethod
    def policy(name="standard-regression", command=None):
        return {
            "checks": [
                {
                    "name": name,
                    "category": "test",
                    "required": True,
                    "argv": command or ["npm", "test"],
                    "cwd": None,
                }
            ]
        }

    @staticmethod
    def report(command=None, log="../../outside.log", name="standard-regression"):
        return {
            "rounds": [
                {
                    "index": 1,
                    "checks": [
                        {
                            "name": "git-diff-whitespace",
                            "required": True,
                            "status": "passed",
                        },
                        {
                            "name": name,
                            "category": "test",
                            "required": True,
                            "status": "failed",
                            "argv": command or ["npm", "test"],
                            "exit_code": 1,
                            "duration_seconds": 3.25,
                            "log": log,
                        },
                    ],
                }
            ]
        }

    def test_publishes_policy_bound_command_with_redacted_bounded_logs(self):
        log_dir = self.aqa / "round-01"
        log_dir.mkdir()
        (log_dir / "check-01-standard-regression.log").write_text(
            "not ok 2 - appointment validation\n"
            "Authorization: Bearer " + "A" * 32 + "\n"
            "GITHUB_TOKEN=ghp_" + "B" * 32 + "\n"
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturesegmentlong\n"
            "-----BEGIN PRIVATE KEY-----\nprivate-material\n-----END PRIVATE KEY-----\n"
            "\x1b[31mAssertionError\x1b[0m\n"
            "--- stderr ---\n"
            "password=secret-value-123\n",
            encoding="utf-8",
        )

        count, total = SANITIZER.sanitize_failed_check_diagnostics(
            str(self.aqa),
            self.report(),
            self.policy(),
            str(self.output),
            MERGE_BASE,
            require_root_owner=False,
        )
        self.assertEqual(count, 1)
        self.assertGreater(total, 0)
        output = self.output / "diagnostics" / "round-01" / "standard-regression.json"
        payload = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(payload["command"], ["npm", "test"])
        self.assertEqual(payload["working_directory"], "/tmp/candidate")
        self.assertEqual(payload["exit_status_reported"], 1)
        self.assertEqual(payload["duration_seconds_reported"], 3.25)
        self.assertIn("not ok 2 - appointment validation", payload["stdout"])
        self.assertIn("AssertionError", payload["stdout"])
        self.assertIn("[REDACTED PRIVATE KEY]", payload["stdout"])
        self.assertIn("[REDACTED]", payload["stderr"])
        self.assertNotIn("secret-value-123", output.read_text(encoding="utf-8"))
        self.assertNotIn("ghp_", output.read_text(encoding="utf-8"))
        self.assertNotIn("eyJhbGci", output.read_text(encoding="utf-8"))
        self.assertNotIn("\x1b", output.read_text(encoding="utf-8"))
        self.assertIn("untrusted AQA report and check log", payload["source"])

    def test_ignores_report_paths_and_rejects_symlink_logs(self):
        log_dir = self.aqa / "round-01"
        log_dir.mkdir()
        outside = self.root / "outside.log"
        outside.write_text("must not be read", encoding="utf-8")
        try:
            os.symlink(outside, log_dir / "check-01-standard-regression.log")
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable")

        count, total = SANITIZER.sanitize_failed_check_diagnostics(
            str(self.aqa),
            self.report(log="../../outside.log"),
            self.policy(),
            str(self.output),
            MERGE_BASE,
            require_root_owner=False,
        )
        self.assertEqual((count, total), (0, 0))
        self.assertFalse((self.output / "diagnostics").exists())

    def test_rejects_mismatched_command_and_caps_aggregate_output(self):
        log_dir = self.aqa / "round-01"
        log_dir.mkdir()
        for index, name in enumerate(("first-check", "second-check"), start=1):
            (log_dir / f"check-{index:02d}-{name}.log").write_text("failure\n", encoding="utf-8")
        policy = {
            "checks": [
                {"name": name, "category": "test", "required": True, "argv": ["npm", name], "cwd": None}
                for name in ("first-check", "second-check")
            ]
        }
        records = [
            {"name": "git-diff-whitespace", "required": True, "status": "passed"},
            {"name": "first-check", "category": "test", "required": True, "status": "failed",
             "argv": ["malicious", "command"], "exit_code": 1, "duration_seconds": 1},
            {"name": "second-check", "category": "test", "required": True, "status": "failed",
             "argv": ["npm", "second-check"], "exit_code": 1, "duration_seconds": 1},
        ]
        report = {"rounds": [{"index": 1, "checks": records}]}
        with patch.object(SANITIZER, "MAX_DIAGNOSTIC_TOTAL_BYTES", 800):
            count, total = SANITIZER.sanitize_failed_check_diagnostics(
                str(self.aqa),
                report,
                policy,
                str(self.output),
                MERGE_BASE,
                require_root_owner=False,
            )
        self.assertLessEqual(count, 1)
        self.assertLessEqual(total, 800)
        self.assertFalse((self.output / "diagnostics" / "round-01" / "first-check.json").exists())

    def test_omits_a_single_diagnostic_that_exceeds_the_per_file_limit(self):
        log_dir = self.aqa / "round-01"
        log_dir.mkdir()
        (log_dir / "check-01-standard-regression.log").write_bytes(
            b"x" * (SANITIZER.MAX_DIAGNOSTIC_LOG_BYTES - 128)
        )
        count, total = SANITIZER.sanitize_failed_check_diagnostics(
            str(self.aqa),
            self.report(),
            self.policy(),
            str(self.output),
            MERGE_BASE,
            require_root_owner=False,
        )
        self.assertEqual((count, total), (0, 0))
        self.assertFalse((self.output / "diagnostics").exists())

    def test_rejects_invalid_round_indices(self):
        report = {"rounds": [{"index": "../outside", "checks": []}]}
        count, total = SANITIZER.sanitize_failed_check_diagnostics(
            str(self.aqa),
            report,
            self.policy(),
            str(self.output),
            MERGE_BASE,
            require_root_owner=False,
        )
        self.assertEqual((count, total), (0, 0))


if __name__ == "__main__":
    unittest.main()

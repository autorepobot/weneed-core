# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

"""Exercise macOS test crash summaries with in-memory IPS reports."""

import json
import unittest
from pathlib import Path, PurePosixPath
from unittest.mock import Mock, patch

import macos_test_crashes as crashes


TARGET = PurePosixPath("/Users/runner/work/project/target/x86_64-apple-darwin")
BINARY = "xhttp_packet_response-c011461e782cf9a8"
DEPS = TARGET / "debug/deps" / BINARY
BUILD = TARGET / "debug/build/weneed-runtime/c011461e782cf9a8/out" / BINARY


def report(path: PurePosixPath, bug_type: str = "309") -> bytes:
    header = {"bug_type": bug_type, "incident_id": "private-incident"}
    body = {
        "procPath": str(path),
        "procName": path.name,
        "translated": True,
        "cpuType": "X86-64",
        "exception": {"type": "EXC_CRASH", "signal": "SIGABRT"},
        "faultingThread": 0,
        "threads": [
            {
                "name": "private-thread\n::error::injected",
                "frames": [
                    {"imageIndex": 1, "imageOffset": 16, "symbol": "__NSTaggedDate_new"},
                    {"imageIndex": 0, "imageOffset": 0x1234},
                ],
            },
            {"frames": [{"imageIndex": 0, "imageOffset": 8, "symbol": "unrelated_thread"}]},
        ],
        "usedImages": [
            {"name": path.name, "path": str(path)},
            {"name": "Foundation", "path": "/private/frameworks/Foundation"},
        ],
    }
    return (json.dumps(header) + "\n" + json.dumps(body, indent=2)).encode()


class CrashSummaryTests(unittest.TestCase):
    def test_faulting_thread_zero_with_symbol_and_image_offset(self):
        for path in (BUILD, DEPS):
            with self.subTest(path=path):
                summary = crashes.summarize(report(path), TARGET)
                self.assertIn("translated=True", summary)
                self.assertIn("cpuType=X86-64", summary)
                self.assertIn("SIGABRT", summary)
                self.assertIn("faultingThread=0", summary)
                self.assertIn("Foundation", summary)
                self.assertIn("__NSTaggedDate_new", summary)
                self.assertIn("0x1234", summary)
                self.assertNotIn("unrelated_thread", summary)

    def test_private_fields_and_workflow_commands_are_omitted(self):
        raw = report(DEPS).replace(b"__NSTaggedDate_new", b"bad\\n::error::injected")
        summary = crashes.summarize(raw, TARGET)
        self.assertIn("Foundation", summary)
        for marker in ("/Users/", "/private/", "private-incident", "private-thread", "::error::"):
            self.assertNotIn(marker, summary)

    def test_triggered_thread_and_image_basename_without_symbols(self):
        header, body = report(DEPS).split(b"\n", 1)
        data = json.loads(body)
        del data["faultingThread"]
        data["threads"][0]["triggered"] = True
        del data["threads"][0]["frames"][0]["symbol"]
        del data["usedImages"][1]["name"]
        summary = crashes.summarize(header + b"\n" + json.dumps(data).encode(), TARGET)
        self.assertIn("Foundation + 0x10", summary)
        self.assertNotIn("/private/", summary)

    def test_rejects_unrelated_paths_and_report_types(self):
        for name in ("aarch64-apple-darwin", TARGET.name + "-other"):
            with self.subTest(name=name):
                path = TARGET.parent / name / "debug/deps" / BINARY
                self.assertEqual(crashes.summarize(report(path), TARGET), "")
        self.assertEqual(crashes.summarize(report(DEPS, bug_type="210"), TARGET), "")
        self.assertEqual(crashes.summarize(report(TARGET / "debug/other" / BINARY), TARGET), "")
        self.assertEqual(crashes.summarize(report(DEPS.parent / "../deps" / BINARY), TARGET), "")

    def test_masked_path_requires_a_matching_local_binary(self):
        masked = PurePosixPath("/Users/USER/*") / BINARY
        other = PurePosixPath("/Users/USER/*/target/aarch64-apple-darwin/*") / BINARY
        with patch.object(Path, "glob", return_value=[Path(BUILD)]):
            with patch.object(Path, "is_file", return_value=True):
                self.assertIn(BINARY, crashes.summarize(report(masked), TARGET))
                self.assertEqual(crashes.summarize(report(other), TARGET), "")
            with patch.object(Path, "is_file", return_value=False):
                self.assertEqual(crashes.summarize(report(masked), TARGET), "")

    def test_partial_report_can_be_retried(self):
        directory = Mock()
        directory.glob.return_value = [Path("test.ips")]
        reads = [(11, report(DEPS)[:-1]), (12, report(DEPS))]
        with patch.object(crashes, "read_report", side_effect=reads), patch.object(
            crashes.time, "sleep"
        ) as sleep:
            self.assertIn(BINARY, crashes.collect(directory, TARGET, 10))
            sleep.assert_called_once()

    def test_only_reads_files_modified_since_tests_started(self):
        path = Path(__file__)
        stamp = path.stat().st_mtime_ns
        self.assertEqual(crashes.read_report(path, stamp + 1), (0, b""))
        self.assertEqual(crashes.read_report(path, stamp), (stamp, path.read_bytes()))

    def test_timeout_reports_missing_and_incomplete_diagnostics(self):
        directory = Mock()
        directory.glob.return_value = []
        self.assertIn("No matching", crashes.collect(directory, TARGET, 10, timeout=0))
        directory.glob.return_value = [Path("bad.ips")]
        with patch.object(crashes, "read_report", return_value=(11, b"{")):
            self.assertIn("incomplete", crashes.collect(directory, TARGET, 10, timeout=0))


if __name__ == "__main__":
    unittest.main()

# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

"""Print only the crashing thread of a macOS Cargo test from this CI run."""

import json
import os
import re
import stat
import time
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

MAX_REPORT_BYTES = 16 * 1024 * 1024
MAX_FRAMES = 256
MAX_SYMBOL_CHARS = 256


def cargo_test_name(path: str, target: PurePosixPath) -> str:
    """Match Cargo's hashed test executables, including redacted macOS paths."""
    proc = PurePosixPath(path)
    if ".." in proc.parts or not re.fullmatch(r"[\w-]+-[0-9a-f]{16}", proc.name, re.ASCII):
        return ""
    debug = target / "debug"
    if proc.is_relative_to(debug):
        folder = proc.parent.relative_to(debug).as_posix()
        if re.fullmatch(r"deps|build/[\w.-]+/[0-9a-f]{16}/out", folder, re.ASCII):
            return proc.name

    # macOS may replace the home directory and intervening path with /Users/USER/*.
    # Require all visible components to match a binary built for this target.
    if path.startswith("/Users/USER/") and not any(c in path for c in "?[]"):
        pattern = path.replace("/Users/USER/", "/Users/*/", 1)
        for folder in ("deps", "build/*/*/out"):
            for binary in Path(debug).glob(f"{folder}/{proc.name}"):
                if fnmatchcase(binary.as_posix(), pattern) and binary.is_file():
                    return proc.name
    return ""


def label(value: object) -> str:
    """Omit paths, control characters and workflow commands in free-form fields."""
    if isinstance(value, str) and re.fullmatch(r"[\w.$:+<>\[\]()~ -]{1,256}", value, re.ASCII):
        return value
    return "?"


def symbol_label(value: object) -> str:
    """Allow C++ and Rust frame symbols while rejecting paths and control characters."""
    if not isinstance(value, str) or not re.fullmatch(
        r"[\w.$:+<>\[\](){},&*~ -]+", value, re.ASCII
    ):
        return "?"
    if len(value) > MAX_SYMBOL_CHARS:
        return f"{value[:MAX_SYMBOL_CHARS]}..."
    return value


def entry(items: object, index: object) -> dict:
    if isinstance(items, list) and type(index) is int and 0 <= index < len(items):
        if isinstance(items[index], dict):
            return items[index]
    return {}


def summarize(raw: bytes, target: PurePosixPath) -> str:
    """Crash IPS files have a one-line metadata object followed by a JSON body."""
    header, _, body = raw.partition(b"\n")
    metadata = json.loads(header)
    if not isinstance(metadata, dict) or str(metadata.get("bug_type")) != "309":
        return ""
    report = json.loads(body)
    if not isinstance(report, dict) or not isinstance(report.get("procPath"), str):
        return ""
    binary = cargo_test_name(report["procPath"], target)
    if not binary:
        return ""

    exception = report.get("exception")
    if not isinstance(exception, dict):
        exception = {}
    translated = report.get("translated")
    threads = report.get("threads")
    fault = report.get("faultingThread")
    if fault is None and isinstance(threads, list):
        for index, item in enumerate(threads):
            if isinstance(item, dict) and item.get("triggered") is True:
                fault = index
                break
    thread = entry(threads, fault)
    lines = [
        f"macOS test crash in {binary}",
        f"cpuType={label(report.get('cpuType'))} "
        f"translated={translated if isinstance(translated, bool) else '?'} "
        f"exception={label(exception.get('type'))} signal={label(exception.get('signal'))} "
        f"faultingThread={fault if thread else '?'}",
    ]
    frames = thread.get("frames")
    if not isinstance(frames, list) or not frames:
        lines.append("No crashing thread frames available.")
        return "\n".join(lines)
    for number, frame in enumerate(frames[:MAX_FRAMES]):
        if not isinstance(frame, dict):
            continue
        image = entry(report.get("usedImages"), frame.get("imageIndex"))
        offset = frame.get("imageOffset")
        address = hex(offset) if type(offset) is int and 0 <= offset < 2**64 else "?"
        module = image.get("name")
        if not module and isinstance(image.get("path"), str):
            module = PurePosixPath(image["path"]).name
        lines.append(f"  #{number} {label(module)} + {address} {symbol_label(frame.get('symbol'))}")
    if len(frames) > MAX_FRAMES:
        lines.append(f"Stack truncated after {MAX_FRAMES} frames.")
    return "\n".join(lines)


def read_report(path: Path, started_ns: int) -> tuple[int, bytes]:
    # Inspect the same open file that we read, even if ReportCrash replaces it.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mtime_ns < started_ns:
            return 0, b""
        raw = source.read(MAX_REPORT_BYTES + 1)
        if len(raw) > MAX_REPORT_BYTES:
            raise ValueError("Crash report exceeds the size limit")
        return info.st_mtime_ns, raw


def collect(directory: Path, target: PurePosixPath, started_ns: int, timeout: float = 30) -> str:
    # Compare filesystem timestamps to the test start, but bound retries by elapsed time.
    deadline = time.monotonic() + timeout
    while True:
        incomplete = False
        latest = 0
        result = ""
        for path in directory.glob("*.ips"):
            try:
                modified, raw = read_report(path, started_ns)
                if modified <= latest:
                    continue
                summary = summarize(raw, target)
                if summary:
                    latest, result = modified, summary
            except (OSError, ValueError, RecursionError):
                # ReportCrash can still be writing the JSON body.
                incomplete = True
        if result:
            return result
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            reason = " Some reports were incomplete, oversized or unreadable." if incomplete else ""
            return f"No matching macOS test crash report within {timeout:g}s.{reason}"
        time.sleep(min(0.5, remaining))


if __name__ == "__main__":
    start = os.environ.get("TEST_STARTED_NS", "")
    if start.isdecimal():
        reports = Path.home() / "Library/Logs/DiagnosticReports"
        print(collect(reports, Path.cwd() / "target" / os.environ["TARGET"], int(start)))
    else:
        print("Skipping crash diagnostics because the test start timestamp is unavailable.")

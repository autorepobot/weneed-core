#!/usr/bin/env python3
# Copyright 2012 The Go Authors. All rights reserved.
# SPDX-FileCopyrightText: 2012 The Go Authors
# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

"""Synchronize and verify the Mozilla Public Suffix List (PSL) compact static Trie
table (`crates/weneed-runtime/src/outbound_group/psl_table.rs`) against
`tools/data/public_suffix_list.dat` and `tools/data/public_suffix_list.meta.json`.

Pure Python 3 standard library only (zero third-party dependencies).

Examples:
  # Exercise label validation and PSL syntax without reading or writing files:
  python tools/sync_psl.py --self-test

  # Offline zero-network check (default mode; verifies SHA-256 + generated .rs):
  python tools/sync_psl.py --check
  python tools/sync_psl.py

  # Fetch latest official Mozilla PSL + test_psl.txt and regenerate psl_table.rs:
  python tools/sync_psl.py --update

  # Pin a specific upstream publicsuffix/list commit:
  python tools/sync_psl.py --update --commit <sha>

  # Fully offline regeneration or check from a local .dat file:
  python tools/sync_psl.py --local-file /path/to/public_suffix_list.dat
  python tools/sync_psl.py --local-file /path/to/public_suffix_list.dat --check
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import hashlib
import json
from pathlib import Path
import re
from string import ascii_letters, digits
import sys
import unicodedata
import urllib.error
import urllib.request


GITHUB_REPO_URL = "https://github.com/publicsuffix/list"
GITHUB_API_COMMITS_URL = (
    "https://api.github.com/repos/publicsuffix/list/commits"
    "?path=public_suffix_list.dat&per_page=1"
)
GITHUB_API_COMMIT_BASE = "https://api.github.com/repos/publicsuffix/list/commits"
GITHUB_RAW_BASE = "https://raw.githubusercontent.com/publicsuffix/list"
PUBLICSUFFIX_ORG_DAT_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
USER_AGENT = "weneed-sync-psl/1.0"

DEFAULT_DATA_DIR_REL = Path("tools/data")
DEFAULT_DAT_NAME = "public_suffix_list.dat"
DEFAULT_META_NAME = "public_suffix_list.meta.json"
DEFAULT_TEST_PSL_NAME = "test_psl.txt"
DEFAULT_OUTPUT_REL = Path("crates/weneed-runtime/src/outbound_group/psl_table.rs")

# Compact u32 node bit layout (LSB -> MSB):
#   [ 6 bits:  0.. 6] text_len     (1..=63; RFC 1035 max DNS label length)
#   [17 bits:  6..23] text_offset  (0..=131_071)
#   [ 2 bits: 23..25] rule_kind    (0=None, 1=Normal, 2=Exception)
#   [ 1 bit : 25..26] rule_icann   (0=Private, 1=ICANN)
#   [ 2 bits: 26..28] wild_scope   (0=None, 1=ICANN leaf wildcard, 2=Private leaf wildcard)
#   [ 1 bit : 28..29] has_children (0=leaf, 1=present in CHILD_PARENTS)
#   [ 3 bits: 29..32] reserved (0)
NODE_TEXT_LEN_BITS = 6
NODE_TEXT_OFFSET_BITS = 17
NODE_RULE_KIND_BITS = 2
NODE_RULE_ICANN_BITS = 1
NODE_WILD_SCOPE_BITS = 2
NODE_HAS_CHILDREN_BITS = 1

NODE_TEXT_LEN_MASK = (1 << NODE_TEXT_LEN_BITS) - 1
NODE_TEXT_OFFSET_SHIFT = NODE_TEXT_LEN_BITS
NODE_TEXT_OFFSET_MASK = (1 << NODE_TEXT_OFFSET_BITS) - 1
NODE_RULE_KIND_SHIFT = NODE_TEXT_OFFSET_SHIFT + NODE_TEXT_OFFSET_BITS
NODE_RULE_KIND_MASK = (1 << NODE_RULE_KIND_BITS) - 1
NODE_RULE_ICANN_SHIFT = NODE_RULE_KIND_SHIFT + NODE_RULE_KIND_BITS
NODE_WILD_SCOPE_SHIFT = NODE_RULE_ICANN_SHIFT + NODE_RULE_ICANN_BITS
NODE_WILD_SCOPE_MASK = (1 << NODE_WILD_SCOPE_BITS) - 1
NODE_HAS_CHILDREN_SHIFT = NODE_WILD_SCOPE_SHIFT + NODE_WILD_SCOPE_BITS

RULE_NONE = 0
RULE_NORMAL = 1
RULE_EXCEPTION = 2

WILD_NONE = 0
WILD_ICANN = 1
WILD_PRIVATE = 2

# Map only fullwidth hostname letters, digits and hyphen, not PSL syntax.
FULLWIDTH_LDH = str.maketrans({ord(ch) + 0xFEE0: ch for ch in ascii_letters + digits + "-"})
VALID_ASCII_LABEL_RE = re.compile(r"[a-z0-9-]{1,63}")
MAX_U16_NODES = 0xFFFF


@dataclasses.dataclass(frozen=True)
class ParsedRule:
    raw: str
    ascii_labels: tuple[str, ...]
    is_icann: bool
    is_exception: bool
    is_non_ascii: bool


@dataclasses.dataclass
class TrieNode:
    label: str = ""
    rule_kind: int = RULE_NONE
    rule_icann: bool = False
    wild_scope: int = WILD_NONE
    children: dict[str, TrieNode] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class EncodedTable:
    text: bytes
    nodes: list[int]
    child_parents: list[int]
    child_offsets: list[int]
    num_tld: int
    max_label_len: int
    max_depth: int

    @property
    def text_bytes(self) -> int:
        return len(self.text)

    @property
    def nodes_bytes(self) -> int:
        return len(self.nodes) * 4

    @property
    def child_parents_bytes(self) -> int:
        return len(self.child_parents) * 2

    @property
    def child_offsets_bytes(self) -> int:
        return len(self.child_offsets) * 2

    @property
    def total_static_bytes(self) -> int:
        return (
            self.text_bytes
            + self.nodes_bytes
            + self.child_parents_bytes
            + self.child_offsets_bytes
        )


@dataclasses.dataclass(frozen=True)
class RuleCounts:
    icann: int
    private: int
    total: int
    icann_wildcards: int
    private_wildcards: int
    icann_exceptions: int
    private_exceptions: int
    non_ascii: int

    def to_dict(self) -> dict[str, int]:
        return dataclasses.asdict(self)


def normalize_lf_bytes(raw: bytes) -> bytes:
    """Normalize CRLF/CR line endings to pure LF bytes."""
    return raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ensure_pure_lf(data: bytes, label: str) -> None:
    if b"\r" in data:
        raise ValueError(f"{label} contains CR/CRLF bytes; pure LF is required")


def http_get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def resolve_upstream_commit(pinned_commit: str | None) -> tuple[str, str]:
    """Resolve upstream publicsuffix/list commit SHA and UTC commit date (YYYY-MM-DD)."""
    if pinned_commit:
        sha = pinned_commit.strip()
        if not re.fullmatch(r"[0-9a-fA-F]{7,40}", sha):
            raise ValueError(f"invalid upstream commit SHA: {sha!r}")
        sha = sha.lower()
        try:
            raw = http_get(f"{GITHUB_API_COMMIT_BASE}/{sha}")
            obj = json.loads(raw.decode("utf-8"))
            full_sha = str(obj.get("sha", sha)).lower()
            iso_date = str(obj.get("commit", {}).get("committer", {}).get("date", ""))
            commit_date = iso_date[:10] if re.match(r"^\d{4}-\d{2}-\d{2}", iso_date) else "unknown"
            return full_sha, commit_date
        except Exception:
            return sha, "unknown"

    raw = http_get(GITHUB_API_COMMITS_URL)
    commits = json.loads(raw.decode("utf-8"))
    if not isinstance(commits, list) or not commits:
        raise RuntimeError(f"unexpected empty response from {GITHUB_API_COMMITS_URL}")
    sha = str(commits[0]["sha"]).lower()
    iso_date = str(commits[0]["commit"]["committer"]["date"])
    if not re.match(r"^\d{4}-\d{2}-\d{2}", iso_date):
        raise RuntimeError(f"unexpected commit date from GitHub API: {iso_date!r}")
    return sha, iso_date[:10]


def fetch_upstream_files(
    pinned_commit: str | None,
) -> tuple[str, str, bytes, str, bytes, str]:
    """Fetch public_suffix_list.dat and tests/test_psl.txt from upstream.

    Returns:
      (commit_sha, commit_date, dat_bytes_lf, dat_url, test_psl_bytes_lf, test_psl_url)
    """
    commit_sha, commit_date = resolve_upstream_commit(pinned_commit)

    dat_primary_url = f"{GITHUB_RAW_BASE}/{commit_sha}/public_suffix_list.dat"
    dat_url = dat_primary_url
    try:
        dat_raw = http_get(dat_primary_url)
    except (urllib.error.URLError, TimeoutError, OSError):
        if pinned_commit is not None:
            raise
        dat_url = PUBLICSUFFIX_ORG_DAT_URL
        dat_raw = http_get(PUBLICSUFFIX_ORG_DAT_URL)

    test_primary_url = f"{GITHUB_RAW_BASE}/{commit_sha}/tests/test_psl.txt"
    test_url = test_primary_url
    try:
        test_raw = http_get(test_primary_url)
    except (urllib.error.URLError, TimeoutError, OSError):
        if pinned_commit is not None:
            raise
        test_url = f"{GITHUB_RAW_BASE}/main/tests/test_psl.txt"
        test_raw = http_get(test_url)

    dat_bytes = normalize_lf_bytes(dat_raw)
    test_bytes = normalize_lf_bytes(test_raw)
    return commit_sha, commit_date, dat_bytes, dat_url, test_bytes, test_url


def decode_psl_alabel(label: str) -> str:
    """Decode an existing xn-- label without silently repairing its payload."""
    if not VALID_ASCII_LABEL_RE.fullmatch(label) or len(label) == 4:
        raise ValueError(f"invalid Punycode label {label!r}")
    try:
        decoded = label[4:].encode("ascii").decode("punycode")
    except UnicodeError as exc:
        raise ValueError(f"invalid Punycode payload in {label!r}") from exc
    if decoded.isascii() or decoded != unicodedata.normalize("NFC", decoded.lower()):
        raise ValueError(f"expected a non-ASCII, lowercase NFC payload in {label!r}")
    return decoded


def validate_psl_label(label: str) -> None:
    """Check normalized code points before Punycode can hide invalid positions."""
    if not label or len(label) > 63:
        raise ValueError("PSL label length must be between 1 and 63 before encoding")
    if label.startswith("-") or label.endswith("-") or label[2:4] == "--":
        raise ValueError(f"invalid hyphen placement in PSL label {label!r}")
    if unicodedata.category(label[0]).startswith("M"):
        raise ValueError(f"leading combining mark in PSL label {label!r}")
    for ch in label:
        if (
            (ch.isascii() and not (ch.isalnum() or ch == "-"))
            or "\uff01" <= ch <= "\uff5e"
            or ch in "\u3002\uff61\ufffd"
            or ch.isspace()
            or unicodedata.category(ch) in {"Cc", "Cs", "Co"}
        ):
            raise ValueError(f"invalid code point U+{ord(ch):04X} in PSL label {label!r}")


def uts46_label_to_ascii(label: str) -> str:
    """Convert a PSL label to lowercase ASCII with a subset of UTS #46 mappings.

    Does NOT use Python's `encode("idna")` (IDNA 2003), which diverges from
    UTS#46 non-transitional processing on code points such as `ß` (U+00DF) and
    final sigma `ς` (U+03C2).
    """
    if label == "*":
        return "*"
    # Lowercase without case folding to preserve non-transitional deviation characters.
    mapped = unicodedata.normalize("NFC", label.translate(FULLWIDTH_LDH).lower())
    is_alabel = mapped.startswith("xn--")
    normalized = decode_psl_alabel(mapped) if is_alabel else mapped
    validate_psl_label(normalized)
    ascii_label = normalized
    if not normalized.isascii():
        ascii_label = "xn--" + normalized.encode("punycode").decode("ascii").lower()
    if is_alabel and ascii_label != mapped:
        raise ValueError(f"non-canonical Punycode label {label!r}")
    if not VALID_ASCII_LABEL_RE.fullmatch(ascii_label):
        raise ValueError(
            f"PSL label {label!r} normalized to invalid ASCII label {ascii_label!r}"
        )
    return ascii_label


def parse_psl_dat(dat_text: str) -> tuple[list[ParsedRule], RuleCounts]:
    """Parse official Mozilla public_suffix_list.dat into ICANN & Private rules."""
    if "Mozilla Public" not in dat_text or "MPL/2.0" not in dat_text:
        raise ValueError("public_suffix_list.dat is missing expected MPL-2.0 header")

    section: str | None = None
    saw_icann_begin = False
    saw_icann_end = False
    saw_private_begin = False
    saw_private_end = False

    rules: list[ParsedRule] = []
    seen_keys: set[tuple[tuple[str, ...], bool]] = set()
    icann_count = 0
    private_count = 0
    icann_wildcards = 0
    private_wildcards = 0
    icann_exceptions = 0
    private_exceptions = 0
    non_ascii_count = 0

    for line_no, raw_line in enumerate(dat_text.splitlines(), start=1):
        line = raw_line.strip()
        if "===BEGIN ICANN DOMAINS===" in line:
            if saw_icann_begin:
                raise ValueError(f"duplicate BEGIN ICANN DOMAINS at line {line_no}")
            saw_icann_begin = True
            section = "icann"
            continue
        if "===END ICANN DOMAINS===" in line:
            if section != "icann":
                raise ValueError(f"unexpected END ICANN DOMAINS at line {line_no}")
            saw_icann_end = True
            section = None
            continue
        if "===BEGIN PRIVATE DOMAINS===" in line:
            if saw_private_begin:
                raise ValueError(f"duplicate BEGIN PRIVATE DOMAINS at line {line_no}")
            saw_private_begin = True
            section = "private"
            continue
        if "===END PRIVATE DOMAINS===" in line:
            if section != "private":
                raise ValueError(f"unexpected END PRIVATE DOMAINS at line {line_no}")
            saw_private_end = True
            section = None
            continue
        if not line or line.startswith("//"):
            continue
        if section is None:
            raise ValueError(
                f"PSL rule outside ICANN/PRIVATE sections at line {line_no}: {line!r}"
            )

        # Strip optional inline whitespace/comments per PSL format spec (each rule
        # ends at the first whitespace character).
        rule_token = line.split()[0]
        is_exception = rule_token.startswith("!")
        body = rule_token[1:] if is_exception else rule_token
        if "!" in body:
            raise ValueError(f"misplaced '!' in PSL rule at line {line_no}: {rule_token!r}")
        if body.startswith(".") or body.endswith(".") or ".." in body:
            raise ValueError(f"empty label in PSL rule at line {line_no}: {rule_token!r}")

        raw_labels = body.split(".")
        if is_exception and len(raw_labels) < 2:
            raise ValueError(
                f"single-label exception rule at line {line_no}: {rule_token!r}"
            )

        try:
            ascii_labels = tuple(uts46_label_to_ascii(lbl) for lbl in raw_labels)
        except ValueError as exc:
            raise ValueError(f"invalid PSL rule at line {line_no}: {rule_token!r}: {exc}") from exc
        dedup_key = (ascii_labels, is_exception)
        if dedup_key in seen_keys:
            raise ValueError(
                f"duplicate PSL rule at line {line_no}: {rule_token!r} -> {ascii_labels}"
            )
        seen_keys.add(dedup_key)

        is_icann = section == "icann"
        is_non_ascii = not rule_token.isascii()
        has_wildcard = "*" in ascii_labels

        if is_icann:
            icann_count += 1
            if has_wildcard:
                icann_wildcards += 1
            if is_exception:
                icann_exceptions += 1
        else:
            private_count += 1
            if has_wildcard:
                private_wildcards += 1
            if is_exception:
                private_exceptions += 1
        if is_non_ascii:
            non_ascii_count += 1

        rules.append(
            ParsedRule(
                raw=rule_token,
                ascii_labels=ascii_labels,
                is_icann=is_icann,
                is_exception=is_exception,
                is_non_ascii=is_non_ascii,
            )
        )

    if not (saw_icann_begin and saw_icann_end and saw_private_begin and saw_private_end):
        raise ValueError(
            "public_suffix_list.dat is missing required ICANN/PRIVATE section markers"
        )
    if not rules:
        raise ValueError("parsed 0 rules from public_suffix_list.dat")

    counts = RuleCounts(
        icann=icann_count,
        private=private_count,
        total=len(rules),
        icann_wildcards=icann_wildcards,
        private_wildcards=private_wildcards,
        icann_exceptions=icann_exceptions,
        private_exceptions=private_exceptions,
        non_ascii=non_ascii_count,
    )
    return rules, counts


def build_trie(rules: list[ParsedRule]) -> tuple[TrieNode, set[str], int]:
    """Build reversed-label Trie from parsed PSL rules.

    Leading-only wildcards (`*.a.b` where `a.b` contains no `*` and is not an
    exception) are encoded compactly via `wild_scope` on the parent node (`a.b`).
    Any non-leading wildcard (e.g. `a.*.b`, `*.*.b`) or wildcard exception keeps
    `"*"` as an explicit child node so arbitrary multi-level wildcards work
    identically to the official Mozilla PSL algorithm.
    """
    root = TrieNode()
    labels_set: set[str] = set()
    max_depth = 0

    for rule in rules:
        max_depth = max(max_depth, len(rule.ascii_labels))
        is_leaf_leading_wildcard = (
            not rule.is_exception
            and len(rule.ascii_labels) >= 2
            and rule.ascii_labels[0] == "*"
            and "*" not in rule.ascii_labels[1:]
        )

        path = (
            tuple(reversed(rule.ascii_labels[1:]))
            if is_leaf_leading_wildcard
            else tuple(reversed(rule.ascii_labels))
        )

        cur = root
        for label in path:
            labels_set.add(label)
            child = cur.children.get(label)
            if child is None:
                child = TrieNode(label=label)
                cur.children[label] = child
            cur = child

        if is_leaf_leading_wildcard:
            desired_wild = WILD_ICANN if rule.is_icann else WILD_PRIVATE
            if cur.wild_scope != WILD_NONE and cur.wild_scope != desired_wild:
                raise ValueError(
                    f"conflicting ICANN/Private wildcards on node {path!r}: {rule.raw!r}"
                )
            cur.wild_scope = desired_wild
        else:
            desired_kind = RULE_EXCEPTION if rule.is_exception else RULE_NORMAL
            if cur.rule_kind != RULE_NONE:
                raise ValueError(
                    f"conflicting rules on same Trie path {path!r}: {rule.raw!r}"
                )
            cur.rule_kind = desired_kind
            cur.rule_icann = rule.is_icann

    return root, labels_set, max_depth


def remove_substrings(labels: list[str]) -> list[str]:
    """Remove strings that are substrings of another string (Go x/net algorithm)."""
    ss = sorted(labels, key=lambda s: (len(s), s))
    n = len(ss)
    for i in range(n):
        short_s = ss[i]
        for j in range(i + 1, n):
            if short_s in ss[j]:
                ss[i] = ""
                break
    return sorted(s for s in ss if s)


def crush_labels(labels: list[str]) -> str:
    """Overlap-merge unique labels into one compact string (Go x/net algorithm)."""
    ss = remove_substrings(labels)
    if not ss:
        return ""
    max_len = max(len(s) for s in ss)

    for prefix_len in range(max_len, 0, -1):
        prefixes: dict[str, list[int]] = {}
        for idx, s in enumerate(ss):
            if prefix_len < len(s):
                prefixes.setdefault(s[:prefix_len], []).append(idx)

        for i in range(len(ss)):
            while len(ss[i]) > prefix_len:
                suffix = ss[i][-prefix_len:]
                candidates = prefixes.get(suffix)
                if not candidates:
                    break
                merged = False
                for j in candidates:
                    if ss[j] == "" or i == j:
                        continue
                    ss[i] = ss[i] + ss[j][prefix_len:]
                    ss[j] = ""
                    merged = True
                    break
                if not merged:
                    break

    return "".join(ss)


def encode_trie(root: TrieNode, labels_set: set[str], max_depth: int) -> EncodedTable:
    """Encode the Trie into flat, zero-relocation BFS static tables."""
    sorted_labels = sorted(labels_set)
    combined_text = crush_labels(sorted_labels)
    text_bytes = combined_text.encode("ascii")

    if len(text_bytes) >= (1 << NODE_TEXT_OFFSET_BITS):
        raise ValueError(
            f"crushed text length {len(text_bytes)} exceeds "
            f"{NODE_TEXT_OFFSET_BITS}-bit capacity {(1 << NODE_TEXT_OFFSET_BITS) - 1}"
        )

    label_encoding: dict[str, tuple[int, int]] = {}
    max_label_len = 0
    for lbl in sorted_labels:
        offset = combined_text.find(lbl)
        if offset < 0:
            raise RuntimeError(f"internal error: label {lbl!r} missing from crushed text")
        length = len(lbl)
        if length == 0 or length > NODE_TEXT_LEN_MASK:
            raise ValueError(f"label {lbl!r} length {length} exceeds 6-bit capacity")
        if offset > NODE_TEXT_OFFSET_MASK:
            raise ValueError(f"label {lbl!r} offset {offset} exceeds 17-bit capacity")
        label_encoding[lbl] = (offset, length)
        max_label_len = max(max_label_len, length)

    # BFS assignment:
    # - Root children occupy NODES[0 .. num_tld) in strict ascending ASCII byte order.
    # - Iterating nodes linearly by node_idx assigns every internal node's children
    #   to a contiguous range [child_offsets[k], child_offsets[k + 1]) and produces
    #   strictly ascending `child_parents` and `child_offsets` arrays.
    bfs_nodes: list[TrieNode] = []
    root_children = [root.children[k] for k in sorted(root.children.keys())]
    num_tld = len(root_children)
    bfs_nodes.extend(root_children)

    child_parents: list[int] = []
    child_offsets: list[int] = []

    idx = 0
    while idx < len(bfs_nodes):
        node = bfs_nodes[idx]
        if node.children:
            child_parents.append(idx)
            child_offsets.append(len(bfs_nodes))
            for k in sorted(node.children.keys()):
                bfs_nodes.append(node.children[k])
        idx += 1

    child_offsets.append(len(bfs_nodes))

    if len(bfs_nodes) > MAX_U16_NODES:
        raise ValueError(
            f"Trie node count {len(bfs_nodes)} exceeds u16 capacity {MAX_U16_NODES}"
        )

    encoded_nodes: list[int] = []
    for node in bfs_nodes:
        offset, length = label_encoding[node.label]
        val = (
            length
            | (offset << NODE_TEXT_OFFSET_SHIFT)
            | (node.rule_kind << NODE_RULE_KIND_SHIFT)
            | ((1 if node.rule_icann else 0) << NODE_RULE_ICANN_SHIFT)
            | (node.wild_scope << NODE_WILD_SCOPE_SHIFT)
            | ((1 if node.children else 0) << NODE_HAS_CHILDREN_SHIFT)
        )
        encoded_nodes.append(val)

    return EncodedTable(
        text=text_bytes,
        nodes=encoded_nodes,
        child_parents=child_parents,
        child_offsets=child_offsets,
        num_tld=num_tld,
        max_label_len=max_label_len,
        max_depth=max_depth,
    )


def _py_node_label(table: EncodedTable, idx: int) -> bytes:
    n = table.nodes[idx]
    length = n & NODE_TEXT_LEN_MASK
    offset = (n >> NODE_TEXT_OFFSET_SHIFT) & NODE_TEXT_OFFSET_MASK
    return table.text[offset : offset + length]


def _py_children_range(table: EncodedTable, parent_idx: int) -> tuple[int, int]:
    lo = 0
    hi = len(table.child_parents)
    while lo < hi:
        mid = (lo + hi) // 2
        val = table.child_parents[mid]
        if val < parent_idx:
            lo = mid + 1
        elif val > parent_idx:
            hi = mid
        else:
            return table.child_offsets[mid], table.child_offsets[mid + 1]
    raise AssertionError(f"internal node {parent_idx} missing from child_parents")


def _py_lookup(table: EncodedTable, domain: str, icann_only: bool) -> tuple[str, bool]:
    """Reference Python mirror of the generated Rust lookup for self-verification."""
    if not domain:
        return "", False

    best_normal: tuple[int, int, bool] | None = None
    best_exception: tuple[int, int, bool] | None = None

    def record_normal(suffix_start: int, depth: int, is_icann: bool, is_literal: bool) -> None:
        nonlocal best_normal
        if best_normal is None:
            best_normal = (suffix_start, depth, is_icann)
        elif depth > best_normal[1] or (depth == best_normal[1] and is_literal):
            best_normal = (suffix_start, depth, is_icann)

    def record_exception(suffix_start: int, depth: int, is_icann: bool) -> None:
        nonlocal best_exception
        if best_exception is None or depth > best_exception[1]:
            best_exception = (suffix_start, depth, is_icann)

    def record_node(node_idx: int, label_start: int, parent_suffix_start: int, depth: int) -> None:
        n = table.nodes[node_idx]
        kind = (n >> NODE_RULE_KIND_SHIFT) & NODE_RULE_KIND_MASK
        if kind == RULE_NONE:
            return
        is_icann = ((n >> NODE_RULE_ICANN_SHIFT) & 1) != 0
        if icann_only and not is_icann:
            return
        if kind == RULE_NORMAL:
            record_normal(label_start, depth, is_icann, True)
        elif kind == RULE_EXCEPTION:
            record_exception(parent_suffix_start, depth, is_icann)

    def traverse(
        lo: int,
        hi: int,
        wild_scope: int,
        remaining_end: int,
        parent_suffix_start: int,
        depth: int,
    ) -> None:
        while True:
            dot = domain.rfind(".", 0, remaining_end)
            if dot >= 0:
                label_start = dot + 1
                next_remaining: int | None = dot
            else:
                label_start = 0
                next_remaining = None
            label = domain[label_start:remaining_end].encode("ascii")
            if not label:
                return
            next_depth = depth + 1

            if wild_scope == WILD_ICANN or (not icann_only and wild_scope == WILD_PRIVATE):
                record_normal(label_start, next_depth, wild_scope == WILD_ICANN, False)

            if lo >= hi:
                return

            search_lo = lo
            if _py_node_label(table, lo) == b"*":
                search_lo = lo + 1
                record_node(lo, label_start, parent_suffix_start, next_depth)
                if next_remaining is not None:
                    wn = table.nodes[lo]
                    w_wild = (wn >> NODE_WILD_SCOPE_SHIFT) & NODE_WILD_SCOPE_MASK
                    w_has_ch = ((wn >> NODE_HAS_CHILDREN_SHIFT) & 1) != 0
                    if w_has_ch:
                        w_lo, w_hi = _py_children_range(table, lo)
                    else:
                        w_lo, w_hi = 0, 0
                    if w_has_ch or w_wild != WILD_NONE:
                        traverse(w_lo, w_hi, w_wild, next_remaining, label_start, next_depth)

            # Binary search literal child in [search_lo, hi)
            b_lo, b_hi = search_lo, hi
            found = -1
            while b_lo < b_hi:
                mid = (b_lo + b_hi) // 2
                mid_lbl = _py_node_label(table, mid)
                if mid_lbl < label:
                    b_lo = mid + 1
                elif mid_lbl > label:
                    b_hi = mid
                else:
                    found = mid
                    break
            if found < 0:
                return

            record_node(found, label_start, parent_suffix_start, next_depth)
            if next_remaining is None:
                return

            fn = table.nodes[found]
            wild_scope = (fn >> NODE_WILD_SCOPE_SHIFT) & NODE_WILD_SCOPE_MASK
            has_ch = ((fn >> NODE_HAS_CHILDREN_SHIFT) & 1) != 0
            if has_ch:
                lo, hi = _py_children_range(table, found)
            else:
                lo, hi = 0, 0
            if not has_ch and wild_scope == WILD_NONE:
                return
            remaining_end = next_remaining
            parent_suffix_start = label_start
            depth = next_depth

    traverse(0, table.num_tld, WILD_NONE, len(domain), len(domain), 0)

    if best_exception is not None:
        return domain[best_exception[0] :], best_exception[2]
    if best_normal is not None:
        return domain[best_normal[0] :], best_normal[2]
    dot = domain.rfind(".")
    return (domain[dot + 1 :] if dot >= 0 else domain), False


def self_verify_table(table: EncodedTable, rules: list[ParsedRule]) -> None:
    """Verify structural invariants and round-trip every parsed rule."""
    # 1. Verify child_parents / child_offsets invariants.
    if len(table.child_offsets) != len(table.child_parents) + 1:
        raise RuntimeError("child_offsets length invariant violated")
    if table.child_offsets[0] != table.num_tld:
        raise RuntimeError("child_offsets[0] must equal num_tld")
    if table.child_offsets[-1] != len(table.nodes):
        raise RuntimeError("child_offsets[-1] must equal len(nodes)")

    for i in range(1, len(table.child_parents)):
        if table.child_parents[i - 1] >= table.child_parents[i]:
            raise RuntimeError("child_parents not strictly ascending")

    internal_set = set(table.child_parents)
    for idx, n in enumerate(table.nodes):
        has_ch = ((n >> NODE_HAS_CHILDREN_SHIFT) & 1) != 0
        if has_ch != (idx in internal_set):
            raise RuntimeError(f"has_children mismatch at node {idx}")
        length = n & NODE_TEXT_LEN_MASK
        offset = (n >> NODE_TEXT_OFFSET_SHIFT) & NODE_TEXT_OFFSET_MASK
        if length == 0 or offset + length > len(table.text):
            raise RuntimeError(f"text bounds invalid at node {idx}")

    # 2. Verify strict ascending label order in root and every internal range.
    ranges = [(0, table.num_tld)] + [
        (table.child_offsets[i], table.child_offsets[i + 1])
        for i in range(len(table.child_parents))
    ]
    for lo, hi in ranges:
        if lo >= hi or hi > len(table.nodes):
            raise RuntimeError(f"invalid child range [{lo}, {hi})")
        prev = _py_node_label(table, lo)
        for j in range(lo + 1, hi):
            cur = _py_node_label(table, j)
            if prev >= cur:
                raise RuntimeError(
                    f"non-ascending sibling labels at range [{lo}, {hi}): {prev!r} >= {cur!r}"
                )
            prev = cur

    # 3. Round-trip EVERY rule against All scope and check ICANN isolation.
    # Use a synthetic probe label for `*` and test at the rule's exact depth so
    # even lists containing both `foo` and `*.foo` verify cleanly without interference.
    probe = "weneed-psl-probe-0"
    for rule in rules:
        concrete_labels = [probe if lbl == "*" else lbl for lbl in rule.ascii_labels]
        domain = ".".join(concrete_labels)
        expected_suffix = (
            ".".join(concrete_labels[1:])
            if rule.is_exception
            else domain
        )
        got_suffix, got_icann = _py_lookup(table, domain, icann_only=False)
        if got_suffix != expected_suffix or got_icann != rule.is_icann:
            raise RuntimeError(
                f"self-verify All failed for rule {rule.raw!r} (domain={domain!r}): "
                f"got=({got_suffix!r}, {got_icann}), expected=({expected_suffix!r}, {rule.is_icann})"
            )

        if not rule.is_icann:
            icann_suffix, icann_flag = _py_lookup(table, domain, icann_only=True)
            if icann_suffix == expected_suffix and not icann_flag and len(concrete_labels) > 1:
                raise RuntimeError(
                    f"self-verify Icann leaked private rule {rule.raw!r} (domain={domain!r}): "
                    f"got=({icann_suffix!r}, {icann_flag})"
                )


def format_usize_with_underscores(n: int) -> str:
    return f"{n:_}"


def format_u32_hex(val: int) -> str:
    hi = (val >> 16) & 0xFFFF
    lo = val & 0xFFFF
    return f"0x{hi:04X}_{lo:04X}"


def format_u16_dec(val: int) -> str:
    return f"{val:_}" if val >= 10_000 else str(val)


def render_text_static(text_bytes: bytes) -> list[str]:
    text_str = text_bytes.decode("ascii")
    if '"' in text_str or "\\" in text_str or "\n" in text_str or "\r" in text_str:
        raise ValueError("crushed TEXT unexpectedly contains quote/backslash/newline")
    lines = [f'static TEXT: [u8; {format_usize_with_underscores(len(text_bytes))}] = *b"\\']
    chunk_size = 96
    for offset in range(0, len(text_str), chunk_size):
        chunk = text_str[offset : offset + chunk_size]
        lines.append(f"    {chunk}\\")
    lines.append('";')
    return lines


def render_u32_static(name: str, values: list[int]) -> list[str]:
    lines = [f"static {name}: [u32; {format_usize_with_underscores(len(values))}] = ["]
    per_line = 8
    for offset in range(0, len(values), per_line):
        chunk = ", ".join(format_u32_hex(v) for v in values[offset : offset + per_line])
        lines.append(f"    {chunk},")
    lines.append("];")
    return lines


def render_u16_static(name: str, values: list[int]) -> list[str]:
    lines = [f"static {name}: [u16; {format_usize_with_underscores(len(values))}] = ["]
    per_line = 12
    for offset in range(0, len(values), per_line):
        chunk = ", ".join(format_u16_dec(v) for v in values[offset : offset + per_line])
        lines.append(f"    {chunk},")
    lines.append("];")
    return lines


def render_psl_table_rs(
    *,
    commit_sha: str,
    commit_date: str,
    sync_date: str,
    dat_sha256: str,
    dat_source_url: str,
    counts: RuleCounts,
    table: EncodedTable,
) -> str:
    lines: list[str] = [
        "// @generated by tools/sync_psl.py — DO NOT EDIT BY HAND.",
        "// SPDX-FileCopyrightText: Public Suffix List contributors",
        "// SPDX-License-Identifier: MPL-2.0",
        "//",
        "// This Source Code Form is subject to the terms of the Mozilla Public",
        "// License, v. 2.0. If a copy of the MPL was not distributed with this",
        "// file, You can obtain one at https://mozilla.org/MPL/2.0/.",
        "//",
        f"// Upstream repository: {GITHUB_REPO_URL}",
        f"// Upstream source URL: {dat_source_url}",
        f"// Upstream commit: {commit_sha} ({commit_date})",
        f"// Source file: tools/data/{DEFAULT_DAT_NAME}",
        f"// Source SHA-256: {dat_sha256}",
        f"// Sync date (UTC): {sync_date}",
        f"// Rules: total={counts.total} (ICANN={counts.icann}, Private={counts.private}, "
        f"non-ASCII={counts.non_ascii}, wildcards={counts.icann_wildcards}+{counts.private_wildcards}, "
        f"exceptions={counts.icann_exceptions}+{counts.private_exceptions})",
        f"// Compact static footprint: {table.total_static_bytes} bytes "
        f"(TEXT={table.text_bytes}, NODES={table.nodes_bytes}, "
        f"CHILD_PARENTS={table.child_parents_bytes}, CHILD_OFFSETS={table.child_offsets_bytes})",
        "",
        "//! Compact, zero-relocation Mozilla Public Suffix List (PSL) reversed-label Trie.",
        "//!",
        "//! Encodes both ICANN and Private sections in flat read-only byte/integer arrays",
        "//! with zero `unsafe`, zero pointer relocations, and zero heap allocations during lookup.",
        "",
        "use std::cmp::Ordering;",
        "",
        "use weneed_config_adapter::NativePublicSuffixScope;",
        "",
        "#[cfg(test)]",
        f'pub(super) const PSL_UPSTREAM_COMMIT: &str = "{commit_sha}";',
        "#[cfg(test)]",
        f'pub(super) const PSL_UPSTREAM_COMMIT_DATE: &str = "{commit_date}";',
        "#[cfg(test)]",
        f'pub(super) const PSL_DAT_SHA256: &str = "{dat_sha256}";',
        "#[cfg(test)]",
        f"pub(super) const PSL_ICANN_RULE_COUNT: usize = {format_usize_with_underscores(counts.icann)};",
        "#[cfg(test)]",
        f"pub(super) const PSL_PRIVATE_RULE_COUNT: usize = {format_usize_with_underscores(counts.private)};",
        "#[cfg(test)]",
        f"pub(super) const PSL_TOTAL_RULE_COUNT: usize = {format_usize_with_underscores(counts.total)};",
        "",
        f"const NUM_TLD: usize = {format_usize_with_underscores(table.num_tld)};",
        "",
        f"const NODE_TEXT_LEN_MASK: u32 = {format_u32_hex(NODE_TEXT_LEN_MASK)};",
        f"const NODE_TEXT_OFFSET_SHIFT: u32 = {NODE_TEXT_OFFSET_SHIFT};",
        f"const NODE_TEXT_OFFSET_MASK: u32 = {format_u32_hex(NODE_TEXT_OFFSET_MASK)};",
        f"const NODE_RULE_KIND_SHIFT: u32 = {NODE_RULE_KIND_SHIFT};",
        f"const NODE_RULE_KIND_MASK: u32 = {NODE_RULE_KIND_MASK};",
        f"const NODE_RULE_ICANN_SHIFT: u32 = {NODE_RULE_ICANN_SHIFT};",
        f"const NODE_WILD_SCOPE_SHIFT: u32 = {NODE_WILD_SCOPE_SHIFT};",
        f"const NODE_WILD_SCOPE_MASK: u32 = {NODE_WILD_SCOPE_MASK};",
        f"const NODE_HAS_CHILDREN_SHIFT: u32 = {NODE_HAS_CHILDREN_SHIFT};",
        "",
        f"const RULE_NONE: u8 = {RULE_NONE};",
        f"const RULE_NORMAL: u8 = {RULE_NORMAL};",
        f"const RULE_EXCEPTION: u8 = {RULE_EXCEPTION};",
        "",
        f"const WILD_NONE: u8 = {WILD_NONE};",
        f"const WILD_ICANN: u8 = {WILD_ICANN};",
        f"const WILD_PRIVATE: u8 = {WILD_PRIVATE};",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "struct MatchCandidate {",
        "    suffix_start: usize,",
        "    matched_labels: usize,",
        "    is_icann: bool,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug, Default)]",
        "struct MatchState {",
        "    best_normal: Option<MatchCandidate>,",
        "    best_exception: Option<MatchCandidate>,",
        "}",
        "",
        "impl MatchState {",
        "    fn record_normal(",
        "        &mut self,",
        "        suffix_start: usize,",
        "        matched_labels: usize,",
        "        is_icann: bool,",
        "        is_literal: bool,",
        "    ) {",
        "        let replace = match self.best_normal {",
        "            None => true,",
        "            Some(cur) => {",
        "                matched_labels > cur.matched_labels",
        "                    || (matched_labels == cur.matched_labels && is_literal)",
        "            }",
        "        };",
        "        if replace {",
        "            self.best_normal = Some(MatchCandidate {",
        "                suffix_start,",
        "                matched_labels,",
        "                is_icann,",
        "            });",
        "        }",
        "    }",
        "",
        "    fn record_exception(&mut self, suffix_start: usize, matched_labels: usize, is_icann: bool) {",
        "        let replace = self",
        "            .best_exception",
        "            .is_none_or(|cur| matched_labels > cur.matched_labels);",
        "        if replace {",
        "            self.best_exception = Some(MatchCandidate {",
        "                suffix_start,",
        "                matched_labels,",
        "                is_icann,",
        "            });",
        "        }",
        "    }",
        "}",
        "",
        "#[inline]",
        "fn node_word(idx: usize) -> Option<u32> {",
        "    NODES.get(idx).copied()",
        "}",
        "",
        "#[inline]",
        "fn node_label(word: u32) -> &'static [u8] {",
        "    let len = usize::try_from(word & NODE_TEXT_LEN_MASK).unwrap_or(0);",
        "    let offset = usize::try_from((word >> NODE_TEXT_OFFSET_SHIFT) & NODE_TEXT_OFFSET_MASK)",
        "        .unwrap_or(TEXT.len());",
        "    let end = offset.saturating_add(len);",
        "    TEXT.get(offset..end).unwrap_or(&[])",
        "}",
        "",
        "#[inline]",
        "fn node_rule_kind(word: u32) -> u8 {",
        "    u8::try_from((word >> NODE_RULE_KIND_SHIFT) & NODE_RULE_KIND_MASK).unwrap_or(RULE_NONE)",
        "}",
        "",
        "#[inline]",
        "fn node_rule_is_icann(word: u32) -> bool {",
        "    ((word >> NODE_RULE_ICANN_SHIFT) & 1) != 0",
        "}",
        "",
        "#[inline]",
        "fn node_wild_scope(word: u32) -> u8 {",
        "    u8::try_from((word >> NODE_WILD_SCOPE_SHIFT) & NODE_WILD_SCOPE_MASK).unwrap_or(WILD_NONE)",
        "}",
        "",
        "#[inline]",
        "fn node_has_children(word: u32) -> bool {",
        "    ((word >> NODE_HAS_CHILDREN_SHIFT) & 1) != 0",
        "}",
        "",
        "#[inline]",
        "fn children_range(parent_idx: usize) -> (usize, usize) {",
        "    let Ok(parent_u16) = u16::try_from(parent_idx) else {",
        "        return (0, 0);",
        "    };",
        "    let Ok(pos) = CHILD_PARENTS.binary_search(&parent_u16) else {",
        "        return (0, 0);",
        "    };",
        "    let Some(&lo) = CHILD_OFFSETS.get(pos) else {",
        "        return (0, 0);",
        "    };",
        "    let Some(&hi) = CHILD_OFFSETS.get(pos.saturating_add(1)) else {",
        "        return (0, 0);",
        "    };",
        "    (usize::from(lo), usize::from(hi))",
        "}",
        "",
        "#[inline]",
        "fn find_child(lo: usize, hi: usize, target: &[u8]) -> Option<usize> {",
        "    let mut left = lo;",
        "    let mut right = hi;",
        "    while left < right {",
        "        let mid = left + (right - left) / 2;",
        "        let word = node_word(mid)?;",
        "        match node_label(word).cmp(target) {",
        "            Ordering::Less => left = mid + 1,",
        "            Ordering::Greater => right = mid,",
        "            Ordering::Equal => return Some(mid),",
        "        }",
        "    }",
        "    None",
        "}",
        "",
        "#[inline]",
        "fn record_node_match(",
        "    word: u32,",
        "    label_start: usize,",
        "    parent_suffix_start: usize,",
        "    matched_labels: usize,",
        "    scope: NativePublicSuffixScope,",
        "    state: &mut MatchState,",
        ") {",
        "    let kind = node_rule_kind(word);",
        "    if kind == RULE_NONE {",
        "        return;",
        "    }",
        "    let is_icann = node_rule_is_icann(word);",
        "    if scope == NativePublicSuffixScope::Icann && !is_icann {",
        "        return;",
        "    }",
        "    if kind == RULE_NORMAL {",
        "        state.record_normal(label_start, matched_labels, is_icann, true);",
        "    } else if kind == RULE_EXCEPTION {",
        "        state.record_exception(parent_suffix_start, matched_labels, is_icann);",
        "    }",
        "}",
        "",
        "#[derive(Clone, Copy)]",
        "struct TraversalFrame {",
        "    lo: usize,",
        "    hi: usize,",
        "    wild_scope: u8,",
        "    remaining_end: usize,",
        "    parent_suffix_start: usize,",
        "    depth: usize,",
        "}",
        "",
        "fn traverse_trie(",
        "    ascii_domain: &str,",
        "    scope: NativePublicSuffixScope,",
        "    mut frame: TraversalFrame,",
        "    state: &mut MatchState,",
        ") {",
        "    loop {",
        "        let Some(remaining) = ascii_domain.get(..frame.remaining_end) else {",
        "            return;",
        "        };",
        "        let (next_remaining, label_start) = match remaining.rfind('.') {",
        "            Some(dot_idx) => (Some(dot_idx), dot_idx + 1),",
        "            None => (None, 0),",
        "        };",
        "        let Some(label) = remaining.get(label_start..) else {",
        "            return;",
        "        };",
        "        if label.is_empty() {",
        "            return;",
        "        }",
        "        let next_depth = frame.depth + 1;",
        "",
        "        if frame.wild_scope == WILD_ICANN",
        "            || (scope == NativePublicSuffixScope::All && frame.wild_scope == WILD_PRIVATE)",
        "        {",
        "            state.record_normal(",
        "                label_start,",
        "                next_depth,",
        "                frame.wild_scope == WILD_ICANN,",
        "                false,",
        "            );",
        "        }",
        "",
        "        if frame.lo >= frame.hi {",
        "            return;",
        "        }",
        "",
        "        let mut search_lo = frame.lo;",
        "        if let Some(first_word) = node_word(frame.lo)",
        '            && node_label(first_word) == b"*"',
        "        {",
        "            search_lo = frame.lo + 1;",
        "            record_node_match(",
        "                first_word,",
        "                label_start,",
        "                frame.parent_suffix_start,",
        "                next_depth,",
        "                scope,",
        "                state,",
        "            );",
        "            if let Some(next_end) = next_remaining {",
        "                let wild_child_scope = node_wild_scope(first_word);",
        "                let (w_lo, w_hi) = if node_has_children(first_word) {",
        "                    children_range(frame.lo)",
        "                } else {",
        "                    (0, 0)",
        "                };",
        "                if w_lo < w_hi || wild_child_scope != WILD_NONE {",
        "                    traverse_trie(",
        "                        ascii_domain,",
        "                        scope,",
        "                        TraversalFrame {",
        "                            lo: w_lo,",
        "                            hi: w_hi,",
        "                            wild_scope: wild_child_scope,",
        "                            remaining_end: next_end,",
        "                            parent_suffix_start: label_start,",
        "                            depth: next_depth,",
        "                        },",
        "                        state,",
        "                    );",
        "                }",
        "            }",
        "        }",
        "",
        "        let Some(child_idx) = find_child(search_lo, frame.hi, label.as_bytes()) else {",
        "            return;",
        "        };",
        "        let Some(child_word) = node_word(child_idx) else {",
        "            return;",
        "        };",
        "        record_node_match(",
        "            child_word,",
        "            label_start,",
        "            frame.parent_suffix_start,",
        "            next_depth,",
        "            scope,",
        "            state,",
        "        );",
        "",
        "        let Some(next_end) = next_remaining else {",
        "            return;",
        "        };",
        "        let next_wild = node_wild_scope(child_word);",
        "        let (next_lo, next_hi) = if node_has_children(child_word) {",
        "            children_range(child_idx)",
        "        } else {",
        "            (0, 0)",
        "        };",
        "        if next_lo >= next_hi && next_wild == WILD_NONE {",
        "            return;",
        "        }",
        "        frame = TraversalFrame {",
        "            lo: next_lo,",
        "            hi: next_hi,",
        "            wild_scope: next_wild,",
        "            remaining_end: next_end,",
        "            parent_suffix_start: label_start,",
        "            depth: next_depth,",
        "        };",
        "    }",
        "}",
        "",
        "/// Look up the effective public suffix for a normalized lowercase ASCII domain.",
        "///",
        "/// Returns `(public_suffix_slice, is_icann)` as a zero-allocation suffix subslice",
        "/// of `ascii_domain`.",
        "///",
        "/// Under [`NativePublicSuffixScope::Icann`], only ICANN-section rules participate;",
        "/// Private rules, Private wildcards, and Private exceptions never interfere with",
        "/// ICANN matching.",
        "#[must_use]",
        "pub(super) fn lookup_public_suffix(",
        "    ascii_domain: &str,",
        "    scope: NativePublicSuffixScope,",
        ") -> (&str, bool) {",
        "    if ascii_domain.is_empty() {",
        '        return ("", false);',
        "    }",
        "    let mut state = MatchState::default();",
        "    traverse_trie(",
        "        ascii_domain,",
        "        scope,",
        "        TraversalFrame {",
        "            lo: 0,",
        "            hi: NUM_TLD,",
        "            wild_scope: WILD_NONE,",
        "            remaining_end: ascii_domain.len(),",
        "            parent_suffix_start: ascii_domain.len(),",
        "            depth: 0,",
        "        },",
        "        &mut state,",
        "    );",
        "    if let Some(exc) = state.best_exception",
        "        && let Some(slice) = ascii_domain.get(exc.suffix_start..)",
        "    {",
        "        return (slice, exc.is_icann);",
        "    }",
        "    if let Some(norm) = state.best_normal",
        "        && let Some(slice) = ascii_domain.get(norm.suffix_start..)",
        "    {",
        "        return (slice, norm.is_icann);",
        "    }",
        "    // Per Mozilla PSL algorithm: if no rule matches, the prevailing rule is `*`.",
        "    let last_label = ascii_domain",
        "        .rsplit_once('.')",
        "        .map_or(ascii_domain, |(_, last)| last);",
        "    (last_label, false)",
        "}",
        "",
        "/// Extract the registrable domain (`eTLD+1`) as a zero-allocation subslice of `ascii_domain`.",
        "///",
        "/// Returns `ascii_domain` itself when it is single-label, contains an empty label,",
        "/// or is a bare public suffix (never returning `\"\"` for non-empty input).",
        "#[must_use]",
        "pub(super) fn etld_plus_one_ascii(",
        "    ascii_domain: &str,",
        "    scope: NativePublicSuffixScope,",
        ") -> &str {",
        "    if ascii_domain.is_empty()",
        "        || ascii_domain.starts_with('.')",
        "        || ascii_domain.ends_with('.')",
        '        || ascii_domain.contains("..")',
        "    {",
        "        return ascii_domain;",
        "    }",
        "    let (suffix, _) = lookup_public_suffix(ascii_domain, scope);",
        "    if suffix.is_empty() || suffix.len() >= ascii_domain.len() {",
        "        return ascii_domain;",
        "    }",
        "    let Some(prefix_with_dot_len) = ascii_domain.len().checked_sub(suffix.len()) else {",
        "        return ascii_domain;",
        "    };",
        "    let Some(prefix) = ascii_domain",
        "        .get(..prefix_with_dot_len)",
        "        .and_then(|s| s.strip_suffix('.'))",
        "    else {",
        "        return ascii_domain;",
        "    };",
        "    if prefix.is_empty() || prefix.ends_with('.') {",
        "        return ascii_domain;",
        "    }",
        "    match prefix.rfind('.') {",
        "        Some(dot_idx) => ascii_domain.get(dot_idx + 1..).unwrap_or(ascii_domain),",
        "        None => ascii_domain,",
        "    }",
        "}",
        "",
        "#[cfg(test)]",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub(super) struct PslTableFootprint {",
        "    pub(super) text_bytes: usize,",
        "    pub(super) nodes_bytes: usize,",
        "    pub(super) child_parents_bytes: usize,",
        "    pub(super) child_offsets_bytes: usize,",
        "    pub(super) total_bytes: usize,",
        "    pub(super) num_tld: usize,",
        "    pub(super) num_nodes: usize,",
        "    pub(super) num_internal_nodes: usize,",
        "}",
        "",
        "#[cfg(test)]",
        "#[must_use]",
        "pub(super) const fn static_table_footprint() -> PslTableFootprint {",
        "    let text_bytes = std::mem::size_of_val(&TEXT);",
        "    let nodes_bytes = std::mem::size_of_val(&NODES);",
        "    let child_parents_bytes = std::mem::size_of_val(&CHILD_PARENTS);",
        "    let child_offsets_bytes = std::mem::size_of_val(&CHILD_OFFSETS);",
        "    PslTableFootprint {",
        "        text_bytes,",
        "        nodes_bytes,",
        "        child_parents_bytes,",
        "        child_offsets_bytes,",
        "        total_bytes: text_bytes + nodes_bytes + child_parents_bytes + child_offsets_bytes,",
        "        num_tld: NUM_TLD,",
        "        num_nodes: NODES.len(),",
        "        num_internal_nodes: CHILD_PARENTS.len(),",
        "    }",
        "}",
        "",
        "#[cfg(test)]",
        "pub(super) fn verify_internal_invariants() -> Result<(), String> {",
        "    if CHILD_OFFSETS.len() != CHILD_PARENTS.len() + 1 {",
        '        return Err(format!("CHILD_OFFSETS len {} != CHILD_PARENTS len {} + 1", CHILD_OFFSETS.len(), CHILD_PARENTS.len()));',
        "    }",
        "    if CHILD_OFFSETS.first().copied().map(usize::from) != Some(NUM_TLD) {",
        '        return Err("CHILD_OFFSETS[0] != NUM_TLD".to_owned());',
        "    }",
        "    if CHILD_OFFSETS.last().copied().map(usize::from) != Some(NODES.len()) {",
        '        return Err("CHILD_OFFSETS.last() != NODES.len()".to_owned());',
        "    }",
        "    for pair in CHILD_PARENTS.windows(2) {",
        "        if pair[0] >= pair[1] {",
        '            return Err(format!("CHILD_PARENTS not strictly ascending: {} >= {}", pair[0], pair[1]));',
        "        }",
        "    }",
        "    for (idx, &word) in NODES.iter().enumerate() {",
        "        let len = usize::try_from(word & NODE_TEXT_LEN_MASK).unwrap_or(0);",
        "        let offset = usize::try_from((word >> NODE_TEXT_OFFSET_SHIFT) & NODE_TEXT_OFFSET_MASK).unwrap_or(usize::MAX);",
        "        if len == 0 || offset.checked_add(len).is_none_or(|end| end > TEXT.len()) {",
        '            return Err(format!("node {idx} has out-of-bounds text slice offset={offset} len={len} text_len={}", TEXT.len()));',
        "        }",
        "        let kind = node_rule_kind(word);",
        "        if kind > RULE_EXCEPTION {",
        '            return Err(format!("node {idx} has invalid rule_kind {kind}"));',
        "        }",
        "        let wild = node_wild_scope(word);",
        "        if wild > WILD_PRIVATE {",
        '            return Err(format!("node {idx} has invalid wild_scope {wild}"));',
        "        }",
        "        let in_parents = u16::try_from(idx).is_ok_and(|id| CHILD_PARENTS.binary_search(&id).is_ok());",
        "        if node_has_children(word) != in_parents {",
        '            return Err(format!("node {idx} has_children flag mismatches CHILD_PARENTS"));',
        "        }",
        "    }",
        "    let check_range = |lo: usize, hi: usize| -> Result<(), String> {",
        "        if lo >= hi || hi > NODES.len() {",
        '            return Err(format!("invalid sibling range [{lo}, {hi})"));',
        "        }",
        "        let mut prev = node_label(NODES[lo]);",
        "        for (offset, &word) in NODES.get((lo + 1)..hi).unwrap_or(&[]).iter().enumerate() {",
        "            let cur = node_label(word);",
        "            if prev >= cur {",
        "                let idx = lo + 1 + offset;",
        '                return Err(format!("sibling range [{lo}, {hi}) not strictly ascending at {idx}: {prev:?} >= {cur:?}"));',
        "            }",
        "            prev = cur;",
        "        }",
        "        Ok(())",
        "    };",
        "    check_range(0, NUM_TLD)?;",
        "    for pair in CHILD_OFFSETS.windows(2) {",
        "        check_range(usize::from(pair[0]), usize::from(pair[1]))?;",
        "    }",
        "    Ok(())",
        "}",
        "",
    ]

    lines.extend(render_text_static(table.text))
    lines.append("")
    lines.extend(render_u32_static("NODES", table.nodes))
    lines.append("")
    lines.extend(render_u16_static("CHILD_PARENTS", table.child_parents))
    lines.append("")
    lines.extend(render_u16_static("CHILD_OFFSETS", table.child_offsets))
    lines.append("")

    rendered = "\n".join(lines)
    if "\r" in rendered:
        raise RuntimeError("rendered psl_table.rs unexpectedly contains CR")
    return rendered


def render_meta_json(
    *,
    commit_sha: str,
    commit_date: str,
    sync_date: str,
    dat_source_url: str,
    dat_bytes: int,
    dat_sha256: str,
    test_psl_source_url: str | None,
    test_psl_bytes: int | None,
    test_psl_sha256: str | None,
    counts: RuleCounts,
    table: EncodedTable,
) -> str:
    payload: dict[str, object] = {
        "schema": "weneed-psl-meta-v1",
        "license": "MPL-2.0",
        "license_url": "https://mozilla.org/MPL/2.0/",
        "source_repo": GITHUB_REPO_URL,
        "upstream_commit": commit_sha,
        "upstream_commit_date": commit_date,
        "sync_date": sync_date,
        "dat_file": f"tools/data/{DEFAULT_DAT_NAME}",
        "dat_source_url": dat_source_url,
        "dat_bytes": dat_bytes,
        "dat_sha256": dat_sha256,
    }
    if test_psl_sha256 is not None:
        payload["test_psl_file"] = f"tools/data/{DEFAULT_TEST_PSL_NAME}"
        payload["test_psl_license"] = "CC0-1.0"
        if test_psl_source_url is not None:
            payload["test_psl_source_url"] = test_psl_source_url
        if test_psl_bytes is not None:
            payload["test_psl_bytes"] = test_psl_bytes
        payload["test_psl_sha256"] = test_psl_sha256

    payload["rule_counts"] = counts.to_dict()
    payload["table_stats"] = {
        "num_tld": table.num_tld,
        "num_nodes": len(table.nodes),
        "num_internal_nodes": len(table.child_parents),
        "max_label_len": table.max_label_len,
        "max_depth": table.max_depth,
        "text_bytes": table.text_bytes,
        "nodes_bytes": table.nodes_bytes,
        "child_parents_bytes": table.child_parents_bytes,
        "child_offsets_bytes": table.child_offsets_bytes,
        "total_static_bytes": table.total_static_bytes,
    }
    rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if "\r" in rendered:
        raise RuntimeError("rendered metadata JSON unexpectedly contains CR")
    return rendered


def load_meta(meta_path: Path) -> dict[str, object]:
    if not meta_path.is_file():
        raise FileNotFoundError(f"missing metadata file: {meta_path}")
    raw = meta_path.read_bytes()
    ensure_pure_lf(raw, str(meta_path))
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"invalid metadata JSON object in {meta_path}")
    return data


def write_lf_bytes(path: Path, data: bytes) -> None:
    ensure_pure_lf(data, str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)


def run_offline_check(
    *,
    data_dir: Path,
    output_path: Path,
    local_file: Path | None,
    override_commit: str | None,
    override_commit_date: str | None,
    override_sync_date: str | None,
) -> int:
    meta_path = data_dir / DEFAULT_META_NAME
    meta: dict[str, object] = {}
    if meta_path.is_file():
        meta = load_meta(meta_path)
    elif local_file is None:
        print(f"DRIFT: missing {meta_path}", file=sys.stderr)
        return 1

    dat_path = local_file if local_file is not None else (data_dir / DEFAULT_DAT_NAME)
    if not dat_path.is_file():
        print(f"DRIFT: missing {dat_path}", file=sys.stderr)
        return 1

    dat_bytes = dat_path.read_bytes()
    if local_file is None:
        ensure_pure_lf(dat_bytes, str(dat_path))
    else:
        dat_bytes = normalize_lf_bytes(dat_bytes)
    dat_sha = sha256_hex(dat_bytes)

    if local_file is None:
        expected_dat_sha = meta.get("dat_sha256")
        if not isinstance(expected_dat_sha, str) or dat_sha != expected_dat_sha:
            print(
                f"DRIFT: {dat_path} SHA-256 mismatch: actual={dat_sha}, expected={expected_dat_sha!r}",
                file=sys.stderr,
            )
            return 1

        expected_test_sha = meta.get("test_psl_sha256")
        if isinstance(expected_test_sha, str) and expected_test_sha:
            test_path = data_dir / DEFAULT_TEST_PSL_NAME
            if not test_path.is_file():
                print(f"DRIFT: missing {test_path}", file=sys.stderr)
                return 1
            test_bytes = test_path.read_bytes()
            ensure_pure_lf(test_bytes, str(test_path))
            actual_test_sha = sha256_hex(test_bytes)
            if actual_test_sha != expected_test_sha:
                print(
                    f"DRIFT: {test_path} SHA-256 mismatch: actual={actual_test_sha}, expected={expected_test_sha}",
                    file=sys.stderr,
                )
                return 1

    rules, counts = parse_psl_dat(dat_bytes.decode("utf-8"))
    if local_file is None and isinstance(meta.get("rule_counts"), dict):
        if meta["rule_counts"] != counts.to_dict():
            print(
                f"DRIFT: rule_counts mismatch in {meta_path}: "
                f"parsed={counts.to_dict()}, meta={meta['rule_counts']}",
                file=sys.stderr,
            )
            return 1

    root, labels_set, max_depth = build_trie(rules)
    table = encode_trie(root, labels_set, max_depth)
    self_verify_table(table, rules)

    commit_sha = override_commit or str(meta.get("upstream_commit", "local-snapshot"))
    commit_date = override_commit_date or str(meta.get("upstream_commit_date", "unknown"))
    sync_date = override_sync_date or str(meta.get("sync_date", "unknown"))
    dat_source_url = str(
        meta.get("dat_source_url", f"{GITHUB_RAW_BASE}/{commit_sha}/{DEFAULT_DAT_NAME}")
    )

    rendered = render_psl_table_rs(
        commit_sha=commit_sha,
        commit_date=commit_date,
        sync_date=sync_date,
        dat_sha256=dat_sha,
        dat_source_url=dat_source_url,
        counts=counts,
        table=table,
    )

    if not output_path.is_file():
        print(f"DRIFT: missing {output_path}", file=sys.stderr)
        return 1
    actual_rs = output_path.read_bytes()
    expected_rs = rendered.encode("utf-8")
    if actual_rs != expected_rs:
        print(
            f"DRIFT: {output_path} does not match regenerated table from {dat_path} "
            f"(commit={commit_sha}, dat_sha256={dat_sha}).",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: {output_path} is in exact offline sync "
        f"(commit={commit_sha}, date={commit_date}, dat_sha256={dat_sha}, "
        f"rules={counts.total} [icann={counts.icann}, private={counts.private}], "
        f"static_bytes={table.total_static_bytes})."
    )
    return 0


def run_local_write(
    *,
    local_file: Path,
    data_dir: Path,
    output_path: Path,
    override_commit: str | None,
    override_commit_date: str | None,
    override_sync_date: str | None,
) -> int:
    if not local_file.is_file():
        raise FileNotFoundError(f"missing local PSL file: {local_file}")
    dat_bytes = normalize_lf_bytes(local_file.read_bytes())
    dat_sha = sha256_hex(dat_bytes)

    meta_path = data_dir / DEFAULT_META_NAME
    existing_meta = load_meta(meta_path) if meta_path.is_file() else {}

    commit_sha = override_commit or str(existing_meta.get("upstream_commit", "local-snapshot"))
    commit_date = override_commit_date or str(existing_meta.get("upstream_commit_date", "unknown"))
    sync_date = (
        override_sync_date
        or (
            str(existing_meta["sync_date"])
            if isinstance(existing_meta.get("sync_date"), str)
            and existing_meta.get("dat_sha256") == dat_sha
            else datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        )
    )
    dat_source_url = str(
        existing_meta.get("dat_source_url", f"local://{local_file.name}")
    )

    rules, counts = parse_psl_dat(dat_bytes.decode("utf-8"))
    root, labels_set, max_depth = build_trie(rules)
    table = encode_trie(root, labels_set, max_depth)
    self_verify_table(table, rules)

    rendered = render_psl_table_rs(
        commit_sha=commit_sha,
        commit_date=commit_date,
        sync_date=sync_date,
        dat_sha256=dat_sha,
        dat_source_url=dat_source_url,
        counts=counts,
        table=table,
    )
    write_lf_bytes(output_path, rendered.encode("utf-8"))
    print(
        f"WROTE {output_path} from {local_file}: commit={commit_sha} ({commit_date}), "
        f"dat_sha256={dat_sha}, rules={counts.total} "
        f"[icann={counts.icann}, private={counts.private}], "
        f"static_bytes={table.total_static_bytes}."
    )
    return 0


def run_update(
    *,
    data_dir: Path,
    output_path: Path,
    pinned_commit: str | None,
    override_sync_date: str | None,
) -> int:
    commit_sha, commit_date, dat_bytes, dat_url, test_bytes, test_url = fetch_upstream_files(
        pinned_commit
    )
    dat_sha = sha256_hex(dat_bytes)
    test_sha = sha256_hex(test_bytes)

    rules, counts = parse_psl_dat(dat_bytes.decode("utf-8"))
    root, labels_set, max_depth = build_trie(rules)
    table = encode_trie(root, labels_set, max_depth)
    self_verify_table(table, rules)

    dat_path = data_dir / DEFAULT_DAT_NAME
    test_path = data_dir / DEFAULT_TEST_PSL_NAME
    meta_path = data_dir / DEFAULT_META_NAME

    existing_meta = load_meta(meta_path) if meta_path.is_file() else {}
    same_upstream = (
        existing_meta.get("upstream_commit") == commit_sha
        and existing_meta.get("dat_sha256") == dat_sha
        and existing_meta.get("test_psl_sha256") == test_sha
        and dat_path.is_file()
        and dat_path.read_bytes() == dat_bytes
        and test_path.is_file()
        and test_path.read_bytes() == test_bytes
    )

    if override_sync_date:
        sync_date = override_sync_date
    elif same_upstream and isinstance(existing_meta.get("sync_date"), str):
        sync_date = str(existing_meta["sync_date"])
    else:
        sync_date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")

    rendered_rs = render_psl_table_rs(
        commit_sha=commit_sha,
        commit_date=commit_date,
        sync_date=sync_date,
        dat_sha256=dat_sha,
        dat_source_url=dat_url,
        counts=counts,
        table=table,
    ).encode("utf-8")

    rendered_meta = render_meta_json(
        commit_sha=commit_sha,
        commit_date=commit_date,
        sync_date=sync_date,
        dat_source_url=dat_url,
        dat_bytes=len(dat_bytes),
        dat_sha256=dat_sha,
        test_psl_source_url=test_url,
        test_psl_bytes=len(test_bytes),
        test_psl_sha256=test_sha,
        counts=counts,
        table=table,
    ).encode("utf-8")

    if (
        same_upstream
        and output_path.is_file()
        and output_path.read_bytes() == rendered_rs
        and meta_path.is_file()
        and meta_path.read_bytes() == rendered_meta
    ):
        print(
            f"UP-TO-DATE: commit={commit_sha} ({commit_date}), dat_sha256={dat_sha}, "
            f"rules={counts.total}, static_bytes={table.total_static_bytes}."
        )
        return 0

    write_lf_bytes(dat_path, dat_bytes)
    write_lf_bytes(test_path, test_bytes)
    write_lf_bytes(meta_path, rendered_meta)
    write_lf_bytes(output_path, rendered_rs)

    print(
        f"UPDATED PSL: commit={commit_sha} ({commit_date}), dat_sha256={dat_sha}, "
        f"test_psl_sha256={test_sha}, rules={counts.total} "
        f"[icann={counts.icann}, private={counts.private}, non_ascii={counts.non_ascii}], "
        f"static_bytes={table.total_static_bytes} "
        f"(text={table.text_bytes}, nodes={table.nodes_bytes}, "
        f"parents={table.child_parents_bytes}, offsets={table.child_offsets_bytes})."
    )
    return 0


def run_self_test() -> None:
    """Exercise label validation independently of the current upstream snapshot."""
    valid = {
        "*": "*",
        "\uff21\uff42\uff0d\uff11": "ab-1",
        "a" * 63: "a" * 63,
        "b\u00fccher": "xn--bcher-kva",
        "bu\u0308cher": "xn--bcher-kva",
        "XN--BCHER-KVA": "xn--bcher-kva",
        "\u00df": "xn--zca",
        "\u03c2": "xn--3xa",
    }
    for label, expected in valid.items():
        actual = uts46_label_to_ascii(label)
        if actual != expected or uts46_label_to_ascii(actual) != expected:
            raise AssertionError(f"{label!a}: expected {expected!r}, got {actual!r}")

    invalid = (
        "", "a" * 64, "\u00e9" * 58,  # The encoded form exceeds 63 octets.
        "-abc", "abc-", "ab--cd", "\uff0dabc", "abc\uff0d", "ab\uff0d\uff0dcd",
        "\uff0d\u00e9", "\u00e9-", "ab--\u00e9", "a_b", "a_b\u00e9",
        "\uff0a", "\uff01", "\uff0e", "a\u3002b", "a\uff61b", "\u0301a",
        "xn--", "xn--9", "xn--abc-", "xn--\u00e9",
        "xn--a", "\uff58\uff4e\uff0d\uff0d\uff41",  # Decodes to the control U+0080.
        "xn---9ca", "xn--e-xbb", "xn--dca",  # Noncanonical, non-NFC, uppercase.
        "xn----bga", "xn--ab---epa", "xn--11b5f",  # Hyphens and a leading mark.
        "xn--mi7c", "xn--r6j", "xn--a-p10i",  # Fullwidth, separator, replacement.
    )
    for label in invalid:
        try:
            uts46_label_to_ascii(label)
        except ValueError:
            continue
        raise AssertionError(f"accepted invalid PSL label {label!a}")

    sample = (
        "// Mozilla Public License MPL/2.0\n// ===BEGIN ICANN DOMAINS===\n"
        "*.example\n!city.example\n// ===END ICANN DOMAINS===\n"
        "// ===BEGIN PRIVATE DOMAINS===\nabc.example\n// ===END PRIVATE DOMAINS===\n"
    )
    rules, counts = parse_psl_dat(sample)
    if counts.icann_wildcards != 1 or counts.icann_exceptions != 1 or len(rules) != 3:
        raise AssertionError("PSL wildcard or exception parsing changed")
    duplicate = sample.replace("abc.example", "abc.example\n\uff21bc.example")
    try:
        parse_psl_dat(duplicate)
    except ValueError as exc:
        if "duplicate PSL rule" not in str(exc):
            raise
    else:
        raise AssertionError("accepted duplicate rules after fullwidth mapping")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync or offline-verify Mozilla PSL compact static table (psl_table.rs)."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in label and rule validation tests and exit.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root containing tools/data and crates/weneed-runtime.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Directory holding public_suffix_list.dat, test_psl.txt, and meta.json.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output psl_table.rs path.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Offline verify SHA-256 and generated psl_table.rs byte equality (zero network; default).",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Fetch upstream public_suffix_list.dat & tests/test_psl.txt and update local files.",
    )
    parser.add_argument(
        "--commit",
        type=str,
        default=None,
        help="Pin a specific upstream publicsuffix/list commit SHA (for --update or --local-file).",
    )
    parser.add_argument(
        "--commit-date",
        type=str,
        default=None,
        help="Optional commit date override (YYYY-MM-DD) for --local-file.",
    )
    parser.add_argument(
        "--sync-date",
        type=str,
        default=None,
        help="Optional UTC sync date override (YYYY-MM-DD).",
    )
    parser.add_argument(
        "--local-file",
        type=Path,
        default=None,
        help="Offline regenerate (or verify with --check) psl_table.rs from a local .dat file.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        if args.check or args.update or args.local_file is not None:
            parser.error("--self-test cannot be combined with --check, --update or --local-file")
        run_self_test()
        print("SELF-TEST PASSED: tools/sync_psl.py")
        return 0

    if args.update and args.check:
        parser.error("--update and --check cannot be combined")
    if args.update and args.local_file is not None:
        parser.error("--update and --local-file cannot be combined")

    repo_root = args.repo_root.resolve()
    data_dir = (
        args.data_dir.resolve()
        if args.data_dir is not None
        else (repo_root / DEFAULT_DATA_DIR_REL)
    )
    output_path = (
        args.output.resolve()
        if args.output is not None
        else (repo_root / DEFAULT_OUTPUT_REL)
    )

    if args.update:
        return run_update(
            data_dir=data_dir,
            output_path=output_path,
            pinned_commit=args.commit,
            override_sync_date=args.sync_date,
        )

    if args.local_file is not None and not args.check:
        return run_local_write(
            local_file=args.local_file.resolve(),
            data_dir=data_dir,
            output_path=output_path,
            override_commit=args.commit,
            override_commit_date=args.commit_date,
            override_sync_date=args.sync_date,
        )

    return run_offline_check(
        data_dir=data_dir,
        output_path=output_path,
        local_file=args.local_file.resolve() if args.local_file is not None else None,
        override_commit=args.commit,
        override_commit_date=args.commit_date,
        override_sync_date=args.sync_date,
    )


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

"""Synchronize crates/weneed-tls-certs/src/chrome_roots.rs against the official
Chromium Chrome Root Store (`net/data/ssl/chrome_root_store/root_store.textproto`
and `root_store.certs` / `certs.pem`) by computing the exact set difference
against the Cargo.lock-pinned `webpki-roots` crate.

Pure Python standard library only (zero third-party dependencies).

Examples:
  # Fetch official Chromium Root Store and regenerate chrome_roots.rs:
  python tools/sync_chrome_roots.py --cargo-home <path-to-cargo-home>

  # Verify chrome_roots.rs matches upstream Chromium Root Store (exit 0 on sync):
  python tools/sync_chrome_roots.py --check --cargo-home <path-to-cargo-home>

  # Fully offline regeneration / check from a previously saved snapshot dir:
  python tools/sync_chrome_roots.py --local-dir <dir> --cargo-home <path-to-cargo-home>
  python tools/sync_chrome_roots.py --local-dir <dir> --check --cargo-home <path-to-cargo-home>
"""

from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request


GITILES_BASE = "https://chromium.googlesource.com/chromium/src"
GITHUB_API_COMMITS = (
    "https://api.github.com/repos/chromium/chromium/commits"
    "?path=net/data/ssl/chrome_root_store&sha=main&per_page=1"
)
GITHUB_RAW_BASE = "https://raw.githubusercontent.com/chromium/chromium"
CRS_SUBDIR = "net/data/ssl/chrome_root_store"
USER_AGENT = "weneed-sync-chrome-roots/1.0"
DEFAULT_OUTPUT_REL = Path("crates/weneed-tls-certs/src/chrome_roots.rs")


def http_get(url: str, timeout: int = 30) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def resolve_upstream_commit(pinned_commit: str | None) -> tuple[str, str]:
    """Resolve the Chromium commit SHA and UTC commit date (YYYY-MM-DD)."""
    if pinned_commit:
        sha = pinned_commit.strip()
        if not re.fullmatch(r"[0-9a-fA-F]{7,40}", sha):
            raise ValueError(f"invalid Chromium commit SHA: {sha!r}")
        sha = sha.lower()
        try:
            raw = http_get(f"{GITILES_BASE}/+/{sha}?format=JSON")
            obj = json.loads(raw.decode("utf-8").lstrip(")]}'\n"))
            commit_sha = str(obj.get("commit", sha)).lower()
            commit_date = parse_gitiles_date(obj.get("committer", {}).get("time", ""))
            return commit_sha, commit_date
        except Exception:
            return sha, "unknown"

    # Prefer the exact latest commit touching net/data/ssl/chrome_root_store so
    # `--check` stays deterministic until Chrome Root Store actually changes.
    try:
        raw = http_get(GITHUB_API_COMMITS)
        commits = json.loads(raw.decode("utf-8"))
        if isinstance(commits, list) and commits:
            sha = str(commits[0]["sha"]).lower()
            iso_date = str(commits[0]["commit"]["committer"]["date"])
            commit_date = iso_date[:10]
            return sha, commit_date
    except Exception:
        pass

    # Fallback: canonical Chromium Gitiles main HEAD JSON.
    raw = http_get(f"{GITILES_BASE}/+/refs/heads/main?format=JSON")
    obj = json.loads(raw.decode("utf-8").lstrip(")]}'\n"))
    sha = str(obj["commit"]).lower()
    commit_date = parse_gitiles_date(obj.get("committer", {}).get("time", ""))
    return sha, commit_date


def parse_gitiles_date(raw_time: str) -> str:
    # Example: "Sun Dec 06 05:38:39 2026" or "Thu Dec 03 14:51:52 2026 +0000"
    cleaned = re.sub(r"\s+[+-]\d{4}$", "", raw_time.strip())
    for fmt in ("%a %b %d %H:%M:%S %Y", "%Y-%m-%d"):
        try:
            dt = datetime.datetime.strptime(cleaned, fmt)
            return dt.strftime("%Y-%m-%d")
        except ValueError:
            continue
    return "unknown"


def fetch_chromium_file(sha: str, filename: str) -> str:
    """Fetch a text file from Chromium Gitiles (canonical) or GitHub mirror."""
    gitiles_url = f"{GITILES_BASE}/+/{sha}/{CRS_SUBDIR}/{filename}?format=TEXT"
    try:
        raw = http_get(gitiles_url)
        return base64.b64decode(raw).decode("utf-8")
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise FileNotFoundError(filename) from exc
        # Fallback to official GitHub mirror on non-404 transient errors.
        github_url = f"{GITHUB_RAW_BASE}/{sha}/{CRS_SUBDIR}/{filename}"
        try:
            return http_get(github_url).decode("utf-8")
        except urllib.error.HTTPError as mirror_exc:
            if mirror_exc.code == 404:
                raise FileNotFoundError(filename) from mirror_exc
            raise


def fetch_upstream_snapshot(
    pinned_commit: str | None,
) -> tuple[str, str, str, str, str]:
    """Return (commit_sha, commit_date, textproto, certs_text, certs_filename)."""
    sha, commit_date = resolve_upstream_commit(pinned_commit)
    textproto = fetch_chromium_file(sha, "root_store.textproto")
    for candidate in ("root_store.certs", "certs.pem"):
        try:
            certs_text = fetch_chromium_file(sha, candidate)
            return sha, commit_date, textproto, certs_text, candidate
        except FileNotFoundError:
            continue
    raise RuntimeError(
        f"neither root_store.certs nor certs.pem found at Chromium commit {sha}"
    )


def load_local_snapshot(
    local_dir: Path,
    override_commit: str | None,
    override_commit_date: str | None,
    existing_meta: dict[str, str],
    check_mode: bool,
) -> tuple[str, str, str, str]:
    tp_path = local_dir / "root_store.textproto"
    if not tp_path.is_file():
        raise FileNotFoundError(f"missing {tp_path}")
    textproto = tp_path.read_text(encoding="utf-8")

    certs_text = None
    for candidate in ("root_store.certs", "certs.pem"):
        cpath = local_dir / candidate
        if cpath.is_file():
            certs_text = cpath.read_text(encoding="utf-8")
            break
    if certs_text is None:
        raise FileNotFoundError(
            f"missing root_store.certs or certs.pem in {local_dir}"
        )

    meta: dict[str, str] = {}
    meta_path = local_dir / "metadata.json"
    if meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))

    commit = (
        override_commit
        or meta.get("commit")
        or (existing_meta.get("commit") if check_mode else None)
        or "local-snapshot"
    )
    commit_date = (
        override_commit_date
        or meta.get("commit_date")
        or (existing_meta.get("commit_date") if check_mode else None)
        or "unknown"
    )
    return commit, commit_date, textproto, certs_text


def read_locked_webpki_roots_version(repo_root: Path) -> str:
    lock_path = repo_root / "Cargo.lock"
    if not lock_path.is_file():
        raise FileNotFoundError(f"Cargo.lock not found at {lock_path}")
    text = lock_path.read_text(encoding="utf-8")
    m = re.search(
        r'\[\[package\]\]\s*\nname\s*=\s*"webpki-roots"\s*\nversion\s*=\s*"([^"]+)"',
        text,
    )
    if not m:
        raise RuntimeError("webpki-roots package entry not found in Cargo.lock")
    return m.group(1)


def locate_webpki_roots_lib(
    repo_root: Path,
    version: str,
    explicit_src: Path | None,
    cargo_home: Path | None,
) -> Path:
    if explicit_src is not None:
        p = explicit_src / "src" / "lib.rs" if explicit_src.is_dir() else explicit_src
        if p.is_file():
            return p
        raise FileNotFoundError(f"webpki-roots source not found at {explicit_src}")

    search_roots: list[Path] = []
    if cargo_home is not None:
        search_roots.append(cargo_home / "registry" / "src")
    env_home = os.environ.get("CARGO_HOME")
    if env_home:
        search_roots.append(Path(env_home) / "registry" / "src")
    search_roots.append(Path.home() / ".cargo" / "registry" / "src")
    vendor_candidate = repo_root / "vendor" / f"webpki-roots-{version}" / "src" / "lib.rs"
    if vendor_candidate.is_file():
        return vendor_candidate

    for reg_src in search_roots:
        if not reg_src.is_dir():
            continue
        for index_dir in sorted(reg_src.iterdir()):
            candidate = index_dir / f"webpki-roots-{version}" / "src" / "lib.rs"
            if candidate.is_file():
                return candidate

    raise FileNotFoundError(
        f"could not locate webpki-roots-{version}/src/lib.rs; pass --cargo-home or --webpki-roots-src"
    )


def unescape_rust_byte_string(raw: str) -> bytes:
    """Decode the inside of a Rust byte string literal b\"...\"."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "\\":
            out.append(ord(ch))
            i += 1
            continue
        i += 1
        if i >= n:
            raise ValueError("dangling backslash in Rust byte string")
        esc = raw[i]
        if esc == "x":
            if i + 2 >= n:
                raise ValueError("truncated \\x escape")
            out.append(int(raw[i + 1 : i + 3], 16))
            i += 3
        elif esc == "n":
            out.append(0x0A)
            i += 1
        elif esc == "r":
            out.append(0x0D)
            i += 1
        elif esc == "t":
            out.append(0x09)
            i += 1
        elif esc == "0":
            out.append(0x00)
            i += 1
        elif esc in ("\\", '"', "'"):
            out.append(ord(esc))
            i += 1
        elif esc == "\n":
            i += 1
            while i < n and raw[i] in (" ", "\t"):
                i += 1
        else:
            raise ValueError(f"unsupported Rust escape \\{esc!r}")
    return bytes(out)


def parse_webpki_roots(lib_rs_path: Path) -> dict[str, dict[str, object]]:
    """Parse webpki-roots src/lib.rs into {sha256_hex: {label, subject, spki, der}}."""
    text = lib_rs_path.read_text(encoding="utf-8")
    pattern = re.compile(r"/\*(.*?)\*/\s*TrustAnchor\s*\{(.*?)\n\s*\}", re.S)
    anchors: dict[str, dict[str, object]] = {}

    for comment, body in pattern.findall(text):
        pem_match = re.search(
            r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
            comment,
            re.S,
        )
        if not pem_match:
            raise ValueError("webpki-roots entry missing PEM block in comment")
        b64 = re.sub(r"[^A-Za-z0-9+/=]", "", pem_match.group(1))
        der = base64.b64decode(b64)
        sha256_hex = hashlib.sha256(der).hexdigest()

        fp_match = re.search(r"SHA256 Fingerprint:\s*([0-9a-fA-F:]+)", comment)
        if fp_match:
            declared = fp_match.group(1).replace(":", "").lower()
            if declared != sha256_hex:
                raise ValueError(
                    f"webpki-roots SHA-256 mismatch: comment={declared} actual={sha256_hex}"
                )

        label_match = re.search(r'Label:\s*"([^"]+)"', comment)
        label = label_match.group(1) if label_match else sha256_hex

        subj_match = re.search(
            r'subject:\s*Der::from_slice\(b"((?:\\.|[^"\\])*)"\)', body
        )
        spki_match = re.search(
            r'subject_public_key_info:\s*Der::from_slice\(b"((?:\\.|[^"\\])*)"\)',
            body,
        )
        if not subj_match or not spki_match:
            raise ValueError(f"missing subject/spki for webpki-roots entry {label}")

        subject = unescape_rust_byte_string(subj_match.group(1))
        spki = unescape_rust_byte_string(spki_match.group(1))
        if sha256_hex in anchors:
            raise ValueError(f"duplicate SHA-256 in webpki-roots: {sha256_hex}")
        anchors[sha256_hex] = {
            "label": label,
            "subject": subject,
            "spki": spki,
            "der": der,
        }

    if not anchors:
        raise RuntimeError(f"parsed 0 anchors from {lib_rs_path}")
    return anchors


def strip_textproto_comments(text: str) -> str:
    """Strip `#` comments outside single- or double-quoted strings while preserving LF newlines."""
    out_lines: list[str] = []
    for line in text.split("\n"):
        quote: str | None = None
        escaped = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if quote is not None:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = None
            else:
                if ch in ('"', "'"):
                    quote = ch
                elif ch == "#":
                    cut = idx
                    break
        out_lines.append(line[:cut])
    return "\n".join(out_lines)


def parse_pem_certs_map(certs_text: str) -> dict[str, tuple[bytes, str]]:
    """Parse PEM CERTIFICATE blocks into {sha256_hex: (der_bytes, subject_hint)}."""
    out: dict[str, tuple[bytes, str]] = {}
    pem_re = re.compile(
        r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----", re.S
    )
    last_end = 0
    for m in pem_re.finditer(certs_text):
        preamble = certs_text[last_end : m.start()]
        last_end = m.end()
        b64 = re.sub(r"\s+", "", m.group(1))
        der = base64.b64decode(b64)
        validate_x509_der_outer(der)
        sha256_hex = hashlib.sha256(der).hexdigest()
        subj_match = re.search(r"(?m)^\s*Subject:\s*(.+)$", preamble)
        subject_hint = subj_match.group(1).strip() if subj_match else ""
        out[sha256_hex] = (der, subject_hint)
    return out


def validate_x509_der_outer(der: bytes) -> None:
    if len(der) < 4 or der[0] != 0x30:
        raise ValueError("DER certificate does not start with ASN.1 SEQUENCE (0x30)")
    first_len = der[1]
    if first_len < 0x80:
        total = 2 + first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or num_octets > 4 or len(der) < 2 + num_octets:
            raise ValueError("invalid DER length octets")
        length = int.from_bytes(der[2 : 2 + num_octets], "big")
        total = 2 + num_octets + length
    if total != len(der):
        raise ValueError(
            f"DER outer SEQUENCE length mismatch: declared={total} actual={len(der)}"
        )


TEXTPROTO_WHITESPACE = " \t\n\r\v\f"
TEXTPROTO_IDENT_RE = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")
TEXTPROTO_INT_RE = re.compile(
    r"(0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)"
)
TEXTPROTO_SCALAR_DELIMS = set(TEXTPROTO_WHITESPACE) | {"#", ",", ";", "}", ">", "]"}

_TEXTPROTO_SIMPLE_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "?": "?",
    "'": "'",
    '"': '"',
}


class _TextprotoMessage:
    """Structured Protobuf text-format message storing ordered (field, value) pairs."""

    __slots__ = ("fields",)

    def __init__(self, fields: list[tuple[str, object]]) -> None:
        self.fields = fields


class _TextprotoScalar:
    """Unquoted Protobuf text-format scalar token (number, bool, enum identifier)."""

    __slots__ = ("raw",)

    def __init__(self, raw: str) -> None:
        self.raw = raw


class _TextprotoParser:
    """Spec-compliant recursive-descent parser for Protobuf Text Format."""

    def __init__(self, text: str) -> None:
        self.src = text
        self.n = len(text)
        self.i = 0

    def _skip_ws_and_comments(self) -> None:
        while self.i < self.n:
            ch = self.src[self.i]
            if ch in TEXTPROTO_WHITESPACE:
                self.i += 1
            elif ch == "#":
                nl = self.src.find("\n", self.i + 1)
                self.i = self.n if nl == -1 else nl + 1
            else:
                break

    def _parse_single_string_literal(self) -> str:
        quote = self.src[self.i]
        self.i += 1
        out: list[str] = []
        while self.i < self.n:
            ch = self.src[self.i]
            if ch == quote:
                self.i += 1
                return "".join(out)
            if ch == "\n":
                raise ValueError(f"unterminated string literal at offset {self.i}")
            if ch != "\\":
                out.append(ch)
                self.i += 1
                continue
            self.i += 1
            if self.i >= self.n:
                raise ValueError(f"dangling escape in string literal at offset {self.i}")
            esc = self.src[self.i]
            if esc in _TEXTPROTO_SIMPLE_ESCAPES:
                out.append(_TEXTPROTO_SIMPLE_ESCAPES[esc])
                self.i += 1
            elif esc in "01234567":
                end = min(self.i + 3, self.n)
                oct_digits = []
                while self.i < end and self.src[self.i] in "01234567":
                    oct_digits.append(self.src[self.i])
                    self.i += 1
                out.append(chr(int("".join(oct_digits), 8)))
            elif esc in ("x", "X"):
                self.i += 1
                hex_digits = []
                while (
                    self.i < self.n
                    and len(hex_digits) < 2
                    and self.src[self.i] in "0123456789abcdefABCDEF"
                ):
                    hex_digits.append(self.src[self.i])
                    self.i += 1
                if not hex_digits:
                    raise ValueError(f"invalid hex escape at offset {self.i}")
                out.append(chr(int("".join(hex_digits), 16)))
            elif esc == "u":
                hex_str = self.src[self.i + 1 : self.i + 5]
                if len(hex_str) != 4 or not all(
                    c in "0123456789abcdefABCDEF" for c in hex_str
                ):
                    raise ValueError(f"invalid \\u escape at offset {self.i}")
                out.append(chr(int(hex_str, 16)))
                self.i += 5
            elif esc == "U":
                hex_str = self.src[self.i + 1 : self.i + 9]
                if len(hex_str) != 8 or not all(
                    c in "0123456789abcdefABCDEF" for c in hex_str
                ):
                    raise ValueError(f"invalid \\U escape at offset {self.i}")
                out.append(chr(int(hex_str, 16)))
                self.i += 9
            else:
                raise ValueError(f"unsupported string escape \\{esc!r} at offset {self.i}")
        raise ValueError("unterminated string literal at EOF")

    def _parse_string(self) -> str:
        parts = [self._parse_single_string_literal()]
        while True:
            self._skip_ws_and_comments()
            if self.i < self.n and self.src[self.i] in ('"', "'"):
                parts.append(self._parse_single_string_literal())
            else:
                break
        return "".join(parts)

    def _parse_scalar(self) -> _TextprotoScalar:
        start = self.i
        prefix = ""
        if self.src[self.i] == "-":
            self.i += 1
            self._skip_ws_and_comments()
            if self.i >= self.n or self.src[self.i] in TEXTPROTO_SCALAR_DELIMS:
                raise ValueError(f"unexpected '-' without value at offset {start}")
            prefix = "-"
        tok_start = self.i
        while self.i < self.n and self.src[self.i] not in TEXTPROTO_SCALAR_DELIMS:
            if self.src[self.i] in ('"', "'", "{", "<", "[", ":"):
                raise ValueError(
                    f"unexpected character {self.src[self.i]!r} in scalar at offset {self.i}"
                )
            self.i += 1
        token = self.src[tok_start : self.i]
        if not token:
            raise ValueError(f"empty scalar token at offset {start}")
        return _TextprotoScalar(prefix + token)

    def _parse_message_body(self, closing: str | None) -> _TextprotoMessage:
        fields: list[tuple[str, object]] = []
        while True:
            self._skip_ws_and_comments()
            if self.i >= self.n:
                if closing is not None:
                    raise ValueError("unterminated block in root_store.textproto")
                return _TextprotoMessage(fields)
            if closing is not None and self.src[self.i] == closing:
                self.i += 1
                return _TextprotoMessage(fields)

            m = TEXTPROTO_IDENT_RE.match(self.src, self.i)
            if not m:
                raise ValueError(
                    f"unexpected token in textproto at offset {self.i}: {self.src[self.i : self.i + 40]!r}"
                )
            key = m.group(0)
            self.i = m.end()
            self._skip_ws_and_comments()

            if self.i < self.n and self.src[self.i] == ":":
                self.i += 1
                self._skip_ws_and_comments()
                if self.i >= self.n:
                    raise ValueError(f"missing value after {key!r} at offset {self.i}")
                ch = self.src[self.i]
                if ch == "[":
                    values = self._parse_list()
                    for item in values:
                        fields.append((key, item))
                else:
                    fields.append((key, self._parse_value()))
            elif self.i < self.n and self.src[self.i] in ("{", "<"):
                fields.append((key, self._parse_message()))
            else:
                raise ValueError(f"expected ':' or message block after {key!r} at offset {self.i}")

            self._skip_ws_and_comments()
            if self.i < self.n and self.src[self.i] in (",", ";"):
                self.i += 1

    def _parse_message(self) -> _TextprotoMessage:
        opener = self.src[self.i]
        closing = "}" if opener == "{" else ">"
        self.i += 1
        return self._parse_message_body(closing)

    def _parse_list(self) -> list[object]:
        self.i += 1  # consume '['
        items: list[object] = []
        while True:
            self._skip_ws_and_comments()
            if self.i >= self.n:
                raise ValueError("unterminated list in root_store.textproto")
            if self.src[self.i] == "]":
                self.i += 1
                return items
            items.append(self._parse_value())
            self._skip_ws_and_comments()
            if self.i >= self.n:
                raise ValueError("unterminated list in root_store.textproto")
            if self.src[self.i] == ",":
                self.i += 1
                continue
            if self.src[self.i] == "]":
                self.i += 1
                return items
            raise ValueError(
                f"expected ',' or ']' in list at offset {self.i}: {self.src[self.i : self.i + 20]!r}"
            )

    def _parse_value(self) -> object:
        ch = self.src[self.i]
        if ch in ("{", "<"):
            return self._parse_message()
        if ch in ('"', "'"):
            return self._parse_string()
        return self._parse_scalar()

    def parse_root(self) -> _TextprotoMessage:
        return self._parse_message_body(None)


def _parse_textproto_int64_nonneg(value: object, field_name: str) -> int:
    if not isinstance(value, _TextprotoScalar):
        raise ValueError(f"invalid {field_name}: expected integer scalar")
    raw = value.raw
    negative = raw.startswith("-")
    digits = raw[1:] if negative else raw
    m = TEXTPROTO_INT_RE.fullmatch(digits)
    if m is None:
        raise ValueError(f"invalid {field_name}: {raw!r}")
    base = (
        16 if digits.startswith(("0x", "0X"))
        else 8 if digits.startswith("0")
        else 10
    )
    parsed = int(digits, base)
    if negative:
        parsed = -parsed
    # Chromium uses int64; the generated Rust constant is u64.
    if not 0 <= parsed < (1 << 63):
        raise ValueError(f"{field_name} must be between 0 and 2^63 - 1")
    return parsed


def _parse_textproto_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, _TextprotoScalar):
        raise ValueError(f"invalid boolean field {field_name}: expected scalar")
    if value.raw in ("true", "True", "t", "1"):
        return True
    if value.raw in ("false", "False", "f", "0"):
        return False
    raise ValueError(f"invalid boolean literal for {field_name}: {value.raw!r}")


def parse_chrome_root_store(
    textproto: str, certs_map: dict[str, tuple[bytes, str]]
) -> tuple[int, dict[str, tuple[bytes, str]]]:
    """Parse Chromium root_store.textproto and return (version_major, {sha256_hex: (der, label)}).

    Follows Chromium `net/cert/root_store.proto`:
    - Only `trust_anchors` define the Chrome Root Store TLS root CAs (matches
      Chromium's own generated `root_store.md` Trusted + Constrained Roots).
    - `additional_certs` (EUTL QWACs and short-lived TLS Trust Anchor ID
      intermediates requiring `enforce_anchor_expiry` / `enforce_anchor_constraints`)
      are NOT added as unconstrained `rustls::RootCertStore` roots.
    - Any `trust_anchors` entry explicitly marked `tls_trust_anchor: false`,
      `distrusted: true`, `removed: true`, or `test_only: true` is excluded.
    """
    raw_lines = textproto.split("\n")
    # Map sha256_hex -> preceding comment line for readable diagnostics
    comment_hints: dict[str, str] = {}
    recent_comments: list[str] = []
    for line in raw_lines:
        stripped = line.strip()
        if stripped.startswith("#"):
            text_c = stripped.lstrip("#").strip()
            if text_c and not text_c.startswith("http") and not text_c.startswith("Constraint date"):
                recent_comments.append(text_c)
        elif "sha256_hex" in stripped:
            hm = re.search(r'sha256_hex\s*:\s*["\']([0-9a-fA-F]{64})["\']', stripped)
            if hm and recent_comments:
                comment_hints[hm.group(1).lower()] = recent_comments[-1]
            recent_comments.clear()
        elif stripped in ("}", ">", "};", ">,"):
            recent_comments.clear()

    root = _TextprotoParser(textproto).parse_root()
    version_major: int | None = None
    active_anchors: dict[str, tuple[bytes, str]] = {}

    for key, value in root.fields:
        if key == "version_major":
            if version_major is not None:
                raise ValueError("duplicate version_major in root_store.textproto")
            version_major = _parse_textproto_int64_nonneg(value, "version_major")
            continue
        if key != "trust_anchors":
            continue
        if not isinstance(value, _TextprotoMessage):
            raise ValueError("trust_anchors entry must be a message block")

        excluded = False
        sha256_hex: str | None = None
        for field_name, field_value in value.fields:
            if field_name == "tls_trust_anchor":
                if not _parse_textproto_bool(field_value, field_name):
                    excluded = True
            elif field_name in ("distrusted", "removed", "test_only"):
                if _parse_textproto_bool(field_value, field_name):
                    excluded = True
            elif field_name == "sha256_hex":
                if not isinstance(field_value, str) or not re.fullmatch(
                    r"[0-9a-fA-F]{64}", field_value
                ):
                    raise ValueError(
                        f"trust_anchors block has invalid sha256_hex: {field_value!r}"
                    )
                sha256_hex = field_value.lower()

        if excluded:
            continue
        if sha256_hex is None:
            raise ValueError("trust_anchors block missing sha256_hex")
        if sha256_hex not in certs_map:
            raise KeyError(
                f"Chrome Root Store anchor {sha256_hex} missing from certs bundle"
            )
        der, subj_hint = certs_map[sha256_hex]
        label = subj_hint or comment_hints.get(sha256_hex, sha256_hex)
        active_anchors[sha256_hex] = (der, label)

    if version_major is None:
        raise ValueError("version_major missing from root_store.textproto")
    if not active_anchors:
        raise ValueError("parsed 0 active trust_anchors from root_store.textproto")
    return version_major, active_anchors


def format_rust_byte_string(data: bytes) -> str:
    """Format bytes as a Rust b\"...\" literal without octal-escape ambiguity."""
    parts = ['b"']
    for b in data:
        if b == 0x22:  # '"'
            parts.append('\\"')
        elif b == 0x5C:  # '\\'
            parts.append("\\\\")
        elif 0x20 <= b <= 0x7E:
            parts.append(chr(b))
        else:
            parts.append(f"\\x{b:02x}")
    parts.append('"')
    return "".join(parts)


def format_der_byte_array(der: bytes, indent: str = "        ") -> str:
    lines: list[str] = []
    for offset in range(0, len(der), 16):
        chunk = der[offset : offset + 16]
        hex_items = ", ".join(f"0x{b:02x}" for b in chunk)
        lines.append(f"{indent}{hex_items},")
    return "\n".join(lines)


def sanitize_comment(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def extract_existing_metadata(output_path: Path) -> dict[str, str]:
    if not output_path.is_file():
        return {}
    text = output_path.read_text(encoding="utf-8")
    meta: dict[str, str] = {}
    for key, const_name in (
        ("commit", "CHROME_ROOT_STORE_COMMIT"),
        ("commit_date", "CHROME_ROOT_STORE_COMMIT_DATE"),
        ("sync_date", "CHROME_ROOT_STORE_SYNC_DATE"),
    ):
        m = re.search(rf'pub const {const_name}: &str = "([^"]+)";', text)
        if m:
            meta[key] = m.group(1)
    return meta


def render_chrome_roots_rs(
    *,
    commit_sha: str,
    commit_date: str,
    sync_date: str,
    version_major: int,
    webpki_version: str,
    chrome_total: int,
    webpki_total: int,
    excluded: list[tuple[str, str, bytes, bytes]],
    extra: list[tuple[str, str, bytes]],
) -> str:
    lines: list[str] = [
        "// @generated by tools/sync_chrome_roots.py — DO NOT EDIT BY HAND.",
        "// SPDX-FileCopyrightText: 2015 The Chromium Authors",
        "// SPDX-FileCopyrightText: webpki-roots contributors",
        "// SPDX-License-Identifier: BSD-3-Clause AND CDLA-Permissive-2.0",
        "//",
        f"// Upstream source: {GITILES_BASE}/+/{commit_sha}/{CRS_SUBDIR}",
        f"// Chromium commit: {commit_sha} ({commit_date})",
        f"// Chrome Root Store version_major: {version_major}",
        f"// Sync date (UTC): {sync_date}",
        f"// Base crate: webpki-roots = {webpki_version} ({webpki_total} anchors)",
        f"// Diff summary: {chrome_total} Chrome active roots = {webpki_total} webpki-roots - {len(excluded)} excluded + {len(extra)} extra",
        "//",
        "// Scope note: reflects Chromium `root_store.textproto` `trust_anchors` (Trusted + Constrained",
        "// Root CAs). `additional_certs` (EUTL/QWAC and short-lived Trust Anchor ID intermediates",
        "// requiring `enforce_anchor_expiry` / `enforce_anchor_constraints`) are intentionally excluded",
        "// because `rustls::RootCertStore` anchors do not carry anchor expiry or path constraints.",
        "",
        "use rustls::RootCertStore;",
        "use rustls::pki_types::{CertificateDer, TrustAnchor};",
        "",
        "use crate::raw_tls_config::RawTlsConfigError;",
        "",
        "/// Upstream Chromium Git commit SHA for the synchronized Chrome Root Store snapshot.",
        f'pub const CHROME_ROOT_STORE_COMMIT: &str = "{commit_sha}";',
        "",
        "/// UTC commit date (`YYYY-MM-DD`) of `CHROME_ROOT_STORE_COMMIT`.",
        f'pub const CHROME_ROOT_STORE_COMMIT_DATE: &str = "{commit_date}";',
        "",
        "/// UTC date (`YYYY-MM-DD`) when this file was synchronized by `tools/sync_chrome_roots.py`.",
        f'pub const CHROME_ROOT_STORE_SYNC_DATE: &str = "{sync_date}";',
        "",
        "/// Upstream Chrome Root Store `version_major` from `root_store.textproto`.",
        f"pub const CHROME_ROOT_STORE_VERSION_MAJOR: u64 = {version_major};",
        "",
        "/// Locked `webpki-roots` crate version against which the diff was computed.",
        f'pub const WEBPKI_ROOTS_VERSION: &str = "{webpki_version}";',
        "",
        "/// Total active TLS root anchors in the synchronized Chrome Root Store.",
        f"pub const CHROME_ROOT_STORE_ANCHOR_COUNT: usize = {chrome_total};",
        "",
        "/// Anchors present in `webpki-roots` but absent from the official Chrome Root Store.",
        "///",
        "/// Each tuple is `(subject_der, subject_public_key_info_der)` matching `TrustAnchor` fields",
        "/// unambiguously even if two CAs share a Distinguished Name.",
        "pub const CHROME_EXCLUDED: &[(&[u8], &[u8])] = &[",
    ]

    for sha256_hex, label, subject, spki in excluded:
        lines.append(f"    // sha256={sha256_hex} | {sanitize_comment(label)}")
        lines.append("    (")
        lines.append(f"        {format_rust_byte_string(subject)},")
        lines.append(f"        {format_rust_byte_string(spki)},")
        lines.append("    ),")

    lines.extend(
        [
            "];",
            "",
            "/// X.509 DER certificates present in the official Chrome Root Store but absent from `webpki-roots`.",
            "pub const CHROME_EXTRA_ROOTS: &[&[u8]] = &[",
        ]
    )

    for sha256_hex, label, der in extra:
        lines.append(
            f"    // sha256={sha256_hex} | {sanitize_comment(label)} ({len(der)} bytes)"
        )
        lines.append("    &[")
        lines.append(format_der_byte_array(der))
        lines.append("    ],")

    lines.extend(
        [
            "];",
            "",
            "// SPDX-SnippetBegin",
            "// SPDX-SnippetCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb",
            "// SPDX-License-Identifier: BSD-3-Clause",
            "",
            "/// Returns whether a `webpki-roots` anchor is excluded from the Chrome Root Store.",
            "#[must_use]",
            "pub fn is_chrome_excluded(anchor: &TrustAnchor<'_>) -> bool {",
            "    CHROME_EXCLUDED.iter().any(|(subject, spki)| {",
            "        anchor.subject.as_ref() == *subject",
            "            && anchor.subject_public_key_info.as_ref() == *spki",
            "    })",
            "}",
            "",
            "/// Loads the official Chrome Root Store into `store` by combining filtered `webpki-roots`",
            "/// anchors with `CHROME_EXTRA_ROOTS`.",
            "///",
            "/// # Errors",
            "///",
            "/// Returns [`RawTlsConfigError::InvalidCertificate`] if any embedded DER certificate",
            "/// in [`CHROME_EXTRA_ROOTS`] fails X.509 anchor parsing.",
            "pub fn load_chrome_roots_into(store: &mut RootCertStore) -> Result<(), RawTlsConfigError> {",
            "    store.extend(",
            "        webpki_roots::TLS_SERVER_ROOTS",
            "            .iter()",
            "            .filter(|anchor| !is_chrome_excluded(anchor))",
            "            .cloned(),",
            "    );",
            "    for &der in CHROME_EXTRA_ROOTS {",
            "        store",
            "            .add(CertificateDer::from(der))",
            "            .map_err(|_| RawTlsConfigError::InvalidCertificate)?;",
            "    }",
            "    Ok(())",
            "}",
            "",
            "/// Returns the full set of official Chrome Root Store TLS server trust anchors.",
            "#[must_use]",
            "pub fn chrome_tls_server_roots() -> Vec<TrustAnchor<'static>> {",
            "    let mut anchors: Vec<TrustAnchor<'static>> = webpki_roots::TLS_SERVER_ROOTS",
            "        .iter()",
            "        .filter(|anchor| !is_chrome_excluded(anchor))",
            "        .cloned()",
            "        .collect();",
            "    anchors.reserve(CHROME_EXTRA_ROOTS.len());",
            "    for &der in CHROME_EXTRA_ROOTS {",
            "        let cert = CertificateDer::from(der);",
            "        if let Ok(anchor) = webpki::anchor_from_trusted_cert(&cert) {",
            "            anchors.push(anchor.to_owned());",
            "        }",
            "    }",
            "    anchors",
            "}",
            "",
            "#[cfg(test)]",
            "mod tests {",
            "    use std::collections::HashSet;",
            "",
            "    use super::*;",
            "",
            "    #[test]",
            "    fn chrome_root_store_matches_synced_diff_counts() {",
            "        let mozilla_len = webpki_roots::TLS_SERVER_ROOTS.len();",
            "        let chrome = chrome_tls_server_roots();",
            "        assert_ne!(chrome, [] as [TrustAnchor<'_>; 0]);",
            "        assert_eq!(",
            "            mozilla_len - CHROME_EXCLUDED.len() + CHROME_EXTRA_ROOTS.len(),",
            "            CHROME_ROOT_STORE_ANCHOR_COUNT,",
            "        );",
            "        assert_eq!(chrome.len(), CHROME_ROOT_STORE_ANCHOR_COUNT);",
            "",
            "        let mut store = RootCertStore::empty();",
            "        load_chrome_roots_into(&mut store).unwrap();",
            "        assert_eq!(store.len(), CHROME_ROOT_STORE_ANCHOR_COUNT);",
            "    }",
            "",
            "    #[test]",
            "    fn chrome_excluded_entries_exist_in_webpki_and_are_absent_from_chrome() {",
            "        let webpki_keys: HashSet<(&[u8], &[u8])> = webpki_roots::TLS_SERVER_ROOTS",
            "            .iter()",
            "            .map(|a| (a.subject.as_ref(), a.subject_public_key_info.as_ref()))",
            "            .collect();",
            "        let mut seen_excluded = HashSet::new();",
            "        for &entry in CHROME_EXCLUDED {",
            "            assert!(",
            "                seen_excluded.insert(entry),",
            "                \"duplicate entry in CHROME_EXCLUDED\"",
            "            );",
            "            assert!(",
            "                webpki_keys.contains(&entry),",
            "                \"CHROME_EXCLUDED entry missing from webpki_roots::TLS_SERVER_ROOTS\"",
            "            );",
            "        }",
            "",
            "        let chrome = chrome_tls_server_roots();",
            "        for anchor in &chrome {",
            "            assert!(!is_chrome_excluded(anchor));",
            "        }",
            "    }",
            "",
            "    #[test]",
            "    fn chrome_extra_roots_parse_cleanly_and_have_zero_overlap_with_webpki() {",
            "        let webpki_keys: HashSet<(&[u8], &[u8])> = webpki_roots::TLS_SERVER_ROOTS",
            "            .iter()",
            "            .map(|a| (a.subject.as_ref(), a.subject_public_key_info.as_ref()))",
            "            .collect();",
            "        let mut seen_extra = HashSet::new();",
            "        for (idx, &der) in CHROME_EXTRA_ROOTS.iter().enumerate() {",
            "            let (_, parsed) = x509_parser::parse_x509_certificate(der)",
            "                .unwrap_or_else(|err| panic!(\"CHROME_EXTRA_ROOTS[{idx}] invalid X.509 DER: {err}\"));",
            "            assert!(parsed.is_ca(), \"CHROME_EXTRA_ROOTS[{idx}] is not a CA certificate\");",
            "            let cert = CertificateDer::from(der);",
            "            let anchor = webpki::anchor_from_trusted_cert(&cert)",
            "                .unwrap_or_else(|err| panic!(\"CHROME_EXTRA_ROOTS[{idx}] webpki anchor parse failed: {err:?}\"));",
            "            let key = (",
            "                anchor.subject.as_ref().to_vec(),",
            "                anchor.subject_public_key_info.as_ref().to_vec(),",
            "            );",
            "            assert!(",
            "                !webpki_keys.contains(&(key.0.as_slice(), key.1.as_slice())),",
            "                \"CHROME_EXTRA_ROOTS[{idx}] overlaps with webpki_roots::TLS_SERVER_ROOTS\"",
            "            );",
            "            assert!(",
            "                seen_extra.insert(key),",
            "                \"duplicate anchor in CHROME_EXTRA_ROOTS[{idx}]\"",
            "            );",
            "        }",
            "    }",
            "}",
            "",
        ]
    )
    lines.extend(["// SPDX-SnippetEnd", ""])
    return "\n".join(lines)


def run_self_test() -> None:
    """Verify textproto parsing and Chrome Root Store exclusion semantics."""
    h1 = "a" * 64
    h2 = "b" * 64
    certs = {
        h1: (b"\x30\x02\x00\x00", "CN=Anchor One"),
        h2: (b"\x30\x02\x00\x01", "CN=Anchor Two"),
    }

    # Positive: hex/octal/zero/-0/CRLF/comments with VT/FF/CR/semicolons/newlines/lists/angle brackets/single quotes/concat.
    assert parse_chrome_root_store(
        f'version_major: 0x10; trust_anchors {{ sha256_hex: "{h1}" }};', certs
    )[0] == 16
    assert parse_chrome_root_store(
        f'version_major: 010\ntrust_anchors:\n{{ sha256_hex: "{h1}" }}', certs
    )[0] == 8
    assert parse_chrome_root_store(
        f'version_major: -0\r\ntrust_anchors < sha256_hex: \'{h1[:32]}\' "{h1[32:]}" >,\r\n',
        certs,
    )[0] == 0
    assert parse_chrome_root_store(
        f'# comment\x0bversion_major: 999\x0c\r\nother_scalar: 1; version_major: 99\n'
        f'trust_anchors: [{{ note: \'a # }} > b\' sha256_hex: "{h1}" }}]',
        certs,
    )[0] == 99

    # Positive: nested submessage `removed: true` must NOT exclude parent anchor; bool aliases DO exclude.
    ver, anchors = parse_chrome_root_store(
        f"""
        version_major: 42
        trust_anchors {{
          sha256_hex: "{h1}"
          ev_policy_oids: ["1.2.3", "4.5.6"]
          constraints {{
            removed: true
            sct_not_after_sec: 12345
          }}
        }}
        trust_anchors {{
          sha256_hex: "{h2}"
          tls_trust_anchor: False
        }}
        trust_anchors {{
          sha256_hex: "{h2}"
          distrusted: 1
        }}
        trust_anchors {{
          sha256_hex: "{h2}"
          removed: t
        }}
        trust_anchors {{
          sha256_hex: "{h2}"
          test_only: True
        }}
        additional_certs {{
          sha256_hex: "{h2}"
        }}
        """,
        certs,
    )
    assert ver == 42 and list(anchors.keys()) == [h1], (ver, anchors)

    # Positive: strip_textproto_comments preserves `#` inside both single and double quotes.
    assert strip_textproto_comments("a: 'x # y' # tail\nb: \"p # q\" # tail2") == (
        "a: 'x # y' \nb: \"p # q\" "
    )

    # Negative: invalid version_major, duplicates, missing colon, bad bool, invalid octal/sign/overflow.
    for bad in [
        f'version_major: -1\ntrust_anchors {{ sha256_hex: "{h1}" }}',
        f'version_major: {1 << 63}\ntrust_anchors {{ sha256_hex: "{h1}" }}',
        f'version_major: +5\ntrust_anchors {{ sha256_hex: "{h1}" }}',
        f'version_major: 08\ntrust_anchors {{ sha256_hex: "{h1}" }}',
        f'version_major: 1_000\ntrust_anchors {{ sha256_hex: "{h1}" }}',
        f'version_major {{ }}\ntrust_anchors {{ sha256_hex: "{h1}" }}',
        f'version_major: 1\nversion_major: 2\ntrust_anchors {{ sha256_hex: "{h1}" }}',
        f'version_major: 1\ntrust_anchors {{ sha256_hex: "{h1}" distrusted: maybe }}',
        f'version_major: 1\ntrust_anchors {{ sha256_hex: "{h1}"',
    ]:
        try:
            parse_chrome_root_store(bad, certs)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for invalid textproto: {bad!r}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sync chrome_roots.rs against the official Chromium Root Store."
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in textproto parser self-tests and exit.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root containing Cargo.lock and crates/weneed-tls-certs.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output chrome_roots.rs path (defaults to <repo-root>/crates/weneed-tls-certs/src/chrome_roots.rs).",
    )
    parser.add_argument(
        "--local-dir",
        type=Path,
        default=None,
        help="Offline directory containing root_store.textproto and root_store.certs (or certs.pem).",
    )
    parser.add_argument(
        "--save-local-dir",
        type=Path,
        default=None,
        help="Optional directory where fetched upstream files + metadata.json will be saved.",
    )
    parser.add_argument(
        "--cargo-home",
        type=Path,
        default=None,
        help="Cargo home directory containing registry/src/*/webpki-roots-<ver>.",
    )
    parser.add_argument(
        "--webpki-roots-src",
        type=Path,
        default=None,
        help="Direct path to webpki-roots-<ver> directory or its src/lib.rs.",
    )
    parser.add_argument(
        "--commit",
        type=str,
        default=None,
        help="Pin a specific Chromium Git commit SHA.",
    )
    parser.add_argument(
        "--commit-date",
        type=str,
        default=None,
        help="Override commit date (YYYY-MM-DD) when using --local-dir without metadata.json.",
    )
    parser.add_argument(
        "--sync-date",
        type=str,
        default=None,
        help="Override sync date (YYYY-MM-DD); defaults to UTC today on write or existing date on --check.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify output file is in exact sync; exit 0 on match, non-zero on drift.",
    )
    args = parser.parse_args(argv)
    if args.self_test:
        run_self_test()
        print("SELF-TEST PASSED: tools/sync_chrome_roots.py")
        return 0

    repo_root = args.repo_root.resolve()
    output_path = (
        args.output.resolve()
        if args.output is not None
        else (repo_root / DEFAULT_OUTPUT_REL)
    )
    existing_meta = extract_existing_metadata(output_path)

    webpki_version = read_locked_webpki_roots_version(repo_root)
    webpki_lib = locate_webpki_roots_lib(
        repo_root=repo_root,
        version=webpki_version,
        explicit_src=args.webpki_roots_src,
        cargo_home=args.cargo_home,
    )
    webpki_anchors = parse_webpki_roots(webpki_lib)

    if args.local_dir is not None:
        commit_sha, commit_date, textproto, certs_text = load_local_snapshot(
            local_dir=args.local_dir.resolve(),
            override_commit=args.commit,
            override_commit_date=args.commit_date,
            existing_meta=existing_meta,
            check_mode=args.check,
        )
    else:
        commit_sha, commit_date, textproto, certs_text, certs_fname = (
            fetch_upstream_snapshot(args.commit)
        )
        if args.save_local_dir is not None:
            save_dir = args.save_local_dir.resolve()
            save_dir.mkdir(parents=True, exist_ok=True)
            (save_dir / "root_store.textproto").write_text(
                textproto.replace("\r\n", "\n"), encoding="utf-8", newline="\n"
            )
            (save_dir / certs_fname).write_text(
                certs_text.replace("\r\n", "\n"), encoding="utf-8", newline="\n"
            )
            (save_dir / "metadata.json").write_text(
                json.dumps(
                    {
                        "commit": commit_sha,
                        "commit_date": commit_date,
                        "certs_file": certs_fname,
                        "source": f"{GITILES_BASE}/+/{commit_sha}/{CRS_SUBDIR}",
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
                newline="\n",
            )

    if args.sync_date:
        sync_date = args.sync_date
    elif args.check and re.fullmatch(
        r"\d{4}-\d{2}-\d{2}", existing_meta.get("sync_date", "")
    ):
        sync_date = existing_meta["sync_date"]
    else:
        sync_date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")

    certs_map = parse_pem_certs_map(certs_text)
    version_major, chrome_anchors = parse_chrome_root_store(textproto, certs_map)

    chrome_set = set(chrome_anchors.keys())
    webpki_set = set(webpki_anchors.keys())

    excluded_hashes = sorted(webpki_set - chrome_set)
    extra_hashes = sorted(chrome_set - webpki_set)

    excluded = [
        (
            h,
            str(webpki_anchors[h]["label"]),
            bytes(webpki_anchors[h]["subject"]),
            bytes(webpki_anchors[h]["spki"]),
        )
        for h in excluded_hashes
    ]
    extra = [
        (h, chrome_anchors[h][1], chrome_anchors[h][0])
        for h in extra_hashes
    ]

    rendered = render_chrome_roots_rs(
        commit_sha=commit_sha,
        commit_date=commit_date,
        sync_date=sync_date,
        version_major=version_major,
        webpki_version=webpki_version,
        chrome_total=len(chrome_anchors),
        webpki_total=len(webpki_anchors),
        excluded=excluded,
        extra=extra,
    )
    if "\r" in rendered:
        raise RuntimeError("rendered chrome_roots.rs unexpectedly contains CR")

    if args.check:
        if not output_path.is_file():
            print(f"DRIFT: missing {output_path}", file=sys.stderr)
            return 1
        actual = output_path.read_bytes()
        expected = rendered.encode("utf-8")
        if actual != expected:
            print(
                f"DRIFT: {output_path} is out of sync with Chromium commit {commit_sha} "
                f"(version_major={version_major}, webpki-roots={webpki_version}, "
                f"chrome={len(chrome_anchors)}, excluded={len(excluded)}, extra={len(extra)}).",
                file=sys.stderr,
            )
            return 1
        print(
            f"OK: {output_path} is in exact sync "
            f"(commit={commit_sha}, version_major={version_major}, "
            f"webpki-roots={webpki_version}, chrome={len(chrome_anchors)}, "
            f"excluded={len(excluded)}, extra={len(extra)})."
        )
        return 0

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(rendered)

    print(
        f"WROTE {output_path}: commit={commit_sha} ({commit_date}), "
        f"version_major={version_major}, webpki-roots={webpki_version} ({len(webpki_anchors)}), "
        f"chrome_active={len(chrome_anchors)}, excluded={len(excluded)}, extra={len(extra)}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

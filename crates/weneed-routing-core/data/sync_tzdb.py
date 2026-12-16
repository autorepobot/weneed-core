# SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
# SPDX-License-Identifier: BSD-3-Clause

"""Pack public-domain IANA TZif payloads. No package code is installed or run.

Use --wheel PATH with the pinned tzdata distribution, or --download for a
deliberate refresh. --check is offline and verifies the entire frozen bundle.
"""

import argparse
import hashlib
import io
import json
import os
import re
import struct
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RELEASE = "2026f"
WHEEL = (
    "https://files.pythonhosted.org/packages/0a/66/"
    "9a06c2227fedfd4919f0eaaa8b94377d9730882a7e4f95823c9a331ab5e1/"
    "tzdata-2026.6-py2.py3-none-any.whl"
)
DIGEST = "0a10eec6e13ef16b627fabed9a5f2ba61a62b1c67f327305f4e7e412a70b4aec"
HEADER = struct.Struct(">4sI")
ENTRY = struct.Struct(">IIII")
MAGIC = b"TZDB"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_wheel(data):
    if sha(data) != DIGEST:
        raise ValueError("unexpected wheel SHA-256")
    with zipfile.ZipFile(io.BytesIO(data)) as src:
        if f'IANA_VERSION = "{RELEASE}"'.encode() not in src.read("tzdata/__init__.py"):
            raise ValueError("wrong IANA release")
        zones = {}
        for path in src.namelist():
            if not path.startswith("tzdata/zoneinfo/"):
                continue
            key = path.removeprefix("tzdata/zoneinfo/")
            payload = src.read(path)
            if payload.startswith(b"TZif") and key != "Factory":
                if key in zones:
                    raise ValueError(f"duplicate entry {key}")
                zones[key] = payload
        return zones


def pack(zones):
    if not zones:
        raise ValueError("no timezone names")
    index = bytearray(HEADER.pack(MAGIC, len(zones)))
    pool = bytearray()
    base = len(index) + ENTRY.size * len(zones)
    offsets = {}
    for key, payload in sorted(zones.items()):
        if not re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*", key) or len(key) > 128:
            raise ValueError(f"invalid timezone {key}")
        if not payload.startswith(b"TZif") or payload.endswith(b"\n\n"):
            raise ValueError(f"invalid or incomplete timezone {key}")
        if payload not in offsets:
            offsets[payload] = base + len(pool)
            pool.extend(payload)
        index.extend(ENTRY.pack(base + len(pool), len(key), offsets[payload], len(payload)))
        pool.extend(key.encode("ascii"))
    return bytes(index + pool)


def unpack(data):
    magic, count = HEADER.unpack_from(data)
    if magic != MAGIC or count > (len(data) - HEADER.size) // ENTRY.size:
        raise ValueError("invalid bundle header")
    zones = {}
    for i in range(count):
        name, size, start, length = ENTRY.unpack_from(data, HEADER.size + i * ENTRY.size)
        zones[data[name:name + size].decode("ascii")] = data[start:start + length]
    return zones


def metadata(bundle, zones):
    fields = {
        "release": RELEASE,
        "source": WHEEL,
        "source_sha256": DIGEST,
        "bundle_sha256": sha(bundle),
        "names": len(zones),
        "unique_payloads": len(set(zones.values())),
    }
    return (json.dumps(fields, indent=2) + "\n").encode("ascii")


def replace(path, data):
    stream = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temp = Path(stream.name)
    try:
        with stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--wheel", type=Path)
    sources.add_argument("--download", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.check and args.download:
        parser.error("--check is offline, use --wheel for source verification")
    dest = ROOT / "tzdb.bin"
    meta = ROOT / "tzdb.meta.json"
    if args.download:
        with urllib.request.urlopen(WHEEL, timeout=45) as response:
            zones = read_wheel(response.read())
    elif args.wheel:
        zones = read_wheel(args.wheel.read_bytes())
    elif args.check:
        zones = unpack(dest.read_bytes())
    else:
        parser.error("specify --check, --wheel or --download")
    bundle = pack(zones)
    manifest = metadata(bundle, zones)
    if args.check:
        fixture = ROOT / "fixtures" / "new_york_right_2025b.tzif"
        if sha(fixture.read_bytes()) != "cc93eddc0de3d5187746755fa687d2776e6531231264af2aa6045442bf094b78":
            raise SystemExit("unexpected leap-aware New York fixture")
        factory = ROOT / "fixtures" / "factory_2026f.tzif"
        if sha(factory.read_bytes()) != "d32b579ed0a7427316bea260b9ee2675451046bd58c57c679c24f2671860af76":
            raise SystemExit("unexpected unspecified local time fixture")
        if dest.read_bytes() != bundle or meta.read_bytes() != manifest:
            raise SystemExit("tzdb bundle or metadata does not match the frozen data")
    else:
        replace(dest, bundle)
        replace(meta, manifest)
    print(f"IANA {RELEASE}: {len(zones)} names, {len(bundle)} bytes, {sha(bundle)}")


if __name__ == "__main__":
    main()

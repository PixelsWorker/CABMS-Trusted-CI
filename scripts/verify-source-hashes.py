#!/usr/bin/env python3
"""Verify every published controller source member against its SHA-256 manifest."""

from __future__ import annotations

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "SOURCE-SHA256.txt"


def main() -> int:
    lines = MANIFEST.read_text(encoding="ascii").splitlines()
    if not lines or lines[0] != "Controller source package member hashes (SHA-256):":
        raise SystemExit("invalid controller source manifest header")

    entries: dict[str, str] = {}
    for line in lines[1:]:
        digest, separator, name = line.partition("  ")
        if not separator or len(digest) != 64 or name in entries:
            raise SystemExit(f"invalid or duplicate manifest entry: {line!r}")
        if any(ch not in "0123456789abcdef" for ch in digest):
            raise SystemExit(f"invalid SHA-256 for {name}")
        path = (ROOT / name).resolve()
        if ROOT not in path.parents or not path.is_file():
            raise SystemExit(f"manifest file missing or outside repository: {name}")
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != digest:
            raise SystemExit(f"SHA-256 mismatch: {name}")
        entries[name] = digest

    expected_bundles = {
        ".ci/trusted-qa/cabms-trusted-ci-gate1-v3.tar.gz": "a4bb67c9000c6306e65d6d073e66933fdd3b379de452244e95379d36eb16493b",
        ".ci/trusted-qa/cabms-trusted-ci-gate1-v4.tar.gz": "15211f11a187bccb8fa3f2a436b8eddfdcd6ceb1f21a46acda5c257c5dd4aaa7",
        ".ci/trusted-qa/cabms-trusted-ci-gate1-v5.tar.gz": "a5654024cb258cb022e78ceb60af103b75f59dcc3e2a6405d377a2adc20953cf",
        ".ci/trusted-qa/cabms-trusted-ci-gate1-v6.tar.gz": "e7a2425b4ee6b4e9c5ace142c8480fc0f95e2d1c9189e45389ec41eeb0007255",
    }
    if any(entries.get(name) != digest for name, digest in expected_bundles.items()):
        raise SystemExit("trusted bundle digest changed")
    required = {
        ".github/workflows/gate1.yml",
        ".github/workflows/hosted-isolation-probe.yml",
        ".github/workflows/controller-ci.yml",
        "scripts/verify-source-hashes.py",
        "src/sanitize-evidence.test.py",
        *expected_bundles,
    }
    if not required.issubset(entries):
        raise SystemExit(f"controller source manifest missing required files: {sorted(required - entries.keys())}")
    if len(entries) < 20:
        raise SystemExit(f"controller source manifest incomplete: {len(entries)} entries")
    print(f"controller source manifest PASS ({len(entries)} files; v3/v4/v5 preserved and v6 pinned)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

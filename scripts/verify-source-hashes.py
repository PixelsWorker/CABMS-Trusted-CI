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

    expected_bundle = "edeefa0007401688ff489ad77c361334f25fee3c5b7d6abae78118d177d63d6d"
    bundle = ".ci/trusted-qa/cabms-trusted-ci-gate1-v3.tar.gz"
    if entries.get(bundle) != expected_bundle:
        raise SystemExit("approved v3 bundle digest changed")
    required = {
        ".github/workflows/gate1.yml",
        ".github/workflows/hosted-isolation-probe.yml",
        ".github/workflows/controller-ci.yml",
        "scripts/verify-source-hashes.py",
    }
    if not required.issubset(entries):
        raise SystemExit(f"controller source manifest missing required files: {sorted(required - entries.keys())}")
    if len(entries) < 20:
        raise SystemExit(f"controller source manifest incomplete: {len(entries)} entries")
    print(f"controller source manifest PASS ({len(entries)} files; approved v3 digest unchanged)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

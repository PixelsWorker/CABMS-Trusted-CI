#!/usr/bin/env python3
"""Copy bounded AQA and browser diagnostics after candidate processes stop."""
import json
import os
import re
import stat
import struct
import sys
import zlib


def main(aqa_dir, browser_dir, output_dir):
    info = os.lstat(output_dir)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
        raise SystemExit("sanitized output directory must be a root-owned real directory")
    os.chmod(output_dir, 0o700)
    secret_key = re.compile(r"authorization|cookie|token|secret|password|private.?key", re.I)
    secret_header = re.compile(r"(?i)\b(authorization|cookie|set-cookie)\s*:\s*[^\r\n]+")
    secret_assignment = re.compile(
        r"(?i)(\b[A-Za-z0-9_-]*(?:token|secret|password|private.?key)\b\s*[:=]\s*)([^\s,;]+)"
    )
    gh_token = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")
    private_key = re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----")

    def scrub_text(value):
        value = secret_header.sub(lambda match: f"{match.group(1)}: [REDACTED]", value)
        value = secret_assignment.sub(r"\1[REDACTED]", value)
        value = gh_token.sub("[REDACTED]", value)
        value = private_key.sub("[REDACTED PRIVATE KEY]", value)
        return value.replace("/tmp/candidate", "<candidate>")

    def scrub(value):
        if isinstance(value, dict):
            return {key: ("[REDACTED]" if secret_key.search(str(key)) else scrub(item))
                    for key, item in value.items()}
        if isinstance(value, list):
            return [scrub(item) for item in value]
        if isinstance(value, str):
            return scrub_text(value)
        return value

    def read_regular(path, maximum):
        try:
            info = os.lstat(path)
            if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
                return None
            with open(path, "rb") as stream:
                return stream.read(maximum + 1)
        except OSError:
            return None

    def sanitize_png(data):
        signature = b"\x89PNG\r\n\x1a\n"
        if not data.startswith(signature):
            return None
        output = bytearray(signature)
        offset = len(signature)
        saw_header = saw_data = saw_end = False
        while offset + 12 <= len(data):
            length = struct.unpack_from(">I", data, offset)[0]
            end = offset + 12 + length
            if length > 2 * 1024 * 1024 or end > len(data):
                return None
            kind = data[offset + 4:offset + 8]
            payload = data[offset + 8:offset + 8 + length]
            expected_crc = struct.unpack_from(">I", data, offset + 8 + length)[0]
            if zlib.crc32(kind + payload) & 0xFFFFFFFF != expected_crc:
                return None
            if kind == b"IHDR":
                saw_header = True
            if kind == b"IDAT":
                saw_data = True
            if kind == b"IEND":
                saw_end = True
            # Strip textual/metadata chunks but keep critical image data and
            # standard colour/transparency chunks that affect screenshot pixels.
            if not (kind[0] & 0x20) or kind in {b"tRNS", b"gAMA", b"cHRM", b"sRGB"}:
                output.extend(data[offset:end])
            offset = end
            if saw_end:
                break
        if offset != len(data) or not (saw_header and saw_data and saw_end):
            return None
        return bytes(output)

    for filename in ("report.json", "report.md"):
        data = read_regular(os.path.join(aqa_dir, filename), 4 * 1024 * 1024)
        if data is None:
            continue
        if filename.endswith(".json"):
            try:
                value = scrub(json.loads(data))
                data = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue
        else:
            data = scrub_text(data.decode("utf-8", errors="replace")).encode()
        with open(os.path.join(output_dir, filename), "wb") as stream:
            stream.write(data)

    copied = total_bytes = inspected = 0
    stack = [(browser_dir, "", 0)]
    allowed = (".json", ".md", ".txt", ".log", ".png")
    while stack and inspected < 2000 and copied < 200 and total_bytes < 8 * 1024 * 1024:
        current, relative, depth = stack.pop()
        if depth > 8:
            continue
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            inspected += 1
            if inspected >= 2000:
                break
            if entry.is_symlink():
                continue
            child_relative = os.path.join(relative, entry.name)
            if entry.is_dir(follow_symlinks=False):
                stack.append((entry.path, child_relative, depth + 1))
                continue
            if not entry.is_file(follow_symlinks=False) or not entry.name.lower().endswith(allowed):
                continue
            data = read_regular(entry.path, 2 * 1024 * 1024)
            if data is None or total_bytes + len(data) > 8 * 1024 * 1024:
                continue
            safe_relative = os.path.normpath(child_relative)
            if safe_relative.startswith("..") or os.path.isabs(safe_relative):
                continue
            destination = os.path.join(output_dir, "browser", safe_relative)
            os.makedirs(os.path.dirname(destination), exist_ok=True)
            if entry.name.lower().endswith(".png"):
                content = sanitize_png(data)
                if content is None:
                    continue
            else:
                content = scrub_text(data.decode("utf-8", errors="replace")).encode()
            with open(destination, "wb") as stream:
                stream.write(content)
            copied += 1
            total_bytes += len(data)

    print(f"sanitized evidence files: {copied + int(os.path.isfile(os.path.join(output_dir, 'report.json'))) + int(os.path.isfile(os.path.join(output_dir, 'report.md')))}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: sanitize-evidence.py AQA_DIR BROWSER_DIR OUTPUT_DIR")
    main(*sys.argv[1:])

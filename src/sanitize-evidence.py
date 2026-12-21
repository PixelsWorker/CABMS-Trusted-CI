#!/usr/bin/env python3
"""Copy bounded AQA and browser diagnostics after candidate processes stop."""

import json
import math
import os
import re
import stat
import struct
import sys
import zlib

MAX_REPORT_BYTES = 4 * 1024 * 1024
MAX_BROWSER_FILE_BYTES = 2 * 1024 * 1024
MAX_BROWSER_TOTAL_BYTES = 8 * 1024 * 1024
MAX_BROWSER_FILES = 200
MAX_BROWSER_ENTRIES = 2000
MAX_DIAGNOSTIC_LOG_BYTES = 64 * 1024
MAX_DIAGNOSTIC_TOTAL_BYTES = 1024 * 1024
MAX_DIAGNOSTIC_FILES = 32
MAX_ROUNDS = 32
MAX_POLICY_BYTES = 128 * 1024
MAX_CHECKS = 64

SECRET_KEY = re.compile(r"authorization|cookie|token|secret|password|credential|private.?key|api.?key", re.I)
SECRET_HEADER = re.compile(r"(?i)\b(authorization|cookie|set-cookie)\s*:\s*[^\r\n]+")
SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b[A-Za-z0-9_.-]*(?:token|secret|password|passwd|credential|private.?key|api.?key|access.?key)\b\s*[:=]\s*)([^\s,;]+)"
)
ANSI_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-_])")
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
TOKEN_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"(?i)(https?://)[^/\s:@]+:[^/\s@]+@"),
)
PRIVATE_KEY = re.compile(
    r"-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----"
)
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHA = re.compile(r"^[0-9a-f]{40}$")


class UnsafeEvidence(ValueError):
    pass


def _secret_values():
    return sorted(
        {
            value
            for name, value in os.environ.items()
            if SECRET_KEY.search(name) and len(value) >= 8
        },
        key=len,
        reverse=True,
    )


def scrub_text(value):
    value = ANSI_ESCAPE.sub("", value)
    value = value.replace("\r\n", "\n").replace("\r", "\n")
    value = SECRET_HEADER.sub(lambda match: f"{match.group(1)}: [REDACTED]", value)
    value = SECRET_ASSIGNMENT.sub(r"\1[REDACTED]", value)
    value = PRIVATE_KEY.sub("[REDACTED PRIVATE KEY]", value)
    for pattern in TOKEN_PATTERNS:
        value = pattern.sub("[REDACTED]", value)
    for secret in _secret_values():
        value = value.replace(secret, "[REDACTED]")
    value = value.replace("/tmp/candidate", "<candidate>")
    return CONTROL_CHARS.sub("", value)


def scrub(value):
    if isinstance(value, dict):
        return {
            scrub_text(str(key)): (
                "[REDACTED]" if SECRET_KEY.search(str(key)) else scrub(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, str):
        return scrub_text(value)
    return value


def _valid_relative_path(relative):
    if (
        not isinstance(relative, str)
        or not relative
        or relative.startswith("/")
        or "\\" in relative
        or "\x00" in relative
        or ":" in relative
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in relative)
    ):
        return None
    parts = relative.split("/")
    if any(part in ("", ".", "..") or len(part) > 255 for part in parts):
        return None
    return parts


def read_regular_beneath(root, relative, maximum):
    """Read one bounded regular file without following links below root."""
    parts = _valid_relative_path(relative)
    if parts is None:
        return None
    if os.open not in os.supports_dir_fd:
        current = os.path.abspath(root)
        try:
            root_info = os.lstat(current)
            if not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode):
                return None
            for part in parts[:-1]:
                current = os.path.join(current, part)
                info = os.lstat(current)
                if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
                    return None
            current = os.path.join(current, parts[-1])
            info = os.lstat(current)
            if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_size > maximum:
                return None
            with open(current, "rb") as stream:
                data = stream.read(maximum + 1)
            return data if len(data) <= maximum else None
        except OSError:
            return None

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    root_fd = None
    current_fd = None
    file_fd = None
    try:
        root_fd = os.open(root, os.O_RDONLY | directory | nofollow | cloexec)
        root_stat = os.fstat(root_fd)
        if not stat.S_ISDIR(root_stat.st_mode):
            return None
        current_fd = root_fd
        for part in parts[:-1]:
            next_fd = os.open(
                part,
                os.O_RDONLY | directory | nofollow | cloexec,
                dir_fd=current_fd,
            )
            if current_fd != root_fd:
                os.close(current_fd)
            current_fd = next_fd
            if not stat.S_ISDIR(os.fstat(current_fd).st_mode):
                return None
        file_fd = os.open(
            parts[-1],
            os.O_RDONLY | nofollow | cloexec | nonblock,
            dir_fd=current_fd,
        )
        info = os.fstat(file_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            return None
        chunks = bytearray()
        while len(chunks) <= maximum:
            chunk = os.read(file_fd, min(65536, maximum + 1 - len(chunks)))
            if not chunk:
                break
            chunks.extend(chunk)
        if len(chunks) > maximum:
            return None
        return bytes(chunks)
    except (OSError, UnsafeEvidence):
        return None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if current_fd is not None and current_fd != root_fd:
            os.close(current_fd)
        if root_fd is not None:
            os.close(root_fd)


def _read_trusted_policy(policy_path):
    policy_path = os.path.abspath(policy_path)
    if os.path.basename(policy_path) != "policy.linux-ci.json":
        raise UnsafeEvidence("trusted policy path has an unexpected name")
    policy_root = os.path.dirname(policy_path)
    root_info = os.lstat(policy_root)
    file_info = os.lstat(policy_path)
    if (
        not stat.S_ISDIR(root_info.st_mode)
        or stat.S_ISLNK(root_info.st_mode)
        or root_info.st_uid != 0
        or root_info.st_mode & 0o022
        or not stat.S_ISREG(file_info.st_mode)
        or stat.S_ISLNK(file_info.st_mode)
        or file_info.st_uid != 0
        or file_info.st_mode & 0o022
    ):
        raise UnsafeEvidence("trusted policy must be root-owned and non-writable")
    data = read_regular_beneath(policy_root, "policy.linux-ci.json", MAX_POLICY_BYTES)
    if data is None:
        raise UnsafeEvidence("trusted policy is missing, unsafe, or oversized")
    try:
        policy = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UnsafeEvidence("trusted policy is invalid JSON") from exc
    checks = policy.get("checks") if isinstance(policy, dict) else None
    if not isinstance(checks, list) or not checks or len(checks) > MAX_CHECKS:
        raise UnsafeEvidence("trusted policy has an invalid check inventory")
    seen = set()
    for check in checks:
        if (
            not isinstance(check, dict)
            or not isinstance(check.get("name"), str)
            or not NAME.fullmatch(check["name"])
            or check["name"] in seen
            or not isinstance(check.get("argv"), list)
            or not check["argv"]
            or not all(isinstance(arg, str) and len(arg) <= 4096 for arg in check["argv"])
        ):
            raise UnsafeEvidence("trusted policy contains an invalid check")
        seen.add(check["name"])
    return policy


def _write_output(output_root, relative, data, require_root_owner=True):
    parts = _valid_relative_path(relative)
    if parts is None:
        raise UnsafeEvidence("refusing unsafe output path")
    parent = output_root
    for part in parts[:-1]:
        parent = os.path.join(parent, part)
        try:
            os.mkdir(parent, 0o700)
        except FileExistsError:
            pass
        info = os.lstat(parent)
        if (
            not stat.S_ISDIR(info.st_mode)
            or stat.S_ISLNK(info.st_mode)
            or (require_root_owner and info.st_uid != 0)
        ):
            raise UnsafeEvidence("output directory is not a root-owned real directory")
    path = os.path.join(parent, parts[-1])
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
    finally:
        os.close(fd)


def _safe_command(argv, merge_base, repo):
    return [part.replace("{base}", merge_base).replace("{repo}", repo) for part in argv]


def sanitize_failed_check_diagnostics(
    aqa_dir, report, policy, output_dir, merge_base, require_root_owner=True
):
    if not isinstance(report, dict) or not SHA.fullmatch(merge_base or ""):
        return (0, 0)
    rounds = report.get("rounds")
    checks_policy = policy.get("checks") if isinstance(policy, dict) else None
    if not isinstance(rounds, list) or not isinstance(checks_policy, list):
        return (0, 0)

    specs = [
        {
            "name": "git-diff-whitespace",
            "index": 0,
            "category": "format",
            "required": True,
            "argv": ["git", "-c", "core.whitespace=cr-at-eol", "diff", "--check", "{base}"],
            "cwd": None,
            "builtin": True,
        }
    ]
    for index, item in enumerate(checks_policy):
        cwd = item.get("cwd")
        if cwd is not None:
            parts = _valid_relative_path(cwd)
            if parts is None:
                raise UnsafeEvidence("trusted policy check cwd is unsafe")
        specs.append(
            {
                "name": item["name"],
                "index": index + 1,
                "category": item.get("category"),
                "required": item.get("required", True),
                "argv": item["argv"],
                "cwd": cwd,
                "builtin": False,
            }
        )

    copied = total_bytes = 0
    seen_rounds = set()
    for round_record in rounds[:MAX_ROUNDS]:
        if not isinstance(round_record, dict):
            continue
        round_index = round_record.get("index")
        if type(round_index) is not int or not 1 <= round_index <= MAX_ROUNDS or round_index in seen_rounds:
            continue
        seen_rounds.add(round_index)
        checks = round_record.get("checks")
        if not isinstance(checks, list) or len(checks) > MAX_CHECKS + 1:
            continue
        for spec in specs:
            if copied >= MAX_DIAGNOSTIC_FILES or total_bytes >= MAX_DIAGNOSTIC_TOTAL_BYTES:
                break
            check_index = spec["index"]
            if check_index >= len(checks):
                continue
            record = checks[check_index]
            if not isinstance(record, dict) or record.get("name") != spec["name"]:
                continue
            if record.get("status") not in ("failed", "incomplete"):
                continue
            if record.get("required") is not spec["required"]:
                continue

            argv = _safe_command(spec["argv"], merge_base, "/tmp/candidate")
            if not spec["builtin"] and record.get("argv") != argv:
                print("omitted failed-check diagnostic with mismatched command metadata", file=sys.stderr)
                continue
            reported_exit = record.get("exit_code")
            if type(reported_exit) is not int or not -255 <= reported_exit <= 255:
                reported_exit = None
            duration = record.get("duration_seconds")
            if (
                not isinstance(duration, (int, float))
                or isinstance(duration, bool)
                or not math.isfinite(duration)
                or duration < 0
                or duration > 86400
            ):
                duration = None

            slug = re.sub(r"[^A-Za-z0-9_-]", "-", spec["name"])
            log_path = f"round-{round_index:02d}/check-{check_index:02d}-{slug}.log"
            raw_log = read_regular_beneath(aqa_dir, log_path, MAX_DIAGNOSTIC_LOG_BYTES)
            if raw_log is None:
                print(f"omitted unavailable or unsafe diagnostic for trusted check {spec['name']}", file=sys.stderr)
                continue
            text = raw_log.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
            if not spec["builtin"] and "\n--- stderr ---\n" in text:
                stdout, stderr = text.split("\n--- stderr ---\n", 1)
            else:
                stdout, stderr = text, ""
            cwd = "/tmp/candidate"
            if spec["cwd"]:
                cwd = os.path.normpath(os.path.join(cwd, spec["cwd"]))
            payload = {
                "source": "untrusted AQA report and check log; diagnostic only",
                "check": spec["name"],
                "category": spec["category"],
                "required": spec["required"],
                "command": argv,
                "working_directory": cwd,
                "exit_status_reported": reported_exit,
                "duration_seconds_reported": duration,
                "stdout": scrub_text(stdout),
                "stderr": scrub_text(stderr),
            }
            data = (json.dumps(payload, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("utf-8")
            if len(data) > MAX_DIAGNOSTIC_LOG_BYTES or total_bytes + len(data) > MAX_DIAGNOSTIC_TOTAL_BYTES:
                print("omitted failed-check diagnostics at configured evidence limit", file=sys.stderr)
                continue
            _write_output(
                output_dir,
                f"diagnostics/round-{round_index:02d}/{slug}.json",
                data,
                require_root_owner=require_root_owner,
            )
            copied += 1
            total_bytes += len(data)
    return copied, total_bytes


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
        if not (kind[0] & 0x20) or kind in {b"tRNS", b"gAMA", b"cHRM", b"sRGB"}:
            output.extend(data[offset:end])
        offset = end
        if saw_end:
            break
    if offset != len(data) or not (saw_header and saw_data and saw_end):
        return None
    return bytes(output)


def _trusted_output_root(output_dir):
    info = os.lstat(output_dir)
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0:
        raise UnsafeEvidence("sanitized output directory must be a root-owned real directory")
    os.chmod(output_dir, 0o700)


def _is_real_evidence_root(path, label):
    try:
        info = os.lstat(path)
    except OSError:
        print(f"{label} evidence root is unavailable; evidence omitted", file=sys.stderr)
        return False
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        print(f"{label} evidence root is unsafe; evidence omitted", file=sys.stderr)
        return False
    return True


def main(aqa_dir, browser_dir, output_dir, policy_path=None, merge_base=None):
    _trusted_output_root(output_dir)
    aqa_available = _is_real_evidence_root(aqa_dir, "AQA")
    browser_available = _is_real_evidence_root(browser_dir, "browser")

    report_bytes = (
        read_regular_beneath(aqa_dir, "report.json", MAX_REPORT_BYTES)
        if aqa_available
        else None
    )
    report_value = None
    copied_reports = 0
    if report_bytes is not None:
        try:
            report_value = json.loads(report_bytes)
            sanitized = (json.dumps(scrub(report_value), ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode()
            _write_output(output_dir, "report.json", sanitized)
            copied_reports += 1
        except (UnicodeDecodeError, json.JSONDecodeError):
            print("omitted invalid AQA report JSON", file=sys.stderr)
    report_md = (
        read_regular_beneath(aqa_dir, "report.md", MAX_REPORT_BYTES)
        if aqa_available
        else None
    )
    if report_md is not None:
        _write_output(output_dir, "report.md", scrub_text(report_md.decode("utf-8", errors="replace")).encode())
        copied_reports += 1

    diagnostic_count = diagnostic_bytes = 0
    if policy_path is not None and aqa_available:
        if merge_base is None or not SHA.fullmatch(merge_base):
            raise UnsafeEvidence("a trusted merge-base SHA is required for check diagnostics")
        policy = _read_trusted_policy(policy_path)
        if report_value is not None:
            diagnostic_count, diagnostic_bytes = sanitize_failed_check_diagnostics(
                aqa_dir, report_value, policy, output_dir, merge_base
            )

    copied = total_bytes = inspected = 0
    stack = [("", 0)] if browser_available else []
    allowed = (".json", ".md", ".txt", ".log", ".png")
    while stack and inspected < MAX_BROWSER_ENTRIES and copied < MAX_BROWSER_FILES and total_bytes < MAX_BROWSER_TOTAL_BYTES:
        relative, depth = stack.pop()
        current = browser_dir if not relative else os.path.join(browser_dir, *relative.split("/"))
        try:
            entries = os.scandir(current)
        except OSError:
            continue
        with entries:
            for entry in entries:
                inspected += 1
                if inspected >= MAX_BROWSER_ENTRIES:
                    break
                child_relative = entry.name if not relative else f"{relative}/{entry.name}"
                if _valid_relative_path(child_relative) is None or entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if depth < 8:
                        stack.append((child_relative, depth + 1))
                    continue
                if not entry.name.lower().endswith(allowed):
                    continue
                data = read_regular_beneath(browser_dir, child_relative, MAX_BROWSER_FILE_BYTES)
                if data is None or total_bytes + len(data) > MAX_BROWSER_TOTAL_BYTES:
                    continue
                if entry.name.lower().endswith(".png"):
                    content = sanitize_png(data)
                    if content is None:
                        continue
                else:
                    content = scrub_text(data.decode("utf-8", errors="replace")).encode()
                _write_output(output_dir, f"browser/{child_relative}", content)
                copied += 1
                total_bytes += len(data)

    print(
        "sanitized evidence files: "
        f"{copied + copied_reports + diagnostic_count}; "
        f"failed-check diagnostics: {diagnostic_count} ({diagnostic_bytes} bytes)"
    )


if __name__ == "__main__":
    if len(sys.argv) not in (4, 6):
        raise SystemExit(
            "usage: sanitize-evidence.py AQA_DIR BROWSER_DIR OUTPUT_DIR "
            "[TRUSTED_POLICY_PATH MERGE_BASE]"
        )
    try:
        main(*sys.argv[1:])
    except UnsafeEvidence as exc:
        raise SystemExit(f"unsafe evidence input: {exc}") from exc

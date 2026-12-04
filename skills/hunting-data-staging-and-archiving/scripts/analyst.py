#!/usr/bin/env python3
"""Hunt pre-exfiltration data staging and archiving in Windows telemetry.

Parses process-creation telemetry (CSV or JSON-lines) and flags archive-tool execution with
compression/password flags and archives written to staging directories. Parses telemetry only;
executes nothing.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

ARCHIVE_TOOLS = ["rar.exe", "winrar.exe", "7z.exe", "7za.exe", "zip.exe", "tar.exe",
                 "wzzip.exe", "makecab.exe"]
ARCHIVE_BUILTINS = ["compress-archive", "tar -c", "tar.exe -c"]
COMPRESS_FLAGS = ["a -", "-hp", "-p", "-r ", "-mx", "a -t", "-ssw"]
STAGING_PATHS = ["\\temp\\", "%temp%", "\\appdata\\", "%appdata%", "\\programdata\\",
                 "\\users\\public", "\\windows\\temp"]
RE_ARCHIVE_FILE = re.compile(r"[^\s\"']+\.(?:rar|7z|zip|tar|gz|cab|r\d{2}|z\d{2})\b", re.I)


def _rows(path: str):
    text = Path(path).read_text(encoding="utf-8-sig")
    if not text.strip():
        raise ValueError(f"{path}: empty telemetry file")
    if Path(path).suffix.lower() in (".json", ".jsonl", ".ndjson") or text.lstrip()[0] in "{[":
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            records = []
            for number, line in enumerate(text.splitlines(), 1):
                if not line.strip():
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{path}: line {number}: invalid JSON: {exc.msg}") from exc
        else:
            records = document if isinstance(document, list) else [document]
        for number, row in enumerate(records, 1):
            if not isinstance(row, dict):
                raise ValueError(f"{path}: record {number}: expected a JSON object")
            yield row
    else:
        reader = csv.DictReader(io.StringIO(text), strict=True)
        try:
            fields = reader.fieldnames or []
            if (not fields or any(not field.strip() for field in fields)
                    or len(set(fields)) != len(fields)):
                raise ValueError(f"{path}: CSV headers must be nonempty and unique")
            for row in reader:
                if None in row or None in row.values():
                    raise ValueError(f"{path}: line {reader.line_num}: CSV field count mismatch")
                yield row
        except csv.Error as exc:
            raise ValueError(f"{path}: line {reader.line_num}: invalid CSV: {exc}") from exc


def _get(row: dict, *keys: str) -> str:
    for k in keys:
        if row.get(k):
            return str(row[k])
    return ""


def _base(p: str) -> str:
    return p.replace("/", "\\").split("\\")[-1].lower()


def hunt(path: str) -> dict:
    findings = []
    for row in _rows(path):
        image = _base(_get(row, "Image", "image"))
        cmd = _get(row, "CommandLine", "command_line")
        low = cmd.lower()
        is_tool = image in ARCHIVE_TOOLS or any(b in low for b in ARCHIVE_BUILTINS)
        if not is_tool:
            continue
        reasons = []
        if any(f in low for f in COMPRESS_FLAGS):
            reasons.append("compression_flags")
        if "-hp" in low or "-p" in low or "-hp" in low:
            reasons.append("password_protected")
        staged = [p for p in STAGING_PATHS if p in low]
        if staged:
            reasons.append("staging_path")
        archives = RE_ARCHIVE_FILE.findall(cmd)
        if reasons or archives:
            findings.append({
                "tool": image or "(builtin)",
                "indicators": reasons,
                "archives": sorted(set(archives))[:5],
                "command_line": cmd[:200],
            })
    return {"staging_events": findings, "total": len(findings)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hunt data staging and archiving")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("hunt")
    p.add_argument("events")
    args = parser.parse_args(argv)
    print(json.dumps(hunt(args.events), indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        sys.exit(2)

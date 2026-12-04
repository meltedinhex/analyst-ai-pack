#!/usr/bin/env python3
"""Hunt scheduled-task persistence abuse in 4698 and schtasks process telemetry.

Parses task-registration (4698) and process-creation events (CSV or JSON-lines) and flags task
actions or schtasks command lines that run script hosts, encoded commands, or binaries from
suspicious paths. Parses telemetry only; executes nothing.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path

SUSPICIOUS_ACTIONS = ["powershell", "-enc", "-encodedcommand", "mshta", "wscript", "cscript",
                      "cmd /c", "cmd.exe /c", "rundll32", "regsvr32", "bitsadmin", "curl",
                      "certutil"]
SUSPICIOUS_PATHS = ["\\temp\\", "\\appdata\\", "\\public\\", "\\programdata\\",
                    "\\users\\public", "%temp%", "%appdata%"]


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


def hunt(path: str) -> dict:
    findings = []
    for row in _rows(path):
        eid = _get(row, "EventID", "event_id")
        action = _get(row, "TaskContent", "Action", "Command", "CommandLine",
                      "command_line").lower()
        task = _get(row, "TaskName", "task_name")
        if not action:
            continue
        is_task_event = eid == "4698" or "schtasks" in action or task
        if not is_task_event:
            continue
        hits = [a for a in SUSPICIOUS_ACTIONS if a in action]
        path_hits = [p for p in SUSPICIOUS_PATHS if p in action]
        if hits or path_hits:
            findings.append({
                "task": task or "(unnamed)",
                "indicators": hits + [f"path:{p}" for p in path_hits],
                "action": action[:200],
            })
    return {"suspicious_tasks": findings, "total": len(findings)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hunt scheduled task abuse")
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

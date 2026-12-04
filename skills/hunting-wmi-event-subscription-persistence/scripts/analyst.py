#!/usr/bin/env python3
"""Correlate WMI permanent event subscription records and flag suspicious consumers.

Parses Sysmon WMI telemetry (Event IDs 19/20/21) from CSV or JSON-lines, groups filters,
consumers, and bindings, and flags consumers whose payload runs scripts or encoded commands.
Parses telemetry only; executes nothing.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from pathlib import Path

SUSPICIOUS = ["powershell", "-enc", "wscript", "cscript", "mshta", "cmd.exe /c", "http",
              "jscript", "vbscript", "scrobj", "regsvr32", "rundll32"]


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
    filters, consumers, bindings = [], [], []
    for row in _rows(path):
        eid = _get(row, "EventID", "event_id", "Id")
        etype = _get(row, "EventType", "Operation").lower()
        if eid == "19" or "wmifilter" in etype:
            filters.append({"name": _get(row, "Name", "Operation"),
                            "query": _get(row, "Query", "query")})
        elif eid == "20" or "wmiconsumer" in etype:
            consumers.append({"name": _get(row, "Name", "Operation"),
                              "destination": _get(row, "Destination", "CommandLineTemplate",
                                                  "ScriptText", "destination")})
        elif eid == "21" or "wmibinding" in etype:
            bindings.append({"consumer": _get(row, "Consumer", "consumer"),
                             "filter": _get(row, "Filter", "filter")})
    flagged = []
    for c in consumers:
        dest = c["destination"].lower()
        hits = [s for s in SUSPICIOUS if s in dest]
        if hits:
            flagged.append({"consumer": c["name"], "indicators": hits,
                            "payload": c["destination"][:200]})
    return {
        "filters": filters, "consumers": consumers, "bindings": bindings,
        "suspicious_consumers": flagged,
        "subscription_complete": bool(filters and consumers and bindings),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hunt WMI event subscription persistence")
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

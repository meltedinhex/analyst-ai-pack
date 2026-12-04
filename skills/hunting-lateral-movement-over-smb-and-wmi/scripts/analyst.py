#!/usr/bin/env python3
"""Hunt lateral movement via remote service creation and remote WMI process spawns.

Parses Windows service-install (7045/4697) and process-creation telemetry (CSV or JSON-lines) and
flags PsExec-style service binaries, wmiprvse.exe-parented shells, and admin-share execution.
Parses telemetry only; executes nothing.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

PSEXEC_SVC = ["psexesvc", "paexec", "remcom", "csexec"]
RE_RANDOM_SVC = re.compile(r"^[a-z]{8,16}$", re.I)
REMOTE_PARENTS = ["wmiprvse.exe", "services.exe"]
REMOTE_SHELLS = ["cmd.exe", "powershell.exe", "pwsh.exe"]
ADMIN_SHARE = ["\\admin$", "\\c$\\", "\\\\127.0.0.1\\", "\\ipc$"]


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


def _base(path: str) -> str:
    return path.replace("/", "\\").split("\\")[-1].lower()


def hunt(path: str) -> dict:
    svc_findings, wmi_findings = [], []
    for row in _rows(path):
        eid = _get(row, "EventID", "event_id")
        svc_name = _get(row, "ServiceName", "service_name")
        svc_image = _get(row, "ImagePath", "image_path").lower()
        if eid in ("7045", "4697") or svc_image:
            name_l = svc_name.lower()
            reasons = []
            if any(p in name_l or p in svc_image for p in PSEXEC_SVC):
                reasons.append("psexec_like_service")
            if svc_name and RE_RANDOM_SVC.match(svc_name) and any(a in svc_image
                                                                  for a in ADMIN_SHARE):
                reasons.append("random_service_from_admin_share")
            if reasons:
                svc_findings.append({"service": svc_name, "image": svc_image[:160],
                                     "reasons": reasons})
        image = _base(_get(row, "Image", "image"))
        parent = _base(_get(row, "ParentImage", "parent_image"))
        if parent in REMOTE_PARENTS and image in REMOTE_SHELLS:
            wmi_findings.append({"parent": parent, "child": image,
                                 "command_line": _get(row, "CommandLine",
                                                      "command_line")[:200]})
    return {
        "remote_service_installs": svc_findings,
        "remote_wmi_shells": wmi_findings,
        "lateral_movement_suspected": bool(svc_findings or wmi_findings),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hunt SMB/WMI lateral movement")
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

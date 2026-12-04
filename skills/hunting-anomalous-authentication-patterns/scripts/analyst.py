#!/usr/bin/env python3
"""Hunt anomalous authentication patterns from Windows logon telemetry.

Aggregates logon success (4624) and failure (4625) events (CSV or JSON-lines) to detect password
spraying (one source vs many accounts), brute force (many failures per account), and
failure-then-success transitions. Parses telemetry only; executes nothing.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import math
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_SPRAY_ACCOUNTS = 5
DEFAULT_BRUTE_FAILURES = 10
DEFAULT_WINDOW_SECONDS = 300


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


def _timestamp(row: dict) -> float:
    value = next((row[key] for key in ("timestamp", "TimeCreated", "UtcTime", "EventTime",
                                      "@timestamp", "ts", "time")
                  if row.get(key) is not None and str(row[key]).strip()), None)
    if value is None or isinstance(value, bool):
        raise ValueError("missing or invalid timestamp")
    try:
        timestamp = float(value)
    except (ValueError, TypeError):
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            timestamp = parsed.replace(tzinfo=parsed.tzinfo or timezone.utc).timestamp()
        except (ValueError, OverflowError, OSError) as exc:
            raise ValueError(f"invalid timestamp: {value!r}") from exc
    if not math.isfinite(timestamp):
        raise ValueError("timestamp must be finite")
    return timestamp


def hunt(path: str, spray_accounts: int = DEFAULT_SPRAY_ACCOUNTS,
         brute_failures: int = DEFAULT_BRUTE_FAILURES,
         window_seconds: int = DEFAULT_WINDOW_SECONDS) -> dict:
    if spray_accounts < 1 or brute_failures < 1 or window_seconds < 1:
        raise ValueError("thresholds and window_seconds must be positive")
    events = []
    for number, row in enumerate(_rows(path), 1):
        eid = _get(row, "EventID", "event_id")
        account = _get(row, "TargetUserName", "AccountName", "account").lower()
        source = _get(row, "IpAddress", "SourceNetworkAddress", "source", "Workstation")
        status = "fail" if eid == "4625" else ("success" if eid == "4624" else
                                               _get(row, "outcome").lower())
        if status not in ("fail", "failure", "success"):
            continue
        if not account or not source or source == "-":
            raise ValueError(f"{path}: record {number}: account and source are required")
        domain = _get(row, "TargetDomainName", "AccountDomain", "domain").lower()
        if domain and "\\" not in account and "@" not in account:
            account = f"{domain}\\{account}"
        try:
            timestamp = _timestamp(row)
        except ValueError as exc:
            raise ValueError(f"{path}: record {number}: {exc}") from exc
        events.append((timestamp, account, source.lower(), status != "success"))
    events.sort(key=lambda event: event[0])

    accounts_by_source: dict[str, Counter] = defaultdict(Counter)
    failures: Counter = Counter()
    peak_spray: dict[str, int] = defaultdict(int)
    peak_brute: dict[tuple[str, str], int] = defaultdict(int)
    breakthrough = set()
    start = 0
    for timestamp, account, source, failed in events:
        while events[start][0] < timestamp - window_seconds:
            _, old_account, old_source, old_failed = events[start]
            if old_failed:
                failures[(old_account, old_source)] -= 1
                accounts_by_source[old_source][old_account] -= 1
                if accounts_by_source[old_source][old_account] == 0:
                    del accounts_by_source[old_source][old_account]
            start += 1
        key = (account, source)
        if failed:
            failures[key] += 1
            accounts_by_source[source][account] += 1
            peak_spray[source] = max(peak_spray[source], len(accounts_by_source[source]))
            peak_brute[key] = max(peak_brute[key], failures[key])
        elif failures[key] >= 3:
            breakthrough.add(account)
    spray = [{"source": source, "distinct_accounts": count}
             for source, count in sorted(peak_spray.items(), key=lambda item: (-item[1], item[0]))
             if count >= spray_accounts]
    brute = [{"account": account, "source": source, "failures": count}
             for (account, source), count in sorted(
                 peak_brute.items(), key=lambda item: (-item[1], item[0]))
             if count >= brute_failures]
    return {
        "password_spray_sources": spray,
        "brute_force_accounts": brute,
        "failure_then_success_accounts": sorted(breakthrough)[:50],
        "thresholds": {"spray_accounts": spray_accounts, "brute_failures": brute_failures,
                       "window_seconds": window_seconds},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hunt anomalous authentication")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("hunt")
    p.add_argument("events")
    p.add_argument("--spray-accounts", type=int, default=DEFAULT_SPRAY_ACCOUNTS)
    p.add_argument("--brute-failures", type=int, default=DEFAULT_BRUTE_FAILURES)
    p.add_argument("--window-seconds", type=int, default=DEFAULT_WINDOW_SECONDS,
                   help="inclusive correlation window in seconds (default: 300)")
    args = parser.parse_args(argv)
    print(json.dumps(hunt(args.events, args.spray_accounts, args.brute_failures,
                          args.window_seconds), indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        sys.exit(2)

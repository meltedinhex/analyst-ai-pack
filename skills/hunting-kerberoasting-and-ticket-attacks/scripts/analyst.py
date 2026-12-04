#!/usr/bin/env python3
"""Hunt Kerberoasting in Kerberos TGS request events (Event ID 4769).

Parses 4769 records (CSV or JSON-lines), flags RC4-HMAC (0x17) ticket requests, and computes
per-account distinct-SPN volume to surface bulk service-account targeting. Parses telemetry only;
executes nothing.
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

RC4_TYPE = "0x17"
DEFAULT_SPN_THRESHOLD = 5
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


def hunt(path: str, threshold: int = DEFAULT_SPN_THRESHOLD,
         window_seconds: int = DEFAULT_WINDOW_SECONDS) -> dict:
    if threshold < 1 or window_seconds < 1:
        raise ValueError("threshold and window_seconds must be positive")
    events = []
    rc4_requests = []
    for number, row in enumerate(_rows(path), 1):
        if _get(row, "EventID", "event_id") not in ("", "4769"):
            continue
        account = _get(row, "TargetUserName", "AccountName", "account").lower()
        spn = _get(row, "ServiceName", "service_name", "ServiceSid")
        etype = _get(row, "TicketEncryptionType", "encryption_type",
                     "TicketEncryptionTypeName").lower()
        client = _get(row, "IpAddress", "ClientAddress", "client_address")
        if account.endswith("$"):  # machine accounts: lower priority
            continue
        if not account or not client or client == "-" or not spn or not etype:
            raise ValueError(f"{path}: record {number}: account, client, SPN, and encryption "
                             "type are required")
        domain = _get(row, "TargetDomainName", "AccountDomain", "domain").lower()
        if domain and "\\" not in account and "@" not in account:
            account = f"{domain}\\{account}"
        try:
            timestamp = _timestamp(row)
        except ValueError as exc:
            raise ValueError(f"{path}: record {number}: {exc}") from exc
        try:
            is_rc4 = int(etype, 0) == 23
        except ValueError:
            is_rc4 = "rc4" in etype
        client = client.lower()
        events.append((timestamp, account, client, spn.lower(), is_rc4))
        if is_rc4:
            rc4_requests.append({"account": account, "spn": spn, "client": client})
    events.sort(key=lambda event: event[0])
    spns: dict[tuple[str, str], Counter] = defaultdict(Counter)
    rc4_counts: Counter = Counter()
    peak: dict[tuple[str, str], int] = defaultdict(int)
    correlated = set()
    start = 0
    for timestamp, account, client, spn, is_rc4 in events:
        while events[start][0] < timestamp - window_seconds:
            _, old_account, old_client, old_spn, old_rc4 = events[start]
            old_key = (old_account, old_client)
            spns[old_key][old_spn] -= 1
            if spns[old_key][old_spn] == 0:
                del spns[old_key][old_spn]
            rc4_counts[old_key] -= int(old_rc4)
            start += 1
        key = (account, client)
        spns[key][spn] += 1
        rc4_counts[key] += int(is_rc4)
        peak[key] = max(peak[key], len(spns[key]))
        if len(spns[key]) >= threshold and rc4_counts[key]:
            correlated.add(key)
    bulk = [{"account": account, "client": client, "distinct_spns": count}
            for (account, client), count in sorted(
                peak.items(), key=lambda item: (-item[1], item[0]))
            if count >= threshold]
    return {
        "rc4_ticket_requests": rc4_requests[:100],
        "bulk_spn_accounts": bulk,
        "kerberoasting_suspected": bool(correlated),
        "correlated_accounts": [{"account": account, "client": client}
                                for account, client in sorted(correlated)],
        "spn_threshold": threshold,
        "window_seconds": window_seconds,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hunt Kerberoasting (4769)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("hunt")
    p.add_argument("events")
    p.add_argument("--threshold", type=int, default=DEFAULT_SPN_THRESHOLD)
    p.add_argument("--window-seconds", type=int, default=DEFAULT_WINDOW_SECONDS,
                   help="inclusive correlation window in seconds (default: 300)")
    args = parser.parse_args(argv)
    print(json.dumps(hunt(args.events, args.threshold, args.window_seconds), indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        sys.exit(2)

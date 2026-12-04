# API Reference: Hunting Anomalous Authentication Patterns

## Overview

`scripts/analyst.py` aggregates Windows logon success (4624) and failure (4625) telemetry (CSV or
JSON objects, arrays, or JSON-lines) to detect password spraying (one source vs many accounts),
brute force, and failure-then-success transitions. Malformed input fails explicitly.
It parses telemetry only and executes nothing.

## Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| (stdlib) | — | csv, json, file IO |

## Core functions

### `hunt(path, spray_accounts=5, brute_failures=10, window_seconds=300)`
Returns spray sources, brute-force accounts, breakthrough accounts, and the thresholds used.
Brute-force records include the source. Domain-qualified accounts are kept separate.

## Detection logic

- Events are sorted by timestamp and evaluated in an inclusive sliding window.
- **Spray**: distinct accounts failed per source >= `spray_accounts`.
- **Brute force**: failures per account/source pair >= `brute_failures`.
- **Breakthrough**: at least three failures followed by a success for the same
  account/source pair within the window, even if later events contain more failures.
- Relevant events require account, source, and a valid timestamp. Unix epoch seconds
  and ISO 8601 are accepted; timezone-free ISO timestamps are interpreted as UTC.
  Timestamp fields: `timestamp`, `TimeCreated`, `UtcTime`, `EventTime`, `@timestamp`,
  `ts`, or `time`. Invalid input exits `2` with a JSON diagnostic on stderr.

## Usage

```bash
python scripts/analyst.py hunt logons.csv --spray-accounts 5 --brute-failures 10 --window-seconds 300
```

## Sources

- MITRE ATT&CK T1110.003 Password Spraying — https://attack.mitre.org/techniques/T1110/003/
- Windows Security Event 4625/4624 — https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625
- Spray vs brute-force aggregation approach from public detection-engineering practice

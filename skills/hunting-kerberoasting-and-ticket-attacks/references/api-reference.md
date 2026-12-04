# API Reference: Hunting Kerberoasting and Ticket Attacks

## Overview

`scripts/analyst.py` parses Kerberos TGS request events (Event ID 4769) from CSV, JSON objects,
arrays, or JSON-lines,
flags RC4-HMAC (`0x17`) ticket requests, and computes per-account distinct-SPN volume to surface
bulk service-account targeting. Machine accounts are de-prioritized. It parses telemetry only and
executes nothing.

## Dependencies

| Package | Version | Purpose |
|---------|---------|---------|
| (stdlib) | — | csv, json, file IO |

## Core functions

### `hunt(path, threshold=5, window_seconds=300)`
Returns RC4 ticket requests, accounts requesting ≥ threshold distinct SPNs, and a suspicion flag.
The flag requires RC4 and bulk distinct-SPN activity from the same account/client pair
within one inclusive sliding window. `correlated_accounts` identifies those pairs;
bulk records include the client. Domain-qualified accounts are kept separate.

Relevant events require account, client, SPN, encryption type, and timestamp. Explicit
non-4769 events are excluded. Numeric `23` and hexadecimal `0x17` both represent RC4.
Events are sorted chronologically. Unix epoch seconds and ISO 8601 are accepted;
timezone-free ISO timestamps are interpreted as UTC. Timestamp fields: `timestamp`,
`TimeCreated`, `UtcTime`, `EventTime`, `@timestamp`, `ts`, or `time`.
Invalid input exits `2` with a JSON diagnostic on stderr.

## Encryption types

- `0x17` RC4-HMAC (crackable; Kerberoasting preference).
- `0x11`/`0x12` AES128/AES256 (stronger).

## Usage

```bash
python scripts/analyst.py hunt 4769_events.csv --threshold 5 --window-seconds 300
```

## Sources

- MITRE ATT&CK T1558.003 Kerberoasting — https://attack.mitre.org/techniques/T1558/003/
- Windows Security Event 4769 (TicketEncryptionType) — https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4769
- RC4 encryption-type Kerberoasting indicator from public AD detection research

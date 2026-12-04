#!/usr/bin/env python3
"""Offline regression tests for telemetry, correlation, sharing, and binary parsing."""
from __future__ import annotations

import importlib.util
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_skill(name: str):
    path = ROOT / "skills" / name / "scripts" / "analyst.py"
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FixtureTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)

    def write(self, name: str, data: str | bytes) -> Path:
        path = self.directory / name
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="utf-8")
        return path

    def run_skill(self, name: str, *args: str):
        return subprocess.run(
            [sys.executable, str(ROOT / "skills" / name / "scripts" / "analyst.py"),
             *args],
            capture_output=True, text=True, timeout=15,
        )


class TelemetryTests(FixtureTest):
    @classmethod
    def setUpClass(cls):
        cls.readers = {}
        for path in sorted((ROOT / "skills").glob("*/scripts/analyst.py")):
            if "def _rows(path: str):" in path.read_text(encoding="utf-8"):
                name = path.parents[1].name
                cls.readers[name] = load_skill(name)._rows

    def test_supported_formats_preserve_records(self):
        rows = [{"Image": "first.exe"}, {"Image": "second.exe"}]
        fixtures = {
            "events.json": json.dumps(rows, indent=2),
            "events.jsonl": "\ufeff" + "\n".join(json.dumps(row) for row in rows),
            "events.csv": "Image\nfirst.exe\nsecond.exe\n",
        }
        for filename, text in fixtures.items():
            path = self.write(filename, text)
            for name, read in self.readers.items():
                with self.subTest(skill=name, format=filename):
                    self.assertEqual(list(read(str(path))), rows)

    def test_invalid_records_are_not_silently_discarded(self):
        fixtures = {
            "invalid.jsonl": '{"Image":"first.exe"}\n{broken}\n',
            "array.json": '[{"Image":"first.exe"}, 42]',
            "scalar.json": '"not an event"',
            "wide.csv": "Image,ParentImage\nfirst.exe,parent.exe,extra\n",
            "short.csv": "Image,ParentImage\nfirst.exe\n",
            "duplicate.csv": "Image,Image\nfirst.exe,second.exe\n",
            "empty.csv": "",
        }
        for filename, text in fixtures.items():
            path = self.write(filename, text)
            for name, read in self.readers.items():
                with self.subTest(skill=name, format=filename):
                    with self.assertRaises((ValueError,)):
                        list(read(str(path)))

    def test_malformed_input_cli_fails_without_success_output(self):
        path = self.write("events.jsonl", "{broken}\n")
        result = self.run_skill("hunting-anomalous-authentication-patterns", "hunt",
                                str(path))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("error", json.loads(result.stderr))
        self.assertNotIn("Traceback", result.stderr)

    def test_csv_quoted_newlines_are_preserved(self):
        path = self.write("multiline.csv", 'Image,CommandLine\nfirst.exe,"first\nsecond"\n')
        for name, read in self.readers.items():
            with self.subTest(skill=name):
                self.assertEqual(list(read(str(path))), [
                    {"Image": "first.exe", "CommandLine": "first\nsecond"}])

    def test_zeek_json_and_tsv_validation(self):
        read = load_skill("building-zeek-analytics-for-hunting")._read_zeek
        row = {"uid": "fixture", "duration": "1"}
        for name, content in (("zeek.json", json.dumps([row], indent=2)),
                              ("zeek.jsonl", json.dumps(row)),
                              ("conn.log", "#fields\tuid\tduration\nfixture\t1\n")):
            with self.subTest(format=name):
                self.assertEqual(read(str(self.write(name, content))), [row])
        for content in ('{"uid":"fixture"}\n{broken}', "[42]", "#fields\tuid\tduration\nx",
                        "x\t1", "#fields\tuid\tuid\nx\ty"):
            with self.subTest(content=content), self.assertRaises(ValueError):
                read(str(self.write("conn.log", content)))


class CorrelationTests(FixtureTest):
    @classmethod
    def setUpClass(cls):
        cls.auth = load_skill("hunting-anomalous-authentication-patterns")
        cls.kerberos = load_skill("hunting-kerberoasting-and-ticket-attacks")

    def events(self, rows: list[dict]) -> str:
        return str(self.write("events.json", json.dumps(rows, indent=2)))

    def auth_event(self, timestamp: int, account="alice", source="192.0.2.1",
                   event_id=4625) -> dict:
        return {"EventID": event_id, "TargetUserName": account,
                "IpAddress": source, "timestamp": timestamp}

    def ticket(self, timestamp: int, account="alice", client="192.0.2.1",
               spn="HTTP/server", encryption="0x12") -> dict:
        return {"EventID": 4769, "TargetUserName": account, "IpAddress": client,
                "ServiceName": spn, "TicketEncryptionType": encryption,
                "timestamp": timestamp}

    def test_authentication_window_and_source_boundaries(self):
        distant = [self.auth_event(i * 86400) for i in range(10)]
        self.assertEqual(self.auth.hunt(self.events(distant))["brute_force_accounts"], [])
        different_sources = [self.auth_event(i, source=f"192.0.2.{i + 1}")
                             for i in range(10)]
        self.assertEqual(
            self.auth.hunt(self.events(different_sources))["brute_force_accounts"], [])
        burst = [self.auth_event(i) for i in range(10)]
        result = self.auth.hunt(self.events(list(reversed(burst))))
        self.assertEqual(result["brute_force_accounts"][0]["failures"], 10)
        self.assertEqual(result["brute_force_accounts"][0]["source"], "192.0.2.1")

    def test_spray_distinct_accounts_within_inclusive_window(self):
        rows = [self.auth_event(i * 75, account=f"user{i}") for i in range(5)]
        self.assertEqual(
            self.auth.hunt(self.events(rows), window_seconds=300)
            ["password_spray_sources"][0]["distinct_accounts"], 5)
        self.assertEqual(
            self.auth.hunt(self.events(rows), window_seconds=299)
            ["password_spray_sources"], [])

    def test_breakthrough_requires_same_source_and_chronological_window(self):
        failures = [self.auth_event(i) for i in range(3)]
        success = self.auth_event(3, event_id=4624)
        result = self.auth.hunt(self.events([success, *reversed(failures)]))
        self.assertEqual(result["failure_then_success_accounts"], ["alice"])
        success["IpAddress"] = "192.0.2.2"
        result = self.auth.hunt(self.events([*failures, success]))
        self.assertEqual(result["failure_then_success_accounts"], [])
        success["IpAddress"] = "192.0.2.1"
        success["timestamp"] = 1000
        self.assertEqual(self.auth.hunt(self.events([*failures, success]))
                         ["failure_then_success_accounts"], [])

    def test_timestamp_validation_and_iso_utc(self):
        row = self.auth_event(0)
        row["timestamp"] = "2026-01-01T00:00:00Z"
        rows = [dict(row) for _ in range(10)]
        self.assertTrue(self.auth.hunt(self.events(rows))["brute_force_accounts"])
        for timestamp in (None, "not-a-time", "nan", float("inf")):
            row["timestamp"] = timestamp
            with self.subTest(timestamp=timestamp), self.assertRaises(ValueError):
                self.auth.hunt(self.events([row]))

    def test_unrelated_kerberos_accounts_clients_and_windows_do_not_correlate(self):
        for variant in ("account", "client", "window"):
            rc4 = self.ticket(0, encryption="0x17")
            bulk = [self.ticket(i + 1, spn=f"HTTP/server{i}") for i in range(5)]
            for row in bulk:
                if variant == "account":
                    row["TargetUserName"] = "bob"
                elif variant == "client":
                    row["IpAddress"] = "192.0.2.2"
                else:
                    row["timestamp"] += 1000
            with self.subTest(variant=variant):
                result = self.kerberos.hunt(self.events([rc4, *bulk]))
                self.assertFalse(result["kerberoasting_suspected"])

    def test_correlated_kerberos_burst_and_event_filter(self):
        rows = [self.ticket(i, spn=f"HTTP/server{i}",
                            encryption=23 if i == 0 else "0x12") for i in range(5)]
        result = self.kerberos.hunt(self.events(list(reversed(rows))))
        self.assertTrue(result["kerberoasting_suspected"])
        rows[0]["EventID"] = 4768
        self.assertFalse(self.kerberos.hunt(self.events(rows))["kerberoasting_suspected"])

    def test_missing_correlation_fields_and_invalid_thresholds_fail(self):
        for module, row in ((self.auth, self.auth_event(0)),
                            (self.kerberos, self.ticket(0))):
            for field in ("timestamp", "IpAddress", "TargetUserName"):
                broken = dict(row)
                del broken[field]
                with self.subTest(module=module.__name__, field=field):
                    with self.assertRaises(ValueError):
                        module.hunt(self.events([broken]))
            with self.assertRaises(ValueError):
                module.hunt(self.events([row]), window_seconds=0)

    def test_domains_are_not_combined_into_one_account(self):
        rows = [self.auth_event(i) for i in range(10)]
        for i, row in enumerate(rows):
            row["TargetDomainName"] = "first" if i < 5 else "second"
        self.assertEqual(self.auth.hunt(self.events(rows))["brute_force_accounts"], [])


class SharingTests(FixtureTest):
    @classmethod
    def setUpClass(cls):
        cls.iocs = load_skill("defanging-and-sharing-iocs")
        cls.sandbox = load_skill("performing-dynamic-analysis-in-a-sandbox")
        cls.config = load_skill("building-config-extractors")

    def test_sharing_does_not_include_raw_indicators_and_is_idempotent(self):
        result = self.iocs.process(["HTTP://example.test/a", "example.test", "a" * 64])
        text = json.dumps(result)
        self.assertNotIn("HTTP://", text)
        self.assertNotIn("example.test", text)
        self.assertIn("a" * 64, text)
        for item in result["indicators"]:
            self.assertEqual(item["value"], item["defanged"])
            self.assertEqual(self.iocs.defang(item["value"], item["type"]), item["value"])

    def test_sandbox_defangs_iocs_without_mutating_report(self):
        report = {"network": {
            "hosts": ["192.0.2.1", {"ip": "192.0.2.2"}],
            "domains": [{"domain": "example.test"}],
            "http": [{"uri": "HTTPS://example.test/path"}],
        }}
        result = self.sandbox.summarize(report)
        self.assertEqual(result["iocs"]["hosts"], ["192[.]0[.]2[.]1", "192[.]0[.]2[.]2"])
        self.assertEqual(result["iocs"]["domains"], ["example[.]test"])
        self.assertEqual(result["iocs"]["urls"], ["hxxps://example[.]test/path"])
        self.assertEqual(report["network"]["domains"][0]["domain"], "example.test")

    def test_config_defangs_domains_and_preserves_non_network_strings(self):
        for value, expected in (("example.test", "example[.]test"),
                                ("HTTPS://example.test/a", "hxxps://example[.]test/a"),
                                ("campaign-123", "campaign-123")):
            with self.subTest(value=value):
                self.assertEqual(self.config._parse_field(
                    value.encode(), {"type": "str", "length": len(value)}), expected)

    def test_config_rejects_truncated_or_negative_ranges(self):
        for field in ({"type": "u16"}, {"type": "u32"}, {"type": "ipv4"},
                      {"type": "str", "length": 2}, {"type": "str", "offset": -1}):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.config._parse_field(b"x", field)
        with self.assertRaises(ValueError):
            self.config._locate_blob(b"x", {"offset": 0, "length": 2})

    def test_config_cli_rejects_truncation_without_traceback(self):
        blob = self.write("blob.bin", b"x")
        spec = self.write("spec.json", json.dumps({
            "blob": {"offset": 0},
            "fields": [{"name": "port", "type": "u16"}],
        }))
        result = self.run_skill("building-config-extractors", "extract", str(blob),
                                "--spec", str(spec))
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("error", json.loads(result.stderr))
        self.assertNotIn("Traceback", result.stderr)


class BinaryTests(FixtureTest):
    @classmethod
    def setUpClass(cls):
        cls.authenticode = load_skill("analyzing-authenticode-signatures")
        cls.beacon = load_skill("extracting-cobalt-strike-beacon-config")

    def pe(self, plus=False, certificate=True) -> bytes:
        data = bytearray(520)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 64)
        data[64:68] = b"PE\0\0"
        struct.pack_into("<H", data, 84, 240 if plus else 224)
        struct.pack_into("<H", data, 88, 0x20B if plus else 0x10B)
        dd = 88 + (112 if plus else 96)
        struct.pack_into("<I", data, dd - 4, 16)
        if certificate:
            struct.pack_into("<II", data, dd + 32, 512, 8)
            struct.pack_into("<IHH", data, 512, 8, 0x200, 2)
        return bytes(data)

    def test_valid_signed_and_unsigned_pe_variants(self):
        for plus in (False, True):
            for signed in (False, True):
                path = self.write("fixture.exe", self.pe(plus, signed))
                with self.subTest(plus=plus, signed=signed):
                    self.assertEqual(self.authenticode.check(str(path))
                                     ["signed_embedded"], signed)

    def test_truncated_and_out_of_bounds_pe_is_explicit_error(self):
        malformed = [b"", b"MZ", self.pe()[:100], self.pe()[:516]]
        for offset, value in ((0x3C, 100000), (216, 100000), (220, 100000),
                              (512, 100000)):
            data = bytearray(self.pe())
            struct.pack_into("<I", data, offset, value)
            malformed.append(bytes(data))
        for data in malformed:
            with self.subTest(size=len(data)):
                result = self.authenticode.check(str(self.write("bad.exe", data)))
                self.assertIn("error", result)

    def test_binary_cli_reports_parse_error_without_traceback(self):
        path = self.write("short.exe", b"MZ")
        result = self.run_skill("analyzing-authenticode-signatures", "check", str(path))
        self.assertEqual(result.returncode, 2)
        self.assertIn("error", json.loads(result.stdout))
        self.assertNotIn("Traceback", result.stderr)

    def table(self) -> bytes:
        entries = [struct.pack(">HHHH", 1, 1, 2, 0)]
        entries.extend(struct.pack(">HHHH", i, 1, 2, i) for i in range(2, 6))
        return b"".join(entries)

    def test_beacon_rejects_truncated_tlv_and_tries_later_candidates(self):
        self.assertIsNone(self.beacon._parse_table(struct.pack(">HHH", 1, 1, 2)))
        self.assertIsNone(self.beacon._parse_table(
            self.table() + struct.pack(">HHH", 8, 3, 10) + b"x"))
        raw = struct.pack(">HHHH", 1, 1, 2, 0) + b"\xff" * 8 + self.table() + b"\0" * 6
        encoded = bytes(byte ^ 0x5A for byte in raw)
        result = self.beacon.extract_config(encoded)
        self.assertIsNotNone(result)
        self.assertEqual(result["_xor_key"], 0x5A)
        self.assertEqual(result["BeaconType"], 0)

    def test_beacon_domain_is_defanged_and_truncated_string_rejected(self):
        domain = b"example.test"
        raw = self.table() + struct.pack(">HHH", 8, 3, len(domain)) + domain + b"\0" * 6
        result = self.beacon.extract_config(bytes(byte ^ 0x5A for byte in raw))
        self.assertEqual(result["C2Server"], "example[.]test")
        self.assertIsNone(self.beacon._parse_table(raw[:-10]))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Refresh the compact offline technique registry from a pinned official ATT&CK release."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent.parent
RELEASE = "20.1"
COMMIT = "f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7"
DOMAINS = ("enterprise-attack", "mobile-attack")


def build_registry() -> dict:
    registry = {"version": RELEASE, "commit": COMMIT, "sources": {}, "domains": {}}
    for domain in DOMAINS:
        url = (f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
               f"{COMMIT}/{domain}/{domain}.json")
        with urlopen(url, timeout=120) as response:
            raw = response.read()
        bundle = json.loads(raw)
        techniques = {}
        for obj in bundle["objects"]:
            if obj["type"] != "attack-pattern":
                continue
            for ref in obj.get("external_references", []):
                if ref.get("source_name") != "mitre-attack":
                    continue
                technique = ref["external_id"]
                if technique in techniques:
                    raise ValueError(f"{domain}: duplicate technique {technique}")
                techniques[technique] = (
                    "revoked" if obj.get("revoked") else
                    "deprecated" if obj.get("x_mitre_deprecated") else "active")
        if not techniques:
            raise ValueError(f"{domain}: source contains no techniques")
        registry["sources"][domain] = {
            "url": url, "sha256": hashlib.sha256(raw).hexdigest(),
        }
        registry["domains"][domain] = dict(sorted(techniques.items()))
    return registry


def main() -> int:
    try:
        registry = build_registry()
    except (OSError, URLError, ValueError, KeyError) as exc:
        print(f"ATT&CK registry update failed: {exc}", file=sys.stderr)
        return 1
    path = ROOT / "mappings" / "attack-techniques.json"
    path.write_text(json.dumps(registry, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {path.name} from ATT&CK v{RELEASE}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

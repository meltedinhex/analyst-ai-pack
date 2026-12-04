#!/usr/bin/env python3
"""Offline tests for domain-aware Navigator generation and registry refresh."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent


def load_tool(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NAV = load_tool("build-navigator-layer")
UPDATE = load_tool("update-attack-data")


class NavigatorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        patcher = patch.object(NAV, "REPO_ROOT", str(self.root))
        patcher.start()
        self.addCleanup(patcher.stop)

    def skill(self, name: str, techniques: str, domain: str = "enterprise-attack"):
        folder = self.root / "skills" / name
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "SKILL.md").write_text(
            f"---\nname: {name}\nattack_domain: {domain}\nmitre_attack: {techniques}\n---\n",
            encoding="utf-8")

    def test_domains_are_separated_and_scores_count_skills(self):
        self.skill("first", "[T1027, T1059]")
        self.skill("second", "[T1027]")
        self.skill("android", "[T1406, T1577]", "mobile-attack")
        enterprise = NAV.build_layer("enterprise-attack")
        mobile = NAV.build_layer("mobile-attack")
        self.assertEqual(enterprise["domain"], "enterprise-attack")
        self.assertEqual(mobile["domain"], "mobile-attack")
        self.assertRegex(enterprise["versions"]["attack"], r"^[0-9]+$")
        self.assertEqual(mobile["versions"], enterprise["versions"])
        techniques = {t["techniqueID"]: t for t in enterprise["techniques"]}
        self.assertEqual(set(techniques), {"T1027", "T1059"})
        self.assertEqual(techniques["T1027"]["score"], 2)
        self.assertIn("first, second", techniques["T1027"]["comment"])
        self.assertEqual({t["techniqueID"] for t in mobile["techniques"]}, {"T1406", "T1577"})

    def test_invalid_mappings_and_frontmatter_fail_without_writing(self):
        for techniques, domain in (("[T9999]", "enterprise-attack"),
                                   ("[T1562.001]", "enterprise-attack"),
                                   ("[T1406]", "enterprise-attack"),
                                   ("T1027", "enterprise-attack"),
                                   ("[T1027]", "invalid-domain")):
            with self.subTest(techniques=techniques, domain=domain):
                self.skill("invalid", techniques, domain)
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertNotEqual(NAV.main([]), 0)
                self.assertFalse((self.root / "mappings").exists())
        (self.root / "skills" / "invalid" / "SKILL.md").write_text(
            "---\nname: 'unterminated\n---\n", encoding="utf-8")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertNotEqual(NAV.main([]), 0)

    def test_check_verifies_both_layers_without_rewriting(self):
        self.skill("enterprise", "[T1027]")
        self.skill("mobile", "[T1406]", "mobile-attack")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(NAV.main([]), 0)
            self.assertEqual(NAV.main(["--check"]), 0)
            mobile = self.root / "mappings" / "attack-navigator-mobile-layer.json"
            original = mobile.read_text(encoding="utf-8")
            mobile.write_text("{}\n", encoding="utf-8")
            self.assertEqual(NAV.main(["--check"]), 1)
            self.assertEqual(mobile.read_text(encoding="utf-8"), "{}\n")
            mobile.write_text(original, encoding="utf-8")
            mobile.unlink()
            self.assertEqual(NAV.main(["--check"]), 1)


class RegistryTests(unittest.TestCase):
    def test_refresh_retains_inactive_ids_and_source_checksums(self):
        objects = [
            {"type": "attack-pattern", "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1027"}]},
            {"type": "attack-pattern", "revoked": True, "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1562.001"}]},
            {"type": "attack-pattern", "x_mitre_deprecated": True, "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1066"}]},
            {"type": "malware", "id": "ignored"},
        ]
        raw = json.dumps({"objects": objects}).encode()
        with patch.object(UPDATE, "urlopen", side_effect=lambda *a, **k: io.BytesIO(raw)):
            registry = UPDATE.build_registry()
        for domain in UPDATE.DOMAINS:
            self.assertEqual(registry["domains"][domain], {
                "T1027": "active", "T1066": "deprecated", "T1562.001": "revoked"})
            self.assertEqual(len(registry["sources"][domain]["sha256"]), 64)
        with patch.object(UPDATE, "urlopen", side_effect=lambda *a, **k: io.BytesIO(
                json.dumps({"objects": []}).encode())):
            with self.assertRaisesRegex(ValueError, "no techniques"):
                UPDATE.build_registry()


if __name__ == "__main__":
    unittest.main()

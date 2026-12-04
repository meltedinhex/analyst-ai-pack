#!/usr/bin/env python3
"""Offline positive and negative regression tests for the skill schema."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("lint_skills", ROOT / "tools" / "lint-skills.py")
assert SPEC and SPEC.loader
LINT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LINT)

FRONTMATTER = """---
name: sample-fixture
description: 'Inspects a local artifact using a documented static procedure. Activates for artifact analysis.'
domain: cybersecurity
subdomain: malware-analysis
sample_handling: true
tags: [malware, static-analysis, triage]
version: 1.0.0
author: analyst-ai-pack
license: Apache-2.0
mitre_attack: [T1027]
d3fend: [D3-DA]
car: [CAR-2013-07-001]
---
"""
BODY = """
# Sample Fixture

## When to Use

Inspect a suspicious artifact.
**Do not use** for live execution; use approved isolated-lab procedures instead.

## Prerequisites

A local artifact and Python.

## Safety & Handling

Keep the artifact inside an isolated lab and never execute it on the host.

## Workflow

Read the artifact statically.

## Validation

Compare the recovered facts with the input.

## Pitfalls

Do not treat a heuristic as a verdict.

## References

See the bundled API reference for primary sources.
"""


class SkillLintTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.skill = Path(self.tmp.name) / "sample-fixture"
        (self.skill / "scripts").mkdir(parents=True)
        (self.skill / "references").mkdir()
        (self.skill / "scripts" / "analyst.py").write_text("", encoding="utf-8")
        (self.skill / "references" / "api-reference.md").write_text("", encoding="utf-8")
        (self.skill / "LICENSE").write_text("Apache-2.0", encoding="utf-8")

    def errors(self, text: str = FRONTMATTER + BODY) -> list[str]:
        (self.skill / "SKILL.md").write_text(text, encoding="utf-8")
        return LINT.lint_skill(str(self.skill))

    def assert_rejected(self, text: str, message: str):
        errors = self.errors(text)
        self.assertTrue(any(message in error for error in errors), errors)

    def test_valid_sample_skill(self):
        self.assertEqual(self.errors(), [])

    def test_sample_handling_is_a_required_boolean(self):
        for replacement in ("", "sample_handling: 'true'\n", "sample_handling: maybe\n",
                            "sample_handling: [true]\n"):
            text = (FRONTMATTER + BODY).replace("sample_handling: true\n", replacement)
            with self.subTest(value=replacement):
                self.assert_rejected(text, "sample_handling")

    def test_sample_workflow_requires_nonempty_correctly_ordered_safety(self):
        for body in (BODY.replace("## Safety & Handling", "## Handling"),
                     BODY.replace("Keep the artifact inside an isolated lab and never execute "
                                  "it on the host.", ""),
                     BODY.replace("## Safety & Handling", "## Workflow", 1)
                         .replace("## Workflow\n\nRead", "## Safety & Handling\n\nRead", 1)):
            with self.subTest(body=body):
                self.assert_rejected(FRONTMATTER + body, "Safety & Handling")

    def test_non_sample_workflow_can_omit_safety(self):
        body = BODY.replace("## Safety & Handling\n\nKeep the artifact inside an isolated lab "
                            "and never execute it on the host.\n\n", "")
        self.assertEqual(self.errors(FRONTMATTER.replace("sample_handling: true",
                                                        "sample_handling: false") + body), [])

    def test_do_not_use_must_be_in_when_to_use_outside_code(self):
        boundary = "**Do not use** for live execution; use approved isolated-lab procedures instead."
        for replacement in ("", "```text\n" + boundary + "\n```",
                            "~~~text\n" + boundary + "\n~~~", "`Do not use` for execution.",
                            "**Do not use**."):
            with self.subTest(replacement=replacement):
                self.assert_rejected(FRONTMATTER + BODY.replace(boundary, replacement),
                                     "Do not use")
        misplaced = BODY.replace(boundary, "").replace("## Pitfalls", boundary + "\n\n## Pitfalls")
        self.assert_rejected(FRONTMATTER + misplaced, "Do not use")

    def test_fenced_headings_do_not_satisfy_sections(self):
        body = BODY.replace("## Validation", "```markdown\n## Validation\n```")
        self.assert_rejected(FRONTMATTER + body, "Validation")

    def test_code_only_workflow_is_valid_but_comments_cannot_supply_boundaries(self):
        body = BODY.replace("Read the artifact statically.", "```bash\npython analyst.py sample.bin\n```")
        self.assertEqual(self.errors(FRONTMATTER + body), [])
        boundary = "**Do not use** for live execution; use approved isolated-lab procedures instead."
        body = BODY.replace(boundary, "<!-- " + boundary + " -->")
        self.assert_rejected(FRONTMATTER + body, "Do not use")
        body = BODY.replace(
            "Keep the artifact inside an isolated lab and never execute it on the host.",
            "<!-- Add safety guidance here. -->")
        self.assert_rejected(FRONTMATTER + body, "Safety & Handling")

    def test_duplicate_and_empty_sections_fail(self):
        self.assert_rejected(FRONTMATTER + BODY + "\n## Workflow\n\nAgain.\n", "duplicate")
        body = BODY.replace("Compare the recovered facts with the input.", "")
        self.assert_rejected(FRONTMATTER + body, "Validation")

    def test_semver_versions(self):
        for version in ("0.1.0", "1.2.3-rc.1", "1.2.3+build.001", "1.2.3-rc.1+build.2"):
            with self.subTest(version=version):
                self.assertEqual(self.errors(
                    (FRONTMATTER + BODY).replace("version: 1.0.0", f"version: {version}")), [])
        for version in ("banana", "1.0", "01.2.3", "1.2.3.4", "1.2.3-01", "true", "[1.0.0]"):
            with self.subTest(version=version):
                self.assert_rejected(
                    (FRONTMATTER + BODY).replace("version: 1.0.0", f"version: {version}"),
                    "version")

    def test_framework_lists_require_string_ids(self):
        for field, original in (("mitre_attack", "[T1027]"), ("d3fend", "[D3-DA]"),
                                ("car", "[CAR-2013-07-001]")):
            for value in ("T1027", "true", "[123]", "[T1027, false]", "{}"):
                with self.subTest(field=field, value=value):
                    self.assert_rejected((FRONTMATTER + BODY).replace(
                        f"{field}: {original}", f"{field}: {value}"), field)
        self.assert_rejected((FRONTMATTER + BODY).replace(
            "mitre_attack: [T1027]", "mitre_attack: []"), "mitre_attack")

    def test_duplicate_and_placeholder_ids_fail(self):
        for original, replacement in (("[T1027]", "[T1027, T1027]"),
                                       ("[T1027]", "[T0000]"),
                                       ("[D3-DA]", "[D3-XXX]"),
                                       ("[CAR-2013-07-001]", "[CAR-0000-00-000]")):
            with self.subTest(replacement=replacement):
                self.assertTrue(self.errors((FRONTMATTER + BODY).replace(original, replacement)))

    def test_attack_ids_must_be_active_in_the_declared_domain(self):
        for technique, message in (("T9999", "unknown"), ("T1406", "enterprise-attack"),
                                   ("T1562.001", "revoked"), ("T1026", "deprecated")):
            with self.subTest(technique=technique):
                self.assert_rejected((FRONTMATTER + BODY).replace("T1027", technique),
                                     message)
        mobile = FRONTMATTER.replace("mitre_attack: [T1027]",
                                     "attack_domain: mobile-attack\nmitre_attack: [T1406]")
        self.assertEqual(self.errors(mobile + BODY), [])
        self.assert_rejected(mobile.replace("T1406", "T1059") + BODY, "mobile-attack")

    def test_attack_domain_is_a_supported_string(self):
        for domain in ("unknown", "true", "[enterprise-attack]", "''"):
            with self.subTest(domain=domain):
                self.assert_rejected(
                    FRONTMATTER.replace("mitre_attack:", f"attack_domain: {domain}\nmitre_attack:")
                    + BODY, "attack_domain")

    def test_scalar_fields_and_tags_are_typed(self):
        for original, replacement, field in (
            ("subdomain: malware-analysis", "subdomain: [malware-analysis]", "subdomain"),
            ("author: analyst-ai-pack", "author: [analyst-ai-pack]", "author"),
            ("author: analyst-ai-pack", "author: 1.25", "author"),
            ("license: Apache-2.0", "license: MIT", "license"),
            ("tags: [malware, static-analysis, triage]", "tags: malware", "tags"),
            ("tags: [malware, static-analysis, triage]", "tags: [malware, Malware, triage]", "tags"),
            ("tags: [malware, static-analysis, triage]", "tags: [malware, malware, triage]", "tags"),
            ("tags: [malware, static-analysis, triage]", "tags: [malware, 123, triage]", "tags"),
        ):
            with self.subTest(field=field, replacement=replacement):
                self.assert_rejected((FRONTMATTER + BODY).replace(original, replacement), field)

    def test_description_requires_activation_and_maximum_length(self):
        for description in ("Describes an artifact in sufficient detail but has no trigger."
                            " Additional procedural context.",
                            "A" * 1025 + ". Activates for artifact analysis."):
            front = FRONTMATTER.replace(
                "'Inspects a local artifact using a documented static procedure. Activates for "
                "artifact analysis.'", f"'{description}'")
            self.assert_rejected(front + BODY, "description")

    def test_unedited_template_is_not_a_valid_skill(self):
        errors = LINT.lint_skill(str(ROOT / "templates" / "skill-template"))
        self.assertTrue(errors)

    def test_cli_reports_bad_types_without_traceback(self):
        self.errors((FRONTMATTER + BODY).replace("subdomain: malware-analysis",
                                                "subdomain: [malware-analysis]"))
        result = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "lint-skills.py"), str(self.skill)],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("subdomain", result.stdout)
        self.assertNotIn("Traceback", result.stderr)


class FrontmatterTests(unittest.TestCase):
    def test_malformed_frontmatter_is_rejected(self):
        for text in ("---wrong\nname: test\n---\n",
                     "---\nname: test\n---wrong\n",
                     "---\nname: first\nname: second\n---\n",
                     "---\nname: 'unterminated\n---\n",
                     '---\nname: "unterminated\n---\n',
                     "---\n- orphan\n---\n",
                     "---\nreferences:\n  - title: a nested mapping\n---\n",
                     "---\nname: first\n  nested: ignored\n---\n"):
            with self.subTest(text=text):
                data, error = LINT.read_frontmatter(text)
                self.assertIsNone(data)
                self.assertIsInstance(error, str)

    def test_supported_values_preserve_semantics(self):
        text = """---
description: 'A folded quoted description
  with an author''s apostrophe.'
trigger: >-
  Activates for artifact
  analysis.
sample_handling: false
tags: [malware, "static-analysis", 'triage']
references:
  - 'A source: https://example.test/a,b#anchor'
escaped: "An escaped \\"quotation\\"."
---
"""
        data, error = LINT.read_frontmatter(text)
        self.assertIsNone(error)
        self.assertEqual(data["description"],
                         "A folded quoted description with an author's apostrophe.")
        self.assertEqual(data["trigger"], "Activates for artifact analysis.")
        self.assertIs(data["sample_handling"], False)
        self.assertEqual(data["tags"], ["malware", "static-analysis", "triage"])
        self.assertEqual(data["references"], ["A source: https://example.test/a,b#anchor"])
        self.assertEqual(data["escaped"], 'An escaped "quotation".')

    def test_optional_lists_and_quoted_commas_are_preserved(self):
        data, error = LINT.read_frontmatter(
            "---\nd3fend: []\ncar: []\nreferences: ['A, B', \"C, D\"]\n---\n")
        self.assertIsNone(error)
        self.assertEqual(data, {"d3fend": [], "car": [], "references": ["A, B", "C, D"]})


if __name__ == "__main__":
    unittest.main()

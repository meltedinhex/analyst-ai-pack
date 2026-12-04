#!/usr/bin/env python3
"""Generate Enterprise and Mobile ATT&CK Navigator layers from skill frontmatter.

Scans every skill's SKILL.md for `mitre_attack` techniques and writes an ATT&CK Navigator
layer (https://mitre-attack.github.io/attack-navigator/) where each technique is scored by
the number of AnalystAIPack skills that cover it. The per-technique comment lists those skills.

Usage:
    python tools/build-navigator-layer.py          # write both layers in mappings/
    python tools/build-navigator-layer.py --check   # fail if either layer is out of date

Reuses read_frontmatter from lint-skills.py so parsing stays consistent. Stdlib only.
"""
from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import os
import sys
from collections import defaultdict

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAYER_FILENAMES = {
    "enterprise-attack": "attack-navigator-layer.json",
    "mobile-attack": "attack-navigator-mobile-layer.json",
}

NAVIGATOR_VERSION = "5.3.2"
LAYER_VERSION = "4.5"
GRADIENT = ["#f2f5fa", "#66b1ff", "#0d4a9e"]


def _load_linter():
    path = os.path.join(REPO_ROOT, "tools", "lint-skills.py")
    spec = importlib.util.spec_from_file_location("lint_skills", path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


LINTER = _load_linter()


def collect_technique_coverage(domain: str = "enterprise-attack") -> dict[str, list[str]]:
    """Return {techniqueID: [skill-name, ...]} sorted for determinism."""
    if domain not in LAYER_FILENAMES:
        raise ValueError(f"unsupported ATT&CK domain: {domain}")
    coverage: dict[str, set[str]] = defaultdict(set)
    for skill_dir in sorted(glob.glob(os.path.join(REPO_ROOT, "skills", "*"))):
        if not os.path.isdir(skill_dir):
            continue
        skill_md = os.path.join(skill_dir, "SKILL.md")
        if not os.path.isfile(skill_md):
            raise ValueError(f"{os.path.basename(skill_dir)}: missing SKILL.md")
        with open(skill_md, encoding="utf-8") as fh:
            data, err = LINTER.read_frontmatter(fh.read())
        if err or not data:
            raise ValueError(f"{os.path.basename(skill_dir)}: {err or 'empty frontmatter'}")
        errors = LINTER.validate_attack_mapping(data)
        if errors:
            raise ValueError(f"{os.path.basename(skill_dir)}: {'; '.join(errors)}")
        if data.get("attack_domain", "enterprise-attack") != domain:
            continue
        name = data.get("name", os.path.basename(skill_dir))
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"{os.path.basename(skill_dir)}: name must be a nonempty string")
        for tech in data["mitre_attack"]:
            coverage[tech].add(name)
    return {tech: sorted(names) for tech, names in coverage.items()}


def build_layer(domain: str = "enterprise-attack") -> dict:
    coverage = collect_technique_coverage(domain)
    max_score = max((len(v) for v in coverage.values()), default=1)
    techniques = []
    for tech in sorted(coverage):
        skills = coverage[tech]
        techniques.append({
            "techniqueID": tech,
            "score": len(skills),
            "comment": "AnalystAIPack skills: " + ", ".join(skills),
            "enabled": True,
            "metadata": [{"name": "skills", "value": str(len(skills))}],
        })
    return {
        "name": f"AnalystAIPack {'Enterprise' if domain == 'enterprise-attack' else 'Mobile'} Coverage",
        "versions": {
            # Navigator indexes ATT&CK collections by major release only.
            "attack": LINTER.read_attack_registry()["version"].split(".")[0],
            "navigator": NAVIGATOR_VERSION,
            "layer": LAYER_VERSION,
        },
        "domain": domain,
        "metadata": [
            {"name": "ATT&CK release", "value": LINTER.read_attack_registry()["version"]},
            {"name": "Registry source commit", "value": LINTER.read_attack_registry()["commit"]},
        ],
        "description": (f"ATT&CK {domain} mappings across the AnalystAIPack skill library. "
                        "Technique score = number of skills that reference the technique; "
                        "not verified detection or prevention coverage."),
        "techniques": techniques,
        "gradient": {"colors": GRADIENT, "minValue": 0, "maxValue": max_score},
        "legendItems": [],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#205b8f",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


def _serialize(layer: dict) -> str:
    return json.dumps(layer, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the ATT&CK Navigator layer")
    parser.add_argument("--check", action="store_true",
                        help="verify the layer is current without writing")
    args = parser.parse_args(argv)

    try:
        layers = {domain: build_layer(domain) for domain in LAYER_FILENAMES}
        stale = False
        for domain, fresh in layers.items():
            filename = LAYER_FILENAMES[domain]
            path = os.path.join(REPO_ROOT, "mappings", filename)
            if args.check:
                if not os.path.isfile(path):
                    print(f"{filename} missing; run: python tools/build-navigator-layer.py")
                    stale = True
                    continue
                with open(path, encoding="utf-8") as fh:
                    existing = json.load(fh)
                if existing != fresh:
                    print(f"{filename} is out of date; run: python tools/build-navigator-layer.py")
                    stale = True
                else:
                    print(f"{filename} is current ({len(fresh['techniques'])} techniques).")
            else:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(_serialize(fresh))
                print(f"Wrote {filename} with {len(fresh['techniques'])} technique(s).")
    except (OSError, ValueError) as exc:
        print(f"Navigator generation failed: {exc}", file=sys.stderr)
        return 1
    if stale:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

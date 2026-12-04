#!/usr/bin/env python3
"""Lint AnalystAIPack SKILL.md files against the repository schema.

Checks frontmatter fields, kebab-case naming, framework-ID formats, and the required
body-section order described in CONTRIBUTING.md.

Usage:
    python tools/lint-skills.py skills/my-skill
    python tools/lint-skills.py --all

Exit code is non-zero if any skill fails linting. Stdlib only.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys
from functools import lru_cache

ATTACK_DOMAINS = ("enterprise-attack", "mobile-attack")
ATTACK_DATA_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "mappings", "attack-techniques.json")

REQUIRED_FIELDS = ["name", "description", "domain", "subdomain", "tags", "version",
                   "author", "license", "mitre_attack", "sample_handling"]

ALLOWED_SUBDOMAINS = {
    "lab-foundations",
    "malware-analysis",
    "reverse-engineering",
    "threat-hunting",
}

# Safety is inserted after Prerequisites when sample_handling is true.
REQUIRED_SECTIONS = [
    "When to Use",
    "Prerequisites",
    "Workflow",
    "Validation",
    "Pitfalls",
    "References",
]

KEBAB_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
D3FEND_RE = re.compile(r"^D3-[A-Z]{1,6}$")
CAR_RE = re.compile(r"^CAR-\d{4}-\d{2}-\d{3}$")
DESCRIPTION_MIN_CHARS = 50
SEMVER_NUMBER = r"(?:0|[1-9][0-9]*)"
SEMVER_PRERELEASE = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER_RE = re.compile(
    rf"{SEMVER_NUMBER}\.{SEMVER_NUMBER}\.{SEMVER_NUMBER}"
    rf"(?:-{SEMVER_PRERELEASE}(?:\.{SEMVER_PRERELEASE})*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"


def _supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


if not _supports_color():
    RED = GREEN = YELLOW = RESET = ""


def _find_quote_close(segment: str, quote: str):
    """Return the index of the closing quote in ``segment`` or ``None`` if unclosed.

    Honors YAML single-quoted escaping where a literal quote is written ``''``.
    """
    i = 0
    n = len(segment)
    while i < n:
        if quote == '"' and segment[i] == "\\":
            i += 2
            continue
        if segment[i] == quote:
            if quote == "'" and i + 1 < n and segment[i + 1] == "'":
                i += 2  # escaped doubled quote; skip both characters
                continue
            return i
        i += 1
    return None


def _unescape_quoted(value: str, quote: str) -> str:
    return value.replace("''", "'") if quote == "'" else json.loads('"' + value + '"')


def _parse_scalar(value: str):
    value = value.strip()
    if value.startswith(("'", '"')):
        quote = value[0]
        close = _find_quote_close(value[1:], quote)
        if close is None:
            raise ValueError("unterminated quoted scalar")
        tail = value[close + 2:].strip()
        if tail and not tail.startswith("#"):
            raise ValueError("unexpected text after quoted scalar")
        return _unescape_quoted(value[1:close + 1], quote)
    if value.startswith(("[", "{")):
        raise ValueError("nested collections are not supported")
    value = re.split(r"\s+#", value, maxsplit=1)[0].strip()
    if re.search(r":(?:\s|$)", value):
        raise ValueError("nested mappings are not supported; quote scalar text containing ': '")
    if value.lower() in ("true", "false"):
        return value.lower() == "true"
    if value.lower() in ("null", "~") or not value:
        return None
    if re.fullmatch(r"[-+]?[0-9]+", value):
        return int(value)
    if re.fullmatch(r"[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][-+]?[0-9]+)?", value):
        return float(value)
    if re.fullmatch(r"[-+]?0[xX][0-9a-fA-F]+|[-+]?0[oO][0-7]+|[-+]?0[bB][01]+", value):
        return int(value, 0)
    return value


def _parse_inline_list(value: str) -> list:
    match = re.fullmatch(r"\[(.*)\](?:[ \t]+#.*)?", value)
    if not match:
        raise ValueError("malformed inline list")
    inner = match[1]
    items = []
    start = i = 0
    while i < len(inner):
        if inner[i] in "'\"":
            close = _find_quote_close(inner[i + 1:], inner[i])
            if close is None:
                raise ValueError("unterminated quoted list item")
            i += close + 2
        elif inner[i] == ",":
            items.append(_parse_scalar(inner[start:i]))
            start = i + 1
            i += 1
        else:
            i += 1
    if inner[start:].strip():
        items.append(_parse_scalar(inner[start:]))
    return items


def read_frontmatter(text: str):
    """Parse the leading YAML frontmatter block into a dict.

    Minimal stdlib parser handling the patterns AnalystAIPack SKILL.md files use:
    scalars, inline ``[a, b]`` lists, block ``- item`` lists, folded ``>-`` scalars, and
    multi-line single/double-quoted scalars (continuation lines joined with a space).
    Returns ``(data, error)``; ``data`` is ``None`` when frontmatter is missing/malformed.
    """
    try:
        return _read_frontmatter(text)
    except ValueError as exc:
        return None, str(exc)


def _read_frontmatter(text: str):
    opening = re.match(r"\A---[ \t]*\r?\n", text)
    if opening is None:
        return None, "missing frontmatter (file must start with '---')"
    closing = re.search(r"^---[ \t]*\r?$", text[opening.end():], re.MULTILINE)
    if closing is None:
        return None, "unterminated frontmatter (no closing '---')"
    block = text[opening.end():opening.end() + closing.start()].strip("\r\n")

    data: dict = {}
    current_key: str | None = None
    list_values: list = []
    in_folded = False
    folded_lines: list[str] = []
    in_quoted = False
    quote_char = ""
    quoted_parts: list[str] = []

    def flush_list():
        nonlocal current_key, list_values
        if current_key is not None and list_values:
            data[current_key] = list_values
        list_values = []

    def flush_folded():
        nonlocal current_key, folded_lines, in_folded
        if in_folded and current_key is not None and folded_lines:
            data[current_key] = " ".join(folded_lines)
        in_folded = False
        folded_lines = []

    def store_quoted():
        nonlocal current_key, quoted_parts, in_quoted, quote_char
        if current_key is not None:
            joined = " ".join(quoted_parts).strip()
            data[current_key] = _unescape_quoted(joined, quote_char)
        in_quoted = False
        quote_char = ""
        quoted_parts = []
        current_key = None

    for raw in block.split("\n"):
        line = raw.rstrip()
        stripped = line.strip()
        indented = raw.startswith(" ") or raw.startswith("\t")

        # Multi-line quoted scalar continuation: consume until the closing quote.
        if in_quoted:
            close = _find_quote_close(stripped, quote_char)
            if close is None:
                quoted_parts.append(stripped)
            else:
                quoted_parts.append(stripped[:close])
                tail = stripped[close + 1:].strip()
                if tail and not tail.startswith("#"):
                    raise ValueError(f"{current_key}: unexpected text after quoted scalar")
                store_quoted()
            continue

        if in_folded and stripped and not indented:
            flush_folded()
        if in_folded:
            if stripped:
                folded_lines.append(stripped)
            continue

        if not stripped or stripped.startswith("#"):
            continue

        if stripped.startswith("- "):
            if current_key is None:
                raise ValueError("list item without a parent field")
            try:
                list_values.append(_parse_scalar(stripped[2:]))
            except ValueError as exc:
                raise ValueError(f"{current_key}: {exc}") from exc
            continue

        if ":" in stripped and not indented:
            flush_list()
            key, _, value = stripped.partition(":")
            current_key = key.strip()
            if current_key in data:
                raise ValueError(f"duplicate frontmatter field '{current_key}'")
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", current_key):
                raise ValueError(f"invalid frontmatter field '{current_key}'")
            value = value.strip()
            data[current_key] = None
            if value in (">-", ">", "|", "|-"):
                in_folded = True
                folded_lines = []
            elif value.startswith("["):
                try:
                    data[current_key] = _parse_inline_list(value)
                except ValueError as exc:
                    raise ValueError(f"{current_key}: {exc}") from exc
                current_key = None
            elif value and value[0] in "'\"":
                quote = value[0]
                rest = value[1:]
                close = _find_quote_close(rest, quote)
                if close is None:
                    # Opens a multi-line quoted scalar; continue on following lines.
                    in_quoted = True
                    quote_char = quote
                    quoted_parts = [rest]
                else:
                    tail = rest[close + 1:].strip()
                    if tail and not tail.startswith("#"):
                        raise ValueError(f"{current_key}: unexpected text after quoted scalar")
                    data[current_key] = _unescape_quoted(rest[:close], quote)
                    current_key = None
            elif value:
                try:
                    data[current_key] = _parse_scalar(value)
                except ValueError as exc:
                    raise ValueError(f"{current_key}: {exc}") from exc
                current_key = None
            # else: bare key, expect a block list on following lines
            continue
        raise ValueError(f"unsupported frontmatter syntax: {stripped}")

    flush_list()
    flush_folded()
    if in_quoted:
        return None, f"unterminated quoted scalar for '{current_key}'"
    return data, None


def _without_code_blocks(body: str) -> str:
    lines = []
    fence = ""
    for line in body.splitlines(keepends=True):
        match = re.match(r" {0,3}(`{3,}|~{3,})(.*)$", line)
        hidden = bool(fence)
        if not fence:
            if match:
                fence = match[1]
                hidden = True
        elif (match and match[1][0] == fence[0] and len(match[1]) >= len(fence)
              and not match[2].strip()):
            fence = ""
        lines.append(re.sub(r"[^\r\n]", " ", line) if hidden else line)
    return re.sub(r"<!--.*?(?:-->|\Z)", lambda match: re.sub(r"[^\r\n]", " ", match[0]),
                  "".join(lines), flags=re.DOTALL)


def _extract_sections(body: str) -> list[str]:
    return [m.group(1).strip() for m in re.finditer(
        r"^##[ \t]+(.+)$", _without_code_blocks(body), re.MULTILINE)]


@lru_cache(maxsize=1)
def read_attack_registry() -> dict:
    with open(ATTACK_DATA_PATH, encoding="utf-8") as fh:
        registry = json.load(fh)
    if not isinstance(registry, dict) or not isinstance(registry.get("version"), str):
        raise ValueError("ATT&CK registry must contain a release version")
    domains = registry.get("domains")
    if not isinstance(domains, dict):
        raise ValueError("ATT&CK registry must contain technique domains")
    for domain in ATTACK_DOMAINS:
        techniques = domains.get(domain)
        if not isinstance(techniques, dict) or not techniques:
            raise ValueError(f"ATT&CK registry missing technique data for {domain}")
        if any(not ATTACK_RE.fullmatch(technique)
               or status not in ("active", "revoked", "deprecated")
               for technique, status in techniques.items()):
            raise ValueError(f"ATT&CK registry contains invalid technique data for {domain}")
    return registry


def validate_attack_mapping(data: dict) -> list[str]:
    domain = data.get("attack_domain", "enterprise-attack")
    if not isinstance(domain, str) or domain not in ATTACK_DOMAINS:
        return [f"'attack_domain' must be one of {', '.join(ATTACK_DOMAINS)}"]
    techniques = data.get("mitre_attack")
    if not isinstance(techniques, list) or not techniques:
        return ["'mitre_attack' must be a nonempty list of strings"]
    registry = read_attack_registry()
    errors = []
    seen = set()
    for technique in techniques:
        if not isinstance(technique, str) or not ATTACK_RE.fullmatch(technique):
            errors.append(f"'mitre_attack' contains invalid ATT&CK id {technique!r}")
            continue
        if technique in seen:
            errors.append(f"'mitre_attack' must not contain duplicate IDs: {technique}")
        seen.add(technique)
        status = registry["domains"][domain].get(technique)
        if status is None:
            other_domains = [other for other in ATTACK_DOMAINS
                             if technique in registry["domains"][other]]
            detail = f" (belongs to {', '.join(other_domains)})" if other_domains else ""
            errors.append(f"'mitre_attack': unknown technique {technique} in {domain}{detail}")
        elif status != "active":
            errors.append(f"'mitre_attack': {technique} is {status} in {domain} "
                          f"at ATT&CK v{registry['version']}")
    return errors


def lint_skill(skill_dir: str) -> list[str]:
    """Return a list of error strings for one skill directory (empty == valid)."""
    errors: list[str] = []
    folder = os.path.basename(os.path.normpath(skill_dir))
    skill_md = os.path.join(skill_dir, "SKILL.md")

    if not os.path.isfile(skill_md):
        return [f"{folder}: missing SKILL.md"]

    with open(skill_md, encoding="utf-8") as fh:
        text = fh.read()

    data, err = read_frontmatter(text)
    if err:
        return [f"{folder}: {err}"]

    # Required fields present
    for field in REQUIRED_FIELDS:
        if field not in data or data[field] in (None, "", []):
            errors.append(f"{folder}: missing required field '{field}'")

    for field in ("name", "description", "domain", "subdomain", "version", "author", "license"):
        value = data.get(field)
        if field in data and (not isinstance(value, str) or not value.strip()):
            errors.append(f"{folder}: '{field}' must be a nonempty string")

    name = data.get("name")
    if isinstance(name, str) and (len(name) > 64 or not KEBAB_RE.fullmatch(name)):
        errors.append(f"{folder}: 'name' must be kebab-case and at most 64 characters")
    if isinstance(name, str) and name != folder:
        errors.append(f"{folder}: 'name' ({name}) must match folder name ({folder})")
    if name == "skill-template":
        errors.append(f"{folder}: replace the skill-template placeholders before publishing")

    # domain / subdomain
    if data.get("domain") != "cybersecurity":
        errors.append(f"{folder}: 'domain' must be 'cybersecurity'")
    subdomain = data.get("subdomain")
    if isinstance(subdomain, str) and subdomain not in ALLOWED_SUBDOMAINS:
        errors.append(
            f"{folder}: 'subdomain' '{subdomain}' not in {sorted(ALLOWED_SUBDOMAINS)}"
        )

    desc = data.get("description")
    if isinstance(desc, str):
        if not DESCRIPTION_MIN_CHARS <= len(desc) <= 1024:
            errors.append(f"{folder}: 'description' must contain 50-1024 characters")
        if not re.search(r"\bActivates (?:for|when)\s+\S.*[.!?]$",
                         " ".join(desc.split())):
            errors.append(f"{folder}: 'description' must end with an activation trigger "
                          "('Activates for ...' or 'Activates when ...')")
    version = data.get("version")
    if isinstance(version, str) and not SEMVER_RE.fullmatch(version):
        errors.append(f"{folder}: 'version' must be a semantic version")
    if data.get("license") != "Apache-2.0":
        errors.append(f"{folder}: 'license' must be 'Apache-2.0'")
    if "sample_handling" in data and not isinstance(data["sample_handling"], bool):
        errors.append(f"{folder}: 'sample_handling' must be an unquoted true or false")

    # tags is a list of 3-8
    tags = data.get("tags")
    if isinstance(tags, list):
        if not (3 <= len(tags) <= 8):
            errors.append(f"{folder}: expected 3-8 tags (got {len(tags)})")
        if any(not isinstance(tag, str) or not KEBAB_RE.fullmatch(tag) for tag in tags):
            errors.append(f"{folder}: 'tags' must contain lowercase kebab-case strings")
        elif len(set(tags)) != len(tags):
            errors.append(f"{folder}: 'tags' must not contain duplicates")
    elif "tags" in data:
        errors.append(f"{folder}: 'tags' must be a list")

    errors.extend(f"{folder}: {error}" for error in validate_attack_mapping(data))
    for fld, rx, label, placeholder in (
            ("d3fend", D3FEND_RE, "D3FEND", "D3-XXX"),
            ("car", CAR_RE, "CAR", "CAR-0000-00-000")):
        if fld not in data:
            continue
        vals = data.get(fld)
        if not isinstance(vals, list):
            errors.append(f"{folder}: '{fld}' must be a list of strings")
            continue
        for value in vals:
            if not isinstance(value, str) or not rx.fullmatch(value) or value == placeholder:
                errors.append(f"{folder}: '{fld}' contains invalid {label} id {value!r}")
        if all(isinstance(value, str) for value in vals) and len(set(vals)) != len(vals):
            errors.append(f"{folder}: '{fld}' must not contain duplicate IDs")
    if "references" in data and (
            not isinstance(data["references"], list)
            or any(not isinstance(value, str) or not value.strip()
                   for value in data["references"])):
        errors.append(f"{folder}: 'references' must be a list of nonempty strings")

    # body section presence + order
    body = re.split(r"^---[ \t]*\r?$", text, maxsplit=2, flags=re.MULTILINE)[-1]
    visible_body = _without_code_blocks(body)
    found = _extract_sections(visible_body)
    expected = list(REQUIRED_SECTIONS)
    if data.get("sample_handling") is True or "Safety & Handling" in found:
        expected.insert(2, "Safety & Handling")
    found_required = [s for s in found if s in expected]
    missing = [s for s in expected if s not in found]
    if missing:
        errors.append(f"{folder}: missing body sections: {', '.join(missing)}")
    order = [expected.index(s) for s in found_required]
    if order != sorted(order):
        errors.append(f"{folder}: body sections out of order: {found_required}")
    for section in expected:
        if found.count(section) > 1:
            errors.append(f"{folder}: duplicate body section: {section}")
    headings = list(re.finditer(r"^##[ \t]+(.+)$", visible_body, re.MULTILINE))
    sections = {}
    for index, heading in enumerate(headings):
        end = headings[index + 1].start() if index + 1 < len(headings) else len(body)
        section = heading[1].strip()
        content = visible_body[heading.end():end].strip()
        sections[section] = content
        if section not in ("When to Use", "Safety & Handling"):
            content = re.sub(r"<!--.*?(?:-->|\Z)", "", body[heading.end():end],
                             flags=re.DOTALL)
            content = re.sub(r"^ {0,3}(?:`{3,}|~{3,})[^\r\n]*$", "", content,
                             flags=re.MULTILINE).strip()
        if section in expected and not content:
            errors.append(f"{folder}: empty body section: {section}")
    boundary_text = re.sub(r"`+[^`\n]*`+", "", sections.get("When to Use", ""))
    boundary = re.search(r"\bDo not use\b(.*)", boundary_text, re.IGNORECASE)
    if boundary is None or not boundary[1].strip("*_ :;.!?-"):
        errors.append(f"{folder}: 'When to Use' must include an explicit 'Do not use' boundary")

    # companion files
    if not os.path.isfile(os.path.join(skill_dir, "scripts", "analyst.py")):
        errors.append(f"{folder}: missing scripts/analyst.py")
    if not os.path.isfile(os.path.join(skill_dir, "references", "api-reference.md")):
        errors.append(f"{folder}: missing references/api-reference.md")
    if not os.path.isfile(os.path.join(skill_dir, "LICENSE")):
        errors.append(f"{folder}: missing LICENSE")

    return errors


def _iter_skill_dirs(root: str):
    for path in sorted(glob.glob(os.path.join(root, "skills", "*"))):
        if os.path.isdir(path):
            yield path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lint AnalystAIPack skills")
    parser.add_argument("paths", nargs="*", help="skill directories to validate")
    parser.add_argument("--all", action="store_true", help="validate every skill")
    args = parser.parse_args(argv)

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    if args.all:
        targets = list(_iter_skill_dirs(repo_root))
    elif args.paths:
        targets = args.paths
    else:
        parser.error("provide skill directories or --all")
        return 2

    if not targets:
        print(f"{YELLOW}No skills found to validate.{RESET}")
        return 0

    total_errors = 0
    for skill_dir in targets:
        try:
            errs = lint_skill(skill_dir)
        except (OSError, ValueError) as exc:
            print(f"Skill validation failed: {exc}", file=sys.stderr)
            return 2
        folder = os.path.basename(os.path.normpath(skill_dir))
        if errs:
            total_errors += len(errs)
            print(f"{RED}FAIL{RESET} {folder}")
            for e in errs:
                print(f"   - {e}")
        else:
            print(f"{GREEN}PASS{RESET} {folder}")

    print()
    if total_errors:
        print(f"{RED}{total_errors} problem(s) across {len(targets)} skill(s).{RESET}")
        return 1
    print(f"{GREEN}All {len(targets)} skill(s) valid.{RESET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

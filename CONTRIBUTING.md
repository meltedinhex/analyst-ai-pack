# Contributing to AnalystAIPack

Thanks for helping build AnalystAIPack. This guide covers how skills are structured, the
authoring checklist, and — most importantly — the originality rules that keep this library's
content genuinely its own.

## Originality rules (non-negotiable)

AnalystAIPack reuses an **open file format** (agentskills.io) on purpose, but its **content is
original**. To keep that true:

1. **Author from primary sources only.** Do not open, read, or paraphrase any skill file
   from another skills repository while writing an AnalystAIPack skill. Work from tool docs,
   MITRE pages, specs, and research. Other skills repos may be consulted **only** to
   understand the file format, never the content.
2. **Distinct, content-accurate names.** Where an equivalent skill exists elsewhere, choose
   a different, accurate name.
3. **Cite real sources.** Every skill's `references/api-reference.md` lists the specific
   primary sources it was synthesized from (specific pages/specs/reports, not homepages).
4. **Original scripts.** All `analyst.py` code is written and tested fresh, and linted with
   `ruff`. No lifted or reworded code.
5. **Run the similarity gate.** Before marking a skill done, sanity-check that its prose
   does not closely track any single external source. High overlap → rewrite.

## Skill anatomy

```
skills/<skill-name>/
├── SKILL.md
├── scripts/analyst.py
├── references/api-reference.md
└── LICENSE
```

Start from the scaffold:

```bash
cp -r templates/skill-template skills/<skill-name>
# PowerShell: Copy-Item -Recurse templates/skill-template skills/<skill-name>
```

### SKILL.md frontmatter

| Field | Required | Notes |
|---|---|---|
| `name` | yes | kebab-case, **must equal the folder name** |
| `description` | yes | 1–3 sentences, ≥ 50 chars, ends with activation trigger |
| `domain` | yes | always `cybersecurity` |
| `subdomain` | yes | one of `lab-foundations`, `malware-analysis`, `reverse-engineering`, `threat-hunting` |
| `sample_handling` | yes | unquoted `true` or `false`; describes the whole workflow, not just its helper script |
| `tags` | yes | 3–8 lowercase tags |
| `version` | yes | semver, start at `1.0.0` |
| `author` | yes | your handle |
| `license` | yes | `Apache-2.0` |
| `mitre_attack` | yes | ≥ 1 active `Txxxx` / `Txxxx.yyy` id in the pinned ATT&CK registry |
| `attack_domain` | optional | `enterprise-attack` (default) or `mobile-attack`; applies to every `mitre_attack` ID in this skill |
| `d3fend` | optional | `D3-XXX` ids where a countermeasure applies |
| `car` | optional | `CAR-YYYY-MM-NNN` ids for hunting/detection skills |
| `references` | optional | source list (full list also goes in `references/`) |

### SKILL.md body — required section order

1. `# Title`
2. `## When to Use` — triggers **and** an explicit *Do not use*
3. `## Prerequisites`
4. `## Safety & Handling` — **only** for sample-handling skills (omit otherwise)
5. `## Workflow` — numbered steps, real commands/code
6. `## Validation`
7. `## Pitfalls`
8. `## References`

Keep steps concrete: name the actual tools, flags, and artifacts. Avoid generic advice.

Set `sample_handling: true` when the workflow opens, stores, extracts, scans, or emulates
malware samples, decoded payloads, or sample-bearing memory, or prepares a lab for doing so.
Use `false` for workflows limited to exported text, logs, CFGs, indicators, or rule/plan
generation. Consider the complete procedure: a scaffolding helper does not make a workflow
sample-free if its validation step scans a malicious corpus. Retain safety precautions for
non-sample workflows where appropriate.

The linter requires a nonempty `Safety & Handling` section between `Prerequisites` and
`Workflow` when `sample_handling` is true. Every skill needs an explicit `Do not use`
boundary in `When to Use`; text inside code fences, inline code, or HTML comments does
not satisfy it. Safety guidance must also be visible prose, not a hidden comment or example.
Required sections must be nonempty, unique, and in order.

Metadata checks enforce semantic versions (including valid prerelease/build suffixes),
3-8 unique lowercase kebab-case string tags, `Apache-2.0`, and correctly typed framework
ID lists. `mitre_attack` must be nonempty; `d3fend` and `car` are optional lists.
Template sentinel IDs are rejected. ATT&CK mappings are checked offline against the
official v20.1 technique registry in `mappings/attack-techniques.json`: unknown,
revoked, deprecated, and wrong-domain techniques fail validation. Declare
`attack_domain: mobile-attack` for Mobile workflows; omitting it preserves Enterprise
behavior. D3FEND and CAR checks remain syntax-only. Registry membership does not prove
that a technique is relevant to the procedure; authors must still verify that relationship.
See [mappings/README.md](mappings/README.md) for registry provenance and refresh steps.

Frontmatter uses the documented flat scalar/list subset of YAML. Boolean and numeric
values retain their types; quote numeric-looking values only when strings are intended.
Duplicate keys, malformed delimiters, unterminated quotes, and unsupported nested
collections fail explicitly. Folded and multiline quoted strings are supported.

## Authoring checklist

- [ ] Folder + `SKILL.md` + `scripts/analyst.py` + `references/api-reference.md` + `LICENSE`
- [ ] Frontmatter passes the validator
- [ ] `When to Use` has an explicit *Do not use*
- [ ] `Safety & Handling` present for any sample-handling skill
- [ ] Workflow steps are concrete and runnable
- [ ] `analyst.py` runs and is original; `ruff` clean
- [ ] ATT&CK / D3FEND / CAR ids verified against current versions
- [ ] Sources cited in `references/api-reference.md`; originality self-check done
- [ ] `index.json` regenerated

## Validate and build

```bash
python tools/lint-skills.py skills/<skill-name>      # one skill
python tools/lint-skills.py --all                    # everything
python tools/test-lint-skills.py                      # positive/negative schema regression tests
python tools/build-index.py                          # regenerate index.json
python tools/build-index.py --check                  # CI: fail if index is stale
python tools/build-catalog.py                        # regenerate CATALOG.md
python tools/build-navigator-layer.py                # regenerate Enterprise + Mobile layers
python tools/smoke-test.py                            # run every analyst.py (--help + fixtures)
python -m unittest discover -s tools -p 'test_*.py'    # CLI + ATT&CK mapping regression tests
python tools/test-reliability.py                      # offline malformed-input/correlation tests
ruff check skills/<skill-name>/scripts                # lint tooling
```

A pull request should pass `lint-skills.py --all`, the `--check` modes
(`build-index.py`, `build-catalog.py`, `build-navigator-layer.py`), `smoke-test.py`,
`test-reliability.py`, `test-lint-skills.py`, and
`ruff`. These run automatically in CI (`.github/workflows/ci.yml`).

## Commit and PR

- One skill (or one coherent set) per PR.
- Describe the sources you synthesized from in the PR body.
- Confirm the originality rules were followed.

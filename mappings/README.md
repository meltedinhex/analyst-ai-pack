# Mappings

Framework mappings generated from skill frontmatter.

## Navigator layers

Two [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layers keep
framework domains separate:

- [`attack-navigator-layer.json`](attack-navigator-layer.json): Enterprise (existing path).
- [`attack-navigator-mobile-layer.json`](attack-navigator-mobile-layer.json): Mobile.

Each technique's **score** is the number of skills that reference it, and its **comment**
lists those skills. This is mapping coverage, not evidence that a detection fires or a
prevention works. Skills default to `attack_domain: enterprise-attack`; Mobile skills
declare `attack_domain: mobile-attack`. The index exposes the resolved domain for every
skill, and the catalog labels Mobile mappings.

Regenerate after adding or editing skills:

```bash
python tools/build-navigator-layer.py
python tools/build-navigator-layer.py --check
```

### Viewing the layer

1. Open the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/).
2. Choose **Open Existing Layer → Upload from local**.
3. Select the Enterprise or Mobile JSON layer above.

Techniques are shaded by how many skills cover them (light → dark). Hover a technique to see
the contributing skills.

> ATT&CK is © The MITRE Corporation and used under its terms. The pinned `versions.attack`
> field records the ATT&CK major release (as required by Navigator); layer metadata
> records the full release and immutable source commit.

## Offline technique registry

[`attack-techniques.json`](attack-techniques.json) stores technique IDs and lifecycle status
from official [MITRE ATT&CK STIX data v20.1](https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1).
It includes active, deprecated, and revoked IDs for Enterprise and Mobile so errors can
distinguish unknown IDs, inactive mappings, and cross-domain mistakes. Source URLs use
immutable commit `f59b03ecf828579d5f9e93683ce25b7e2e5fd9d7`; SHA-256 hashes record the
exact downloaded bundles. No technique descriptions or third-party skill content are copied.
See the upstream [ATT&CK terms](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

Linting, builds, tests, and CI use only the checked-in snapshot, with no network access.
To reproduce the snapshot (network required):

```bash
python tools/update-attack-data.py
```

For an intentional framework upgrade, change `RELEASE` and `COMMIT` in that script to a
verified official release/commit, regenerate the snapshot, resolve inactive or changed
mappings against primary sources, then regenerate the index, catalog, and both layers.
Run skill linting and `python -m unittest discover -s tools -p 'test_*.py'`, and commit the
registry with its generated artifacts. D3FEND/CAR membership and the semantic relevance
of each skill mapping still require author review.

The v20.1 migration removes Enterprise T1059 from the Android workflow rather than
substituting an unrelated Mobile technique. The PowerShell hunt's revoked T1562.001 is
replaced by T1685, its official `revoked-by` successor for disabling or modifying tools.

# Cashewf

![Cashewf logo](assets/logo.svg)

**Uncover what changed.**

Cashewf (pronounced Kashif, Arabic: كاشف, discoverer) is a planned Linux-native, read-only Active Directory security assessment application. It separates directory observations from assessed identities and compares evidence-backed findings across revisions.

## Status
Foundation preview: executable environment diagnostics only. No live collector or assessment engine exists yet.

## Planned v0.1
- Single-domain read-only directory observations and offline synthetic demo.
- Identity-specific membership, permission evidence and directory posture review.
- Independent directory, identity and ruleset revisions; reproducible comparisons.
- Local CLI and browser dashboard with evidence inspection and bounded relationship graphs.

## Boundaries
No directory writes, credential extraction, automated exploitation, compromise planning, stealth scoring, host/session scanning or multi-forest analysis. Use only on systems you are authorized to assess.

## Development
Read AGENTS.md. Detailed local specifications are in dev/ and intentionally excluded from Git. They are included in the starter archive, not in public clones. Request the specifications from the maintainer before implementing features.

## License
GPL-3.0-only for original Cashewf material; see LICENSE and NOTICE. Third-party material retains its own license.


## Attribution
Project discovery inspired by [unusualwork/red-team-tools](https://github.com/unusualwork/red-team-tools), a GPL-3.0 curated list. Cashewf is an independent project; no upstream implementation code is included in this starter. See NOTICE.

## Development roadmap
The local starter includes PRD, architecture, features, agent contract, rules, design, phases and project memory in `dev/`. P00 is in progress; diagnostics and tests exist; remaining modules are scaffolds. Planned release sequence: offline core alpha, CLI alpha, dashboard beta, lab release candidate, then validated v0.1. Installable foundation preview only.

## Foundation quickstart
Requires Linux and Python 3.12+. Run `python -m venv .venv`, `source .venv/bin/activate`, `python -m pip install .`, then `cashewf doctor --json`. Offline source smoke: `PYTHONPATH=src python -m cashewf doctor`.

<p align="center"><img src="assets/mascot.png" alt="Cashewf mascot" width="180"></p>

# Cashewf

**Uncover what changed.**

Cashewf (pronounced Kashif, Arabic: كاشف, discoverer) is a Linux-native, read-only Active Directory security assessment project under development. Its goal is to separate directory observations from assessed identities and compare evidence-backed findings across revisions.

## Current capabilities

- Environment diagnostics and local SQLite workspaces.
- Offline import of validated synthetic directory fixtures.
- Content-addressed snapshots and duplicate import prevention.
- Relational object and evidence records with stable synthetic identifiers.
- Transactional schema v1 to v2 migration preserving existing snapshot IDs.
- Foreign-key enforcement and rollback on failed imports.

**Status:** early development, P01 persistence. No live AD collector, permission analysis, differential engine or dashboard is available yet. Synthetic identifiers are not observed AD GUIDs. Synthetic membership relationships, declared collection coverage and SQL-trigger revision sealing are supported. Live collection metadata and full evidence integrity auditing remain pending.

## Quickstart

Requires Linux, Python 3.12+ and SQLite support. The current backend uses the Python standard library.

```bash
git clone https://github.com/Muhammad-Hassan31144/cashewf.git
cd cashewf
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
cashewf doctor
```

### Offline demo

```bash
cashewf --workspace demo.sqlite3 init
cashewf --workspace demo.sqlite3 import examples/demo.json
cashewf --workspace demo.sqlite3 snapshots list
```

Use a fresh filename for initialization. Existing prototype databases migrate automatically when opened; back them up before upgrading. Only synthetic fixtures are supported at present.

Import `examples/membership.json` for a synthetic membership observation. Schema v3 upgrades existing workspaces on open; back up first. Coverage describes the fixture declaration, not verified live collection.

### Identity membership review

```bash
REV=$(cashewf --workspace demo.sqlite3 import examples/membership.json)
cashewf --workspace demo.sqlite3 membership "$REV" demo-1
```

Returns observed direct and nested memberships, evidence IDs, coverage and cycle status. This is not effective authorization analysis. Identity selection uses synthetic fixture IDs; persistent identity sets are supported.

### Tests

```bash
python -m unittest discover -s tests/unit -v
```

The schema v3 increment passed all 16 tests on the maintainer machine. The P02 membership review increment passed 18 tests in the development environment. The previous 14-test build passed on Python 3.14. Hosted CI and the full distribution compatibility matrix remain unverified.

## Roadmap

| Phase | Status |
| --- | --- |
| P00 Foundation | Core verified |
| P01 Persistence and fixtures | Schema v3 verified; additional audit gates open |
| P02 Identity and analysis | Membership review implemented |
| P03 Differential assessment | Initial membership comparison implemented |
| P04 CLI | Planned |
| P05 Discovery Board | Planned |
| P06 Relationship visualization | Planned |
| P07 Authorized live collection | Planned |
| P08 Release engineering | Planned |

Planned v0.1 focuses on single-domain read-only assessment, identity-relative permission evidence, reproducible comparisons and local evidence inspection. No directory writes, credential extraction, automated exploitation, stealth scoring or multi-forest analysis are in scope. Use only on systems you are authorized to assess.

## Development

See AGENTS.md. Private development specifications and memory live in `dev/` and are intentionally excluded from Git. Keep real assessment data and credentials out of the repository.

## License and attribution

GPL-3.0-only for original Cashewf material; see LICENSE and NOTICE. Third-party material retains its own license. Project discovery was inspired by [unusualwork/red-team-tools](https://github.com/unusualwork/red-team-tools), a curated list. Cashewf is an independent project, not a fork.

### Persistent identity sets and analysis history (P02)

Register a selection against an imported synthetic revision, then persist and retrieve a deterministic membership analysis:

```bash
REV=$(cashewf --workspace test-p01.sqlite3 import examples/membership.json)
SET_ID=$(cashewf --workspace test-p01.sqlite3 identity-set register "$REV" demo-1)
RUN_ID=$(cashewf --workspace test-p01.sqlite3 analyze "$SET_ID")
cashewf --workspace test-p01.sqlite3 runs show "$RUN_ID"
cashewf --workspace test-p01.sqlite3 identity-set list
cashewf --workspace test-p01.sqlite3 runs list
```

Selections are revision-bound, deduplicated and content-addressed. Each identity is reviewed separately. Repeated identical analyses reuse the same run ID; this is not a timestamped execution log. History is stored in an additive SQLite table with update/delete guards. This prototype does not calculate effective AD permissions. Local source regression suite: 20 tests passed; hosted CI not verified.

### Compare membership runs (P03 preview)

```bash
cashewf --workspace test-p01.sqlite3 diff "$BEFORE_RUN" "$AFTER_RUN"
```

Compares observed edges independently per identity. Same-revision selection changes are labeled newly/no longer relevant; across revisions new observations are not proof of newly created edges, and missing observations are not proof of removal. Mixed revision and selection changes are conservatively marked not comparable for unmatched identities. No effective permission or directory-wide change claims. Local regression suite: 21 tests passed.

### Compare directory revisions (P03.2)

```bash
BEFORE=$(cashewf --workspace test-p01.sqlite3 import examples/membership.json)
AFTER=$(cashewf --workspace test-p01.sqlite3 import examples/membership-after.json)
cashewf --workspace test-p01.sqlite3 directory-diff "$BEFORE" "$AFTER"
```

Compares stable synthetic object IDs, normalized attributes and observed membership edges independently of identity selection. Reports before/after evidence references, coverage assertions and status counts. Missing observations never establish removal, even when a fixture asserts complete coverage. Local regression suite: 23 tests passed. Live collection and effective authorization remain unimplemented.

### Persistent comparisons and integrity audit (P03.3)

```bash
cashewf --workspace test-p01.sqlite3 audit
CMP=$(cashewf --workspace test-p01.sqlite3 comparisons save directory "$BEFORE" "$AFTER")
cashewf --workspace test-p01.sqlite3 comparisons show "$CMP"
cashewf --workspace test-p01.sqlite3 comparisons list
```

Use `membership` instead of `directory` with two analysis run IDs. Comparisons are content-addressed and reuse immutable history storage. Audit reconstructs synthetic normalized observations from canonical payloads, checks SQLite integrity and foreign keys, and verifies history hashes. It exits nonzero on detected inconsistency. This is not external authenticity or protection against a privileged database editor. Local regression suite: 26 tests passed, including dedicated v2 migration coverage. Hosted CI and live authorization validation remain outstanding.

### Experimental AD login (authorized lab only)
Install `python -m pip install -e '.[live]'` and run
`cashewf login --dc dc.lab.test --username user@lab.test`.
Use the actual DC hostname and an account you are authorized to use. LDAPS on 636 requires a trusted certificate matching the hostname. Password is prompted interactively. The command checks a single bind and disconnects; it does not create a persistent session or collect directory data. No plaintext fallback. Live integration is not yet validated.

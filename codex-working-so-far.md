# Cashewf reconciliation and working record

[Product, diagrams, contracts and test gates](docs/product.md) govern the work. Baseline f86f6e1 on release/hardening. The maintainer superseded historical sequencing with Input → Processing → Output. Approved the permission evidence consistency review only, no migration. Approved only tailwindcss and @tailwindcss/vite 4.1.18 as direct build dependencies. Keep the native reader and scope unchanged. No deployment, publishing or client data.

## Repository reconciliation at baseline

Paths under src/cashewf unless qualified. Grouped files share the cited behavior. Classifications describe the baseline, independent of subsequent changes.

|Component|Decision|Evidence and action|
|---|---|---|
|__init__, __main__, cli/__init__, auth/__init__, diagnostics, logging|RETAIN|Version, CLI delegation, Linux/Python/FK checks and allowlisted debug events work without network|
|errors, cli/main.py|EXTEND|Parser, managed XDG launch, terminal-only prompt, failed attempts, demo and legacy commands work. Add preflight and quality/control queries|
|auth/login.py|RETAIN|LoginResult, TLS verification, read-only bind and cleanup. Mock and synthetic TLS tests only|
|collection/ldap.py|EXTEND|Existing scoped and inventory adapters produce versioned observations. Bind existing response contracts, disclose skipped optional records. No new acquisition scope|
|storage/workspace.py, schema.sql|EXTEND|v4 SQLite projections, seals, migrations and rollback work. Low-level synthetic insert lacks canonical gate. Tighten validation and report decisions|
|storage/audit.py|EXTEND|Reconstruction and FK checks exist. Reuse for processing validation|
|identities/history.py, membership.py|RETAIN|Content addressed selections, unique analysis inputs and cycle-safe traversal|
|diff/directory.py, diff/membership.py|EXTEND|Directory comparisons qualify visibility. Align identity conflict handling and legacy comparison boundaries|
|application/discovery.py|REFACTOR|Shared services, evidence, reports and bounded graph work. Inline rules and counts lack quality and control contracts. Preserve saved hashes and observed finding semantics|
|application/membership.json, examples/*.json|RETAIN|Synthetic demonstrations of older payloads and conflicting permission effects|
|Collection policy, assessment catalogue, validation and evaluator|IMPLEMENT|No declarative definitions or separate eligibility and evaluation views|
|api/server.py|EXTEND|Loopback token, Host/Origin, CSP, same-user reuse and query allowlists. Add structured errors and read-only review routes|
|web/src/main.jsx|EXTEND|Reuse Workspace, Select, Result, Pager, Discovery, Inspector, Objects, History, Compare, Downloads and RelationshipGraph. Fix ambiguous trust attribution. Add quality, review and reporting navigation|
|web/src/components/GraphCanvas.jsx|EXTEND|Cytoscape supports tap, pan and zoom. Add labels, theme and local display controls|
|web/src/styles.css, web/index.html, web/vite.config.js, web/package*.json|EXTEND|Dark responsive styles and bundled licenses. Add incremental Tailwind utilities and theme tokens|
|pyproject.toml, MANIFEST.in, .github/workflows/ci.yml|EXTEND|Wheel and source builds, Python matrix and install smoke exist. Include catalogues and test installed review|
|tests/unit, tests/integration|EXTEND|103 baseline unit tests including admock, migration, failures, identity, comparison, CLI and dashboard. HTTP and TLS suites need new output coverage|
|tests/live/check_ad.py|RETAIN|Opt-in external compatibility check, excluded from offline suite|
|LICENSE, NOTICE, assets, .gitignore|RETAIN|GPL and attribution, local branding, exclusion of private data and generated files|
|README.md, AGENTS.md, local dev/ notes|EXTEND|Link authoritative structure, preserve attribution and private historical decisions|
|New schema, additional rule semantics and service dependencies|DEFER|Derived views meet the first control. No evidence justifies replacement or removal of existing modules|

## Dependency-ordered TODO and evidence

- [x] Define architecture, ERD, workflow, contracts and matrix. Baseline unit suite passed 103 tests.
- [x] I. Catalogue preflight, category validation, atomic publication and reproducible decisions.
- [x] II. Identity conflicts, validated evidence, versioned defensive rule and deterministic module outcomes.
- [ ] III. Shared CLI/API, React views, themes, graph, reports and installed verification.

### Input milestone

[VERIFIED] Added packaged collection.json, catalogue.py and quality.py. Preflight runs before CLI credentials and native reads. Both sources pass the canonical publication gate. New native payload v4 carries optional evidence diagnostics and trust provenance. It needs this reader, with no SQLite migration. Existing v1–3 records remain readable. No change to what is requested over the network. Descriptor failures reduce coverage. Rejected canonical records abort the transaction. Missing older evidence cannot establish request intent. Counts cover known parse failures, not every unsupported descriptor feature. The adapter still owns protocol fields and queries.

PYTHONPATH=src python3 -m unittest discover -s tests/unit -q passed 108 tests, including five new quality tests. No live traffic. The release branch already contained scoped and inventory modes.

### Processing milestone

[VERIFIED] controls.json and controls.md define one approved informational predicate. assessment.py groups records through a source adapter and an operator registry. A mismatch is review-only. The interpreter returns evidence IDs and validates its results independently of saved analysis selection. Discovery reuses the adapter and rechecks stored findings against reconstructed projections. A GUID associated with conflicting domain SIDs isolates all affected observations, including records without a SID. Comparison does not infer a deletion. Review is computed on demand and leaves immutable history unchanged.

PYTHONPATH=src .venv/bin/python -m unittest discover -s tests/unit -q passed 115 tests. The first new conflict test included the setup fixture as a third domain. Restricted its selection to native-shaped observations, then reran. Mutation tests cover broken evidence, invalid rules and suppressed outputs. Projection replay adds CPU and memory cost proportional to the selected revision and identity set. Large-scale performance is unmeasured.

### Output services

[VERIFIED] Added CLI quality and assessments queries, post-save processing summary, paged API evaluations, scoped evidence, quality, structured errors and 32 MiB JSON/CSV response caps. Reports carry revision, coverage limitations, rule version, attribution and evidence references. Unknown trustees alone cannot pass a control. Known descriptor gaps exclude permission comparisons. Updated CI to smoke-test installed catalogues.

117 unit tests passed both with system Python and with the optional provider. 8 integration tests passed using local sockets, OpenSSL and ldap3 2.9.1. Initial sandbox denied socket creation. Reran with loopback permission. Two existing pyasn1 deprecation warnings remain. No successful live bind is implied.

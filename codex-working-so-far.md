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
- [x] III. Shared CLI/API, React views, themes, graph, reports and installed verification.

### Input milestone

[VERIFIED] Added packaged collection.json, catalogue.py and quality.py. Preflight runs before CLI credentials and native reads. Both sources pass the canonical publication gate. New native payload v4 carries optional evidence diagnostics and trust provenance. It needs this reader, with no SQLite migration. Existing v1–3 records remain readable. No change to what is requested over the network. Descriptor failures reduce coverage. Rejected canonical records abort the transaction. Missing older evidence cannot establish request intent. Counts cover known parse failures, not every unsupported descriptor feature. The adapter still owns protocol fields and queries.

PYTHONPATH=src python3 -m unittest discover -s tests/unit -q passed 108 tests, including five new quality tests. No live traffic. The release branch already contained scoped and inventory modes.

### Processing milestone

[VERIFIED] controls.json and controls.md define one approved informational predicate. assessment.py groups records through a source adapter and an operator registry. A mismatch is review-only. The interpreter returns evidence IDs and validates its results independently of saved analysis selection. Discovery reuses the adapter and rechecks stored findings against reconstructed projections. A GUID associated with conflicting domain SIDs isolates all affected observations, including records without a SID. Comparison does not infer a deletion. Review is computed on demand and leaves immutable history unchanged.

PYTHONPATH=src .venv/bin/python -m unittest discover -s tests/unit -q passed 115 tests. The first new conflict test included the setup fixture as a third domain. Restricted its selection to native-shaped observations, then reran. Mutation tests cover broken evidence, invalid rules and suppressed outputs. Projection replay adds CPU and memory cost proportional to the selected revision and identity set. Large-scale performance is unmeasured.

### Output services

[VERIFIED] Added CLI quality and assessments queries, post-save processing summary, paged API evaluations, scoped evidence, quality, structured errors and 32 MiB JSON/CSV response caps. Reports carry revision, coverage limitations, rule version, attribution and evidence references. Unknown trustees alone cannot pass a control. Known descriptor gaps exclude permission comparisons. Updated CI to smoke-test installed catalogues.

117 unit tests passed both with system Python and with the optional provider. 8 integration tests passed using local sockets, OpenSSL and ldap3 2.9.1. Initial sandbox denied socket creation. Reran with loopback permission. Two existing pyasn1 deprecation warnings remain. No successful live bind is implied.

### Dashboard and installed product

[VERIFIED] Retained React 19.2.1, Cytoscape 3.33.1 and Vite 7.3.8. Added only the two approved direct build dependencies, tailwindcss and @tailwindcss/vite at 4.1.18, with the npm lockfile and bundled CSS license. Imported utilities and theme without Preflight. Shared query, paging and evidence components live in WorkspaceUI.jsx. Theme tokens cover colors, fonts, spacing, borders, shadows and transition timing. Dark and light themes, reduced motion, responsive views, object inspection, data quality, control review and report downloads use the shared application API. Graph search and filters apply to the displayed slice. Expansion and collapse change the display limit only.

- Verified on Ubuntu 26.04.1 x86_64, Python 3.14.4, SQLite 3.46.1, Node 22.22.1 and local Chrome. The first offline dependency install missed cached metadata. The approved online install succeeded. The sandbox blocked esbuild during clean npm ci. A permitted rerun of `npm ci --offline --prefix web` and `npm run build --prefix web` in a fresh copy succeeded.
- Built sdist with setuptools 78.1.1, then `python3 -m pip wheel --no-build-isolation --no-deps --no-index` from the archive. Checked the SQL, bundled licenses, both catalogues, control Markdown and UI assets. No private notes, databases or node_modules in the artifacts. Installed into a fresh venv with --no-index --no-deps. With PATH containing only its bin directory, doctor, demo, audit, quality and assessments passed. All 117 unit tests passed against the installed wheel.
- `node tests/browser/offline.mjs /path/to/installed/venv` ran Chrome against the installed application. Node drives the test externally. The app cannot find node or npm on its PATH. Verified empty startup, offline reopen, all eight views at 1360 and 390 px, theme switching, reduced motion, canvas rendering, evidence disclosures, target details, hostile text, comparison gaps and keyboard focus. Fixed mobile quality table wrapping and the logo after the first visual pass. No browser exceptions or external HTTP requests observed.
- Opened a synthetic database created by the previous local wheel. Audit passed and both the exported legacy analysis JSON and the database remained byte-identical. No SQLite migration added. Populated migration and injected rollback tests remain in the suite.
- Local untracked deliverables under `dist/reconciliation/` include 16 screenshots and `cashewf-0.1.0.dev0-py3-none-any.whl` (300143 bytes, SHA-256 `13f5dfdfa6ba3f6414895d08d48e453c0e50afbb6bf7d2672facb7529ccf8dae`). The older wheel in dist/ is unchanged. The version remains a development preview. No push, release, merge or tag.

## What remains

Checked items above refer to the first approved implementation. Full product acceptance remains open.

|Phase|Outstanding requirement or limitation|Verification or decision|
|---|---|---|
|I|The catalogue describes the existing typed response contracts. Transport-specific fields and queries stay in the adapter. Diagnostics count detectable descriptor failures. Older payloads cannot reconstruct per-field availability, provenance or skipped records. Invalid canonical lists fail closed. No arbitrary malformed record salvage.|Review any further payload extension for historical compatibility. No new database tables.|
|I|The catalogue caps an object list at 10,000. Large live inventories, operation-wide memory and wall-clock limits have no load certification. Per-operation timeouts do not guarantee a total deadline.|Benchmark representative synthetic workspaces before changing bounds. Test existing CLI and API limits with the unit and integration suites.|
|I / II|No live AD, production credential or client data used. Secure session success, real-world paging, permissions, trusts and policy metadata remain UNTESTED.|Existing authorized lab checklist in README and opt-in tests/live/check_ad.py. Synthetic success cannot certify an enterprise environment.|
|II|Only one defensive consistency predicate is approved. Legacy membership and permission observations retain their own engine. No broad policy compliance, inferred effective access, new domain trust inference or automatic conflict resolution.|Additional controls require a reviewed evidence contract, expected state, applicability and fixtures. Continue to isolate contradictory identities.|
|II|Quality and controls are derived with the current policy. They are not historical copies of prior catalogue results. Legacy automatic analysis remains atomic with a scan. Derived controls execute after publication or on read.|Persisting versioned results would require separate DDL review and compatibility tests. Retain derived views unless historical policy replay is needed.|
|III|Domain exploration uses the domain selector and relationship panel. Graph search is bounded to loaded edges. No arbitrary neighborhood queries or comparison of historical control versions. Legacy CLI errors have fixed codes but lack the complete API error envelope.|Keep display limits distinct from source coverage. Check all comparisons for data visibility differences.|
|III|The 32 MiB cap applies after serialization. Large exports and reconstruction are memory-bound. No streaming export or full assistive-technology audit.|Measure peak memory and render latency before claiming scale. Browser checks use synthetic examples.|
|III|Hosted CI, Python 3.12/3.13, other Linux distributions and arm64 remain UNTESTED.|Run the unit and loopback suites and installed smoke job in .github/workflows/ci.yml on each target. No compatibility claim beyond this machine.|

## Changed files and local checks

Use `git diff --name-status f86f6e1 HEAD` for the exact tracked paths. Changes span product docs, entry-point guidance, README, NOTICE, packaging/CI, catalogue and application modules, existing native diagnostics, workspace and audit, diffs, CLI/API, React components, CSS, Vite, npm manifests, unit tests, HTTP integration tests and tests/browser/offline.mjs. The ignored dev/MEMORY.md was updated locally. Unrelated private files remain untouched.

- `PYTHONPATH=src python3 -m unittest discover -s tests/unit -q`
- `PYTHONPATH=src .venv/bin/python -m unittest discover -s tests/unit -q`
- `env PYTHONPATH=src .venv/bin/python -m unittest discover -s tests/integration -v`
- `npm run build --prefix web`
- `git diff --check`

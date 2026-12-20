# Cashewf reconciliation and working record

**Feature freeze** — The accepted candidate is `48e97a9`. See the [freeze checks](#feature-freeze-at-48e97a9) and [operator instructions](docs/release-candidate.md). The 35 requirements and documented limitations in [TODO.md](TODO.md) remain authoritative.

[Product, diagrams, contracts and test gates](docs/product.md) govern the work. Baseline f86f6e1 on release/hardening. The maintainer superseded historical sequencing with Input → Processing → Output. Approved permission evidence consistency and subsequently D1 policy link integrity. Both remain review-only. No migration. Approved only tailwindcss and @tailwindcss/vite 4.1.18 as direct build dependencies. Keep the native reader and scope unchanged. No deployment, publishing or client data.

See [functional completion from 036b88f](#functional-completion-from-036b88f) for the current results. Earlier reviews below preserve what was verified at each milestone.

## Functional verification at 83b4b7a and review corrections

[TODO.md](TODO.md) is the authoritative requirement and functional completeness matrix, including priorities, current limitations, blocked checks and approval gates. [Functional review](docs/functional-review.md) records the field-level v3/v4 comparison, actual catalogue enforcement, quality matrix, assessment semantics, proposed controls, workflow inspection and performance. [Raw measurements](docs/benchmark.json) are synthetic. The first implementation milestones below are historical. No phase has product-wide acceptance.

### Updated repository reconciliation

|Suitability|Components and evidence|Disposition|
|---|---|---|
|Fully suitable within tested scope|SQLite history, seals and populated migrations in storage, identity history, cycle-safe traversal, offline workspace startup, synthetic demo, verified TLS rejection, scoped evidence retrieval, local build and packaged assets|Retain. Synthetic tests, loopback, installed wheel and mixed-version audit passed. Live compatibility is a separate gate|
|Partially suitable|collection/ldap.py and application/catalogue.py use closed response validation with Python-owned request selection. quality.py derives decisions. Known descriptor gaps preserve browsing. Some optional decode and paging losses are unclassified|Extend diagnostics without expanding authorization. See I.2b–I.5b|
|Partially suitable|application/assessment.py has reusable grouping and dispatch, one approved binding and a permission-specific adapter. discovery.py and diff retain the separate legacy selection and finding model|Keep both histories distinguishable. Recheck projection replay cost and selection semantics. See II.1b–II.6|
|Partially suitable|api/server.py, React Workspace, WorkspaceUI, GraphCanvas, CSS, CLI, reports, browser checks and CI|Local evidence and navigation work. Unpaged summaries, graph limits, accessibility, error translation and platform coverage remain open. See III.1–III.6|
|Redundant definitions|Duplicate controller/domain validation and document duplicate-key checks have been consolidated. JSON bindings and Python record validators still repeat shape and ceiling declarations|Keep intentional security and version checks. Verify parity before removing duplicated constants. No module is demonstrably disposable|
|Incompatible behavior at baseline|Weak recorded identity checks, count-only adapter validation, omitted-input run comparisons, ambiguous visibility labels, duplicate operator JSON keys, inaccurate limit history, unavailable counts presented as zero and fragmented mobile labels|Corrected locally with regression coverage. Continue treating opposing effects as review-only|
|Missing|Verified linked-domain endpoint resolution, item-level review of unresolved records, comparison of catalogue results, aggregate resource budgets and full historical policy replay|Prioritize the cited TODO rows. No speculative DDL, query expansion or additional rule semantics|

### Review execution and verification

- **Input.** Shared existing domain and controller validation through context.py. Rejected scope conflicts, blank metadata and legacy zero GUIDs. Shared duplicate-key rejection for operator trust input and fixtures. Generalized erroneous permission-specific history for evidence limits. No new native requests, credentials, payload version, schema or dependencies.
- **Processing.** Bound adapter rows to verified evidence and both endpoints before grouping. Tests inject bad references, targets and effects, and a failed first instance of the same predicate. Corrected both run and legacy membership comparisons for absent inputs. Observation finding comparisons identify assessment selection changes and visibility-only labels. Historical hashes stay intact.
- **Output.** Fixed narrow history and object tables, explicit validation rejection, unresolved missing counts, trust state labels, compare scope explanation and oversize export feedback. Added installed synthetic history fixtures, browser download and expansion checks and a reproducible performance runner. Screenshots are local.
- **Tests.** The 117 baseline unit tests passed. New cases reproduced validation, attribution and comparison failures before the fixes. Three additional regressions reproduced duplicate JSON acceptance, a mislabeled evidence limit and an omitted membership list treated as comparable. All 131 unit tests passed on source and on the final installed wheel. All 8 integration tests passed with local sockets and the optional provider. Two upstream pyasn1 deprecation warnings remain. Initial socket restrictions required local loopback permission.
- **Installed check.** Vite build passed. Built the sdist from a clean tracked-source copy with bundled assets, built the wheel from that archive and installed without a package index or dependencies. Linux x86_64, Python 3.14.4. Doctor, demo and audit passed with PATH restricted to the virtual environment. Chrome passed both widths, both themes, reduced motion, all views, two same-name domains, different collectors, empty and unavailable states, rejected attempts, real JSON and CSV downloads, graph display limit and expansion/collapse. No page requests outside loopback observed. Node drove the tests externally.
- **Artifacts.** Local dist/functional-review/ contains 16 PNGs under screenshots/ and the tested 301843-byte wheel with SHA-256 `5dc57cea5c896c5de99d00da4ecf63fac82bc46f057cc37267df561bcb2901e0`. No push, release, merge or tag. The tracked drivers regenerate the measurements and screenshots. The ignored dev/MEMORY.md records local milestones.
- **Scale.** Final installed 10,000-object medians were 49.42 ms quality, 779.74 ms ingestion, 327.60 ms saved analysis, 1,040.39 ms control service, 1,140.01 ms graph HTTP and 2,574 ms graph opening. Worker peak RSS was 153,284 KiB and SQLite size 30,089,216 bytes. Three trials at each of four sizes. Full methodology and baseline comparison in the review.
- **Remaining verification.** The measured graph cost is dominated by full projection checks. Live AD and hosted or alternate platform results remain UNTESTED. Proposed controls D1–D5 are documentation only. The prioritized work and decisions are in TODO.md and the review. No approval needed for further routine checks.

## Repository reconciliation at original baseline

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

## Historical implementation evidence through 83b4b7a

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

## Changed files and local checks

Use `git diff --name-status 83b4b7a HEAD` for this review and `git diff --name-status f86f6e1 HEAD` for the exact tracked paths. Changes span product docs, entry-point guidance, README, NOTICE, packaging/CI, catalogue and application modules, existing native diagnostics, workspace and audit, diffs, CLI/API, React components, CSS, Vite, npm manifests, unit tests, HTTP integration tests and tests/browser/offline.mjs. The ignored dev/MEMORY.md was updated locally. Unrelated private files remain untouched.

- `PYTHONPATH=src python3 -m unittest discover -s tests/unit -q`
- `PYTHONPATH=src .venv/bin/python -m unittest discover -s tests/unit -q`
- `env PYTHONPATH=src .venv/bin/python -m unittest discover -s tests/integration -v`
- `npm run build --prefix web`
- `git diff --check`

## Gap closure from 2fb28e7

**I.2b, I.3a–b, I.4b, I.5a–b.** Collection entries declare existing acquisition modes. Check the returned category set and per-list caps against the validated catalogue. Keep legacy reads separate from new output requirements. Missing continuation evidence and malformed membership or policy link bytes stop publication. Reconstruct category completeness from immutable observations, separately from availability. Store interrupted attempts separately. Added aggregate volume, transaction checkpoint and process guards. All 135 unit tests passed including four new mode, failure, completeness and rollback cases. Field-level legacy intent remains unknown.

**II.2b, II.3a–b, II.4a–b, II.6, III.5b.** D1 is the second approved binding. It evaluates attributed link evidence with the shared grouped evaluator. Missing metadata and unresolved targets remain unknown. Invalid references or recorded contradictions prompt informational review. Added read-only uncertainty and comparison services. Replay uses the current catalogue digest and refuses version mismatches. It cannot reproduce historical catalogues that were never saved. Two existing tests now select the permission binding by ID, with an additional exact-roster assertion. All 142 unit tests passed, including independent module failures, seven policy and comparison tests and a historical v3 observation.

**II.6 and III.4.** One read-only SQLite handle per server checks data_version inside a locked snapshot and file identity and change timestamps around reads. At most one verified revision and validated analysis are retained. Changes, failed reads and replacement invalidate reuse. Full verification remains mandatory on misses. 146 unit tests and eight loopback integrations passed including WAL corruption, history changes, replacement and revision switches. Two existing pyasn1 warnings remain.

**III.1a–b, III.2, III.3d, III.4, III.5b and III.6.** Added Evidence navigation from Findings and Data quality, contextual excerpts, comparison states and keyboard graph controls. Installed checks covered D1, external endpoints, responsive screenshots, focus return on Escape, reduced motion, report downloads and expired sessions. The initial CDP Enter event lacked a carriage return and did not activate the button. Corrected the test input and reran successfully. Ten local integrations passed, including two new end-to-end checks. Initial 10k installed medians met all three graph targets.

**II.4b, III.5b follow-up.** New automatic scan publications record the validated catalogue digest in the existing immutable history store. Comparison distinguishes mismatched publication digests from current re-evaluation. Older history remains untouched and reports unknown publication provenance. Added self-reference, unstructured metadata, changed catalogue and repeat-save regressions. 148 unit tests passed. No DDL or observation payload change.

**I.3b, I.4b, I.5a, III.3d.** Added native field counts for omitted optional values and explicitly unavailable paths. Count supplied trust evidence against aggregate intake. A tightened byte or aggregate admission budget no longer rejects earlier saved revisions during quality read. Preserve the explicit operational RSS and time guards on processing. Added a procfs-restricted Linux fallback and accurate skip reasons in CLI summaries. All 150 unit tests passed.

### III.4 and III.6c installed benchmarks

[VERIFIED] The gap_closure section in [benchmark.json](docs/benchmark.json) compares a fresh measurement of 2fb28e7 with application code at 46a5565 on the same Linux machine. The earlier series is unchanged. Three worker samples and three Chrome trials per size used the same partial v3 fixture, one user, N−1 direct memberships, N/10 permission groups and one opposing pair. The repeat baseline retains worker medians and Chrome pairs. The new series includes individual samples.

|Objects|Graph HTTP ms before → after|Open ms before → after|Inspect ms before → after|
|---:|---:|---:|---:|
|100|14.88 → 6.69|380 → 382|67 → 50|
|1,000|92.19 → 38.86|595 → 381|133 → 50|
|5,000|536.50 → 176.55|1,782 → 398|550 → 67|
|10,000|949.54 → 362.71|2,834 → 410|1,117 → 67|

Run `python tests/performance/synthetic.py` from the installed environment and `node tests/browser/offline.mjs /path/to/installed --benchmark` externally. Graph HTTP reads 100 edges after assessments have verified the projection. Truncation and partial collection are asserted separately. Chrome starts from Overview after review and membership status appear. Opening includes the canvas, 12 text edges and two frames. Inspection measures a text node click through membership details plus two frames. All three dashboard medians met 500/1,500/300 ms at 10k. At that size quality took 51.33 ms, ingestion 561.34 ms, analysis 244.13 ms and controls 744.12 ms. DB size was 30,089,216 bytes and worker peak RSS 155,772 KiB. Assessments HTTP rose from 802.69 to 883.57 ms. These are three-sample observations on one topology.

**Cold exception.** Three fresh servers reading one database gave a 915.45 ms median. To reproduce with a fresh database per trial, run `python tests/performance/synthetic.py --cold-graph 10000` three times. This gave 1,102.44 ms median with graph as the first HTTP request. Cold verification exceeds 500 ms. A fresh reader still rebuilds and checks the projection and selected run. Keep these checks. If first-use latency is required, profile and reduce duplicate decoding during that replay. Preparing the same verified snapshot when the user selects an observation can move waiting time to selection. It cannot reduce total cold work. The original worker path also passed a 100-object smoke check after adding this option.

### Completion record for this pass

**Newly verified in the stated test scope** — I.2b, II.2b, II.3b (D1), II.4b, III.2 (tested Chrome interactions), III.3d and III.5b. Input has 5 verified, 1 implemented, 4 partial and 1 blocked. Processing has 8 verified and 2 partial. Output has 6 verified, 1 implemented and 7 partial. Total 19 verified, 2 implemented, 13 partial and 1 blocked out of 35. [TODO.md](TODO.md) remains authoritative.

**Local verification** — 150/150 unit tests from source and 150/150 against the installed wheel, 10/10 integration tests with loopback HTTP and TLS. Retained 131 unit and eight integration cases. The 19 new unit tests cover mode parity, quality, limits and rollback, D1 and historical comparison, immutable attribution and verified-reader invalidation. Two new HTTP integrations exercise review, evidence scope, gaps, comparison, failure isolation, recovery after a limit and rejection of tampered evidence. Intentional bad-catalogue diagnostics and two ldap3/pyasn1 deprecation warnings appeared. No failing tests.

**Installed artifacts** — Built the locked Vite frontend, copied tracked sources and compiled assets into a clean directory, built an sdist, built the wheel from it without a package index or runtime dependency resolution and installed into a new venv. All 35 packaged application files matched source and UI bytes. Wheel SHA-256 `3ddbac08cdb3e3369a54d785a1b69866dc9561e2648af522954c1db033accad3`, 312,086 bytes. Doctor, demo and audit passed with only the venv bin directory on PATH. `node tests/browser/offline.mjs /path/to/installed` used Node as the external test driver. Offline first start and reopening, exports, keyboard focus, responsive graph, theme changes, limitations, D1, comparisons and evidence navigation passed. No external requests detected. The tested wheel and 23 synthetic PNGs are local under `dist/gap-closure/`. No workspaces or credentials are included. The source archive can be refreshed after documentation and benchmark harness changes without altering the tested application.

**Open** — I.3a, I.3b, I.4b, I.5b, II.1b, II.5, III.1a, III.1b, III.3b, III.3c, III.4, III.5a and III.5c are partial. Optional native decode losses, preemptive resource bounds, failure details, domain explanations, exposure criteria, response validation, arbitrary neighborhood navigation, object detail paging, other comparison tabs and large exports remain limited. I.1a and III.6b are implemented with verification outstanding. I.1b is blocked pending an authorized environment. Live AD is UNTESTED. The separate opt-in procedure is `python tests/live/check_ad.py` under the [lab prerequisites](README.md#authorized-ad-lab-checks). Python 3.12 and 3.13, other Linux targets, hosted CI and full assistive technology checks remain UNTESTED. No product-wide acceptance.

**Change record** — d80580f input, 6479545 control and comparisons, 51e91bb verified reader, 8a542cb UI and pipeline checks, 06df834 catalogue provenance, 46a5565 field diagnostics, feb0114 measurements. Use `git diff --name-status 2fb28e7 HEAD` for all tracked paths. No new dependency, collection scope, payload version, DDL, push, merge or publication. D2–D5 remain outside approval. The ignored development memory was updated locally.

## Functional completion from 036b88f

**I.1a, I.2a–b, I.3a–b, I.4b, I.5a–b, I.6a** — 155 source unit tests and 11 loopback integrations passed. The real ldap3 provider completed one successful synthetic TLS bind and unbind. No live directory was contacted. I.1b stays blocked.

The existing catalogue validates diagnostic field names and shared row shapes. CLI scans and collect capture counts per field and decode attempt, without storing raw errors. These accompany the revision in immutable history within its transaction. No new DDL or payload fields. Historical reads identify absent counters. Mixed optional failures preserve usable data. Unavailable or malformed-only evidence cannot yield a satisfied control. New tests cover SID, primary group, membership, trust, policy, path and descriptor gaps, interruption during publication, conflicting diagnostics, memory boundaries and range continuity. The initial early permission cap lost the numeric limit in its error. Restored the exact threshold and reran the suite. Count and size checks reject over-budget intake. Time and memory checks remain cooperative, with no claim of preemptive isolation. Failure details continue into the Output work.

**II.1b, II.4b, II.5 and II.6** — 159 source unit tests passed. Domain context retains each reported direction, source, revision and list position. Same-name label collisions are explicit. Target names lack verified identity and stay unresolved. Scope and collector differences still prevent assessment comparisons. Partial decoding prevents a missing group from being treated as a resolved issue. Existing findings carry evidence kind, owner guidance and the ruleset basis for critical labels. UI checks follow in Output. D2–D5 remain non-executable. The original proposal table is unchanged and [decision details](docs/functional-review.md#d2d5-maintainer-decision-details) distinguish proposals from existing semantics.

**I.5b, III.1a–b, III.3c, III.4, III.5a and III.5c** — 162 source unit and 13 integration tests passed. Found and corrected a second inventory CLI path that needed decoding capture. Added bounded graph and object detail paging, summary pages, API response checks, two-sided quality context and evidence references, and explicit visibility indications for missing attributes. JSON now includes the distinct evidence excerpts used for review. Both CSV and JSON are encoded incrementally into a capped buffer before sending headers. The report data model is still materialized. Loopback tests exercised 140 memberships, invalid scopes, pagination, invalid responses, whole-result rejection and recovery. Browser checks remain pending.

**I.3a–b, I.4b, I.5b, II.4b, III.1a–b and III.5a** — 166 source unit and 15 HTTP/TLS integration tests passed. Added precise failure status mapping across terminal and history, at/below/above time and aggregate checks, paired non-request states, and a guard against treating a lost permission effect as a cleared flag when a related decoding loss is known. Scoped evidence requests now validate the projection even on first access. Response encoding shares the operation deadline and checks memory at MiB boundaries. Tested rejected, interrupted and over-budget CLI attempts against existing observations through HTTP, and a complete fixture through export. An initial test compared the outer API version to a nested quality object. Corrected it to check the version at the envelope and all quality fields together.

**II.5, III.2, III.3b–d, III.4, III.5a–c** — Installed Chrome smoke tests passed at 390 and 1360 px. Captured 28 screenshots. Performed keyboard and focus checks, switched themes, checked reduced motion and verified failed-download feedback by lowering the test server's byte budget. Improved the mobile failure table after inspecting the first screenshot. The 1,000-object browser fixture advanced graph pages, inspected later membership and finding pages independently and opened a one-node neighborhood with its recorded edge. The graph still uses Cytoscape and limits display independently of scope. The dashboard reads paged collection summaries, displays field counts, evidence and rule provenance, and compares both sides with coverage. Initial clean npm ci was blocked when esbuild tried to run its self-check. The approved offline rerun in the temporary copy succeeded.

### Installed acceptance at 37dfcf5

[VERIFIED] New closures against unchanged acceptance criteria are I.1a, I.3a, I.3b, I.4b, I.5b, II.1b, II.5, III.1a, III.1b, III.3b, III.3c, III.4, III.5a and III.5c. The [35-row matrix](TODO.md) now has 10 verified Input, 10 verified Processing and 13 verified Output requirements. I.1b is BLOCKED for lack of an authorized reference directory. III.6b is IMPLEMENTED without the full platform matrix. No product-wide release acceptance. No new dependency, migration, rule, collection operation or payload version.

|Synthetic acceptance scenarios|Actual checks|
|---|---|
|1, 16 first startup and offline reopening|Installed browser with a new private workspace, demo, reopen, sessions and no external HTTP|
|2, 3 complete and limited evidence|Declared complete fixture through quality, controls and export. Native mock optional losses through history, quality and eligibility. Browser field counts and coverage|
|4–6 invalid critical evidence, interruption and budgets|test_review_pipeline exercises failed CLI attempts, no new results, retained prior findings via HTTP and audit. test_input_completion checks rollback, bounded resources and code preservation. Installed failure and limit displays|
|7–9 same domain, different collectors, different domains|test_processing_completion, dashboard, directory_diff and browser history fixture check same-name separation, conflicting stable IDs, filtering and visibility warnings|
|10–13 unresolved, conflicting, failed and historical assessments|policy_review, processing_completion and review_pipeline check revision-bound excerpts, version differences, isolated failures, tampering and partial effects. Browser checks the Evidence and Compare views|
|14 large workspaces|HTTP traversed edges beyond 100. Browser paged through 999 memberships and 1,099 findings and focused a recorded neighborhood. Benchmarks through 10,000 objects|
|15 reports|Installed JSON and CSV downloads, scoped excerpt IDs, UTF-8 boundaries, failure before partial output, injected low-cap error and successful retry with normal limits|
|17 compatibility|Mixed native v1–4 and fixture history, populated migration, rollback and audit tests. Created a demo with the 036b88f wheel, reopened using this wheel, compared unchanged database hash and byte-identical legacy run export|

**Build and tests.** Ubuntu 26.04.1 x86_64, Python 3.14.4, SQLite 3.46.1, Node 22.22.1, Vite 7.3.8 and Chrome 159.0.8154.58. The locked offline clean frontend build matched the packaged assets. Built the sdist from a clean tracked-file copy plus those compiled assets and built the wheel from that archive with --no-index --no-deps --no-build-isolation. All 35 packaged files matched the source archive and working files. Verified no private dev directory, node_modules or databases. Workspace and CLI ran with the venv bin as the entire PATH. Doctor, demo, audit, quality and assessments passed. No runtime Node or npm. Standard discovery ran 166 unit and 15 integration cases both from source and against the installed wheel, including the original 150 and ten. Integration tests used the existing optional ldap3 2.9.1 provider on the test path. Two pyasn1 deprecation warnings remain. A bad-catalogue diagnostic is expected in the negative test. Chrome ran through the external Node test driver and captured 28 images. Keyboard, responsive layout, focus visibility, theme switching, Escape, reduced motion and error feedback were exercised. Full screen-reader testing remains UNTESTED.

Local artifacts in `dist/functional-completion/` contain only the tested development builds and synthetic screenshots. Wheel SHA-256 `1ec05b551366011ac28a3addf083df174d567f0ad9ab9f09425dc22f9b08a894` (321,404 bytes). Source archive SHA-256 `8c70c800d98562565370b166aac3e6440110c38a85c07f6335abad9693424ee5`. These are the exact build inputs and output. Final measurement and ledger entries were added after packaging.

### III.6c regression results

[Raw samples](docs/benchmark.json) under functional_completion use the same partial v3 topology, three separate workers and three Chrome trials per size as gap_closure. The dashboard has already validated its selected observation. Graph HTTP requests 100 edges, Chrome opens 12 and inspects a text node. Integrity checks remain enabled. No cold-start work or inference.

|Objects|Graph HTTP ms before → final|Opening ms before → final|Inspection ms before → final|
|---:|---:|---:|---:|
|100|6.69 → 4.48|382 → 360|50 → 50|
|1,000|38.86 → 26.29|381 → 358|50 → 50|
|5,000|176.55 → 119.79|398 → 363|67 → 50|
|10,000|362.71 → 299.12|410 → 372|67 → 67|

All three graph medians remain below their targets. At 10,000 objects, quality took 43.46 ms versus 51.33. Ingestion increased from 561.34 to 636.18 ms, saved analysis from 244.13 to 304.08 ms, control evaluation from 744.12 to 1,062.56 ms and assessments HTTP from 883.57 to 888.79 ms. Database bytes stayed at 30,089,216 and median peak RSS was 151,868 KiB versus 155,772. Two earlier local builds in this pass showed different control and HTTP timings. Three trials do not establish the cause. Keep these regressions visible. No performance claims about concurrent workloads or other topologies.

**UNTESTED / blocked** — Authorized domain comparison requires the separate [lab procedure](README.md#authorized-ad-lab-checks) with known scope, identity and reference data. Python 3.12 and 3.13, other target Linux environments and hosted CI evidence were unavailable. D2–D5 remain proposals. The original definitions and proposed boundaries are together in the [control review](docs/functional-review.md#proposed-controls-for-maintainer-review-only). No push, merge or publication. Tracked changes are listed by `git diff --name-status 036b88f HEAD`. Ignored memory updated locally.

## Feature freeze at 48e97a9

[VERIFIED] Candidate `48e97a9ac6164fabb2e8b09971865b63565888bf` on `release/hardening` had no staged or unstaged tracked changes. The freeze changes only TODO.md, this ledger and [release notes, Kali smoke instructions, CI review and live checklist](docs/release-candidate.md). Local development memory stays ignored. All 35 requirement rows match the candidate byte for byte. Counts remain 33 VERIFIED, one IMPLEMENTED and one BLOCKED. Preserve the existing limitations. Future implementation requires a confirmed defect, user experience evidence or separate approval.

**Artifact and repository checks.** Reviewed the 89 candidate paths and scanned indexed content and both archives for private paths, build outputs, database signatures, private keys, common credential patterns and suspicious assignments. No accidental tracked credentials, private records, workspaces or build products were found. The public ledger, synthetic examples, benchmark results, branding and lockfile are intentional. No ignored paths were tracked. This was a targeted snapshot check. It excludes Git history and unrelated untracked data. The existing wheel matched its original test environment's recorded SHA-256 `1ec05b551366011ac28a3addf083df174d567f0ad9ab9f09425dc22f9b08a894`. ZIP integrity, wheel RECORD hashes, 29 package inputs and six dashboard files passed. The archive's ledger and benchmark predate final results. No rebuild.

**Recheck on Ubuntu 26.04.1 x86_64, Python 3.14.4.** Ran the documented Bash block from the checkout with a new venv, no index and no dependencies. Doctor, demo, partial quality, one informational review, skipped D1 and clean one-revision audit passed. Installed `python -m unittest discover -s tests/unit` passed 166/166. The sandbox initially denied sockets. With loopback allowed and the existing ldap3 2.9.1 provider on the test path, installed `python -m unittest discover -s tests/integration` passed 15/15. The intentional bad-catalogue diagnostic and two pyasn1 deprecation warnings remain. A synthetic call to the one-user verifier passed six checks with the collecting account as subject. A distinct returned object yielded two records, outside that verifier's contract.

**Open verification.** I.1b requires witnessed, authorized live tests against independent reference data. III.6b requires actual target and hosted results. Python 3.12 and 3.13 are configured in CI, 3.14 is local only. Static parsing of 56 Python files for all three grammars passed. Kali, other target environments, hosted results and real AD remain UNTESTED here. No workflow, implementation, test, dependency or schema edits. No push, merge, tag or publication.

# Functional review of Cashewf 83b4b7a

[Product contract](product.md) · [Completeness matrix and prioritized work](../TODO.md) · [Implementation and test record](../codex-working-so-far.md)

**Historical baseline.** The [implementation record](../codex-working-so-far.md#gap-closure-from-2fb28e7) and [current contract](product.md) cover subsequent changes including D1 and graph verification.

**Verdict at review time.** Offline browsing, scoped evidence inspection and a single review control work with synthetic data. Native completeness, independent configuration compliance, arbitrary graph exploration, historical policy replay and release-platform coverage remain unproven or incomplete. Findings below distinguish the accepted baseline from corrections made during review. No live directory was contacted. Paths below are relative to `src/cashewf` unless stated otherwise.

## I. Collection catalogue and canonical boundary

**Classification — executable validation contract.** [collection.json](../src/cashewf/application/collection.json) is enforced before acquisition and during publication. Changing a compatible maximum from 10,000 to 2 rejected a three-object fixture without inserting anything. It cannot select attributes, initiate reads, change scope or schedule operations. The two native entry points in `collection/ldap.py` choose existing queries, options, pages, decoding and enrichment. The CLI verifies the collection catalogue before credential entry. The controls catalogue is checked during processing. Direct adapter calls preflight the collection catalogue. Catalogue errors abort intake. Provider errors, interruptions and invalid canonical candidates do not publish an observation.

[The loader](../src/cashewf/application/catalogue.py) reads bounded packaged UTF-8 JSON, 65,536 bytes per document. Root keys are exactly `version` (integer 1) and `definitions` (1–64 entries). Duplicate keys at any depth, repeated IDs, unsupported versions, malformed JSON, recursion and additional fields fail closed. Both loaders require printable nonblank prose of 1–1,024 characters. All eight collection IDs must appear exactly once. Each definition specifies id, name, purpose, required, optional, max_records, normalize, validate, depends_on and coverage. The last three policy strings identify supported behavior. There is no code evaluation or dynamic invocation by file content. A list cap is an integer from 1 through the implementation ceiling. Each record has exactly the permitted keys, one value per required field and at most one per optional field. Values are text except nullable `sys_path`. Only objects are catalogue-required. The versioned source validator imposes additional obligations.

### Collection bindings and quality policy matrix

Every row except objects and trusts depends on objects. “External” rows are separate evidence. Their endpoints are never materialized as fictitious objects. Limits apply to each individual list.

|Category and cap|Existing acquisition and fields|Canonical policy and gate|
|---|---|---|
|objects 10,000|Scoped or inventory objects. id, name, type. Optional dn, sid, observed_at in catalogue|Native requires DN and timestamp. Unique canonical nonzero GUID, supported class, valid optional SID, name ≤1,024, DN ≤2,048. Fixture requires only id, name, type, each 1–256, unique id. Missing list rejects|
|relationships 50,000|Resolved membership pairs. source, target, type|Only member_of with known source and group target. Duplicate pair rejects. Array required native v3–4 and fixture v2–3|
|unresolved_memberships 50,000|Unresolved membership endpoint. observed_id, observed_role, external_dn|Known observed endpoint, role member or group, reference 1–2,048 including possible SID reference. Distinct rows required native v3–4|
|permission_records 10,000|Optional descriptor interpretation. principal, target, permission, effect|Known user, computer or group and known target, printable label 1–128, allow or deny. Exact duplicate tuple rejects. Opposing effects remain distinct. Required fixture v3|
|unresolved_permissions 10,000|Unattributed trustee. target, trustee_sid, permission, effect|Known target, SID shape, same label and effect bounds. Duplicate rows reject. Never an attributed effect|
|gpo_links 50,000|Recorded links. ou_id, gpo_dn|OU or container owner, nonempty reference ≤2,048. Duplicate owner and case-folded DN reject. Referenced object need not be observed|
|gpos 10,000|Selected policy metadata or inventory. id, policy_guid, sys_path|One per referenced GPO object. Policy identifier text 1–128, path null or text ≤2,048. No proof of enforcement or GUID syntax from this field|
|trusts 100|Native trust summaries or supplied evidence. target, direction, optional type|Printable nonblank target ≤253, inbound, outbound, bidirectional or unknown, optional type ≤64. Required native v2+. v4 supplied_trusts separately validated by same Python checks|

**Duplication.** `catalogue._BINDINGS` repeats IDs, required and optional sets, policies, coverage and maxima. The loader also repeats dependencies and nullability. `storage/workspace.py` repeats record shapes, limits and endpoint checks in validate, validate_live and category validators. Adapter constructors, class mapping and _check_evidence_limits duplicate output expectations. `quality.py` hardcodes state exceptions and three module roots. Trust supplement, inventory, diagnostics and envelope fields are Python-only. Keep the closed adapter boundary. Test parity between shipped definitions, source versions and representative supported modes before consolidating constants. Lowering a cap changes replay of old data as well as admission.

### Exact decision order

1. `quality.decide` classifies each list. Missing required category → missing. Absent optional fixture or native v1–2 category → unavailable. Omitted native v4 permission lists and gpos → not_requested by convention. Other omissions → missing. Non-list, wrong keys, wrong field types or over-cap → malformed. Empty trust lists without diagnostics → unavailable. Explicit trust_source not_requested → not_requested. Otherwise zero rows → observed_empty. Nonempty external membership and trustee lists → unresolved. Other valid nonempty lists → present. Count is list length or null. An omitted list never contributes an observed zero.
2. `workspace.validate_live` or `validate` applies the source envelope and cross-record constraints. Unknown source, wrong version or shape, invalid provenance, time, category, endpoint, scope, duplicate or supplied malformed record rejects the candidate. All malformed lists at this step and missing required lists reject. One invalid canonical row suffices, even in an optional list. No percentage threshold or salvage of invalid canonical lists. REJECTED has empty modules. Its rejected_records sums supplied catalogue rows withheld from publication. The category count reflects detected structural errors, not necessarily all semantic errors. The first validator message can identify only a broad category. Many CLI rejection paths stop before this detailed decision is available.
3. For acceptable structures, reasons include coverage_not_complete for every native observation or fixture without asserted complete coverage, requested_objects_missing, inventory_truncated, descriptor_diagnostics_unavailable for older native permission lists, and category-specific missing or unresolved reasons. Unavailable or not_requested alone adds no generic reason. Diagnostic counts are applied **after** the rejection gate. Positive malformed or unavailable descriptor counts add separate limitations. Valid attributed records survive alongside those gaps. With no attributed records, malformed takes precedence, then unavailable, then unresolved if only unresolved trustees exist, else observed_empty. The accepted rejected_records count denotes known malformed descriptors. Unknown or unsupported descriptor features are outside this count.
4. Only present and observed_empty satisfy dependencies. Browse requires objects. Membership requires objects and relationships. Permissions and the approved rule require objects and permission_records. If either relationship or permission input is ineligible, its review-limited reason is added. Unresolved memberships do not suppress separate resolved memberships. Empty relationships with unresolved references still qualify as an empty resolved list. Legacy scan analysis is invoked atomically and has its own handling of absent inputs. The eligibility flags do not schedule every legacy operation.
5. Any limitation → ACCEPTED_WITH_LIMITATIONS, otherwise ACCEPTED. A complete v3 synthetic fixture with explicitly empty permissions can qualify. Native directory totals are unknown. There is no denominator, extrapolation, minimum object count in the catalogue or automatic completion from observing zero. A verified account is mandatory for a native scan. “Completed within scope” is a workflow label. Overall native coverage remains partial. Missing requested objects, truncated inventory and known descriptor gaps yield Partial in collections.
6. `insert_revision` also checks the domain key and exact canonical serialization. Sorted keys, compact JSON and preserved list order determine the SHA-256 revision. Native GUIDs and namespaced synthetic UUIDs resolve within each revision. Reordering an array can change the digest. Same bytes deduplicate. Projection, evidence and seals share the transaction. `save_scan` additionally publishes the selection and default analysis together or rolls back. Current quality and catalogue control results are recomputed on read without rewriting the payload. A failed post-publication review can coexist with a saved observation. Replaying a different future policy is not a record of its historical decision.

**Verification.** `test_quality`, `test_functional_review`, `test_dashboard` and `test_assessment` cover omitted categories preserving browsing, lowered limits, malformed canonical fields, unknown endpoints, truncated inventory, empty versus unresolved effects, valid opposing effects alongside descriptor failures, source hashes and rollback. The baseline admitted whitespace provenance, controller or domain inconsistencies, and legacy zero IDs or overlapping observed and missing DNs. The corrected validator shares the existing DNS and controller rules, validates the recorded domain boundary and applies uniqueness, disjointness and nonzero object IDs across native versions. Domain validation requires at least two ASCII DNS labels, total ≤253. An explicit IP or the domain or its controller hostname is accepted. This checks input consistency. Authentication evidence still comes from the verified session.

### Payload compatibility by field

Payload v4 separates **who supplied trust evidence** and **why attributed permissions may be incomplete**. A v3 empty list cannot answer those questions. Native versions have closed top-level key sets. R means required and O optional. The SQLite user_version 4, API schema_version 1, policy version 1, catalogue version 1 and fixture schema versions 1–3 are independent.

|Native field|v3|v4|Meaning or constraint|
|---|---|---|---|
|schema_version|R 3|R 4|Integer dispatch, booleans rejected|
|domain, controller|R|R|Recorded DNS domain and endpoint, each ≤253|
|started_at, ended_at|R|R|UTC interval, end ≥ start|
|scope, not_observed|R|R|1–20 scoped DNs, missing list, no duplicated or contradictory DNs. Domain inventory scope equals domain base. Scoped data covers each requested DN with observed or missing evidence, permitting linked GPO objects beyond the selection|
|objects|R|R|Same GUID, name, type, DN, observed_at within interval, optional SID|
|domain_guid, identity_guid|R|R|Canonical nonzero domain GUID and observed user collector. If domain GUID occurs among objects it must identify a container|
|forest_root|R|R|Null or nonempty reported text up to 2,048|
|trusts|R|R|Same array shape. Provenance unknown in v3. In v4 diagnostics identify source|
|relationships, unresolved_memberships|R|R|Same separate resolved and external lists|
|gpos, gpo_links|O|O|Same optional lists. v4 omitted gpos classified not_requested, omitted links still missing|
|permission_records, unresolved_permissions|O individually|O together|v4 requires both or neither. Omission in v3 is missing, in v4 not_requested|
|domain_sid|O|O|Same SID pattern and conflict checks|
|inventory|O|O|mode scoped or domain, pages 0–100,000, page_size 1–5,000, truncated boolean|
|diagnostics|Prohibited|R|Exactly the three following keys|
|diagnostics.trust_source|Absent|R|directory, operator or not_requested. Last requires empty trusts|
|diagnostics.malformed|Absent|R|Integer 0–10,000. Nonzero requires permission arrays. Counts detected malformed descriptors|
|diagnostics.unavailable|Absent|R|Integer 0–10,000. Same array dependency. Distinct from a parse error|
|supplied_trusts|Prohibited|O|Separate operator evidence only alongside directory trust_source, including explicit empty. Same 100-row trust contract|

**Removed fields — none.** Accountless legacy scoped reads use native v1. v2 adds domain and collector GUIDs, forest_root and trusts. v3 adds membership lists and the listed optional fields. The normal scoped account path without permission or supplied trust evidence stays v3. Inventory, scoped permission reads and supplemental trust evidence use v4. Older strict v3 readers reject v4. Keep historical payloads in their original version and use a capable reader for new workspaces. Never relabel v3 unknown diagnostics as zero. No migration or data rewrite was added.

**Consumers.** API clients use `collections` counts, trust_source, supplied_trusts, permission_gaps and identity_conflict, `quality` diagnostics and `assessments` scoped results. They do not need an LDAP decoder. Preserve null, empty and unknown. An older permission list can be evaluated with a diagnostics-unavailable limitation. Known v4 descriptor gaps exclude permission deltas even if some valid groups can be reviewed. Clients should tolerate additional comparison metadata. The review added optional missing_inputs to run comparison, different_selection for changed assessment scope, and visibility-only finding labels only_in_first, only_in_second and values_differ. Clients enumerating statuses need to display these. No HTTP or payload version bump.

**Historical test.** A mixed SQLite workspace containing synthetic native v1, v2, v3 and v4 records passed reopen, quality read, report, audit, integrity, foreign-key and byte-for-byte database and payload checks. Earlier populated migration tests remain in force. This is evidence for well-formed records. Malformed historical identifiers, contradictory scope or over-cap data can fail current validation. No automatic repair, deletion or assertion about unknown customer workspaces.

## II. Processing and evidence

**Reusability verdict — shared interpreter, one approved binding.** [controls.json](../src/cashewf/application/controls.json), [controls.md](../src/cashewf/application/controls.md), `catalogue.controls` and `assessment.evaluate` implement the review. Grouping, dispatch, sorting, dependency checks and summary production are reusable. The production validator admits exactly one ID and one semantic combination. A new JSON entry alone cannot add a control. The only source maps verified permission excerpts through revision-scoped fixture IDs to canonical objects. The only operator is max_distinct. The result format assumes grouped labels, values and review-only unsatisfied results. UI copy also assumes permission effects. Legacy observed-membership and permission-evidence findings use the saved offline-v1 engine and assessed selections independently.

|Step|Current contract and failure behavior|
|---|---|
|Load and validate|Shared closed JSON loader. Exact keys id, version, title, description, rationale, categories, requires, source, subject, group_by, operator, field, expected, severity, confidence, false_positives, impact, remediation and reference. Positive integer expected, rule version 1, dependencies equal source dependencies plus source. Local controls.md anchor. Final allowlist pins every semantic field. Invalid catalogue blocks evaluation before dispatch|
|Read|One database transaction. Check decision, payload digest and domain. Rebuild projections in memory and compare with the sealed revision. A shared integrity error stops publication|
|Eligibility|Missing, unavailable, unresolved or unrequested dependency → skipped / unknown. Malformed dependency → skipped / unable_to_evaluate. Objects and resolved permissions must both qualify|
|Attribution|Subject principal in user, computer or group categories. All eligible subjects in the revision participate independently of a saved run. Check source row count. The review added a second check against evidence IDs, recorded effect and permission, both endpoint IDs, names and subject category in the verified projection|
|Applicability|An included group is applicable. No eligible groups after a valid empty list or category filter → succeeded / not_applicable, zero evaluated. Never pass an absent control|
|Evaluation|Group by exact principal, target and permission. At most one distinct effect → satisfied. Opposing effects → unsatisfied, review_only true. Both supporting excerpts remain. Summary unsatisfied if any group needs review. Severity informational describes review priority. Confidence direct concerns observed effects only|
|Validation|Recompute ID from revision, rule ID, version and group. Require exact fields, unique IDs, nonempty unique sorted evidence, expected values, group, labels, applicability, rule, verdict, review flag, confidence and severity. Reuses the same operator, so independent semantic tests still matter|
|Failure isolation|An EvaluationError, absent operator or invalid adapter output → failed / unable_to_evaluate, CSH-ANALYSIS-001, zero published items for that module. Unexpected exceptions and shared storage or catalogue failures can invalidate the request. A test double running the same predicate twice survived a malformed first result. No second production rule was enabled|
|Presentation|Review groups first then deterministic ID. Evidence route requires revision and evidence ID. JSON reports include the evaluation and policy context. CSV assessment rows include group, effect values, version, evidence IDs, confidence, guidance and limitations. Neither export is a complete independent archive of original control excerpts|

**Relationships.** `relationships` stores direct member_of edges with revision and evidence ID. `evidence_records` also carries permission excerpts, external endpoints and policy records. Unresolved external DNs or trustee SIDs remain separate from resolved graph nodes. Nested membership is derived by traversal of recorded edges in `identities/membership.py`. The graph presents those direct edges and optionally selected-principal permission observations. Solid and dashed styles distinguish record types. Conflict in a legacy permission finding yields unknown. The catalogue review is a derived consistency check. Neither ordering, inheritance, object-specific conditions, exceptions nor effective access can be resolved from these labels alone. No conclusion of vulnerability, invalid policy or remediation follows from opposing effects.

### Proposed controls for maintainer review only

These are non-executable candidates. No new severity or failure thresholds are assumed. Each requires approval of applicability, evidence and fixtures. Missing required evidence must return unknown or unable to evaluate. A review prompts owner verification before any remediation.

|Candidate and defensive purpose|Evidence and applicability|Limitations and possible false positives|Reviewer guidance|
|---|---|---|---|
|D1 Policy link evidence integrity — distinguish unresolved policy metadata|Recorded link owner and GPO DN, observed policy objects and metadata, known requested coverage. Compare only within one scoped observation|Partial visibility, replication delay, external links and optional metadata can explain absence. No inference about enforcement|Confirm link scope and policy inventory with the owner. Resolve documentation gaps before classifying the link|
|D2 Trust provenance reconciliation — identify conflicting reports|v4 directory and supplied trust lists, matching verified context and unambiguous target with comparable direction definitions|Different timestamps, aliases and opposite reporting perspectives can explain differences. A name alone cannot establish endpoint identity|Verify source, time and direction with both owners. Correct stale inventory or record the unresolved discrepancy|
|D3 Observation freshness — prevent reliance on stale configuration reviews|UTC end time, fixed evaluation time and an approved maximum age per report purpose. Apply only to time-bound reviews|Historical investigations, extended changes and clock offsets may be legitimate. Current payload lacks policy and evaluation reference time|Display the covered interval and policy exception. Request appropriately current evidence if required|
|D4 Permission exception governance — check alignment to owner-approved configuration|Verified principal and resource, permission, effect, scope and current owner-approved exception register with validity dates|Scope and inheritance, delegated roles and legitimate exceptions matter. No approved register or complete effective scope exists today|Ask the resource owner to reconcile the documented exception and recorded evidence. Never infer effective access or direct a change from a label alone|
|D5 Descriptor evidence sufficiency — qualify permission review coverage|v4 malformed and unavailable counts, permission request evidence and an approved completeness criterion|Unsupported descriptors, partial scope and expected access restrictions do not prove misconfiguration. Current counts cannot provide a percentage|Explain excluded coverage and record a scope exception or obtain verified evidence through the approved process|

**Decisions.** Recommend D1 first as an informational evidence review using existing observations, conditional on an explicit metadata scope test. Alternative is to keep only the current quality warnings. D2 needs reliable endpoint evidence. D3 and D4 need approved external policy inputs and semantics. D5 overlaps existing quality reasons, so prefer retaining those unless a separate compliance requirement exists. Adding any binding requires a reviewed allowlist and tests. New evidence fields, persisted results, dependencies or migrations each require separate compatibility approval. Continue deriving the current review from immutable observations unless exact historical policy replay becomes necessary.

## III. Frontend workflow inspection

Reviewed `web/src/main.jsx`, `components/WorkspaceUI.jsx`, `components/GraphCanvas.jsx`, `styles.css`, the locked Vite build, API dispatch and sixteen baseline Chrome screenshots. Repeated the installed smoke at 1360×970 and 390×970. Screenshots capture the viewport at one point in each journey. Browser assertions cover later interactions and multiple scan states. Generated PNGs stay local under `dist/functional-review/screenshots/`. “Supported” below means the stated local behavior was exercised. No real directory evidence is implied.

|Workflow|Observed behavior and verification|Completeness and limitations|
|---|---|---|
|First start and empty workspace (A)|Actual no-argument entry point, browser auto-open suppressed by test. Guidance explains terminal-only credential entry, authorization and demo|Supported locally. Collection remains CLI-driven|
|Authenticated observation and failure (B,G)|Synthetic provider and local TLS tests cover success paths in mocks, denied bind and certificate failures. Failed validation now explicitly says Rejected in History and distinguishes unpublished attempts|Partial. No successful real bind. Rejected datasets have no selectable quality report. Some input errors only reach stderr|
|Reopen offline (C)|Fresh installed environment, isolated data directory and bin-only PATH. Relaunch renders saved demo, no page requests outside loopback observed|Supported locally. A new session needs the printed URL and valid session token. Browser driver runs externally|
|Domain selection (F)|Same DNS display name with distinct native-shaped GUIDs yields two choices. Switching resets collector and observation. SID conflicts get isolated keys|Selection supported. No full domain inventory view or verified forest navigation|
|Collecting identity and observations (D,E)|Different collectors in one domain filter the scan selector and History. Empty choices correctly indicate unavailable. Native scan details expose GUIDs and interval|Supported for recorded provenance. Assessed identity is a separate run-level filter. Compare intentionally offers all domain scans and now explains this|
|Overview and object exploration|Category totals refer to this scan. Type buttons, 25-row search, object details, linked memberships, findings and hostile label rendering use scoped API data|Partial. Counts can obscure object inventory gaps outside Data quality. Overview previews five findings. Detail sections stop at 100 and warn|
|Relationship exploration|Lazy Cytoscape canvas, tap handler, pan/zoom configuration, text node controls, detail panel and evidence. Search and type filters apply after slicing. Trust evidence displayed separately|Partial. The graph is below the fold on some mobile screens. Expansion enlarges a prefix rather than fetching a new neighborhood. Membership edges precede permission edges, so a saturated prefix can hide every permission edge|
|Findings and evidence (H)|Review-only badge, caveat, priority, confidence, both original opposing excerpts and navigation to source or target. Legacy evidence inspection also works|Supported for this control. Control scope is revision-wide. Legacy findings belong to a selected analysis. No generic UI for other verdict shapes or historical rule snapshots|
|Data quality and rejected inputs|Verified v1 unavailable, v4 not requested, explicit empty lists, unavailable descriptor counts, accepted-with-limitations, module eligibility and validation rejection with separate synthetic cases|Partial. Seven category states remain distinct in Data quality. Null now stays unavailable in the unresolved summary. Some overview and legacy counters still need surrounding warnings. Rejected is an attempt outcome, never a saved observation|
|Comparison (D,E)|One scan prompts for another. Two scans show objects, memberships or saved findings. Visibility warning for differing contexts. Omitted inputs produce a specific warning|Partial. Selected-principal differences now qualify finding labels. No catalogue result comparison, confirmed remediation inference or comparison export|
|Reporting|Browser downloads of both JSON and CSV verified against the demo. JSON preserves unknown effective access and both control evidence IDs. CSV includes assessment rows. UI now identifies HTTP 413 separately|Supported for these formats. Exports do not contain the complete unresolved graph or standalone evidence archive|

**API boundary.** The app consumes authenticated same-origin `/api/` views through useQuery and a separate export fetch. An abort controller and response URL prevent a superseded selection from rendering old results. React renders canonical excerpts as escaped JSON text. No LDAP response structures or database queries occur in the browser. JSON carries schema_version 1. The frontend assumes the expected shape and does not explicitly validate versions. Unexpected responses, expired sessions and retry paths need wider fault testing. The API limits Host, Origin, token, query names and repeated fields. Error responses carry code, phase, category, operation, recoverability, message in error and status context. Most components display only the message.

**Visual and accessibility review.** The desktop navigation and overview hierarchy held at the tested width. The original mobile history columns split headings and the Compare action mid-word. The object type and distinguished-name header also fragmented. The corrected mobile layout stacks labeled history cells and keeps type values and heading words intact. Rechecked rendered captures and styles. No root horizontal overflow in the tested views. Color variables, spacing, type, radius, shadows and transitions are shared. Tailwind 4.1.18 theme and utilities layer alongside existing CSS with Preflight disabled. React 19.2.1 and Cytoscape 3.33.1 remain locally bundled. Keyboard focus, native selects, disclosure widgets, textual status, reduced motion and theme switching were exercised in part. Canvas is hidden from assistive technology and has a text equivalent. Full keyboard paths, zoom/pan gestures, screen-reader table navigation, contrast and long-label extremes remain UNTESTED. Main views share one large file and CSS has repeated breakpoint blocks. Extract components when changing them.

## Synthetic performance and operating limits

[Raw three-trial samples](benchmark.json) accompany the [Python driver](../tests/performance/synthetic.py) and [Chrome driver](../tests/browser/offline.mjs). Reproduce from the repository root on Linux using a built wheel installed in a fresh virtual environment. For a baseline rerun use a wheel built from 83b4b7a with the current benchmark drivers. Set CHROME if the local executable has a different name. Node 22 drives CDP and is absent from the application PATH. Use a fresh temporary environment per build.

```bash
bench=$(mktemp -d)
python3 -m venv "$bench/venv"
"$bench/venv/bin/python" -m pip install --no-index --no-deps dist/functional-review/*.whl
"$bench/venv/bin/python" tests/performance/synthetic.py
node tests/browser/offline.mjs "$bench/venv" --benchmark
node tests/browser/offline.mjs "$bench/venv"
```

**Method.** Ubuntu 26.04.1 x86_64, Intel Core Ultra 7 155H, Python 3.14.4, SQLite 3.46.1, Chrome 159.0.8154.58, Node 22.22.1. Each case contains a synthetic v3 partial observation with N objects, one assessed user, N−1 direct membership edges, N/10 attributed permission groups and one additional opposing effect. Payloads range from 10,151 to 1,060,721 bytes. Three independent Python workers per size, fresh database per worker, medians in ms. Parse includes fixture validation and canonical encoding. Quality separately calls decide. Ingestion includes repeated validation, decision, projection and commit. Saved analysis excludes identity registration. Control measures the service call with projection replay. Operations overlap and should not be summed. DB bytes measured after saved analysis. Peak RSS in KiB is the whole Linux worker including data generation, server and client, excluding Chrome.

### Accepted baseline 83b4b7a

|Objects|Parse|Quality|Ingest|Saved analysis|Control|DB bytes|Peak KiB|
|---:|---:|---:|---:|---:|---:|---:|---:|
|100|0.43|0.62|5.19|3.24|8.92|389,120|32,956|
|1,000|3.89|4.20|50.47|21.14|65.08|3,067,904|46,740|
|5,000|23.03|26.86|314.21|128.62|399.45|15,073,280|96,248|
|10,000|40.20|39.01|595.27|245.28|737.04|30,089,216|156,788|

Loopback measurements include authenticated GET through complete body read before client JSON decoding. Objects and assessments request 25 rows. Graph requests 100 edges with permissions. Every case asserts 100 returned, truncated true and collection coverage partial. Browser measurements are separate runs at 1360×970. Open measures navigation from a loaded overview until a canvas and 12 text rows exist plus two animation frames. Inspect measures activating a text node until membership details plus two frames. These include API, React and rendering, without measuring frame rate or pure Cytoscape time. Three document loads per size in one Chrome process, so caches may be warm.

|Objects|Objects HTTP|Assessments HTTP|Graph HTTP|Open graph|Inspect node|
|---:|---:|---:|---:|---:|---:|
|100|2.41|14.55|13.30|382|67|
|1,000|3.21|75.90|93.02|589|150|
|5,000|4.26|358.67|446.40|1,530|650|
|10,000|6.76|889.59|1,081.33|2,631|1,133|

### Final installed wheel

The raw file also records an intermediate wheel for reproducibility. Three observations per size cannot establish a statistically reliable speedup or regression. The final driver separately checked expansion to 32 and collapse to 12 after the last timed pair.

|Objects|Parse|Quality|Ingest|Saved analysis|Control|DB bytes|Peak KiB|
|---:|---:|---:|---:|---:|---:|---:|---:|
|100|0.44|0.65|5.41|3.33|9.21|389,120|33,308|
|1,000|4.03|3.90|62.36|29.08|86.92|3,067,904|46,812|
|5,000|29.57|27.91|352.20|142.32|450.65|15,073,280|96,284|
|10,000|53.77|49.42|779.74|327.60|1,040.39|30,089,216|153,284|

|Objects|Objects HTTP|Assessments HTTP|Graph HTTP|Open graph|Inspect node|
|---:|---:|---:|---:|---:|---:|
|100|2.07|14.51|12.49|378|66|
|1,000|2.35|97.39|115.30|536|133|
|5,000|4.34|464.34|544.53|1,316|533|
|10,000|7.20|838.11|1,140.01|2,574|1,100|

**Measured bottleneck.** A separate 10,000-object baseline cProfile run of discovery.graph took 1.440 s with profiling. Cumulative times were 1.409 s in _validated_run, 1.053 s in verify_projection and 0.807 s in project_revision. These times nest. Work includes rebuilding a full in-memory projection, verifying memberships and regenerating saved findings before slicing. Identity selection, graph and detail requests repeat that work. Direct object paging is much cheaper. Prioritize eliminating duplicate verification within a consistent read transaction, preserving tamper detection and measuring the same fixtures again. Cross-request caching needs explicit invalidation tests. No integrity checks were disabled. One high-fan-out topology does not establish deep traversal, wide multi-identity, concurrent client, native, long-history or report performance.

### Existing limits and what happens

|Boundary|Limit and behavior|
|---|---|
|Documents|Catalogue and operator trust input each ≤65,536 bytes. Synthetic file ≤2,000,000 bytes. Oversize input rejects. Duplicate keys rejected in all three after this review|
|Scope and network|1–20 selected DNs including the account when applicable. DN ≤2,048. Connect and receive 5 seconds each, single reads request 5 seconds, paged searches 10 seconds. Interrupted or denied operations raise classified failures. No whole-observation deadline|
|Paging|CLI page size 100–2,000, default 500. Adapter accepts 1–2,000. Persisted metadata has wider bounds for historical compatibility. A continuing page at 1,000 or 10,000 range continuations triggers an error. Missing paging controls can be treated as end, missing range continuation can stop early and malformed DN values can be skipped. The reader cannot certify complete coverage|
|Record volume|Per-list ceilings in the matrix. Adapter checks some after accumulation. Permission, membership and policy evidence limits report CSH-LDAP-007. Attempt history now uses a general evidence-limit message. A catalogue overflow can surface as generic invalid observation. No aggregate memory limit or safe total for arbitrary native data|
|Analysis and views|1–100 selected principals. List pages 1–100, nonnegative offset, object query ≤256 characters. UI pages 25. Summary preview five. Object detail up to 100 per section with a truncation flag. Invalid bounds rejected|
|Graph|First 12 edges, expand by 20 to 100 and collapse to 12. Explicit warning before filtering. Limit affects display only. Zero matches among displayed rows gives no assurance about remaining edges|
|HTTP and reports|Loopback HTTP handler socket timeout 10 seconds, at most five query fields, JSON and CSV ≤32 MiB after serialization or HTTP 413. Full result construction can consume memory first. No streaming or equivalent global CLI output ceiling|

## D2–D5 maintainer decision details

The [original candidate table](#proposed-controls-for-maintainer-review-only) above contains the exact existing definitions. D2–D5 are proposal IDs. They have no executable rule ID, approved thresholds, severity, confidence or full evaluation algorithm. The following details are **proposed for review only**. No entry is enabled. For each proposal, invalid or contradictory inputs that prevent attribution yield unable to evaluate. Missing prerequisites yield unknown. Review means owner review only, with no claim of vulnerability or effective access.

### D2 Trust provenance reconciliation — identify conflicting reports

- Require v4 directory and supplied lists, matching verified observation context, an independently verified, unambiguous target identity and comparable direction conventions. A DNS label cannot meet that requirement.
- For each eligible target and source pair at a comparable time, normalize both directions to the same reporting perspective. A single identical known direction on each side satisfies the predicate. Distinct known directions warrant review. Unknown direction, missing side or unresolved target stays unknown. Multiple incompatible directions within one side prevent evaluation. No trust scope means not applicable.
- Proposed informational severity and direct confidence in the discrepancy only. Aliases, timing, replication and opposite perspectives can explain it. Verify source, time and direction with both owners. Correct stale inventory or document uncertainty.
- Test identical directions, known opposing directions, reverse reporting perspectives, same labels with different IDs, missing source, aliases, conflicting duplicates and incompatible timestamps. Recommend deferral until endpoint identity and time comparability are established. Keep attributed lists separately visible meanwhile.

### D3 Observation freshness — prevent reliance on stale configuration reviews

- Require a time-bound report purpose, UTC observation end, fixed UTC evaluation time and approved nonnegative maximum age for that purpose. No default age. Outside a time-bound review the control is not applicable.
- Compare evaluation time minus observation end to the maximum age. Equality or less satisfies the predicate, greater prompts review. Future observation end or invalid time prevents evaluation. Missing policy or timestamp stays unknown. Record the exact inputs and any documented exception alongside the result.
- Proposed informational severity and derived confidence. Clock offsets, planned change windows and historical investigations matter. Show the interval and exception. Request appropriately current evidence when needed.
- Test just below, exactly at and just above the cutoff, historical purpose, missing policy, clock reversal and repeat evaluation at fixed time. Recommend keeping the existing timestamps until report purposes and maximum ages are approved. A clock-dependent default would break reproducibility.

### D4 Permission exception governance — check alignment to owner-approved configuration

- Require a verified principal, resource, permission, effect, exact scope, applicable owner policy, reference time and a complete authoritative exception register with validity dates. Only evaluate records explicitly subject to exception requirements.
- An exact owner-approved match in force at the reference time satisfies the predicate. Propose inclusive start and exclusive expiry. A missing or expired match in a complete in-scope register warrants review. Absent, incomplete or stale register, uncertain inheritance or missing scope stays unknown. Conflicting applicable decisions prevent evaluation.
- Proposed informational severity and derived confidence restricted to register alignment. Delegated roles, inherited rights and legitimate exceptions can explain a mismatch. Ask the owner to reconcile evidence and documentation. A permission label alone justifies no change.
- Test exact match, start and expiry boundaries, wrong scope, absent register, incomplete scope, contradictory decisions and out-of-policy records. Recommend deferral. Adding a register requires separate data-contract approval. Retain evidence inspection without claiming compliance.

### D5 Descriptor evidence sufficiency — qualify permission review coverage

- Require permission request evidence, v4 malformed and unavailable counts, and a documented coverage criterion. Outside requested permission review the control is not applicable. A missing request indicator, count or policy stays unknown.
- Proposed criterion uses two approved nonnegative absolute maxima. Both observed counts at or below their respective maxima satisfy this count check only. Either above its maximum warrants coverage review. Negative, inconsistent or noninteger counts prevent evaluation. An unmeasured required exclusion stays unknown. No denominator or percentage is assumed.
- Proposed informational severity and direct confidence in recorded counts. Unsupported descriptors, partial scope and expected read restrictions can explain losses. Explain exclusions and record a scope exception or obtain verified evidence through the approved process.
- Test both boundaries independently, both exceeded, no request, missing or invalid diagnostics, unsupported-only evidence and valid partial data. Recommend keeping the existing quality reasons unless a separate compliance threshold is required. Absolute count checks do not establish complete descriptor visibility.

Approving any proposal would add a versioned binding and change the installed catalogue digest. Replaying historical observations must disclose missing inputs and version differences. No migration, additional collection, new dependency or external policy source is included in these proposals.

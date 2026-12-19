# Cashewf product and acceptance contract

Target architecture for the three-phase reconciliation. See [implementation ledger](../codex-working-so-far.md) for actual availability. A Linux auditor opens a private, local workspace, explicitly authorizes a bounded observation, and reviews attributable configuration evidence offline. A reviewer must be able to reproduce a conclusion and identify gaps without credentials. No external collection service, graph database, cloud, directory writes, secret fields, compromise paths or effective-access predictions.

## Journeys and failure branches

```mermaid
flowchart TD
    Launch --> Workspace{Saved observations?}
    Workspace -->|A no| Empty[Explain authorization and secure terminal input]
    Workspace -->|C yes| Browse[Offline domain and observation picker]
    Empty --> B[Explicit scoped request]
    Browse --> B
    B --> Auth{TLS and identity verified?}
    Auth -->|yes| Observe[Catalogue preflight and bounded observation]
    Observe --> Gate{Usable canonical data?}
    Auth -->|no| G[Show failed step and safe retry guidance]
    Gate -->|no| G
    Gate -->|yes or limited| Commit[Commit revision and provenance]
    Commit -->|rollback| G
    Commit --> Match{Identity evidence}
    Match -->|D same domain| History[Compare intervals and coverage]
    Match -->|E other collector| Visibility[Compare with visibility warning]
    Match -->|F new or conflict| Isolate[Separate history or quarantine conflict]
    History --> Review
    Visibility --> Review
    Isolate --> Review
    Browse --> Review[H inspect modules and finding]
    Review --> Evidence[Object and evidence within observation]
    Review --> Report[Export context and limitations]
    Review -->|module failure| G
    G --> Browse
```

## Data flow and ownership

```mermaid
flowchart LR
    CLI --> Config[Validate request and catalogues]
    Config --> Session[Verified read-only session]
    Session --> Records[Observations with provenance]
    Fixture[Synthetic import] --> Records
    Records --> Normalize --> Validate
    Validate -->|accepted or limited| Transaction --> SQLite[(Private workspace)]
    Validate -->|rejected| Diagnostic
    SQLite --> Resolve[Correlate by identity]
    Resolve --> Modules[Eligible offline assessments]
    Modules --> Check[Validate conclusions and evidence]
    Check --> Service[Shared application views]
    Service --> CLIReport[CLI and reports]
    Service --> API[Authenticated loopback API] --> React
    Check -->|invalid| Diagnostic[Fixed error and coverage]
```

I owns request, context, normalization, quality and immutable publication. Close connections on every exit. Never retry a failed bind or reduce TLS checks. II reads committed evidence, keeps assessed principals distinct from collectors, and isolates failed assessments. III accepts only validated views, keeps selections scoped to one observation, and distinguishes empty, loading, unavailable, failed and truncated states. No new observation on reopen. A failure before commit leaves prior data intact. A failure after commit identifies the saved revision and unavailable modules.

## Acceptance and test matrix

Each row is a gate. Exercise the success case, missing inputs, boundary, rejection and recovery. Live compatibility requires separate authorized validation. Use fresh synthetic workspaces and loopback for repeatable integration.

|Phase and journey|Success check|Boundary or failure check|
|---|---|---|
|I.1 B,G|Verified context, one prompt, connection closed|Bad certificate, timeout, interrupt or bad identity leaves no successful revision or secret|
|I.2 B|Load compatible, closed JSON definitions before acquisition|Duplicate, unknown, cyclic, oversized and executable fields rejected before provider|
|I.3 B,G|Scoped observed data carries interval and category coverage|Interrupted or over-limit cannot be complete, unavailable optional data disclosed|
|I.4 B|Equivalent typed data projects to same IDs and evidence|Invalid GUID, malformed times or endpoints cannot silently disappear|
|I.5 B,G|Repeatable decision and module eligibility per category|Bad provenance rejects, missing optional evidence limits, empty differs from omitted|
|I.6 A,C,D|Fresh and populated migrations reopen with integrity and FK checks|Injected write failure and interrupt leave old history readable|
|II.1 D,E,F|Same verified domain keeps distinct accounts and times|Same name with distinct GUIDs isolated, conflicting identity blocked, unknown stays unknown|
|II.2 H|Each displayed edge has endpoints and evidence|Cycle bounded, duplicate invalid, unresolved stays separate|
|II.3 H|Versioned rule metadata validates deterministically|Bad version, unknown operator or untrusted expressions never run|
|II.4 H|Re-evaluation agrees on verdict, confidence and evidence|Missing evidence cannot pass or fail, explicit empty is separate|
|II.5 H|Observed effects and review guidance lead to source objects|Conflicting records and partial data cannot establish access|
|II.6 G,H|Run and evidence are validated together|Wrong revision, forged claim, duplicates and module failure never confirm a finding|
|III.1 C,H|Local GET views agree with shared services|Wrong origin, host, token, bounds and invalid IDs fail safely|
|III.2 A,C|Offline responsive shell and keyboard focus|Narrow viewport, hostile labels, failed requests and reduced motion|
|III.3 A–H|Selection controls overview, history, findings, quality and export|Changing observation clears stale results, missing analysis visible|
|III.4 H|Bounded labeled graph with text alternative and inspection|Empty, cyclic and over-limit views report display bounds separately|
|III.5 D,E,H|Reports retain scope, evidence and caveats|Visibility or coverage differences never imply deletion or remediation|
|III.6 A,C,G|Clean wheel, offline startup, demo, reopen, browser and audit|Missing assets, old database, supported Python and Linux matrix, separate lab gate|

## Logical ERD and SQLite v4

```mermaid
erDiagram
    DOMAIN ||--o{ OBSERVATION : attributes
    COLLECTOR o|--o{ OBSERVATION : supplies
    OBSERVATION ||--|| COVERAGE : qualifies
    OBSERVATION ||--o{ OBJECT : contains
    OBSERVATION ||--o{ EVIDENCE : anchors
    OBJECT ||--o{ RELATIONSHIP : source
    OBJECT o|--o{ RELATIONSHIP : target
    EVIDENCE ||--o{ RELATIONSHIP : supports
    OBSERVATION ||--o{ SELECTION : scopes
    SELECTION ||--o{ RUN : assesses
    RULESET ||--o{ RUN : configures
    RUN ||--o{ FINDING : publishes
    FINDING }o--|{ EVIDENCE : cites
    OBSERVATION ||--o{ EVALUATION : supplies
    CONTROL ||--o{ EVALUATION : defines
    EVALUATION }o--o{ EVIDENCE : cites
```

The physical schema stays at 4. Authoritative DDL lives in [workspace.py](../src/cashewf/storage/workspace.py), [schema.sql](../src/cashewf/storage/schema.sql) and [history.py](../src/cashewf/identities/history.py). All columns below are TEXT. Parentheses mark primary keys. D means dir_id referencing directory_revisions.id.

|Table|Columns and constraints|
|---|---|
|directory_revisions|(id), payload, domain_id, source. Canonical payload digest and embedded collector/interval/scope|
|collection_context|(D), coverage in complete/partial/unknown|
|revision_seals|(D). Seal after projections|
|evidence_records|(D,id), source, excerpt, observed_at nullable, coverage|
|ad_objects|(D,object_id), fixture_id, name, type, sid and dn nullable, evidence_id. Unique D + fixture_id, composite evidence FK|
|relationships|(D,source_id,target_id,kind), evidence_id. Two object FKs and evidence FK include D. Only member_of is materialized|
|identity_history|(id), kind, payload. Content addressed sets, membership runs, rulesets, analyses with findings and saved comparisons|
|analysis_inputs|(kind,inputs), record_id unique FK to history. Inputs encode observation, selection and ruleset|
|scan_failures|started_at, requested_domain, requested_account, status. Unverified, never domain registration|

PK and unique indexes serve scoped lookup. History, input index and failure tables are created on demand. Domain and collector are logical projections. Permissions, policy links and unresolved endpoints use evidence excerpts. Quality and control evaluations are reproducible views keyed by revision and catalogue version. Preserve previous payloads and run identifiers. Update/delete triggers protect sealed data, insert triggers block additions to sealed projections. In one transaction insert revision, projections and seal, plus automatic selection and legacy analysis for a dashboard scan. Publish failures separately after rollback. Migrate v1→2→3→4 under BEGIN IMMEDIATE with integrity and FK checks before commit, restore FK enforcement after rebuild. Future DDL requires review.

## Input contract

Packaged JSON, UTF-8, duplicate keys prohibited, version 1 only, bounded to 64 KiB per catalogue. A collection definition has a unique category ID, name, purpose, required and optional typed fields, list limit, normalization and validation policy, dependencies and coverage expectation. The adapter binds IDs to existing response fields. No query language, paths, imports or executable expressions. Validate before acquisition. Only existing authorized modes and record shapes are supported.

The `acquire` field declares which lists the existing adapter must return. The loader checks the closed Python bindings, supported types, dependencies and safety ceilings before acquisition. The adapter checks the exact returned category set and list budgets before publication. It retains control of the network operations.

|Mode|Required output when enabled|
|---|---|
|always|objects|
|account|relationships, unresolved_memberships, gpo_links and trusts (possibly an unrequested placeholder)|
|permissions|permission_records and unresolved_permissions with account and permission option|
|metadata|gpos with account and either inventory or metadata option|

Canonical observation = source + versioned payload + immutable revision ID. Source distinguishes synthetic v1–3 from native payloads. Stable observed object GUIDs and synthetic namespaced UUIDs remain separate. Identity is revision + object ID. Retain original label, type, DN spelling, optional SID and UTC observation time. Compare scope DNs case-insensitively, never derive identity from names. Live account observations require domain GUID and a user object matching the collector GUID. Legacy unnamed contexts stay isolated. A domain GUID with incompatible SID evidence requires conflict review. Trust direction is evidence about a named endpoint only. An operator label cannot establish a verified forest relationship.

Canonical JSON uses sorted keys, compact separators, finite values. Revision order within historical arrays is preserved for compatibility. Evidence IDs are scoped by revision and map to source, excerpt, optional time and coverage. Resolved relationships use typed object endpoints, evidence IDs and revision. Unresolved references retain the observed role and external reference separately. Never silently substitute a reachable object. Derived nested interpretation remains separate from each direct edge.

Reject invalid identity, attribution, broken references, contradictory scope, unsupported schema and malformed canonical records atomically. Report affected category and rejected count when identifiable. A recoverable optional acquisition failure must carry diagnostics. Preserve usable categories with limitations. Distinguish present, malformed, missing, not requested, unavailable, unresolved and observed empty. Never guess request intent from historical omission. Explicit empty describes the supplied list only. Partial coverage, omissions or unresolved records limit interpretation. ACCEPTED requires applicable requirements met. ACCEPTED_WITH_LIMITATIONS allows browsing independently of assessment eligibility. REJECTED publishes nothing. Decisions include policy version, counts, reasons and module dependencies. See the ledger for current gaps.

Quality responses separate list `state` from `completeness`. A declared complete fixture or the object list of a scoped native read with no missing requested DNs can be complete_within_scope. Native coverage overall stays partial. Truncated inventories limit even supplied empty lists. Explicit empty lists otherwise carry observed_empty, unresolved rows and known losses limit coverage, and missing information without known intent stays unknown. Unavailable and not_requested depend on the supplied diagnostics and payload version. For present native categories, field_gaps distinguishes omitted optional fields from explicit nulls. Each catalogue definition lists diagnostic_fields. Native CLI operations use capture_decoding and write only allowlisted counts to the existing immutable history in the revision transaction. The optional history record is keyed by its content and bound to a revision. Conflicting counters for identical canonical bytes reject the repeat. No payload fields changed. Historical observations without a record show decoding_recorded=false.

The optional category decoding map groups attempt counts by field. A decode can be decoded, not_requested, not_returned, unavailable, malformed, unsupported, partially_decoded or observed_empty. More than one read can describe one object. Unusable evidence limits the affected category. Without any usable rows, known loss stops the corresponding review. With usable rows, retain them with a partial-coverage warning. Unrecorded request intent remains unknown. The field counts cannot identify individual objects. Interrupted attempts appear in failure history without an accepted revision. No percentage is derived from unknown totals. Eligibility requires present or observed_empty dependencies. Each assessment separately checks applicability and reports missing prerequisites.

## Processing contract

Preserve existing immutable observed findings. Each has a run, stable fingerprint, state hash, rule, origin, target, limitations, status and same-revision evidence. Use versioned defensive controls as a separate derived view. Each JSON rule declares stable ID/version, title, description, rationale, category, object applicability, required evidence, grouping, allowed operator and expected value, severity, confidence, caveats, remediation and reference. Only reviewed operators are executable. Human guidance belongs in Markdown. Changes to meaning require a new version. No rule modifies saved runs.

Determine applicability before verdict. Missing evidence → unknown, broken dependencies → unable to evaluate, observed empty or excluded category → not applicable. For applicable groups, evaluate the declared predicate deterministically. Satisfied and unsatisfied describe that predicate alone. The first control checks distinct recorded effects per principal, target and permission. Multiple effects prompt informational review only. Preserve both excerpts. Inheritance, object scope, ordering and incomplete visibility may explain the records. Never infer a vulnerability, effective access or remediation. Separate confidence in the observation from severity. Validate group identity, endpoints, evidence, uniqueness, allowed states and conclusion before output. A failed module publishes no findings and cannot invalidate unrelated modules.

The approved second binding, [policy link integrity](../src/cashewf/application/controls.md#policy-link-integrity), groups by owner and case-folded reference. Missing matches, unavailable metadata and incomparable identifiers remain unknown. An invalid reference, observed non-policy target or conflicting identifiers warrant informational review. The evaluator reads recorded excerpts only. It never accesses a policy path or establishes enforcement.

New automatic scan publications bind the catalogue digest to the revision in the existing immutable history. Older publications without a digest retain unknown provenance. Comparison re-evaluates both snapshots under the installed definitions. Different recorded versions, incompatible sources, conflicting domain identities, collector changes and scope changes prevent like-for-like comparison. Group comparisons use evidence content excluding capture times. Unknown evidence or a failed module can leave a result unevaluable. Absence alone cannot prove remediation.

## Output contract and navigation

Authenticated GET on IPv4 loopback, exact Host and Origin checks, random bearer per launch, no-store. JSON schema_version 1, additive fields only. Opaque revision, run, evidence and finding hashes, GUID object IDs. Paged lists return items, offset, limit (1–100) and total. Invalid IDs and extra or repeated query parameters fail closed.

|/api/ route|Parameters → response|
|---|---|
|collections|offset and limit → workspace observations, domain keys, collectors, coverage and failed attempts with independent failures_total|
|overview, quality|revision → object and review summary, or ingestion decision and eligibility|
|objects, object|revision plus optional q/type and page, or id with membership_offset, finding_offset and limit → scoped list or detail with independent totals and evidence IDs|
|runs, identities|optional revision and page → run summaries, or run and page → assessed identities|
|findings, inspect|run plus optional origin/status/page, or id → list or supporting evidence|
|assessments|revision and page → rule summaries and evidence-backed evaluations|
|evidence|revision and id → scoped excerpt, source and coverage|
|uncertainties|revision and page → reasons, category, object and evidence references where available|
|graph|run, origin, optional permissions=1, focus, q, kind, offset, limit → nodes, observed edges, coverage, total and truncated|
|observations, compare|before, after and page → observation differences by kind or run changes|
|export|revision and format json/csv → objects, findings, provenance and limitations|

Shell → domain, collector and observation selectors → Overview, Objects, Relationships, Findings, History, Compare, Data quality, Evidence and Reports. Keep Overview linked to underlying evidence. Comparisons distinguish newly observed, modified, unchanged and no longer observed. Different collectors or scope imply visibility differences. When the same field has a value on only one side, disclose the availability difference. Trust names retain separate directory, operator or unverified provenance with revision, field and list index. No target GUID exists in these lists. Name collisions never resolve an endpoint. Exclude missing evidence categories. No confirmed deletion from absence.

Use local system sans and monospace, 4px spacing scale, 6–10px radii, bordered panels, theme tokens, visible keyboard focus and textual statuses. Use labeled forms, semantic tables, inline inspectors and native disclosure controls. No hover-only help. Future modal dialogs need focus containment, Escape and focus restoration. Stack columns at narrow widths. Disable motion on request. Use a bounded Cytoscape view with a keyboard-accessible text equivalent. Solid membership and dashed permission edges identify recorded facts. Show display truncation separately. Tailwind CSS 4.1.18 and its Vite plugin are build-only, no Preflight.

## Failure matrix and operating bounds

Public diagnostics use stable code, phase, category, operation, safe message, recoverability and allowlisted context. Never include raw provider errors, query strings, credentials or traceback. Debug emits registered codes only. Exit 2 input, 1 runtime, 130 interrupt.

|Phase / category|Code family|Response and retry|
|---|---|---|
|I configuration|CSH-CONFIG|Reject invalid catalogue, repair installation|
|I authentication / connection|CSH-AUTH|Stop, close, verify input or trust, explicit retry only|
|I acquisition|CSH-LDAP|Interrupt, limit or invalid scope stops publication. Retry with authorized scope|
|I normalization / validation|CSH-INPUT|Reject bad canonical input, correct source. Limited optional coverage stays visible|
|I persistence|CSH-ENV-002|Rollback, check locks, storage and permissions|
|II processing|CSH-ANALYSIS|Withhold invalid module output, inspect audit and dependencies|
|III API|CSH-API|400 bad input, 401/403 session or origin, 404 absent, 500 internal error|
|III presentation|CSH-UI|Missing assets or expired session, rebuild or reopen|
|All|CSH-CORE|Sanitized unexpected error or interruption, preserve prior state|

Existing limits include 2 MB fixture input, 20 named scope entries, 10,000 synthetic objects, 50,000 memberships or policy links, 10,000 permission records per list and 100 assessed identities. Connect and receive timeouts are 5 seconds each. Graph and page cap 100. The graph opens with 12 edges. Its display limit and truncation indicator are independent of observation coverage.

[Shared budgets](../src/cashewf/limits.py) cap new canonical observations at 32 MiB and 100,000 combined rows including objects and supplemental trusts. Membership processing separately caps aggregate edges across identities at 100,000. Earlier observations remain readable without reapplying new intake budgets. Guarded operations share a 120-second monotonic deadline within nested calls and check Linux process RSS against 768 MiB. A restricted procfs falls back to peak RSS. The [10,000-object benchmark](benchmark.json) had 21,000 total rows, 1,060,721 input bytes and about 150 MiB peak RSS. The defaults allow several times that row count and RSS, align canonical size with the response limit and leave headroom above measured processing times for slower hosts. They are provisional for other topologies.

These checks run at operation and transaction checkpoints. They cannot preempt a single allocation, serialization or provider call. Over-budget writes roll back. A later review failure leaves the observation intact. The CLI distinguishes a saved observation from a failed review. The API returns 413 on resource or response limits, with CSH-LIMIT-001 for operation budgets. Reduce the workload or select a smaller page and retry.

### Compatibility details for observation diagnostics

[collection.json](../src/cashewf/application/collection.json) defines bounded lists. Each required field occurs once and each optional field at most once. Only nullable_text accepts null. Native payload v4 extends v3 with diagnostics (trust_source of directory, operator or not_requested, malformed and unavailable descriptor counts) and optional supplied_trusts when directory and operator evidence coexist. This affects new domain inventories, permission reads and supplied trust evidence. Existing scoped payloads without those features stay v3. Older clients cannot interpret v4 payloads. Keep backups before mixing clients. SQLite and fixture versions are unchanged. Only parse failures visible to the adapter are counted. Unsupported descriptor semantics and historical omissions cannot be reconstructed.

### Review endpoints

GET /api/evidence?revision=…&id=… returns a single scoped excerpt with its source, coverage and observed_at. GET /api/quality?revision=… returns policy_version, decision, categories keyed by collection ID, reasons, rejected_records and modules with requires and eligible. GET /api/assessments?revision=…&offset=0&limit=25 returns catalogue_version, revision, decision, limitations, module summaries and a page of evaluated groups. Each item has a revision-specific ID, rule_id, rule_version, group, values, applicability, verdict, review_only, confidence, severity and evidence_ids. Review groups sort first. Report JSON includes these results and data quality. CSV uses assessment rows plus observation context. JSON reports include every distinct excerpt referenced by a finding or assessment. CSV carries references, category coverage and execution details. Both encoders stage the full response in a byte buffer capped at 32 MiB. Exceeding the cap returns 413 before sending report bytes. Individual values and the report model still use memory outside this buffer.

Graph filters apply to all observed edges in the selected analysis for the assessed origin before paging. A focus selects incident edges only, within that same evidence set. The neighborhood view cannot add other assessments or inferred edges. Summary endpoints return at most 100 items by default. Clients should follow offset and total, including failures_total for collections. The dashboard loads summary pages into its selectors and stops on inconsistent totals. Older unpaged clients must adopt pagination to display histories above 100.

GET /api/observations?before=…&after=…&kind=assessments&offset=0&limit=25 returns comparable, incomparable or different_catalogue_versions. It includes comparison context and paged review items with before and after groups. Item states include newly_observed, persisting, changed_evidence, no_longer_observed and unevaluable. GET /api/uncertainties?revision=…&offset=0&limit=25 also includes unresolved external endpoints and category gaps without synthesizing missing objects.

The server serializes reusable reads through a read-only SQLite handle. It pins a transaction before checking data_version and checks file identity and metadata around the read. Reuse is limited to one verified projection and one validated run and membership result. A different key requires verification. Detected database changes, replacement or read failure discard cached state. Cold reads still pay for verification. Comparisons and CLI reads use separate connections.

Build with Node 22 and the locked dependencies. WorkspaceUI.jsx supplies shared URL/session handling, loading and error states, evidence disclosures and pagination. Existing selectors, object details, findings inspector, downloads and Cytoscape canvas remain in use. Theme and utility CSS layers are scoped to local sources. Color variables are shared with the graph. Theme switching is per open tab and writes no workspace data.

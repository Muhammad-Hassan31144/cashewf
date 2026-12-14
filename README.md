<p align="center"><img src="assets/mascot.png" alt="Cashewf mascot" width="180"></p>

# Cashewf

**Uncover what changed.**

Cashewf (pronounced Kashif, Arabic: كاشف, discoverer) is a Linux-native, read-only Active Directory security assessment project under development. It records directory observations separately from assessed identities and compares evidence across revisions.

## Current capabilities

- Validate and import synthetic fixtures into a local SQLite workspace. Identical imports reuse the same revision ID.
- Review direct and nested membership observations for selected users or computers, with evidence IDs, coverage and cycle detection.
- Save immutable identity sets and membership analysis runs. Repeated analysis of the same selection reuses its run ID.
- Compare membership runs or directory revisions, save comparison results and audit the workspace for consistency.
- Authenticate over LDAPS and read explicitly named objects with the optional AD provider.

The offline workflows run without network access. Membership and permission findings describe observed evidence. The Discovery Board presents those findings, comparisons, collection provenance and a bounded membership graph. Experimental LDAPS collection supports explicitly selected objects.

## Install

Requires Linux, Python 3.12+ and SQLite support. The offline backend uses the Python standard library.

```bash
git clone https://github.com/Muhammad-Hassan31144/cashewf.git
cd cashewf
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
cashewf doctor
```

## Offline demo

From the repository root, choose a fresh workspace filename. Existing schema v1 and v2 workspaces migrate to v3 on open and retain their revision IDs. Back up an existing workspace before upgrading.

```bash
cashewf --workspace demo.sqlite3 init
BEFORE=$(cashewf --workspace demo.sqlite3 import examples/membership.json)
AFTER=$(cashewf --workspace demo.sqlite3 import examples/membership-after.json)
cashewf --workspace demo.sqlite3 snapshots list
cashewf --workspace demo.sqlite3 membership "$BEFORE" demo-1
```

The membership response includes direct and nested edges, evidence IDs and the fixture's declared coverage.

### Save and compare membership runs

```bash
BEFORE_SET=$(cashewf --workspace demo.sqlite3 identity-set register "$BEFORE" demo-1)
AFTER_SET=$(cashewf --workspace demo.sqlite3 identity-set register "$AFTER" demo-1)
BEFORE_RUN=$(cashewf --workspace demo.sqlite3 analyze "$BEFORE_SET")
AFTER_RUN=$(cashewf --workspace demo.sqlite3 analyze "$AFTER_SET")
cashewf --workspace demo.sqlite3 runs show "$BEFORE_RUN"
cashewf --workspace demo.sqlite3 diff "$BEFORE_RUN" "$AFTER_RUN"
```

Each analysis uses a selection bound to one observation revision. Queries such as `runs show` and `diff` return JSON. When the observation revision stays the same, selection changes are reported as changes in relevance. Across revisions, `NOT_OBSERVED` means an edge was absent from the later fixture. Its directory state remains unknown.

### Compare directory revisions and audit the workspace

```bash
cashewf --workspace demo.sqlite3 directory-diff "$BEFORE" "$AFTER"
COMPARISON=$(cashewf --workspace demo.sqlite3 comparisons save directory "$BEFORE" "$AFTER")
cashewf --workspace demo.sqlite3 comparisons show "$COMPARISON"
cashewf --workspace demo.sqlite3 audit
```

Directory comparison reports changes in observed objects and membership edges with before and after evidence references. To save a membership comparison, pass `membership` followed by two run IDs to `comparisons save`.

Audit checks SQLite integrity and foreign keys, reconstructs normalized records from the stored synthetic payload and verifies history hashes. Detected inconsistencies produce a nonzero exit status. This verifies internal consistency of the workspace.

## Findings and the Discovery Board

Create a demo workspace with a versioned analysis. The demo includes an attributed membership finding and conflicting synthetic permission records.

```bash
cashewf --workspace board.sqlite3 demo
cashewf --workspace board.sqlite3 runs list --findings
cashewf --workspace board.sqlite3 findings list RUN_ID
cashewf --workspace board.sqlite3 inspect RUN_ID FINDING_ID
cashewf --workspace board.sqlite3 export RUN_ID
```

Use the IDs returned by the preceding commands. The original `analyze` and `runs list` commands still work for legacy membership runs. To create a versioned run for an existing selection, use `run IDENTITY_SET_ID`. The `identity add` and `identity remove` commands take an existing selection ID and a fixture ID or live object GUID, then return a new immutable selection ID.

The `run` command saves membership results and findings in one transaction. If a run is interrupted, repeat the same command. Cashewf reuses the original run ID and timestamp if the transaction already completed.

Use `ruleset save --critical OBJECT_GUID` to record a workspace-local critical asset classification. Pass the returned revision ID to `run IDENTITY_SET_ID --ruleset RULESET_ID`. Compare two versioned runs with `diff BASE_RUN TARGET_RUN`. Differences can reflect the directory observations, the assessed identities, or the ruleset. Comparisons report when multiple input dimensions change or observation scopes differ.

Permission evidence review uses direct synthetic allow or deny records for the selected principal. It preserves conflicting records and reports their effective access as unknown. The graph uses observed membership edges only and displays up to 100 edges for the selected identity.

Build the dashboard with Node 22. Your first dependency installation requires access to the package registry.

```bash
npm ci --prefix web
npm run build --prefix web
python -m pip install -e .
cashewf --workspace board.sqlite3 serve
```

Open the session URL printed in the terminal. The server listens only on IPv4 loopback. The local API uses the per-launch token and validates Host and Origin. Reloading the page after the token has been removed from the address bar requires reopening the printed session URL. Build the dashboard before packaging to include its static assets in the wheel.

## Build an offline preview

Use a fresh checkout to build a wheel with the dashboard and a source archive with the frontend source, lockfile, and public examples.

```bash
npm ci --prefix web
npm run build --prefix web
python -m pip install build
python -m build
python -m pip install --no-deps dist/*.whl
cashewf doctor --json
```

Run the installed `cashewf demo`, `audit`, and `serve` commands from a clean directory with a fresh workspace. A build performed without the frontend step supports the offline CLI. The packaged dashboard preview is suitable for offline review while live AD validation is pending.

## Experimental AD login and collection

Install the optional provider and run these commands from a terminal in an authorized single-domain lab.

```bash
python -m pip install -e '.[live]'
cashewf login --dc dc.lab.test --username user@lab.test
cashewf --workspace lab.sqlite3 init
cashewf --workspace lab.sqlite3 collect --dc dc.lab.test --domain lab.test \
  --username user@lab.test --object-dn 'CN=Example,OU=People,DC=lab,DC=test'
```

Both commands prompt for the password and disconnect on completion or failure. The provider uses LDAPS on port 636 with certificate and hostname verification. Collection confirms the controller's default naming context and makes base-object reads for up to 20 explicitly named objects. Use unescaped CN and OU components within the selected domain. The collector supports user, computer, group and OU objects and records their GUID, name, type, DN and observation time.

Collection coverage is always partial. Missing objects are recorded as unobserved and bind, scope, or transport failures leave the previous workspace state intact. Live membership and permission collection remain pending. Real-domain validation is deferred until the AD lab is available.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests/unit -v
```

Run integration tests with `PYTHONPATH=src python -m unittest discover -s tests/integration -v` on a host with loopback sockets enabled. Install the live extra and have OpenSSL available to exercise the real LDAP provider against a temporary local TLS peer. These tests cover certificate and hostname rejection and a rejected bind over a trusted connection. Live AD validation and hosted CI remain outstanding.

See AGENTS.md. Private specifications and memory live in `dev/` and are excluded from Git. Keep real assessment data and credentials out of the repository.

## License and attribution

Original Cashewf material is GPL-3.0-only. See LICENSE and NOTICE. Third-party material retains its own license. Cashewf is an independent implementation. Project discovery was inspired by a curated list. [unusualwork/red-team-tools](https://github.com/unusualwork/red-team-tools)

<p align="center"><img src="assets/mascot.png" alt="Cashewf mascot" width="180"></p>

# Cashewf

**Uncover what changed.**

Cashewf (pronounced Kashif, Arabic: كاشف, discoverer) is a Linux-native, read-only Active Directory security assessment project under development. It records directory observations separately from assessed identities and compares evidence across revisions.

> [!WARNING]
> **Authorized use only.** Run live checks only in a lab you own or with explicit permission from the system owner. Confirm the permitted domain, controller, accounts, objects and testing window before connecting. On Hack The Box or another training platform, stay within your assigned lab and its rules. Having credentials or network access alone does not grant permission. Stop if the scope is unclear. You are responsible for following applicable laws and the terms of your authorization.

**Development preview.** Open the dashboard with `cashewf`. Run `cashewf demo` first to try it with synthetic data. The experimental AD workflow records account, object, membership, permission and trust evidence from one selected domain. It has yet to be validated against a real domain. An empty findings list still leaves effective access unknown.

| Command | What happens |
| --- | --- |
| `cashewf` | Open saved observations in the local browser. No AD connection is made. |
| `cashewf -d DOMAIN -u USER` | Prompt once, authenticate over LDAPS, read authorized metadata and membership for the account and named objects, save the observation and analysis, and open the dashboard. |
| `cashewf -d DOMAIN -u USER --dc HOST` | Use the specified in-domain controller hostname or IP address for the same workflow. |
| `cashewf -d DOMAIN -u USER --discover` | Resolve a controller through the domain's AD LDAP SRV record. |
| `cashewf -d DOMAIN -u USER --all` | Read a paged inventory of the whole domain, including memberships and trusts. |
| `cashewf -d DOMAIN -u USER --all --include-permissions` | Also read directory security descriptors as permission evidence. |

See the [functional completeness matrix and TODO](TODO.md) and [contract review and benchmark](docs/functional-review.md) for the scope of verification.

## Install on Linux

Use Python 3.12 or newer with SQLite, pip and venv support. The built wheel includes the browser application and its libraries. End users do not need Node.js, npm, an external server or a CDN. From the directory containing the wheel, run

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install ./cashewf-0.1.0.dev0-py3-none-any.whl
cashewf doctor
cashewf
```

For the optional LDAPS provider, install the wheel with its live extra using `python -m pip install './cashewf-0.1.0.dev0-py3-none-any.whl[live]'`. This needs access to the Python dependencies during installation. To use a source checkout, see [Development](#development). No public package release is assumed.

## Open the dashboard

Run `cashewf` to open the local Discovery Board. It creates one database at `$XDG_DATA_HOME/cashewf/workspace.sqlite3` or `~/.local/share/cashewf/workspace.sqlite3`. To open a previous database in place, use `cashewf --workspace ./workspace.sqlite3`. Existing files stay where they are. Back up old databases before opening them because schema versions 1 through 3 migrate to v4 automatically.

For an **authorized** scan, use the form `cashewf -d DOMAIN -u USER`. For example, in a lab named `lab.test` with an approved account named `reviewer`, run `cashewf -d lab.test -u reviewer`. Cashewf prompts for the password in a terminal and uses the account's UPN, here `reviewer@lab.test`. You can also pass the full UPN with the matching domain suffix. The default LDAPS host is the domain itself. If the controller certificate covers a specific hostname, add `--dc dc.lab.test`. Add `--discover` to resolve the domain LDAP SRV record instead. An explicit `--dc` IP address is accepted with `--tls-name dc.lab.test` when the certificate names the host rather than the address. See the [lab prerequisites](#authorized-ad-lab-checks).

The shortcut verifies the domain naming context, reads the domain and signed-in account GUIDs and SID, and records the reported forest root. It records the account, domain and any named objects. Group `member` and `memberOf` values become membership edges only when both the object and the group are in the selected scope; unresolved references are shown separately. Use `--all` for a domain-wide membership graph. Use `--object-dn` for up to 19 additional explicitly authorized objects. Use `--all` for a paged inventory of the whole domain, `--include-permissions` for security descriptor evidence, and `--include-gpos` for metadata about policies linked to selected objects. A domain inventory always reads GPO links and metadata; `--include-gpos` is only needed for a named-object scan. `--all` cannot be combined with `--object-dn`, and `--discover` cannot be combined with `--dc`; either combination stops before prompting for a password. Cashewf closes the connection, saves the observations and analysis together, and opens the browser. If the browser cannot start, use the private session URL printed in the terminal. On Linux, another launch for the same workspace and OS user can reopen the running board. The private URL grants access until the server stops. To reopen a tab, use the printed URL or run `cashewf` again. Press Ctrl+C in the original terminal to stop the server. Closing a browser tab does not stop Cashewf.

- **Overview** shows the selected scan's observed counts, time, collecting account and coverage. Select a count to browse that type. Use **Export JSON** or **Export CSV** for the saved objects and default analysis findings. Exports include domain, account and time when recorded. Protect them like the source data. CSV prefixes formula-like values with an apostrophe.
- **Objects** searches all pages of the selected scan by name, type, distinguished name or object ID. Matching is case-insensitive and treats `%` and `_` literally. Select a name to inspect available attributes, memberships and findings. Use the type filter for users, groups, computers, organizational units, containers and Group Policy objects. Searches run locally and are never saved. Switching scans clears the search.
- **History** shows scans for the selected domain and collecting account. Use **All identities** to see other accounts, then click a scan to open its objects. A new account or domain appears automatically. Matching GUIDs reuse the same selection across scans. Older observations without a domain GUID stay separate. Failed attempts appear separately with the requested account, domain, timestamp and outcome. They never register an identity or replace a scan.
- **Compare** lets you select two scans of one domain by time and account. Differences across identities or scopes are labeled as visibility differences. Choose objects, memberships, findings or assessments. Each comparison shows both observations’ coverage and evidence. Assessments replay the installed catalogue and disclose publication version differences. A missing item never establishes deletion or revocation.
- **Relationships** shows recorded forest, domain SID, GPO and trust evidence. Select graph nodes to inspect them. Solid arrows represent observed membership. Dashed arrows represent recorded permission entries. Search or filter the assessed relationships, move through pages of up to 100 edges and select a node to explore its recorded neighborhood. The page size affects the display only. Similar DNS names establish no relationship. Only domain inventories read trust records from the directory. Earlier observations may lack trust provenance. For pre-existing operator evidence, pass `--trust-evidence FILE` with a JSON object such as `{"domain_guid":"10112233-4455-6677-8899-aabbccddeeff","trusts":[{"target":"other.test","direction":"inbound"}]}`. Use the actual GUID shown under **Scan details**. The file must match the scanned domain. Operator records are displayed separately from directory observations. GPO links and metadata do not establish policy contents, security filtering or effective enforcement.
- **Findings** links each result to its evidence. The [offline examples](#examples) include membership and permission findings.

- **Data quality** shows ingestion, completeness, eligibility and field decoding counts where recorded. **Evidence** lists unresolved endpoints, unavailable inputs and review items with links to the recorded objects and excerpts.
- **Reports** exports the selected observation and default analysis. JSON includes the excerpts referenced by assessments and findings. CSV includes evidence IDs, execution status and coverage. Downloads above 32 MiB fail without returning a partial file.

### Reading evidence coverage

**Unavailable** means the scan supplied no input for that category. **0** means the scan supplied an empty list. Neither establishes that a membership or permission is absent in AD. If both categories are unavailable, Overview displays **Authorization review unavailable** even when the automatic analysis ran. Compare skips categories missing from either scan and identifies what it skipped.

In dashboard exports, `membership_records` and `permission_records` count supplied records. Missing inputs appear as `null` in JSON and `unavailable` in CSV. The `analysis_available` flag indicates whether a default analysis was saved. Effective access remains `unknown`, including when a single allow entry was recorded. CSV exports with no objects or findings include a context row so the source and coverage remain visible.

## Current limits

- The live reader has not been validated against a real domain. Controller discovery uses the local resolver from `/etc/resolv.conf`, falls back to the domain hostname, and never tries credentials twice. Certificate validation remains mandatory. An IP address without a matching certificate name needs `--tls-name` or an IP subject alternative name.
- `--all` pages through one domain naming context. It reads users, groups, computers, organizational units, generic containers and Group Policy containers, plus memberships and domain trusts. It does not follow referrals or read other domains in the forest.
- Membership comes from `member`, `memberOf` and `primaryGroupID`, with ranged retrieval for large groups. External members are recorded as unresolved. Nested membership is derived from recorded edges. Permission evidence comes from DACL entries in security descriptors; SACL entries, object-specific ACE details and inherited permissions are not evaluated. Effective access remains unknown. A permission read is bounded to 10,000 attributed and 10,000 unresolved records; a larger result stops with `CSH-LDAP-007` before anything is saved. The same limit is rechecked when a payload is validated.
- The forest root is a reported naming context. Parent-child domain relationships remain unknown. Domain and account grouping use GUIDs. An unverified request name cannot link a failure to a verified domain. A scan stops with `CSH-LDAP-007` when memberships, unresolved memberships or GPO links exceed 50,000 records, or GPO metadata exceeds 10,000 records.
- A failed read publishes no scan. History distinguishes failed validation, analysis and database writes. A failed transaction leaves previous observations and findings available. An unavailable workspace can prevent even the failure entry from being recorded.
- The database uses local file permissions and contains sensitive directory information. Sessions are held in memory. Offline searches and comparisons do not contact AD.

## Examples

For an offline walkthrough, run `cashewf demo` and then `cashewf`. Select `demo.invalid`, open **Objects**, and search for `group`. Clear the search and open **Findings** to inspect the saved evidence.

<details>
<summary>Compatibility examples for existing CLI workflows</summary>

The primary commands handle initialization, authentication, collection and registration. Existing scripts can still use `init`, `login`, `collect` and `serve` independently. Manual identity sets, advanced rulesets, evidence sealing and saved comparison history are frozen. Existing records and integrity checks remain in place. The dashboard compares scans on demand without saving comparison records.

For the full walkthrough, run the blocks below in order in one Bash session from the repository root with the virtual environment active. The Python snippets read IDs from JSON so you can paste the commands without editing them. Start with a fresh workspace filename. Back up older workspaces before opening them because schema v1, v2 and v3 databases migrate to v4 automatically.

### How the pieces fit together

| What you want to know | What Cashewf saves | Where to look |
| --- | --- | --- |
| What did we observe? | A directory revision with objects, evidence and coverage | `snapshots list` and `directory-diff` |
| Whose evidence are we reviewing? | An identity set of users or computers selected within one revision | `identity list` |
| Which assets did we mark as critical? | A ruleset revision with the selected object IDs | `ruleset list` |
| What did the review find? | A run tying a directory revision, identity set and ruleset together | `runs show` and `findings list` |
| What supports a finding? | Evidence excerpts from that same directory revision | `inspect` |

### Run the demo and inspect conflicting evidence

```bash
DB=preview.sqlite3
DEMO=$(cashewf --workspace "$DB" demo)
RUN=$(python -c 'import json, sys; print(json.load(sys.stdin)["id"])' <<< "$DEMO")
cashewf --workspace "$DB" runs show "$RUN"
cashewf --workspace "$DB" findings list "$RUN"
```

The demo creates the workspace, imports synthetic observations and reviews `demo-1`. Expect two findings. One records an observed group membership. The other has status `unknown` because the same permission has both an allow record and a deny record. Inspect that finding to see both excerpts.

```bash
CONFLICT=$(cashewf --workspace "$DB" findings list "$RUN" --status unknown)
FINDING=$(python -c 'import json, sys; print(json.load(sys.stdin)["items"][0]["id"])' <<< "$CONFLICT")
cashewf --workspace "$DB" inspect "$RUN" "$FINDING"
cashewf --workspace "$DB" export "$RUN" | python -m json.tool
```

The export contains the run, ruleset, findings and referenced evidence. Effective access remains unknown. Repeating the same completed analysis reuses its run ID and timestamp. The `run` command saves membership results and findings in one transaction, so you can retry after an interruption.

### Change the classification while keeping the evidence fixed

Mark the target of the conflicting records as critical. Reuse the original identity set so that only the ruleset changes.

```bash
SELECTION=$(python -c 'import json, sys; print(json.load(sys.stdin)["identity_id"])' <<< "$DEMO")
TARGET=$(python -c 'import json, sys; print(json.load(sys.stdin)["items"][0]["target_object_id"])' <<< "$CONFLICT")
RULESET=$(cashewf --workspace "$DB" ruleset save --critical "$TARGET")
REVIEW=$(cashewf --workspace "$DB" run "$SELECTION" --ruleset "$RULESET")
cashewf --workspace "$DB" diff "$RUN" "$REVIEW"
```

Expect `changed_dimensions` to contain only `ruleset_id`. The permission finding shows `interpretation_changed` and the membership finding stays `unchanged`. The original evidence is still available in both runs.

### Change the assessed identity set

Remove the only selected user from the demo review, then compare the two runs. This edits a local selection. It makes no request to AD.

```bash
EMPTY=$(cashewf --workspace "$DB" identity remove "$SELECTION" demo-1)
EMPTY_RUN=$(cashewf --workspace "$DB" run "$EMPTY")
cashewf --workspace "$DB" diff "$RUN" "$EMPTY_RUN"
cashewf --workspace "$DB" identity add "$EMPTY" demo-1
```

Both findings become `no_longer_relevant` for the empty selection. Adding the user back returns the original selection ID. The first run remains available throughout.

### Compare two directory observations

The example files show the same synthetic user before and after a rename. Each file also contains a different observed group membership.

```bash
BEFORE=$(cashewf --workspace "$DB" import examples/membership.json)
AFTER=$(cashewf --workspace "$DB" import examples/membership-after.json)
cashewf --workspace "$DB" snapshots list
cashewf --workspace "$DB" membership "$BEFORE" demo-1
cashewf --workspace "$DB" directory-diff "$BEFORE" "$AFTER"
```

Look for `MODIFIED` on the user and `name` in `changed_fields`. The new membership is `NEWLY_OBSERVED`. The previous membership is `NOT_OBSERVED` because the later fixture lacks that edge. Both fixtures declare partial coverage, so removal remains unconfirmed.

To compare what each observation means for the same user, register `demo-1` against each revision and compare the resulting run IDs.

```bash
BEFORE_SET=$(cashewf --workspace "$DB" identity-set register "$BEFORE" demo-1)
AFTER_SET=$(cashewf --workspace "$DB" identity-set register "$AFTER" demo-1)
BEFORE_RUN=$(cashewf --workspace "$DB" run "$BEFORE_SET")
AFTER_RUN=$(cashewf --workspace "$DB" run "$AFTER_SET")
cashewf --workspace "$DB" diff "$BEFORE_RUN" "$AFTER_RUN"
cashewf --workspace "$DB" runs list --findings
COMPARISON=$(cashewf --workspace "$DB" comparisons save directory "$BEFORE" "$AFTER")
cashewf --workspace "$DB" comparisons show "$COMPARISON"
cashewf --workspace "$DB" audit
```

Use `directory-diff` with revision IDs and `diff` with two run IDs of the same kind. The older `analyze` and `runs list` commands work with membership-only runs. Use those IDs for `comparisons save membership`. Audit checks SQLite integrity, foreign keys, reconstructed observations and history hashes. It exits nonzero when it detects an inconsistency.

### Explore the same results in the Discovery Board

After the installation steps above, open the example database with `cashewf --workspace "$DB"`. Choose the first synthetic scan in **History**.

- In **Findings**, select the original demo run from **Analysis run**, filter by **Unknown**, and open the permission finding.
- In **Compare**, select the two synthetic scans to review object differences.
- In **Relationships**, choose Example User. The graph displays up to 100 observed membership edges.

The server listens on IPv4 loopback. Keep the printed URL private because it includes the session token. Reopen that URL to reload the board. Press Ctrl+C in the terminal to stop the server.

</details>

## Build a wheel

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

## Authorized AD lab checks

Use a dedicated read-only lab account and a disposable test user whose distinguished name (DN) and object GUID you already know. Obtain those values from the lab owner or your own lab records. The controller hostname must belong to the selected DNS domain and match a certificate trusted by your machine, or be an IP address paired with `--tls-name` matching that certificate. The lab must support LDAPS on port 636. If these prerequisites are unavailable, use the offline examples.

From the repository root, activate the virtual environment and install the optional provider.

```bash
source .venv/bin/activate
python -m pip install -e '.[live]'
cashewf doctor --json
```

### Verify one known test user

```bash
python tests/live/check_ad.py
```

Enter the approved DNS domain, controller hostname, account UPN, test user DN and expected GUID when prompted. The password prompt runs in the terminal. The script uses the regular `collect` command once, then checks the results locally in a temporary workspace. It runs only when explicitly invoked.

| Check | Passing result |
| --- | --- |
| Read and identity | Exactly one user is returned with the expected DN and GUID. |
| Scope and coverage | One revision contains only the selected DN and reports `partial` coverage. |
| Evidence | The saved object and observation time match the response. |
| Integrity | The workspace audit succeeds. |

Expect six `PASS` lines and exit code 0. A failed request exits nonzero even if the rollback check passes. The temporary workspace is removed on normal exit. Keep lab identifiers, passwords, terminal output and workspace files private.

### Check a saved observation manually

Replace the fictional values below with your approved lab details. Keep the workspace outside the checkout. The `login` check is optional. Both `login` and `collect` prompt for the password, open their own connection and disconnect on completion or failure.

```bash
LAB_DIR=$(mktemp -d)
LAB_DB="$LAB_DIR/lab.sqlite3"
cashewf --workspace "$LAB_DB" init
cashewf login --dc dc.lab.test --username user@lab.test
```

If the controller is addressed by IP, add `--tls-name dc.lab.test` to both `login` and `collect` so the certificate is checked against the named host.

If you ran `login`, continue only after `ok` is true and the code is `CSH-AUTH-000`. A successful login confirms the bind alone. The next command checks whether the approved account can read the selected object.

```bash
cashewf --workspace "$LAB_DB" collect --dc dc.lab.test --domain lab.test \
  --username user@lab.test --object-dn 'CN=Example,OU=People,DC=lab,DC=test'
cashewf --workspace "$LAB_DB" snapshots list
cashewf --workspace "$LAB_DB" audit
```

Add `--all` to `collect` for a paged domain inventory, `--include-permissions` for DACL evidence, `--include-gpos` for policy metadata linked from selected objects, and `--tls-name` when `--dc` is an IP address. `--domain` must be the DNS domain; `--all` ignores `--object-dn`.

Confirm that the returned revision ID appears in `snapshots list` and that `audit` reports `ok` as true. The collector checks the default naming context and, without `--all`, reads up to 20 explicitly named objects plus the signed-in account. Distinguished names requiring escape sequences are unsupported. Each returned object has a GUID, name, type, DN and observation time; users, groups and computers also carry their SID when readable.

Read the collection JSON before interpreting the result.

| Field | Meaning |
| --- | --- |
| `id` | The saved directory revision ID. Use it with `directory-diff` to inspect the observations. |
| `objects` | The objects returned by AD. Each object's `id` is its GUID. |
| `not_observed` | Requested distinguished names for which the controller returned no such object. Their directory state remains uncertain. |
| `coverage` | Always `partial` for this collector, even if every selected object was returned. |

Domain-wide scans additionally report `inventory` page metadata, `domain_sid`, `trusts`, `gpos`, `gpo_links`, `relationships` and `unresolved_memberships`. `--include-permissions` adds `permission_records` and `unresolved_permissions`. Absent optional fields mean that category was not collected; an empty list means it was collected and observed empty.

### Check repeatability and failure handling

- **Stable object.** If a second read is authorized, repeat the same collection while the test object is unchanged. Compare the two revision IDs with `cashewf --workspace "$LAB_DB" directory-diff "$FIRST" "$SECOND"` after assigning the IDs to `FIRST` and `SECOND`. The legacy `collect` command lacks a domain GUID, so different observations return `NOT_COMPARABLE`. Use the dashboard shortcut for GUID-based comparisons. Observation times can differ.
- **Missing lab fixture.** If the lab owner provided an explicitly approved absent test DN, use that fixture in place of the known DN. When AD returns “no such object”, expect an empty `objects` list and the requested DN in `not_observed`. This result is inconclusive about deletion.
- **Failed request.** If a certificate, scope or bind check fails, stop and compare `snapshots list` with the previous list. It should contain no new revision. To exercise rejected certificates and binds deliberately, use the local [integration tests](#development) with temporary certificates and a synthetic peer.

The current live records contain object, membership and optional permission or policy metadata. Use the offline examples above to exercise synthetic findings, or add `--include-permissions` to collect DACL evidence directly. The live collector remains unvalidated against a real domain.

### Live-validation checklist

Everything below is verified only by deterministic mocks, fixtures and a synthetic TLS peer. No check in this section has been run against a real domain, so the first authorized lab run must record actual results rather than assume compatibility.

- [ ] A controller hostname and certificate chain are accepted; an IP address without `--tls-name` is rejected when the certificate lacks an IP subject alternative name.
- [ ] The bind succeeds with the approved account, and a wrong password or out-of-scope domain stops without saving a scan.
- [ ] The RootDSE naming context matches the requested domain, and the domain and signed-in account GUIDs match directory records.
- [ ] `--all` pages a domain with more entries than one page, reports page metadata, and reads users, groups, computers, OUs, containers and Group Policy containers.
- [ ] A group with more members than one ranged page returns every member, and an external member remains unresolved.
- [ ] `--include-permissions` reads readable DACLs, attributes direct allow and deny entries, and keeps trustees without an observed object unresolved.
- [ ] Trust objects under `CN=System` produce observed direction and type; no parent-child relationship is inferred from DNS names.
- [ ] GPO links appear for linked OUs, containers and the domain, and `--include-gpos` reads metadata only for named-object scans.
- [ ] A permission result above 10,000 or a membership/GPO result above its limit stops with `CSH-LDAP-007` and saves nothing.
- [ ] A permitted observation appears once in History, reopens offline, and supports object search, details, relationships, findings, comparison and JSON/CSV export.

Passing these checks would not establish compatibility with every AD configuration, trust layout or permission model.

## Development

For an editable checkout, use Node.js 22 and npm for the frontend build. From the repository root, run

```bash
python3 -m venv .venv
source .venv/bin/activate
npm ci --prefix web
npm run build --prefix web
python -m pip install -e '.[live]'
PYTHONPATH=src python -m unittest discover -s tests/unit -v
PYTHONPATH=src python -m unittest discover -s tests/integration -v
```

Enable loopback sockets and have OpenSSL available to exercise the real LDAP provider against a temporary local TLS peer. These tests cover certificate and hostname rejection and a rejected bind over a trusted connection. Live AD validation and hosted CI remain outstanding.

See AGENTS.md. Private specifications and memory live in `dev/` and are excluded from Git. Keep real assessment data and credentials out of the repository.

## License and attribution

Original Cashewf material is GPL-3.0-only. See LICENSE and NOTICE. Third-party material retains its own license. Cashewf is an independent implementation. Project discovery was inspired by a curated list. [unusualwork/red-team-tools](https://github.com/unusualwork/red-team-tools)

## Product architecture

See the [three-phase contracts and acceptance tests](docs/product.md) and [implementation record](codex-working-so-far.md).

The [permission consistency review](src/cashewf/application/controls.md) compares effects within one observation. Opposing effects are informational. The control retains both records and makes no effective-access or vulnerability determination.

The [policy link integrity review](src/cashewf/application/controls.md#policy-link-integrity) also runs on eligible observations. Unresolved names and missing metadata stay unknown. Review flags describe recorded inconsistencies only. Policy application and enforcement remain unknown.

After `cashewf demo`, use its `dir_id` with `cashewf quality REVISION` and `cashewf assessments REVISION --limit 25`. These read-only JSON views also work on saved observations without a selection. The controls check eligible groups across the observation. Legacy findings remain specific to the selected principals. Data quality explains eligibility. Reports exports JSON and CSV with evidence IDs. API responses above 32 MiB return an explicit error.

Native payload v4 adds descriptor diagnostics and trust provenance for domain inventory, permission and supplied-trust observations. SQLite remains at v4. Older clients may reject these new payloads. Original v1–3 observations retain their historical shape and may lack diagnostic counts.

### Frontend verification

Tailwind CSS and @tailwindcss/vite 4.1.18 are build-only dependencies. The stylesheet imports theme and utilities alongside the existing CSS. Preflight is disabled. The dashboard supports dark and light themes and follows the reduced-motion preference. End users only need the installed wheel and a local browser.

With the built wheel installed into a clean venv, run `node tests/browser/offline.mjs /absolute/path/to/venv` from the repository root using Node 22 and Chrome. Set `CHROME` to the browser executable if needed. The test starts the installed Python application with only the venv binary directory on PATH, uses a temporary synthetic workspace, and prints the local screenshot directory.

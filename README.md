<p align="center"><img src="assets/mascot.png" alt="Cashewf mascot" width="180"></p>

# Cashewf

**Uncover what changed.**

Cashewf (pronounced Kashif, Arabic: كاشف, discoverer) is a Linux-native, read-only Active Directory security assessment project under development. It records directory observations separately from assessed identities and compares evidence across revisions.

> [!WARNING]
> **Authorized use only.** Run live checks only in a lab you own or with explicit permission from the system owner. Confirm the permitted domain, controller, accounts, objects and testing window before connecting. On Hack The Box or another training platform, stay within your assigned lab and its rules. Having credentials or network access alone does not grant permission. Stop if the scope is unclear. You are responsible for following applicable laws and the terms of your authorization.

**Offline preview.** Try the [worked examples](#examples) with the bundled synthetic data. The experimental AD collector reads metadata for explicitly selected objects. Live membership and permission collection and real-domain validation are pending. An empty findings list for a live revision leaves the account's access unknown.

## Current capabilities

- Validate and import synthetic fixtures into a local SQLite workspace. Identical imports reuse the same revision ID.
- Review direct and nested membership observations for selected users or computers, with evidence IDs, coverage and cycle detection.
- Save immutable identity sets and membership analysis runs. Repeated analysis of the same selection reuses its run ID.
- Compare membership runs or directory revisions, save comparison results and audit the workspace for consistency.
- Authenticate over LDAPS and read explicitly named objects with the optional AD provider.
- Inspect findings, compare runs and view the observed membership graph in the local Discovery Board.

## Install the development branch on Linux

On Kali or another Linux system, use Git and Python 3.12+ with SQLite, pip and venv support. The following commands clone only the development branch and install Cashewf in a virtual environment.

```bash
git clone --single-branch --branch feature/authorization-engine https://github.com/Muhammad-Hassan31144/cashewf.git
cd cashewf
git branch --show-current
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
cashewf doctor
cashewf --help
```

Check that the help lists `demo`, `run`, `findings`, `serve` and `collect`. Older checkouts have fewer commands. `doctor` checks Linux, Python and SQLite locally. It does not connect to AD.

Start with the [offline examples](#examples) or go to the [authorized AD lab checks](#authorized-ad-lab-checks). The optional dashboard requires Node.js only at build time.

## Examples

For a quick look, run `cashewf --workspace quickstart.sqlite3 demo` and then `cashewf --workspace quickstart.sqlite3 runs list --findings`.

For the full walkthrough, run the blocks below in order in one Bash session from the repository root with the virtual environment active. The Python snippets read IDs from JSON so you can paste the commands without editing them. Start with a fresh workspace filename. Back up older workspaces before opening them because schema v1 and v2 databases migrate to v3 automatically.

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

Build the dashboard once with Node 22 and npm. The first install requires access to the package registry.

```bash
npm ci --prefix web
npm run build --prefix web
python -m pip install -e .
cashewf --workspace "$DB" serve
```

Open the session URL printed in the terminal. The run selector shows the first ten characters of each run ID.

- In **Discovery**, select the original demo run (`$RUN`), filter by **Unknown**, and open the permission finding.
- In **Compare**, choose `$RUN` as the base and `$REVIEW` as the target to see the ruleset change.
- In **Graph**, select the demo run and choose Example User. The graph displays up to 100 observed membership edges.
- In **Collections**, check each revision's source and coverage.

The server listens on IPv4 loopback. Keep the printed URL private because it includes the session token. Reopen that URL to reload the board. Press Ctrl+C in the terminal to stop the server.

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

## Authorized AD lab checks

Use a dedicated read-only lab account and a disposable test user whose distinguished name (DN) and object GUID you already know. Obtain those values from the lab owner or your own lab records. The controller hostname must belong to the selected DNS domain and match a certificate trusted by your machine. The lab must support LDAPS on port 636. If these prerequisites are unavailable, use the offline examples.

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

If you ran `login`, continue only after `ok` is true and the code is `CSH-AUTH-000`. A successful login confirms the bind alone. The next command checks whether the approved account can read the selected object.

```bash
cashewf --workspace "$LAB_DB" collect --dc dc.lab.test --domain lab.test \
  --username user@lab.test --object-dn 'CN=Example,OU=People,DC=lab,DC=test'
cashewf --workspace "$LAB_DB" snapshots list
cashewf --workspace "$LAB_DB" audit
```

Confirm that the returned revision ID appears in `snapshots list` and that `audit` reports `ok` as true. The collector checks the default naming context and reads up to 20 explicitly named objects. Distinguished names requiring escape sequences are unsupported. Each returned user, computer, group or organizational unit has a GUID, name, type, DN and observation time.

Read the collection JSON before interpreting the result.

| Field | Meaning |
| --- | --- |
| `id` | The saved directory revision ID. Use it with `directory-diff` to compare two reads of the same scope. |
| `objects` | The objects returned by AD. Each object's `id` is its GUID. |
| `not_observed` | Requested distinguished names for which the controller returned no such object. Their directory state remains uncertain. |
| `coverage` | Always `partial` for this collector, even if every selected object was returned. |

### Check repeatability and failure handling

- **Stable object.** If a second read is authorized, repeat the same collection while the test object is unchanged. Compare the two revision IDs with `cashewf --workspace "$LAB_DB" directory-diff "$FIRST" "$SECOND"` after assigning the IDs to `FIRST` and `SECOND`. Expect `comparable` to be true and the object status to be `UNCHANGED`. Observation times can differ.
- **Missing lab fixture.** If the lab owner provided an explicitly approved absent test DN, use that fixture in place of the known DN. When AD returns “no such object”, expect an empty `objects` list and the requested DN in `not_observed`. This result is inconclusive about deletion.
- **Failed request.** If a certificate, scope or bind check fails, stop and compare `snapshots list` with the previous list. It should contain no new revision. To exercise rejected certificates and binds deliberately, use the local [integration tests](#development) with temporary certificates and a synthetic peer.

The current live records contain object metadata only. Use the offline examples above to exercise membership and permission findings.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests/unit -v
```

Run integration tests with `PYTHONPATH=src python -m unittest discover -s tests/integration -v` on a host with loopback sockets enabled. Install the live extra and have OpenSSL available to exercise the real LDAP provider against a temporary local TLS peer. These tests cover certificate and hostname rejection and a rejected bind over a trusted connection. Live AD validation and hosted CI remain outstanding.

See AGENTS.md. Private specifications and memory live in `dev/` and are excluded from Git. Keep real assessment data and credentials out of the repository.

## License and attribution

Original Cashewf material is GPL-3.0-only. See LICENSE and NOTICE. Third-party material retains its own license. Cashewf is an independent implementation. Project discovery was inspired by a curated list. [unusualwork/red-team-tools](https://github.com/unusualwork/red-team-tools)

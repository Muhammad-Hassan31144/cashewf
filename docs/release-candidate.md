# Cashewf release candidate · 48e97a9

**Feature freeze** on `release/hardening` at `48e97a9ac6164fabb2e8b09971865b63565888bf`. The package version remains `0.1.0.dev0`. This is a local candidate for operational verification. No release has been tagged or published.

## Release notes

Changes since `036b88f` already in the candidate include the following.

- **Input** retains optional decoding diagnostics with immutable observations, checks declared acquisition categories and exposes coverage and limit failures. Historical observations may lack diagnostic counts.
- **Processing** explains conflicting and unresolved domain evidence. Permission consistency and D1 policy link integrity are informational reviews only. They establish neither effective access nor policy enforcement. Missing evidence cannot prove remediation.
- **Output** supports paged evidence, recorded graph neighborhoods, qualified comparisons and complete JSON or CSV reports within the encoded 32 MiB limit. Larger responses fail explicitly. The 100-edge display cap describes one view. Collection coverage is reported separately.

The existing schema, payload support, controls and dependencies are frozen. Time and memory checks remain cooperative. Cold integrity verification, synthetic benchmark limits, slower ingestion and assessment measurements, and incomplete assistive technology testing remain documented in the [verification record](../codex-working-so-far.md#functional-completion-from-036b88f). The [35 acceptance criteria](../TODO.md) retain their original scope. Future implementation requires a confirmed defect, observed user experience or separate approval.

## Tested artifacts

Use the digest to identify the exact build. Other directories can contain wheels with the same filename.

|Local path from the repository root|SHA-256|
|---|---|
|`dist/functional-completion/cashewf-0.1.0.dev0-py3-none-any.whl`|`1ec05b551366011ac28a3addf083df174d567f0ad9ab9f09425dc22f9b08a894`|
|`dist/functional-completion/cashewf-0.1.0.dev0.tar.gz`|`8c70c800d98562565370b166aac3e6440110c38a85c07f6335abad9693424ee5`|

The wheel was built from the source archive before the final results were recorded. All 29 tracked package inputs match the candidate and both archives. The six bundled dashboard files match across the archives and local build. The source archive contains earlier copies of `docs/benchmark.json` and `codex-working-so-far.md`. Use the checkout for final measurements and these instructions. Keep artifacts outside Git.

## Kali Linux offline installation and smoke test

**UNTESTED on Kali.** The commands passed on Ubuntu 26.04.1 x86_64 with Python 3.14.4. Use an ordinary account, Bash, Python 3.12+ with SQLite, venv and pip, and an executable temporary directory. Start at the repository root or set `wheel` to the absolute path of the copied wheel. No network, directory credentials, Node.js or npm are needed.

```bash
(
set -eu
umask 077
wheel="$PWD/dist/functional-completion/cashewf-0.1.0.dev0-py3-none-any.whl"
printf '%s  %s\n' '1ec05b551366011ac28a3addf083df174d567f0ad9ab9f09425dc22f9b08a894' "$wheel" | sha256sum --check -
python3 -c 'import sys; assert sys.version_info >= (3, 12), "Python 3.12+ required"'
check=$(mktemp -d)
python3 -m venv "$check/venv"
cd "$check"
venv/bin/python -m pip install --no-index --no-deps "$wheel"
venv/bin/cashewf doctor --json
venv/bin/cashewf --workspace demo.sqlite3 demo > demo.json
revision=$(venv/bin/python -c 'import json; print(json.load(open("demo.json"))["dir_id"])')
venv/bin/cashewf --workspace demo.sqlite3 quality "$revision"
venv/bin/cashewf --workspace demo.sqlite3 assessments "$revision" > reviews.json
venv/bin/python -c 'import json; assert json.load(open("reviews.json"))["modules"][0]["review_count"] == 1'
venv/bin/cashewf --workspace demo.sqlite3 audit
printf 'Smoke directory: %s\n' "$check"
)
```

Expect `doctor` and `audit` to report `"ok": true`, one audited revision, partial coverage and `ACCEPTED_WITH_LIMITATIONS`. The demo has one permission review. D1 is skipped because policy links are unavailable. A checksum failure stops installation. Treat any unexpected result as a failed check.

To check the dashboard, change into the printed directory and run `venv/bin/cashewf --workspace demo.sqlite3`. Inspect the demo evidence, stop with Ctrl+C, then repeat offline. The saved revision should reopen without a password or another observation. The temporary directory holds the isolated installation and sample database. Keep any existing workspace separate.

## Hosted CI compatibility · III.6b

The [workflow](../.github/workflows/ci.yml) runs on push and pull request using Ubuntu runners. This review did not trigger a run. Project metadata allows all three versions. All 56 tracked Python files passed the Python 3.14 grammar checks for each target using `ast.parse(feature_version=...)`. Syntax checks cannot validate runtime APIs or provider compatibility.

|Python|Configured hosted checks|Evidence at freeze|
|---|---|---|
|3.12|Install `.[live]`, unit and integration discovery, doctor|Local interpreter unavailable. Hosted result unverified.|
|3.13|Same checks plus a separate Node 22 dashboard build, source archive to wheel, installed smoke and artifact upload|Local interpreter unavailable. Hosted result unverified.|
|3.14|No hosted matrix entry or wheel job|3.14.4 locally passed 166 unit tests and 15 integrations against the installed wheel. No hosted evidence.|

Keep III.6b IMPLEMENTED. For hosted sign-off, retain the tested commit, runner, Python patch version, test counts, skips, smoke outcome and artifact digest. Check that the optional provider and OpenSSL tests ran. The existing dashboard job builds its own wheel. Compare digests before treating a hosted artifact as this build. A hosted 3.14 result needs a separately authorized CI change or equivalent hosted run. No workflow change was made.

## Authorized live validation · I.1b

**BLOCKED / UNTESTED.** No authorized reference directory was supplied. Leave each unwitnessed check open. Use the [existing lab procedures](../README.md#authorized-ad-lab-checks) only for explicitly approved operations.

- [ ] Record written scope, owner, test window, stop conditions, evidence retention and expected results privately. Use a disposable read-only lab account, an approved controller hostname, trusted LDAPS certificate and independently verified directory identifiers. Never disable certificate checks.
- [ ] Use a separate private lab environment with the checksum-verified wheel, its existing `live` extra (`ldap3==2.9.1`) and the matching checkout for the test script. Confirm `cashewf doctor --json` passes. Keep working data outside the checkout. Verify the lab baseline before each check.
- [ ] **For the one-user checker the lab account must itself be the approved test user.** Supply its exact recorded DN spelling and GUID. The collector includes the signed-in account. A distinct returned subject would produce two objects and fail the one-object assertion. If the lab cannot meet this prerequisite, leave this check open.
- [ ] Only after authorization, run `python tests/live/check_ad.py` interactively from the matching checkout with the lab environment active. Enter the password only at the protected prompt. Expect six PASS lines and exit 0 covering one user, DN and GUID, one revision, partial scope, evidence and time, and a clean audit. The checker uses a temporary workspace.
- [ ] For each separately approved mode in the [full live checklist](../README.md#live-validation-checklist), compare observed domain and collector identity, scope, coverage, paging, unresolved references, recorded relationships and optional evidence to owner-supplied truth. Record unsupported and untested cases explicitly. The one-user check alone cannot close I.1b.
- [ ] Verify failure isolation against the approved failure cases. Stop on any unexpected identity, scope, certificate, bind, integrity or persistence result. Confirm failed requests add no revision and earlier data still audits cleanly. Avoid deliberate wrong-password tests against real accounts.
- [ ] In an approved retained test workspace, reopen offline, verify evidence navigation, qualified comparison and exports, and confirm no automatic collection. Keep reports private. Record only sanitized outcomes, deviations, version, digest, platform, UTC time and reviewer in the handoff. Never commit credentials, directory records, workspaces or raw output.

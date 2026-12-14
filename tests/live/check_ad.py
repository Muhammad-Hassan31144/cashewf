"""Interactive acceptance check for one pre-authorized lab user."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from uuid import UUID

from cashewf.application import discovery
from cashewf.cli.main import main as cli
from cashewf.diff.directory import compare_directory
from cashewf.storage import workspace
from cashewf.storage.audit import audit


def check(passed: bool, description: str) -> None:
    if not passed:
        raise AssertionError(description)
    print(f'PASS  {description}')


def verify_observation(path: Path, result: dict, dn: str, expected_id: str) -> None:
    revision = result['id']
    objects = result['objects']
    check(len(objects) == 1 and not result['not_observed'], 'Exactly one object returned')
    user = objects[0]
    check(
        user['type'] == 'user' and user['dn'].casefold() == dn.casefold() and user['id'] == expected_id,
        'User DN and GUID match the approved lab record',
    )
    check(workspace.snapshots(path) == [revision], 'One revision stored')
    collection, = discovery.collections(path)
    check(
        collection['source'] == 'ldaps_base' and collection['scope'] == [dn]
        and collection['coverage'] == result['coverage'] == 'partial',
        'Stored scope and partial coverage match the request',
    )
    # A self-comparison exposes the stored evidence ID without another AD read.
    snapshot = compare_directory(path, revision, revision)
    record, = snapshot['objects']
    evidence = discovery.evidence(path, revision, record['after']['evidence_id'])
    check(
        evidence['excerpt'] == user and evidence['observed_at'] == user['observed_at'],
        'Stored evidence matches the returned object and observation time',
    )
    check(audit(path)['ok'], 'Workspace audit passed')


def main() -> int:
    if not sys.stdin.isatty():
        print('Run this check interactively in an authorized lab.', file=sys.stderr)
        return 2
    print('Use only an approved lab controller, account and known test user.')
    domain = input('Lab DNS domain: ').strip()
    controller = input('Controller hostname: ').strip()
    account = input('Read-only account UPN: ').strip()
    dn = input('Approved test user DN: ').strip()
    try:
        expected_id = str(UUID(input('Expected test user GUID: ').strip()))
    except ValueError:
        print('Enter the expected object GUID in UUID format.', file=sys.stderr)
        return 2
    if not all((domain, controller, account, dn)):
        print('All lab inputs are required.', file=sys.stderr)
        return 2

    with tempfile.TemporaryDirectory(prefix='cashewf-lab-') as directory:
        path = Path(directory) / 'check.sqlite3'
        workspace.init(path)
        output = StringIO()
        with redirect_stdout(output):
            status = cli([
                '--workspace', str(path), 'collect', '--dc', controller, '--domain', domain,
                '--username', account, '--object-dn', dn,
            ])
        if status:
            check(workspace.snapshots(path) == [], 'Failed request left the workspace empty')
            return status
        verify_observation(path, json.loads(output.getvalue()), dn, expected_id)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except AssertionError as error:
        print(f'FAIL  {error}', file=sys.stderr)
        sys.exit(1)
    except EOFError:
        sys.exit(2)
    except (KeyError, ValueError, OSError, sqlite3.Error):
        print('FAIL  Unable to verify the saved observation.', file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)

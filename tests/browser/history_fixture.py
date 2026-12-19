"""Synthetic native payloads for installed UI tests. No provider or directory calls."""
from pathlib import Path
from uuid import UUID

from cashewf.application import discovery
from cashewf.storage import workspace


def populate(path: Path) -> None:
    workspace.init(path)
    for index, (domain, user, name) in enumerate(((2, 3, 'Casey'), (1, 4, 'Robin'), (1, 5, 'Morgan'))):
        stamp = f'2026-01-01T12:00:0{index}+00:00'
        dn = f'CN={name},DC=lab,DC=invalid'
        account = str(UUID(int=user))
        payload = dict(
            schema_version=4, domain='lab.invalid', controller='lab.invalid',
            domain_guid=str(UUID(int=domain)), identity_guid=account, forest_root=None,
            started_at=stamp, ended_at=stamp, scope=[dn], not_observed=[], trusts=[],
            objects=[dict(id=account, type='user', name=name, dn=dn, observed_at=stamp)],
            relationships=[], unresolved_memberships=[], diagnostics=dict(
                malformed=0, unavailable=int(index == 2), trust_source='not_requested'),
        )
        if index:
            payload.update(permission_records=[], unresolved_permissions=[])
        discovery.save_scan(path, payload)
    workspace.record_failure(path, stamp, 'lab.invalid', 'Example', 'Observation validation failed')


if __name__ == '__main__':
    populate(Path('history.sqlite3'))

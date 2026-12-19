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
        counts = {'objects': {'sid': {'not_returned': 1}}}
        if index == 2:
            counts['permission_records'] = {'descriptor': {'unavailable': 1}}
        discovery.save_scan(path, payload, decoding=counts)
    workspace.record_failure(path, stamp, 'lab.invalid', 'Example', 'Observation validation failed')
    workspace.record_failure(path, stamp, 'lab.invalid', 'Example', 'Interrupted')
    workspace.record_failure(path, stamp, 'lab.invalid', 'Example', 'Evidence limit exceeded')


def policy_pair(path: Path) -> None:
    """Same collector and scope, with a resolved and an unresolved policy link."""
    workspace.init(path)
    base = 'DC=lab,DC=invalid'
    user, owner, policy = [str(UUID(int=i)) for i in (9, 10, 11)]
    for second, identifier in enumerate(('{AAAA}', '{BBBB}')):
        stamp = f'2026-01-01T12:00:0{second}+00:00'
        objects = [dict(id=key, type=category, name=name, dn=dn + ',' + base, observed_at=stamp)
                   for key, category, name, dn in [(user, 'user', 'Morgan', 'CN=Morgan'),
                       (owner, 'ou', 'Engineering', 'OU=Engineering'),
                       (policy, 'gpo', 'Desktop policy', 'CN={AAAA},CN=Policies,CN=System')]]
        data = dict(schema_version=3, domain='lab.invalid', controller='lab.invalid',
                    domain_guid=str(UUID(int=1)), identity_guid=user, forest_root=None,
                    started_at=stamp, ended_at=stamp, scope=[o['dn'] for o in objects], not_observed=[],
                    trusts=[], objects=objects, relationships=[],
                    unresolved_memberships=[dict(observed_id=user, observed_role='member',
                                                 external_dn='CN=External group,' + base)],
                    gpo_links=[dict(ou_id=owner, gpo_dn=objects[-1]['dn']),
                               dict(ou_id=owner, gpo_dn='CN={CCCC},CN=Policies,CN=System,' + base)],
                    gpos=[dict(id=policy, policy_guid=identifier, sys_path=None)])
        discovery.save_scan(path, data)


if __name__ == '__main__':
    populate(Path('history.sqlite3'))
    policy_pair(Path('policy.sqlite3'))

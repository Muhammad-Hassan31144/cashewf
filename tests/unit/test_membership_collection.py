"""Scoped live collection: membership, GPO evidence and permission records."""
import tempfile
import unittest
from pathlib import Path

from cashewf.collection import ldap
from cashewf.storage import workspace
from cashewf.storage.audit import audit

from admock import (
    BASE, DOMAIN, DOMAIN_GUID, GROUP_GUID, GPO_GUID, OU_GUID, TIME, UPN,
    USER1_GUID, USER2_GUID, Directory, ace, guid, security_descriptor, sid, standard,
)

DOMAIN_SID = 'S-1-5-21-1-2-3'


def _read(entries, dns, *, account_scan=True, **options):
    connection = Directory(entries, **{k: v for k, v in options.items()
                                       if k == 'range_limit'})
    options = {k: v for k, v in options.items() if k != 'range_limit'}
    return ldap.read_observations(
        'dc01.example.test', DOMAIN, UPN, 'secret', dns, account_scan=account_scan,
        provider=lambda: connection, clock=lambda: TIME, **options,
    ), connection


class MembershipTests(unittest.TestCase):
    def test_relationships_from_both_sides(self):
        data, _ = _read(standard(), [f'CN=Group1,{BASE}', f'CN=User2,{BASE}'])
        relationships = {(row['source'], row['target']) for row in data['relationships']}
        self.assertIn((USER1_GUID, GROUP_GUID), relationships)
        self.assertIn((USER2_GUID, GROUP_GUID), relationships)

    def test_external_member_stays_unresolved(self):
        data, _ = _read(standard(), [f'CN=Group1,{BASE}'])
        unresolved = {(row['observed_id'], row['external_dn'])
                      for row in data['unresolved_memberships']}
        self.assertIn((GROUP_GUID, f'CN=ExternalUser,{BASE}'), unresolved)

    def test_primary_group_membership_uses_object_sid(self):
        entries = standard({f'CN=User3,{BASE}': {
            'objectGUID': [guid('12121212-1212-1212-1212-121212121212')],
            'objectClass': [b'user'], 'name': [b'User3'],
            'objectSid': [sid(21, 1, 2, 3, 1107)],
            'primaryGroupID': [b'513'],
        }})
        data, _ = _read(entries, [f'CN=Group1,{BASE}', f'CN=User3,{BASE}'])
        relationships = {(row['source'], row['target']) for row in data['relationships']}
        self.assertIn(('12121212-1212-1212-1212-121212121212', GROUP_GUID), relationships)

    def test_ranged_members_are_fetched_in_pages(self):
        members = [f'CN=Member{i},{BASE}'.encode() for i in range(5)]
        entries = standard({
            f'CN=BigGroup,{BASE}': {
                'objectGUID': [guid('13131313-1313-1313-1313-131313131313')],
                'objectClass': [b'group'], 'name': [b'BigGroup'],
                'objectSid': [f'{DOMAIN_SID}-515'.encode()],
                'member': members,
            },
        })
        data, connection = _read(
            entries, [f'CN=BigGroup,{BASE}', f'CN=User2,{BASE}'], range_limit=2,
        )
        unresolved = [row for row in data['unresolved_memberships']
                      if row['observed_id'] == '13131313-1313-1313-1313-131313131313']
        self.assertEqual(len(unresolved), 5)
        range_reads = [call for call in connection.searches if ';range=' in call[0]
                       or 'range=' in call[1]]
        self.assertGreaterEqual(len(connection.searches), 4)

    def test_gpo_links_recorded_without_auto_read(self):
        data, connection = _read(standard(), [f'OU=Apps,{BASE}'])
        links = {(row['ou_id'], row['gpo_dn'].casefold()) for row in data['gpo_links']}
        self.assertIn((OU_GUID, f'CN={{AAAA}},CN=Policies,CN=System,{BASE}'.casefold()), links)
        self.assertNotIn('gpos', data)
        reads = [call for call in connection.searches
                 if 'cn=policies,cn=system' in call[0]]
        self.assertEqual(reads, [])

    def test_gpo_metadata_read_on_request(self):
        data, _ = _read(standard(), [f'OU=Apps,{BASE}'], include_gpos=True)
        gpos = {row['id']: row for row in data['gpos']}
        self.assertEqual(gpos[GPO_GUID]['policy_guid'], '{AAAA}')
        self.assertEqual(gpos[GPO_GUID]['sys_path'],
                         '\\\\example.test\\sysvol\\Policies\\{AAAA}')
        self.assertIn(GPO_GUID, {obj['id'] for obj in data['objects']})

    def test_permission_records_attributed_to_observed_objects(self):
        entries = standard()
        entries[f'CN=User2,{BASE}']['nTSecurityDescriptor'] = [
            security_descriptor([
                ace(0x00, 0x10000000, sid(21, 1, 2, 3, 1105)),
                ace(0x01, 0x00040000, sid(21, 1, 2, 3, 1106)),
                ace(0x00, 0x00000010, sid(21, 999, 999, 999, 999)),
            ])
        ]
        data, _ = _read(entries, [f'CN=User2,{BASE}'], include_permissions=True)
        records = {(row['principal'], row['target'], row['permission'], row['effect'])
                   for row in data['permission_records']}
        self.assertIn((USER1_GUID, USER2_GUID, 'GenericAll', 'allow'), records)
        self.assertIn((USER2_GUID, USER2_GUID, 'WriteDacl', 'deny'), records)
        unresolved = {(row['target'], row['trustee_sid'])
                      for row in data['unresolved_permissions']}
        self.assertIn((USER2_GUID, 'S-1-5-21-999-999-999-999'), unresolved)
        self.assertNotIn('permission_records', _read(standard(), [f'CN=User2,{BASE}'])[0])

    def test_validation_rejects_forged_relationship(self):
        data, _ = _read(standard(), [f'CN=User2,{BASE}'])
        data['relationships'].append(
            {'source': USER2_GUID, 'target': GROUP_GUID, 'type': 'member_of'})
        with self.assertRaises(ValueError):
            workspace.validate_live(data)

    def test_validation_rejects_unknown_gpo_link_owner(self):
        data, _ = _read(standard(), [f'OU=Apps,{BASE}'])
        data['gpo_links'][0]['ou_id'] = USER1_GUID
        with self.assertRaises(ValueError):
            workspace.validate_live(data)

    def test_roundtrip_persists_membership_and_audits(self):
        data, _ = _read(standard(), [f'CN=Group1,{BASE}', f'CN=User2,{BASE}'])
        payload = workspace.validate_live(data)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'ws.sqlite3'
            workspace.init(path)
            key = workspace.store_revision(path, payload, DOMAIN_GUID, 'ldaps_base')
            with workspace.connection(path) as db:
                edges = {(row[0], row[1]) for row in db.execute(
                    'SELECT source_id,target_id FROM relationships WHERE dir_id=?', (key,))}
            self.assertIn((USER2_GUID, GROUP_GUID), edges)
            self.assertTrue(audit(path)['ok'])

    def test_historical_v3_without_optional_fields_validates(self):
        data, _ = _read(standard(), [f'CN=User2,{BASE}'])
        for field in ('permission_records', 'gpos', 'gpo_links', 'unresolved_permissions'):
            data.pop(field, None)
        workspace.validate_live(data)

    def test_scoped_read_without_account_scan_returns_v1(self):
        data, _ = _read(standard(), [f'CN=User2,{BASE}'], account_scan=False)
        self.assertEqual(data['schema_version'], 1)
        self.assertEqual([obj['id'] for obj in data['objects']], [USER2_GUID])
        self.assertNotIn('domain_guid', data)
        for option in ({'include_permissions': True}, {'include_gpos': True}):
            with self.subTest(option=option), self.assertRaises(ValueError):
                _read(standard(), [f'CN=User2,{BASE}'], account_scan=False, **option)

    def test_unresolved_permission_evidence_still_saves_and_analyses(self):
        from cashewf.application import discovery
        entries = standard()
        entries[f'CN=User2,{BASE}']['nTSecurityDescriptor'] = [
            security_descriptor([
                ace(0x00, 0x10000000, sid(21, 1, 2, 3, 1105)),
                ace(0x00, 0x00040000, sid(21, 999, 999, 999, 999)),
            ])
        ]
        data, _ = _read(entries, [f'CN=User2,{BASE}'], include_permissions=True)
        self.assertEqual(len(data['permission_records']), 1)
        self.assertEqual(len(data['unresolved_permissions']), 1)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'ws.sqlite3'
            workspace.init(path)
            run = discovery.save_scan(path, data)
            scan, = discovery.collections(path)
            self.assertEqual(scan['permission_records'], 1)
            self.assertEqual(scan['unresolved_permissions'], 1)
            overview = discovery.overview(path, scan['id'])
            self.assertEqual(overview['finding_count'], 1)
            self.assertTrue(discovery.list_runs(path, scan['id']))
            self.assertEqual(overview['findings'][0]['principal_id'], USER1_GUID)
            self.assertTrue(audit(path)['ok'])

    def test_permission_limit_is_a_clear_collection_error(self):
        aces = [{'effect': 'allow', 'mask': 0x1000 + value,
                 'sid': 'S-1-5-21-1-2-3-1105'}
                for value in range(workspace.PERMISSION_LIMIT + 1)]
        from unittest.mock import patch
        with patch.object(ldap, 'parse_security_descriptor', return_value=aces):
            with self.assertRaises(ldap.CollectionError) as error:
                ldap._permission_evidence([], [('target', b'x')], set())
        self.assertEqual(error.exception.code, 'CSH-LDAP-007')
        self.assertIn('10,000-record limit', str(error.exception))

    def test_v3_database_migrates_to_v4_with_memberships(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'v3.sqlite3'
            with patch.object(workspace, '_upgrade_v4', lambda db: None):
                workspace.init(path)
                key = workspace.import_fixture(path, 'examples/membership.json')
            with workspace.connection(path) as db:
                self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], 4)
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])
                self.assertEqual(db.execute(
                    'SELECT count(*) FROM relationships WHERE dir_id=?', (key,)).fetchone()[0], 1)
            self.assertTrue(audit(path)['ok'])


if __name__ == '__main__':
    unittest.main()

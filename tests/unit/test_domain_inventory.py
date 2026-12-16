"""Domain-wide inventory, controller discovery and ACL evidence."""
import struct
import unittest
from unittest.mock import patch

from cashewf.collection import ldap
from cashewf.storage import workspace
from cashewf.storage.audit import audit

from admock import (
    BASE, COMPUTER_GUID, CONTAINER_GUID, DOMAIN, DOMAIN_GUID, DOMAIN_SID, GPO_GUID,
    GROUP_GUID, OU_GUID, TIME, UPN, USER1_GUID, USER2_GUID, Directory, ace, guid,
    security_descriptor, sid, srv_packet, standard,
)

import tempfile
from pathlib import Path


def _read_domain(entries, **options):
    connection = Directory(entries, range_limit=options.pop('range_limit', None))
    data = ldap.read_domain(
        'dc01.example.test', DOMAIN, UPN, 'secret', provider=lambda: connection,
        clock=lambda: TIME, **options,
    )
    return data, connection


class InventoryTests(unittest.TestCase):
    def test_domain_inventory_pages_and_scope(self):
        data, connection = _read_domain(standard(), page_size=2)
        self.assertEqual(data['scope'], [BASE])
        self.assertEqual(data['not_observed'], [])
        self.assertEqual(data['inventory']['mode'], 'domain')
        self.assertGreater(data['inventory']['pages'], 1)
        self.assertEqual(data['domain_guid'], DOMAIN_GUID)
        self.assertEqual(data['identity_guid'], USER1_GUID)
        self.assertEqual(data['domain_sid'], DOMAIN_SID)
        types = {obj['type'] for obj in data['objects']}
        self.assertTrue({'user', 'group', 'computer', 'ou', 'container', 'gpo'} <= types)
        self.assertIn(COMPUTER_GUID, {obj['id'] for obj in data['objects']})
        self.assertIn(CONTAINER_GUID, {obj['id'] for obj in data['objects']})

    def test_trusts_are_observed_not_supplied(self):
        data, _ = _read_domain(standard())
        self.assertEqual(data['trusts'], [
            {'target': 'partner.test', 'direction': 'bidirectional', 'type': '2'},
        ])

    def test_primary_group_and_member_edges(self):
        data, _ = _read_domain(standard())
        relationships = {(row['source'], row['target']) for row in data['relationships']}
        self.assertIn((USER1_GUID, GROUP_GUID), relationships)
        self.assertIn((USER2_GUID, GROUP_GUID), relationships)

    def test_gpo_metadata_and_links(self):
        data, _ = _read_domain(standard())
        self.assertIn(GPO_GUID, {row['id'] for row in data['gpos']})
        links = {(row['ou_id'], row['gpo_dn'].casefold()) for row in data['gpo_links']}
        self.assertIn((OU_GUID, f'CN={{AAAA}},CN=Policies,CN=System,{BASE}'.casefold()), links)

    def test_domain_acl_permission_is_attributed(self):
        entries = standard()
        entries[BASE]['nTSecurityDescriptor'] = [
            security_descriptor([ace(0x00, 0x10000000, sid(21, 1, 2, 3, 1105))])
        ]
        data, _ = _read_domain(entries, include_permissions=True)
        records = {(row['principal'], row['target'], row['permission'], row['effect'])
                   for row in data['permission_records']}
        self.assertIn((USER1_GUID, DOMAIN_GUID, 'GenericAll', 'allow'), records)

    def test_inventory_roundtrips_and_audits(self):
        data, _ = _read_domain(standard(), include_permissions=False)
        payload = workspace.validate_live(data)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'ws.sqlite3'
            workspace.init(path)
            key = workspace.store_revision(path, payload, DOMAIN_GUID, 'ldaps_base')
            with workspace.connection(path) as db:
                types = {row[0] for row in db.execute(
                    'SELECT DISTINCT type FROM ad_objects WHERE dir_id=?', (key,))}
            self.assertIn('container', types)
            self.assertIn('gpo', types)
            self.assertTrue(audit(path)['ok'])

    def test_inventory_scan_saves_selection_and_analysis(self):
        from cashewf.application import discovery
        data, _ = _read_domain(standard())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'ws.sqlite3'
            workspace.init(path)
            run = discovery.save_scan(path, data)
            saved = discovery.list_runs(path)
            self.assertEqual(len(saved), 1)
            self.assertEqual(saved[0]['id'], run)
            revision = saved[0]['dir_id']
            overview = discovery.overview(path, revision)
            self.assertTrue(overview['analysis_available'])
            self.assertEqual(overview['counts']['gpo'], 1)
            scan, = discovery.collections(path, revision)
            self.assertGreaterEqual(scan['gpo_links'], 1)
            self.assertEqual(scan['gpos'], 1)
            self.assertEqual(scan['unresolved_memberships'], 1)
            self.assertIsNone(scan['unresolved_permissions'])
            self.assertEqual(scan['trusts'], [
                {'target': 'partner.test', 'direction': 'bidirectional', 'type': '2'},
            ])
            identities = discovery.identities(path, run)
            self.assertEqual([item['id'] for item in identities], [USER1_GUID])
            self.assertTrue(audit(path)['ok'])

    def test_inventory_scope_must_be_the_domain_root(self):
        data, _ = _read_domain(standard())
        data['scope'] = [f'OU=Apps,{BASE}']
        with self.assertRaises(ValueError):
            workspace.validate_live(data)

    def test_bad_page_size_is_rejected(self):
        with self.assertRaises(ValueError):
            ldap.read_domain('dc01.example.test', DOMAIN, UPN, 'secret', page_size=0,
                             provider=lambda: Directory(standard()))


class ControllerTests(unittest.TestCase):
    def test_srv_response_parsed_with_compression(self):
        packet = srv_packet(4660, [(0, 100, 389, 'dc1.example.test'),
                                   (10, 0, 389, 'dc2.example.test')])
        self.assertEqual(ldap._parse_srv_response(packet, 4660),
                         ['dc1.example.test', 'dc2.example.test'])

    def test_srv_response_rejects_wrong_id_and_rcode(self):
        packet = srv_packet(1, [(0, 0, 389, 'dc1.example.test')])
        with self.assertRaises(ValueError):
            ldap._parse_srv_response(packet, 2)
        with self.assertRaises(ValueError):
            ldap._parse_srv_response(packet[:2] + b'\x81\x83' + packet[4:], 1)

    def test_controller_resolution_prefers_in_domain_hosts(self):
        calls = []

        def resolver(name):
            calls.append(name)
            return ['other.test', 'dc2.example.test', 'dc1.example.test']

        self.assertEqual(ldap.resolve_controller(DOMAIN, resolver=resolver), 'dc1.example.test')
        self.assertEqual(calls, ['_ldap._tcp.dc._msdcs.example.test'])

    def test_controller_falls_back_to_domain(self):
        self.assertEqual(ldap.resolve_controller(DOMAIN, resolver=lambda name: []), DOMAIN)
        self.assertEqual(ldap.resolve_controller(DOMAIN, resolver=lambda name: ['evil.test']), DOMAIN)

    def test_dns_pointer_loop_is_rejected(self):
        packet = (struct.pack('>HHHHHH', 7, 0x8180, 0, 1, 0, 0)
                  + b'\xc0\x0c' + struct.pack('>HHIH', 33, 1, 300, 0))
        with self.assertRaises(ValueError):
            ldap._parse_srv_response(packet, 7)

    def test_ip_override_is_accepted(self):
        self.assertEqual(ldap._scope('10.0.0.5', DOMAIN, [f'CN=User2,{BASE}'],
                                     account_scan=False)[0], BASE)
        with self.assertRaises(ValueError):
            ldap._controller_host('attacker.test', DOMAIN)

    def test_scan_dispatches_inventory_and_scoped_modes(self):
        with patch.object(ldap, 'read_domain', return_value={'mode': 'domain'}) as domain, \
                patch.object(ldap, 'read_observations', return_value={'mode': 'scoped'}) as scoped:
            self.assertEqual(ldap.scan('10.0.0.5', DOMAIN, UPN, 'secret', inventory=True),
                             {'mode': 'domain'})
            self.assertEqual(ldap.scan('10.0.0.5', DOMAIN, UPN, 'secret',
                                       object_dns=[BASE]), {'mode': 'scoped'})
        self.assertEqual(domain.call_args.args[0], '10.0.0.5')
        self.assertEqual(scoped.call_args.args[0], '10.0.0.5')


class SecurityDescriptorTests(unittest.TestCase):
    def test_allow_deny_and_unattributed_entries(self):
        sd = security_descriptor([
            ace(0x00, 0x10000000, sid(21, 1, 2, 3, 1105)),
            ace(0x01, 0x00040000, sid(21, 1, 2, 3, 1106)),
            ace(0x02, 0x00000010, sid(21, 1, 2, 3, 1107)),  # audit ACE is ignored
        ])
        parsed = ldap.parse_security_descriptor(sd)
        self.assertEqual(parsed, [
            {'effect': 'allow', 'mask': 0x10000000, 'sid': 'S-1-5-21-1-2-3-1105'},
            {'effect': 'deny', 'mask': 0x00040000, 'sid': 'S-1-5-21-1-2-3-1106'},
        ])

    def test_object_ace_is_parsed(self):
        body = struct.pack('<II', 0x00000020, 0) + sid(21, 1, 2, 3, 1105)
        object_ace = struct.pack('<BBH', 0x05, 0, 4 + len(body)) + body
        parsed = ldap.parse_security_descriptor(security_descriptor([object_ace]))
        self.assertEqual(parsed, [
            {'effect': 'allow', 'mask': 0x00000020, 'sid': 'S-1-5-21-1-2-3-1105'},
        ])

    def test_absent_dacl_and_truncation(self):
        self.assertEqual(ldap.parse_security_descriptor(
            struct.pack('<BBHIIII', 1, 0, 0x8000, 0, 0, 0, 0)), [])
        with self.assertRaises(ValueError):
            ldap.parse_security_descriptor(b'too short')
        with self.assertRaises(ValueError):
            ldap.parse_security_descriptor(security_descriptor(
                [ace(0x00, 0x10000000, sid(21, 1, 2, 3, 1105))])[:-4])

    def test_rights_are_named(self):
        self.assertEqual(ldap.rights_label(0x10000000), 'GenericAll')
        self.assertEqual(ldap.rights_label(0x00040000 | 0x00080000), 'WriteDacl,WriteOwner')
        self.assertEqual(ldap.rights_label(0x1000), 'AccessMask:0x00001000')


if __name__ == '__main__':
    unittest.main()

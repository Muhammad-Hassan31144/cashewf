"""Existing collection modes, completeness and aggregate admission failures."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cashewf import limits
from cashewf.application import catalogue, discovery, quality
from cashewf.collection import ldap
from cashewf.storage import workspace
from cashewf.storage.audit import audit
from admock import BASE, DOMAIN, Directory, TIME, UPN, standard
from test_dashboard import observation
from test_domain_inventory import _read_domain
from test_membership_collection import _read


class InputClosure(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / 'db'
        workspace.init(self.path)

    def test_catalogue_mode_parity(self):
        specs = catalogue.collection()
        for permissions in (True, False):
            for metadata in (True, False):
                payload, _ = _read(standard(), [f'OU=Apps,{BASE}'], include_gpos=metadata,
                                   include_permissions=permissions)
                self.assertEqual(set(payload).intersection(specs), catalogue.expected(
                    specs, account=True, permissions=permissions, metadata=metadata))
            payload, _ = _read_domain(standard(), include_permissions=permissions)
            self.assertEqual(set(payload).intersection(specs), catalogue.expected(
                specs, account=True, inventory=True, permissions=permissions))
        self.assertEqual(catalogue.expected(specs, account=False), {'objects'})
        with self.assertRaises(catalogue.CatalogueError):
            catalogue.check_output(specs, {}, account=True)

    def test_incomplete_pages_ranges_and_unreadable_values_stop_publication(self):
        class Incomplete(Directory):
            def search(self, *args, **kwargs):
                success = super().search(*args, **kwargs)
                if kwargs.get('paged_size'):
                    self.result.pop('controls', None)
                return success

        with self.assertRaises(ldap.CollectionError) as raised:
            ldap.read_domain(DOMAIN, DOMAIN, UPN, 'test-only', provider=lambda: Incomplete(standard()),
                             clock=lambda: TIME)
        self.assertEqual(raised.exception.code, 'CSH-LDAP-008')
        with patch.object(ldap, '_read', return_value=None), self.assertRaises(ldap.CollectionError):
            ldap._ranged_values(None, '', [], {'member;range=0-0': [b'a']}, 'member')
        with self.assertRaises(ldap.CollectionError):
            ldap._decode_dns([b'\xff'])
        with self.assertRaises(ldap.CollectionError):
            ldap._parse_gplink(b'\xff')
        self.assertEqual(workspace.snapshots(self.path), [])

    def test_completeness_survives_reopen(self):
        for payload, expected in [(observation(group=True), 'complete_within_scope'),
                                  (observation(), 'partial')]:
            key = discovery.run_summary(self.path, discovery.save_scan(self.path, payload))['dir_id']
            decision = quality.read(self.path, key)
            self.assertEqual(decision['completeness'], 'partial')
            self.assertEqual(decision['categories']['objects']['completeness'], expected)
            self.assertEqual(decision['categories']['relationships']['completeness'], 'observed_empty')
            self.assertEqual(decision['categories']['permission_records']['completeness'], 'unknown')
        data, _ = _read_domain(standard())
        data['inventory']['truncated'] = True
        result = quality.decide(data, 'ldaps_base')
        self.assertEqual(result['categories']['permission_records']['completeness'], 'not_requested')
        self.assertEqual(result['categories']['objects']['completeness'], 'partial')
        workspace.record_failure(self.path, TIME, DOMAIN, 'Example', 'Interrupted')
        self.assertEqual(workspace.failures(self.path)[0]['completeness'], 'interrupted')

    def test_field_availability_and_historical_read_independent_of_admission(self):
        data, _ = _read_domain(standard())
        data['gpos'][0]['sys_path'] = None
        key = discovery.run_summary(self.path, discovery.save_scan(self.path, data))['dir_id']
        original = quality.read(self.path, key)
        self.assertEqual(original['categories']['gpos']['field_gaps']['sys_path'],
                         dict(omitted=0, unavailable=1))
        self.assertGreater(original['categories']['objects']['field_gaps']['sid']['omitted'], 0)
        with patch.object(limits, 'MAX_BYTES', 1):
            self.assertEqual(quality.decide(data, 'ldaps_base')['decision'], 'REJECTED')
            self.assertEqual(quality.read(self.path, key), original)

    def test_supplement_is_in_aggregate_budget(self):
        data, _ = _read_domain(standard())
        data['supplied_trusts'] = data['trusts']
        specs = catalogue.collection()
        count = sum(len(data.get(key, [])) for key in specs)
        with patch.object(limits, 'MAX_EVIDENCE', count):
            self.assertIn('limit_aggregate_evidence', quality.decide(data, 'ldaps_base')['reasons'])
        with patch.object(limits, 'MAX_EVIDENCE', count + 1):
            self.assertEqual(quality.decide(data, 'ldaps_base')['decision'], 'ACCEPTED_WITH_LIMITATIONS')

    def test_aggregate_boundaries_and_transaction_rollback(self):
        discovery.save_scan(self.path, observation())
        before = workspace.snapshots(self.path)
        data = observation(group=True, second=1)
        size = len(workspace.validate_live(data))
        with patch.object(limits, 'MAX_BYTES', size):
            self.assertNotEqual(quality.decide(data, 'ldaps_base')['decision'], 'REJECTED')
        for key, value in [('MAX_BYTES', size - 1), ('MAX_EVIDENCE', 1), ('MAX_RSS', 1), ('MAX_SECONDS', 0)]:
            with self.subTest(key=key), patch.object(limits, key, value):
                with self.assertRaises(limits.LimitError):
                    discovery.save_scan(self.path, data)
        with patch.object(limits, 'check', side_effect=[None, limits.LimitError('process memory')]):
            with self.assertRaises(limits.LimitError):
                discovery.save_scan(self.path, data)
        self.assertEqual(workspace.snapshots(self.path), before)
        self.assertTrue(audit(self.path)['ok'])

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cashewf import limits
from cashewf.application import discovery, quality
from cashewf.collection import ldap
from cashewf.storage import workspace
from cashewf.storage.audit import audit
from admock import BASE, standard, security_descriptor, ace, sid
from test_domain_inventory import _read_domain
from test_membership_collection import _read


class InputCompletion(unittest.TestCase):
    def setUp(self):
        self.db = Path(self.enterContext(TemporaryDirectory())) / 'db'
        workspace.init(self.db)

    def save(self, data, counts):
        run = discovery.save_scan(self.db, data, decoding=counts)
        key = discovery.run_summary(self.db, run)['dir_id']
        return quality.read(self.db, key)

    def test_mixed_decode_preserves_other_records_and_survives_reopen(self):
        entries = standard()
        entries[f'CN=User2,{BASE}'].update(objectSid=[b'bad'], primaryGroupID=[b'bad'],
                                            memberOf=[b'\xff', b'CN=missing'])
        entries[f'CN=partner,CN=System,{BASE}'].update(trustDirection=[b'9'], trustType=[b'\xff'])
        entries[f'OU=Apps,{BASE}']['gPLink'] = [b'bad']
        entries[f'CN={{AAAA}},CN=Policies,CN=System,{BASE}']['gPCFileSysPath'] = [b'\xff']
        with ldap.capture_decoding() as counts:
            data, _ = _read_domain(entries)
        self.assertIsNone(data['gpos'][0]['sys_path'])
        self.assertEqual(data['trusts'], [dict(target='partner.test', direction='unknown')])
        decision = self.save(data, counts)
        self.assertTrue(decision['decoding_recorded'])
        self.assertTrue(decision['modules']['browse']['eligible'])
        for key, field, state in [('objects','sid','malformed'), ('relationships','primary_group','malformed'),
                                  ('relationships','member_of','partially_decoded'), ('gpos','sys_path','malformed'),
                                  ('gpo_links','link','malformed'), ('trusts','direction','unsupported'),
                                  ('trusts','type','malformed')]:
            category = decision['categories'][key]
            self.assertEqual(category['decoding'][field][state], 1)
            self.assertEqual(category['completeness'], 'partial')
        self.assertEqual(decision, self.save(data, counts))
        self.assertTrue(audit(self.db)['ok'])
        self.assertEqual(decision['decision'], 'ACCEPTED_WITH_LIMITATIONS')

    def test_malformed_only_is_never_observed_empty(self):
        entries = standard()
        entries[f'OU=Apps,{BASE}']['gPLink'] = [b'\xff']
        with ldap.capture_decoding() as counts:
            data, _ = _read(entries, [f'OU=Apps,{BASE}'])
        result = self.save(data, counts)
        self.assertEqual(result['categories']['permission_records']['state'], 'not_requested')
        self.assertFalse(result['modules']['policy_links']['eligible'])
        module = discovery.assessments(self.db, result['revision'])['modules'][1]
        self.assertEqual(module['verdict'], 'unable_to_evaluate')

    def test_unsupported_descriptor_is_not_a_pass(self):
        entries = standard()
        entries[f'CN=User2,{BASE}']['nTSecurityDescriptor'] = [security_descriptor([ace(9, 1, sid(1))])]
        with ldap.capture_decoding() as counts:
            data, _ = _read(entries, [f'CN=User2,{BASE}'], include_permissions=True)
        result = self.save(data, counts)
        self.assertFalse(result['modules']['permissions']['eligible'])
        self.assertEqual(counts['permission_records']['descriptor'], {'unsupported': 1})

    def test_failed_history_write_or_conflicting_counts_do_not_publish(self):
        with ldap.capture_decoding() as counts:
            data, _ = _read_domain(standard())
        with patch('cashewf.identities.history.save', side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.save(data, counts)
        self.assertEqual(workspace.snapshots(self.db), [])
        original = self.save(data, counts)
        counts['objects']['sid']['malformed'] = 2
        with self.assertRaises(ValueError):
            self.save(data, counts)
        self.assertEqual(original, quality.read(self.db, original['revision']))
        with self.assertRaises(ValueError):
            self.save(data, {'objects': {'sid': {'arbitrary': 1}}})

    def test_budget_boundaries_and_ranges(self):
        for delta in (-1, 0, 1):
            with patch.object(limits, 'resident_bytes', return_value=limits.MAX_RSS + delta):
                if delta > 0:
                    with self.assertRaises(limits.LimitError):
                        limits.check()
                else:
                    limits.check()
        for raw in [{'member;range=1-*': [b'x']}, {'member;range=0-2': [b'x']}]:
            with self.assertRaises(ldap.CollectionError):
                ldap._ranged_values(None, '', [], raw, 'member')
        for status in ['Interrupted', 'Observation validation failed', 'Evidence limit exceeded']:
            failure = workspace.failure_context(status)
            self.assertFalse(failure['saved'])
            self.assertEqual(failure['reviews'], 'skipped')
            self.assertTrue(failure['retry'])

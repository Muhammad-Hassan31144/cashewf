from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cashewf.application import assessment, catalogue, discovery
from cashewf.storage import workspace
from cashewf.storage.audit import audit
from admock import BASE, GPO_GUID, OU_GUID, USER1_GUID, standard
from test_domain_inventory import _read_domain
from test_membership_collection import _read

D1 = 'policy-link-integrity'


class PolicyReview(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / 'db'
        workspace.init(self.path)
        self.data, _ = _read_domain(standard())
        self.data['gpo_links'] = [link for link in self.data['gpo_links'] if link['ou_id'] == OU_GUID]

    def save(self, data):
        return discovery.run_summary(self.path, discovery.save_scan(self.path, data))['dir_id']

    def test_only_approved_bindings(self):
        rules = catalogue.controls()
        self.assertEqual([r['id'] for r in rules], ['permission-effect-consistency', D1])
        for change in [dict(categories=['user']), dict(operator='eval'), dict(expected='unknown'),
                       dict(requires=['objects']), dict(field='gpo_dn'), dict(id='other')]:
            with self.assertRaises(catalogue.CatalogueError):
                catalogue.controls(json.dumps(dict(version=1, definitions=[rules[0], rules[1] | change])).encode())

    def test_policy_resolution_original_evidence_and_no_mutation(self):
        revision = self.save(self.data)
        before = self.path.read_bytes()
        result = assessment.evaluate(self.path, revision)
        item, = result['items']
        self.assertEqual(item['rule_id'], D1)
        self.assertEqual(item['values'], ['consistent'])
        self.assertFalse(item['review_only'])
        self.assertEqual(item['related_object'], GPO_GUID)
        excerpts = [discovery.evidence(self.path, revision, ref)['excerpt'] for ref in item['evidence_ids']]
        self.assertIn(self.data['gpo_links'][0], excerpts)
        self.assertIn(self.data['gpos'][0], excerpts)
        self.assertEqual(len(excerpts), 4)
        self.assertEqual(assessment.evaluate(self.path, revision), result)
        self.assertTrue(audit(self.path)['ok'])
        self.assertEqual(self.path.read_bytes(), before)

    def test_missing_invalid_unresolved_and_conflicting_evidence(self):
        target = next(o['dn'] for o in self.data['objects'] if o['id'] == USER1_GUID)
        cases = [('invalid_reference', 'bad link', True), ('unresolved_reference', 'CN=Unknown,' + BASE, False),
                 ('target_type_conflict', target, True), ('metadata_missing', None, False),
                 ('metadata_unavailable', None, False), ('identifier_conflict', None, True)]
        for state, dn, review in cases:
            data = deepcopy(self.data)
            if dn:
                data['gpo_links'][0]['gpo_dn'] = dn
            elif state == 'metadata_missing':
                data['gpos'] = []
            elif state == 'metadata_unavailable':
                del data['gpos']
            else:
                data['gpos'][0]['policy_guid'] = '{BBBB}'
            with self.subTest(state=state):
                revision = self.save(data)
                result = assessment.evaluate(self.path, revision)
                item, = result['items']
                self.assertEqual(item['values'], [state])
                self.assertIs(item['review_only'], review)
                self.assertEqual(item['verdict'], 'unsatisfied' if review else 'unknown')
                self.assertEqual(item['severity'], 'informational')
                self.assertIn(state, [r['reason'] for r in discovery.uncertainties(self.path, revision)['items']])

    def test_historical_scoped_observation_and_empty_inputs(self):
        data, _ = _read(standard(), [f'OU=Apps,{BASE}'])
        self.assertEqual(data['schema_version'], 3)
        result = assessment.evaluate(self.path, self.save(data))
        self.assertEqual(result['items'][0]['verdict'], 'unknown')
        data['gpo_links'] = []
        self.assertEqual(assessment.evaluate(self.path, self.save(data))['modules'][1]['verdict'], 'not_applicable')
        del data['gpo_links']
        skipped = assessment.evaluate(self.path, self.save(data))['modules'][1]
        self.assertEqual(skipped['status'], 'skipped')
        self.assertIn('gpo_links', skipped['reason'])

    def test_independent_real_bindings_and_unsupported_result(self):
        data = self.data | dict(permission_records=[dict(principal=USER1_GUID, target=OU_GUID,
                                permission='Example', effect=effect) for effect in ['allow', 'deny']],
                                unresolved_permissions=[])
        revision = self.save(data)
        for key, other in [('gpo_links', 'permission-effect-consistency'), ('permission_records', D1)]:
            with patch.dict(assessment.SOURCES, {key: lambda *_: [{}]}):
                result = assessment.evaluate(self.path, revision)
                self.assertEqual([item['rule_id'] for item in result['items']], [other])
                self.assertCountEqual([m['status'] for m in result['modules']], ['failed', 'succeeded'])
        with patch.dict(assessment.OPERATORS, {'reference_consistency': lambda *_: 'unsupported'}):
            self.assertEqual(assessment.evaluate(self.path, revision)['modules'][1]['status'], 'failed')

    def test_unresolved_original_endpoint_and_paging(self):
        revision = self.save(self.data)
        page = discovery.uncertainties(self.path, revision)
        row, = [r for r in page['items'] if r['category'] == 'unresolved_memberships']
        raw = discovery.evidence(self.path, revision, row['evidence_ids'][0])['excerpt']
        self.assertEqual(raw['observed_id'], row['object_id'])
        self.assertEqual(raw['external_dn'], row['reference'])
        self.assertEqual(discovery.uncertainties(self.path, revision, 0, 1)['items'], page['items'][:1])
        with self.assertRaises(ValueError):
            discovery.uncertainties(self.path, revision, 0, 101)

    def test_publication_catalogue_is_immutable_and_version_difference_visible(self):
        first = self.save(self.data)
        rules = catalogue.controls()
        rules[1]['title'] += ' (updated wording)'
        with patch.object(catalogue, 'controls', return_value=rules):
            second = self.save(self.data | dict(ended_at='2024-01-01T00:00:01+00:00'))
            self.assertEqual(first, self.save(self.data))
        comparison = assessment.compare(self.path, first, second)
        self.assertEqual(comparison['status'], 'different_catalogue_versions')
        self.assertNotEqual(*comparison['recorded_catalogues'])
        self.assertEqual(comparison['items'], [])
        self.assertTrue(audit(self.path)['ok'])

    def test_self_reference_and_unstructured_metadata_do_not_break_module(self):
        owner = next(o['dn'] for o in self.data['objects'] if o['id'] == OU_GUID)
        self.data['gpo_links'].append(dict(ou_id=OU_GUID, gpo_dn=owner))
        self.data['gpos'][0]['policy_guid'] = 'unstructured name'
        result = assessment.evaluate(self.path, self.save(self.data))
        self.assertEqual(result['modules'][1]['status'], 'succeeded')
        self.assertEqual([item['verdict'] for item in result['items']], ['unsatisfied', 'unknown'])

    def test_comparison_uses_facts_and_coverage(self):
        valid = self.save(self.data)
        self.data['gpos'][0]['policy_guid'] = '{BBBB}'
        conflict = self.save(self.data)
        repeating = self.save(self.data | dict(ended_at='2024-01-01T00:00:01+00:00'))
        self.data['gpos'][0]['policy_guid'] = '{CCCC}'
        changed = self.save(self.data)
        unknown = self.save(self.data | dict(gpos=[]))
        for before, after, state in [(valid, conflict, 'newly_observed'), (conflict, repeating, 'persisting'),
                                     (conflict, changed, 'changed_evidence'), (conflict, valid, 'no_longer_observed'),
                                     (conflict, unknown, 'unevaluable')]:
            result = discovery.observations(self.path, before, after, 0, 25, 'assessments')
            self.assertEqual([item['status'] for item in result['items']], [state])
        pair = [assessment.evaluate(self.path, key) for key in (valid, conflict)]
        pair[1]['catalogue_version'] += 1
        with patch.object(assessment, 'evaluate', side_effect=pair):
            self.assertEqual(assessment.compare(self.path, valid, conflict)['status'], 'different_catalogue_versions')
        second_user = next(o['id'] for o in self.data['objects'] if o['type'] == 'user' and o['id'] != USER1_GUID)
        other = self.save(self.data | dict(identity_guid=second_user))
        self.assertEqual(assessment.compare(self.path, conflict, other)['status'], 'incomparable')

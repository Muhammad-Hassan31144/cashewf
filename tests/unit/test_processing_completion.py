from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cashewf.application import assessment, discovery
from cashewf.storage import workspace
from test_dashboard import observation, OTHER_GUID
from test_domain_inventory import _read_domain
from admock import standard


class ProcessingCompletion(unittest.TestCase):
    def setUp(self):
        self.db = Path(self.enterContext(TemporaryDirectory())) / 'db'
        workspace.init(self.db)

    def save(self, data, **kwargs):
        run = discovery.save_scan(self.db, data, **kwargs)
        return discovery.run_summary(self.db, run)['dir_id']

    def test_distinct_histories_and_unknown_endpoints(self):
        first = self.save(observation())
        other = self.save(observation(domain_guid=OTHER_GUID))
        second = self.save(observation('Bob', guid=OTHER_GUID))
        records = {s['id']: s for s in discovery.collections(self.db)}
        self.assertTrue(all(r['name_collision'] for r in records.values()))
        self.assertTrue(all(r['relationship_status'] == 'unknown' for r in records.values()))
        self.assertNotEqual(records[first]['domain_key'], records[other]['domain_key'])
        self.assertEqual(records[first]['domain_key'], records[second]['domain_key'])
        self.assertNotEqual(records[first]['identity_guid'], records[second]['identity_guid'])
        for key in (other, second):
            self.assertEqual(assessment.compare(self.db, first, key)['status'], 'incomparable')

    def test_opposite_directions_retained_without_endpoint_inference(self):
        data, _ = _read_domain(standard())
        data['supplied_trusts'] = [dict(target='partner.test', direction='outbound')]
        revision = self.save(data)
        report = discovery.report(self.db, revision)
        refs = report['context']['domain_references']
        self.assertEqual([r['direction'] for r in refs], ['bidirectional', 'outbound'])
        self.assertEqual([r['source'] for r in refs], ['directory', 'operator'])
        for row in refs:
            self.assertEqual(row['resolution'], 'unresolved')
            self.assertEqual(row['revision'], revision)
            self.assertEqual(data[row['field']][row['index']]['target'], row['target'])
        self.assertIn('unresolved', discovery.report_csv(report))
        self.assertEqual(len(report['assessments']['modules']), 2)

    def test_legacy_provenance_and_independent_failure(self):
        data = observation(group=True)
        data['trusts'] = [dict(target='other.test', direction='inbound')]
        data['permission_records'] = [dict(principal=data['identity_guid'], target=data['objects'][1]['id'],
                                          permission='Example', effect=x) for x in ('allow','deny')]
        revision = self.save(data)
        with patch.dict(assessment.OPERATORS, {'max_distinct': lambda *_: 1/0}):
            result = discovery.assessments(self.db, revision)
        self.assertEqual([m['status'] for m in result['modules']], ['failed', 'succeeded'])
        self.assertEqual(result['items'], [])
        report = discovery.report(self.db, revision)
        self.assertEqual(report['context']['domain_references'][0]['source'], 'unknown')
        item, = report['findings']
        self.assertEqual(item['effective_access'], 'unknown')
        self.assertIn('owner', item['review_reason'])
        self.assertIn('ruleset', item['priority_basis'])
        self.assertEqual(len(item['evidence_ids']), 2)

    def test_missing_after_partial_decode_is_unevaluable(self):
        data = observation(group=True)
        data['permission_records'] = [dict(principal=data['identity_guid'], target=data['objects'][1]['id'],
                                          permission='Example', effect=x) for x in ('allow','deny')]
        first = self.save(data)
        data['permission_records'] = []
        second = self.save(data, decoding={'permission_records': {'descriptor': {'unsupported': 1}}})
        self.assertEqual(assessment.compare(self.db, first, second)['items'][0]['status'], 'unevaluable')
        self.assertIn('permissions', discovery.observations(self.db, first, second, 0, 10, 'findings')['missing_inputs'])

    def test_one_missing_effect_under_known_loss_is_not_a_cleared_flag(self):
        record = observation(group=True)
        record['permission_records'] = [dict(principal=record['identity_guid'], target=record['objects'][1]['id'],
                                             permission='Example', effect=x) for x in ('allow', 'deny')]
        first = self.save(record)
        record['permission_records'].pop()
        second = self.save(record, decoding={'permission_records': {'descriptor': {'partially_decoded': 1}}})
        for a, b in ((first, second), (second, first)):
            self.assertEqual(assessment.compare(self.db, a, b)['items'][0]['status'], 'unevaluable')

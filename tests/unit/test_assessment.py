import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cashewf.application import assessment, catalogue, discovery
from cashewf.diff.directory import compare_directory
from cashewf.identities import history
from cashewf.storage import workspace
from test_dashboard import observation


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.db = Path(self.enterContext(TemporaryDirectory())) / 'db'
        workspace.init(self.db)
        self.data = json.loads(Path('src/cashewf/application/membership.json').read_text())
        self.revision = self.save()

    def save(self):
        return workspace.import_payload(self.db, workspace.validate(self.data))

    def test_catalogue_version_and_unsafe_fields(self):
        for change in (dict(version=2), dict(version=True), dict(severity='critical'), dict(confidence='proven'),
                       dict(field='target'), dict(expected=False), dict(operator='eval'), dict(source='unknown'),
                       dict(requires=[]), dict(group_by=['principal']), dict(command='anything')):
            rule, = [r for r in catalogue.controls() if r['id'] == 'permission-effect-consistency']
            rule.update(change)
            with self.assertRaises(catalogue.CatalogueError):
                catalogue.controls(json.dumps(dict(version=1, definitions=[rule])).encode())

    def test_review_is_reproducible_without_selection_or_writes(self):
        original = self.db.read_bytes()
        result = assessment.evaluate(self.db, self.revision)
        self.assertEqual(result, assessment.evaluate(self.db, self.revision))
        self.assertEqual(self.db.read_bytes(), original)
        self.assertEqual(result['modules'][0]['review_count'], 1)
        item, = result['items']
        self.assertTrue(item['review_only'])
        self.assertEqual(item['severity'], 'informational')
        self.assertEqual(item['confidence'], 'direct')
        self.assertEqual(item['values'], ['allow', 'deny'])
        records = [discovery.evidence(self.db, self.revision, key) for key in item['evidence_ids']]
        self.assertCountEqual([r['excerpt'] for r in records], self.data['permission_records'])

    def test_partitioned_by_exact_subject_and_label(self):
        self.data['permission_records'][1]['permission'] = 'Other'
        result = assessment.evaluate(self.db, self.save())
        self.assertEqual(len(result['items']), 2)
        self.assertTrue(all(r['verdict'] == 'satisfied' and not r['review_only'] for r in result['items']))

    def test_absent_empty_and_unavailable_never_pass(self):
        self.data['permission_records'] = []
        for key, expected in [(self.save(), 'not_applicable'),
                              (workspace.import_fixture(self.db, 'examples/demo.json'), 'unknown')]:
            result = assessment.evaluate(self.db, key)
            self.assertEqual(result['items'], [])
            self.assertEqual(result['modules'][0]['verdict'], expected)
        for problem in ['malformed', 'unavailable']:
            data = observation()
            data.update(schema_version=4, permission_records=[], unresolved_permissions=[],
                        diagnostics={'malformed': 0, 'unavailable': 0, 'trust_source': 'not_requested', problem: 1})
            key = workspace.store_revision(self.db, workspace.validate_live(data), data['domain_guid'], 'ldaps_base')
            result = assessment.evaluate(self.db, key)
            self.assertEqual(result['items'], [])
            self.assertEqual(result['modules'][0]['verdict'], 'unable_to_evaluate' if problem == 'malformed' else 'unknown')

    def test_inconsistent_result_is_isolated(self):
        original = assessment._evaluate
        def invalid(*args):
            return {**original(*args), 'evidence_ids': [], 'severity': 'critical'}
        with patch.object(assessment, '_evaluate', invalid):
            result = assessment.evaluate(self.db, self.revision)
            self.assertEqual(result['items'], [])
            self.assertEqual(result['modules'][0]['status'], 'failed')
            self.assertEqual(discovery.objects(self.db, self.revision, 0, 10)['total'], 3)

    def test_corrupt_projection_blocks_saved_and_derived_claims(self):
        run = discovery.analyze(self.db, history.register(self.db, self.revision, ['demo-1']))
        with workspace.connection(self.db) as db:
            db.execute('DROP TRIGGER evidence_records_update')
            db.execute("UPDATE evidence_records SET excerpt='{}' WHERE dir_id=?", (self.revision,))
        for operation, key in [(assessment.evaluate, self.revision), (discovery.findings, run),
                               (discovery.report, self.revision)]:
            with self.assertRaises(RuntimeError):
                operation(self.db, key)

    def test_conflicting_domain_evidence_prevents_correlation(self):
        runs = []
        for n in (1, 2):
            data = observation(second=n)
            data['domain_sid'] = f'S-1-5-21-1-2-{n}'
            runs.append(discovery.save_scan(self.db, data))
        a, b = [s for s in discovery.collections(self.db) if s['source'] == 'ldaps_base']
        self.assertTrue(a['identity_conflict'] and b['identity_conflict'])
        self.assertNotEqual(a['domain_key'], b['domain_key'])
        self.assertFalse(compare_directory(self.db, a['id'], b['id'])['comparable'])
        self.assertEqual(discovery.difference(self.db, *runs)['status'], 'not_comparable')

    def test_only_unresolved_effects_are_unknown(self):
        data = observation()
        data.update(permission_records=[], unresolved_permissions=[
            dict(trustee_sid='S-1-5-21-999', target=data['identity_guid'], permission='Example', effect='allow')])
        revision = workspace.store_revision(self.db, workspace.validate_live(data), data['domain_guid'], 'ldaps_base')
        result = assessment.evaluate(self.db, revision)
        self.assertEqual(result['items'], [])
        self.assertEqual(result['modules'][0]['verdict'], 'unknown')

    def test_missing_operator_and_incomplete_output_are_withheld(self):
        with patch.dict(assessment.OPERATORS, {}, clear=True):
            result = assessment.evaluate(self.db, self.revision)
            self.assertEqual(result['modules'][0]['status'], 'failed')
            self.assertEqual(result['items'], [])
        with patch.object(assessment, '_evaluate', return_value={}):
            result = assessment.evaluate(self.db, self.revision)
            self.assertEqual(result['modules'][0]['status'], 'failed')
            self.assertEqual(result['items'], [])

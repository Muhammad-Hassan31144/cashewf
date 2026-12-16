import concurrent.futures
from contextlib import closing
import csv
from importlib.resources import files
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from cashewf.application import discovery
from cashewf.identities import history
from cashewf.storage import workspace
from cashewf.storage.audit import audit


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'workspace.sqlite3'
        workspace.init(self.path)
        fixture = files('cashewf.application').joinpath('membership.json').read_text()
        self.revision = workspace.import_payload(self.path, workspace.validate(json.loads(fixture)))
        self.selection = history.register(self.path, self.revision, ['demo-1'])

    def test_permission_conflict_and_ruleset_history(self):
        run = discovery.analyze(self.path, self.selection)
        findings = discovery.findings(self.path, run)
        self.assertEqual(findings['total'], 2)
        conflict = discovery.findings(self.path, run, status='unknown')['items'][0]
        self.assertEqual(conflict['observed_effects'], ['allow', 'deny'])
        inspected = discovery.inspect(self.path, run, conflict['id'])
        self.assertEqual({item['dir_id'] for item in inspected['evidence']}, {self.revision})
        self.assertEqual(len(inspected['evidence']), 2)
        rule = discovery.ruleset(self.path, [conflict['target_object_id']])
        revised = discovery.analyze(self.path, self.selection, rule)
        delta = discovery.difference(self.path, run, revised)
        self.assertEqual(delta['changed_dimensions'], ['ruleset_id'])
        self.assertEqual({item['status'] for item in delta['changes']}, {'unchanged', 'interpretation_changed'})
        self.assertFalse(discovery.inspect(self.path, run, conflict['id'])['critical_asset'])
        self.assertTrue(discovery.inspect(self.path, revised, conflict['id'])['critical_asset'])
        exported = discovery.export_run(self.path, run)
        self.assertEqual(len(exported['evidence']), 3)
        self.assertTrue(audit(self.path)['ok'])

    def test_retry_and_selection_changes(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
            runs = list(executor.map(lambda _: discovery.analyze(self.path, self.selection), range(4)))
        self.assertEqual(len(set(runs)), 1)
        self.assertEqual(len(discovery.list_runs(self.path)), 1)
        self.assertEqual(history.load(self.path, 'run'), [
            discovery.run_summary(self.path, runs[0])['membership_run']
        ])
        empty = history.edit(self.path, self.selection, 'remove', 'demo-1')
        run = discovery.analyze(self.path, empty)
        self.assertEqual(discovery.findings(self.path, run)['items'], [])
        delta = discovery.difference(self.path, runs[0], run)
        self.assertEqual(delta['changed_dimensions'], ['identity_id'])
        self.assertEqual({item['status'] for item in delta['changes']}, {'no_longer_relevant'})

    def test_interrupt_during_analysis_publishes_no_run(self):
        with patch.object(discovery, '_permission_findings', side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                discovery.analyze(self.path, self.selection)
        self.assertEqual(history.load(self.path, 'run'), [])
        self.assertEqual(discovery.list_runs(self.path), [])

    def test_failed_publication_rolls_back_both_runs_and_can_retry(self):
        with closing(workspace.connect(self.path)) as db, db:
            db.execute("""
                CREATE TRIGGER fail_analysis BEFORE INSERT ON identity_history
                WHEN NEW.kind = 'analysis' BEGIN SELECT RAISE(ABORT, 'injected'); END
            """)
        with self.assertRaises(sqlite3.IntegrityError):
            discovery.analyze(self.path, self.selection)
        self.assertEqual(history.load(self.path, 'run'), [])
        self.assertEqual(history.load(self.path, 'analysis'), [])
        self.assertEqual(history.load(self.path, 'set'), [self.selection])
        with closing(workspace.connect(self.path)) as db, db:
            db.execute('DROP TRIGGER fail_analysis')
        run = discovery.analyze(self.path, self.selection)
        self.assertEqual(discovery.run_summary(self.path, run)['membership_run'],
                         history.analyze(self.path, self.selection))
        self.assertTrue(audit(self.path)['ok'])

    def test_failed_index_insert_preserves_prior_history(self):
        prior = discovery.analyze(self.path, self.selection)
        empty = history.edit(self.path, self.selection, 'remove', 'demo-1')
        with closing(workspace.connect(self.path)) as db, db:
            db.execute("""
                CREATE TRIGGER fail_index BEFORE INSERT ON analysis_inputs
                BEGIN SELECT RAISE(ABORT, 'injected'); END
            """)
        with self.assertRaises(sqlite3.IntegrityError):
            discovery.analyze(self.path, empty)
        self.assertEqual(history.load(self.path, 'analysis'), [prior])
        self.assertEqual(history.load(self.path, 'run'), [
            discovery.run_summary(self.path, prior)['membership_run']
        ])
        self.assertEqual(discovery.analyze(self.path, self.selection), prior)

    def test_missing_evidence_is_an_error(self):
        run = discovery.analyze(self.path, self.selection)
        finding = discovery.findings(self.path, run, status='unknown')['items'][0]
        with closing(workspace.connect(self.path)) as db, db:
            db.execute('DROP TRIGGER evidence_records_delete')
            db.execute('DELETE FROM evidence_records WHERE id=?', (finding['evidence_ids'][0],))
        with self.assertRaises(RuntimeError):
            discovery.inspect(self.path, run, finding['id'])

    def test_retry_checks_both_stored_records(self):
        run = discovery.analyze(self.path, self.selection)
        membership = discovery.run_summary(self.path, run)['membership_run']
        with closing(workspace.connect(self.path)) as db, db:
            db.execute('DROP TRIGGER history_update')
            for key in (membership, run):
                with self.subTest(key=key):
                    original, = db.execute('SELECT payload FROM identity_history WHERE id=?', (key,)).fetchone()
                    db.execute("UPDATE identity_history SET payload='{}' WHERE id=?", (key,))
                    db.commit()
                    with self.assertRaises(sqlite3.IntegrityError):
                        discovery.analyze(self.path, self.selection)
                    db.execute('UPDATE identity_history SET payload=? WHERE id=?', (original, key))
                    db.commit()
        self.assertEqual(discovery.analyze(self.path, self.selection), run)

    def test_graph_is_rooted_and_bounded(self):
        data = json.loads(files('cashewf.application').joinpath('membership.json').read_text())
        data['objects'].append({'id': 'nested', 'name': 'Nested', 'type': 'group'})
        data['relationships'].append({'source': 'demo-2', 'target': 'nested', 'type': 'member_of'})
        revision = workspace.import_payload(self.path, workspace.validate(data))
        run = discovery.analyze(self.path, history.register(self.path, revision, ['demo-1']))
        origin = discovery.identities(self.path, run)[0]['id']
        graph = discovery.graph(self.path, run, origin, limit=1)
        self.assertEqual(len(graph['nodes']), 2)
        self.assertEqual(graph['edges'][0]['source'], origin)
        self.assertTrue(graph['truncated'])

    def test_unknown_revision_has_no_overview(self):
        with self.assertRaises(ValueError):
            discovery.overview(self.path, '0' * 64)
        with self.assertRaises(ValueError):
            discovery.report(self.path, '0' * 64)

    def test_review_context_type_filter_and_bounded_details(self):
        run = discovery.analyze(self.path, self.selection)
        scan, = discovery.collections(self.path)
        self.assertIsNone(scan['trusts'])
        self.assertIsNone(scan['gpo_links'])
        self.assertIsNone(scan['gpos'])
        overview = discovery.overview(self.path, self.revision)
        self.assertEqual(overview['finding_count'], 2)
        self.assertEqual(overview['counts'], {'group': 1, 'ou': 1, 'user': 1})
        obj, = discovery.objects(self.path, self.revision, 0, 25, 'demo-1', 'user')['items']
        self.assertEqual(discovery.objects(self.path, self.revision, 0, 25, 'demo-1', 'ou')['total'], 0)
        details = discovery.object_detail(self.path, self.revision, obj['id'])
        self.assertEqual(len(details['memberships']), 1)
        self.assertEqual(len(details['findings']), 2)
        with self.assertRaises(ValueError):
            discovery.object_detail(self.path, self.revision, 'missing')
        graph = discovery.graph(self.path, run, obj['id'], permissions=True)
        self.assertEqual([edge['kind'] for edge in graph['edges']], ['member_of', 'permission'])
        self.assertEqual(graph['edges'][1]['effects'], ['allow', 'deny'])
        self.assertEqual(graph['edges'][1]['status'], 'unknown')
        self.assertEqual(len(set(graph['edges'][1]['evidence_ids'])), 2)
        report = discovery.report(self.path, self.revision)
        self.assertEqual(len(report['findings']), 2)
        for finding in report['findings']:
            self.assertEqual(finding['principal_id'], obj['id'])
            self.assertEqual(finding['effective_access'], 'unknown')
        self.assertIn('Read example attribute', discovery.report_csv(report))
        report['objects'][0]['name'] = ' =1+2'
        self.assertIn("' =1+2", discovery.report_csv(report))

    def test_compare_only_categories_supplied_in_both_scans(self):
        older = workspace.import_fixture(self.path, 'examples/membership.json')
        discovery.analyze(self.path, self.selection)
        discovery.analyze(self.path, history.register(self.path, older, ['demo-1']))
        for before, after in [(older, self.revision), (self.revision, older)]:
            diff = discovery.observations(self.path, before, after, 0, 25, 'findings')
            self.assertEqual(diff['missing_inputs'], ['permissions'])
            row, = diff['items']
            self.assertEqual(row['status'].lower(), 'unchanged')
            self.assertIsNone(row['before']['permission'])
            self.assertIsNone(row['after']['permission'])

    def test_export_preserves_context_even_without_objects_or_analysis(self):
        revision = workspace.import_payload(self.path, workspace.validate({
            'schema_version': 1, 'domain': 'demo.invalid', 'objects': [],
        }))
        report = discovery.report(self.path, revision)
        self.assertFalse(report['analysis_available'])
        self.assertEqual(report['objects'], [])
        row, = csv.DictReader(io.StringIO(discovery.report_csv(report)))
        self.assertEqual(row['record'], 'context')
        self.assertEqual(row['analysis_available'], 'False')
        self.assertEqual(row['domain_id'], 'demo.invalid')
        for field in ('membership_records', 'permission_records'):
            self.assertIsNone(report['context'][field])
            self.assertEqual(row[field], 'unavailable')
        self.assertEqual(row['effective_access'], 'unknown')

    def test_missing_analysis_is_not_an_empty_result(self):
        other = workspace.import_fixture(self.path, 'examples/membership.json')
        discovery.analyze(self.path, self.selection)
        self.assertIsNone(discovery.overview(self.path, other)['finding_count'])
        obj = discovery.objects(self.path, other, 0, 1)['items'][0]
        self.assertFalse(discovery.object_detail(self.path, other, obj['id'])['analysis_available'])
        diff = discovery.observations(self.path, other, self.revision, 0, 25, 'findings')
        self.assertTrue(diff['missing_analysis'])
        self.assertEqual(diff['items'], [])

    def test_single_permission_record_does_not_establish_access(self):
        data = json.loads(files('cashewf.application').joinpath('membership.json').read_text())
        data['permission_records'] = data['permission_records'][:1]
        revision = workspace.import_payload(self.path, workspace.validate(data))
        discovery.analyze(self.path, history.register(self.path, revision, ['demo-1']))
        report = discovery.report(self.path, revision)
        finding, = [row for row in report['findings'] if row['permission']]
        self.assertEqual(finding['effects'], ['allow'])
        self.assertEqual(finding['status'], 'observed')
        self.assertEqual(finding['effective_access'], 'unknown')
        rows = csv.DictReader(io.StringIO(discovery.report_csv(report)))
        row, = [item for item in rows if item['permission']]
        self.assertEqual(row['source_id'], finding['principal_id'])
        self.assertEqual(row['target_id'], finding['target_id'])
        self.assertEqual(row['effective_access'], 'unknown')

    def test_diffs_are_on_demand_and_do_not_claim_revocation(self):
        discovery.analyze(self.path, self.selection)
        data = json.loads(files('cashewf.application').joinpath('membership.json').read_text())
        data['permission_records'] = []
        data['relationships'] = []
        later = workspace.import_payload(self.path, workspace.validate(data))
        discovery.analyze(self.path, history.register(self.path, later, ['demo-1']))
        self.assertEqual(discovery.overview(self.path, later)['finding_count'], 0)
        context = discovery.report(self.path, later)['context']
        self.assertEqual((context['membership_records'], context['permission_records']), (0, 0))
        for kind, count in [('memberships', 1), ('findings', 2)]:
            diff = discovery.observations(self.path, self.revision, later, 0, 10, kind)
            self.assertEqual(diff['missing_inputs'], [])
            self.assertEqual(diff['total'], count)
            self.assertEqual({row['status'].lower() for row in diff['items']}, {'not_observed'})
        self.assertEqual(history.load(self.path, 'comparison'), [])

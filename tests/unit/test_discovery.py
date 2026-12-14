import concurrent.futures
from contextlib import closing
from importlib.resources import files
import json
from pathlib import Path
import tempfile
import unittest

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
        empty = history.edit(self.path, self.selection, 'remove', 'demo-1')
        run = discovery.analyze(self.path, empty)
        self.assertEqual(discovery.findings(self.path, run)['items'], [])
        delta = discovery.difference(self.path, runs[0], run)
        self.assertEqual(delta['changed_dimensions'], ['identity_id'])
        self.assertEqual({item['status'] for item in delta['changes']}, {'no_longer_relevant'})

    def test_missing_evidence_is_an_error(self):
        run = discovery.analyze(self.path, self.selection)
        finding = discovery.findings(self.path, run, status='unknown')['items'][0]
        with closing(workspace.connect(self.path)) as db, db:
            db.execute('DROP TRIGGER evidence_records_delete')
            db.execute('DELETE FROM evidence_records WHERE id=?', (finding['evidence_ids'][0],))
        with self.assertRaises(RuntimeError):
            discovery.inspect(self.path, run, finding['id'])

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

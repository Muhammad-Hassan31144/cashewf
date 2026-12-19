from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import unittest

from cashewf.api import server
from cashewf.application import discovery
from cashewf.storage import workspace
from test_dashboard import observation


class OutputCompletion(unittest.TestCase):
    def test_utf8_response_boundary_counts_bytes(self):
        with patch.object(server, 'MAX_RESPONSE', 4):
            output = server._Buffer()
            output.write('€')
            self.assertEqual(len(output.body), 3)
            output.write('x')
            with self.assertRaises(server.ResponseLimit):
                output.write('y')
            self.assertEqual(output.body.decode(), '€x')

    def test_unavailable_attribute_is_not_a_confirmed_edit(self):
        db = Path(self.enterContext(TemporaryDirectory())) / 'db'
        data = observation(group=True)
        first = discovery.run_summary(db, discovery.save_scan(db, data))['dir_id']
        data['objects'][0]['sid'] = 'S-1-5-21-1'
        second = discovery.run_summary(db, discovery.save_scan(db, data))['dir_id']
        rows = discovery.observations(db, first, second, 0, 25)['items']
        item, = [r for r in rows if r['status'] != 'UNCHANGED']
        self.assertEqual(item['status'], 'VISIBILITY_DIFFERS')
        self.assertEqual(item['unavailable_fields'], ['sid'])
        self.assertEqual(item['changed_fields'], [])

    def test_detail_without_analysis_validates_evidence(self):
        db = Path(self.enterContext(TemporaryDirectory())) / 'db'
        workspace.init(db)
        rev = workspace.import_fixture(db, 'examples/membership.json')
        obj = discovery.objects(db, rev, 0, 1)['items'][0]['id']
        with workspace.connection(db) as conn:
            conn.execute('DROP TRIGGER evidence_records_update')
            conn.execute("UPDATE evidence_records SET excerpt='{}'")
        with self.assertRaises(RuntimeError):
            discovery.object_detail(db, rev, obj)

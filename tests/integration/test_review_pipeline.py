"""Exercise revision binding and failure boundaries through real loopback GETs."""
from contextlib import closing
from http.client import HTTPConnection
import json
from pathlib import Path
from runpy import run_path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import patch

from cashewf import limits
from cashewf.api.server import create_server
from cashewf.application import assessment, discovery
from cashewf.storage import workspace


class ReviewPipeline(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / 'review.db'
        run_path('tests/browser/history_fixture.py')['policy_pair'](self.path)
        self.server, self.token = create_server(self.path)
        thread = Thread(target=self.server.serve_forever, kwargs={'poll_interval': .02}, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def get(self, route, status=200):
        with closing(HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)) as conn:
            conn.request('GET', '/api/' + route, headers={'Authorization': 'Bearer ' + self.token})
            reply = conn.getresponse()
            data = json.loads(reply.read())
            self.assertEqual(reply.status, status, data)
            return data

    def test_immutable_policy_review_and_external_endpoints(self):
        original = self.path.read_bytes()
        after, before = [r['id'] for r in self.get('collections')['items']]
        quality = self.get('quality?revision=' + after)
        self.assertEqual(quality['decision'], 'ACCEPTED_WITH_LIMITATIONS')
        self.assertTrue(quality['modules']['policy_links']['eligible'])
        self.assertFalse(quality['modules']['permissions']['eligible'])
        response = self.get('assessments?revision=' + after)
        review, = [row for row in response['items'] if row['review_only']]
        self.assertEqual(review['values'], ['identifier_conflict'])
        for ref in review['evidence_ids']:
            self.assertEqual(self.get(f'evidence?revision={after}&id={ref}')['dir_id'], after)
            self.get(f'evidence?revision={before}&id={ref}', 400)
        gaps = self.get('uncertainties?revision=' + after)
        self.assertIn('unresolved_member_endpoint', {r['reason'] for r in gaps['items']})
        self.get('uncertainties?revision=' + after + '&limit=101', 400)
        page = self.get(f'observations?before={before}&after={after}&kind=assessments&offset=0&limit=25')
        self.assertEqual({item['status'] for item in page['items']}, {'newly_observed', 'unevaluable'})
        self.assertEqual(original, self.path.read_bytes())

    def test_module_failure_and_limits_never_confirm_review(self):
        after = discovery.collections(self.path)[0]['id']
        route = 'assessments?revision=' + after
        with patch.dict(assessment.OPERATORS, {'reference_consistency': lambda *_: 'broken'}):
            data = self.get(route)
            self.assertEqual(data['modules'][1]['status'], 'failed')
            self.assertFalse(data['items'])
        with patch.object(limits, 'MAX_RSS', 1):
            self.assertEqual(self.get(route, 413)['code'], 'CSH-LIMIT-001')
        self.assertEqual(self.get(route)['modules'][1]['review_count'], 1)
        with workspace.connection(self.path) as db:
            db.execute('DROP TRIGGER evidence_records_update')
            db.execute("UPDATE evidence_records SET excerpt='{}' WHERE dir_id=?", (after,))
        self.assertEqual(self.get(route, 500)['code'], 'CSH-ANALYSIS-001')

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

    def test_bounded_neighborhood_and_independent_detail_pages(self):
        n = 140
        data = dict(schema_version=3, domain='demo.invalid', collection={'coverage': 'partial'},
                    objects=[dict(id='u', name='Subject', type='user')] + [
                        dict(id=str(i), name=f'Group {i}', type='group') for i in range(n)],
                    relationships=[dict(source='u', target=str(i), type='member_of') for i in range(n)],
                    permission_records=[])
        revision = workspace.import_payload(self.path, workspace.validate(data))
        run = discovery.analyze(self.path, discovery.history.register(self.path, revision, ['u']))
        origin = self.get('identities?run=' + run)['items'][0]['id']
        route = f'graph?run={run}&origin={origin}&limit=100'
        a, b = self.get(route), self.get(route + '&offset=100')
        self.assertEqual((a['total'], b['total']), (n, n))
        self.assertEqual(len({e['evidence_id'] for e in a['edges'] + b['edges']}), n)
        self.assertTrue(a['truncated'] and b['truncated'])
        focus = b['edges'][0]['target']
        selected = self.get(route + '&focus=' + focus)
        self.assertEqual(selected['edges'], b['edges'][:1])
        self.assertEqual(self.get(route + '&q=Group+139')['total'], 1)
        self.get(route + '&focus=unknown', 400)
        self.get(route + '&offset=9223372036854775808', 400)
        details = self.get(f'object?revision={revision}&id={origin}&membership_offset=100&finding_offset=125')
        self.assertEqual((len(details['memberships']),len(details['findings'])), (40, 15))
        self.assertEqual(details['membership_total'], n)
        ref = details['memberships'][0]['evidence_id']
        self.assertEqual(self.get(f'evidence?revision={revision}&id={ref}')['dir_id'], revision)

    def test_paged_summaries_invalid_response_and_whole_export_limits(self):
        a, b = [self.get(f'collections?limit=1&offset={offset}') for offset in (0, 1)]
        self.assertEqual(a['total'], 2)
        first, second = a['items'][0]['id'], b['items'][0]['id']
        self.assertNotEqual(first, second)
        self.get('collections?limit=0', 400)
        self.get('collections?offset=1&offset=2', 400)
        self.assertEqual(self.get('runs?limit=1')['total'], 2)
        with patch.object(discovery, 'overview', return_value={'effective_access': 'proven'}):
            result = self.get('overview?revision=' + first, 500)
            self.assertNotIn('proven', str(result))
        with patch('cashewf.api.server.MAX_RESPONSE', 200):
            for kind in ('csv', 'json'):
                response = self.get(f'export?revision={first}&format={kind}', 413)
                self.assertNotIn('objects', response)
                self.assertTrue(response['recoverable'])
        report = self.get(f'export?revision={first}&format=json')
        self.assertEqual({r['id'] for r in report['evidence']},
                         {ref for i in report['assessments']['items'] for ref in i['evidence_ids']})
        for kind in ('objects', 'memberships', 'findings'):
            page = self.get(f'observations?before={second}&after={first}&kind={kind}')
            self.assertEqual([row['revision'] for row in page['quality_context']], [second, first])

    def test_attempts_never_become_published_reviews(self):
        from contextlib import redirect_stderr
        from io import StringIO
        from cashewf.cli.main import main
        from cashewf.storage.audit import audit

        original = self.get('collections')['items']
        key = original[0]['id']
        with workspace.connection(self.path) as db:
            saved = json.loads(db.execute('SELECT payload FROM directory_revisions WHERE id=?', (key,)).fetchone()[0])
        invalid = saved | {'identity_guid': 'invalid'}
        args = ['--workspace', str(self.path), '-d', 'lab.invalid', '-u', 'Morgan']
        errors = StringIO()
        with patch('cashewf.cli.main.files'), patch('cashewf.cli.main._password', return_value='synthetic-only'), \
                patch('cashewf.cli.main.serve') as serve, redirect_stderr(errors), \
                patch('cashewf.cli.main.read_observations', side_effect=[invalid, KeyboardInterrupt(), saved]):
            self.assertEqual(main(args), 1)
            self.assertEqual(main(args), 130)
            with patch.object(limits, 'MAX_BYTES', 1):
                self.assertEqual(main(args), 1)
            serve.assert_not_called()
        response = self.get('collections')
        self.assertNotIn('synthetic-only', errors.getvalue() + json.dumps(response))
        self.assertEqual(response['items'], original)
        self.assertEqual([item['category'] for item in response['failures']],
                         ['resource', 'interruption', 'validation'])
        self.assertTrue(all(not r['saved'] and r['reviews'] == 'skipped' and r['retry']
                            for r in response['failures']))
        self.assertTrue(audit(self.path)['ok'])
        self.assertEqual(self.get('assessments?revision=' + key)['modules'][1]['review_count'], 1)

    def test_declared_complete_to_report_and_paginated_history(self):
        fixture = json.loads(Path('src/cashewf/application/membership.json').read_text())
        fixture['collection']['coverage'] = 'complete'
        revision = workspace.import_payload(self.path, workspace.validate(fixture))
        decision = self.get('quality?revision=' + revision)
        self.assertEqual(decision['decision'], 'ACCEPTED')
        self.assertEqual(decision['completeness'], 'complete_within_scope')
        self.assertTrue(decision['modules']['permissions']['eligible'])
        report = self.get(f'export?revision={revision}&format=json')
        self.assertEqual({'schema_version': report['schema_version'], **report['quality']}, decision)
        self.assertEqual(report['assessments']['modules'][0]['review_count'], 1)
        self.assertEqual(report['assessments']['modules'][1]['status'], 'skipped')
        self.assertTrue(report['assessments']['modules'][1]['reason'])
        self.assertEqual(self.get('collections?offset=2&limit=1')['total'], 3)
        with workspace.connection(self.path) as db:
            db.execute('DROP TRIGGER evidence_records_update')
            db.execute("UPDATE evidence_records SET excerpt='{}' WHERE dir_id=?", (revision,))
        ref = report['evidence'][0]['id']
        self.assertEqual(self.get(f'evidence?revision={revision}&id={ref}', 500)['code'], 'CSH-ANALYSIS-001')

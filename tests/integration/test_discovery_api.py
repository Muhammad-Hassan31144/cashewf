from contextlib import closing
import http.client
import json
from pathlib import Path
import tempfile
from contextlib import redirect_stdout
from io import StringIO
import socket
import sys
from unittest.mock import patch
import threading
import unittest

from cashewf.api.server import create_server, serve, DashboardServer
from cashewf.application import discovery
from cashewf.identities import history
from cashewf.storage import workspace


class DiscoveryAPITests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "workspace.sqlite3"
        workspace.init(self.path)
        revision = workspace.import_fixture(self.path, "examples/membership.json")
        self.selection = history.register(self.path, revision, ["demo-1"])

    def test_api_protects_workspace_and_returns_shared_results(self):
        run = discovery.analyze(self.path, self.selection)
        origin = discovery.identities(self.path, run)[0]['id']
        server, token = create_server(self.path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def request(target, headers=None):
            with closing(http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)) as client:
                client.request('GET', target, headers=headers or {})
                response = client.getresponse()
                return response.status, json.loads(response.read())

        auth = {'Authorization': f'Bearer {token}'}
        revision = discovery.collections(self.path)[0]['id']
        scan, = request('/api/collections', auth)[1]['items']
        self.assertEqual(scan['membership_records'], 1)
        self.assertIsNone(scan['permission_records'])
        exported = request(f'/api/export?revision={revision}&format=json', auth)[1]
        self.assertEqual(exported['context']['effective_access'], 'unknown')
        self.assertIsNone(exported['context']['permission_records'])
        objects = f'/api/objects?revision={revision}'
        self.assertEqual(request(objects)[0], 401)
        self.assertEqual(request(objects + '&offset=-1', auth)[0], 400)
        self.assertEqual(request(objects + '&limit=1', auth)[1]['items'],
                         discovery.objects(self.path, revision, 0, 1)['items'])
        self.assertEqual(request(objects + '&q=EXAMPLE+USER', auth)[1]['total'], 1)
        self.assertEqual(request(objects + '&q=one&q=two', auth)[0], 400)
        self.assertEqual(request(objects + '&q=' + 'a' * 257, auth)[0], 400)
        self.assertEqual(request(objects + '&q=%25', auth)[1]['total'], 0)
        self.assertEqual(request('/api/runs?revision=bad', auth)[0], 400)
        self.assertEqual(request(f'/api/runs?revision={revision}', auth)[1]['items'][0]['id'], run)
        self.assertEqual(request(objects + '&type=invalid', auth)[0], 400)
        self.assertEqual(request(objects + '&type=user', auth)[1]['total'], 1)
        for route in ('overview', 'object', 'export'):
            target = f'/api/{route}?revision={revision}'
            if route == 'object':
                target += '&id=' + origin
            if route == 'export':
                target += '&format=json'
            self.assertEqual(request(target)[0], 401)
            self.assertEqual(request(target, auth)[0], 200)
        self.assertEqual(request(f'/api/export?revision={revision}&format=xml', auth)[0], 400)
        self.assertEqual(request(f'/api/object?revision={revision}&id=invalid', auth)[0], 400)
        with closing(http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)) as client:
            client.request('GET', f'/api/export?revision={revision}&format=csv', headers=auth)
            response = client.getresponse()
            self.assertEqual(response.status, 200)
            self.assertIn('text/csv', response.getheader('Content-Type'))
            csv_body = response.read()
            self.assertIn(b'Example User', csv_body)
            self.assertIn(b'unavailable', csv_body)
        compare = f'/api/observations?before={revision}&after={revision}'
        self.assertEqual(request(compare)[0], 401)
        self.assertEqual(request(compare + '&limit=101', auth)[0], 400)
        self.assertEqual(request(compare, auth)[1]['items'][0]['status'], 'UNCHANGED')
        findings = f'/api/findings?run={run}'
        self.assertEqual(request(findings)[0], 401)
        self.assertEqual(request(findings, {**auth, 'Host': 'attacker.invalid'})[0], 403)
        self.assertEqual(request(findings, {**auth, 'Origin': 'http://attacker.invalid'})[0], 403)
        self.assertEqual(request(findings + '&limit=101', auth)[0], 400)
        status, payload = request(findings, auth)
        self.assertEqual(status, 200)
        self.assertEqual(payload['items'], discovery.findings(self.path, run)['items'])
        status, graph = request(f'/api/graph?run={run}&origin={origin}', auth)
        self.assertEqual(status, 200)
        self.assertEqual(len(graph['edges']), 1)
        self.assertEqual(request(f'/api/graph?run={run}&origin=missing', auth)[0], 400)

    def test_occupied_port_uses_a_different_loopback_port(self):
        with socket.socket() as listener, patch.object(DashboardServer, 'serve_forever'), redirect_stdout(StringIO()) as out:
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            port = listener.getsockname()[1]
            serve(self.path, port)
        self.assertTrue(out.getvalue().startswith('http://127.0.0.1:'))
        self.assertNotIn(f':{port}/', out.getvalue())

    @unittest.skipUnless(sys.platform == 'linux', 'Linux local-only reuse')
    def test_second_launch_reuses_same_workspace_without_disk_token(self):
        ready = threading.Event()
        active = []
        def opened(url):
            active.append(url)
            ready.set()

        original = DashboardServer.serve_forever
        servers = []
        def run(server):
            servers.append(server)
            if len(servers) == 1:
                original(server, poll_interval=0.05)

        with patch('cashewf.api.server._open', side_effect=opened), patch.object(
            DashboardServer, 'serve_forever', run
        ), redirect_stdout(StringIO()):
            thread = threading.Thread(target=serve, args=(self.path,), kwargs={'open_browser': True}, daemon=True)
            thread.start()
            try:
                self.assertTrue(ready.wait(3))
                serve(self.path, open_browser=True)
                self.assertEqual(len(servers), 1)
                self.assertTrue(active[0] == active[1])
                self.assertFalse(active[0].split('#session=')[1].encode() in self.path.read_bytes())
            finally:
                if servers:
                    servers[0].shutdown()
                thread.join(timeout=3)

    def test_quality_and_controls_are_scoped_and_read_only(self):
        revision = workspace.import_fixture(self.path, 'src/cashewf/application/membership.json')
        before = self.path.read_bytes()
        server, token = create_server(self.path)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        def get(route, status=200, auth=True):
            with closing(http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)) as client:
                client.request('GET', '/api/' + route, headers={'Authorization': 'Bearer ' + token} if auth else {})
                response = client.getresponse()
                self.assertEqual(response.status, status)
                return json.loads(response.read())

        route = 'assessments?revision=' + revision
        self.assertEqual(get(route, 401, False)['code'], 'CSH-API-401')
        self.assertEqual(get(route + '&limit=101', 400)['phase'], 'output')
        self.assertEqual(get(route + '&limit=0', 400)['category'], 'api')
        self.assertEqual(get(route + '&offset=1')['items'], [])
        with patch('cashewf.api.server.MAX_RESPONSE', 1):
            self.assertEqual(get(route, 413)['code'], 'CSH-API-413')
        with patch('cashewf.application.assessment.verify_projection', side_effect=RuntimeError('private')):
            error = get(route, 500)
            self.assertEqual(error['code'], 'CSH-ANALYSIS-001')
            self.assertNotIn('private', json.dumps(error))
        self.assertEqual(get('quality?revision=' + revision)['decision'], 'ACCEPTED_WITH_LIMITATIONS')
        result = get(route)
        self.assertEqual(result['items'], discovery.assessments(self.path, revision)['items'])
        evidence = result['items'][0]['evidence_ids']
        self.assertEqual(len(evidence), 2)
        for ref in evidence:
            row = get(f'evidence?revision={revision}&id={ref}')
            self.assertEqual(row['dir_id'], revision)
            get(f'evidence?revision={"0"*64}&id={ref}', 400)
        report = get(f'export?revision={revision}&format=json')
        self.assertEqual(report['assessments']['items'], result['items'])
        self.assertIn('permission-effect-consistency', discovery.report_csv(report))
        self.assertEqual(self.path.read_bytes(), before)

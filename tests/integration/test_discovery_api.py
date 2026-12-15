from contextlib import closing
import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest

from cashewf.api.server import create_server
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

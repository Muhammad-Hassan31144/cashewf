import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cashewf.application import catalogue, discovery, quality
from cashewf.cli.main import main
from cashewf.storage import workspace
from cashewf.storage.audit import audit
from admock import BASE, standard
from test_membership_collection import _read
from test_domain_inventory import _read_domain

FIXTURE = 'synthetic_fixture'
LIVE = 'ldaps_base'


class InputTests(unittest.TestCase):
    def setUp(self):
        self.db = Path(self.enterContext(TemporaryDirectory())) / 'test.sqlite3'
        workspace.init(self.db)
        self.data = json.loads(Path('src/cashewf/application/membership.json').read_text())

    def test_closed_catalogue_rejected_before_credentials(self):
        self.assertEqual(len(catalogue.collection()), 8)
        for raw in (b'{"version":1,"version":1,"definitions":[]}', b' ' * 65537,
                    b'[]', b'{"version":true}', b'[' * 2000):
            with self.assertRaises(catalogue.CatalogueError):
                catalogue.collection(raw)
        for change in (dict(depends_on=['objects']), dict(max_records=True), dict(required={'exec':'text'}),
                       dict(normalize='eval'), dict(script='pass'), dict(id='trusts')):
            items = list(catalogue.collection().values())
            items[0].update(change)
            with self.assertRaises(catalogue.CatalogueError):
                catalogue.collection(json.dumps(dict(version=1, definitions=items)).encode())
        with patch.object(catalogue, 'document', side_effect=catalogue.CatalogueError), patch(
                'cashewf.cli.main._password') as prompt, patch('cashewf.cli.main.read_domain') as reader:
            self.assertEqual(main(['-d', 'example.test', '-u', 'user', '--all']), 1)
            prompt.assert_not_called()
            reader.assert_not_called()

    def test_reproducible_complete_partial_and_empty(self):
        self.data['collection']['coverage'] = 'complete'
        self.data['permission_records'] = []
        result = quality.decide(self.data, FIXTURE)
        self.assertEqual(result['decision'], 'ACCEPTED')
        self.assertEqual(result['categories']['permission_records']['state'], 'observed_empty')
        revision = workspace.import_payload(self.db, workspace.validate(self.data))
        self.assertEqual(quality.read(self.db, revision), dict(revision=revision, **result))
        result = quality.decide(json.loads(Path('examples/demo.json').read_text()), FIXTURE)
        self.assertEqual(result['decision'], 'ACCEPTED_WITH_LIMITATIONS')
        self.assertTrue(result['modules']['browse']['eligible'])
        self.assertFalse(result['modules']['permissions']['eligible'])
        self.assertEqual(result['categories']['relationships']['state'], 'unavailable')

    def test_invalid_reference_and_source_cannot_bypass_gate(self):
        original = workspace.import_fixture(self.db, 'examples/demo.json')
        self.data['relationships'][0]['target'] = 'missing'
        result = quality.decide(self.data, FIXTURE)
        self.assertEqual(result['decision'], 'REJECTED')
        self.assertIn('relationships_malformed', result['reasons'])
        for payload, domain in [(json.dumps(self.data, sort_keys=True, separators=(',', ':')), 'demo.invalid'),
                                (workspace.validate(json.loads(Path('examples/demo.json').read_text())), 'wrong')]:
            with self.assertRaises(ValueError):
                workspace.store_revision(self.db, payload, domain, FIXTURE)
        self.assertEqual(workspace.snapshots(self.db), [original])

    def test_partial_descriptors_preserve_objects_and_diagnostics(self):
        entries = standard()
        entries[f'CN=User2,{BASE}']['nTSecurityDescriptor'] = [b'invalid']
        data, _ = _read(entries, [f'CN=User2,{BASE}', f'CN=Group1,{BASE}'], include_permissions=True)
        run = discovery.save_scan(self.db, data)
        revision = discovery.run_summary(self.db, run)['dir_id']
        result = quality.read(self.db, revision)
        self.assertEqual(result['decision'], 'ACCEPTED_WITH_LIMITATIONS')
        self.assertEqual(result['rejected_records'], 1)
        self.assertEqual(result['categories']['permission_records']['state'], 'malformed')
        self.assertEqual(result['categories']['permission_records']['unavailable_records'], 1)
        self.assertEqual(result['categories']['unresolved_memberships']['state'], 'unresolved')
        self.assertFalse(result['modules']['permissions']['eligible'])
        self.assertTrue(result['modules']['membership']['eligible'])
        self.assertTrue(audit(self.db)['ok'])
        self.assertEqual(discovery.collections(self.db)[0]['status'], 'Partial')

    def test_truncated_and_missing_are_never_complete(self):
        data, _ = _read_domain(standard())
        data['inventory']['truncated'] = True
        result = quality.decide(data, LIVE)
        self.assertIn('inventory_truncated', result['reasons'])
        self.assertEqual(result['categories']['permission_records']['state'], 'not_requested')
        discovery.save_scan(self.db, data)
        self.assertEqual(discovery.collections(self.db)[0]['status'], 'Partial')
        data.pop('diagnostics')
        data['schema_version'] = 3
        self.assertEqual(quality.decide(data, LIVE)['categories']['permission_records']['state'], 'missing')
        for change in (dict(identity_guid='bad'), dict(relationships=None), dict(objects=[]),
                       dict(not_observed=[data['objects'][0]['dn']]), dict(inventory=None)):
            self.assertEqual(quality.decide({**data, **change}, LIVE)['decision'], 'REJECTED')

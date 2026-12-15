"""End-to-end local workflow with deterministic directory replies."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from cashewf.application import discovery
from cashewf.auth.login import AuthenticationError
from cashewf.cli.main import main
from cashewf.collection.ldap import CollectionError, read_observations
from cashewf.storage import workspace
from cashewf.storage.audit import audit

DOMAIN = 'lab.test'
BASE = 'DC=lab,DC=test'
DOMAIN_GUID = '10112233-4455-6677-8899-aabbccddeeff'
ACCOUNT_GUID = '20112233-4455-6677-8899-aabbccddeeff'
OTHER_GUID = '30112233-4455-6677-8899-aabbccddeeff'
GROUP = 'CN=Example,' + BASE


def directory(user='Ada', guid=ACCOUNT_GUID, domain_guid=DOMAIN_GUID,
              forest=None, group=False, reported_upn=None):
    connection = Mock(bound=True)
    connection.bind.return_value = True

    def search(dn, query, *, search_scope, attributes, size_limit, time_limit):
        connection.result = {'result': 0}
        if search_scope == 'SUBTREE':
            assert dn == BASE and query == f'(&(objectClass=user)(userPrincipalName={user}@lab.test))'
            assert size_limit == 1 and time_limit == 5
            dn = f'CN={user},' + BASE
            raw = {'objectGUID': [UUID(guid).bytes_le], 'name': [user.encode()],
                   'objectClass': [b'user'], 'userPrincipalName': [reported_upn or f'{user}@lab.test'.encode()]}
        elif dn == '':
            raw = {'defaultNamingContext': [BASE.encode()]}
            if forest:
                raw['rootDomainNamingContext'] = [forest.encode()]
        elif dn == BASE:
            raw = {'objectGUID': [UUID(domain_guid).bytes_le]}
        elif dn == GROUP and group:
            raw = {'objectClass': [b'group'], 'name': [b'Example'],
                   'objectGUID': [UUID('40112233-4455-6677-8899-aabbccddeeff').bytes_le]}
        else:
            assert dn == GROUP
            connection.result = {'result': 32}
            return False
        connection.response = [{'type': 'searchResEntry', 'dn': dn, 'raw_attributes': raw}]
        return True

    connection.search.side_effect = search
    return connection


def observation(user='Ada', guid=ACCOUNT_GUID, domain_guid=DOMAIN_GUID, second=0, **options):
    connection = directory(user, guid, domain_guid, **options)
    try:
        return read_observations(DOMAIN, DOMAIN, user, 'test-only', [GROUP], account_scan=True,
                                 provider=lambda: connection, clock=lambda: f'2026-01-01T01:02:{second:02}+00:00')
    finally:
        connection.unbind.assert_called_once()


class DashboardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / 'cashewf' / 'workspace.sqlite3'
        self.enterContext(patch.dict(os.environ, XDG_DATA_HOME=tmp.name))
        self.serve = self.enterContext(patch('cashewf.cli.main.serve'))
        # CLI-only installations in the Python CI job have no built UI.
        assets = self.enterContext(patch('cashewf.cli.main.files'))
        self.built = assets.return_value.joinpath.return_value.is_file
        self.built.return_value = True
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))

    def test_bare_cli_opens_empty_database_without_authentication(self):
        with patch('cashewf.cli.main._password') as prompt:
            self.assertEqual(main([]), 0)
            self.assertEqual(main([]), 0)
            prompt.assert_not_called()
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(discovery.collections(self.path), [])
        self.serve.assert_called_with(self.path, open_browser=True)

    def test_controller_override_uses_one_bind_and_one_review(self):
        conn = directory()
        host = 'dc.lab.test'

        def read(controller, domain, user, password, dns, **kwargs):
            self.assertEqual((controller, domain, user), (host, DOMAIN, 'Ada'))
            return read_observations(controller, domain, user, password, dns, provider=lambda: conn, **kwargs)

        with patch('cashewf.cli.main._password', return_value='test-only') as prompt, patch(
            'cashewf.cli.main.read_observations', side_effect=read
        ), patch('cashewf.identities.history.review', wraps=discovery.history.review) as review:
            self.assertEqual(main(['-d', DOMAIN, '-u', 'Ada', '--dc', host]), 0, self.err.getvalue())
        prompt.assert_called_once()
        conn.bind.assert_called_once()
        conn.unbind.assert_called_once()
        review.assert_called_once()
        scan, = discovery.collections(self.path)
        self.assertEqual((scan['domain_key'], scan['identity_guid']), (DOMAIN_GUID, ACCOUNT_GUID))
        run, = discovery.list_runs(self.path, scan['id'])
        self.assertEqual(run['trigger'], 'scan')
        self.serve.assert_called_once_with(self.path, open_browser=True)

    def test_search_and_runs_are_scoped_to_one_scan(self):
        first = discovery.save_scan(workspace.managed_path(), observation(group=True))
        discovery.save_scan(self.path, observation('Lin', OTHER_GUID))
        later, earlier = discovery.collections(self.path)
        self.assertEqual([run['id'] for run in discovery.list_runs(self.path, earlier['id'])], [first])
        for query in ('Example', 'GROUP', 'cn=exa', '40112233'):
            with self.subTest(query=query):
                page = discovery.objects(self.path, earlier['id'], 0, 25, query)
                self.assertEqual([item['dn'] for item in page['items']], [GROUP])
                self.assertEqual(discovery.objects(self.path, later['id'], 0, 25, query)['total'], 0)
        self.assertTrue(audit(self.path)['ok'])

    def test_literal_unicode_search_filters_before_pagination(self):
        main([])
        fixture = dict(schema_version=1, domain='demo.invalid', objects=[
            dict(id=str(i), name=f'Example {i:02}', type='user') for i in range(40)
        ])
        fixture['objects'][-1]['name'] = 'Straße_100%'
        revision = workspace.import_payload(self.path, workspace.validate(fixture))
        for query in ('STRASSE', '%', '_', '  strasse_100%  '):
            page = discovery.objects(self.path, revision, 0, 5, query)
            self.assertEqual(page['total'], 1)
            self.assertEqual(page['items'][0]['name'], 'Straße_100%')
        page = discovery.objects(self.path, revision, 25, 25, 'example')
        self.assertEqual((page['total'], len(page['items'])), (39, 14))
        self.assertEqual(discovery.objects(self.path, revision, 0, 25, "' OR 1=1 --")['total'], 0)

    def test_scan_shortcut_saves_observations_and_domain_bound_trust_evidence(self):
        evidence = self.root / 'trusts.json'
        trust = {'target': 'separate.test', 'direction': 'unknown'}
        evidence.write_text(json.dumps(dict(domain_guid=DOMAIN_GUID, trusts=[trust])))
        args = ['-d', DOMAIN, '-u', 'Ada', '--trust-evidence', str(evidence)]
        with patch('cashewf.cli.main._password', return_value='test-only'), patch(
            'cashewf.cli.main.read_observations', side_effect=[
                observation(forest='DC=root,DC=test'), observation(second=1),
                observation(domain_guid=OTHER_GUID),
            ]
        ) as reader:
            self.assertEqual(main(args), 0, self.err.getvalue())
            reader.assert_called_once_with(DOMAIN, DOMAIN, 'Ada', 'test-only', [], account_scan=True)
            self.assertEqual(main(args), 0)
            self.assertEqual(main(args), 2)
        self.assertEqual(self.serve.call_count, 2)
        latest, first = discovery.collections(self.path)
        self.assertEqual(first['domain_key'], latest['domain_key'])
        self.assertEqual(first['identity_guid'], latest['identity_guid'])
        self.assertEqual(first['forest_root'], 'DC=root,DC=test')
        self.assertIsNone(latest['forest_root'])
        self.assertEqual(latest['trusts'], [trust])
        self.assertEqual(len(discovery.list_runs(self.path)), 2)
        self.assertTrue(audit(self.path)['ok'])
        self.assertNotIn(b'test-only', self.path.read_bytes())
        self.assertNotIn('test-only', self.out.getvalue() + self.err.getvalue())

    def test_different_account_visibility_and_same_name_domain_isolation(self):
        main([])
        for record in (observation(group=True), observation(second=1),
                       observation('Lin', OTHER_GUID), observation(domain_guid=OTHER_GUID)):
            discovery.save_scan(self.path, record)
        different, lin, repeat, ada = discovery.collections(self.path)
        self.assertNotEqual(different['domain_key'], ada['domain_key'])
        self.assertEqual(lin['domain_key'], ada['domain_key'])
        self.assertNotEqual(lin['identity_guid'], ada['identity_guid'])
        self.assertEqual(discovery.objects(self.path, ada['id'], 0, 1)['total'], 2)
        with self.assertRaises(ValueError):
            discovery.observations(self.path, ada['id'], different['id'], 0, 10)
        result = discovery.observations(self.path, ada['id'], lin['id'], 0, 10)
        self.assertTrue(result['visibility_only'])
        self.assertEqual({r['status'] for r in result['items']}, {'ONLY_IN_FIRST', 'ONLY_IN_SECOND'})
        result = discovery.observations(self.path, ada['id'], repeat['id'], 0, 10)
        self.assertFalse(result['visibility_only'])
        self.assertEqual({r['status'] for r in result['items']}, {'UNCHANGED', 'NOT_OBSERVED'})

    def test_failed_analysis_rolls_back_scan_and_selection(self):
        main([])
        with patch.object(discovery, 'analyze', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                discovery.save_scan(self.path, observation())
        self.assertEqual(discovery.collections(self.path), [])
        self.assertEqual(discovery.history.load(self.path, 'set'), [])

    def test_missing_ui_or_rejected_bind_stops_without_publishing(self):
        args = ['-d', DOMAIN, '-u', 'Ada']
        with patch('cashewf.cli.main._password', return_value='test-only') as prompt:
            self.built.return_value = False
            self.assertEqual(main(args), 1)
            prompt.assert_not_called()
            self.built.return_value = True
            error = AuthenticationError('CSH-AUTH-002', 'Authentication rejected.')
            with patch('cashewf.cli.main.read_observations', side_effect=error) as reader:
                self.assertEqual(main(args), 1)
                reader.assert_called_once()
        self.assertIn('CSH-AUTH-002', self.err.getvalue())
        self.assertFalse(self.path.exists())
        self.serve.assert_not_called()

    def test_legacy_observation_stays_separate_and_unmodified(self):
        main([])
        record = observation()
        legacy = {key: value for key, value in record.items()
                  if key not in ('domain_guid', 'identity_guid', 'forest_root', 'trusts')}
        legacy['schema_version'] = 1
        first = workspace.store_revision(self.path, workspace.validate_live(legacy), DOMAIN, 'ldaps_base')
        discovery.save_scan(self.path, record)
        current, old = discovery.collections(self.path)
        self.assertEqual(first, old['id'])
        self.assertIsNone(old['identity_guid'])
        self.assertNotEqual(current['domain_key'], old['domain_key'])
        with self.assertRaises(ValueError):
            discovery.observations(self.path, first, current['id'], 0, 10)
        self.assertTrue(audit(self.path)['ok'])

    def test_invalid_login_and_wrong_account_never_publish(self):
        for args in (['-d', DOMAIN], ['-u', 'Ada'], ['-d', DOMAIN, '-u', 'Ada', 'demo']):
            self.assertEqual(main(args), 2)
        with self.assertRaises(CollectionError):
            observation(reported_upn=b'other@lab.test')
        provider = Mock()
        with self.assertRaises(ValueError):
            read_observations(DOMAIN, DOMAIN, '*', 'test-only', [], account_scan=True, provider=provider)
        provider.assert_not_called()
        self.assertFalse(self.path.exists())
        self.serve.assert_not_called()

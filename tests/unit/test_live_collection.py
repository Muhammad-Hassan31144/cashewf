from contextlib import closing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock
from uuid import UUID

from cashewf.application import discovery
from cashewf.auth.login import AuthenticationError, authenticated_connection
from cashewf.collection.ldap import CollectionError, collect
from cashewf.diff.directory import compare_directory
from cashewf.storage import workspace
from cashewf.storage.audit import audit

HOST = 'dc.lab.test'
DOMAIN = 'lab.test'
BASE = 'DC=lab,DC=test'
DN = 'CN=Example,OU=People,DC=lab,DC=test'
MISSING = 'CN=Missing,OU=People,DC=lab,DC=test'
USER_DN = 'CN=User,OU=People,DC=lab,DC=test'
OBJECT_ID = '00112233-4455-6677-8899-aabbccddeeff'
USER_ID = '11112233-4455-6677-8899-aabbccddeeff'
DOMAIN_ID = '22112233-4455-6677-8899-aabbccddeeff'
TIME = '2026-01-02T03:04:05+00:00'


class LiveCollectionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'workspace.sqlite3'
        workspace.init(self.path)

    def connection(self, *, domain_context=b'DC=lab,DC=test', fault=None):
        conn = Mock(bound=True)
        conn.bind.return_value = True

        def search(dn, query, *, search_scope, attributes, **limits):
            conn.result = {'result': 0}
            if fault and dn != '':
                raise fault
            if dn == '':
                self.assertEqual(search_scope, 'BASE')
                raw = {'defaultNamingContext': [domain_context],
                       'rootDomainNamingContext': [b'DC=lab,DC=test']}
            elif search_scope == 'SUBTREE':
                self.assertEqual((dn, query), (BASE, '(&(objectClass=user)(userPrincipalName=user@lab.test))'))
                raw = {'objectGUID': [UUID(USER_ID).bytes_le], 'objectClass': [b'user'],
                       'name': [b'User'], 'userPrincipalName': [b'user@lab.test'],
                       'objectSid': [b'S-1-5-21-1-2-3-1105']}
                dn = USER_DN
            elif dn == MISSING:
                conn.result = {'result': 32}
                return False
            elif dn == DN:
                raw = {'objectGUID': [UUID(OBJECT_ID).bytes_le],
                       'objectClass': [b'person', b'user'], 'name': [b'Example'],
                       'objectSid': [b'S-1-5-21-1-2-3-1106'],
                       'memberOf': [b'CN=Group,DC=lab,DC=test']}
            elif dn == BASE:
                raw = {'objectGUID': [UUID(DOMAIN_ID).bytes_le],
                       'objectSid': [b'S-1-5-21-1-2-3']}
            else:
                self.fail(f'unexpected read: {dn}')
            conn.response = [{'type': 'searchResEntry', 'dn': dn, 'raw_attributes': raw}]
            return True

        conn.search.side_effect = search
        return conn

    def collect(self, provider, dns):
        return collect(self.path, HOST, DOMAIN, 'user@lab.test', 'test-only', dns,
                       provider=provider, clock=lambda: TIME)

    def test_bounded_collection_persists_evidence_and_scope(self):
        conn = self.connection()
        result = self.collect(lambda: conn, [DN, MISSING])
        self.assertEqual(result['not_observed'], [MISSING])
        observed = {item['id'] for item in result['objects']}
        self.assertIn(OBJECT_ID, observed)
        self.assertIn(USER_ID, observed)
        self.assertEqual(result['coverage'], 'partial')
        conn.bind.assert_called_once()
        conn.unbind.assert_called_once()
        with closing(workspace.connect(self.path)) as db:
            evidence_id = db.execute('SELECT evidence_id FROM ad_objects WHERE dir_id=? AND object_id=?',
                                     (result['id'], OBJECT_ID)).fetchone()[0]
        record = discovery.evidence(self.path, result['id'], evidence_id)
        self.assertEqual(record['source'], 'ldaps_base')
        self.assertEqual(record['excerpt']['dn'], DN)
        self.assertTrue(audit(self.path)['ok'])
        other = self.collect(lambda: self.connection(), [DN])
        self.assertFalse(compare_directory(self.path, result['id'], other['id'])['comparable'])

    def test_out_of_scope_rejected_before_authentication(self):
        provider = Mock()
        with self.assertRaises(ValueError):
            self.collect(provider, ['CN=Other,DC=elsewhere,DC=test'])
        provider.assert_not_called()

    def test_domain_mismatch_and_transport_failure_leave_workspace_unchanged(self):
        for conn in (self.connection(domain_context=b'DC=wrong,DC=test'),
                     self.connection(fault=OSError('test-only'))):
            with self.subTest(connection=conn):
                with self.assertRaises(CollectionError) as error:
                    self.collect(lambda: conn, [DN])
                self.assertNotIn('test-only', str(error.exception))
                conn.unbind.assert_called_once()
                self.assertEqual(workspace.snapshots(self.path), [])

    def test_session_unbinds_on_interrupt_and_never_yields_on_rejection(self):
        conn = self.connection()
        with self.assertRaises(KeyboardInterrupt):
            with authenticated_connection(HOST, 'user', 'test-only', provider=lambda: conn) as active:
                self.assertIs(active, conn)
                conn.unbind.assert_not_called()
                raise KeyboardInterrupt()
        conn.unbind.assert_called_once()
        conn = self.connection()
        conn.bind.return_value = False
        conn.result = {'result': 49}
        with self.assertRaises(AuthenticationError):
            with authenticated_connection(HOST, 'user', 'test-only', provider=lambda: conn):
                self.fail('Rejected session must never be yielded')
        conn.unbind.assert_called_once()

    def test_denied_read_and_timeout_do_not_publish_or_leak(self):
        for code, reason in [('CSH-LDAP-005', 'denied'), ('CSH-LDAP-002', 'timed out')]:
            conn = self.connection()
            if reason == 'denied':
                conn.search.side_effect = None
                conn.search.return_value = False
                conn.result = {'result': 50, 'message': 'test-only'}
            else:
                conn.search.side_effect = TimeoutError('test-only')
            with self.assertRaises(CollectionError) as exc:
                self.collect(lambda: conn, [DN])
            self.assertEqual(exc.exception.code, code)
            self.assertIn(reason, str(exc.exception))
            self.assertNotIn('test-only', str(exc.exception))
            conn.unbind.assert_called_once()
            self.assertEqual(workspace.snapshots(self.path), [])

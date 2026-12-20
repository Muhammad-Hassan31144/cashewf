"""Exercise the real LDAP provider against a synthetic local TLS peer."""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cashewf.auth.login import login


@unittest.skipUnless(importlib.util.find_spec('ldap3') and shutil.which('openssl'),
                     'requires the live extra and openssl')
class LDAPSProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.key = Path(directory.name) / 'key.pem'
        cls.cert = Path(directory.name) / 'cert.pem'
        subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
             '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
             '-keyout', str(cls.key), '-out', str(cls.cert)],
            check=True, capture_output=True, timeout=15,
        )

    def connect(self, hostname: str, *, trust: bool, tls_name: str | None = None, accept=False) -> tuple[str, list[str]]:
        import ldap3
        from ldap3.protocol.rfc4511 import LDAPMessage
        from pyasn1.codec.ber import decoder, encoder

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)

        def peer(listener: socket.socket) -> list[str]:
            accepted, _ = listener.accept()
            operations = []
            with accepted:
                accepted.settimeout(5)
                try:
                    with context.wrap_socket(accepted, server_side=True) as tls:
                        with tls.makefile('rb') as stream:
                            while header := stream.read(2):
                                length = header[1]
                                if length & 0x80:
                                    extended = stream.read(length & 0x7f)
                                    length = int.from_bytes(extended, 'big')
                                    header += extended
                                message, remaining = decoder.decode(
                                    header + stream.read(length), asn1Spec=LDAPMessage()
                                )
                                self.assertFalse(remaining)
                                operation = message['protocolOp'].getName()
                                operations.append(operation)
                                if operation == 'unbindRequest':
                                    break
                                self.assertEqual(operation, 'bindRequest')
                                response = LDAPMessage()
                                response['messageID'] = message['messageID']
                                bind = response['protocolOp']['bindResponse']
                                bind['resultCode'] = 0 if accept else 49
                                bind['matchedDN'] = ''
                                bind['diagnosticMessage'] = 'synthetic rejection'
                                tls.sendall(encoder.encode(response))
                except (ssl.SSLError, ConnectionResetError):
                    # An untrusted peer can be dropped during the handshake.
                    if operations:
                        raise
            return operations

        real_server = ldap3.Server
        with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as executor:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            listener.settimeout(5)

            def server(host, **kwargs):
                self.assertEqual(kwargs.pop('port'), 636)
                self.assertTrue(kwargs['use_ssl'])
                return real_server(host, port=listener.getsockname()[1], mode=ldap3.IP_V4_ONLY, **kwargs)

            observed = executor.submit(peer, listener)
            env = {'SSL_CERT_FILE': str(self.cert)} if trust else {}
            with patch('ldap3.Server', side_effect=server), patch.dict(os.environ, env):
                outcome = login(hostname, 'synthetic-user', 'synthetic-password',
                                tls_name=tls_name)
            operations = observed.result(timeout=10)
        self.assertIs(outcome.ok, accept)
        self.assertNotIn('synthetic', repr(outcome))
        return outcome.code, operations

    def test_successful_verified_bind_closes_connection(self):
        self.assertEqual(self.connect('localhost', trust=True, accept=True),
                         ('CSH-AUTH-000', ['bindRequest', 'unbindRequest']))

    def test_trusted_endpoint_sends_one_bind_and_unbind_after_rejection(self):
        self.assertEqual(
            self.connect('localhost', trust=True),
            ('CSH-AUTH-002', ['bindRequest', 'unbindRequest']),
        )

    def test_untrusted_certificate_prevents_ldap_bind(self):
        self.assertEqual(self.connect('localhost', trust=False), ('CSH-AUTH-004', []))

    def test_hostname_mismatch_prevents_ldap_bind(self):
        self.assertEqual(self.connect('127.0.0.1', trust=True), ('CSH-AUTH-004', []))

    def test_ip_override_uses_supplied_certificate_name(self):
        self.assertEqual(
            self.connect('127.0.0.1', trust=True, tls_name='localhost'),
            ('CSH-AUTH-002', ['bindRequest', 'unbindRequest']),
        )

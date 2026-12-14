"""One-shot, TLS-verified LDAP authentication; no persisted credentials."""
from dataclasses import dataclass
import ssl

@dataclass(frozen=True)
class LoginResult:
    ok: bool
    code: str
    message: str


def login(host, principal, password, *, provider=None):
    if not host or not principal or not password or any(c.isspace() for c in host) or any(c in host for c in '/:@'):
        return LoginResult(False, 'CSH-INPUT-001', 'Invalid connection input.')
    if provider is None:
        try:
            from ldap3 import Server, Connection, Tls, NONE
            from ldap3.core.exceptions import LDAPException
        except ImportError:
            return LoginResult(False, 'CSH-AUTH-001', 'LDAP dependency unavailable.')
        def provider():
            server = Server(host, port=636, use_ssl=True, tls=Tls(validate=ssl.CERT_REQUIRED, valid_names=[host]), get_info=NONE, connect_timeout=5)
            return Connection(server, user=principal, password=password, receive_timeout=5, auto_referrals=False, raise_exceptions=False)
        errors = (LDAPException, OSError)
    else:
        errors = (OSError,)
    conn = None
    try:
        conn = provider()
        if conn.bind() and conn.bound:
            return LoginResult(True, 'CSH-AUTH-000', 'Authentication successful.')
        if (conn.result or {}).get('result') == 49:
            return LoginResult(False, 'CSH-AUTH-002', 'Authentication rejected.')
        return LoginResult(False, 'CSH-AUTH-003', 'LDAP bind failed.')
    except errors:
        return LoginResult(False, 'CSH-AUTH-004', 'Secure LDAP connection failed.')
    finally:
        if conn is not None:
            try:
                conn.unbind()
            except errors:
                pass

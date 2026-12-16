"""TLS-verified LDAP authentication with a process-local connection lifetime."""
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import socket
import ssl
from typing import Any


@dataclass(frozen=True)
class LoginResult:
    ok: bool
    code: str
    message: str


class AuthenticationError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.result = LoginResult(False, code, message)


@contextmanager
def authenticated_connection(
    host: str, principal: str, password: str, *, provider: Callable[[], Any] | None = None,
    tls_name: str | None = None,
) -> Iterator[Any]:
    """Yield a verified connection and unbind on every exit from the context.

    ``host`` may be a controller hostname or an explicit IP address. When it is
    an IP, ``tls_name`` supplies the DNS name checked against the certificate;
    without it the certificate must contain an IP subject alternative name.
    """
    if (
        not host or not principal or not password
        or any(c.isspace() or ord(c) < 32 for c in host)
        or any(c in host for c in '/:@')
        or (tls_name is not None and (
            not tls_name or any(c.isspace() or ord(c) < 32 for c in tls_name)
            or any(c in tls_name for c in '/:@')))
    ):
        raise AuthenticationError('CSH-INPUT-001', 'Invalid connection input.')
    server_name = tls_name or host

    errors: tuple[type[Exception], ...] = (OSError,)
    if provider is None:
        try:
            from ldap3 import Connection, NONE, Server, Tls
            from ldap3.core.exceptions import LDAPException
        except ImportError:
            raise AuthenticationError('CSH-AUTH-001', 'Install Cashewf with the live extra to enable LDAPS.') from None
        errors = (LDAPException, OSError)

        class VerifiedTLS(Tls):
            def wrap_socket(self, connection, do_handshake=False):
                # Check both the certificate chain and hostname during the
                # handshake, so a failed check closes the socket before bind.
                context = ssl.create_default_context()
                connection.socket = context.wrap_socket(
                    connection.socket, server_hostname=server_name,
                    do_handshake_on_connect=do_handshake,
                )

        def provider():
            server = Server(
                host, port=636, use_ssl=True, get_info=NONE, connect_timeout=5,
                tls=VerifiedTLS(validate=ssl.CERT_REQUIRED, sni=server_name),
            )
            return Connection(
                server, user=principal, password=password, receive_timeout=5,
                auto_referrals=False, raise_exceptions=False, read_only=True,
            )

    connection = None
    try:
        try:
            connection = provider()
            accepted = connection.bind() and connection.bound
        except errors as exc:
            # Providers can wrap socket errors. Never expose server diagnostics.
            if isinstance(exc, socket.gaierror):
                message = 'DNS resolution failed. Check the controller hostname and local DNS.'
            elif isinstance(exc, TimeoutError):
                message = 'Connection timed out. Check controller reachability.'
            elif isinstance(exc, ssl.SSLError):
                message = 'TLS verification failed. Check the controller certificate and trusted CA.'
            else:
                message = 'LDAPS unavailable. Check DNS, connectivity and the TLS certificate for this host.'
            raise AuthenticationError('CSH-AUTH-004', message) from None
        if not accepted:
            result = (connection.result or {}).get('result')
            if result == 49:
                raise AuthenticationError('CSH-AUTH-002', 'Authentication rejected. Check the account and password.')
            if result in (7, 8, 13):
                raise AuthenticationError('CSH-AUTH-003', 'The server requires a different authentication or signing policy.')
            raise AuthenticationError('CSH-AUTH-003', 'LDAP bind failed. Check the server authentication policy.')
        yield connection
    finally:
        if connection is not None:
            try:
                connection.unbind()
            except errors:
                pass
            finally:
                transport = getattr(connection, 'socket', None)
                if isinstance(transport, socket.socket):
                    try:
                        transport.close()
                    except OSError:
                        pass


def login(
    host: str, principal: str, password: str, *, provider: Callable[[], Any] | None = None,
    tls_name: str | None = None,
) -> LoginResult:
    try:
        with authenticated_connection(host, principal, password, provider=provider,
                                      tls_name=tls_name):
            return LoginResult(True, 'CSH-AUTH-000', 'Authentication successful.')
    except AuthenticationError as exc:
        return exc.result

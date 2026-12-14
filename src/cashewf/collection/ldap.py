"""Read explicitly selected AD objects over the authenticated LDAPS connection."""
from collections.abc import Callable
from datetime import UTC, datetime
import re
from pathlib import Path
from typing import Any
from uuid import UUID

from cashewf.auth.login import AuthenticationError, authenticated_connection
from cashewf.storage import workspace

DNS_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.IGNORECASE | re.ASCII)
RDN = re.compile(r'(?:CN|OU)=[^,=+;<>"\\\x00-\x1f\x7f]{1,256}', re.IGNORECASE)
TYPES = ('computer', 'group', 'organizationalunit', 'user')


class CollectionError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _scope(host: str, domain: str, dns: list[str]) -> tuple[str, list[str]]:
    labels = domain.split('.')
    if len(labels) < 2 or len(domain) > 253 or not all(DNS_LABEL.fullmatch(label) for label in labels):
        raise ValueError('invalid domain')
    if (not host.casefold().endswith('.' + domain.casefold())
            or not all(DNS_LABEL.fullmatch(label) for label in host.split('.'))):
        raise ValueError('controller must be a hostname in the selected domain')
    base = ','.join(f'DC={label}' for label in labels)
    suffix = ',' + base.casefold()
    if not 1 <= len(dns) <= 20 or len(dns) != len({dn.casefold() for dn in dns}):
        raise ValueError('invalid object selection')
    for dn in dns:
        if (not dn.casefold().endswith(suffix)
                or len(dn) > 2048
                or not all(RDN.fullmatch(part) for part in dn[:-len(suffix)].split(','))):
            raise ValueError('invalid or out-of-scope object DN')
    return base, sorted(dns, key=str.casefold)


def _read(connection: Any, dn: str, attributes: list[str]) -> dict | None:
    ok = connection.search(dn, '(objectClass=*)', search_scope='BASE', attributes=attributes,
                           size_limit=1, time_limit=5)
    result = (connection.result or {}).get('result')
    if result == 32:
        return None
    if not ok or result != 0:
        raise CollectionError('CSH-LDAP-002', 'Directory read failed.')
    response = connection.response
    if (not isinstance(response, list) or len(response) != 1 or not isinstance(response[0], dict)
            or response[0].get('type') != 'searchResEntry'):
        raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.')
    return response[0]


def _observation(dn: str, entry: dict, observed_at: str) -> dict:
    try:
        if entry['dn'].casefold() != dn.casefold():
            raise ValueError('unexpected DN')
        attributes = {name.casefold(): values for name, values in entry['raw_attributes'].items()}
        [raw_guid] = attributes['objectguid']
        [raw_name] = attributes['name']
        classes = {value.decode('ascii').casefold() for value in attributes['objectclass']}
        kind = next(kind for kind in TYPES if kind in classes)
        return {
            'id': str(UUID(bytes_le=raw_guid)), 'dn': entry['dn'],
            'name': raw_name.decode('utf-8'), 'type': 'ou' if kind == 'organizationalunit' else kind,
            'observed_at': observed_at,
        }
    except (KeyError, StopIteration, ValueError, TypeError, AttributeError):
        raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.') from None


def collect(
    path: str | Path, host: str, domain: str, principal: str, password: str,
    object_dns: list[str], *, provider: Callable[[], Any] | None = None,
    clock: Callable[[], str] = _now,
) -> dict:
    base, selected = _scope(host, domain, object_dns)
    started_at = clock()
    errors: tuple[type[Exception], ...] = (OSError,)
    if provider is None:
        try:
            from ldap3.core.exceptions import LDAPException
        except ImportError:
            raise AuthenticationError('CSH-AUTH-001', 'LDAP dependency unavailable.') from None
        errors = (OSError, LDAPException)
    try:
        with authenticated_connection(host, principal, password, provider=provider) as connection:
            root = _read(connection, '', ['defaultNamingContext'])
            try:
                raw = {} if root is None else {
                    key.casefold(): value for key, value in root['raw_attributes'].items()
                }
                contexts = [context.lower() for context in raw.get('defaultnamingcontext', [])]
            except (KeyError, TypeError, AttributeError):
                raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.') from None
            if contexts != [base.lower().encode('ascii')]:
                raise CollectionError('CSH-LDAP-001', 'Directory domain does not match the selected scope.')
            records = []
            missing = []
            for dn in selected:
                entry = _read(connection, dn, ['objectGUID', 'objectClass', 'name'])
                if entry is None:
                    missing.append(dn)
                else:
                    records.append(_observation(dn, entry, clock()))
    except errors:
        raise CollectionError('CSH-LDAP-002', 'Secure directory read failed.') from None

    payload = workspace.validate_live({
        'schema_version': 1, 'domain': domain.casefold(), 'controller': host.casefold(),
        'started_at': started_at, 'ended_at': clock(), 'scope': selected,
        'not_observed': missing, 'objects': records,
    })
    revision = workspace.store_revision(path, payload, domain.casefold(), 'ldaps_base')
    return {'id': revision, 'objects': records, 'not_observed': missing, 'coverage': 'partial'}

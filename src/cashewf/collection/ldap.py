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


def _scope(host: str, domain: str, dns: list[str], *, account_scan: bool = False) -> tuple[str, list[str]]:
    labels = domain.split('.')
    if len(labels) < 2 or len(domain) > 253 or not all(DNS_LABEL.fullmatch(label) for label in labels):
        raise ValueError('invalid domain')
    domain_host = account_scan and host.casefold() == domain.casefold()
    if (not (domain_host or host.casefold().endswith('.' + domain.casefold()))
            or not all(DNS_LABEL.fullmatch(label) for label in host.split('.'))):
        raise ValueError('controller must be a hostname in the selected domain')
    base = ','.join(f'DC={label}' for label in labels)
    suffix = ',' + base.casefold()
    count = len(dns) + int(account_scan)
    if not 1 <= count <= 20 or len(dns) != len({dn.casefold() for dn in dns}):
        raise ValueError('invalid object selection')
    for dn in dns:
        if (not dn.casefold().endswith(suffix)
                or len(dn) > 2048
                or not all(RDN.fullmatch(part) for part in dn[:-len(suffix)].split(','))):
            raise ValueError('invalid or out-of-scope object DN')
    return base, sorted(dns, key=str.casefold)


def _read(connection: Any, dn: str, attributes: list[str], *, account: str | None = None) -> dict | None:
    query = '(objectClass=*)'
    scope = 'BASE'
    if account is not None:
        # Only resolve the exact UPN used for this authenticated session.
        if any(char in account for char in '*()\\\x00'):
            raise ValueError('invalid account')
        query = f'(&(objectClass=user)(userPrincipalName={account}))'
        scope = 'SUBTREE'
    ok = connection.search(dn, query, search_scope=scope, attributes=attributes,
                           size_limit=1, time_limit=5)
    result = (connection.result or {}).get('result')
    if result == 32:
        return None
    if not ok or result != 0:
        raise CollectionError('CSH-LDAP-002', 'Directory read failed.')
    response = connection.response
    if account and isinstance(response, list):
        # AD can return continuation references. Never follow them.
        response = [item for item in response if not isinstance(item, dict) or item.get('type') != 'searchResRef']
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


def _account_context(connection: Any, base: str, principal: str, clock: Callable[[], str]) -> tuple:
    domain_entry = _read(connection, base, ['objectGUID'])
    entry = _read(connection, base, ['objectGUID', 'objectClass', 'name', 'userPrincipalName'],
                  account=principal)
    try:
        if not domain_entry or not entry or domain_entry['dn'].casefold() != base.casefold():
            raise ValueError
        domain_attrs = {k.casefold(): v for k, v in domain_entry['raw_attributes'].items()}
        account_attrs = {k.casefold(): v for k, v in entry['raw_attributes'].items()}
        [domain_guid] = domain_attrs['objectguid']
        [upn] = account_attrs['userprincipalname']
        user = _observation(entry['dn'], entry, clock())
        if (user['type'] != 'user' or not user['dn'].casefold().endswith(',' + base.casefold())
                or upn.decode().casefold() != principal.casefold()):
            raise ValueError
        return str(UUID(bytes_le=domain_guid)), user
    except (KeyError, ValueError, TypeError, AttributeError):
        raise CollectionError('CSH-LDAP-004', 'Cannot verify the domain or signed-in account.') from None


def read_observations(
    host: str, domain: str, principal: str, password: str,
    object_dns: list[str], *, account_scan: bool = False, provider: Callable[[], Any] | None = None,
    clock: Callable[[], str] = _now,
) -> dict:
    base, selected = _scope(host, domain, object_dns, account_scan=account_scan)
    if account_scan:
        if '@' not in principal:
            principal = f'{principal}@{domain}'
        if (not re.fullmatch(r'[^@\s*()\\\x00]+@[^@\s*()\\\x00]+', principal)
                or principal.split('@')[1].casefold() != domain.casefold()):
            raise ValueError('invalid login')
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
            attributes = ['defaultNamingContext']
            if account_scan:
                attributes.append('rootDomainNamingContext')
            root = _read(connection, '', attributes)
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
            metadata = {}
            if account_scan:
                domain_guid, user = _account_context(connection, base, principal, clock)
                forest = raw.get('rootdomainnamingcontext', [])
                if (not isinstance(forest, list) or len(forest) > 1
                        or (forest and (not isinstance(forest[0], bytes) or not forest[0].isascii()))):
                    raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.')
                metadata = dict(domain_guid=domain_guid, identity_guid=user['id'],
                                forest_root=forest[0].decode() if forest else None, trusts=[])
                records.append(user)
                selected = [dn for dn in selected if dn.casefold() != user['dn'].casefold()]
            for dn in selected:
                entry = _read(connection, dn, ['objectGUID', 'objectClass', 'name'])
                if entry is None:
                    missing.append(dn)
                else:
                    records.append(_observation(dn, entry, clock()))
    except errors:
        raise CollectionError('CSH-LDAP-002', 'Secure directory read failed.') from None

    if account_scan:
        selected.insert(0, user['dn'])
    return {
        'schema_version': 2 if account_scan else 1, 'domain': domain.casefold(),
        'controller': host.casefold(), 'started_at': started_at, 'ended_at': clock(),
        'scope': selected, 'not_observed': missing, 'objects': records, **metadata,
    }


def collect(
    path: str | Path, host: str, domain: str, principal: str, password: str,
    object_dns: list[str], *, provider: Callable[[], Any] | None = None,
    clock: Callable[[], str] = _now,
) -> dict:
    data = read_observations(host, domain, principal, password, object_dns, provider=provider, clock=clock)
    revision = workspace.store_revision(path, workspace.validate_live(data), data['domain'], 'ldaps_base')
    return {'id': revision, 'objects': data['objects'], 'not_observed': data['not_observed'], 'coverage': 'partial'}

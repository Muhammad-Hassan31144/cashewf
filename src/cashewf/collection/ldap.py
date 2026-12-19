"""Read explicitly authorized AD objects over the authenticated LDAPS connection."""
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
import ipaddress
import os
from pathlib import Path
import re
import socket
import struct
from typing import Any
from uuid import UUID

from cashewf import limits
from cashewf.application.catalogue import check_output, collection
from cashewf.auth.login import AuthenticationError, authenticated_connection
from cashewf.context import controller_host as _controller_host, validate_domain
from cashewf.storage import workspace

RDN = re.compile(r'(?:CN|OU)=[^,=+;<>"\\\x00-\x1f\x7f]{1,256}', re.IGNORECASE)
TYPES = ('computer', 'container', 'group', 'organizationalunit', 'user')
GPO_CLASS = 'grouppolicycontainer'
GPLINK = re.compile(r'LDAP://([^;]+);', re.IGNORECASE)
POLICY_CN = re.compile(r'CN=(\{[^}]+\})', re.IGNORECASE)
UPN = re.compile(r'[^@\s*()\\\x00]+@[^@\s*()\\\x00]+')
SID_VALUE = re.compile(r'S-\d+-\d+(?:-\d+)+')
PAGED = '1.2.840.113556.1.4.319'
SD_FLAGS = '1.2.840.113556.1.4.801'
INVENTORY_FILTER = (
    '(|(objectClass=user)(objectClass=group)(objectClass=computer)'
    '(objectClass=organizationalUnit)(objectClass=container)'
    '(objectClass=groupPolicyContainer)(objectClass=domainDNS)(objectClass=builtinDomain))'
)
INVENTORY_ATTRIBUTES = [
    'objectGUID', 'objectClass', 'name', 'distinguishedName', 'objectSid',
    'sAMAccountName', 'userPrincipalName', 'member', 'memberOf', 'primaryGroupID',
    'gPLink', 'gPCFileSysPath', 'displayName',
]
TRUST_ATTRIBUTES = ['trustPartner', 'trustDirection', 'trustType', 'trustAttributes']
DIRECTIONS = {1: 'inbound', 2: 'outbound', 3: 'bidirectional'}
# Access-mask bits worth naming in evidence. Unnamed bits stay in the mask.
RIGHTS = (
    (0x10000000, 'GenericAll'), (0x40000000, 'GenericWrite'),
    (0x80000000, 'GenericRead'), (0x20000000, 'GenericExecute'),
    (0x00040000, 'WriteDacl'), (0x00080000, 'WriteOwner'),
    (0x00010000, 'Delete'), (0x00020000, 'ReadControl'),
    (0x00000010, 'ReadProperty'), (0x00000020, 'WriteProperty'),
    (0x00000100, 'ExtendedRight'), (0x00000004, 'ListChildren'),
)
KNOWN_RIGHTS = sum(bit for bit, _ in RIGHTS)


class CollectionError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


_decoding = ContextVar('cashewf_decode_counts', default=None)


@contextmanager
def capture_decoding():
    """Keep value-free, operation-local diagnostics separate from versioned payloads."""
    counts = {}
    token = _decoding.set(counts)
    try:
        yield counts
    finally:
        _decoding.reset(token)


def _note(category, field, state):
    counts = _decoding.get()
    if counts is not None:
        totals = counts.setdefault(category, {}).setdefault(field, {})
        totals[state] = totals.get(state, 0) + 1


def _optional(raw, name, category, field, decode):
    values = raw.get(name)
    result = None
    if name not in raw:
        state = 'not_returned'
    elif values is None:
        state = 'unavailable'
    elif not isinstance(values, (list, tuple)) or len(values) > 1:
        state = 'malformed'
    elif not values:
        state = 'observed_empty'
    else:
        try:
            result = decode(values[0])
        except (TypeError, ValueError, AttributeError):
            state = 'malformed'
        else:
            state = 'decoded' if result is not None else 'malformed'
    _note(category, field, state)
    return result


def _text(value, limit):
    text = value.decode('utf-8')
    if not text.strip() or len(text) > limit or not text.isprintable():
        raise ValueError('invalid text')
    return text


def _primary(raw, owner, domain_sid, pairs):
    def rid(value):
        if not isinstance(value, bytes) or not value.isdigit() or not 0 < int(value) < 2**32:
            raise ValueError('invalid group identifier')
        return int(value)
    number = _optional(raw, 'primarygroupid', 'relationships', 'primary_group', rid)
    if number is not None:
        if domain_sid:
            pairs.append((owner, 'member_sid', f'{domain_sid}-{number}'))
        else:
            _note('relationships', 'primary_group', 'unavailable')


def _optional_dns(raw, name, values=None):
    field = 'member' if name == 'member' else 'member_of'
    if values is None:
        values = raw.get(name)
    if any(key.startswith(name + ';range=') for key in raw) and name != 'member':
        _note('relationships', field, 'unsupported')
    if values is None or values == []:
        state = 'not_returned' if name not in raw else 'observed_empty' if values == [] else 'unavailable'
        _note('relationships', field, state)
        return []
    if type(values) is not list:
        _note('relationships', field, 'malformed')
        return []
    result = []
    for value in values:
        try:
            result.extend(_decode_dns([value]))
        except CollectionError:
            if _decoding.get() is None:
                raise
            _note('relationships', field, 'malformed')
    if result:
        _note('relationships', field, 'decoded' if len(result) == len(values) else 'partially_decoded')
    return result


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _base(domain: str) -> str:
    return ','.join(f'DC={label}' for label in domain.split('.'))


def _principal(principal: str, domain: str) -> str:
    if '@' not in principal:
        principal = f'{principal}@{domain}'
    if not UPN.fullmatch(principal) or principal.split('@')[1].casefold() != domain.casefold():
        raise ValueError('invalid login')
    return principal


def _scope(host: str, domain: str, dns: list[str], *, account_scan: bool = False) -> tuple[str, list[str]]:
    validate_domain(domain)
    _controller_host(host, domain)
    base = _base(domain)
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


def _read(
    connection: Any, dn: str, attributes: list[str], *, account: str | None = None,
    controls: list | None = None,
) -> dict | None:
    query = '(objectClass=*)'
    scope = 'BASE'
    if account is not None:
        # Only resolve the exact UPN used for this authenticated session.
        if any(char in account for char in '*()\\\x00'):
            raise ValueError('invalid account')
        query = f'(&(objectClass=user)(userPrincipalName={account}))'
        scope = 'SUBTREE'
    kwargs: dict[str, Any] = dict(search_scope=scope, attributes=attributes, size_limit=1, time_limit=5)
    if controls:
        kwargs['controls'] = controls
    ok = connection.search(dn, query, **kwargs)
    result = (connection.result or {}).get('result')
    if result == 50:
        raise CollectionError('CSH-LDAP-005', 'Directory access denied. Check the approved read scope.')
    if result == 32:
        return None
    if not ok or result != 0:
        raise CollectionError('CSH-LDAP-002', 'Directory read failed.')
    response = connection.response
    if account and isinstance(response, list):
        # AD can return continuation references. Never follow them.
        response = [item for item in response
                    if not isinstance(item, dict) or item.get('type') != 'searchResRef']
    if (not isinstance(response, list) or len(response) != 1 or not isinstance(response[0], dict)
            or response[0].get('type') != 'searchResEntry'):
        raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.')
    return response[0]


def _raw(entry: dict) -> dict[str, list]:
    raw = entry.get('raw_attributes')
    if not isinstance(raw, Mapping) or any(type(key) is not str for key in raw):
        raise CollectionError('CSH-LDAP-003', 'Malformed attribute response.')
    attrs = {name.casefold(): values for name, values in raw.items()}
    if len(attrs) != len(raw):
        raise CollectionError('CSH-LDAP-003', 'Duplicate attribute response.')
    return attrs


def _kind(classes: set[str]) -> str:
    if GPO_CLASS in classes:
        return 'gpo'
    if 'computer' in classes:
        return 'computer'
    if 'group' in classes:
        return 'group'
    if 'user' in classes:
        return 'user'
    if 'organizationalunit' in classes:
        return 'ou'
    if 'container' in classes or 'domaindns' in classes or 'builtindomain' in classes:
        return 'container'
    raise StopIteration


def _first_text(raw: dict, name: str) -> str | None:
    values = raw.get(name)
    if not values:
        return None
    try:
        return values[0].decode('utf-8')
    except (UnicodeDecodeError, AttributeError):
        return None


def _sid(values) -> str | None:
    """Return a textual SID from a binary AD value or an ASCII SID string."""
    if not values:
        return None
    value = values[0]
    if isinstance(value, (bytes, bytearray)):
        try:
            if len(value) < 8 or value[0] != 1 or not 1 <= value[1] <= 15 or len(value) != 8 + value[1] * 4:
                raise ValueError('invalid SID')
            return _parse_sid(bytes(value), 0)
        except (ValueError, IndexError):
            try:
                text = bytes(value).decode('ascii')
            except UnicodeDecodeError:
                return None
            return text if SID_VALUE.fullmatch(text) else None
    if isinstance(value, str) and SID_VALUE.fullmatch(value):
        return value
    return None


def _observation(dn: str, entry: dict, observed_at: str) -> dict:
    try:
        if entry['dn'].casefold() != dn.casefold():
            raise ValueError('unexpected DN')
        attributes = _raw(entry)
        [raw_guid] = attributes['objectguid']
        classes = {value.decode('ascii').casefold() for value in attributes['objectclass']}
        kind = _kind(classes)
        name = (_optional(attributes, 'displayname', 'objects', 'display_name', lambda v: _text(v, 256))
                if kind == 'gpo' else None)
        if not name:
            name = _first_text(attributes, 'name')
        if not name:
            raise ValueError('missing name')
        observation = {
            'id': str(UUID(bytes_le=raw_guid)), 'dn': entry['dn'],
            'name': name, 'type': kind, 'observed_at': observed_at,
        }
        sid = _optional(attributes, 'objectsid', 'objects', 'sid', lambda v: _sid([v]))
        if sid is not None:
            observation['sid'] = sid
        return observation
    except (KeyError, StopIteration, ValueError, TypeError, AttributeError):
        raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.') from None


def _account_context(connection: Any, base: str, principal: str, clock: Callable[[], str]) -> tuple:
    domain_entry = _read(connection, base, ['objectGUID', 'objectSid'])
    entry = _read(connection, base,
                  ['objectGUID', 'objectClass', 'name', 'userPrincipalName', 'objectSid',
                   'memberOf', 'primaryGroupID'],
                  account=principal)
    try:
        if not domain_entry or not entry or domain_entry['dn'].casefold() != base.casefold():
            raise ValueError
        domain_attrs = _raw(domain_entry)
        account_attrs = _raw(entry)
        [domain_guid] = domain_attrs['objectguid']
        [upn] = account_attrs['userprincipalname']
        user = _observation(entry['dn'], entry, clock())
        if (user['type'] != 'user' or not user['dn'].casefold().endswith(',' + base.casefold())
                or upn.decode().casefold() != principal.casefold()):
            raise ValueError
        domain_sid = _optional(domain_attrs, 'objectsid', 'objects', 'domain_sid', lambda v: _sid([v]))
        return str(UUID(bytes_le=domain_guid)), user, domain_sid, account_attrs
    except (KeyError, ValueError, TypeError, AttributeError):
        raise CollectionError('CSH-LDAP-004', 'Cannot verify the domain or signed-in account.') from None


def _decode_dns(values: list[bytes]) -> list[str]:
    result = []
    for value in values:
        try:
            result.append(_text(value, 2048))
        except (ValueError, AttributeError):
            raise CollectionError('CSH-LDAP-008', 'Malformed membership evidence. No scan was saved.') from None
    return result


def _parse_gplink(value: bytes) -> list[str]:
    try:
        text = value.decode('utf-8')
    except (UnicodeDecodeError, AttributeError):
        raise CollectionError('CSH-LDAP-008', 'Malformed policy link evidence. No scan was saved.') from None
    links = [match.group(1) for match in GPLINK.finditer(text)]
    if text.strip() and (not links or text.count('[') != len(links)
                         or any(not dn.strip() or len(dn) > 2048 for dn in links)):
        raise CollectionError('CSH-LDAP-008', 'Incomplete policy link evidence. No scan was saved.')
    return links


def _ranged_page(raw: dict, attribute: str) -> tuple[list, int | None]:
    """Return values and, for a truncated range page, the next start index."""
    key = attribute.casefold()
    if key in raw:
        if any(name.startswith(key + ';range=') for name in raw):
            raise CollectionError('CSH-LDAP-008', 'Conflicting membership ranges.')
        if type(raw[key]) is not list:
            raise CollectionError('CSH-LDAP-008', 'Malformed membership list.')
        return list(raw[key]), None
    pattern = re.compile(re.escape(key) + r';range=(\d+)-(\d+|\*)')
    ranged = [(name, values) for name, values in raw.items() if name.startswith(key + ';range=')]
    for name, values in ranged:
        match = pattern.fullmatch(name)
        if (not match or len(ranged) != 1 or type(values) is not list
                or (match[2] != '*' and int(match[2]) - int(match[1]) + 1 != len(values))):
            raise CollectionError('CSH-LDAP-008', 'Invalid membership range.')
        if match.group(2) == '*':
            return list(values), None
        return list(values), int(match.group(2)) + 1
    return [], None


def _ranged_values(
    connection: Any, dn: str, attributes: list[str], raw: dict, attribute: str,
    controls: list | None = None,
) -> list:
    if any(k.startswith(attribute.casefold() + ';range=') and
           not k.startswith(attribute.casefold() + ';range=0-') for k in raw):
        raise CollectionError('CSH-LDAP-008', 'Incomplete initial range.')
    values, next_start = _ranged_page(raw, attribute)
    if len(values) > limits.MAX_EVIDENCE:
        raise limits.LimitError('aggregate evidence')
    pages = 0
    while next_start is not None:
        base = [name for name in attributes if name.casefold() != attribute.casefold()]
        entry = _read(connection, dn,
                      base + [f'{attribute};range={next_start}-*'], controls=controls)
        if entry is None:
            raise CollectionError('CSH-LDAP-008', 'Membership evidence interrupted. No scan was saved.')
        continuation = _raw(entry)
        if entry.get('dn', '').casefold() != dn.casefold() or not any(k.startswith(f'{attribute.casefold()};range={next_start}-') for k in continuation):
            raise CollectionError('CSH-LDAP-008', 'Membership evidence interrupted. No scan was saved.')
        more, following = _ranged_page(continuation, attribute)
        limits.check()
        if following is not None and following <= next_start:
            raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.')
        if len(values) + len(more) > limits.MAX_EVIDENCE:
            raise limits.LimitError('aggregate evidence')
        values.extend(more)
        next_start = following
        pages += 1
        if pages >= 10000:
            raise CollectionError('CSH-LDAP-006', 'Directory pagination did not terminate.')
    return values


def _parse_sid(blob: bytes, offset: int) -> str:
    if offset + 8 > len(blob):
        raise ValueError('truncated SID')
    revision, count = blob[offset], blob[offset + 1]
    authority = int.from_bytes(blob[offset + 2:offset + 8], 'big')
    end = offset + 8 + 4 * count
    if end > len(blob):
        raise ValueError('truncated SID')
    subauthorities = [int.from_bytes(blob[offset + 8 + 4 * i:offset + 12 + 4 * i], 'little')
                      for i in range(count)]
    return f'S-{revision}-{authority}' + ''.join(f'-{value}' for value in subauthorities)


def parse_security_descriptor(blob: bytes) -> list[dict]:
    """Extract DACL entries from a self-relative security descriptor.

    Returns ``{effect, mask, sid}`` records. SACL entries and unknown ACE
    types are ignored. Malformed input raises ``ValueError``.
    """
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < 20:
        raise ValueError('truncated security descriptor')
    control = int.from_bytes(blob[2:4], 'little')
    dacl = int.from_bytes(blob[16:20], 'little')
    if not control & 0x0004 or not dacl:
        _note('permission_records', 'descriptor', 'unavailable')
        return []
    if dacl + 8 > len(blob):
        raise ValueError('truncated DACL')
    ace_count = int.from_bytes(blob[dacl + 4:dacl + 6], 'little')
    offset = dacl + 8
    aces = []
    unsupported = False
    for _ in range(ace_count):
        if offset + 4 > len(blob):
            raise ValueError('truncated ACE')
        ace_type = blob[offset]
        size = int.from_bytes(blob[offset + 2:offset + 4], 'little')
        if size < 4 or offset + size > len(blob):
            raise ValueError('truncated ACE')
        body = blob[offset:offset + size]
        if ace_type in (0x00, 0x01, 0x05, 0x06):
            if len(body) < 8:
                raise ValueError('truncated ACE')
            mask = int.from_bytes(body[4:8], 'little')
            start = 8
            if ace_type in (0x05, 0x06):
                if len(body) < 12:
                    raise ValueError('truncated ACE')
                flags = int.from_bytes(body[8:12], 'little')
                start = 12 + (16 if flags & 1 else 0) + (16 if flags & 2 else 0)
            sid = _parse_sid(body, start)
            aces.append({
                'effect': 'allow' if ace_type in (0x00, 0x05) else 'deny',
                'mask': mask, 'sid': sid,
            })
        else:
            unsupported = True
        offset += size
    if unsupported:
        _note('permission_records', 'descriptor', 'partially_decoded' if aces else 'unsupported')
    else:
        _note('permission_records', 'descriptor', 'decoded' if aces else 'observed_empty')
    return aces


def rights_label(mask: int) -> str:
    names = [name for bit, name in RIGHTS if mask & bit]
    remainder = mask & ~KNOWN_RIGHTS
    if remainder or not names:
        names.append(f'AccessMask:0x{remainder:08x}')
    return ','.join(names)[:128]


def _record_descriptor(values, target, sds, diagnostic):
    if not values:
        _note('permission_records', 'descriptor', 'not_returned' if values is None else 'unavailable')
        diagnostic['unavailable'] += 1
    elif not isinstance(values, (list, tuple)) or len(values) != 1 or not isinstance(values[0], (bytes, bytearray)):
        _note('permission_records', 'descriptor', 'malformed')
        diagnostic['malformed'] += 1
    else:
        sds.append((target, bytes(values[0])))


def _permission_evidence(records, sds, principals, diagnostic=None):
    """Map DACL trustees to observed object IDs, keeping unattributed SIDs."""
    records_out: list[dict] = []
    unresolved: list[dict] = []
    seen: set[tuple] = set()
    by_sid = {obj['sid']: obj['id'] for obj in records if obj.get('sid')}
    for target_id, blob in sds:
        try:
            aces = parse_security_descriptor(blob)
        except ValueError:
            if diagnostic is not None:
                _note('permission_records', 'descriptor', 'malformed')
                diagnostic['malformed'] += 1
            continue
        limits.check()
        for ace in aces:
            permission = rights_label(ace['mask'])
            principal = by_sid.get(ace['sid'])
            if principal is None or principal not in principals:
                entry = {'target': target_id, 'trustee_sid': ace['sid'],
                         'permission': permission, 'effect': ace['effect']}
                key = tuple(entry.values())
                if key not in seen:
                    seen.add(key)
                    if len(unresolved) >= workspace.PERMISSION_LIMIT:
                        raise CollectionError('CSH-LDAP-007', f'Permission evidence exceeds the {workspace.PERMISSION_LIMIT:,}-record limit. Narrow the scope.')
                    unresolved.append(entry)
                continue
            record = {'principal': principal, 'target': target_id,
                      'permission': permission, 'effect': ace['effect']}
            key = (record['principal'], record['target'], record['permission'], record['effect'])
            if key not in seen:
                seen.add(key)
                if len(records_out) >= workspace.PERMISSION_LIMIT:
                    raise CollectionError('CSH-LDAP-007', f'Permission evidence exceeds the {workspace.PERMISSION_LIMIT:,}-record limit. Narrow the scope.')
                records_out.append(record)
    if (len(records_out) > workspace.PERMISSION_LIMIT
            or len(unresolved) > workspace.PERMISSION_LIMIT):
        raise CollectionError(
            'CSH-LDAP-007',
            f'Permission evidence exceeds the {workspace.PERMISSION_LIMIT:,}-record limit. '
            'Narrow the scope or omit --include-permissions.',
        )
    return records_out, unresolved


def _membership_graph(records: list[dict], pairs: list[tuple]) -> tuple[list[dict], list[dict]]:
    observed_by_dn = {obj['dn'].casefold(): obj for obj in records}
    observed_by_sid = {obj['sid']: obj for obj in records if obj.get('sid')}
    relationships: list[dict] = []
    unresolved: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for i, (owner_id, role, target) in enumerate(pairs):
        if i % 512 == 0:
            limits.check()
            _check_evidence_limits(relationships, unresolved, [], [])
        if role == 'group':
            target_obj = observed_by_dn.get(target.casefold())
            if target_obj is not None:
                key = (target_obj['id'], owner_id)
                if key not in seen:
                    seen.add(key)
                    relationships.append(
                        {'source': target_obj['id'], 'target': owner_id, 'type': 'member_of'})
            else:
                unresolved.append({'observed_id': owner_id, 'observed_role': 'group',
                                   'external_dn': target})
        elif role == 'member':
            target_obj = observed_by_dn.get(target.casefold())
            if target_obj is not None and target_obj['type'] == 'group':
                key = (owner_id, target_obj['id'])
                if key not in seen:
                    seen.add(key)
                    relationships.append(
                        {'source': owner_id, 'target': target_obj['id'], 'type': 'member_of'})
            else:
                unresolved.append({'observed_id': owner_id, 'observed_role': 'member',
                                   'external_dn': target})
        else:  # member_sid: primaryGroupID resolved through objectSid
            target_obj = observed_by_sid.get(target)
            if target_obj is not None and target_obj['type'] == 'group':
                key = (owner_id, target_obj['id'])
                if key not in seen:
                    seen.add(key)
                    relationships.append(
                        {'source': owner_id, 'target': target_obj['id'], 'type': 'member_of'})
            else:
                unresolved.append({'observed_id': owner_id, 'observed_role': 'member',
                                   'external_dn': f'SID:{target}'})
    unique = {tuple(record.items()): record for record in unresolved}
    return relationships, list(unique.values())


def _check_evidence_limits(relationships, unresolved, gpo_links, gpos):
    """Fail clearly before a large observation is rejected by validation."""
    if (len(relationships) > workspace.RELATIONSHIP_LIMIT
            or len(unresolved) > workspace.RELATIONSHIP_LIMIT):
        raise CollectionError(
            'CSH-LDAP-007',
            f'Membership evidence exceeds the {workspace.RELATIONSHIP_LIMIT:,}-record limit. '
            'Narrow the scope.',
        )
    if (len(gpo_links) > workspace.GPO_LINK_LIMIT
            or len(gpos) > workspace.GPO_LIMIT):
        raise CollectionError(
            'CSH-LDAP-007',
            'Group Policy evidence exceeds the supported record limit. Narrow the scope.',
        )


def _group_links(records: list[dict], raw_by_id: dict, links: list[dict]) -> list[dict]:
    seen = set()
    for obj in records:
        if obj['type'] not in ('ou', 'container'):
            continue
        raw = raw_by_id.get(obj['id'], {})
        values = raw.get('gplink')
        if not values or type(values) is not list:
            state = 'not_returned' if 'gplink' not in raw else 'observed_empty' if values == [] else 'malformed'
            _note('gpo_links', 'link', state)
            continue
        for link in values:
            try:
                dns = _parse_gplink(link)
            except CollectionError:
                if _decoding.get() is None:
                    raise
                _note('gpo_links', 'link', 'malformed')
                continue
            _note('gpo_links', 'link', 'decoded' if dns else 'observed_empty')
            for gpo_dn in dns:
                key = (obj['id'], gpo_dn.casefold())
                if key not in seen:
                    seen.add(key)
                    links.append({'ou_id': obj['id'], 'gpo_dn': gpo_dn})
                    if len(links) > workspace.GPO_LINK_LIMIT:
                        _check_evidence_limits([], [], links, [])
    return links


def _gpo_metadata(obj: dict, raw: dict) -> dict:
    match = POLICY_CN.search(obj['dn'])
    _note('gpos', 'metadata', 'decoded' if match else 'unsupported')
    return {
        'id': obj['id'],
        'policy_guid': match.group(1) if match else obj['name'],
        'sys_path': _optional(raw, 'gpcfilesyspath', 'gpos', 'sys_path', lambda v: _text(v, 2048)),
    }


def _sd_control() -> list:
    # LDAP_SERVER_SD_FLAGS_OID requesting owner/group/DACL/SACL.
    return [(SD_FLAGS, True, b'\x02\x01\x07')]


def _paged_search(
    connection: Any, base: str, query: str, attributes: list[str], *, page_size: int,
    controls: list | None = None, allow_missing: bool = False,
) -> tuple[list[dict], int]:
    entries: list[dict] = []
    cookie = None
    pages = 0
    while True:
        kwargs: dict[str, Any] = dict(
            search_scope='SUBTREE', attributes=attributes, size_limit=0, time_limit=10,
            paged_size=page_size,
        )
        if cookie is not None:
            kwargs['paged_cookie'] = cookie
        if controls:
            kwargs['controls'] = controls
        ok = connection.search(base, query, **kwargs)
        result = connection.result or {}
        code = result.get('result')
        if code == 32 and allow_missing and not entries:
            _note('trusts', 'partner', 'unavailable')
            return [], 0
        if code == 50:
            raise CollectionError('CSH-LDAP-005', 'Directory access denied. Check the approved read scope.')
        if not ok or code != 0:
            raise CollectionError('CSH-LDAP-002', 'Directory read failed.')
        if type(connection.response) is not list:
            raise CollectionError('CSH-LDAP-008', 'Incomplete directory page.')
        for item in connection.response:
            if type(item) is not dict or item.get('type') not in ('searchResEntry', 'searchResRef'):
                raise CollectionError('CSH-LDAP-008', 'Malformed directory page.')
            if item['type'] == 'searchResEntry':
                if len(entries) >= limits.MAX_EVIDENCE:
                    raise limits.LimitError('aggregate evidence')
                entries.append(item)
        pages += 1
        try:
            cookie = result['controls'][PAGED]['value']['cookie']
        except (KeyError, TypeError):
            raise CollectionError('CSH-LDAP-008', 'Paging evidence interrupted. No scan was saved.') from None
        if not isinstance(cookie, bytes):
            raise CollectionError('CSH-LDAP-008', 'Invalid paging evidence. No scan was saved.')
        limits.check()
        if len(entries) > limits.MAX_EVIDENCE:
            raise limits.LimitError('aggregate evidence')
        if not cookie:
            return entries, pages
        if pages >= 1000:
            raise CollectionError('CSH-LDAP-006', 'Directory pagination did not terminate.')


def _trusts(connection: Any, base: str) -> list[dict]:
    entries, _ = _paged_search(
        connection, f'CN=System,{base}', '(objectClass=trustedDomain)', TRUST_ATTRIBUTES,
        page_size=100, allow_missing=True,
    )
    trusts = []
    for entry in entries:
        raw = _raw(entry)
        target = _optional(raw, 'trustpartner', 'trusts', 'partner', lambda v: _text(v, 253))
        if not target:
            _note('trusts', 'partner', 'unavailable')
            continue
        number = _optional(raw, 'trustdirection', 'trusts', 'direction', lambda v: int(_text(v, 10)))
        if number is not None and number not in DIRECTIONS:
            _note('trusts', 'direction', 'unsupported')
        direction = DIRECTIONS.get(number, 'unknown')
        trust = {'target': target, 'direction': direction}
        kind = _optional(raw, 'trusttype', 'trusts', 'type', lambda v: _text(v, 64))
        if kind:
            trust['type'] = kind
        trusts.append(trust)
    return sorted(trusts, key=lambda item: (item['target'].casefold(), item['direction']))


@limits.bounded
def read_observations(
    host: str, domain: str, principal: str, password: str,
    object_dns: list[str], *, account_scan: bool = False, include_permissions: bool = False,
    include_gpos: bool = False, provider: Callable[[], Any] | None = None,
    clock: Callable[[], str] = _now, tls_name: str | None = None,
) -> dict:
    specs = collection()
    if not include_gpos:
        _note('gpos', 'metadata', 'not_requested')
    if not include_permissions:
        _note('permission_records', 'descriptor', 'not_requested')
    _note('trusts', 'partner', 'not_requested')
    diagnostic = dict(trust_source='not_requested', malformed=0, unavailable=0)
    base, selected = _scope(host, domain, object_dns, account_scan=account_scan)
    if not account_scan and (include_permissions or include_gpos):
        # A payload without a collecting identity has no schema slot for these.
        raise ValueError('permission and policy evidence require an account context')
    if account_scan:
        principal = _principal(principal, domain)
    started_at = clock()
    errors: tuple[type[Exception], ...] = (OSError,)
    if provider is None:
        try:
            from ldap3.core.exceptions import LDAPException
        except ImportError:
            raise AuthenticationError('CSH-AUTH-001', 'LDAP dependency unavailable.') from None
        errors = (OSError, LDAPException)
    try:
        with authenticated_connection(host, principal, password, provider=provider,
                                      tls_name=tls_name) as connection:
            attributes = ['defaultNamingContext']
            if account_scan:
                attributes.append('rootDomainNamingContext')
            root = _read(connection, '', attributes)
            try:
                raw = {} if root is None else _raw(root)
                contexts = [context.lower() for context in raw.get('defaultnamingcontext', [])]
            except (KeyError, TypeError, AttributeError):
                raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.') from None
            if contexts != [base.lower().encode('ascii')]:
                raise CollectionError('CSH-LDAP-001', 'Directory domain does not match the selected scope.')

            records: list[dict] = []
            missing: list[str] = []
            metadata: dict[str, Any] = {}
            domain_sid = None
            pairs: list[tuple] = []
            if account_scan:
                domain_guid, user, domain_sid, account_attrs = _account_context(
                    connection, base, principal, clock)
                forest = raw.get('rootdomainnamingcontext', [])
                if (not isinstance(forest, list) or len(forest) > 1
                        or (forest and (not isinstance(forest[0], bytes) or not forest[0].isascii()))):
                    raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.')
                _note('objects', 'forest_root', 'decoded' if forest else 'not_returned')
                metadata = dict(domain_guid=domain_guid, identity_guid=user['id'],
                                forest_root=forest[0].decode() if forest else None, trusts=[])
                if domain_sid:
                    metadata['domain_sid'] = domain_sid
                records.append(user)
                selected = [dn for dn in selected if dn.casefold() != user['dn'].casefold()]
                for group_dn in _optional_dns(account_attrs, 'memberof'):
                    pairs.append((user['id'], 'member', group_dn))
                _primary(account_attrs, user['id'], domain_sid, pairs)

            gpo_links: list[dict] = []
            raw_by_id: dict[str, dict] = {}
            sds: list[tuple[str, bytes]] = []
            read_attributes = ['objectGUID', 'objectClass', 'name', 'objectSid', 'member',
                               'memberOf', 'primaryGroupID', 'gPLink']
            controls = _sd_control() if include_permissions else None
            if include_permissions:
                read_attributes.append('nTSecurityDescriptor')

            for dn in selected:
                entry = _read(connection, dn, read_attributes, controls=controls)
                if entry is None:
                    missing.append(dn)
                    continue
                obj = _observation(dn, entry, clock())
                records.append(obj)
                attributes = _raw(entry)
                raw_by_id[obj['id']] = attributes
                if include_permissions:
                    _record_descriptor(attributes.get('ntsecuritydescriptor'), obj['id'], sds, diagnostic)
                if obj['type'] == 'group':
                    for member_dn in _optional_dns(attributes, 'member',
                            _ranged_values(connection, dn, read_attributes, attributes,
                                           'member', controls)):
                        pairs.append((obj['id'], 'group', member_dn))
                for group_dn in _optional_dns(attributes, 'memberof'):
                    pairs.append((obj['id'], 'member', group_dn))
                _primary(attributes, obj['id'], domain_sid if obj.get('sid') else None, pairs)

            if account_scan:
                gpo_links = _group_links(records, raw_by_id, gpo_links)
                gpos: list[dict] = []
                if include_gpos:
                    referenced = sorted({link['gpo_dn'].casefold(): link['gpo_dn']
                                         for link in gpo_links}.values(), key=str.casefold)
                    seen_ids = {obj['id'] for obj in records}
                    for gpo_dn in referenced:
                        if not gpo_dn.casefold().endswith(',' + base.casefold()):
                            _note('gpos', 'metadata', 'unsupported')
                            continue
                        entry = _read(connection, gpo_dn,
                                      ['objectGUID', 'objectClass', 'name', 'displayName',
                                       'gPCFileSysPath'])
                        if entry is None:
                            _note('gpos', 'metadata', 'unavailable')
                            continue
                        gpo = _observation(gpo_dn, entry, clock())
                        if gpo['type'] != 'gpo':
                            _note('gpos', 'metadata', 'unsupported')
                            continue
                        if gpo['id'] not in seen_ids:
                            records.append(gpo)
                            seen_ids.add(gpo['id'])
                            raw_by_id[gpo['id']] = _raw(entry)
                        gpos.append(_gpo_metadata(gpo, _raw(entry)))

                relationships, unresolved = _membership_graph(records, pairs)
                _check_evidence_limits(relationships, unresolved, gpo_links, gpos)

    except TimeoutError:
        raise CollectionError('CSH-LDAP-002', 'Directory read timed out. No scan was saved.') from None
    except errors:
        raise CollectionError('CSH-LDAP-002', 'Directory connection interrupted. No scan was saved.') from None

    if account_scan:
        selected.insert(0, user['dn'])
        payload = {
            'schema_version': 3, 'domain': domain.casefold(),
            'controller': host.casefold(), 'started_at': started_at, 'ended_at': clock(),
            'scope': selected, 'not_observed': missing, 'objects': records,
            **metadata,
            'relationships': relationships,
            'unresolved_memberships': unresolved,
            'gpo_links': gpo_links,
        }
        if include_gpos:
            payload['gpos'] = gpos
        if include_permissions:
            principals = {obj['id'] for obj in records if obj['type'] in ('user', 'group', 'computer')}
            permissions, unresolved_permissions = _permission_evidence(records, sds, principals, diagnostic)
            payload.update(schema_version=4, diagnostics=diagnostic)
            payload['permission_records'] = permissions
            payload['unresolved_permissions'] = unresolved_permissions
        return check_output(specs, payload, account=True, permissions=include_permissions, metadata=include_gpos)
    payload = {
        'schema_version': 1, 'domain': domain.casefold(),
        'controller': host.casefold(), 'started_at': started_at, 'ended_at': clock(),
        'scope': selected, 'not_observed': missing, 'objects': records,
    }
    return check_output(specs, payload, account=False)


@limits.bounded
def read_domain(
    host: str, domain: str, principal: str, password: str, *, include_permissions: bool = False,
    page_size: int = 500, provider: Callable[[], Any] | None = None,
    clock: Callable[[], str] = _now, tls_name: str | None = None,
) -> dict:
    """Read a paged inventory of the selected domain, with memberships and trusts."""
    specs = collection()
    if not include_permissions:
        _note('permission_records', 'descriptor', 'not_requested')
    diagnostic = dict(trust_source='directory', malformed=0, unavailable=0)
    if not 1 <= page_size <= 2000:
        raise ValueError('invalid page size')
    base = _base(domain)
    validate_domain(domain)
    _controller_host(host, domain)
    principal = _principal(principal, domain)
    started_at = clock()
    errors: tuple[type[Exception], ...] = (OSError,)
    if provider is None:
        try:
            from ldap3.core.exceptions import LDAPException
        except ImportError:
            raise AuthenticationError('CSH-AUTH-001', 'LDAP dependency unavailable.') from None
        errors = (OSError, LDAPException)
    try:
        with authenticated_connection(host, principal, password, provider=provider,
                                      tls_name=tls_name) as connection:
            root = _read(connection, '', ['defaultNamingContext', 'rootDomainNamingContext'])
            try:
                raw = {} if root is None else _raw(root)
                contexts = [context.lower() for context in raw.get('defaultnamingcontext', [])]
            except (KeyError, TypeError, AttributeError):
                raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.') from None
            if contexts != [base.lower().encode('ascii')]:
                raise CollectionError('CSH-LDAP-001', 'Directory domain does not match the selected scope.')
            forest = raw.get('rootdomainnamingcontext', [])
            if (not isinstance(forest, list) or len(forest) > 1
                    or (forest and (not isinstance(forest[0], bytes) or not forest[0].isascii()))):
                raise CollectionError('CSH-LDAP-003', 'Unexpected directory response.')

            _note('objects', 'forest_root', 'decoded' if forest else 'not_returned')
            domain_guid, user, domain_sid, account_attrs = _account_context(
                connection, base, principal, clock)
            attributes = list(INVENTORY_ATTRIBUTES)
            controls = _sd_control() if include_permissions else None
            if include_permissions:
                attributes.append('nTSecurityDescriptor')
            entries, pages = _paged_search(
                connection, base, INVENTORY_FILTER, attributes, page_size=page_size,
                controls=controls,
            )

            records: list[dict] = []
            raw_by_id: dict[str, dict] = {}
            sds: list[tuple[str, bytes]] = []
            pairs: list[tuple] = []
            seen_ids: set[str] = set()
            for group_dn in _optional_dns(account_attrs, 'memberof'):
                pairs.append((user['id'], 'member', group_dn))
            _primary(account_attrs, user['id'], domain_sid, pairs)
            for entry in entries:
                # A malformed entry aborts the scan instead of disappearing from
                # the inventory without a trace.
                obj = _observation(entry['dn'], entry, clock())
                if obj['id'] == domain_guid and obj['dn'].casefold() == base.casefold():
                    continue
                if (obj['id'] == user['id'] and
                        (obj['dn'].casefold() != user['dn'].casefold() or obj['type'] != 'user')):
                    raise CollectionError('CSH-LDAP-004', 'Inconsistent account identity.')
                if obj['id'] in seen_ids or obj['id'] == domain_guid:
                    raise CollectionError('CSH-LDAP-003', 'Conflicting directory object identity.')
                records.append(obj)
                seen_ids.add(obj['id'])
                raw = _raw(entry)
                raw_by_id[obj['id']] = raw
                if include_permissions:
                    _record_descriptor(raw.get('ntsecuritydescriptor'), obj['id'], sds, diagnostic)
                if obj['type'] == 'group':
                    for member_dn in _optional_dns(raw, 'member',
                            _ranged_values(connection, obj['dn'], attributes, raw,
                                           'member', controls)):
                        pairs.append((obj['id'], 'group', member_dn))
                for group_dn in _optional_dns(raw, 'memberof'):
                    pairs.append((obj['id'], 'member', group_dn))
                _primary(raw, obj['id'], domain_sid if obj.get('sid') else None, pairs)

            if user['id'] not in seen_ids:
                records.append(user)
                seen_ids.add(user['id'])

            # The domain object carries the most important ACLs. Keep it in the
            # inventory so domain-level ACEs can be attributed.
            domain_entry = _read(connection, base, ['objectGUID', 'objectClass', 'name',
                                                    'objectSid', 'gPLink']
                                 + (['nTSecurityDescriptor'] if include_permissions else []),
                                 controls=controls)
            if domain_entry is not None:
                domain_obj = _observation(base, domain_entry, clock())
                if (domain_obj['id'] != domain_guid or
                        (domain_sid and domain_obj.get('sid') and domain_obj['sid'] != domain_sid)):
                    raise CollectionError('CSH-LDAP-004', 'Inconsistent domain identity.')
                domain_obj['name'] = domain.casefold()
                if domain_obj['id'] not in seen_ids:
                    records.insert(0, domain_obj)
                    seen_ids.add(domain_obj['id'])
                domain_raw = _raw(domain_entry)
                raw_by_id[domain_obj['id']] = domain_raw
                if include_permissions:
                    _record_descriptor(domain_raw.get('ntsecuritydescriptor'), domain_obj['id'], sds, diagnostic)

            try:
                trusts = _trusts(connection, base)
            except CollectionError as exc:
                if exc.code != 'CSH-LDAP-005' or _decoding.get() is None:
                    raise
                _note('trusts', 'partner', 'unavailable')
                trusts = []
            gpo_links = _group_links(records, raw_by_id, [])
            relationships, unresolved = _membership_graph(records, pairs)
            gpos = [_gpo_metadata(obj, raw_by_id.get(obj['id'], {}))
                    for obj in records if obj['type'] == 'gpo']
            _check_evidence_limits(relationships, unresolved, gpo_links, gpos)

    except TimeoutError:
        raise CollectionError('CSH-LDAP-002', 'Directory read timed out. No scan was saved.') from None
    except errors:
        raise CollectionError('CSH-LDAP-002', 'Directory connection interrupted. No scan was saved.') from None

    payload = {
        'schema_version': 4, 'diagnostics': diagnostic,
        'domain': domain.casefold(), 'controller': host.casefold(),
        'started_at': started_at, 'ended_at': clock(),
        'scope': [base], 'not_observed': [], 'objects': records,
        'domain_guid': domain_guid, 'identity_guid': user['id'],
        'forest_root': forest[0].decode() if forest else None,
        'trusts': trusts,
        'relationships': relationships, 'unresolved_memberships': unresolved,
        'gpo_links': gpo_links, 'gpos': gpos,
        'inventory': {'mode': 'domain', 'pages': pages, 'page_size': page_size,
                      'truncated': False},
    }
    if domain_sid:
        payload['domain_sid'] = domain_sid
    if include_permissions:
        principals = {obj['id'] for obj in records if obj['type'] in ('user', 'group', 'computer')}
        permissions, unresolved_permissions = _permission_evidence(records, sds, principals, diagnostic)
        payload['permission_records'] = permissions
        payload['unresolved_permissions'] = unresolved_permissions
    return check_output(specs, payload, account=True, inventory=True, permissions=include_permissions)


def scan(
    host: str | None, domain: str, principal: str, password: str, *, object_dns: list[str] | None = None,
    inventory: bool = False, include_permissions: bool = False, include_gpos: bool = False,
    page_size: int = 500, provider: Callable[[], Any] | None = None,
    clock: Callable[[], str] = _now, tls_name: str | None = None,
    resolver: Callable[[str], list[str]] | None = None,
) -> dict:
    """Select a scoped or domain-wide read and return a validated payload."""
    collection()
    controller = host or resolve_controller(domain, resolver=resolver)
    if inventory:
        return read_domain(controller, domain, principal, password,
                           include_permissions=include_permissions, page_size=page_size,
                           provider=provider, clock=clock, tls_name=tls_name)
    return read_observations(controller, domain, principal, password, list(object_dns or []),
                             account_scan=True, include_permissions=include_permissions,
                             include_gpos=include_gpos, provider=provider, clock=clock,
                             tls_name=tls_name)


def collect(
    path: str | Path, host: str, domain: str, principal: str, password: str,
    object_dns: list[str], *, provider: Callable[[], Any] | None = None,
    clock: Callable[[], str] = _now, include_permissions: bool = False,
    include_gpos: bool = False, tls_name: str | None = None,
) -> dict:
    with capture_decoding() as decoding:
        data = read_observations(
            host, domain, principal, password, object_dns, account_scan=True,
            include_permissions=include_permissions, include_gpos=include_gpos,
            provider=provider, clock=clock, tls_name=tls_name,
        )
    revision = workspace.store_revision(
        path, workspace.validate_live(data), data.get('domain_guid', data['domain']), 'ldaps_base', decoding=decoding)
    return {'id': revision, 'objects': data['objects'],
            'not_observed': data['not_observed'], 'coverage': 'partial'}


def _encode_name(name: str) -> bytes:
    out = b''
    for label in name.rstrip('.').split('.'):
        if not 1 <= len(label) <= 63:
            raise ValueError('invalid DNS name')
        out += bytes([len(label)]) + label.encode('ascii')
    return out + b'\x00'


def _parse_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    while True:
        if offset >= len(packet):
            raise ValueError('truncated DNS name')
        length = packet[offset]
        if length == 0:
            return '.'.join(labels), offset + 1
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError('truncated DNS pointer')
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            # Compression pointers must point to earlier data. Reject loops.
            if pointer >= offset:
                raise ValueError('invalid DNS pointer')
            suffix, _ = _parse_name(packet, pointer)
            labels.append(suffix)
            return '.'.join(label for label in labels if label), offset + 2
        offset += 1
        if offset + length > len(packet):
            raise ValueError('truncated DNS label')
        labels.append(packet[offset:offset + length].decode('ascii'))
        offset += length


def _parse_srv_response(packet: bytes, query_id: int) -> list[str]:
    if len(packet) < 12:
        raise ValueError('truncated DNS response')
    rid, flags, questions, answers, _, _ = struct.unpack_from('>HHHHHH', packet, 0)
    if rid != query_id or flags & 0x000F:
        raise ValueError('invalid DNS response')
    offset = 12
    for _ in range(questions):
        _, offset = _parse_name(packet, offset)
        offset += 4
    targets = []
    for _ in range(answers):
        _, offset = _parse_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError('truncated DNS answer')
        rtype, _, _, length = struct.unpack_from('>HHIH', packet, offset)
        offset += 10
        end = offset + length
        if end > len(packet):
            raise ValueError('truncated DNS answer')
        if rtype == 33 and length >= 7:
            priority, weight, _ = struct.unpack_from('>HHH', packet, offset)
            name, _ = _parse_name(packet, offset + 6)
            targets.append((priority, weight, name.rstrip('.')))
        offset = end
    return [target for _, _, target in sorted(targets) if target]


def _nameservers() -> list[str]:
    try:
        text = Path('/etc/resolv.conf').read_text()
    except OSError:
        return []
    servers = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == 'nameserver':
            try:
                ipaddress.ip_address(parts[1])
            except ValueError:
                continue
            servers.append(parts[1])
    return servers


def _dns_srv(name: str, *, nameservers: list[str] | None = None, timeout: float = 3.0) -> list[str]:
    servers = _nameservers() if nameservers is None else nameservers
    if not servers:
        raise OSError('no DNS resolver configured')
    query_id = int.from_bytes(os.urandom(2), 'big')
    packet = (struct.pack('>HHHHHH', query_id, 0x0100, 1, 0, 0, 0)
              + _encode_name(name) + struct.pack('>HH', 33, 1))
    for server in servers:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout)
                sock.sendto(packet, (server, 53))
                response, _ = sock.recvfrom(4096)
            return _parse_srv_response(response, query_id)
        except (OSError, ValueError):
            continue
    raise OSError('DNS SRV lookup failed')


def resolve_controller(domain: str, *, resolver: Callable[[str], list[str]] | None = None) -> str:
    """Resolve a domain controller through the AD LDAP SRV record.

    Falls back to the domain hostname when no SRV record is available; the
    caller still has to supply a certificate that matches the selected host.
    """
    validate_domain(domain)
    try:
        hosts = (resolver or _dns_srv)('_ldap._tcp.dc._msdcs.' + domain)
    except OSError:
        hosts = []
    hosts = [host for host in hosts if isinstance(host, str) and host
             and host.casefold().endswith('.' + domain.casefold())]
    if not hosts:
        return domain
    return sorted(hosts, key=lambda host: (host.casefold() != domain.casefold(), host.casefold()))[0]

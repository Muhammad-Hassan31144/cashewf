"""Deterministic ldap3-like directory model for enumeration tests."""
import re
import struct
import uuid

DOMAIN = 'example.test'
BASE = 'DC=example,DC=test'
DOMAIN_GUID = '11111111-1111-1111-1111-111111111111'
DOMAIN_SID = 'S-1-5-21-1-2-3'
USER1_GUID = '22222222-2222-2222-2222-222222222222'
USER2_GUID = '33333333-3333-3333-3333-333333333333'
GROUP_GUID = '44444444-4444-4444-4444-444444444444'
OTHER_GUID = '55555555-5555-5555-5555-555555555555'
OU_GUID = '66666666-6666-6666-6666-666666666666'
GPO_GUID = '77777777-7777-7777-7777-777777777777'
COMPUTER_GUID = '88888888-8888-8888-8888-888888888888'
CONTAINER_GUID = '99999999-9999-9999-9999-999999999999'
UPN = 'user1@example.test'
TIME = '2024-01-01T00:00:00+00:00'


def guid(value: str) -> bytes:
    return uuid.UUID(value).bytes_le


def sid(*subauthorities: int) -> bytes:
    return (bytes([1, len(subauthorities)]) + (5).to_bytes(6, 'big')
            + b''.join(value.to_bytes(4, 'little') for value in subauthorities))


def ace(ace_type: int, mask: int, trustee: bytes) -> bytes:
    body = struct.pack('<I', mask) + trustee
    return struct.pack('<BBH', ace_type, 0, 4 + len(body)) + body


def security_descriptor(aces: list[bytes]) -> bytes:
    dacl = (struct.pack('<BBHHH', 2, 0, 8 + sum(len(item) for item in aces), len(aces), 0)
            + b''.join(aces))
    return struct.pack('<BBHIIII', 1, 0, 0x8004, 0, 0, 0, 20) + dacl


def standard(extra: dict | None = None) -> dict:
    entries = {
        '': {
            'defaultNamingContext': [BASE.encode()],
            'rootDomainNamingContext': [BASE.encode()],
        },
        BASE: {
            'objectGUID': [guid(DOMAIN_GUID)], 'objectClass': [b'domainDNS'],
            'name': [b'example'], 'objectSid': [sid(21, 1, 2, 3)],
            'gPLink': [f'[LDAP://cn={{{{AAAA}}}},cn=policies,cn=system,{BASE};0]'.encode()],
        },
        f'CN=User1,{BASE}': {
            'objectGUID': [guid(USER1_GUID)], 'objectClass': [b'user'],
            'name': [b'User1'], 'userPrincipalName': [UPN.encode()],
            'objectSid': [sid(21, 1, 2, 3, 1105)],
            'memberOf': [f'CN=Group1,{BASE}'.encode()],
            'primaryGroupID': [b'513'],
        },
        f'CN=User2,{BASE}': {
            'objectGUID': [guid(USER2_GUID)], 'objectClass': [b'user'],
            'name': [b'User2'], 'objectSid': [sid(21, 1, 2, 3, 1106)],
            'memberOf': [f'CN=Group1,{BASE}'.encode()],
        },
        f'CN=Group1,{BASE}': {
            'objectGUID': [guid(GROUP_GUID)], 'objectClass': [b'group'],
            'name': [b'Group1'], 'objectSid': [sid(21, 1, 2, 3, 513)],
            'member': [f'CN=User2,{BASE}'.encode(),
                       f'CN=ExternalUser,{BASE}'.encode()],
        },
        f'CN=OtherGroup,{BASE}': {
            'objectGUID': [guid(OTHER_GUID)], 'objectClass': [b'group'],
            'name': [b'OtherGroup'], 'objectSid': [sid(21, 1, 2, 3, 514)],
        },
        f'CN=PC1,{BASE}': {
            'objectGUID': [guid(COMPUTER_GUID)], 'objectClass': [b'computer'],
            'name': [b'PC1'], 'objectSid': [sid(21, 1, 2, 3, 1200)],
        },
        f'OU=Apps,{BASE}': {
            'objectGUID': [guid(OU_GUID)], 'objectClass': [b'organizationalUnit'],
            'name': [b'Apps'],
            'gPLink': [f'[LDAP://CN={{AAAA}},CN=Policies,CN=System,{BASE};0]'.encode()],
        },
        f'CN=Containers,{BASE}': {
            'objectGUID': [guid(CONTAINER_GUID)], 'objectClass': [b'container'],
            'name': [b'Containers'],
        },
        f'CN={{AAAA}},CN=Policies,CN=System,{BASE}': {
            'objectGUID': [guid(GPO_GUID)], 'objectClass': [b'groupPolicyContainer'],
            'name': [b'{AAAA}'], 'displayName': [b'Test Policy'],
            'gPCFileSysPath': [b'\\\\example.test\\sysvol\\Policies\\{AAAA}'],
        },
        f'CN=partner,CN=System,{BASE}': {
            'objectClass': [b'trustedDomain'], 'trustPartner': [b'partner.test'],
            'trustDirection': [b'3'], 'trustType': [b'2'],
        },
    }
    if extra:
        entries.update(extra)
    return entries


class Directory:
    """Honours BASE/SUBTREE, UPN filters, paging and ranged attributes."""

    bound = True

    def __init__(self, entries: dict, *, range_limit: int | None = None):
        self.entries = [{'dn': dn, 'type': 'searchResEntry', 'raw_attributes': raw}
                        for dn, raw in entries.items()]
        self.range_limit = range_limit
        self.result = {'result': 0}
        self.response: list = []
        self.pages = 0
        self.searches: list[tuple[str, str, str]] = []

    def bind(self):
        return True

    def unbind(self):
        return True

    def search(self, dn, query, *, search_scope, attributes, size_limit=0, time_limit=10,
               paged_size=None, paged_cookie=None, controls=None):
        self.searches.append((dn.casefold(), query, search_scope))
        if search_scope == 'BASE':
            match = next((entry for entry in self.entries
                          if entry['dn'].casefold() == dn.casefold()), None)
            if match is None:
                self.response = []
                self.result = {'result': 32}
                return False
            self.response = [self._project(match, attributes)]
            self.result = {'result': 0}
            return True
        if search_scope != 'SUBTREE':
            raise AssertionError(search_scope)
        base = dn.casefold()
        matches = [entry for entry in self.entries
                   if entry['dn'].casefold() == base
                   or entry['dn'].casefold().endswith(',' + base)]
        matches = [entry for entry in matches if self._match(entry, query)]
        if not matches:
            self.response = []
            self.result = {'result': 32}
            return False
        if paged_size is None:
            self.response = [self._project(entry, attributes) for entry in matches]
            self.result = {'result': 0}
            return True
        start = int(paged_cookie) if isinstance(paged_cookie, (bytes, str)) and paged_cookie else 0
        page = matches[start:start + paged_size]
        following = start + paged_size
        cookie = str(following).encode() if following < len(matches) else b''
        self.pages += 1
        self.response = [self._project(entry, attributes) for entry in page]
        self.result = {'result': 0,
                       'controls': {'1.2.840.113556.1.4.319': {'value': {'cookie': cookie}}}}
        return True

    def _match(self, entry, query):
        raw = {key.casefold(): value for key, value in entry['raw_attributes'].items()}
        classes = {value.decode().casefold() for value in raw.get('objectclass', [])}
        match = re.search(r'userPrincipalName=([^)]+)', query)
        if match:
            return any(value.decode().casefold() == match.group(1).casefold()
                       for value in raw.get('userprincipalname', []))
        terms = re.findall(r'\(objectClass=([^)]+)\)', query, re.IGNORECASE)
        if terms:
            return any(term.casefold() in classes for term in terms)
        return True

    def _project(self, entry, requested):
        raw = {key.casefold(): value for key, value in entry['raw_attributes'].items()}
        projected = {}
        for spec in requested:
            name = spec.casefold()
            if name == 'member' and self.range_limit is not None:
                values = raw.get('member', [])
                if len(values) > self.range_limit:
                    projected[f'member;range=0-{self.range_limit - 1}'] = values[:self.range_limit]
                    continue
            if name.startswith('member;range='):
                start = int(name.split('=', 1)[1].split('-', 1)[0])
                values = raw.get('member', [])
                if start >= len(values):
                    continue
                end = min(start + self.range_limit - 1, len(values) - 1)
                key = (f'member;range={start}-{end}' if end < len(values) - 1
                       else f'member;range={start}-*')
                projected[key] = values[start:end + 1]
            elif name in raw:
                projected[name] = raw[name]
        return {'dn': entry['dn'], 'type': 'searchResEntry', 'raw_attributes': projected}


def srv_packet(query_id: int, targets: list[tuple[int, int, int, str]]) -> bytes:
    question = (b'\x05_ldap\x04_tcp\x02dc\x06_msdcs\x07example\x04test\x00'
                + struct.pack('>HH', 33, 1))
    answers = b''
    for priority, weight, port, target in targets:
        encoded = b''
        for label in target.split('.'):
            encoded += bytes([len(label)]) + label.encode()
        encoded += b'\x00'
        data = struct.pack('>HHH', priority, weight, port) + encoded
        answers += b'\xc0\x0c' + struct.pack('>HHIH', 33, 1, 300, len(data)) + data
    return (struct.pack('>HHHHHH', query_id, 0x8180, 1, len(targets), 0, 0)
            + question + answers)

"""Closed JSON vocabulary. Definitions never supply code, queries or paths."""
import json
from importlib.resources import files

from cashewf import limits

MAX_BYTES = 65536


class CatalogueError(ValueError):
    """Safe public failure, without file contents or decoder diagnostics."""


def require(condition: bool) -> None:
    if not condition:
        raise CatalogueError('Invalid or incompatible catalogue.')


def _unique(pairs: list) -> dict:
    data = dict(pairs)
    require(len(data) == len(pairs))
    return data


def document(name: str, raw: bytes | None = None) -> list[dict]:
    require(name in ('collection', 'controls'))
    try:
        if raw is None:
            with files('cashewf.application').joinpath(name + '.json').open('rb') as stream:
                raw = stream.read(MAX_BYTES + 1)
        require(len(raw) <= MAX_BYTES)
        data = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
    except (OSError, ValueError, RecursionError):
        raise CatalogueError('Unreadable catalogue.') from None
    require(type(data) is dict and set(data) == {'version', 'definitions'})
    require(type(data['version']) is int and data['version'] == 1)
    entries = data['definitions']
    require(type(entries) is list and 1 <= len(entries) <= 64)
    seen = set()
    for entry in entries:
        require(type(entry) is dict and type(entry.get('id')) is str and entry['id'] not in seen)
        seen.add(entry['id'])
    return entries


def prose(value: object) -> bool:
    return type(value) is str and 0 < len(value) <= 1024 and value.isprintable() and bool(value.strip())


# Adapter capabilities are closed. Changing a binding requires a compatible
# normalizer and version review, even for a syntactically valid JSON file.
_BINDINGS = {
    'objects': ('object_identity', 'unique_identity', 'required', 10000,
                       'id name type', 'dn sid observed_at'),
    'relationships': ('object_refs', 'group_target', 'optional', 50000,
                       'source target type', ''),
    'permission_records': ('object_refs', 'principal_effect', 'optional', 10000,
                       'principal target permission effect', ''),
    'unresolved_memberships': ('external_ref', 'observed_endpoint', 'unresolved', 50000,
                       'observed_id observed_role external_dn', ''),
    'unresolved_permissions': ('external_ref', 'trustee_effect', 'unresolved', 10000,
                       'target trustee_sid permission effect', ''),
    'gpo_links': ('external_ref', 'link_owner', 'optional', 50000,
                       'ou_id gpo_dn', ''),
    'gpos': ('object_refs', 'policy_object', 'optional', 10000,
                       'id policy_guid sys_path', ''),
    'trusts': ('external_ref', 'direction', 'optional', 100,
                       'target direction', 'type'),
}


DIAGNOSTIC_FIELDS = {
    'objects': 'sid domain_sid display_name forest_root',
    'relationships': 'primary_group member member_of',
    'gpo_links': 'link',
    'gpos': 'sys_path metadata',
    'trusts': 'partner direction type',
    'permission_records': 'descriptor',
}


def ceiling(key):
    return _BINDINGS[key][3]


def collection(raw: bytes | None = None) -> dict[str, dict]:
    definitions = {}
    for entry in document('collection', raw):
        require(set(entry) == {'id', 'name', 'purpose', 'required', 'optional', 'max_records',
                               'normalize', 'validate', 'depends_on', 'coverage', 'acquire', 'diagnostic_fields'})
        key = entry['id']
        require(key in _BINDINGS and prose(entry['name']) and prose(entry['purpose']))
        normalize, validation, coverage, maximum, fields, extras = _BINDINGS[key]
        require((entry['normalize'], entry['validate'], entry['coverage']) == (normalize, validation, coverage))
        require(type(entry['max_records']) is int and 1 <= entry['max_records'] <= maximum)
        mode = {'objects': 'always', 'permission_records': 'permissions',
                'unresolved_permissions': 'permissions', 'gpos': 'metadata'}.get(key, 'account')
        require(entry['acquire'] == mode)
        require(entry['diagnostic_fields'] == DIAGNOSTIC_FIELDS.get(key, '').split())
        require(entry['depends_on'] == ([] if key in ('objects', 'trusts') else ['objects']))
        required, optional = entry['required'], entry['optional']
        require(type(required) is dict and bool(required) and type(optional) is dict)
        require(set(required) == set(fields.split()) and set(optional) == set(extras.split()))
        require(all(v == ('nullable_text' if k == 'sys_path' else 'text') for k, v in (required | optional).items()))
        definitions[key] = entry
    require(definitions.keys() == _BINDINGS.keys())
    return definitions


def valid_fields(row: dict, spec: dict) -> bool:
    fields = spec['required'] | spec['optional']
    return (type(row) is dict and spec['required'].keys() <= row.keys() <= fields.keys()
            and all(type(v) is str or (v is None and fields[k] == 'nullable_text')
                    for k, v in row.items()))


def expected(specs, *, account, permissions=False, metadata=False, inventory=False):
    """The current adapter's list promises, separate from historical read compatibility."""
    enabled = {'always': True, 'account': account, 'permissions': account and permissions,
               'metadata': account and (inventory or metadata)}
    return {key for key, spec in specs.items() if enabled[spec['acquire']]}


def check_output(specs, payload, **mode):
    if set(payload).intersection(specs) != expected(specs, **mode):
        raise CatalogueError('Acquisition did not match the declared categories.')
    for key in expected(specs, **mode):
        spec = specs[key]
        require(type(payload[key]) is list and all(valid_fields(row, spec) for row in payload[key]))
    limits.volume(payload, specs)
    limits.check()
    return payload


def controls(raw: bytes | None = None) -> list[dict]:
    available = collection()
    rules = document('controls', raw)
    approved = {
        'permission-effect-consistency': ('permission_records', ['user', 'computer', 'group'],
            'principal', ['principal', 'target', 'permission'], 'max_distinct', 'effect', 1),
        'policy-link-integrity': ('gpo_links', ['ou', 'container'], 'ou_id',
            ['ou_id', 'gpo_dn'], 'reference_consistency', 'reference_state', 'consistent'),
    }
    text_fields = {'title', 'description', 'rationale', 'false_positives', 'impact', 'remediation'}
    for rule in rules:
        require(set(rule) == text_fields | {'id', 'version', 'categories', 'requires', 'source', 'subject',
                'group_by', 'operator', 'field', 'expected', 'severity', 'confidence', 'reference'})
        require(all(prose(rule[k]) for k in text_fields))
        require(type(rule['version']) is int and rule['version'] == 1)
        require(type(rule['source']) is str and rule['source'] in available)
        spec = available[rule['source']]
        require(rule['requires'] == [*spec['depends_on'], rule['source']])
        require(type(rule['group_by']) is list and bool(rule['group_by']))
        require(all(type(k) is str and k in spec['required'] for k in rule['group_by']))
        require(rule['subject'] in rule['group_by'] and rule['field'] not in rule['group_by'])
        require(rule['reference'] == 'controls.md#' + rule['id'])
        require(rule['id'] in approved)
        binding = approved[rule['id']]
        require(type(rule['expected']) is type(binding[-1]))
        require(tuple(rule[key] for key in ('source', 'categories', 'subject', 'group_by',
                'operator', 'field', 'expected')) == binding)
        require(rule['severity'] == 'informational' and rule['confidence'] == 'direct')
    require({rule['id'] for rule in rules} == set(approved))
    return rules

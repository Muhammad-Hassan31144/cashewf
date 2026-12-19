"""Versioned quality decisions for native observations and synthetic imports."""
import hashlib
import json
from pathlib import Path

from cashewf import limits
from cashewf.application.catalogue import collection, valid_fields
from cashewf.storage import workspace


def _category(data: dict, spec: dict, source: str) -> dict:
    key = spec['id']
    records = data.get(key)
    issues = data.get('diagnostics', {}) if isinstance(data.get('diagnostics'), dict) else {}
    rejected = 0
    unavailable = 0
    if key not in data:
        if spec['coverage'] == 'required':
            state = 'missing'
        elif source == 'synthetic_fixture' or data.get('schema_version') in (1, 2):
            state = 'unavailable'
        elif issues and spec['acquire'] in ('permissions', 'metadata'):
            state = 'not_requested'
        else:
            state = 'missing'
    elif type(records) is not list:
        state, rejected = 'malformed', 1
    else:
        rejected = sum(not valid_fields(row, spec) for row in records)
        if rejected or len(records) > spec['max_records']:
            state, rejected = 'malformed', rejected or len(records)
        elif key == 'trusts' and not issues and not records:
            state = 'unavailable'
        elif key == 'trusts' and issues.get('trust_source') == 'not_requested':
            state = 'not_requested'
        elif not records:
            state = 'observed_empty'
        elif spec['coverage'] == 'unresolved':
            state = 'unresolved'
        else:
            state = 'present'
    if key == 'permission_records':
        value = issues.get('unavailable', 0)
        unavailable = value if type(value) is int and value >= 0 else 0
    gaps = {}
    if source == 'ldaps_base' and records and state == 'present':
        # Report only what the canonical rows establish. Omission does not reveal intent.
        fields = sorted(set(spec['optional']) | {
            name for name, kind in spec['required'].items() if kind == 'nullable_text'})
        for field in fields:
            omitted = sum(field not in row for row in records)
            unavailable_count = sum(field in row and row[field] is None for row in records)
            if omitted or unavailable_count:
                gaps[field] = dict(omitted=omitted, unavailable=unavailable_count)
    return dict(id=key, name=spec['name'], state=state, field_gaps=gaps, count=len(records) if type(records) is list else None,
                rejected_records=rejected, unavailable_records=unavailable)


def missing_inputs(categories: dict, required: list[str]) -> list[str]:
    return [key for key in required if categories[key]['state'] not in ('present', 'observed_empty')]


def completeness(data, source, categories):
    """Availability describes the list. Completeness describes its evidentiary scope."""
    native = source == 'ldaps_base'
    declared = data.get('collection', {}).get('coverage', 'unknown')
    overall = ('partial' if native else
               'complete_within_scope' if declared == 'complete' else declared)
    for key, category in categories.items():
        state = category['state']
        if state in ('not_requested', 'unavailable', 'observed_empty'):
            level = state
        elif state in ('missing', 'malformed'):
            level = 'unknown' if state == 'missing' else 'unavailable'
        elif state == 'unresolved' or category['unavailable_records'] or category['rejected_records']:
            level = 'partial'
        elif native and key == 'objects' and not data.get('inventory') and not data['not_observed']:
            level = 'complete_within_scope'
        else:
            level = overall
        if native and data.get('inventory', {}).get('truncated') and state in ('present', 'observed_empty'):
            level = 'partial'
        category['completeness'] = level
    return overall


DECODE_LOSSES = {'malformed', 'unsupported', 'partially_decoded', 'unavailable'}
DECODE_STATES = {'decoded', 'not_requested', 'not_returned', 'unavailable', 'malformed',
                 'unsupported', 'partially_decoded', 'observed_empty'}


def _apply_decoding(specs, categories, counts, reasons):
    if type(counts) is not dict or counts.keys() - specs.keys():
        raise ValueError('invalid diagnostic categories')
    for key, fields in counts.items():
        if type(fields) is not dict or not fields or fields.keys() - set(specs[key]['diagnostic_fields']):
            raise ValueError('invalid diagnostic fields')
        for values in fields.values():
            if (type(values) is not dict or not values or values.keys() - DECODE_STATES
                    or any(type(n) is not int or not 0 < n <= 2**31-1 for n in values.values())):
                raise ValueError('invalid diagnostic totals')
        entry = categories[key]
        entry['decoding'] = fields
        losses = {state for values in fields.values() for state in values} & DECODE_LOSSES
        if losses:
            reasons.append(key + '_decode_gaps')
            entry['completeness'] = 'partial'
            if entry['state'] == 'observed_empty':
                entry['state'] = 'malformed' if 'malformed' in losses else 'unavailable'


def recorded_decoding(db, revision: str) -> dict | None:
    from cashewf.identities import history
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='identity_history'").fetchone():
        return None
    rows = db.execute("SELECT id FROM identity_history WHERE kind='decoding' "
                      "AND json_extract(payload,'$.revision')=? LIMIT 2", (revision,)).fetchall()
    if not rows:
        return None
    record = history.load(db, 'decoding', rows[0][0])
    if len(rows) != 1 or set(record) != {'revision','counts'} or type(record['counts']) is not dict:
        raise RuntimeError('invalid decoding history')
    return record['counts']


def decide(data: dict, source: str, *, admission=True, decoding=None) -> dict:
    """Return a safe decision even for untrusted JSON. No raw values in errors."""
    specs = collection()
    document = data if type(data) is dict else {}
    categories = {key: _category(document, spec, source) for key, spec in specs.items()}
    reasons = []
    try:
        if admission:
            limits.volume(document, specs)
        if source == 'ldaps_base':
            payload = workspace.validate_live(data)
        elif source == 'synthetic_fixture':
            payload = workspace.validate(data)
        else:
            raise ValueError('invalid source')
        if admission:
            limits.size(payload)
    except limits.LimitError as error:
        reasons.append('limit_' + error.resource.replace(' ', '_'))
    except (ValueError, TypeError, OverflowError) as error:
        # Classify only fixed validator messages. Do not expose decoder text.
        label = str(error)
        category = next((key for word, key in (
            ('permission', 'permission_records'), ('membership', 'relationships'),
            ('relationship', 'relationships'), ('gpo link', 'gpo_links'), ('gpo', 'gpos'),
            ('object', 'objects'), ('trust', 'trusts')) if word in label), None)
        if category:
            categories[category]['state'] = 'malformed'
        reasons.append('invalid_observation')
    for key, category in categories.items():
        if category['state'] == 'malformed' or (
                category['state'] == 'missing' and specs[key]['coverage'] == 'required'):
            reasons.append(key + '_' + category['state'])
    if reasons:
        for category in categories.values():
            category['completeness'] = 'unavailable'
        return dict(policy_version=1, completeness='unavailable', decision='REJECTED', categories=categories, reasons=reasons,
                    rejected_records=sum(c['count'] or 0 for c in categories.values()), modules={})

    if source == 'ldaps_base' and 'diagnostics' not in data and 'permission_records' in data:
        reasons.append('descriptor_diagnostics_unavailable')
    if source == 'ldaps_base' or data.get('collection', {}).get('coverage') != 'complete':
        reasons.append('coverage_not_complete')
    if data.get('not_observed'):
        reasons.append('requested_objects_missing')
    if data.get('inventory', {}).get('truncated'):
        reasons.append('inventory_truncated')
    for key, category in categories.items():
        if category['state'] in ('missing', 'unresolved'):
            reasons.append(key + '_' + category['state'])
    diagnostics = data.get('diagnostics', {})
    malformed = diagnostics.get('malformed', 0)
    permissions = categories['permission_records']
    if malformed:
        permissions['rejected_records'] = malformed
        reasons.append('malformed_descriptors')
        if not permissions['count']:
            permissions['state'] = 'malformed'
    if diagnostics.get('unavailable'):
        reasons.append('unavailable_descriptors')
        if permissions['state'] == 'observed_empty':
            permissions['state'] = 'unavailable'
    if not permissions['count'] and categories['unresolved_permissions']['count'] and permissions['state'] == 'observed_empty':
        permissions['state'] = 'unresolved'
    overall = completeness(data, source, categories)
    if decoding is not None:
        _apply_decoding(specs, categories, decoding, reasons)
        # A scoped read records explicit non-request even on a v3 payload.
        for key, fields in decoding.items():
            if fields and all(set(values) == {'not_requested'} for values in fields.values()):
                if not data.get(key) and not (key == 'trusts' and diagnostics.get('trust_source') == 'operator'):
                    if key == 'permission_records' and 'unresolved_permissions' not in data:
                        categories['unresolved_permissions'].update(state='not_requested', completeness='not_requested')
                        if 'unresolved_permissions_missing' in reasons:
                            reasons.remove('unresolved_permissions_missing')
                    categories[key].update(state='not_requested', completeness='not_requested')
                    if key + '_missing' in reasons:
                        reasons.remove(key + '_missing')
    if permissions['state'] not in ('present', 'observed_empty'):
        reasons.append('permission_review_limited')
    if categories['relationships']['state'] not in ('present', 'observed_empty'):
        reasons.append('membership_review_limited')
    modules = {}
    for module, key in [('browse', 'objects'), ('membership', 'relationships'), ('permissions', 'permission_records'),
                        ('policy_links', 'gpo_links')]:
        dependencies = [*specs[key]['depends_on'], key]
        missing = missing_inputs(categories, dependencies)
        modules[module] = dict(requires=dependencies, eligible=not missing, missing=missing,
                               completeness=categories[key]['completeness'])
    return dict(policy_version=1, decoding_recorded=decoding is not None, completeness=overall, decision='ACCEPTED_WITH_LIMITATIONS' if reasons else 'ACCEPTED',
                categories=categories, reasons=reasons, rejected_records=malformed, modules=modules)


def read(path: str | Path, revision: str) -> dict:
    with workspace.connection(path) as db:
        row = db.execute('SELECT payload,source,domain_id FROM directory_revisions WHERE id=?', (revision,)).fetchone()
        decoding = recorded_decoding(db, revision)
    if not row:
        raise ValueError('unknown observation')
    payload, source, domain = row
    data = json.loads(payload)
    # Admission ceilings cannot retroactively invalidate a previously valid revision.
    result = decide(data, source, admission=False, decoding=decoding)
    if (result['decision'] == 'REJECTED' or hashlib.sha256(payload.encode()).hexdigest() != revision
            or data.get('domain_guid', data['domain']) != domain):
        raise RuntimeError('invalid saved observation')
    return {'revision': revision, **result}

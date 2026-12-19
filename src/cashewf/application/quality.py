"""Versioned quality decisions for native observations and synthetic imports."""
import hashlib
import json
from pathlib import Path

from cashewf import limits
from cashewf.application.catalogue import collection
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
        fields = spec['required'] | spec['optional']
        for row in records:
            if (type(row) is not dict or not spec['required'].keys() <= row.keys() <= fields.keys()
                    or any(type(v) is not str and not (v is None and fields[k] == 'nullable_text')
                           for k, v in row.items())):
                rejected += 1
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


def decide(data: dict, source: str, *, admission=True) -> dict:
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
    if permissions['state'] not in ('present', 'observed_empty'):
        reasons.append('permission_review_limited')
    if categories['relationships']['state'] not in ('present', 'observed_empty'):
        reasons.append('membership_review_limited')
    overall = completeness(data, source, categories)
    modules = {}
    for module, key in [('browse', 'objects'), ('membership', 'relationships'), ('permissions', 'permission_records'),
                        ('policy_links', 'gpo_links')]:
        dependencies = [*specs[key]['depends_on'], key]
        missing = missing_inputs(categories, dependencies)
        modules[module] = dict(requires=dependencies, eligible=not missing, missing=missing,
                               completeness=categories[key]['completeness'])
    return dict(policy_version=1, completeness=overall, decision='ACCEPTED_WITH_LIMITATIONS' if reasons else 'ACCEPTED',
                categories=categories, reasons=reasons, rejected_records=malformed, modules=modules)


def read(path: str | Path, revision: str) -> dict:
    with workspace.connection(path) as db:
        row = db.execute('SELECT payload,source,domain_id FROM directory_revisions WHERE id=?', (revision,)).fetchone()
    if not row:
        raise ValueError('unknown observation')
    payload, source, domain = row
    data = json.loads(payload)
    # Admission ceilings cannot retroactively invalidate a previously valid revision.
    result = decide(data, source, admission=False)
    if (result['decision'] == 'REJECTED' or hashlib.sha256(payload.encode()).hexdigest() != revision
            or data.get('domain_guid', data['domain']) != domain):
        raise RuntimeError('invalid saved observation')
    return {'revision': revision, **result}

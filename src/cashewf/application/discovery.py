"""Offline application services shared by the CLI and Discovery Board."""
import csv
import io
import hashlib
import json
from pathlib import Path
from cashewf import limits
from cashewf.application import assessment, quality
from cashewf.storage.audit import verify_projection
from cashewf.storage.reader import ReadConnection

from cashewf.diff.membership import compare
from cashewf.diff.directory import compare_directory, comparable_context, conflicts, domain_key
from cashewf.identities import history
from cashewf.storage.workspace import connection, init, insert_revision, validate_live

PathLike = str | Path
DEFAULT_RULESET = 'offline-v1'
RULE_ID = 'observed-membership'
LIMIT = 100
LIMITATIONS = (
    'This finding describes membership edges present in the imported observation.',
    'Effective permissions and membership outside the collected scope are unknown.',
)


def _digest(value: object) -> str:
    return hashlib.sha256(history.encode(value).encode('utf-8')).hexdigest()


def ruleset(path: PathLike, critical_assets: list[str]) -> str:
    """Save an immutable classification revision using known object IDs."""
    assets = sorted(set(critical_assets))
    with connection(path) as db:
        for asset in assets:
            if not db.execute('SELECT 1 FROM ad_objects WHERE object_id=? LIMIT 1', (asset,)).fetchone():
                raise ValueError('unknown critical asset')
    return history.save(path, 'ruleset', {
        'version': 1, 'enabled_families': ['access_control'], 'critical_asset_ids': assets,
    })


def _rule(path: PathLike, key: str) -> dict:
    if key == DEFAULT_RULESET:
        return {'version': 1, 'enabled_families': ['access_control'], 'critical_asset_ids': []}
    return history.load(path, 'ruleset', key)


def _findings(results: list[dict], critical_assets: list[str]) -> list[dict]:
    findings = []
    critical = set(critical_assets)
    for result in results:
        origin = result['identity']
        for edge in result['observed_edges']:
            source, target = edge['source'], edge['target']
            fingerprint = _digest([RULE_ID, origin, target, ['member_of', source]])
            state = {
                'status': 'observed', 'critical_asset': target in critical,
                'source_object_id': source, 'coverage': result['coverage'],
            }
            findings.append({
                'fingerprint': fingerprint, 'state_hash': _digest(state), 'rule_id': RULE_ID,
                'family': 'access_control', 'origin_principal_id': origin,
                'target_object_id': target, **state, 'summary': 'Observed group membership',
                'critical_asset_source': 'ruleset' if target in critical else None,
                'evidence_ids': [edge['evidence_id']], 'limitations': list(LIMITATIONS),
            })
    return sorted(findings, key=lambda finding: finding['fingerprint'])


def _permission_findings(
    path: PathLike, revision: str, results: list[dict], critical_assets: list[str]
) -> list[dict]:
    origins = {result['identity']: result['coverage'] for result in results}
    critical = set(critical_assets)
    subjects = {}
    with connection(path) as db:
        for record in assessment.permission_rows(db, revision):
            origin = record['principal']
            if origin in origins:
                key = (origin, record['target'], record['permission'])
                subjects.setdefault(key, []).append((record['effect'], record['evidence_id']))
    findings = []
    for (origin, target, permission), records in sorted(subjects.items()):
        effects = sorted({effect for effect, _ in records})
        state = {
            'status': 'unknown' if len(effects) > 1 else 'observed',
            'critical_asset': target in critical, 'permission': permission,
            'observed_effects': effects, 'coverage': origins[origin],
        }
        findings.append({
            'fingerprint': _digest(['permission-evidence', origin, target, permission]),
            'state_hash': _digest(state), 'rule_id': 'permission-evidence', 'family': 'access_control',
            'origin_principal_id': origin, 'target_object_id': target, **state,
            'summary': 'Observed permission record' if len(effects) == 1 else 'Conflicting permission records',
            'critical_asset_source': 'ruleset' if target in critical else None,
            'evidence_ids': [key for _, key in records],
            'limitations': ['Direct fixture records only. Effective access is unknown.'],
        })
    return findings


@limits.bounded
def save_scan(path: PathLike, data: dict, *, decoding=None) -> str:
    """Publish an observation, its collecting identity and analysis together."""
    payload = validate_live(data)
    if data['schema_version'] not in (2, 3, 4):
        raise ValueError('scan requires domain and account GUIDs')
    if not Path(path).exists():
        init(path)
    with connection(path) as db:
        db.execute('BEGIN IMMEDIATE')
        previous_changes = db.total_changes
        revision = insert_revision(db, payload, data['domain_guid'], 'ldaps_base', decoding=decoding)
        if db.total_changes != previous_changes:
            assessment.record_catalogue(db, revision)
        selection = history.register(db, revision, [data['identity_guid']])
        run = analyze(db, selection, trigger='scan')
        limits.check()
        return run


@limits.bounded
def analyze(path: PathLike, selection: str, rule_id: str = DEFAULT_RULESET, *, trigger='manual') -> str:
    rule = _rule(path, rule_id)
    identity_set = history.load(path, 'set', selection)
    revision = identity_set['revision']
    run = history.prepare_membership(path, selection, identity_set)
    findings = _findings(run['results'], rule['critical_asset_ids'])
    findings.extend(_permission_findings(path, revision, run['results'], rule['critical_asset_ids']))
    payload = {
        'schema_version': 1, 'dir_id': revision, 'identity_id': selection,
        'ruleset_id': rule_id, 'trigger': trigger,
        'findings': sorted(findings, key=lambda finding: finding['fingerprint']),
    }
    limits.check()
    return history.save_once(path, 'analysis', [revision, selection, rule_id], payload, membership=run)


def _validated_run(path: PathLike, run_id: str) -> dict:
    """Rebuild expected findings from the sealed source before publishing claims."""
    with connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        if isinstance(db, ReadConnection) and db.validated_run and db.validated_run[0] == run_id:
            return db.validated_run[1]
        run = history.load_once(db, 'analysis', run_id)
        revision = run['dir_id']
        verify_projection(db, revision)
        selection = history.load(db, 'set', run['identity_id'])
        rule = _rule(db, run['ruleset_id'])
        membership = history.prepare_membership(db, run['identity_id'], selection)
        inputs = history.encode([revision, run['identity_id'], run['ruleset_id']])
        if (selection['revision'] != revision or membership != history.load(db, 'run', run['membership_run'])
                or not db.execute('SELECT 1 FROM analysis_inputs WHERE record_id=? AND inputs=?',
                                  (run_id, inputs)).fetchone()):
            raise RuntimeError('inconsistent analysis inputs')
        expected = _findings(membership['results'], rule['critical_asset_ids'])
        expected.extend(_permission_findings(db, revision, membership['results'], rule['critical_asset_ids']))
        if (len({item['fingerprint'] for item in expected}) != len(expected)
                or sorted(expected, key=lambda item: item['fingerprint']) != run['findings']):
            raise RuntimeError('inconsistent findings')
        # Keep historical hashes intact. Correct the legacy fixture-specific
        # display label for a verified native observation.
        if db.execute("SELECT 1 FROM directory_revisions WHERE id=? AND source='ldaps_base'",
                      (revision,)).fetchone():
            for item in run['findings']:
                if item['rule_id'] == 'permission-evidence':
                    item['limitations'] = ['Direct recorded effects only. Effective access is unknown.']
        if isinstance(db, ReadConnection):
            db.validated_run = (run_id, run, membership)
        return run


def _membership(path, run):
    if isinstance(path, ReadConnection) and path.validated_run and path.validated_run[1] is run:
        return path.validated_run[2]
    return history.load(path, 'run', run['membership_run'])


def run_summary(path: PathLike, run_id: str) -> dict:
    if isinstance(path, ReadConnection) and path.validated_run and path.validated_run[0] == run_id:
        run = path.validated_run[1]
    else:
        run = history.load_once(path, 'analysis', run_id)
    return {'id': run_id, **{field: value for field, value in run.items() if field != 'findings'}}


def list_runs(path: PathLike, revision: str | None = None) -> list[dict]:
    with connection(path) as db:
        keys = history.load_once(db, 'analysis', revision=revision)
        runs = [run_summary(db, key) for key in keys]
        if revision and any(run['dir_id'] != revision for run in runs):
            raise ValueError('inconsistent analysis index')
    return sorted(runs, key=lambda run: (run['created_at'], run['id']), reverse=True)


def _page(rows: list, offset: int, limit: int) -> dict:
    if offset < 0 or not 1 <= limit <= LIMIT:
        raise ValueError('invalid page')
    return {'items': rows[offset:offset + limit], 'total': len(rows), 'offset': offset, 'limit': limit}


def assessments(path: PathLike, revision: str, offset: int = 0, limit: int = LIMIT) -> dict:
    if not 0 <= offset <= 2**63 - 1 or not 1 <= limit <= LIMIT:
        raise ValueError('invalid page')
    result = assessment.evaluate(path, revision)
    return {**result, **_page(result['items'], offset, limit)}


def findings(
    path: PathLike, run_id: str, origin: str | None = None, offset: int = 0,
    limit: int = LIMIT, status: str | None = None,
) -> dict:
    if status not in (None, 'observed', 'unknown'):
        raise ValueError('unsupported finding status')
    run = _validated_run(path, run_id)
    rows = [
        {'id': row['fingerprint'], 'run_id': run_id, **row}
        for row in run['findings']
        if (origin is None or row['origin_principal_id'] == origin)
        and (status is None or row['status'] == status)
    ]
    return _page(rows, offset, limit)


def evidence(path: PathLike, revision: str, evidence_id: str) -> dict:
    with connection(path) as db:
        row = db.execute(
            'SELECT source,observed_at,coverage,excerpt FROM evidence_records WHERE dir_id=? AND id=?',
            (revision, evidence_id),
        ).fetchone()
    if row is None:
        raise ValueError('unknown evidence')
    source, observed_at, coverage, excerpt = row
    return dict(id=evidence_id, dir_id=revision, source=source, observed_at=observed_at,
                coverage=coverage, excerpt=json.loads(excerpt))


def inspect(path: PathLike, run_id: str, finding_id: str) -> dict:
    run = _validated_run(path, run_id)
    for finding in run['findings']:
        if finding['fingerprint'] == finding_id:
            try:
                records = [evidence(path, run['dir_id'], ref) for ref in finding['evidence_ids']]
            except ValueError:
                raise RuntimeError('finding evidence unavailable') from None
            return {'id': finding_id, 'run_id': run_id, **finding, 'evidence': records,
                    'details': _describe(finding, _objects(path, run['dir_id']))}
    raise ValueError('unknown finding')


def export_run(path: PathLike, run_id: str) -> dict:
    run = _validated_run(path, run_id)
    references = sorted({ref for finding in run['findings'] for ref in finding['evidence_ids']})
    try:
        records = [evidence(path, run['dir_id'], ref) for ref in references]
    except ValueError:
        raise RuntimeError('finding evidence unavailable') from None
    return {'id': run_id, **run, 'ruleset': _rule(path, run['ruleset_id']), 'evidence': records}


def _domain_context(revision: str, data: dict, correlation: str, names: dict) -> dict:
    """Report named references verbatim. The trust contract has no endpoint GUID."""
    identity = ('conflicting' if correlation.startswith('conflict:') else
                'synthetic' if correlation.startswith('synthetic:') else
                'unverified' if correlation.startswith('unverified:') else 'verified')
    references = []
    source = data.get('diagnostics', {}).get('trust_source', 'unknown')
    for field, provenance in [('trusts', source), ('supplied_trusts', 'operator')]:
        for index, row in enumerate(data.get(field, [])):
            references.append(dict(**row, source=provenance, resolution='unresolved',
                                   revision=revision, field=field, index=index))
    return dict(identity_status=identity,
                name_collision=len(names.get(data.get('domain', '').casefold(), set())) > 1,
                relationship_status='unresolved' if references else 'unknown',
                domain_references=references)


def collections(path: PathLike, revision: str | None = None, *, offset=0, limit=-1) -> list[dict]:
    with connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        ambiguous = conflicts(db)
        names = {}
        for label, guid in db.execute(
                "SELECT DISTINCT json_extract(payload,'$.domain'),domain_id FROM directory_revisions "
                "WHERE source='ldaps_base' AND json_extract(payload,'$.domain_guid') IS NOT NULL"):
            names.setdefault(label.casefold(), set()).add(guid)
        rows = db.execute(
            "SELECT d.id,d.domain_id,d.source,c.coverage,CASE WHEN d.source='ldaps_base' THEN d.payload END, "
            "json_array_length(d.payload,'$.relationships'),json_array_length(d.payload,'$.permission_records'), "
            "json_array_length(d.payload,'$.unresolved_memberships'),"
            "json_array_length(d.payload,'$.unresolved_permissions'), "
            "json_array_length(d.payload,'$.gpo_links'),json_array_length(d.payload,'$.gpos') "
            'FROM directory_revisions d '
            'JOIN collection_context c ON d.id=c.dir_id WHERE (? IS NULL OR d.id=?) ORDER BY d.rowid DESC LIMIT ? OFFSET ?',
            (revision, revision, limit, offset),
        ).fetchall()
        counts = {row[0]: quality.recorded_decoding(db, row[0]) or {} for row in rows if row[2] == 'ldaps_base'}
    collections = []
    for (key, domain, source, coverage, payload, memberships, permissions,
         unresolved_memberships, unresolved_permissions, gpo_links, gpos) in rows:
        metadata = json.loads(payload) if source == 'ldaps_base' else {}
        if payload and (hashlib.sha256(payload.encode()).hexdigest() != key or
                        metadata.get('domain_guid', metadata['domain']) != domain):
            raise RuntimeError('invalid domain provenance')
        gaps = sorted(category for category, fields in counts.get(key, {}).items()
                      if any(set(values) & quality.DECODE_LOSSES for values in fields.values()))
        identity = metadata.get('identity_guid')
        diagnostic = metadata.get('diagnostics', {})
        partial = (gaps or metadata.get('not_observed') or metadata.get('inventory', {}).get('truncated')
                   or diagnostic.get('malformed') or diagnostic.get('unavailable'))
        correlation = domain_key(key, domain, source, metadata, ambiguous)
        name = next((obj['name'] for obj in metadata.get('objects', []) if obj['id'] == identity), None)
        collections.append(dict(
            # An omitted input is unknown. Zero means an explicitly empty list.
            **_domain_context(key, metadata, correlation, names), decode_gaps=gaps,
            membership_records=memberships, permission_records=permissions,
            unresolved_memberships=unresolved_memberships,
            unresolved_permissions=unresolved_permissions,
            gpo_links=gpo_links, gpos=gpos,
            status=('Imported' if not metadata else 'Partial' if partial else 'Completed within scope'),
            id=key, domain_id=metadata.get('domain', domain), domain_key=correlation,
            domain_guid=metadata.get('domain_guid'), identity_conflict=correlation.startswith('conflict:'),
            identity_guid=identity, identity_name=name, forest_root=metadata.get('forest_root'),
            domain_sid=metadata.get('domain_sid'),
            permission_gaps=bool('permission_records' in gaps or diagnostic.get('malformed') or diagnostic.get('unavailable')),
            trust_source=diagnostic.get('trust_source', 'unknown'),
            supplied_trusts=metadata.get('supplied_trusts'),
            trusts=metadata.get('trusts') if 'trusts' in metadata else None,
            source=source, coverage=coverage, scope=metadata.get('scope'),
            started_at=metadata.get('started_at'), ended_at=metadata.get('ended_at'),
            not_observed=metadata.get('not_observed'),
        ))
    return collections


def collection_page(path, offset: int, limit: int) -> dict:
    from cashewf.storage.workspace import failures
    with connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        total, = db.execute('SELECT count(*) FROM directory_revisions').fetchone()
        items = collections(db, offset=offset, limit=limit)
        attempts = failures(db, offset=offset, limit=limit)
        count = 0
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_failures'").fetchone():
            count, = db.execute('SELECT count(*) FROM scan_failures').fetchone()
        return dict(items=items, offset=offset, limit=limit, total=total, failures=attempts, failures_total=count)


def objects(path: PathLike, revision: str, offset: int, limit: int, q: str = '', kind: str = '') -> dict:
    """Search only the stored objects of one scan, before applying pagination."""
    if not 0 <= offset <= 2**63 - 1 or not 1 <= limit <= LIMIT:
        raise ValueError('invalid page')
    if len(q) > 256 or '\x00' in q:
        raise ValueError('invalid search')
    if kind not in ('', 'user', 'computer', 'group', 'ou', 'container', 'gpo'):
        raise ValueError('invalid type')
    query = q.strip().casefold()
    with connection(path) as db:
        if not db.execute('SELECT 1 FROM directory_revisions WHERE id=?', (revision,)).fetchone():
            raise ValueError('unknown observation')
        where = ' FROM ad_objects WHERE dir_id=?'
        params = [revision]
        if kind:
            where += ' AND type=?'
            params.append(kind)
        if query:
            # SQLite NOCASE is ASCII-only. instr treats % and _ as literal characters.
            db.create_function('casefold', 1, str.casefold, deterministic=True)
            where += (" AND (instr(casefold(name),?) OR instr(type,?) OR instr(object_id,?)"
                      " OR instr(casefold(coalesce(dn,'')),?) OR instr(casefold(fixture_id),?))")
            params.extend([query] * 5)
        total = db.execute('SELECT count(*)' + where, params).fetchone()[0]
        rows = db.execute(
            'SELECT object_id,name,type,dn' + where + ' ORDER BY name COLLATE NOCASE,object_id LIMIT ? OFFSET ?',
            (*params, limit, offset),
        )
        items = [dict(id=key, name=name, type=kind, dn=dn) for key, name, kind, dn in rows]
    return dict(items=items, total=total, offset=offset, limit=limit)


def _missing_evidence(path, before, after, kind):
    scans = []
    for revision in (before, after):
        rows = collections(path, revision)
        if not rows:
            raise ValueError('unknown observation')
        scans.append(rows[0])
    required = {'memberships': 'membership_records'}
    if kind == 'findings':
        required['permissions'] = 'permission_records'
    missing = [label for label, field in required.items() if any(
        s[field] is None or (label == 'memberships' and 'relationships' in s['decode_gaps']) or (label == 'permissions' and s['permission_gaps']) for s in scans)]
    return missing, len(missing) == len(required)


def _shared_findings(first, second, missing):
    if not missing:
        return first, second
    allowed = RULE_ID if 'permissions' in missing else 'permission-evidence'
    return tuple([item for item in rows if item['rule_id'] == allowed] for rows in (first, second))


def observations(path: PathLike, before: str, after: str, offset: int, limit: int, kind='objects') -> dict:
    if kind == 'assessments':
        if offset < 0 or not 1 <= limit <= LIMIT:
            raise ValueError('invalid page')
        result = assessment.compare(path, before, after)
        return {**result, **_page(result['items'], offset, limit)}
    quality_context = []
    with connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        for revision in (before, after):
            verify_projection(db, revision)
            decision = quality.read(db, revision)
            quality_context.append(dict(revision=revision, completeness=decision['completeness'],
                                        decision=decision['decision'], limitations=decision['reasons']))
        diff = compare_directory(db, before, after)
    if not diff['comparable'] and not diff['visibility_only']:
        raise ValueError('different or unverified domains')
    if kind == 'objects':
        for item in diff['objects']:
            if item['before'] and item['after']:
                item['unavailable_fields'] = [k for k in item['changed_fields']
                                              if item['before'][k] is None or item['after'][k] is None]
                item['changed_fields'] = [k for k in item['changed_fields'] if k not in item['unavailable_fields']]
                if item['unavailable_fields'] and not item['changed_fields']:
                    item['status'] = 'VISIBILITY_DIFFERS'
        return {**_page(diff['objects'], offset, limit), 'visibility_only': diff['visibility_only'],
                'quality_context': quality_context}
    if kind not in ('memberships', 'findings'):
        raise ValueError('unknown comparison')
    missing, unavailable = _missing_evidence(path, before, after, kind)
    context = {'quality_context': quality_context, 'visibility_only': diff['visibility_only'], 'missing_inputs': missing}
    if unavailable:
        return {**_page([], offset, limit), **context, 'unavailable': True}
    names = {side: {o['object_id']: o[side]['name'] for o in diff['objects'] if o[side]}
             for side in ('before', 'after')}
    rows = []
    if kind == 'memberships':
        for edge in diff['relationships']:
            row = {key: edge[key] for key in ('status', 'before_evidence', 'after_evidence')}
            for side in names:
                row[side] = (f"{names[side][edge['source']]} → {names[side][edge['target']]}"
                             if edge[side + '_evidence'] else None)
            rows.append(row)
    elif kind == 'findings':
        a, b = (_scan_analysis(path, revision) for revision in (before, after))
        if a is None or b is None:
            return {**_page([], offset, limit), **context, 'unavailable': True, 'missing_analysis': True}
        selections = [history.load(path, 'set', run['identity_id'])['identities'] for run in (a, b)]
        if selections[0] != selections[1]:
            context.update(visibility_only=True, different_selection=True)
        a, b = _shared_findings(a['findings'], b['findings'], missing)
        for change in _finding_changes(a, b, ['dir_id']):
            status = change['status']
            if context['visibility_only']:
                status = {'modified': 'values_differ', 'newly_observed': 'only_in_second',
                          'not_observed': 'only_in_first'}.get(status, status)
            row = {'status': status}
            for side in names:
                item = change[side]
                row[side] = _describe(item, names[side]) if item else None
            rows.append(row)
    return {**_page(rows, offset, limit), **context}


def _objects(path: PathLike, revision: str) -> dict:
    with connection(path) as db:
        return dict(db.execute('SELECT object_id,name FROM ad_objects WHERE dir_id=?', (revision,)))


def identities(path: PathLike, run_id: str) -> list[dict]:
    run = _validated_run(path, run_id)
    source = _membership(path, run)
    names = _objects(path, run['dir_id'])
    return [{'id': result['identity'], 'name': names[result['identity']]} for result in source['results']]


def graph(path: PathLike, run_id: str, origin: str, limit: int = LIMIT, *, permissions=False,
          offset: int = 0, focus: str = '', kind: str = '', query: str = '') -> dict:
    if not 1 <= limit <= LIMIT or not 0 <= offset < 2**63 or kind not in ('', 'member_of', 'permission'):
        raise ValueError('invalid graph page')
    if len(query) > 256 or '\0' in query:
        raise ValueError('invalid graph limit')
    run = _validated_run(path, run_id)
    source = _membership(path, run)
    result = next((result for result in source['results'] if result['identity'] == origin), None)
    if result is None:
        raise ValueError('unknown assessed identity')
    edges = [{'kind': 'member_of', **edge} for edge in result['observed_edges']]
    if permissions:
        for finding in run['findings']:
            if finding['rule_id'] == 'permission-evidence' and finding['origin_principal_id'] == origin:
                edges.append(dict(kind='permission', source=origin, target=finding['target_object_id'],
                                  evidence_id=finding['evidence_ids'][0], permission=finding['permission'],
                                  evidence_ids=finding['evidence_ids'], status=finding['status'],
                                  effects=finding['observed_effects']))
    names = _objects(path, run['dir_id'])
    if focus:
        edges = [e for e in edges if focus in (e['source'], e['target'])]
        if not edges and focus != origin:
            raise ValueError('object outside assessed relationships')
    if kind:
        edges = [e for e in edges if e['kind'] == kind]
    if query.strip():
        match = query.strip().casefold()
        edges = [e for e in edges if any(match in names[k].casefold() for k in (e['source'], e['target']))]
    total = len(edges)
    edges = edges[offset:offset + limit]
    node_ids = {focus or origin}
    for edge in edges:
        node_ids.update((edge['source'], edge['target']))
    return {
        'revision': run['dir_id'], 'focus': focus or origin, 'total': total, 'offset': offset, 'limit': limit,
        'nodes': [{'id': key, 'name': names[key]} for key in sorted(node_ids)],
        'edges': edges, 'coverage': result['coverage'], 'truncated': offset > 0 or offset + len(edges) < total,
    }


def difference(path: PathLike, before: str, after: str) -> dict:
    a, b = (_validated_run(path, key) for key in (before, after))
    changed = [key for key in ('dir_id', 'identity_id', 'ruleset_id') if a[key] != b[key]]
    # Existing identity sets are bound to a directory revision. Compare the
    # stable assessed principals to distinguish a rebind from a selection change.
    if 'dir_id' in changed and 'identity_id' in changed:
        left, right = (history.load(path, 'set', item['identity_id']) for item in (a, b))
        if left['identities'] == right['identities']:
            changed.remove('identity_id')
    if len(changed) > 1:
        return {'status': 'not_comparable', 'changed_dimensions': changed,
                'reason': 'Multiple input dimensions changed.', 'changes': []}
    if changed == ['dir_id'] and not comparable_context(path, a['dir_id'], b['dir_id']):
        return {'status': 'not_comparable', 'changed_dimensions': changed,
                'reason': 'Domain identity, collector or observation scope differs.', 'changes': []}
    first, second = a['findings'], b['findings']
    context = {}
    if changed == ['dir_id']:
        missing, unavailable = _missing_evidence(path, a['dir_id'], b['dir_id'], 'findings')
        if missing:
            context['missing_inputs'] = missing
        if unavailable:
            return {**context, 'status': 'not_comparable', 'changed_dimensions': changed,
                    'reason': 'No shared evidence categories.', 'changes': []}
        first, second = _shared_findings(first, second, missing)
    return {**context, 'status': 'comparable', 'changed_dimensions': changed,
            'changes': _finding_changes(first, second, changed)}


def _finding_changes(first, second, changed):
    left, right = ({f['fingerprint']: f for f in rows} for rows in (first, second))
    changes = []
    for key in sorted(left.keys() | right.keys()):
        old, new = left.get(key), right.get(key)
        if old and new:
            status = 'unchanged' if old['state_hash'] == new['state_hash'] else 'modified'
            reason = {
                'unchanged': 'Finding state is unchanged.',
                'modified': 'Finding state changed.',
            }[status]
            if changed == ['ruleset_id'] and status == 'modified':
                status, reason = 'interpretation_changed', 'Ruleset classification changed.'
        elif changed == ['identity_id']:
            status = 'newly_relevant' if new else 'no_longer_relevant'
            reason = 'Assessed principal selection changed.'
        else:
            status = 'newly_observed' if new else 'not_observed'
            reason = 'The observations do not establish a directory change.'
        changes.append({'fingerprint': key, 'status': status, 'reason': reason, 'before': old, 'after': new})
    return changes


def compare_runs(path: PathLike, before: str, after: str) -> dict:
    with connection(path) as db:
        if history.has_once(db, 'analysis', before) or history.has_once(db, 'analysis', after):
            return difference(path, before, after)
    return compare(path, before, after)


def compare_page(path: PathLike, before: str, after: str, offset: int, limit: int) -> dict:
    result = difference(path, before, after)
    page = _page(result['changes'], offset, limit)
    return {**result, 'changes': page['items'], **page}


def _describe(row, names):
    origin = row['origin_principal_id']
    source = row.get('source_object_id', origin)
    target = row['target_object_id']
    return {
        'source_id': source, 'principal_id': origin, 'target_id': target,
        'evidence_ids': row['evidence_ids'], 'rule_id': row['rule_id'],
        'effective_access': 'unknown',
        'summary': row['summary'], 'status': row['status'], 'principal': names[origin],
        'priority_basis': ('Target explicitly marked critical by the selected ruleset'
                           if row['critical_asset'] else 'No critical designation in the selected ruleset'),
        'evidence_kind': 'derived_membership' if source != origin else 'observed',
        'review_reason': ('Recorded effects disagree. Verify scope, ordering and exceptions with the owner.'
                          if row['status'] == 'unknown' else 'Verify the recorded relationship against intended scope.'),
        'source': names[source], 'target': names[target], 'permission': row.get('permission'),
        'effects': row.get('observed_effects', []), 'limitations': row['limitations'],
        'interpretation': 'Nested membership inferred from observed edges' if source != origin
                          else 'Conflicting records' if row['status'] == 'unknown' else 'Direct observation',
    }


def _scan_analysis(path, revision):
    """Prefer the saved automatic analysis. Avoid mixing manual ruleset revisions."""
    runs = list_runs(path, revision)
    default = [r for r in runs if r['ruleset_id'] == DEFAULT_RULESET]
    if not default:
        return None
    selected = next((r for r in default if r['trigger'] == 'scan'), default[-1])
    return _validated_run(path, selected['id'])


def _scan_findings(path, revision):
    run = _scan_analysis(path, revision)
    return run['findings'] if run else None


def overview(path, revision):
    scans = collections(path, revision)
    if not scans:
        raise ValueError('unknown observation')
    rows = _scan_findings(path, revision)
    scan = scans[0]
    has_inputs = scan['membership_records'] is not None or scan['permission_records'] is not None
    with connection(path) as db:
        counts = dict(db.execute(
            'SELECT type,count(*) FROM ad_objects WHERE dir_id=? GROUP BY type', (revision,)
        ))
    names = _objects(path, revision) if rows else {}
    return {'counts': counts, 'finding_count': len(rows) if has_inputs and rows is not None else None,
            'analysis_available': rows is not None, 'effective_access': 'unknown',
            'findings': [_describe(row, names) for row in (rows or [])[:5]]}


def object_detail(path, revision, key, membership_offset=0, finding_offset=0, limit=LIMIT):
    if not 1 <= limit <= LIMIT or not all(0 <= n < 2**63 for n in (membership_offset, finding_offset)):
        raise ValueError('invalid detail page')
    with connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        verify_projection(db, revision)
        record = db.execute(
            'SELECT o.name,o.type,o.dn,o.sid,e.observed_at,e.id FROM ad_objects o JOIN evidence_records e '
            'ON o.dir_id=e.dir_id AND o.evidence_id=e.id WHERE o.dir_id=? AND o.object_id=?',
            (revision, key),
        ).fetchone()
        if not record:
            raise ValueError('unknown object')
        where = ' FROM relationships WHERE dir_id=? AND (source_id=? OR target_id=?)'
        params = (revision, key, key)
        count, = db.execute('SELECT count(*)' + where, params).fetchone()
        edges = db.execute('SELECT source_id,target_id,evidence_id' + where +
                           ' ORDER BY source_id,target_id LIMIT ? OFFSET ?', (*params, limit, membership_offset)).fetchall()
        names = _objects(db, revision)
        analysis = _scan_findings(db, revision)
    findings = [row for row in analysis or []
                if key in (row['origin_principal_id'], row['target_object_id'], row.get('source_object_id'))]
    return {
        'id': key, 'revision': revision, **dict(zip(('name', 'type', 'dn', 'sid', 'observed_at', 'evidence_id'), record)),
        'membership_total': count, 'finding_total': len(findings), 'limit': limit,
        'membership_offset': membership_offset, 'finding_offset': finding_offset,
        'memberships': [{'source': names[a], 'target': names[b], 'related': b if a == key else a,
                         'evidence_id': ref} for a, b, ref in edges],
        'analysis_available': analysis is not None,
        'findings': [_describe(row, names) for row in findings[finding_offset:finding_offset+limit]],
        'truncated': count > limit or len(findings) > limit,
    }


@limits.bounded
def report(path, revision):
    """Export only public observation fields, never authentication/session state."""
    scans = collections(path, revision)
    if not scans:
        raise ValueError('unknown scan')
    scan = scans[0]
    context = {field: scan[field] for field in (
        'domain_id', 'identity_name', 'identity_guid', 'started_at', 'ended_at', 'source', 'status', 'coverage',
        'membership_records', 'permission_records', 'domain_sid', 'forest_root', 'trust_source',
        'identity_status', 'name_collision', 'relationship_status', 'domain_references',
    )}
    context.update(revision=revision, domain_guid=scan['domain_guid'], identity_conflict=scan['identity_conflict'],
                   scope=scan['scope'], not_observed=scan['not_observed'])
    result = assessment.evaluate(path, revision)
    context.update(catalogue_version=result['catalogue_version'], ingestion=result['decision'], quality_limits=result['limitations'],
                   completeness=result['completeness'], catalogue_id=result['catalogue_id'],
                   recorded_catalogue_id=result['recorded_catalogue_id'],
                   control_status=[m['rule']['id'] + ' ' + m['verdict'] for m in result['modules']])
    with connection(path) as db:
        records = db.execute(
            'SELECT object_id,name,type,dn,sid FROM ad_objects WHERE dir_id=? ORDER BY object_id', (revision,)
        )
        items = [dict(zip(('id', 'name', 'type', 'dn', 'sid'), row)) for row in records]
    names = {item['id']: item['name'] for item in items}
    findings = _scan_findings(path, revision)
    wanted = {key for row in [*(findings or []), *result['items']] for key in row['evidence_ids']}
    evidence_rows = []
    if wanted:
        with connection(path) as db:
            for ref, source, time, coverage, excerpt in db.execute(
                    'SELECT id,source,observed_at,coverage,excerpt FROM evidence_records WHERE dir_id=? ORDER BY id',
                    (revision,)):
                if ref in wanted:
                    if len(evidence_rows) % 512 == 0:
                        limits.check()
                    evidence_rows.append(dict(id=ref, dir_id=revision, source=source, observed_at=time,
                                              coverage=coverage, excerpt=json.loads(excerpt)))
        if len(evidence_rows) != len(wanted):
            raise RuntimeError('incomplete report evidence')
    context['effective_access'] = 'unknown'
    return {'context': context, 'objects': items, 'evidence': evidence_rows, 'assessments': result, 'quality': quality.read(path, revision), 'analysis_available': findings is not None,
            'findings': [_describe(row, names) for row in findings or []]}


def report_csv(data, *, sink=None):
    def safe(value):
        if isinstance(value, list):
            value = ' | '.join(value) if all(isinstance(v, str) for v in value) else history.encode(value)
        if isinstance(value, str) and (value.lstrip().startswith(('=', '+', '-', '@'))
                                      or value.startswith(('\t', '\r', '\n'))):
            return "'" + value
        return value

    output = io.StringIO(newline='') if sink is None else sink
    fields = ['record', 'evidence_ids', 'rule_id', 'rule_version', 'review_only', 'confidence', 'severity',
              'control_group', 'control_verdict', 'guidance', 'category_coverage', 'review_execution', *data['context'], 'analysis_available', 'id', 'name', 'type', 'dn', 'sid', 'summary', 'finding_status',
              'principal_id', 'principal', 'source_id', 'source_object', 'target_id', 'target', 'permission', 'effects',
              'interpretation', 'limitations', 'priority_basis', 'evidence_kind', 'review_reason']
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    context = dict(data['context'], analysis_available=data['analysis_available'])
    context['category_coverage'] = history.encode({k: v['completeness'] for k, v in data['quality']['categories'].items()})
    context['review_execution'] = history.encode([
        [m['rule']['id'], m['rule']['version'], m['status'], m.get('reason')] for m in data['assessments']['modules']])
    for field in ('membership_records', 'permission_records'):
        if context[field] is None:
            context[field] = 'unavailable'
    if not data['objects'] and not data['findings']:
        writer.writerow({'record': 'context', **{key: safe(value) for key, value in context.items()}})
    for kind in ('objects', 'findings'):
        for item in data[kind]:
            row = dict(item)
            if kind == 'findings':
                row['finding_status'] = row.pop('status')
                row['source_object'] = row.pop('source')
            row.update(context, record=kind[:-1])
            writer.writerow({key: safe(value) for key, value in row.items()})
    rules = {m['rule']['id']: m['rule'] for m in data['assessments']['modules']}
    for item in data['assessments']['items']:
        rule = rules[item['rule_id']]
        row = {k: item[k] for k in ('id', 'rule_id', 'rule_version', 'evidence_ids',
                                    'review_only', 'confidence', 'severity')}
        row.update(context, record='assessment', control_group=history.encode(item['group']),
                   effects=item['values'], control_verdict=item['verdict'],
                   guidance=rule['remediation'], limitations=[rule['impact'], rule['false_positives']])
        writer.writerow({key: safe(value) for key, value in row.items()})
    return output.getvalue() if sink is None else None


@limits.bounded
def uncertainties(path, revision, offset=0, limit=25):
    """Project recorded external references, control exceptions and missing categories."""
    if offset < 0 or not 1 <= limit <= LIMIT:
        raise ValueError('invalid page')
    with connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        result = assessment.evaluate(db, revision)
        decision = quality.read(db, revision)
        items = []
        for key, entry in decision['categories'].items():
            for field, values in entry.get('decoding', {}).items():
                if quality.DECODE_LOSSES.intersection(values):
                    items.append(dict(category=key, reason='decoding_gap', field=field, counts=values,
                                      object_id=None, evidence_ids=[]))
            if entry['state'] in ('missing', 'unavailable', 'not_requested', 'malformed') or (
                    entry['rejected_records'] or entry['unavailable_records']):
                items.append(dict(category=key, reason=entry['state'] if not (
                    entry['rejected_records'] or entry['unavailable_records']) else 'descriptor_gaps',
                    unavailable=entry['unavailable_records'], malformed=entry['rejected_records'],
                    object_id=None, evidence_ids=[]))
        subjects = {m['rule']['id']: m['rule']['subject'] for m in result['modules']}
        for module in result['modules']:
            if module['status'] == 'failed':
                items.append(dict(category=module['rule']['id'], reason='evaluation_failed',
                                  object_id=None, evidence_ids=[]))
        for item in result['items']:
            if item['review_only'] or item['verdict'] == 'unknown':
                items.append(dict(category=item['rule_id'], reason=' / '.join(item['values']),
                                  object_id=item['group'][subjects[item['rule_id']]],
                                  evidence_ids=item['evidence_ids'], review_only=item['review_only']))
        for ref, excerpt in db.execute(
                """SELECT id,excerpt FROM evidence_records WHERE dir_id=? AND
                   (json_type(excerpt,'$.external_dn')='text' OR json_type(excerpt,'$.trustee_sid')='text')
                   ORDER BY id""", (revision,)):
            row = json.loads(excerpt)
            membership = 'external_dn' in row
            items.append(dict(category='unresolved_memberships' if membership else 'unresolved_permissions',
                              reason='unresolved_member_endpoint' if membership else 'unresolved_trustee',
                              reference=row.get('external_dn', row.get('trustee_sid')),
                              object_id=row['observed_id'] if membership else row['target'], evidence_ids=[ref]))
        limits.check()
        return dict(revision=revision, **_page(items, offset, limit))

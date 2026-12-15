"""Offline application services shared by the CLI and Discovery Board."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import uuid

from cashewf.diff.membership import compare
from cashewf.diff.directory import compare_directory
from cashewf.identities import history
from cashewf.storage.workspace import connect, connection, init, insert_revision, validate_live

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
    with closing(connect(path)) as db:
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
    with connection(path) as db:
        rows = db.execute(
            "SELECT e.id,e.excerpt,d.domain_id FROM evidence_records e "
            "JOIN directory_revisions d ON d.id=e.dir_id WHERE e.dir_id=? "
            "AND json_type(e.excerpt, '$.permission')='text' ORDER BY e.id", (revision,)
        ).fetchall()
    subjects = {}
    for evidence_id, excerpt, domain in rows:
        record = json.loads(excerpt)
        origin = str(uuid.uuid5(uuid.NAMESPACE_DNS, domain + ':' + record['principal']))
        if origin not in origins:
            continue
        target = str(uuid.uuid5(uuid.NAMESPACE_DNS, domain + ':' + record['target']))
        subjects.setdefault((origin, target, record['permission']), []).append((record['effect'], evidence_id))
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


def save_scan(path: PathLike, data: dict) -> str:
    """Publish an observation, its collecting identity and analysis together."""
    payload = validate_live(data)
    if data['schema_version'] != 2:
        raise ValueError('scan requires domain and account GUIDs')
    if not Path(path).exists():
        init(path)
    with connection(path) as db:
        db.execute('BEGIN IMMEDIATE')
        revision = insert_revision(db, payload, data['domain_guid'], 'ldaps_base')
        selection = history.register(db, revision, [data['identity_guid']])
        return analyze(db, selection, trigger='scan')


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
    return history.save_once(path, 'analysis', [revision, selection, rule_id], payload, membership=run)


def run_summary(path: PathLike, run_id: str) -> dict:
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


def findings(
    path: PathLike, run_id: str, origin: str | None = None, offset: int = 0,
    limit: int = LIMIT, status: str | None = None,
) -> dict:
    if status not in (None, 'observed', 'unknown'):
        raise ValueError('unsupported finding status')
    run = history.load_once(path, 'analysis', run_id)
    rows = [
        {'id': row['fingerprint'], 'run_id': run_id, **row}
        for row in run['findings']
        if (origin is None or row['origin_principal_id'] == origin)
        and (status is None or row['status'] == status)
    ]
    return _page(rows, offset, limit)


def evidence(path: PathLike, revision: str, evidence_id: str) -> dict:
    with closing(connect(path)) as db:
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
    run = history.load_once(path, 'analysis', run_id)
    for finding in run['findings']:
        if finding['fingerprint'] == finding_id:
            try:
                records = [evidence(path, run['dir_id'], ref) for ref in finding['evidence_ids']]
            except ValueError:
                raise RuntimeError('finding evidence unavailable') from None
            return {'id': finding_id, 'run_id': run_id, **finding, 'evidence': records}
    raise ValueError('unknown finding')


def export_run(path: PathLike, run_id: str) -> dict:
    run = history.load_once(path, 'analysis', run_id)
    references = sorted({ref for finding in run['findings'] for ref in finding['evidence_ids']})
    try:
        records = [evidence(path, run['dir_id'], ref) for ref in references]
    except ValueError:
        raise RuntimeError('finding evidence unavailable') from None
    return {'id': run_id, **run, 'ruleset': _rule(path, run['ruleset_id']), 'evidence': records}


def collections(path: PathLike) -> list[dict]:
    with closing(connect(path)) as db:
        rows = db.execute(
            "SELECT d.id,d.domain_id,d.source,c.coverage,CASE WHEN d.source='ldaps_base' THEN d.payload END "
            'FROM directory_revisions d '
            'JOIN collection_context c ON d.id=c.dir_id ORDER BY d.rowid DESC'
        ).fetchall()
    collections = []
    for key, domain, source, coverage, payload in rows:
        metadata = json.loads(payload) if source == 'ldaps_base' else {}
        identity = metadata.get('identity_guid')
        domain_key = 'synthetic:' + domain if source == 'synthetic_fixture' else metadata.get(
            'domain_guid', 'unverified:' + key
        )
        name = next((obj['name'] for obj in metadata.get('objects', []) if obj['id'] == identity), None)
        collections.append(dict(
            id=key, domain_id=metadata.get('domain', domain), domain_key=domain_key,
            identity_guid=identity, identity_name=name, forest_root=metadata.get('forest_root'),
            trusts=metadata.get('trusts', []), source=source, coverage=coverage, scope=metadata.get('scope'),
            started_at=metadata.get('started_at'), ended_at=metadata.get('ended_at'),
            not_observed=metadata.get('not_observed'),
        ))
    return collections


def objects(path: PathLike, revision: str, offset: int, limit: int, q: str = '') -> dict:
    """Search only the stored objects of one scan, before applying pagination."""
    if not 0 <= offset <= 2**63 - 1 or not 1 <= limit <= LIMIT:
        raise ValueError('invalid page')
    if len(q) > 256 or '\x00' in q:
        raise ValueError('invalid search')
    query = q.strip().casefold()
    with closing(connect(path)) as db:
        if not db.execute('SELECT 1 FROM directory_revisions WHERE id=?', (revision,)).fetchone():
            raise ValueError('unknown observation')
        where = ' FROM ad_objects WHERE dir_id=?'
        params = [revision]
        if query:
            # SQLite NOCASE is ASCII-only. instr treats % and _ as literal characters.
            db.create_function('casefold', 1, str.casefold, deterministic=True)
            where += (" AND (instr(casefold(name),?) OR instr(type,?) OR instr(object_id,?)"
                      " OR instr(casefold(coalesce(dn,'')),?))")
            params.extend([query] * 4)
        total = db.execute('SELECT count(*)' + where, params).fetchone()[0]
        rows = db.execute(
            'SELECT object_id,name,type,dn' + where + ' ORDER BY name COLLATE NOCASE,object_id LIMIT ? OFFSET ?',
            (*params, limit, offset),
        )
        items = [dict(id=key, name=name, type=kind, dn=dn) for key, name, kind, dn in rows]
    return dict(items=items, total=total, offset=offset, limit=limit)


def observations(path: PathLike, before: str, after: str, offset: int, limit: int) -> dict:
    diff = compare_directory(path, before, after)
    if not diff['comparable'] and not diff['visibility_only']:
        raise ValueError('different or unverified domains')
    page = _page(diff['objects'], offset, limit)
    return {**page, 'visibility_only': diff['visibility_only']}


def _objects(path: PathLike, revision: str) -> dict:
    with closing(connect(path)) as db:
        return dict(db.execute('SELECT object_id,name FROM ad_objects WHERE dir_id=?', (revision,)))


def identities(path: PathLike, run_id: str) -> list[dict]:
    run = history.load_once(path, 'analysis', run_id)
    source = history.load(path, 'run', run['membership_run'])
    names = _objects(path, run['dir_id'])
    return [{'id': result['identity'], 'name': names[result['identity']]} for result in source['results']]


def graph(path: PathLike, run_id: str, origin: str, limit: int = LIMIT) -> dict:
    if not 1 <= limit <= LIMIT:
        raise ValueError('invalid graph limit')
    run = history.load_once(path, 'analysis', run_id)
    source = history.load(path, 'run', run['membership_run'])
    result = next((result for result in source['results'] if result['identity'] == origin), None)
    if result is None:
        raise ValueError('unknown assessed identity')
    edges = result['observed_edges'][:limit]
    node_ids = {origin}
    for edge in edges:
        node_ids.update((edge['source'], edge['target']))
    names = _objects(path, run['dir_id'])
    return {
        'nodes': [{'id': key, 'name': names[key]} for key in sorted(node_ids)],
        'edges': [{'kind': 'member_of', **edge} for edge in edges],
        'coverage': result['coverage'], 'truncated': len(result['observed_edges']) > limit,
    }


def difference(path: PathLike, before: str, after: str) -> dict:
    a, b = (history.load_once(path, 'analysis', key) for key in (before, after))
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
    if changed == ['dir_id']:
        with closing(connect(path)) as db:
            scopes = []
            for item in (a, b):
                domain, source, payload = db.execute(
                    'SELECT domain_id,source,payload FROM directory_revisions WHERE id=?', (item['dir_id'],)
                ).fetchone()
                data = json.loads(payload)
                if source == 'ldaps_base' and not data.get('domain_guid'):
                    domain = 'unverified:' + item['dir_id']
                scopes.append((domain, source, data.get('identity_guid'),
                               sorted(dn.casefold() for dn in data.get('scope', []))))
        if scopes[0] != scopes[1]:
            return {'status': 'not_comparable', 'changed_dimensions': changed,
                    'reason': 'Directory domain, observation source, or selected scope differs.', 'changes': []}
    left, right = ({f['fingerprint']: f for f in item['findings']} for item in (a, b))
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
    return {'status': 'comparable', 'changed_dimensions': changed, 'changes': changes}


def compare_runs(path: PathLike, before: str, after: str) -> dict:
    with closing(connect(path)) as db:
        if history.has_once(db, 'analysis', before) or history.has_once(db, 'analysis', after):
            return difference(path, before, after)
    return compare(path, before, after)


def compare_page(path: PathLike, before: str, after: str, offset: int, limit: int) -> dict:
    result = difference(path, before, after)
    page = _page(result['changes'], offset, limit)
    return {**result, 'changes': page['items'], 'total': page['total']}

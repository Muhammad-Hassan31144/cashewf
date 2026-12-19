"""Local observation storage and canonical fixture validation."""
import hashlib
import json
import os
import re
import sqlite3
import uuid
from datetime import datetime, timedelta
from importlib.resources import files
from pathlib import Path
from contextlib import closing, contextmanager

from cashewf import limits
from cashewf.application.catalogue import ceiling, collection
from cashewf.context import controller_host, validate_domain

SCHEMA_VERSION = 4
SID = re.compile(r'S-\d+-\d+(?:-\d+)+')
OBJECT_TYPES = ('user', 'group', 'computer', 'ou', 'container', 'gpo')
PERMISSION_LIMIT = ceiling('permission_records')
RELATIONSHIP_LIMIT = ceiling('relationships')
GPO_LIMIT = ceiling('gpos')
GPO_LINK_LIMIT = ceiling('gpo_links')

DDL = '''CREATE TABLE directory_revisions (id TEXT PRIMARY KEY, payload TEXT NOT NULL);
CREATE TRIGGER immutable_update BEFORE UPDATE ON directory_revisions BEGIN SELECT RAISE(ABORT, 'immutable'); END;
CREATE TRIGGER immutable_delete BEFORE DELETE ON directory_revisions BEGIN SELECT RAISE(ABORT, 'immutable'); END;
PRAGMA user_version=1;'''


def init(path):
    path = Path(path)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    try:
        with closing(sqlite3.connect(path)) as db:
            db.executescript('BEGIN;' + DDL + 'COMMIT;')
        with closing(connect(path)):
            pass
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def managed_path() -> Path:
    root = Path(os.environ.get('XDG_DATA_HOME') or Path.home() / '.local' / 'share')
    if not root.is_absolute():
        root = Path.home() / '.local' / 'share'
    directory = root / 'cashewf'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory / 'workspace.sqlite3'


def _normalize(db, key, payload):
    data = json.loads(payload)
    for obj in data['objects']:
        # Synthetic identifiers are not observed AD objectGUIDs.
        oid = str(uuid.uuid5(uuid.NAMESPACE_DNS, data['domain'] + ':' + obj['id']))
        evidence = hashlib.sha256((key + ':' + oid).encode()).hexdigest()
        excerpt = json.dumps(obj, sort_keys=True, separators=(',', ':'))
        db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                   (key, evidence, 'synthetic_fixture', excerpt, None, 'unknown'))
        db.execute('INSERT INTO ad_objects VALUES (?,?,?,?,?,?,?,?)',
                   (key, oid, obj['id'], obj['name'], obj['type'], None, None, evidence))


def _validate_permissions(records, objects):
    if type(records) is not list:
        raise ValueError('invalid permission records')
    if len(records) > PERMISSION_LIMIT:
        raise ValueError('permission evidence exceeds the supported record limit')
    principals = {o['id'] for o in objects if o['type'] in ('user', 'group', 'computer')}
    targets = {o['id'] for o in objects}
    seen = set()
    for record in records:
        if type(record) is not dict or set(record) != {'principal', 'target', 'permission', 'effect'}:
            raise ValueError('invalid permission record')
        if any(type(value) is not str for value in record.values()):
            raise ValueError('invalid permission record')
        principal, target, permission, effect = (
            record[field] for field in ('principal', 'target', 'permission', 'effect')
        )
        if (principal not in principals or target not in targets or effect not in ('allow', 'deny')
                or not 1 <= len(permission) <= 128 or not permission.isprintable()):
            raise ValueError('invalid permission record')
        key = (principal, target, permission, effect)
        if key in seen:
            raise ValueError('duplicate permission record')
        seen.add(key)


def _validate_unresolved_permissions(records, objects):
    if type(records) is not list:
        raise ValueError('invalid unresolved permission records')
    if len(records) > PERMISSION_LIMIT:
        raise ValueError('unresolved permission evidence exceeds the supported record limit')
    targets = {o['id'] for o in objects}
    for record in records:
        if type(record) is not dict or set(record) != {'target', 'trustee_sid', 'permission', 'effect'}:
            raise ValueError('invalid unresolved permission record')
        if (type(record['target']) is not str or record['target'] not in targets
                or type(record['trustee_sid']) is not str or not SID.fullmatch(record['trustee_sid'])
                or type(record['permission']) is not str or not 1 <= len(record['permission']) <= 128
                or not record['permission'].isprintable()
                or record['effect'] not in ('allow', 'deny')):
            raise ValueError('invalid unresolved permission record')


def _validate_inventory(inventory):
    if type(inventory) is not dict or set(inventory) != {'mode', 'pages', 'page_size', 'truncated'}:
        raise ValueError('invalid inventory metadata')
    if (inventory['mode'] not in ('scoped', 'domain')
            or type(inventory['pages']) is not int or not 0 <= inventory['pages'] <= 100000
            or type(inventory['page_size']) is not int or not 1 <= inventory['page_size'] <= 5000
            or type(inventory['truncated']) is not bool):
        raise ValueError('invalid inventory metadata')


def _base_dn(domain: str) -> str:
    return ','.join(f'DC={label}' for label in domain.split('.'))


def _migrate(db):
    db.execute('BEGIN IMMEDIATE')
    try:
        version = db.execute('PRAGMA user_version').fetchone()[0]
        if version == 1:
            db.execute('DROP TRIGGER immutable_update')
            for statement in files('cashewf.storage').joinpath('schema.sql').read_text().split(';'):
                if statement.strip():
                    db.execute(statement)
            for key, payload in db.execute('SELECT id,payload FROM directory_revisions').fetchall():
                canonical = validate(json.loads(payload))
                if canonical != payload or hashlib.sha256(payload.encode()).hexdigest() != key:
                    raise ValueError('invalid legacy revision')
                db.execute('UPDATE directory_revisions SET domain_id=?,source=? WHERE id=?',
                           ('demo.invalid', 'synthetic_fixture', key))
                _normalize(db, key, payload)
            db.execute("CREATE TRIGGER immutable_update BEFORE UPDATE ON directory_revisions "
                       "BEGIN SELECT RAISE(ABORT, 'immutable'); END")
            for table in ('ad_objects', 'evidence_records'):
                for action in ('UPDATE', 'DELETE'):
                    db.execute(f"CREATE TRIGGER {table}_{action.lower()} BEFORE {action} "
                               f"ON {table} BEGIN SELECT RAISE(ABORT, 'immutable'); END")
            db.execute('PRAGMA user_version=2')
            version = 2
        if version not in (2, 3, 4):
            raise ValueError('unsupported schema')
        if version == 2:
            _upgrade_v3(db)
            version = 3
        if version == 3:
            _upgrade_v4(db)
        # Verification runs before commit: a failed check leaves the database
        # schema, version and rows exactly as they were.
        integrity = db.execute('PRAGMA integrity_check').fetchone()[0]
        if integrity != 'ok':
            raise ValueError(f'integrity check failed: {integrity}')
        if db.execute('PRAGMA foreign_key_check').fetchall():
            raise ValueError('foreign key violations after migration')
        db.commit()
    except BaseException:
        db.rollback()
        raise


def connect(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=rw', uri=True)
    try:
        db.execute('PRAGMA foreign_keys=ON')
        if db.execute('PRAGMA user_version').fetchone()[0] != SCHEMA_VERSION:
            # Rebuilding ad_objects drops a table referenced by relationships.
            # Foreign key enforcement cannot be toggled inside a transaction,
            # so it is disabled here, before _migrate opens its own transaction.
            db.execute('PRAGMA foreign_keys=OFF')
            try:
                _migrate(db)
            finally:
                db.execute('PRAGMA foreign_keys=ON')
            if db.execute('PRAGMA foreign_key_check').fetchall():
                raise ValueError('foreign key violations after migration')
        return db
    except BaseException:
        db.close()
        raise


@contextmanager
def connection(path):
    """Use the caller's transaction when publishing a complete scan."""
    if isinstance(path, sqlite3.Connection):
        yield path
    else:
        with closing(connect(path)) as db, db:
            yield db


def validate(data):
    if type(data) is not dict or type(data.get('schema_version')) is not int or data['schema_version'] not in (1, 2, 3):
        raise ValueError('invalid fixture')
    version = data['schema_version']
    expected = {'schema_version', 'domain', 'objects'}
    if version >= 2:
        expected.update(('relationships', 'collection'))
    if version == 3:
        expected.add('permission_records')
    if set(data) != expected:
        raise ValueError('invalid fixture')
    if data['domain'] != 'demo.invalid' or type(data['objects']) is not list or len(data['objects']) > ceiling('objects'):
        raise ValueError('invalid synthetic domain or objects')
    seen = set()
    for obj in data['objects']:
        if (type(obj) is not dict or set(obj) != {'id', 'name', 'type'}
                or any(type(v) is not str or not v or len(v) > 256 for v in obj.values())
                or obj['type'] not in {'user', 'group', 'computer', 'ou'} or obj['id'] in seen):
            raise ValueError('invalid object')
        seen.add(obj['id'])
    if version >= 2:
        _validate_context(data, seen)
    if version == 3:
        _validate_permissions(data['permission_records'], data['objects'])
    return json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False)


def import_fixture(path, fixture):
    with open(fixture, 'rb') as f:
        payload = read_fixture(f)
    return import_payload(path, payload)


def read_fixture(stream):
    raw = stream.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError('fixture too large')

    return validate(decode_document(raw))


def decode_document(raw: bytes):
    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError('duplicate key')
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs)
    except RecursionError:
        raise ValueError('document too deeply nested') from None


def import_payload(path, payload):
    if validate(json.loads(payload)) != payload:
        raise ValueError('invalid canonical fixture')
    return store_revision(path, payload, 'demo.invalid', 'synthetic_fixture')


@limits.bounded
def store_revision(path, payload, domain, source, *, decoding=None):
    with closing(connect(path)) as db, db:
        return insert_revision(db, payload, domain, source, decoding=decoding)


def insert_revision(db: sqlite3.Connection, payload: str, domain: str, source: str, *, decoding=None) -> str:
    from cashewf.application.quality import decide
    limits.size(payload)
    data = json.loads(payload)
    if isinstance(data, dict):
        limits.volume(data, collection())
    decision = decide(data, source, decoding=decoding)
    if (decision['decision'] == 'REJECTED' or data.get('domain_guid', data['domain']) != domain
            or json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False) != payload):
        raise ValueError('invalid canonical revision')
    key = hashlib.sha256(payload.encode()).hexdigest()
    cursor = db.execute(
        'INSERT INTO directory_revisions (id,payload,domain_id,source) VALUES (?,?,?,?) '
        'ON CONFLICT(id) DO NOTHING', (key, payload, domain, source))
    if cursor.rowcount:
        project_revision(db, key, payload, source)
    if decoding:
        from cashewf.identities import history
        from cashewf.application.quality import recorded_decoding
        if cursor.rowcount:
            history.save(db, 'decoding', dict(revision=key, counts=decoding))
        elif recorded_decoding(db, key) != decoding:
            raise ValueError('conflicting observation diagnostics')
    limits.check()
    return key


def validate_trusts(trusts: list) -> None:
    if not isinstance(trusts, list) or len(trusts) > ceiling('trusts'):
        raise ValueError('invalid trust evidence')
    for trust in trusts:
        if (not isinstance(trust, dict) or set(trust) not in (
                {'target', 'direction'}, {'target', 'direction', 'type'})
                or not isinstance(trust['target'], str) or not 1 <= len(trust['target']) <= 253
                or not trust['target'].strip() or not trust['target'].isprintable()
                or trust['direction'] not in ('inbound', 'outbound', 'bidirectional', 'unknown')):
            raise ValueError('invalid trust evidence')
        if 'type' in trust and (not isinstance(trust['type'], str) or len(trust['type']) > 64):
            raise ValueError('invalid trust evidence')


def validate_live(data: dict) -> str:
    if type(data) is not dict or type(data.get('schema_version')) is not int:
        raise ValueError('invalid live revision')
    if data['schema_version'] not in (1, 2, 3, 4):
        raise ValueError('invalid live revision')

    base_fields = {
        'schema_version', 'domain', 'controller', 'started_at', 'ended_at',
        'scope', 'not_observed', 'objects',
    }
    v2_fields = {'domain_guid', 'identity_guid', 'forest_root', 'trusts'}
    v3_core_fields = {'relationships', 'unresolved_memberships'}
    v3_optional_fields = {
        'gpos', 'gpo_links', 'permission_records', 'unresolved_permissions',
        'domain_sid', 'inventory',
    }

    if data['schema_version'] == 1:
        required, optional = base_fields, set()
    elif data['schema_version'] == 2:
        required, optional = base_fields | v2_fields, set()
    else:
        required, optional = base_fields | v2_fields | v3_core_fields, v3_optional_fields

    if data['schema_version'] == 4:
        required = required | {'diagnostics'}
        optional = optional | {'supplied_trusts'}
        diagnostic = data.get('diagnostics')
        if (type(diagnostic) is not dict or set(diagnostic) != {'trust_source', 'malformed', 'unavailable'}
                or diagnostic['trust_source'] not in ('directory', 'operator', 'not_requested')
                or any(type(diagnostic[k]) is not int or not 0 <= diagnostic[k] <= 10000
                       for k in ('malformed', 'unavailable'))
                or (diagnostic['trust_source'] == 'not_requested' and data.get('trusts'))
                or ('permission_records' not in data and (diagnostic['malformed'] or diagnostic['unavailable']))
                or ('permission_records' in data) != ('unresolved_permissions' in data)):
            raise ValueError('invalid observation diagnostics')
        if 'supplied_trusts' in data:
            if diagnostic['trust_source'] != 'directory':
                raise ValueError('invalid trust attribution')
            validate_trusts(data['supplied_trusts'])
    provided = set(data)
    if (required - provided) or (provided - required - optional):
        raise ValueError('invalid live revision')

    for field in ('domain', 'controller', 'started_at', 'ended_at'):
        value = data[field]
        if type(value) is not str or not value or len(value) > 253:
            raise ValueError('invalid live revision metadata')
    validate_domain(data['domain'])
    controller_host(data['controller'], data['domain'])
    started, ended = (datetime.fromisoformat(data[field]) for field in ('started_at', 'ended_at'))
    if started.utcoffset() != timedelta(0) or ended.utcoffset() != timedelta(0) or ended < started:
        raise ValueError('invalid observation interval')

    scope, missing, objects = (data[field] for field in ('scope', 'not_observed', 'objects'))
    if (type(scope) is not list or not 1 <= len(scope) <= 20
            or type(missing) is not list or type(objects) is not list):
        raise ValueError('invalid live revision scope')
    if any(type(dn) is not str or not dn or len(dn) > 2048 for dn in scope + missing):
        raise ValueError('invalid live revision scope')

    inventory = data.get('inventory')
    if 'inventory' in data:
        _validate_inventory(inventory)

    seen_ids: set[str] = set()
    for obj in objects:
        if type(obj) is not dict or set(obj) not in (
                {'id', 'name', 'type', 'dn', 'observed_at'},
                {'id', 'name', 'type', 'dn', 'observed_at', 'sid'}):
            raise ValueError('invalid observed object')
        if any(type(value) is not str or not value for value in obj.values()):
            raise ValueError('invalid observed object')
        if (str(uuid.UUID(obj['id'])) != obj['id'] or obj['id'] in seen_ids
                or obj['type'] not in OBJECT_TYPES
                or len(obj['name']) > 1024 or len(obj['dn']) > 2048):
            raise ValueError('invalid observed object')
        if 'sid' in obj and not SID.fullmatch(obj['sid']):
            raise ValueError('invalid observed object')
        observed_at = datetime.fromisoformat(obj['observed_at'])
        if observed_at.utcoffset() != timedelta(0) or not started <= observed_at <= ended:
            raise ValueError('invalid observation timestamp')
        seen_ids.add(obj['id'])

    scope_cf = {dn.casefold() for dn in scope}
    missing_cf = {dn.casefold() for dn in missing}
    observed_cf = {o['dn'].casefold() for o in objects}
    if any(not uuid.UUID(key).int for key in seen_ids):
        raise ValueError('invalid object identity')
    if (len(scope_cf) != len(scope) or len(missing_cf) != len(missing)
            or len(observed_cf) != len(objects) or missing_cf & observed_cf):
        raise ValueError('conflicting observation scope')
    base = _base_dn(data['domain']).casefold()
    if any(dn != base and not dn.endswith(',' + base) for dn in scope_cf | missing_cf | observed_cf):
        raise ValueError('invalid live revision scope')
    if data['schema_version'] >= 3:
        if inventory is not None and inventory['mode'] == 'domain':
            if scope_cf != {base}:
                raise ValueError('invalid live revision scope')
        else:
            if not missing_cf <= scope_cf or not (missing_cf | observed_cf) >= scope_cf:
                raise ValueError('invalid live revision scope')
            # Historical v3 payloads may contain GPOs read through gPLink.
            # Those are the only out-of-scope objects permitted.
            for obj in objects:
                if obj['dn'].casefold() not in scope_cf and obj['type'] != 'gpo':
                    raise ValueError('invalid live revision scope')
    elif missing_cf | observed_cf != scope_cf:
        raise ValueError('invalid live revision scope')

    if data['schema_version'] >= 2:
        guid = data['domain_guid']
        if not isinstance(guid, str) or str(uuid.UUID(guid)) != guid or not uuid.UUID(guid).int:
            raise ValueError('invalid domain identity')
        if guid in seen_ids and not any(
                o['id'] == guid and o['type'] == 'container' for o in objects):
            raise ValueError('invalid domain identity')
        if not any(o['id'] == data['identity_guid'] and o['type'] == 'user' for o in objects):
            raise ValueError('invalid collecting identity')
        forest = data['forest_root']
        if forest is not None and (not isinstance(forest, str) or not 1 <= len(forest) <= 2048):
            raise ValueError('invalid forest evidence')
        validate_trusts(data['trusts'])
        if 'domain_sid' in data:
            if type(data['domain_sid']) is not str or not SID.fullmatch(data['domain_sid']):
                raise ValueError('invalid domain SID')

    if data['schema_version'] >= 3:
        if type(data['relationships']) is not list or type(data['unresolved_memberships']) is not list:
            raise ValueError('invalid relationship lists')
        groups = {o['id'] for o in objects if o['type'] == 'group'}
        ou_ids = {o['id'] for o in objects if o['type'] == 'ou'}
        pairs: set[tuple[str, str]] = set()
        for r in data['relationships']:
            if type(r) is not dict or set(r) != {'source', 'target', 'type'}:
                raise ValueError('invalid relationship')
            if any(type(v) is not str for v in r.values()):
                raise ValueError('invalid relationship')
            pair = (r['source'], r['target'])
            if (r['type'] != 'member_of' or r['source'] not in seen_ids
                    or r['target'] not in groups or pair in pairs):
                raise ValueError('invalid membership')
            pairs.add(pair)
        if len(data['relationships']) > RELATIONSHIP_LIMIT:
            raise ValueError('invalid relationships')

        for entry in data['unresolved_memberships']:
            if type(entry) is not dict or set(entry) != {'observed_id', 'observed_role', 'external_dn'}:
                raise ValueError('invalid unresolved membership')
            if (type(entry['observed_id']) is not str or entry['observed_id'] not in seen_ids
                    or entry['observed_role'] not in ('member', 'group')
                    or type(entry['external_dn']) is not str
                    or not entry['external_dn'] or len(entry['external_dn']) > 2048):
                raise ValueError('invalid unresolved membership')
        if len(data['unresolved_memberships']) > RELATIONSHIP_LIMIT:
            raise ValueError('invalid unresolved memberships')

        gpo_links = data.get('gpo_links', [])
        if type(gpo_links) is not list:
            raise ValueError('invalid gpo links')
        link_owners = ou_ids | {o['id'] for o in objects if o['type'] == 'container'}
        seen_links: set[tuple[str, str]] = set()
        for entry in gpo_links:
            if type(entry) is not dict or set(entry) != {'ou_id', 'gpo_dn'}:
                raise ValueError('invalid gpo link')
            if (type(entry['ou_id']) is not str or entry['ou_id'] not in link_owners
                    or type(entry['gpo_dn']) is not str
                    or not entry['gpo_dn'] or len(entry['gpo_dn']) > 2048):
                raise ValueError('invalid gpo link')
            key = (entry['ou_id'], entry['gpo_dn'].casefold())
            if key in seen_links:
                raise ValueError('duplicate gpo link')
            seen_links.add(key)
        if len(gpo_links) > GPO_LINK_LIMIT:
            raise ValueError('invalid gpo links')

        gpos = data.get('gpos', [])
        if type(gpos) is not list:
            raise ValueError('invalid gpo metadata')
        gpo_ids = {o['id'] for o in objects if o['type'] == 'gpo'}
        seen_gpos = set()
        for entry in gpos:
            if type(entry) is not dict or set(entry) != {'id', 'policy_guid', 'sys_path'}:
                raise ValueError('invalid gpo metadata')
            if type(entry['id']) is not str or entry['id'] in seen_gpos or entry['id'] not in gpo_ids:
                raise ValueError('gpo metadata without object')
            seen_gpos.add(entry['id'])
            if (type(entry['policy_guid']) is not str or not entry['policy_guid']
                    or len(entry['policy_guid']) > 128):
                raise ValueError('invalid gpo metadata')
            if entry['sys_path'] is not None and (
                    type(entry['sys_path']) is not str or len(entry['sys_path']) > 2048):
                raise ValueError('invalid gpo metadata')
        if len(gpos) > GPO_LIMIT:
            raise ValueError('invalid gpo metadata')

        if 'permission_records' in data:
            _validate_permissions(data['permission_records'], objects)
        if 'unresolved_permissions' in data:
            _validate_unresolved_permissions(data['unresolved_permissions'], objects)
        for key in ('unresolved_memberships', 'unresolved_permissions'):
            rows = data.get(key, [])
            if len({tuple(sorted(row.items())) for row in rows}) != len(rows):
                raise ValueError('duplicate unresolved evidence')

    return json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False)


def project_revision(db, key, payload, source):
    if source == 'synthetic_fixture':
        _normalize(db, key, payload)
        _context(db, key, payload)
        return
    if source != 'ldaps_base':
        raise ValueError('unknown revision source')
    data = json.loads(payload)
    db.execute('INSERT INTO collection_context VALUES (?,?)', (key, 'partial'))
    for obj in data['objects']:
        oid = obj['id']
        evidence = hashlib.sha256((key + ':' + oid).encode()).hexdigest()
        excerpt = json.dumps(obj, sort_keys=True, separators=(',', ':'))
        db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                   (key, evidence, source, excerpt, obj['observed_at'], 'partial'))
        db.execute('INSERT INTO ad_objects VALUES (?,?,?,?,?,?,?,?)',
                   (key, oid, oid, obj['name'], obj['type'], obj.get('sid'), obj['dn'], evidence))
    if data['schema_version'] >= 3:
        for rel in data.get('relationships', []):
            excerpt = json.dumps(rel, sort_keys=True, separators=(',', ':'))
            eid = hashlib.sha256(
                (key + ':member_of:' + rel['source'] + ':' + rel['target']).encode()).hexdigest()
            db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                       (key, eid, source, excerpt, None, 'partial'))
            db.execute('INSERT INTO relationships VALUES (?,?,?,?,?)',
                       (key, rel['source'], rel['target'], rel['type'], eid))
        for entry in data.get('unresolved_memberships', []):
            excerpt = json.dumps(entry, sort_keys=True, separators=(',', ':'))
            eid = hashlib.sha256((key + ':unresolved:' + excerpt).encode()).hexdigest()
            db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                       (key, eid, source, excerpt, None, 'partial'))
        for link in data.get('gpo_links', []):
            excerpt = json.dumps(link, sort_keys=True, separators=(',', ':'))
            eid = hashlib.sha256(
                (key + ':gpo_link:' + link['ou_id'] + ':' + link['gpo_dn'].casefold()).encode()).hexdigest()
            db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                       (key, eid, source, excerpt, None, 'partial'))
        for gpo in data.get('gpos', []):
            excerpt = json.dumps(gpo, sort_keys=True, separators=(',', ':'))
            eid = hashlib.sha256((key + ':gpo:' + gpo['id']).encode()).hexdigest()
            db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                       (key, eid, source, excerpt, None, 'partial'))
        for record in data.get('permission_records', []):
            excerpt = json.dumps(record, sort_keys=True, separators=(',', ':'))
            eid = hashlib.sha256((key + ':permission_record:' + excerpt).encode()).hexdigest()
            db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                       (key, eid, source, excerpt, None, 'partial'))
        for record in data.get('unresolved_permissions', []):
            excerpt = json.dumps(record, sort_keys=True, separators=(',', ':'))
            eid = hashlib.sha256((key + ':unresolved_permission:' + excerpt).encode()).hexdigest()
            db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                       (key, eid, source, excerpt, None, 'partial'))
    db.execute('INSERT INTO revision_seals VALUES (?)', (key,))


def snapshots(path):
    with closing(connect(path)) as db:
        return [row[0] for row in db.execute('SELECT id FROM directory_revisions ORDER BY id')]


def _validate_context(data, seen):
    c = data['collection']
    if type(c) is not dict or set(c) != {'coverage'} or c['coverage'] not in ('partial', 'unknown', 'complete'):
        raise ValueError('invalid collection')
    rel = data['relationships']
    if type(rel) is not list or len(rel) > RELATIONSHIP_LIMIT:
        raise ValueError('invalid relationships')
    groups = {o['id'] for o in data['objects'] if o['type'] == 'group'}
    pairs = set()
    for r in rel:
        if type(r) is not dict or set(r) != {'source', 'target', 'type'} or any(
                type(v) is not str for v in r.values()):
            raise ValueError('invalid relationship')
        pair = (r['source'], r['target'])
        if r['type'] != 'member_of' or pair[0] not in seen or pair[1] not in groups or pair in pairs:
            raise ValueError('invalid membership')
        pairs.add(pair)


def _context(db, key, payload):
    data = json.loads(payload)
    db.execute('INSERT INTO collection_context VALUES (?,?)',
               (key, data.get('collection', {}).get('coverage', 'unknown')))
    for r in data.get('relationships', []):
        source, target = (str(uuid.uuid5(uuid.NAMESPACE_DNS, data['domain'] + ':' + r[k]))
                          for k in ('source', 'target'))
        eid = hashlib.sha256((key + ':member_of:' + source + ':' + target).encode()).hexdigest()
        db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                   (key, eid, 'synthetic_fixture', json.dumps(r, sort_keys=True, separators=(',', ':')),
                    None, 'unknown'))
        db.execute('INSERT INTO relationships VALUES (?,?,?,?,?)',
                   (key, source, target, 'member_of', eid))
    for record in data.get('permission_records', []):
        excerpt = json.dumps(record, sort_keys=True, separators=(',', ':'))
        eid = hashlib.sha256((key + ':permission_record:' + excerpt).encode()).hexdigest()
        db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                   (key, eid, 'synthetic_fixture', excerpt, None, 'unknown'))
    db.execute('INSERT INTO revision_seals VALUES (?)', (key,))


def _upgrade_v3(db):
    db.execute("CREATE TABLE collection_context (dir_id TEXT PRIMARY KEY REFERENCES directory_revisions(id), "
               "coverage TEXT NOT NULL CHECK(coverage IN ('complete','partial','unknown')))")
    db.execute("CREATE TABLE relationships (dir_id TEXT NOT NULL, source_id TEXT NOT NULL, "
               "target_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind='member_of'), "
               "evidence_id TEXT NOT NULL, PRIMARY KEY(dir_id,source_id,target_id,kind), "
               "FOREIGN KEY(dir_id,source_id) REFERENCES ad_objects(dir_id,object_id), "
               "FOREIGN KEY(dir_id,target_id) REFERENCES ad_objects(dir_id,object_id), "
               "FOREIGN KEY(dir_id,evidence_id) REFERENCES evidence_records(dir_id,id))")
    db.execute('CREATE TABLE revision_seals (dir_id TEXT PRIMARY KEY REFERENCES directory_revisions(id))')
    for key, payload in db.execute('SELECT id,payload FROM directory_revisions').fetchall():
        if hashlib.sha256(payload.encode()).hexdigest() != key or validate(json.loads(payload)) != payload:
            raise ValueError('invalid revision')
        _context(db, key, payload)
    for table in ('collection_context', 'relationships', 'revision_seals'):
        for action in ('UPDATE', 'DELETE'):
            db.execute(f"CREATE TRIGGER {table}_{action.lower()} BEFORE {action} "
                       f"ON {table} BEGIN SELECT RAISE(ABORT,'immutable'); END")
    for table in ('collection_context', 'relationships', 'ad_objects', 'evidence_records'):
        db.execute(f"CREATE TRIGGER {table}_sealed BEFORE INSERT ON {table} "
                   "WHEN EXISTS (SELECT 1 FROM revision_seals WHERE dir_id=NEW.dir_id) "
                   "BEGIN SELECT RAISE(ABORT,'sealed'); END")
    db.execute('PRAGMA user_version=3')


def _upgrade_v4(db):
    """Expand the object type constraint to include containers and GPOs."""
    for trigger in ('ad_objects_update', 'ad_objects_delete', 'ad_objects_sealed'):
        db.execute(f'DROP TRIGGER IF EXISTS {trigger}')
    db.execute('''CREATE TABLE ad_objects_new (
        dir_id TEXT NOT NULL REFERENCES directory_revisions(id),
        object_id TEXT NOT NULL, fixture_id TEXT NOT NULL, name TEXT NOT NULL,
        type TEXT NOT NULL CHECK(type IN ('user','group','computer','ou','container','gpo')),
        sid TEXT, dn TEXT, evidence_id TEXT NOT NULL,
        PRIMARY KEY(dir_id, object_id), UNIQUE(dir_id, fixture_id),
        FOREIGN KEY(dir_id, evidence_id) REFERENCES evidence_records(dir_id, id))''')
    db.execute('INSERT INTO ad_objects_new SELECT * FROM ad_objects')
    db.execute('DROP TABLE ad_objects')
    db.execute('ALTER TABLE ad_objects_new RENAME TO ad_objects')
    for action in ('UPDATE', 'DELETE'):
        db.execute(f"CREATE TRIGGER ad_objects_{action.lower()} BEFORE {action} ON ad_objects "
                   "BEGIN SELECT RAISE(ABORT,'immutable'); END")
    db.execute("CREATE TRIGGER ad_objects_sealed BEFORE INSERT ON ad_objects "
               "WHEN EXISTS (SELECT 1 FROM revision_seals WHERE dir_id=NEW.dir_id) "
               "BEGIN SELECT RAISE(ABORT,'sealed'); END")
    db.execute('PRAGMA user_version=4')


def record_failure(path, started_at, domain, account, status):
    """Unverified inputs stay separate from published observations and GUIDs."""
    if not Path(path).exists():
        init(path)
    with connection(path) as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS scan_failures (started_at TEXT NOT NULL, '
                   'requested_domain TEXT NOT NULL, requested_account TEXT NOT NULL, status TEXT NOT NULL)')
        db.execute('INSERT INTO scan_failures VALUES (?,?,?,?)', (started_at, domain, account, status))


# Existing history stores one safe status per failed attempt. A single mapping
# gives the terminal and reopened dashboard the same code and recovery advice.
_FAILURES = {
    'Authentication rejected': ('authentication', 'CSH-AUTH-002', 'Check the approved account.'),
    'Authentication unavailable': ('authentication', 'CSH-AUTH-003', 'Check provider and policy.'),
    'Provider unavailable': ('authentication', 'CSH-AUTH-001', 'Check the optional live provider installation.'),
    'Connection failed': ('connection', 'CSH-AUTH-004', 'Check the endpoint and certificate.'),
    'Observation validation failed': ('validation', 'CSH-INPUT-001', 'Check identity, scope and record formats.'),
    'Save failed': ('persistence', 'CSH-ENV-002', 'Check workspace permissions and free space.'),
    'Analysis failed': ('processing', 'CSH-ANALYSIS-001', 'Run cashewf audit before retrying.'),
    'Interrupted': ('interruption', 'CSH-CORE-002', 'Retry when ready.'),
    'Domain mismatch': ('validation', 'CSH-LDAP-001', 'Confirm the approved domain and controller.'),
    'Collection failed': ('acquisition', 'CSH-LDAP-002', 'Check scope and connection.'),
    'Malformed directory response': ('normalization', 'CSH-LDAP-003', 'Check the returned record formats.'),
    'Unverified context': ('validation', 'CSH-LDAP-004', 'Verify the domain and collecting identity.'),
    'Access denied': ('acquisition', 'CSH-LDAP-005', 'Confirm the authorized read scope.'),
    'Pagination interrupted': ('acquisition', 'CSH-LDAP-006', 'Check page continuity before retrying.'),
    'Evidence limit exceeded': ('resource', 'CSH-LDAP-007', 'Reduce the workload and retry.'),
    'Evidence interrupted': ('normalization', 'CSH-LDAP-008', 'Check the affected source and retry.'),
    'Configuration failed': ('configuration', 'CSH-CONFIG-001', 'Check the installed catalogue.'),
}


def failure_status(code: str) -> str:
    return next((label for label, fields in _FAILURES.items() if fields[1] == code), 'Collection failed')


def failure_context(status: str) -> dict:
    if status not in _FAILURES and 'limit' in status:
        category, code, retry = 'resource', 'CSH-LIMIT-001', 'Reduce the workload and retry.'
    else:
        category, code, retry = _FAILURES.get(status, _FAILURES['Collection failed'])
    affected = {'validation': 'Identity, scope or records', 'processing': 'Saved analysis',
                'persistence': 'Workspace', 'authentication': 'Account verification',
                'connection': 'Directory session', 'normalization': 'Incomplete evidence',
                'configuration': 'Collection catalogue'}
    return dict(affected=affected.get(category, 'Requested observation'), code=code,
                phase='processing' if category == 'processing' else 'input',
                category=category, saved=False, recoverable=True, operation='observation',
                retry=retry, reviews='skipped')


def failures(path, *, offset=0, limit=-1):
    with connection(path) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_failures'").fetchone():
            return []
        cursor = db.cursor()
        cursor.row_factory = sqlite3.Row
        return [dict(row, **failure_context(row['status']), completeness='interrupted' if row['status'] in ('Interrupted', 'Evidence interrupted', 'Pagination interrupted')
                     else 'unavailable') for row in cursor.execute(
            'SELECT started_at,requested_domain,requested_account,status FROM scan_failures '
            'ORDER BY rowid DESC LIMIT ? OFFSET ?', (limit, offset)
        )]

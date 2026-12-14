"""Local observation storage and canonical fixture validation."""
import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta
from importlib.resources import files
from pathlib import Path
from contextlib import closing, contextmanager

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
            db.executescript('BEGIN;'+DDL+'COMMIT;')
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
    if type(records) is not list or len(records) > 10000:
        raise ValueError('invalid permission records')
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
                           ('demo.invalid','synthetic_fixture',key))
                _normalize(db,key,payload)
            db.execute("CREATE TRIGGER immutable_update BEFORE UPDATE ON directory_revisions BEGIN SELECT RAISE(ABORT, 'immutable'); END")
            for table in ('ad_objects','evidence_records'):
                for action in ('UPDATE','DELETE'):
                    db.execute(f"CREATE TRIGGER {table}_{action.lower()} BEFORE {action} ON {table} BEGIN SELECT RAISE(ABORT, 'immutable'); END")
            db.execute('PRAGMA user_version=2')
        elif version not in (2, 3):
            raise ValueError('unsupported schema')
        if version in (1, 2):
            _upgrade_v3(db)
        db.commit()
    except BaseException:
        db.rollback()
        raise


def connect(path):
    db = sqlite3.connect(Path(path).resolve().as_uri()+'?mode=rw', uri=True)
    try:
        db.execute('PRAGMA foreign_keys=ON')
        if db.execute('PRAGMA user_version').fetchone()[0] != 3:
            _migrate(db)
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
    if data['domain'] != 'demo.invalid' or type(data['objects']) is not list or len(data['objects']) > 10000:
        raise ValueError('invalid synthetic domain or objects')
    seen = set()
    for obj in data['objects']:
        if type(obj) is not dict or set(obj) != {'id','name','type'} or any(type(v) is not str or not v or len(v)>256 for v in obj.values()) or obj['type'] not in {'user','group','computer','ou'} or obj['id'] in seen:
            raise ValueError('invalid object')
        seen.add(obj['id'])
    if version >= 2:
        _validate_context(data, seen)
    if version == 3:
        _validate_permissions(data['permission_records'], data['objects'])
    return json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False)

def import_fixture(path, fixture):
    with open(fixture,'rb') as f:
        payload = read_fixture(f)
    return import_payload(path, payload)


def read_fixture(stream):
    raw = stream.read(2_000_001)
    if len(raw)>2_000_000:
        raise ValueError('fixture too large')
    def pairs(items):
        result = dict(items)
        if len(result)!=len(items):
            raise ValueError('duplicate key')
        return result
    return validate(json.loads(raw, object_pairs_hook=pairs))


def import_payload(path, payload):
    if validate(json.loads(payload)) != payload:
        raise ValueError('invalid canonical fixture')
    return store_revision(path, payload, 'demo.invalid', 'synthetic_fixture')


def store_revision(path, payload, domain, source):
    with closing(connect(path)) as db, db:
        return insert_revision(db, payload, domain, source)


def insert_revision(db: sqlite3.Connection, payload: str, domain: str, source: str) -> str:
    if source == 'ldaps_base':
        data = json.loads(payload)
        if validate_live(data) != payload or data.get('domain_guid', data['domain']) != domain:
            raise ValueError('invalid canonical live revision')
    elif source != 'synthetic_fixture':
        raise ValueError('unknown revision source')
    key = hashlib.sha256(payload.encode()).hexdigest()
    cursor = db.execute('INSERT INTO directory_revisions (id,payload,domain_id,source) VALUES (?,?,?,?) ON CONFLICT(id) DO NOTHING',(key,payload,domain,source))
    if cursor.rowcount:
        project_revision(db, key, payload, source)
    return key


def validate_trusts(trusts: list) -> None:
    if not isinstance(trusts, list) or len(trusts) > 100:
        raise ValueError('invalid trust evidence')
    for trust in trusts:
        if (not isinstance(trust, dict) or set(trust) != {'target', 'direction'}
                or not isinstance(trust['target'], str) or not 1 <= len(trust['target']) <= 253
                or not trust['target'].strip() or not trust['target'].isprintable()
                or trust['direction'] not in ('inbound', 'outbound', 'bidirectional', 'unknown')):
            raise ValueError('invalid trust evidence')


def validate_live(data: dict) -> str:
    if type(data) is not dict or type(data.get('schema_version')) is not int:
        raise ValueError('invalid live revision')
    fields = {
        'schema_version', 'domain', 'controller', 'started_at', 'ended_at', 'scope',
        'not_observed', 'objects',
    }
    if data['schema_version'] == 2:
        fields.update(('domain_guid', 'identity_guid', 'forest_root', 'trusts'))
    if set(data) != fields or data['schema_version'] not in (1, 2):
        raise ValueError('invalid live revision')
    for field in ('domain', 'controller', 'started_at', 'ended_at'):
        value = data[field]
        if type(value) is not str or not value or len(value) > 253:
            raise ValueError('invalid live revision metadata')
    started, ended = (datetime.fromisoformat(data[field]) for field in ('started_at', 'ended_at'))
    if started.utcoffset() != timedelta(0) or ended.utcoffset() != timedelta(0) or ended < started:
        raise ValueError('invalid observation interval')
    scope, missing, objects = (data[field] for field in ('scope', 'not_observed', 'objects'))
    if (type(scope) is not list or not 1 <= len(scope) <= 20 or type(missing) is not list
            or type(objects) is not list or len(missing) + len(objects) != len(scope)):
        raise ValueError('invalid live revision scope')
    if any(type(dn) is not str or not dn or len(dn) > 2048 for dn in scope + missing):
        raise ValueError('invalid live revision scope')
    seen_dns = [dn.casefold() for dn in missing]
    seen_ids = set()
    for obj in objects:
        if type(obj) is not dict or set(obj) != {'id', 'name', 'type', 'dn', 'observed_at'} or any(
            type(value) is not str or not value for value in obj.values()
        ):
            raise ValueError('invalid observed object')
        if (str(uuid.UUID(obj['id'])) != obj['id'] or obj['id'] in seen_ids
                or obj['type'] not in ('user', 'group', 'computer', 'ou')
                or len(obj['name']) > 1024 or len(obj['dn']) > 2048):
            raise ValueError('invalid observed object')
        observed_at = datetime.fromisoformat(obj['observed_at'])
        if observed_at.utcoffset() != timedelta(0) or not started <= observed_at <= ended:
            raise ValueError('invalid observation timestamp')
        seen_ids.add(obj['id'])
        seen_dns.append(obj['dn'].casefold())
    if len(set(seen_dns)) != len(scope) or set(seen_dns) != {dn.casefold() for dn in scope}:
        raise ValueError('invalid live revision scope')
    if data['schema_version'] == 2:
        guid = data['domain_guid']
        if not isinstance(guid, str) or str(uuid.UUID(guid)) != guid or guid in seen_ids or not uuid.UUID(guid).int:
            raise ValueError('invalid domain identity')
        if any(not uuid.UUID(key).int for key in seen_ids):
            raise ValueError('invalid object identity')
        if not any(o['id'] == data['identity_guid'] and o['type'] == 'user' for o in objects):
            raise ValueError('invalid collecting identity')
        forest = data['forest_root']
        if forest is not None and (not isinstance(forest, str) or not 1 <= len(forest) <= 2048):
            raise ValueError('invalid forest evidence')
        validate_trusts(data['trusts'])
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
                   (key, oid, oid, obj['name'], obj['type'], None, obj['dn'], evidence))
    db.execute('INSERT INTO revision_seals VALUES (?)', (key,))


def snapshots(path):
    with closing(connect(path)) as db:
        return [row[0] for row in db.execute('SELECT id FROM directory_revisions ORDER BY id')]


def _validate_context(data, seen):
    c = data['collection']
    if type(c) is not dict or set(c) != {'coverage'} or c['coverage'] not in ('partial','unknown','complete'):
        raise ValueError('invalid collection')
    rel = data['relationships']
    if type(rel) is not list or len(rel)>50000:
        raise ValueError('invalid relationships')
    groups = {o['id'] for o in data['objects'] if o['type']=='group'}
    pairs = set()
    for r in rel:
        if type(r) is not dict or set(r) != {'source','target','type'} or any(type(v) is not str for v in r.values()):
            raise ValueError('invalid relationship')
        pair = (r['source'],r['target'])
        if r['type']!='member_of' or pair[0] not in seen or pair[1] not in groups or pair in pairs:
            raise ValueError('invalid membership')
        pairs.add(pair)


def _context(db,key,payload):
    data=json.loads(payload)
    db.execute('INSERT INTO collection_context VALUES (?,?)',(key,data.get('collection',{}).get('coverage','unknown')))
    for r in data.get('relationships',[]):
        source,target=(str(uuid.uuid5(uuid.NAMESPACE_DNS,data['domain']+':'+r[k])) for k in ('source','target'))
        eid=hashlib.sha256((key+':member_of:'+source+':'+target).encode()).hexdigest()
        db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',(key,eid,'synthetic_fixture',json.dumps(r,sort_keys=True,separators=(',',':')),None,'unknown'))
        db.execute('INSERT INTO relationships VALUES (?,?,?,?,?)',(key,source,target,'member_of',eid))
    for record in data.get('permission_records', []):
        excerpt = json.dumps(record, sort_keys=True, separators=(',', ':'))
        eid = hashlib.sha256((key + ':permission_record:' + excerpt).encode()).hexdigest()
        db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',
                   (key, eid, 'synthetic_fixture', excerpt, None, 'unknown'))
    db.execute('INSERT INTO revision_seals VALUES (?)',(key,))


def _upgrade_v3(db):
    db.execute("CREATE TABLE collection_context (dir_id TEXT PRIMARY KEY REFERENCES directory_revisions(id), coverage TEXT NOT NULL CHECK(coverage IN ('complete','partial','unknown')))")
    db.execute("CREATE TABLE relationships (dir_id TEXT NOT NULL, source_id TEXT NOT NULL, target_id TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind='member_of'), evidence_id TEXT NOT NULL, PRIMARY KEY(dir_id,source_id,target_id,kind), FOREIGN KEY(dir_id,source_id) REFERENCES ad_objects(dir_id,object_id), FOREIGN KEY(dir_id,target_id) REFERENCES ad_objects(dir_id,object_id), FOREIGN KEY(dir_id,evidence_id) REFERENCES evidence_records(dir_id,id))")
    db.execute('CREATE TABLE revision_seals (dir_id TEXT PRIMARY KEY REFERENCES directory_revisions(id))')
    for key,payload in db.execute('SELECT id,payload FROM directory_revisions').fetchall():
        if hashlib.sha256(payload.encode()).hexdigest()!=key or validate(json.loads(payload))!=payload:
            raise ValueError('invalid revision')
        _context(db,key,payload)
    for table in ('collection_context','relationships','revision_seals'):
        for action in ('UPDATE','DELETE'):
            db.execute(f"CREATE TRIGGER {table}_{action.lower()} BEFORE {action} ON {table} BEGIN SELECT RAISE(ABORT,'immutable'); END")
    for table in ('collection_context','relationships','ad_objects','evidence_records'):
        db.execute(f"CREATE TRIGGER {table}_sealed BEFORE INSERT ON {table} WHEN EXISTS (SELECT 1 FROM revision_seals WHERE dir_id=NEW.dir_id) BEGIN SELECT RAISE(ABORT,'sealed'); END")
    db.execute('PRAGMA user_version=3')

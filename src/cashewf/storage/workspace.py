"""Local synthetic fixture storage; no network operations."""
import hashlib
import json
import os
import sqlite3
import uuid
from importlib.resources import files
from pathlib import Path
from contextlib import closing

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
        _migrate(db)
        return db
    except BaseException:
        db.close()
        raise

def validate(data):
    if type(data) is not dict or type(data.get('schema_version')) is not int or data['schema_version'] not in (1,2):
        raise ValueError('invalid fixture')
    expected = {'schema_version','domain','objects'} | ({'relationships','collection'} if data['schema_version']==2 else set())
    if set(data) != expected:
        raise ValueError('invalid fixture')
    if data['domain'] != 'demo.invalid' or type(data['objects']) is not list or len(data['objects']) > 10000:
        raise ValueError('invalid synthetic domain or objects')
    seen = set()
    for obj in data['objects']:
        if type(obj) is not dict or set(obj) != {'id','name','type'} or any(type(v) is not str or not v or len(v)>256 for v in obj.values()) or obj['type'] not in {'user','group','computer','ou'} or obj['id'] in seen:
            raise ValueError('invalid object')
        seen.add(obj['id'])
    if data['schema_version']==2:
        _validate_context(data, seen)
    return json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False)

def import_fixture(path, fixture):
    with open(fixture,'rb') as f:
        raw = f.read(2_000_001)
    if len(raw)>2_000_000:
        raise ValueError('fixture too large')
    def pairs(items):
        result = dict(items)
        if len(result)!=len(items):
            raise ValueError('duplicate key')
        return result
    payload = validate(json.loads(raw, object_pairs_hook=pairs))
    key = hashlib.sha256(payload.encode()).hexdigest()
    with closing(connect(path)) as db, db:
        cursor = db.execute('INSERT INTO directory_revisions (id,payload,domain_id,source) VALUES (?,?,?,?) ON CONFLICT(id) DO NOTHING',(key,payload,'demo.invalid','synthetic_fixture'))
        if cursor.rowcount:
            _normalize(db,key,payload)
            _context(db,key,payload)
    return key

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

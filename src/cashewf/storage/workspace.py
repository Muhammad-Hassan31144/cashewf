"""Local synthetic fixture storage; no network operations."""
import hashlib
import json
import os
import sqlite3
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
    except BaseException:
        path.unlink(missing_ok=True)
        raise

def connect(path):
    db = sqlite3.connect(Path(path).resolve().as_uri()+'?mode=rw', uri=True)
    if db.execute('PRAGMA user_version').fetchone()[0] != 1:
        db.close()
        raise ValueError('unsupported schema')
    return db

def validate(data):
    if type(data) is not dict or set(data) != {'schema_version','domain','objects'} or type(data['schema_version']) is not int or data['schema_version'] != 1:
        raise ValueError('invalid fixture')
    if data['domain'] != 'demo.invalid' or type(data['objects']) is not list or len(data['objects']) > 10000:
        raise ValueError('invalid synthetic domain or objects')
    seen = set()
    for obj in data['objects']:
        if type(obj) is not dict or set(obj) != {'id','name','type'} or any(type(v) is not str or not v or len(v)>256 for v in obj.values()) or obj['type'] not in {'user','group','computer','ou'} or obj['id'] in seen:
            raise ValueError('invalid object')
        seen.add(obj['id'])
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
        db.execute('INSERT INTO directory_revisions VALUES (?,?) ON CONFLICT(id) DO NOTHING',(key,payload))
    return key

def snapshots(path):
    with closing(connect(path)) as db:
        return [row[0] for row in db.execute('SELECT id FROM directory_revisions ORDER BY id')]

"""Immutable, content-addressed synthetic identity sets and analysis history."""
import hashlib
import json
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
import sqlite3
from cashewf.storage.workspace import connect
from cashewf.identities.membership import review


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _write(db, kind, value):
    payload = encode(value)
    key = hashlib.sha256((kind + ':' + payload).encode()).hexdigest()
    db.execute('CREATE TABLE IF NOT EXISTS identity_history (kind TEXT NOT NULL, id TEXT PRIMARY KEY, payload TEXT NOT NULL)')
    for action in ('UPDATE', 'DELETE'):
        db.execute(f"CREATE TRIGGER IF NOT EXISTS history_{action.lower()} BEFORE {action} ON identity_history BEGIN SELECT RAISE(ABORT, 'immutable'); END")
    db.execute('INSERT INTO identity_history VALUES (?,?,?) ON CONFLICT(id) DO NOTHING', (kind,key,payload))
    return key


def save(path, kind, value):
    with closing(connect(path)) as db, db:
        return _write(db, kind, value)


def _has_inputs(db: sqlite3.Connection) -> bool:
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='analysis_inputs'"
    ).fetchone() is not None


def save_once(path: str | Path, kind: str, inputs: list[str], value: dict) -> str:
    with closing(connect(path)) as db, db:
        db.execute('BEGIN IMMEDIATE')
        if _has_inputs(db):
            row = db.execute(
                'SELECT record_id FROM analysis_inputs WHERE kind=? AND inputs=?', (kind, encode(inputs))
            ).fetchone()
            if row:
                return row[0]
        key = _write(db, kind, {**value, 'created_at': datetime.now(UTC).isoformat()})
        db.execute(
            'CREATE TABLE IF NOT EXISTS analysis_inputs (kind TEXT NOT NULL, inputs TEXT NOT NULL, '
            'record_id TEXT NOT NULL UNIQUE REFERENCES identity_history(id), PRIMARY KEY(kind,inputs))'
        )
        for action in ('UPDATE', 'DELETE'):
            db.execute(
                f'CREATE TRIGGER IF NOT EXISTS analysis_inputs_{action.lower()} '
                f'BEFORE {action} ON analysis_inputs BEGIN SELECT RAISE(ABORT, "immutable"); END'
            )
        db.execute('INSERT INTO analysis_inputs VALUES (?,?,?)', (kind, encode(inputs), key))
        return key


def has_once(db: sqlite3.Connection, kind: str, key: str) -> bool:
    return _has_inputs(db) and db.execute(
        'SELECT 1 FROM analysis_inputs WHERE kind=? AND record_id=?', (kind, key)
    ).fetchone() is not None


def load_once(path: str | Path, kind: str, key: str | None = None) -> dict | list[str]:
    with closing(connect(path)) as db:
        if key is None:
            if not _has_inputs(db):
                return []
            return [row[0] for row in db.execute(
                'SELECT record_id FROM analysis_inputs WHERE kind=? ORDER BY record_id', (kind,)
            )]
        if not has_once(db, kind, key):
            raise ValueError('unknown analysis run')
    return load(path, kind, key)


def load(path, kind, key=None):
    with closing(connect(path)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='identity_history'").fetchone():
            if key is None: return []
            raise ValueError('unknown history record')
        if key is None:
            return [r[0] for r in db.execute('SELECT id FROM identity_history WHERE kind=? ORDER BY id',(kind,))]
        row = db.execute('SELECT payload FROM identity_history WHERE kind=? AND id=?',(kind,key)).fetchone()
        if not row or hashlib.sha256((kind+':'+row[0]).encode()).hexdigest()!=key:
            raise ValueError('unknown or invalid history record')
        return json.loads(row[0])


def register(path, revision, identities):
    identities = sorted(set(identities))
    if not identities or len(identities)>100: raise ValueError('invalid identity set')
    for identity in identities: review(path, revision, identity)
    return save(path,'set',{'revision':revision,'identities':identities,'version':1})


def edit(path: str | Path, key: str, action: str, identity: str) -> str:
    selection = load(path, 'set', key)
    identities = set(selection['identities'])
    if action == 'add':
        identities.add(identity)
    elif action == 'remove' and identity in identities:
        identities.remove(identity)
    else:
        raise ValueError('unknown identity selection')
    if identities == set(selection['identities']):
        return key
    if identities:
        return register(path, selection['revision'], identities)
    return save(path, 'set', {**selection, 'identities': []})


def analyze(path, key):
    selection = load(path,'set',key)
    results = [review(path,selection['revision'],i) for i in selection['identities']]
    return save(path,'run',{'identity_set':key,'engine':'membership-v1','results':results})

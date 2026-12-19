"""Immutable identity selections and analysis history."""
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
import sqlite3
from cashewf import limits
from cashewf.storage.workspace import connection
from cashewf.identities.membership import review


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)


def _record_id(kind: str, payload: str) -> str:
    return hashlib.sha256((kind + ':' + payload).encode()).hexdigest()


def _read_record(db: sqlite3.Connection, kind: str, key: str) -> dict:
    row = db.execute('SELECT payload FROM identity_history WHERE kind=? AND id=?', (kind, key)).fetchone()
    if not row or _record_id(kind, row[0]) != key:
        raise ValueError('unknown or invalid history record')
    return json.loads(row[0])


def _write(db, kind, value):
    payload = encode(value)
    key = _record_id(kind, payload)
    db.execute('CREATE TABLE IF NOT EXISTS identity_history (kind TEXT NOT NULL, id TEXT PRIMARY KEY, payload TEXT NOT NULL)')
    for action in ('UPDATE', 'DELETE'):
        db.execute(f"CREATE TRIGGER IF NOT EXISTS history_{action.lower()} BEFORE {action} ON identity_history BEGIN SELECT RAISE(ABORT, 'immutable'); END")
    inserted = db.execute('INSERT INTO identity_history VALUES (?,?,?) ON CONFLICT(id) DO NOTHING',
                          (kind, key, payload))
    if not inserted.rowcount:
        _read_record(db, kind, key)
    return key


def save(path, kind, value):
    with connection(path) as db:
        return _write(db, kind, value)


def _has_inputs(db: sqlite3.Connection) -> bool:
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='analysis_inputs'"
    ).fetchone() is not None


def save_once(
    path: str | Path, kind: str, inputs: list[str], value: dict, *, membership: dict | None = None,
) -> str:
    """Publish the run and its optional membership record in one transaction."""
    with connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN IMMEDIATE')
        if _has_inputs(db):
            row = db.execute(
                'SELECT record_id FROM analysis_inputs WHERE kind=? AND inputs=?', (kind, encode(inputs))
            ).fetchone()
            if row:
                try:
                    cached = _read_record(db, kind, row[0])
                    if membership is not None:
                        if [cached[field] for field in ('dir_id', 'identity_id', 'ruleset_id')] != inputs:
                            raise ValueError('analysis input mismatch')
                        _read_record(db, 'run', cached['membership_run'])
                except (KeyError, ValueError) as exc:
                    raise sqlite3.IntegrityError('invalid cached analysis') from exc
                return row[0]
        if membership is not None:
            value = {**value, 'membership_run': _write(db, 'run', membership)}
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


def load_once(path, kind: str, key: str | None = None, *, revision: str | None = None) -> dict | list[str]:
    with connection(path) as db:
        if key is not None:
            if not has_once(db, kind, key):
                raise ValueError('unknown analysis run')
            return _read_record(db, kind, key)
        if revision is not None and not db.execute(
            'SELECT 1 FROM directory_revisions WHERE id=?', (revision,)
        ).fetchone():
            raise ValueError('unknown observation')
        if not _has_inputs(db):
            return []
        return [row[0] for row in db.execute(
            "SELECT record_id FROM analysis_inputs WHERE kind=? "
            "AND (? IS NULL OR json_extract(inputs, '$[0]')=?) ORDER BY record_id",
            (kind, revision, revision),
        )]


def load(path, kind, key=None):
    with connection(path) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='identity_history'").fetchone():
            if key is None: return []
            raise ValueError('unknown history record')
        if key is None:
            return [r[0] for r in db.execute('SELECT id FROM identity_history WHERE kind=? ORDER BY id',(kind,))]
        return _read_record(db, kind, key)


def register(path, revision, identities):
    identities = sorted(set(identities))
    if not 1 <= len(identities) <= 100:
        raise ValueError('invalid identity set')
    with connection(path) as db:
        # Registration only verifies the selected principals. Analysis walks membership once.
        count, = db.execute(
            "SELECT count(*) FROM ad_objects WHERE dir_id=? AND type IN ('user','computer') "
            "AND fixture_id IN (SELECT value FROM json_each(?))", (revision, encode(identities))
        ).fetchone()
        if count != len(identities):
            raise ValueError('unknown or unsupported identity')
        return _write(db, 'set', {'revision': revision, 'identities': identities, 'version': 1})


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


def prepare_membership(path: str | Path, key: str, selection: dict) -> dict:
    results = []
    edges = 0
    for identity in selection['identities']:
        result = review(path, selection['revision'], identity)
        edges += len(result['observed_edges'])
        if edges > limits.MAX_EVIDENCE:
            raise limits.LimitError('aggregate membership results')
        limits.check()
        results.append(result)
    return {'identity_set': key, 'engine': 'membership-v1', 'results': results}


def analyze(path: str | Path, key: str) -> str:
    selection = load(path, 'set', key)
    return save(path, 'run', prepare_membership(path, key, selection))

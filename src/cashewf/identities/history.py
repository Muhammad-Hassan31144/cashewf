"""Immutable, content-addressed synthetic identity sets and analysis history."""
import hashlib
import json
from contextlib import closing
from cashewf.storage.workspace import connect
from cashewf.identities.membership import review


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def save(path, kind, value):
    payload = encode(value)
    key = hashlib.sha256((kind + ':' + payload).encode()).hexdigest()
    with closing(connect(path)) as db, db:
        db.execute('CREATE TABLE IF NOT EXISTS identity_history (kind TEXT NOT NULL, id TEXT PRIMARY KEY, payload TEXT NOT NULL)')
        for action in ('UPDATE', 'DELETE'):
            db.execute(f"CREATE TRIGGER IF NOT EXISTS history_{action.lower()} BEFORE {action} ON identity_history BEGIN SELECT RAISE(ABORT, 'immutable'); END")
        db.execute('INSERT OR IGNORE INTO identity_history VALUES (?,?,?)', (kind,key,payload))
    return key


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


def analyze(path, key):
    selection = load(path,'set',key)
    results = [review(path,selection['revision'],i) for i in selection['identities']]
    return save(path,'run',{'identity_set':key,'engine':'membership-v1','results':results})

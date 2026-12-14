"""Check synthetic observations against their original canonical payload."""
import hashlib
import json
import sqlite3
from contextlib import closing
from cashewf.storage import workspace


def audit(path):
    issues = []
    tables = ('ad_objects', 'evidence_records', 'relationships', 'collection_context', 'revision_seals')
    with closing(workspace.connect(path)) as db, closing(sqlite3.connect(':memory:')) as expected:
        db.execute('BEGIN')
        expected.executescript(workspace.DDL)
        workspace._migrate(expected)
        if db.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            issues.append('sqlite_integrity')
        if db.execute('PRAGMA foreign_key_check').fetchall():
            issues.append('foreign_keys')
        revisions = db.execute('SELECT id,payload,domain_id,source FROM directory_revisions ORDER BY id').fetchall()
        for key, payload, domain, source in revisions:
            try:
                if workspace.validate(json.loads(payload)) != payload or hashlib.sha256(payload.encode()).hexdigest() != key or (domain,source) != ('demo.invalid','synthetic_fixture'):
                    raise ValueError('invalid revision')
            except (ValueError, TypeError):
                issues.append('revision:'+key)
                continue
            expected.execute('INSERT INTO directory_revisions VALUES (?,?,?,?)',(key,payload,domain,source))
            workspace._normalize(expected,key,payload)
            workspace._context(expected,key,payload)
            for table in tables:
                query = f'SELECT * FROM {table} WHERE dir_id=? ORDER BY 1'
                if set(db.execute(query,(key,)).fetchall()) != set(expected.execute(query,(key,)).fetchall()):
                    issues.append(table+':'+key)
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='identity_history'").fetchone():
            for kind,key,payload in db.execute('SELECT kind,id,payload FROM identity_history ORDER BY id'):
                if hashlib.sha256((kind+':'+payload).encode()).hexdigest()!=key:
                    issues.append('history:'+key)
    return {'ok':not issues,'issues':issues,'revisions_checked':len(revisions),'scope':'synthetic payload consistency; not external authenticity'}

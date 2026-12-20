"""Check stored observations against their original canonical payload."""
import hashlib
import json
import sqlite3
from contextlib import closing
from cashewf.storage import workspace
from cashewf.storage.reader import ReadConnection


def _check(db, expected, key, payload, domain, source):
    issues = []
    tables = ('ad_objects', 'evidence_records', 'relationships', 'collection_context', 'revision_seals')
    try:
        data = json.loads(payload)
        validators = {
            'synthetic_fixture': workspace.validate,
            'ldaps_base': workspace.validate_live,
        }
        if (source not in validators or validators[source](data) != payload
                or data.get('domain_guid', data['domain']) != domain
                or hashlib.sha256(payload.encode()).hexdigest() != key):
            raise ValueError('invalid revision')
    except (ValueError, TypeError):
        issues.append('revision:'+key)
        return issues
    expected.execute('INSERT INTO directory_revisions VALUES (?,?,?,?)',(key,payload,domain,source))
    workspace.project_revision(expected, key, payload, source)
    for table in tables:
        query = f'SELECT * FROM {table} WHERE dir_id=? ORDER BY 1'
        if set(db.execute(query,(key,)).fetchall()) != set(expected.execute(query,(key,)).fetchall()):
            issues.append(table+':'+key)
    return issues


def verify_projection(db: sqlite3.Connection, revision: str) -> None:
    """Use the audit reconstruction on just the selected immutable observation."""
    if isinstance(db, ReadConnection):
        if db.verified_revision == revision:
            return
        db.invalidate()
    row = db.execute('SELECT payload,domain_id,source FROM directory_revisions WHERE id=?', (revision,)).fetchone()
    if not row:
        raise ValueError('unknown observation')
    with closing(sqlite3.connect(':memory:')) as expected:
        expected.executescript(workspace.DDL)
        workspace._migrate(expected)
        expected.execute('PRAGMA foreign_keys=ON')
        if _check(db, expected, revision, *row):
            raise RuntimeError('observation integrity check failed')
    if isinstance(db, ReadConnection):
        db.verified_revision = revision


def audit(path):
    issues = []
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
            issues.extend(_check(db, expected, key, payload, domain, source))
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='identity_history'").fetchone():
            for kind,key,payload in db.execute('SELECT kind,id,payload FROM identity_history ORDER BY id'):
                if hashlib.sha256((kind+':'+payload).encode()).hexdigest()!=key:
                    issues.append('history:'+key)
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='analysis_inputs'").fetchone():
            for kind, inputs, key, payload in db.execute(
                'SELECT a.kind,a.inputs,a.record_id,h.payload FROM analysis_inputs a '
                'LEFT JOIN identity_history h ON h.id=a.record_id AND h.kind=a.kind ORDER BY a.record_id'
            ):
                try:
                    run = json.loads(payload)
                    if kind != 'analysis' or json.loads(inputs) != [
                        run[field] for field in ('dir_id', 'identity_id', 'ruleset_id')
                    ]:
                        raise ValueError('invalid analysis inputs')
                    for finding in run['findings']:
                        if not finding['evidence_ids'] or any(
                            not db.execute(
                                'SELECT 1 FROM evidence_records WHERE dir_id=? AND id=?', (run['dir_id'], ref)
                            ).fetchone() for ref in finding['evidence_ids']
                        ):
                            raise ValueError('invalid analysis evidence')
                except (KeyError, ValueError, TypeError):
                    issues.append('analysis:' + key)
    return {'ok':not issues,'issues':issues,'revisions_checked':len(revisions),'scope':'stored observation consistency'}

"""Compare directory observations without inferring removals from missing data."""
from collections import Counter
import json
from cashewf.storage.workspace import connection


def conflicts(db) -> set[str]:
    """A GUID with contradictory observed SIDs cannot anchor a shared history."""
    return {row[0] for row in db.execute(
        "SELECT domain_id FROM directory_revisions WHERE source='ldaps_base' "
        "AND json_extract(payload,'$.domain_guid') IS NOT NULL GROUP BY domain_id "
        "HAVING count(DISTINCT json_extract(payload,'$.domain_sid'))>1"
    )}


def domain_key(revision: str, domain: str, source: str, data: dict, ambiguous: set[str]) -> str:
    if source == 'synthetic_fixture':
        return 'synthetic:' + domain
    if not data.get('domain_guid'):
        return 'unverified:' + revision
    if domain in ambiguous:
        return 'conflict:' + revision
    return domain


def observation_context(db, revision: str, ambiguous: set[str]) -> tuple:
    row = db.execute('SELECT d.domain_id,d.source,c.coverage,d.payload FROM directory_revisions d '
                     'JOIN collection_context c ON c.dir_id=d.id WHERE d.id=?', (revision,)).fetchone()
    if row is None:
        raise ValueError('unknown revision')
    domain, source, coverage, payload = row
    data = json.loads(payload)
    scope = sorted(dn.casefold() for dn in data.get('scope', []))
    return domain_key(revision, domain, source, data, ambiguous), source, coverage, scope, data.get('identity_guid')


def comparable_context(path, before: str, after: str) -> bool:
    with connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        ambiguous = conflicts(db)
        left, right = (observation_context(db, key, ambiguous) for key in (before, after))
        return left[:2] == right[:2] and left[3:] == right[3:]


def compare_directory(path, before, after):
    def load(db, revision):
        context = observation_context(db, revision, ambiguous)
        objects = {r[0]: dict(zip(('fixture_id','name','type','sid','dn','evidence_id'),r[1:])) for r in db.execute('SELECT object_id,fixture_id,name,type,sid,dn,evidence_id FROM ad_objects WHERE dir_id=?',(revision,))}
        edges = {(r[0],r[1],r[2]):r[3] for r in db.execute('SELECT source_id,target_id,kind,evidence_id FROM relationships WHERE dir_id=?',(revision,))}
        return context, objects, edges
    with connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        ambiguous = conflicts(db)
        a,x,e = load(db,before)
        b,y,f = load(db,after)
    same_domain = a[:2] == b[:2]
    visibility = same_domain and a[3:] != b[3:]
    comparable = same_domain and not visibility
    # Coverage is a fixture assertion, not independently verified collection scope.
    def status(old,new,changed=False):
        if visibility:
            if old and new:
                return 'VALUES_DIFFER' if changed else 'UNCHANGED'
            return 'ONLY_IN_SECOND' if new else 'ONLY_IN_FIRST'
        if not comparable: return 'NOT_COMPARABLE'
        if old and new: return 'MODIFIED' if changed else 'UNCHANGED'
        if new: return 'NEWLY_OBSERVED'
        return 'NOT_OBSERVED'
    objects=[]
    for key in sorted(x.keys() | y.keys()):
        old,new=x.get(key),y.get(key)
        fields=[k for k in ('name','type','sid','dn') if old and new and old[k]!=new[k]]
        objects.append(dict(object_id=key,status=status(old,new,bool(fields)),changed_fields=fields,before=old,after=new))
    relationships=[]
    for key in sorted(e.keys() | f.keys()):
        relationships.append(dict(source=key[0],target=key[1],kind=key[2],status=status(e.get(key),f.get(key)),before_evidence=e.get(key),after_evidence=f.get(key)))
    return dict(engine='directory-diff-v1', before=before, after=after,
                coverage={'before': a[2], 'after': b[2]}, comparable=comparable,
                visibility_only=visibility, objects=objects, relationships=relationships,
                summary={'objects': dict(Counter(r['status'] for r in objects)),
                         'relationships': dict(Counter(r['status'] for r in relationships))},
                semantics='observed objects and membership; absence does not establish removal')

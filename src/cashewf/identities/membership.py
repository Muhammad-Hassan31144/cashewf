"""Read-only membership review of synthetic directory revisions."""
from collections import deque
from cashewf.storage.workspace import connection


def review(path, revision, identity):
    with connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        row = db.execute('SELECT coverage FROM collection_context WHERE dir_id=?', (revision,)).fetchone()
        if row is None:
            raise ValueError('unknown revision')
        objects = {r[0]: r[1:] for r in db.execute('SELECT object_id,fixture_id,name,type,evidence_id FROM ad_objects WHERE dir_id=?', (revision,))}
        roots = [k for k,v in objects.items() if v[0] == identity]
        if len(roots) != 1 or objects[roots[0]][2] not in ('user','computer'):
            raise ValueError('unknown or unsupported identity')
        root = roots[0]
        edges = {}
        for s,t,e in db.execute('SELECT source_id,target_id,evidence_id FROM relationships WHERE dir_id=? ORDER BY source_id,target_id', (revision,)):
            edges.setdefault(s, []).append((t,e))
        queue = deque([root]); parents = {root: None}; observed = []
        while queue:
            s = queue.popleft()
            for t,e in edges.get(s, []):
                observed.append({'source':s,'target':t,'evidence_id':e})
                if t not in parents:
                    parents[t] = (s,e); queue.append(t)
        # Kahn's algorithm distinguishes cycles from converging paths.
        degree = dict.fromkeys(parents, 0)
        for edge in observed:
            degree[edge['target']] += 1
        ready = deque(k for k,v in degree.items() if v == 0); removed = 0
        while ready:
            s = ready.popleft(); removed += 1
            for t,_ in edges.get(s, []):
                degree[t] -= 1
                if degree[t] == 0: ready.append(t)
        return {'revision':revision,'identity':root,'coverage':row[0], 'cycle_detected':removed != len(parents), 'groups':[{'object_id':k,'fixture_id':objects[k][0],'name':objects[k][1],'parent_id':parents[k][0],'evidence_id':parents[k][1]} for k in sorted(parents) if k != root], 'observed_edges':observed, 'semantics':'observed membership only; not effective authorization'}

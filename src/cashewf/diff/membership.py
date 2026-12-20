"""Compare observed membership relevance, not effective authorization."""
from cashewf.application import quality
from cashewf.identities.history import load
from cashewf.diff.directory import comparable_context


def compare(path, before, after):
    a, b = (load(path, 'run', key) for key in (before, after))
    if a['engine'] != b['engine'] or a['engine'] != 'membership-v1':
        raise ValueError('incompatible engines')
    def index(run):
        return {r['identity']: r for r in run['results']}
    left, right = index(a), index(b)
    revisions = [load(path, 'set', r['identity_set'])['revision'] for r in (a,b)]
    same = revisions[0] == revisions[1]
    missing = any(not quality.read(path, key)['modules']['membership']['eligible']
                  for key in set(revisions))
    comparable = not missing and (same or comparable_context(path, *revisions))
    changes = []
    for identity in sorted(left.keys() | right.keys()):
        old, new = left.get(identity), right.get(identity)
        def edges(result):
            return {(e['source'],e['target']): e['evidence_id'] for e in result['observed_edges']} if result else {}
        x,y = edges(old),edges(new)
        for source,target in sorted(x.keys() | y.keys()):
            key = source,target
            if not comparable:
                status = 'NOT_COMPARABLE'
            elif key in x and key in y:
                status = 'UNCHANGED'
            elif not old or not new:
                status = ('NEWLY_RELEVANT' if new else 'NO_LONGER_RELEVANT') if same else 'NOT_COMPARABLE'
            elif key in y:
                status = 'NEWLY_OBSERVED'
            else:
                status = 'NOT_OBSERVED'
            changes.append(dict(identity=identity,source=source,target=target,status=status,before_evidence=x.get(key),after_evidence=y.get(key)))
    context = {'missing_inputs': ['memberships']} if missing else {}
    return dict(**context, engine='membership-diff-v1',before=before,after=after,revisions=revisions,same_revision=same,comparable=comparable,added_identities=sorted(right.keys()-left.keys()),removed_identities=sorted(left.keys()-right.keys()),changes=changes,semantics='observed membership relevance only; absence does not prove removal')

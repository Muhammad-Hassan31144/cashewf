"""Read-only, catalogue-driven controls over validated canonical evidence."""
from collections import defaultdict
from collections.abc import Callable
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from cashewf import limits
from cashewf.application import catalogue, quality
from cashewf.identities import history
from cashewf.identities.history import encode
from cashewf.storage import workspace
from cashewf.storage.audit import verify_projection


class EvaluationError(RuntimeError):
    """A module returned unsupported or internally inconsistent results."""


def permission_rows(db: sqlite3.Connection, revision: str) -> list[dict]:
    # fixture_id is the original reference for both native and synthetic data.
    objects = {key: (oid, kind, name) for key, oid, kind, name in db.execute(
        'SELECT fixture_id,object_id,type,name FROM ad_objects WHERE dir_id=?', (revision,))}
    rows = []
    for ref, excerpt in db.execute(
        "SELECT id,excerpt FROM evidence_records WHERE dir_id=? "
        "AND json_type(excerpt,'$.principal')='text' ORDER BY id", (revision,)
    ):
        record = json.loads(excerpt)
        principal, category, label = objects[record['principal']]
        target, _, target_label = objects[record['target']]
        rows.append({**record, 'principal': principal, 'target': target, 'category': category,
                     'labels': {'principal': label, 'target': target_label}, 'evidence_id': ref})
    return rows


def _check_permission_rows(db: sqlite3.Connection, revision: str, rows: list[dict]) -> None:
    """Bind adapter output to the verified revision before grouping or filtering."""
    indexed = {}
    for row in rows:
        if type(row) is not dict or type(row.get('evidence_id')) is not str or row['evidence_id'] in indexed:
            raise EvaluationError('invalid evidence attribution')
        indexed[row['evidence_id']] = row
    for ref, principal, category, name, target, resource, permission, effect in db.execute(
        """SELECT e.id,p.object_id,p.type,p.name,t.object_id,t.name,
                  json_extract(e.excerpt,'$.permission'),json_extract(e.excerpt,'$.effect')
           FROM evidence_records e
           JOIN ad_objects p ON p.dir_id=e.dir_id AND p.fixture_id=json_extract(e.excerpt,'$.principal')
           JOIN ad_objects t ON t.dir_id=e.dir_id AND t.fixture_id=json_extract(e.excerpt,'$.target')
           WHERE e.dir_id=? AND json_type(e.excerpt,'$.principal')='text'""", (revision,)
    ):
        if indexed.pop(ref, None) != dict(
                evidence_id=ref, principal=principal, category=category, target=target,
                labels=dict(principal=name, target=resource), permission=permission, effect=effect):
            raise EvaluationError('misattributed evidence')
    if indexed:
        raise EvaluationError('unknown evidence')


def _reference_state(dn, target, metadata, requested):
    # Avoid pretending to be a DN parser. Unfamiliar syntax stays unresolved.
    attribute, separator, value = dn.partition('=')
    if not attribute.strip() or not separator or not value.partition(',')[0].strip() or '\x00' in dn:
        return 'invalid_reference'
    if target is None:
        return 'unresolved_reference'
    if target['type'] != 'gpo':
        return 'target_type_conflict'
    if metadata is None:
        return 'metadata_missing' if requested else 'metadata_unavailable'
    rdn = dn.partition(',')[0]
    policy_id = metadata['policy_guid'].casefold()
    # Opaque braced policy names are supported. An unstructured fallback
    # display name cannot establish contradictory identifiers.
    if not re.fullmatch(r'cn=\{[^{}]+\}', rdn):
        return 'identifier_unknown'
    if not re.fullmatch(r'\{[^{}]+\}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', policy_id):
        return 'identifier_unknown'
    if rdn[4:-1] != policy_id.strip('{}'):
        return 'identifier_conflict'
    return 'consistent'


def policy_rows(db, revision):
    """Project recorded links only. The index never resolves external names."""
    by_id, by_dn, links, metadata = {}, {}, [], {}
    for ref, raw in db.execute(
            'SELECT id,excerpt FROM evidence_records WHERE dir_id=? ORDER BY id', (revision,)):
        item = json.loads(raw)
        if 'dn' in item:
            by_id[item['id']] = (ref, item)
            by_dn[item['dn'].casefold()] = (ref, item)
        elif 'gpo_dn' in item:
            links.append((ref, item))
        elif 'policy_guid' in item:
            metadata[item['id']] = (ref, item)
    supplied, = db.execute("SELECT json_type(payload,'$.gpos') FROM directory_revisions WHERE id=?",
                           (revision,)).fetchone()
    rows = []
    for ref, link in links:
        owner_ref, owner = by_id[link['ou_id']]
        dn = link['gpo_dn'].casefold()
        target_ref, target = by_dn.get(dn, (None, None))
        meta_ref, meta = metadata.get(target['id'], (None, None)) if target else (None, None)
        state = _reference_state(dn, target, meta, supplied == 'array')
        rows.append(dict(ou_id=owner['id'], category=owner['type'], gpo_dn=dn,
                         reference_state=state, labels={'ou_id': owner['name']}, evidence_id=ref,
                         supporting=sorted({key for key in (owner_ref, target_ref, meta_ref) if key}),
                         related=target['id'] if target else None))
    return rows


def _check_policy_rows(db, revision, rows):
    # Rebind independently to sealed excerpts, including all supplemental IDs.
    if rows != policy_rows(db, revision):
        raise EvaluationError('inconsistent link attribution')


def _reference_consistency(values, expected):
    if len(values) != 1:
        raise EvaluationError('ambiguous link')
    if values[0] == expected:
        return True
    if values[0] in ('invalid_reference', 'target_type_conflict', 'identifier_conflict'):
        return False
    return None


def _refs(records):
    return sorted(key for row in records for key in [row['evidence_id'], *row.get('supporting', [])])


def _verdict(value):
    if value is None:
        return 'unknown'
    if type(value) is not bool:
        raise EvaluationError('invalid outcome')
    return 'satisfied' if value else 'unsatisfied'


SOURCE_CHECKS: dict[str, Callable] = {'permission_records': _check_permission_rows, 'gpo_links': _check_policy_rows}
SOURCES: dict[str, Callable] = {'permission_records': permission_rows, 'gpo_links': policy_rows}
OPERATORS: dict[str, Callable] = {
    'max_distinct': lambda values, expected: len(set(values)) <= expected,
    'reference_consistency': _reference_consistency,
}


def _result_id(revision: str, rule: dict, group: tuple) -> str:
    return hashlib.sha256(encode([revision, rule['id'], rule['version'], group]).encode()).hexdigest()


def _evaluate(rule: dict, revision: str, group: tuple, records: list[dict]) -> dict:
    values = [r[rule['field']] for r in records]
    satisfied = OPERATORS[rule['operator']](values, rule['expected'])
    return {
        'id': _result_id(revision, rule, group),
        'revision': revision, 'rule_id': rule['id'], 'rule_version': rule['version'],
        'group': dict(zip(rule['group_by'], group, strict=True)), 'labels': records[0]['labels'],
        'applicability': 'applicable', 'verdict': _verdict(satisfied),
        'review_only': satisfied is False, 'confidence': rule['confidence'], 'severity': rule['severity'],
        'related_object': records[0].get('related'), 'values': sorted(set(values)), 'evidence_ids': _refs(records),
    }


def _execute(rule: dict, revision: str, rows: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for row in rows:
        if row['category'] in rule['categories']:
            groups[tuple(row[k] for k in rule['group_by'])].append(row)
    items = []
    seen = set()
    for group, records in sorted(groups.items()):
        if len(items) % 512 == 0:
            limits.check()
        item = _evaluate(rule, revision, group, records)
        refs = _refs(records)
        values = sorted({r[rule['field']] for r in records})
        valid = OPERATORS[rule['operator']](values, rule['expected'])
        fields = {'id', 'revision', 'rule_id', 'rule_version', 'group', 'labels', 'applicability', 'verdict',
                  'review_only', 'confidence', 'severity', 'values', 'evidence_ids', 'related_object'}
        if (type(item) is not dict or set(item) != fields or item['id'] != _result_id(revision, rule, group)
                or not refs or len(set(refs)) != len(refs) or item['id'] in seen
                or item['revision'] != revision or item['rule_id'] != rule['id']
                or item['rule_version'] != rule['version'] or item['applicability'] != 'applicable'
                or item['group'] != dict(zip(rule['group_by'], group, strict=True))
                or item['labels'] != records[0]['labels'] or item['evidence_ids'] != refs
                or item['related_object'] != records[0].get('related')
                or item['values'] != values or item['review_only'] is not (valid is False)
                or item['verdict'] != _verdict(valid)
                or any(item[k] != rule[k] for k in ('severity', 'confidence'))):
            raise EvaluationError('unsupported evaluation')
        seen.add(item['id'])
        items.append(item)
    return items


def _catalogue_id(rules):
    return hashlib.sha256(encode(rules).encode()).hexdigest()


def record_catalogue(db, revision):
    # Bind provenance only at first publication. Do not backfill older revisions.
    try:
        digest = _catalogue_id(catalogue.controls())
    except catalogue.CatalogueError:
        # A broken assessment catalogue must not imply successful processing.
        digest = None
    history.save(db, 'review_catalogue', dict(revision=revision, catalogue_id=digest))


def _recorded_catalogue(db, revision):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='identity_history'").fetchone():
        return None
    keys = db.execute(
        "SELECT id FROM identity_history WHERE kind='review_catalogue' "
        "AND json_extract(payload,'$.revision')=? LIMIT 2", (revision,)).fetchall()
    if not keys:
        return None
    if len(keys) != 1:
        raise EvaluationError('ambiguous catalogue provenance')
    record = history.load(db, 'review_catalogue', keys[0][0])
    digest = record.get('catalogue_id')
    if digest is not None and (type(digest) is not str or not re.fullmatch('[a-f0-9]{64}', digest)):
        raise EvaluationError('invalid catalogue provenance')
    return digest


@limits.bounded
def evaluate(path: str | Path, revision: str) -> dict:
    """Evaluate independently of legacy runs and never modify the workspace."""
    rules = catalogue.controls()
    summaries, items = [], []
    with workspace.connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        decision = quality.read(db, revision)
        recorded = _recorded_catalogue(db, revision)
        verify_projection(db, revision)
        for rule in rules:
            limits.check()
            summary = dict(rule=rule, status='skipped', verdict='unknown', evaluated=0, review_count=0)
            summaries.append(summary)
            categories = decision['categories']
            summary['completeness'] = categories[rule['source']]['completeness']
            missing = quality.missing_inputs(categories, rule['requires'])
            if missing:
                summary['missing'] = missing
                summary['reason'] = ', '.join(key + ' ' + categories[key]['state'] for key in missing)
                if any(categories[k]['state'] == 'malformed' for k in missing):
                    summary['verdict'] = 'unable_to_evaluate'
                continue
            try:
                if (rule['source'] not in SOURCES or rule['source'] not in SOURCE_CHECKS
                        or rule['operator'] not in OPERATORS):
                    raise EvaluationError('unsupported module')
                rows = SOURCES[rule['source']](db, revision) if categories[rule['source']]['count'] else []
                if type(rows) is not list or len(rows) != categories[rule['source']]['count']:
                    raise EvaluationError('incomplete evidence')
                if rows:
                    SOURCE_CHECKS[rule['source']](db, revision, rows)
                results = _execute(rule, revision, rows)
            except limits.LimitError:
                raise
            except (ValueError, LookupError, TypeError, RuntimeError, ArithmeticError, AttributeError):
                summary.update(status='failed', verdict='unable_to_evaluate', code='CSH-ANALYSIS-001',
                               reason='The module could not validate its evidence or results.')
                continue
            reviews = sum(item['review_only'] for item in results)
            unknown = sum(item['verdict'] == 'unknown' for item in results)
            summary.update(status='succeeded', evaluated=len(results), review_count=reviews, unknown_count=unknown,
                           verdict='not_applicable' if not results else 'unsatisfied' if reviews else
                           'unknown' if unknown else 'satisfied')
            items.extend(results)
    items.sort(key=lambda item: (not item['review_only'], item['id']))
    limits.check()
    return dict(revision=revision, catalogue_version=1, catalogue_id=_catalogue_id(rules),
                recorded_catalogue_id=recorded,
                completeness=decision['completeness'], decision=decision['decision'],
                limitations=decision['reasons'], modules=summaries, items=items)


def _evidence_signatures(db, result):
    """Compare facts, never revision-specific evidence IDs or capture timestamps."""
    needed = {ref for item in result['items'] for ref in item['evidence_ids']}
    excerpts = {}
    for ref, raw in db.execute('SELECT id,excerpt FROM evidence_records WHERE dir_id=?', (result['revision'],)):
        if ref in needed:
            value = json.loads(raw)
            value.pop('observed_at', None)
            excerpts[ref] = hashlib.sha256(encode(value).encode()).digest()
    return {item['id']: sorted(excerpts[ref] for ref in item['evidence_ids']) for item in result['items']}


@limits.bounded
def compare(path, before, after):
    """Re-evaluate both immutable observations under the installed catalogue."""
    from cashewf.diff.directory import conflicts, observation_context

    with workspace.connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        ambiguous = conflicts(db)
        a, b = (observation_context(db, key, ambiguous) for key in (before, after))
        context = dict(before=before, after=after, coverage=[a[2], b[2]], items=[],
                       basis='current_catalogue_replay')
        if a[:2] != b[:2] or a[0].startswith(('conflict:', 'unverified:')) or a[3:] != b[3:]:
            return dict(context, status='incomparable', reason='Domain, source, collector or scope differs.')
        first, second = (evaluate(db, key) for key in (before, after))
        context['catalogues'] = [dict(version=r['catalogue_version'], id=r['catalogue_id'])
                                 for r in (first, second)]
        recorded = [r['recorded_catalogue_id'] for r in (first, second)]
        context['recorded_catalogues'] = recorded
        if (context['catalogues'][0] != context['catalogues'][1]
                or all(recorded) and recorded[0] != recorded[1]):
            return dict(context, status='different_catalogue_versions',
                        reason='Different catalogue versions were recorded. Historical review flags cannot be compared.')
        left, right = ({(item['rule_id'], encode(item['group'])): item for item in r['items']}
                       for r in (first, second))
        old_evidence, new_evidence = (_evidence_signatures(db, r) for r in (first, second))
        blocked = {m['rule']['id'] for r in (first, second) for m in r['modules'] if m['status'] != 'succeeded'}
        sources = {m['rule']['id']: m['rule']['source'] for m in first['modules']}
        context['unevaluable_rules'] = sorted(blocked)
        context['limitations'] = [first['limitations'], second['limitations']]
        for key in sorted(left.keys() | right.keys()):
            old, new = left.get(key), right.get(key)
            if not any(row and (row['review_only'] or row['verdict'] == 'unknown') for row in (old, new)):
                continue
            if key[0] in blocked or any(row and row['verdict'] == 'unknown' for row in (old, new)):
                status = 'unevaluable'
            elif old and new and old['rule_version'] != new['rule_version']:
                status = 'different_catalogue_versions'
            elif not old or not new or not old['review_only'] or not new['review_only']:
                # An observed group can have lost just one effect. Apply the
                # same gap checks as for a wholly absent review group.
                newly_flagged = bool(new and new['review_only'])
                absent = first if newly_flagged else second
                gaps = set(absent['limitations'])
                incomplete = gaps.intersection({'inventory_truncated', 'requested_objects_missing',
                                                sources[key[0]] + '_decode_gaps'})
                if sources[key[0]] == 'permission_records':
                    incomplete |= gaps.intersection({'malformed_descriptors', 'unavailable_descriptors',
                                                     'unresolved_permissions_unresolved'})
                status = ('unevaluable' if incomplete else
                          'newly_observed' if newly_flagged else 'no_longer_observed')
            else:
                status = 'persisting' if old_evidence[old['id']] == new_evidence[new['id']] else 'changed_evidence'
            context['items'].append(dict(rule_id=key[0], status=status, before=old, after=new))
        limits.check()
        return dict(context, status='comparable')

"""Read-only, catalogue-driven controls over validated canonical evidence."""
from collections import defaultdict
from collections.abc import Callable
import hashlib
import json
from pathlib import Path
import sqlite3

from cashewf.application import catalogue, quality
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


SOURCE_CHECKS: dict[str, Callable] = {'permission_records': _check_permission_rows}
SOURCES: dict[str, Callable] = {'permission_records': permission_rows}
OPERATORS: dict[str, Callable] = {'max_distinct': lambda values, expected: len(set(values)) <= expected}


def _result_id(revision: str, rule: dict, group: tuple) -> str:
    return hashlib.sha256(encode([revision, rule['id'], rule['version'], group]).encode()).hexdigest()


def _evaluate(rule: dict, revision: str, group: tuple, records: list[dict]) -> dict:
    values = [r[rule['field']] for r in records]
    satisfied = OPERATORS[rule['operator']](values, rule['expected'])
    return {
        'id': _result_id(revision, rule, group),
        'revision': revision, 'rule_id': rule['id'], 'rule_version': rule['version'],
        'group': dict(zip(rule['group_by'], group, strict=True)), 'labels': records[0]['labels'],
        'applicability': 'applicable', 'verdict': 'satisfied' if satisfied else 'unsatisfied',
        'review_only': not satisfied, 'confidence': rule['confidence'], 'severity': rule['severity'],
        'values': sorted(set(values)), 'evidence_ids': sorted(r['evidence_id'] for r in records),
    }


def _execute(rule: dict, revision: str, rows: list[dict]) -> list[dict]:
    groups = defaultdict(list)
    for row in rows:
        if row['category'] in rule['categories']:
            groups[tuple(row[k] for k in rule['group_by'])].append(row)
    items = []
    seen = set()
    for group, records in sorted(groups.items()):
        item = _evaluate(rule, revision, group, records)
        refs = sorted(r['evidence_id'] for r in records)
        values = sorted({r[rule['field']] for r in records})
        valid = OPERATORS[rule['operator']](values, rule['expected'])
        fields = {'id', 'revision', 'rule_id', 'rule_version', 'group', 'labels', 'applicability', 'verdict',
                  'review_only', 'confidence', 'severity', 'values', 'evidence_ids'}
        if (type(item) is not dict or set(item) != fields or item['id'] != _result_id(revision, rule, group)
                or not refs or len(set(refs)) != len(refs) or item['id'] in seen
                or item['revision'] != revision or item['rule_id'] != rule['id']
                or item['rule_version'] != rule['version'] or item['applicability'] != 'applicable'
                or item['group'] != dict(zip(rule['group_by'], group, strict=True))
                or item['labels'] != records[0]['labels'] or item['evidence_ids'] != refs
                or item['values'] != values or item['review_only'] is not (not valid)
                or item['verdict'] != ('satisfied' if valid else 'unsatisfied')
                or any(item[k] != rule[k] for k in ('severity', 'confidence'))):
            raise EvaluationError('unsupported evaluation')
        seen.add(item['id'])
        items.append(item)
    return items


def evaluate(path: str | Path, revision: str) -> dict:
    """Evaluate independently of legacy runs and never modify the workspace."""
    rules = catalogue.controls()
    summaries, items = [], []
    with workspace.connection(path) as db:
        if not db.in_transaction:
            db.execute('BEGIN')
        decision = quality.read(db, revision)
        verify_projection(db, revision)
        for rule in rules:
            summary = dict(rule=rule, status='skipped', verdict='unknown', evaluated=0, review_count=0)
            summaries.append(summary)
            categories = decision['categories']
            missing = quality.missing_inputs(categories, rule['requires'])
            if missing:
                summary['missing'] = missing
                if any(categories[k]['state'] == 'malformed' for k in missing):
                    summary['verdict'] = 'unable_to_evaluate'
                continue
            try:
                if (rule['source'] not in SOURCES or rule['source'] not in SOURCE_CHECKS
                        or rule['operator'] not in OPERATORS):
                    raise EvaluationError('unsupported module')
                rows = SOURCES[rule['source']](db, revision)
                if type(rows) is not list or len(rows) != categories[rule['source']]['count']:
                    raise EvaluationError('incomplete evidence')
                SOURCE_CHECKS[rule['source']](db, revision, rows)
                results = _execute(rule, revision, rows)
            except EvaluationError:
                summary.update(status='failed', verdict='unable_to_evaluate', code='CSH-ANALYSIS-001')
                continue
            reviews = sum(item['review_only'] for item in results)
            summary.update(status='succeeded', evaluated=len(results), review_count=reviews,
                           verdict='not_applicable' if not results else 'unsatisfied' if reviews else 'satisfied')
            items.extend(results)
    items.sort(key=lambda item: (not item['review_only'], item['id']))
    return dict(revision=revision, catalogue_version=1, decision=decision['decision'],
                limitations=decision['reasons'], modules=summaries, items=items)

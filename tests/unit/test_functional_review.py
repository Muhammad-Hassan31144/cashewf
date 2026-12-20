"""Product contract regressions, using only synthetic in-memory observations."""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cashewf.application import assessment, catalogue, discovery, quality
from cashewf.cli.main import _trust_evidence
from cashewf.identities import history
from cashewf.storage import workspace
from cashewf.storage.audit import audit
from test_dashboard import observation
from test_domain_inventory import _read_domain
from admock import standard


class FunctionalReview(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / 'db'
        workspace.init(self.path)
        self.demo = json.loads(Path('src/cashewf/application/membership.json').read_text())

    def save(self, data):
        revision = workspace.import_payload(self.path, workspace.validate(data))
        return discovery.analyze(self.path, history.register(self.path, revision, ['demo-1']))

    def test_invalid_critical_identity_never_published(self):
        self.save(self.demo)
        prior = workspace.snapshots(self.path)
        base = observation()
        for change in [{'domain': ' '}, {'domain': 'other.test'}, {'controller': ' '},
                       {'identity_guid': 'bad'}, {'domain_guid': 'bad'}, {'controller': 'invalid.test'},
                       {'identity_guid': '00000000-0000-0000-0000-000000000000'}]:
            with self.subTest(change=change):
                data = base | change
                self.assertEqual(quality.decide(data, 'ldaps_base')['decision'], 'REJECTED')
                with self.assertRaises(ValueError):
                    discovery.save_scan(self.path, data)
        self.assertEqual(workspace.snapshots(self.path), prior)
        self.assertTrue(audit(self.path)['ok'])

    def test_legacy_zero_guid_and_duplicate_observed_missing_rejected(self):
        data = observation()
        legacy = {k: data[k] for k in ('controller', 'domain', 'started_at', 'ended_at',
                                     'scope', 'objects', 'not_observed')}
        legacy['schema_version'] = 1
        workspace.validate_live(legacy)
        for bad in [dict(objects=[legacy['objects'][0] | {'id': '00000000-0000-0000-0000-000000000000'}]),
                    dict(not_observed=legacy['scope'])]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                workspace.validate_live(legacy | bad)

    def test_mixed_native_versions_round_trip_without_rewrite(self):
        data = observation(group=True)
        fields = ('domain', 'controller', 'started_at', 'ended_at', 'objects', 'scope', 'not_observed')
        v1 = dict(schema_version=1, **{k: data[k] for k in fields})
        v2 = v1 | {k: data[k] for k in ('domain_guid', 'identity_guid', 'trusts', 'forest_root')}
        v2['schema_version'] = 2
        v4, _ = _read_domain(standard(), include_permissions=True)
        v4['supplied_trusts'] = [dict(target='supplied.test', direction='unknown')]
        rows = {}
        for version, payload in enumerate((v1, v2, data, v4), 1):
            self.assertEqual(payload['schema_version'], version)
            raw = workspace.validate_live(payload)
            key = workspace.store_revision(self.path, raw, payload.get('domain_guid', payload['domain']), 'ldaps_base')
            rows[key] = raw
        previous = self.path.read_bytes()
        for key in rows:
            self.assertEqual(quality.read(self.path, key)['decision'], 'ACCEPTED_WITH_LIMITATIONS')
            report = discovery.report(self.path, key)
            self.assertEqual(report['context']['revision'], key)
            self.assertTrue(report['objects'])
        self.assertEqual(len(discovery.collections(self.path)), 4)
        self.assertTrue(audit(self.path)['ok'])
        self.assertEqual(previous, self.path.read_bytes())
        with workspace.connection(self.path) as db:
            self.assertEqual(dict(db.execute('SELECT id,payload FROM directory_revisions')), rows)
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone(), ('ok',))

    def test_diagnostics_are_version_specific_and_consistent(self):
        base = observation()
        diagnostics = dict(trust_source='not_requested', malformed=0, unavailable=0)
        v4 = base | dict(schema_version=4, diagnostics=diagnostics)
        workspace.validate_live(v4)
        for data in [base | dict(diagnostics=diagnostics), base | dict(schema_version=4),
                     v4 | dict(permission_records=[]), v4 | dict(supplied_trusts=[]),
                     v4 | dict(diagnostics=diagnostics | dict(malformed=True)),
                     v4 | dict(diagnostics=diagnostics | dict(unavailable=1))]:
            with self.assertRaises(ValueError):
                workspace.validate_live(data)

    def test_catalogue_cap_drives_gate_and_optional_absence_preserves_browsing(self):
        bindings = catalogue.collection()
        bindings['objects']['max_records'] = 2
        with patch.object(quality, 'collection', return_value=bindings):
            with self.assertRaises(ValueError):
                workspace.import_payload(self.path, workspace.validate(self.demo))
        self.assertEqual(workspace.snapshots(self.path), [])
        data = observation()
        for field in ('domain_sid', 'gpo_links', 'gpos', 'inventory', 'permission_records', 'unresolved_permissions'):
            data.pop(field, None)
        result = quality.decide(data, 'ldaps_base')
        self.assertEqual(result['decision'], 'ACCEPTED_WITH_LIMITATIONS')
        self.assertTrue(result['modules']['browse']['eligible'])
        self.assertFalse(result['modules']['permissions']['eligible'])
        discovery.save_scan(self.path, data)
        self.assertTrue(audit(self.path)['ok'])

    def test_run_comparison_excludes_omitted_permissions(self):
        first = self.save(self.demo)
        second = self.save(json.loads(Path('examples/membership.json').read_text()))
        delta = discovery.difference(self.path, first, second)
        self.assertEqual(delta['missing_inputs'], ['permissions'])
        self.assertEqual(len(delta['changes']), 1)
        self.assertEqual(delta['changes'][0]['before']['rule_id'], 'observed-membership')

    def test_different_collector_findings_only_describe_visibility(self):
        first = observation(group=True)
        first['relationships'] = [dict(source=first['identity_guid'], type='member_of',
                                       target=next(o['id'] for o in first['objects'] if o['type'] == 'group'))]
        second = observation('Lin', '30112233-4455-6677-8899-aabbccddeeff', second=1)
        for record in (first, second):
            discovery.save_scan(self.path, record)
        after, before = discovery.collections(self.path)
        diff = discovery.observations(self.path, before['id'], after['id'], 0, 25, 'findings')
        self.assertTrue(diff['visibility_only'])
        self.assertTrue(diff['different_selection'])
        self.assertEqual([r['status'] for r in diff['items']], ['only_in_first'])

    def test_no_shared_inputs_cannot_show_comparable_empty_result(self):
        first = self.save(self.demo)
        second = self.save(dict(schema_version=1, domain='demo.invalid', objects=self.demo['objects']))
        delta = discovery.difference(self.path, first, second)
        self.assertEqual(delta['status'], 'not_comparable')
        self.assertEqual(delta['missing_inputs'], ['memberships', 'permissions'])
        self.assertEqual(delta['changes'], [])

    def test_eligible_partial_permission_rows_preserve_review_limitations(self):
        data = observation()
        principal = data['identity_guid']
        data.update(schema_version=4, unresolved_permissions=[], diagnostics=dict(
            trust_source='not_requested', unavailable=1, malformed=1),
            permission_records=[dict(principal=principal, target=principal, permission='Example',
                                     effect=effect) for effect in ('allow', 'deny')])
        discovery.save_scan(self.path, data)
        key = discovery.collections(self.path)[0]['id']
        result = assessment.evaluate(self.path, key)
        self.assertEqual(result['decision'], 'ACCEPTED_WITH_LIMITATIONS')
        self.assertIn('malformed_descriptors', result['limitations'])
        self.assertIn('unavailable_descriptors', result['limitations'])
        self.assertTrue(result['items'][0]['review_only'])
        self.assertEqual(len(result['items'][0]['evidence_ids']), 2)

    def test_legacy_membership_diff_distinguishes_absent_and_empty(self):
        runs = []
        for data in [self.demo, self.demo | dict(relationships=[]),
                     dict(schema_version=1, domain='demo.invalid', objects=self.demo['objects'])]:
            revision = workspace.import_payload(self.path, workspace.validate(data))
            runs.append(history.analyze(self.path, history.register(self.path, revision, ['demo-1'])))
        self.assertTrue(discovery.compare_runs(self.path, runs[0], runs[1])['comparable'])
        missing = discovery.compare_runs(self.path, runs[0], runs[2])
        self.assertFalse(missing['comparable'])
        self.assertEqual(missing['missing_inputs'], ['memberships'])
        self.assertEqual({row['status'] for row in missing['changes']}, {'NOT_COMPARABLE'})

    def test_duplicate_keys_in_operator_evidence_are_rejected(self):
        path = self.path.with_name('operator.json')
        path.write_text('{"domain_guid":"one","domain_guid":"two","trusts":[]}')
        with self.assertRaises(ValueError):
            _trust_evidence(path)
        path.write_text('{"domain_guid":"one","trusts":[{"direction":"unknown","target":"a","target":"b"}]}')
        with self.assertRaises(ValueError):
            _trust_evidence(path)

    def test_isolation_with_two_instances_of_the_same_approved_predicate(self):
        revision = workspace.import_payload(self.path, workspace.validate(self.demo))
        rule, = [r for r in catalogue.controls() if r['id'] == 'permission-effect-consistency']
        # Test dispatcher isolation without admitting a second production binding.
        duplicate = rule | dict(id='test-instance')
        original = assessment._evaluate

        def inject(binding, *args):
            return {} if binding is duplicate else original(binding, *args)

        with patch.object(catalogue, 'controls', return_value=[duplicate, rule]), patch.object(
                assessment, '_evaluate', side_effect=inject):
            result = assessment.evaluate(self.path, revision)
        self.assertEqual([m['status'] for m in result['modules']], ['failed', 'succeeded'])
        self.assertEqual([r['rule_id'] for r in result['items']], [rule['id']])
        with self.assertRaises(catalogue.CatalogueError):
            catalogue.controls(json.dumps(dict(version=1, definitions=[duplicate, rule])).encode())

    def test_control_suppresses_inconsistent_source_attribution(self):
        revision = workspace.import_payload(self.path, workspace.validate(self.demo))
        with workspace.connection(self.path) as db:
            rows = assessment.permission_rows(db, revision)
        for bad in [dict(evidence_id='0' * 64), dict(target='wrong'), dict(effect='allow' if
                rows[0]['effect'] == 'deny' else 'deny')]:
            forged = deepcopy(rows)
            forged[0].update(bad)
            with self.subTest(bad=bad), patch.dict(assessment.SOURCES, {'permission_records': lambda *_: forged}):
                result = assessment.evaluate(self.path, revision)
                self.assertEqual(result['modules'][0]['status'], 'failed')
                self.assertEqual(result['items'], [])

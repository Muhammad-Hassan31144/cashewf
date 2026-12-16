import hashlib
import json
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack, closing
from pathlib import Path
from unittest.mock import patch
from cashewf.storage import workspace
from cashewf.storage.audit import audit

class RelationalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/'db.sqlite3'
        self.fixture = Path('examples/demo.json')

    def legacy(self, corrupt=False):
        payload = workspace.validate(json.loads(self.fixture.read_text()))
        key = hashlib.sha256(payload.encode()).hexdigest()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript(workspace.DDL)
            db.execute('INSERT INTO directory_revisions VALUES (?,?)', ('bad' if corrupt else key,payload))
        return key

    def legacy_version(self, version):
        """Create a populated workspace at schema version 2, 3 or 4."""
        payload = workspace.validate(json.loads(Path('examples/membership.json').read_text()))
        key = hashlib.sha256(payload.encode()).hexdigest()
        with ExitStack() as stack:
            if version < 3:
                stack.enter_context(patch.object(workspace, '_upgrade_v3', lambda db: None))
            if version < 4:
                stack.enter_context(patch.object(workspace, '_upgrade_v4', lambda db: None))
            workspace.init(self.path)
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute('PRAGMA foreign_keys=ON')
                db.execute('INSERT INTO directory_revisions VALUES (?,?,?,?)',
                           (key, payload, 'demo.invalid', 'synthetic_fixture'))
                workspace._normalize(db, key, payload)
                if version >= 3:
                    workspace._context(db, key, payload)
                db.execute(f'PRAGMA user_version={version}')
        return key, payload

    def test_every_supported_version_migrates_and_reopens(self):
        for version in (2, 3, 4):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as tmp:
                self.path = Path(tmp) / 'db.sqlite3'
                key, payload = self.legacy_version(version)
                # Repeated startup must converge without changing history.
                for _ in range(2):
                    with closing(workspace.connect(self.path)) as db:
                        self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0], 4)
                        self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(), [])
                        self.assertEqual(db.execute(
                            'SELECT count(*) FROM ad_objects').fetchone()[0], 2)
                        self.assertEqual(db.execute(
                            'SELECT id,payload FROM directory_revisions').fetchall(), [(key, payload)])
                        self.assertEqual(db.execute(
                            "SELECT count(*) FROM sqlite_master WHERE type='trigger'").fetchone()[0], 16)
                        self.assertEqual(db.execute(
                            'SELECT count(*) FROM relationships').fetchone()[0], 1)
                        with self.assertRaises(sqlite3.IntegrityError):
                            db.execute('UPDATE directory_revisions SET payload=?', ('{}',))
                self.assertTrue(audit(self.path)['ok'])

    def test_migration(self):
        key = self.legacy()
        self.assertEqual(workspace.snapshots(self.path),[key])
        with closing(workspace.connect(self.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0],4)
            self.assertEqual(db.execute('SELECT count(*) FROM ad_objects').fetchone()[0],2)
            self.assertEqual(db.execute('SELECT count(*) FROM evidence_records').fetchone()[0],2)
            self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
        self.assertEqual(workspace.import_fixture(self.path,self.fixture),key)

    def test_migration_rollback(self):
        self.legacy(True)
        with self.assertRaises(ValueError): workspace.snapshots(self.path)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0],1)
            self.assertEqual(db.execute('SELECT id FROM directory_revisions').fetchone()[0],'bad')
            self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='ad_objects'").fetchone())

    def test_stable_ids_and_integrity(self):
        workspace.init(self.path)
        first=workspace.import_fixture(self.path,self.fixture)
        data=json.loads(self.fixture.read_text()); data['objects'][0]['name']='Renamed'
        other=Path(self.tmp.name)/'other.json'; other.write_text(json.dumps(data))
        second=workspace.import_fixture(self.path,other)
        with closing(workspace.connect(self.path)) as db:
            ids=lambda k: db.execute('SELECT object_id FROM ad_objects WHERE dir_id=? ORDER BY object_id',(k,)).fetchall()
            self.assertEqual(ids(first),ids(second))
            self.assertNotEqual(first,second)
            with self.assertRaises(sqlite3.IntegrityError): db.execute('DELETE FROM ad_objects')
            with self.assertRaises(sqlite3.IntegrityError): db.execute("INSERT INTO evidence_records VALUES ('missing','x','synthetic_fixture','{}',NULL,'unknown')")

    def test_import_rollback(self):
        from unittest.mock import patch
        workspace.init(self.path)
        with patch.object(workspace,'_normalize',side_effect=RuntimeError('injected')):
            with self.assertRaises(RuntimeError): workspace.import_fixture(self.path,self.fixture)
        self.assertEqual(workspace.snapshots(self.path),[])

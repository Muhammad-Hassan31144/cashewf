import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from cashewf.storage import workspace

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

    def test_migration(self):
        key = self.legacy()
        self.assertEqual(workspace.snapshots(self.path),[key])
        with closing(workspace.connect(self.path)) as db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0],3)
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

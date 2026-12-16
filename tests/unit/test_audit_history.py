import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from unittest.mock import patch
from cashewf.storage import workspace
from cashewf.storage.audit import audit
from cashewf.identities import history
from cashewf.diff.directory import compare_directory

class AuditHistoryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/'db'

    def test_v2_migration(self):
        # Construct v2 using the actual v1-to-v2 migration code only.
        with patch.object(workspace, '_upgrade_v3', lambda db: None), patch.object(
            workspace, '_upgrade_v4', lambda db: None
        ):
            workspace.init(self.path)
        payload=workspace.validate(json.loads(Path('examples/demo.json').read_text()))
        import hashlib
        key=hashlib.sha256(payload.encode()).hexdigest()
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute('PRAGMA user_version').fetchone()[0],2)
            db.execute('INSERT INTO directory_revisions VALUES (?,?,?,?)',(key,payload,'demo.invalid','synthetic_fixture'))
            workspace._normalize(db,key,payload)
        self.assertEqual(workspace.snapshots(self.path),[key])
        self.assertTrue(audit(self.path)['ok'])

    def test_audit_and_sealing(self):
        workspace.init(self.path)
        key=workspace.import_fixture(self.path,'examples/membership.json')
        self.assertTrue(audit(self.path)['ok'])
        with closing(workspace.connect(self.path)) as db, db:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute('UPDATE evidence_records SET excerpt=?',('{}',))
            db.execute('DROP TRIGGER evidence_records_update')
            db.execute('UPDATE evidence_records SET excerpt=?',('{}',))
        self.assertIn('evidence_records:'+key,audit(self.path)['issues'])

    def test_comparison_history(self):
        workspace.init(self.path)
        a=workspace.import_fixture(self.path,'examples/membership.json')
        b=workspace.import_fixture(self.path,'examples/membership-after.json')
        result=compare_directory(self.path,a,b)
        key=history.save(self.path,'comparison',result)
        self.assertEqual(history.save(self.path,'comparison',result),key)
        self.assertEqual(history.load(self.path,'comparison',key),result)
        self.assertEqual(history.load(self.path,'comparison'),[key])
        self.assertTrue(audit(self.path)['ok'])

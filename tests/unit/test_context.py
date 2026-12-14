import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from contextlib import closing
from cashewf.storage import workspace

class ContextTests(unittest.TestCase):
    def test_membership_and_seal(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'db'; workspace.init(p)
            key=workspace.import_fixture(p,'examples/membership.json')
            with closing(workspace.connect(p)) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM relationships').fetchone()[0],1)
                self.assertEqual(db.execute('SELECT coverage FROM collection_context').fetchone()[0],'partial')
                self.assertEqual(db.execute('PRAGMA foreign_key_check').fetchall(),[])
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute('DELETE FROM revision_seals')
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute('INSERT INTO evidence_records VALUES (?,?,?,?,?,?)',(key,'extra','synthetic_fixture','{}',None,'unknown'))
    def test_invalid_membership(self):
        data=json.loads(Path('examples/membership.json').read_text())
        data['relationships'][0]['target']='missing'
        with self.assertRaises(ValueError): workspace.validate(data)

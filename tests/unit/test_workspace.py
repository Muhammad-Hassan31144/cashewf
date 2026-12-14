import tempfile
import unittest
from pathlib import Path
from cashewf.storage import workspace

class WorkspaceTests(unittest.TestCase):
    def test_import_and_invalid_preserves(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=Path(tmp)/'db.sqlite3'
            workspace.init(db)
            fixture=Path('examples/demo.json')
            key=workspace.import_fixture(db,fixture)
            self.assertEqual(key,workspace.import_fixture(db,fixture))
            bad=Path(tmp)/'bad.json'; bad.write_text('{}')
            with self.assertRaises(ValueError): workspace.import_fixture(db,bad)
            self.assertEqual(workspace.snapshots(db),[key])
            with self.assertRaises(FileExistsError): workspace.init(db)

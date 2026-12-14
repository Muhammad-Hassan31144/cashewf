import tempfile
import unittest
from pathlib import Path
from cashewf.storage import workspace
from cashewf.diff.directory import compare_directory

class DirectoryDiffTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/'test.sqlite3'
        workspace.init(self.db)
        examples=Path(__file__).resolve().parents[2]/'examples'
        self.a=workspace.import_fixture(self.db,examples/'membership.json')
        self.b=workspace.import_fixture(self.db,examples/'membership-after.json')
    def test_changes(self):
        result=compare_directory(self.db,self.a,self.b)
        self.assertEqual(result['summary']['objects'],{'MODIFIED':1,'UNCHANGED':1,'NEWLY_OBSERVED':1})
        self.assertEqual(result['summary']['relationships'],{'NOT_OBSERVED':1,'NEWLY_OBSERVED':1})
        changed=next(r for r in result['objects'] if r['status']=='MODIFIED')
        self.assertEqual(changed['changed_fields'],['name'])
        self.assertNotEqual(changed['before']['evidence_id'],changed['after']['evidence_id'])
        self.assertEqual(result,compare_directory(self.db,self.a,self.b))
    def test_self_and_unknown(self):
        result=compare_directory(self.db,self.a,self.a)
        self.assertEqual(result['summary']['objects'],{'UNCHANGED':2})
        self.assertEqual(result['summary']['relationships'],{'UNCHANGED':1})
        with self.assertRaises(ValueError): compare_directory(self.db,self.a,'missing')

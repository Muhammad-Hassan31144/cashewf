import json
import tempfile
import unittest
from pathlib import Path
from cashewf.storage import workspace
from cashewf.identities import history
from cashewf.diff.membership import compare

class DiffTests(unittest.TestCase):
    def test_selection_and_revision(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/'test.db'; fixture=Path(d)/'fixture.json'
            workspace.init(db)
            data=json.loads(Path('examples/membership.json').read_text())
            data['objects'].append(dict(id='other',name='Other',type='user'))
            fixture.write_text(json.dumps(data)); rev=workspace.import_fixture(db,fixture)
            def run(r, ids): return history.analyze(db,history.register(db,r,ids))
            a=run(rev,['other']); b=run(rev,['other','demo-1'])
            self.assertEqual(compare(db,a,b)['changes'][0]['status'],'NEWLY_RELEVANT')
            self.assertEqual(compare(db,b,a)['changes'][0]['status'],'NO_LONGER_RELEVANT')
            self.assertEqual(compare(db,b,b)['changes'][0]['status'],'UNCHANGED')
            data['relationships']=[]; fixture.write_text(json.dumps(data))
            rev2=workspace.import_fixture(db,fixture); c=run(rev2,['other','demo-1'])
            self.assertEqual(compare(db,b,c)['changes'][0]['status'],'NOT_OBSERVED')
            self.assertEqual(compare(db,c,b)['changes'][0]['status'],'NEWLY_OBSERVED')
            self.assertEqual(compare(db,a,run(rev2,['other']))['changes'],[])
            with self.assertRaises(ValueError): compare(db,a,'missing')

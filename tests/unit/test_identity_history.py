import json
import tempfile
import unittest
import sqlite3
from pathlib import Path
from contextlib import closing
from cashewf.storage import workspace
from cashewf.identities import history

class IdentityHistoryTests(unittest.TestCase):
    def test_reproducibility_and_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'db'; f=Path(tmp)/'fixture.json'; workspace.init(p)
            data=json.loads(Path('examples/membership.json').read_text())
            data['objects'].append({'id':'other','name':'Other','type':'user'})
            f.write_text(json.dumps(data)); rev=workspace.import_fixture(p,f)
            key=history.register(p,rev,['other','demo-1'])
            self.assertEqual(key,history.register(p,rev,['demo-1','other','other']))
            run=history.analyze(p,key)
            self.assertEqual(run,history.analyze(p,key))
            self.assertEqual(history.load(p,'run'),[run])
            self.assertEqual([len(x['groups']) for x in history.load(p,'run',run)['results']],[1,0])
            with closing(workspace.connect(p)) as db:
                with self.assertRaises(sqlite3.IntegrityError): db.execute('DELETE FROM identity_history')
    def test_invalid_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'db'; workspace.init(p)
            rev=workspace.import_fixture(p,'examples/membership.json')
            with self.assertRaises(ValueError): history.register(p,rev,['demo-2'])
            self.assertEqual(history.load(p,'set'),[])
            with self.assertRaises(ValueError): history.analyze(p,'missing')

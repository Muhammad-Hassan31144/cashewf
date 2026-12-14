import json
import tempfile
import unittest
from pathlib import Path
from cashewf.storage import workspace
from cashewf.identities.membership import review

class MembershipReviewTests(unittest.TestCase):
    def test_nested_cycle_and_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'db'; f=Path(tmp)/'fixture.json'; workspace.init(p)
            data=json.loads(Path('examples/membership.json').read_text())
            data['objects'] += [{'id':'g2','name':'Nested','type':'group'},{'id':'other','name':'Other','type':'user'}]
            data['relationships'] += [{'source':'demo-2','target':'g2','type':'member_of'},{'source':'g2','target':'demo-2','type':'member_of'}]
            f.write_text(json.dumps(data)); key=workspace.import_fixture(p,f)
            result=review(p,key,'demo-1')
            self.assertTrue(result['cycle_detected']); self.assertEqual(len(result['groups']),2)
            self.assertEqual(result,review(p,key,'demo-1'))
            self.assertEqual(review(p,key,'other')['groups'],[])
            with self.assertRaises(ValueError): review(p,key,'demo-2')
            with self.assertRaises(ValueError): review(p,'missing','demo-1')
    def test_direct(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'db'; workspace.init(p)
            key=workspace.import_fixture(p,'examples/membership.json')
            result=review(p,key,'demo-1')
            self.assertFalse(result['cycle_detected']); self.assertEqual(result['coverage'],'partial')
            self.assertEqual(len(result['groups']),1)
            self.assertEqual(result['groups'][0]['evidence_id'],result['observed_edges'][0]['evidence_id'])

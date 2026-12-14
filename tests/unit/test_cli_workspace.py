import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class WorkspaceCLITests(unittest.TestCase):
    def test_workspace_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / 'demo.sqlite3'
            def run(*args):
                result = subprocess.run([sys.executable, '-m', 'cashewf', '--workspace', str(db), *args], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.strip()
            run('init')
            key = run('import', str(Path('examples/demo.json').resolve()))
            self.assertEqual(json.loads(run('snapshots', 'list')), [key])

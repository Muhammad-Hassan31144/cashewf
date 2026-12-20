from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cashewf.application import discovery
from cashewf.identities import history
from cashewf.storage import audit, workspace
from cashewf.storage.reader import Reader


class VerifiedReaderTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / 'workspace'
        workspace.init(self.path)
        self.runs = []
        for fixture in ['src/cashewf/application/membership.json', 'examples/membership.json']:
            revision = workspace.import_fixture(self.path, fixture)
            run = discovery.analyze(self.path, history.register(self.path, revision, ['demo-1']))
            self.runs.append((run, discovery.identities(self.path, run)[0]['id']))
        self.reader = Reader(self.path)
        self.addCleanup(self.reader.close)

    def graph(self, index=0):
        with self.reader.snapshot() as db:
            return discovery.graph(db, *self.runs[index], permissions=True)

    def test_reuse_and_revision_switch(self):
        with patch.object(audit, '_check', wraps=audit._check) as check:
            a = self.graph()
            self.assertEqual(self.graph(), a)
            self.assertEqual(check.call_count, 1)
            self.assertNotEqual(self.graph(1), a)
            self.assertEqual(self.graph(), a)
            self.assertEqual(check.call_count, 3)

    def test_commit_invalidates_even_with_stable_file_identity(self):
        with workspace.connection(self.path) as db:
            db.execute('PRAGMA journal_mode=WAL')
            self.graph()
            with patch.object(self.reader, '_stamp', return_value=self.reader.stamp):
                db.execute('DROP TRIGGER evidence_records_update')
                db.execute("UPDATE evidence_records SET excerpt='{}'")
                db.commit()
                with self.assertRaises(RuntimeError):
                    self.graph()
        self.assertIsNone(self.reader.db)

    def test_replacement_and_read_only(self):
        self.graph()
        with self.reader.snapshot() as db:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute('CREATE TABLE forbidden (id TEXT)')
        replacement = self.path.with_suffix('.new')
        workspace.init(replacement)
        replacement.replace(self.path)
        with self.assertRaises(ValueError):
            self.graph()

    def test_changed_history_cannot_reuse_validated_run(self):
        self.graph()
        with workspace.connection(self.path) as db:
            db.execute('DROP TRIGGER history_update')
            db.execute("UPDATE identity_history SET payload='{}' WHERE kind='analysis'")
        with self.assertRaises(ValueError):
            self.graph()

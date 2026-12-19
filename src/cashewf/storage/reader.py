"""Server-local reuse of one verified projection and one validated analysis."""
from contextlib import contextmanager
from pathlib import Path
import sqlite3
from threading import Lock

from cashewf import limits


class ReadConnection(sqlite3.Connection):
    verified_revision = None
    validated_run = None

    def invalidate(self):
        self.verified_revision = self.validated_run = None


class Reader:
    """Only share results across stable snapshots on the very same read-only handle."""
    def __init__(self, path):
        self.path = Path(path).resolve()
        self.lock = Lock()
        self.db = self.stamp = self.version = None

    def _stamp(self):
        stat = self.path.stat()
        return stat.st_dev, stat.st_ino, stat.st_ctime_ns, stat.st_mtime_ns, stat.st_size

    def _close(self):
        if self.db is not None:
            self.db.invalidate()
            self.db.close()
        self.db = self.stamp = self.version = None

    def close(self):
        with self.lock:
            self._close()

    @contextmanager
    def snapshot(self):
        with self.lock:
            stamp = self._stamp()
            if stamp != self.stamp:
                self._close()
                self.db = sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True,
                                          factory=ReadConnection, check_same_thread=False)
                self.stamp = stamp
            db = self.db
            try:
                db.execute('BEGIN')
                # Pin a snapshot before reading the connection-local change counter.
                db.execute('SELECT 1 FROM directory_revisions LIMIT 1').fetchone()
                version, = db.execute('PRAGMA data_version').fetchone()
                if version != self.version:
                    db.invalidate()
                    self.version = version
                if self._stamp() != stamp:
                    raise RuntimeError('workspace changed during open')
                limits.check()
                yield db
                limits.check()
                if self._stamp() != stamp:
                    raise RuntimeError('workspace changed during read')
                db.rollback()
            except BaseException:
                self._close()
                raise

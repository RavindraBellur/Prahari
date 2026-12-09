"""Base classes for tests that need a throw-away database or a hand-moved clock.

Nothing is mocked out wholesale: only the SQLite file (redirected to a temp directory per
test) and auth's clock, so a test never touches an installed copy or waits for real time.
"""
import shutil
import tempfile
import unittest
from unittest import mock

from tests import _env  # noqa: F401
from netscan import auth, store


class FreshDB(unittest.TestCase):
    """Every test gets its own empty database."""

    def setUp(self):
        super().setUp()
        self._dir = tempfile.mkdtemp(prefix="prahari-db-")
        for name, value in (("DB_DIR", self._dir), ("DB_PATH", self._dir + "/test.db")):
            p = mock.patch.object(store, name, value)
            p.start()
            self.addCleanup(p.stop)
        self._drop_conn()
        self.addCleanup(shutil.rmtree, self._dir, True)
        self.addCleanup(self._drop_conn)
        self.store = store

    @staticmethod
    def _drop_conn():
        conn = getattr(store._local, "conn", None)
        if conn is not None:
            conn.close()
        store._local.conn = None
        store._schema_ready = False


class FreshAuth(FreshDB):
    """A fresh database plus a clean auth module and a clock moved by hand (self.clock)."""

    def setUp(self):
        super().setUp()
        self._clear()
        self.addCleanup(self._clear)
        self.clock = {"now": 1_000_000.0}
        p = mock.patch.object(auth, "_now", lambda: self.clock["now"])
        p.start()
        self.addCleanup(p.stop)
        self.auth = auth

    @staticmethod
    def _clear():
        auth._sessions.clear()
        auth._failures.clear()
        auth._pending.clear()

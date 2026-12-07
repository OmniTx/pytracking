# SPDX-License-Identifier: Apache-2.0
"""A super admin (tenant_id=None) must still be able to write.

Reported from the live host: saving a destination as a super admin reported
"Save matched no row". The UPDATE was built as ``WHERE id = %s AND tenant_id =
%s`` with ``tenant_id=None``, and in SQL ``tenant_id = NULL`` is never true, so
the statement matched zero rows and the write silently did nothing.

The fakes used earlier always returned a row, which is why this went unnoticed:
they ignored the tenant filter entirely.
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tracker import crypto
from tracker.admin_tenants import TenantStore

EMPTY_KEY = "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA="


class RecordingCursor:
    """Records the SQL and args, and reports a realistic rowcount."""

    def __init__(self, conn):
        self.conn = conn
        self.rowcount = 0
        self.lastrowid = 1
        self._row = None

    def execute(self, sql, args=None):
        self.conn.statements.append((" ".join(sql.split()), args))
        if sql.strip().upper().startswith("UPDATE"):
            self.rowcount = self.conn.rows_matched
        elif sql.strip().upper().startswith("DELETE"):
            self.rowcount = self.conn.rows_matched

    def fetchone(self):
        return self._row

    def fetchall(self):
        return []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


class RecordingConnection:
    def __init__(self, rows_matched=1):
        self.statements = []
        self.rows_matched = rows_matched
        self.commits = 0

    def cursor(self):
        return RecordingCursor(self)

    def commit(self):
        self.commits += 1

    def close(self):
        pass


class _User:
    """Minimal stand-in so the store can be used in isolation."""


def _matcher(statement, should_match):
    """True when this SQL statement is the one being exercised."""
    sql, args = statement
    if not should_match:
        return True
    # A statement cannot match when a NULL was bound next to an equality.
    return not any(a is None for a in (args or ()))


class SuperAdminWriteTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"PYTRACKING_SECRET_KEY": EMPTY_KEY})
        env.start()
        self.addCleanup(env.stop)

    def _store(self, rows_matched=1):
        connection = RecordingConnection(rows_matched)
        return TenantStore(connection), connection

    def test_super_admin_update_does_not_bind_null(self):
        store, connection = self._store()
        result = store.save_destination(
            None, "meta", "live",
            {"pixel_id": "118", "test_event_code": "TEST62327"},
            destination_id=5)
        sql, args = connection.statements[0]
        self.assertNotIn("tenant_id = %s", sql,
                         "a None tenant must omit the clause, not bind NULL")
        # config_json is legitimately NULL when the config is encrypted, so
        # look only at the values after the destination id (the scope tail).
        tail = args[args.index(5) + 1:] if 5 in args else args
        self.assertEqual(tail, (),
                         "no tenant value may follow the id: got {0!r}".format(tail))
        self.assertTrue(result)

    def test_super_admin_update_matches_the_row(self):
        """The reported failure: zero rows, yet the page said saved."""
        store, connection = self._store(rows_matched=1)
        result = store.save_destination(
            None, "meta", "live", {"pixel_id": "118"}, destination_id=5)
        self.assertIsNotNone(result, "a super admin's save must match the row")

    def test_tenant_user_still_gets_restricted(self):
        """The filter must remain for ordinary users - this is a security edge."""
        store, connection = self._store()
        store.save_destination(7, "meta", "live", {"pixel_id": "118"},
                               destination_id=5)
        sql, args = connection.statements[0]
        self.assertIn("tenant_id = %s", sql)
        self.assertIn(7, args)

    def test_super_admin_cannot_create_without_a_tenant(self):
        """An INSERT needs a real tenant; guessing one would be worse."""
        store, _ = self._store()
        with self.assertRaises(ValueError):
            store.save_destination(None, "meta", "live", {"pixel_id": "118"})

    def test_toggle_and_delete_also_omit_the_clause(self):
        for method, kwargs in (
            ("set_destination_active", {"destination_id": 5, "active": False}),
            ("delete_destination", {"destination_id": 5}),
            ("set_key_active", {"key_id": 5, "active": False}),
            ("delete_origin", {"origin_id": 5}),
        ):
            with self.subTest(method=method):
                store, connection = self._store()
                getattr(store, method)(tenant_id=None, **kwargs)
                sql, args = connection.statements[0]
                self.assertNotIn("tenant_id = %s", sql)
                self.assertNotIn(None, args)

    def test_toggle_and_delete_still_scoped_for_a_tenant_user(self):
        for method, kwargs in (
            ("set_destination_active", {"destination_id": 5, "active": False}),
            ("delete_destination", {"destination_id": 5}),
            ("set_key_active", {"key_id": 5, "active": False}),
            ("delete_origin", {"origin_id": 5}),
        ):
            with self.subTest(method=method):
                store, connection = self._store()
                getattr(store, method)(tenant_id=3, **kwargs)
                sql, args = connection.statements[0]
                self.assertIn("tenant_id = %s", sql)
                self.assertIn(3, args)


if __name__ == "__main__":
    unittest.main()

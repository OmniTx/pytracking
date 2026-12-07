# SPDX-License-Identifier: Apache-2.0
"""The setup wizard must survive a slug that already exists.

Reported from the live host: submitting the wizard with slug `herbsworld`,
which was created during Phase 1, raised a duplicate-key error and returned
500. That is the normal path for any deployment where the receiver came first,
so it has to attach to the existing tenant rather than fail.
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.fernet import Fernet

import passenger_wsgi
from tracker import auth


class FakeConnection:
    """Records statements; raises on a duplicate tenant slug like InnoDB."""

    def __init__(self, existing_slugs=()):
        self.existing_slugs = set(existing_slugs)
        self.statements = []
        self.commits = 0
        self.cursors = []

    def cursor(self):
        cursor = FakeCursor(self)
        self.cursors.append(cursor)
        return cursor

    def commit(self):
        self.commits += 1

    def close(self):
        pass


class FakeCursor:
    def __init__(self, connection):
        self.connection = connection
        self.lastrowid = 7
        self._result = None

    def execute(self, sql, args=None):
        self.connection.statements.append((sql, args))
        if "INSERT INTO tenants" in sql:
            slug = args[1]
            if slug in self.connection.existing_slugs:
                raise Exception("(1062, \"Duplicate entry '%s' for key 'slug'\")" % slug)
            self.connection.existing_slugs.add(slug)
        if "FROM tenants" in sql and "WHERE slug" in sql:
            slug = args[0]
            self._result = ((1, slug, "HerbsWorld", "active", None)
                            if slug in self.connection.existing_slugs else None)
        if "FROM users" in sql and "WHERE email" in sql:
            self._result = None

    def fetchone(self):
        return self._result

    def fetchall(self):
        return []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


class FakeAdminStore:
    def __init__(self):
        self.created = []

    def count_users(self):
        return len(self.created)

    def find_user(self, user_id):
        return None

    def find_user_by_email(self, email):
        return None

    def create_user(self, email, password_hash, role, tenant_id=None):
        self.created.append({"email": email, "role": role})
        return 1

    def audit(self, *args, **kwargs):
        pass


class FakeTenantStore:
    def __init__(self, connection):
        self.connection = connection

    def get_tenant_by_slug(self, slug):
        if slug in self.connection.existing_slugs:
            return {"id": 1, "slug": slug, "name": "HerbsWorld",
                    "status": "active", "created_at": None}
        return None


class SetupDuplicateSlugTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            "PYTRACKING_SESSION_SECRET": "s" * 40,
            "PYTRACKING_IP_SALT": "salt",
            "PYTRACKING_SECRET_KEY": Fernet.generate_key().decode(),
        })
        env.start()
        self.addCleanup(env.stop)
        self.app = passenger_wsgi.application
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def _post(self, slug, existing_slugs=()):
        connection = FakeConnection(existing_slugs)
        admin_store = FakeAdminStore()
        stores = type("S", (), {
            "admin": admin_store,
            "tenants": FakeTenantStore(connection),
            "connection": connection,
        })()
        with patch("tracker.admin.get_stores", return_value=stores):
            self.client.get("/admin/setup")
            with self.client.session_transaction() as sess:
                token = sess["csrf"]
            response = self.client.post("/admin/setup", data={
                "email": "imranomnitx@duck.com",
                "password": "Good-Passw0rd!",
                "password_confirm": "Good-Passw0rd!",
                "tenant_name": "HerbsWorld",
                "tenant_slug": slug,
                "origin": "https://herbsworld.net",
                "csrf_token": token,
            })
        return response, connection, admin_store

    def test_duplicate_slug_attaches_instead_of_crashing(self):
        """The reported 500: slug already exists."""
        response, connection, admin_store = self._post(
            "herbsworld", existing_slugs={"herbsworld"})
        self.assertEqual(response.status_code, 302,
                         "should succeed, not 500")
        inserts = [sql for sql, _ in connection.statements
                   if "INSERT INTO tenants" in sql]
        self.assertEqual(inserts, [], "must not try to create a duplicate tenant")
        self.assertEqual(len(admin_store.created), 1)
        self.assertEqual(admin_store.created[0]["role"], "super_admin")

    def test_duplicate_slug_does_not_create_a_second_key(self):
        _, connection, _ = self._post("herbsworld", existing_slugs={"herbsworld"})
        key_inserts = [sql for sql, _ in connection.statements
                       if "INSERT INTO tenant_keys" in sql]
        self.assertEqual(key_inserts, [], "existing tenant keeps its own keys")

    def test_new_slug_still_creates_everything(self):
        response, connection, admin_store = self._post("brandnew")
        self.assertEqual(response.status_code, 302)
        self.assertTrue(any("INSERT INTO tenants" in sql
                            for sql, _ in connection.statements))
        self.assertTrue(any("INSERT INTO tenant_keys" in sql
                            for sql, _ in connection.statements))
        self.assertEqual(len(admin_store.created), 1)

    def test_weak_password_still_blocks_before_touching_the_database(self):
        """Validation must reject before any INSERT is attempted."""
        connection = FakeConnection()
        admin_store = FakeAdminStore()
        stores = type("S", (), {
            "admin": admin_store,
            "tenants": FakeTenantStore(connection),
            "connection": connection,
        })()
        with patch("tracker.admin.get_stores", return_value=stores):
            self.client.get("/admin/setup")
            with self.client.session_transaction() as sess:
                token = sess["csrf"]
            response = self.client.post("/admin/setup", data={
                "email": "a@b.c", "password": "weak", "password_confirm": "weak",
                "tenant_slug": "x", "csrf_token": token})
        self.assertEqual(response.status_code, 200)
        self.assertIn("at least", response.get_data(as_text=True))
        writes = [sql for sql, _ in connection.statements if sql.strip().upper().startswith("INSERT")]
        self.assertEqual(writes, [], "nothing may be written on a rejected form")
        self.assertEqual(admin_store.created, [])


if __name__ == "__main__":
    unittest.main()

# SPDX-License-Identifier: Apache-2.0
"""Tenant scoping and encryption storage tests for the admin stores.

The fake MySQL layer answers the queries the stores issue and records the SQL
and arguments, so the assertions can check that a tenant filter really was
applied rather than trusting the shape of the result.
"""

import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.fernet import Fernet

from tracker import crypto
from tracker.admin_store import AdminStore
from tracker.admin_tenants import TenantStore


class Recorder:
    """Fake cursor/connection that records statements and replays results."""

    def __init__(self, results=None):
        self.results = list(results or [])
        self.statements = []
        self.commits = 0
        self.lastrowid = 1
        self.rowcount = 1

    # connection interface
    def cursor(self):
        return self

    def commit(self):
        self.commits += 1

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    # cursor interface
    def execute(self, sql, args=None):
        self.statements.append((sql, args))

    def fetchone(self):
        return self.results.pop(0) if self.results else None

    def fetchall(self):
        return self.results.pop(0) if self.results else []


def run(method_name, results=None, *args, **kwargs):
    """Call ``TenantStore.<method_name>`` against a recording connection."""
    recorder = Recorder(results)
    getattr(TenantStore(recorder), method_name)(*args, **kwargs)
    return recorder


class TenantScopingTests(unittest.TestCase):
    """A tenant filter must reach the SQL, not just filter the result set."""

    def test_list_events_scopes_to_tenant(self):
        recorder = run("list_events", [[]], tenant_id=7)
        sql, args = recorder.statements[0]
        self.assertIn("tenant_id = %s", sql)
        self.assertIn(7, args)

    def test_list_events_without_tenant_has_no_filter(self):
        recorder = run("list_events", [[]], tenant_id=None)
        sql, args = recorder.statements[0]
        self.assertNotIn("tenant_id = %s", sql)
        self.assertEqual(len(args), 2)  # limit and offset only

    def test_get_event_scopes_to_tenant(self):
        recorder = run("get_event", [None], event_id=3, tenant_id=7)
        sql, args = recorder.statements[0]
        self.assertIn("tenant_id = %s", sql)
        self.assertEqual(args, (3, 7))

    def test_get_destination_filters_by_id_and_tenant_in_sql(self):
        # Not list-then-match in Python: that fetched and decrypted every
        # destination's config to open one of them.
        row = (20, 7, "meta", "live", 1, '{"pixel_id": "118"}', None,
               "2026-01-01")
        recorder = Recorder([row])
        found = TenantStore(recorder).get_destination(20, tenant_id=7)
        self.assertEqual(len(recorder.statements), 1)
        sql, args = recorder.statements[0]
        self.assertIn("WHERE id = %s", sql)
        self.assertIn("tenant_id = %s", sql)
        self.assertEqual(args, (20, 7))
        self.assertEqual(found["id"], 20)
        self.assertEqual(found["tenant_id"], 7)
        self.assertTrue(found["active"])
        self.assertEqual(found["config"], {"pixel_id": "118"})
        self.assertFalse(found["encrypted"])

    def test_get_destination_for_super_admin_has_no_tenant_filter(self):
        row = (20, 7, "meta", "live", 1, "{}", None, "2026-01-01")
        recorder = Recorder([row])
        found = TenantStore(recorder).get_destination(20, tenant_id=None)
        sql, args = recorder.statements[0]
        self.assertIn("WHERE id = %s", sql)
        self.assertNotIn("tenant_id = %s", sql)
        self.assertEqual(args, (20,))
        self.assertEqual(found["id"], 20)

    def test_get_destination_missing_returns_none(self):
        recorder = Recorder([None])
        self.assertIsNone(
            TenantStore(recorder).get_destination(999, tenant_id=7))

    def test_destination_delete_cannot_cross_tenants(self):
        recorder = run("delete_destination", None, destination_id=4, tenant_id=7)
        sql, args = recorder.statements[0]
        self.assertIn("tenant_id = %s", sql)
        self.assertEqual(args, (4, 7))

    def test_key_toggle_is_tenant_scoped(self):
        recorder = run("set_key_active", None, key_id=2, tenant_id=7, active=False)
        sql, args = recorder.statements[0]
        self.assertIn("tenant_id = %s", sql)
        self.assertEqual(args, (0, 2, 7))

    def test_origin_delete_is_tenant_scoped(self):
        recorder = run("delete_origin", None, origin_id=1, tenant_id=7)
        sql, args = recorder.statements[0]
        self.assertIn("tenant_id = %s", sql)
        self.assertEqual(args, (1, 7))

    def test_requeue_is_tenant_scoped(self):
        recorder = run("requeue_delivery", None, delivery_id=9, tenant_id=7)
        sql, args = recorder.statements[0]
        self.assertIn("tenant_id = %s", sql)
        self.assertEqual(args, (9, 7))

    def test_delivery_counts_scope(self):
        recorder = run("delivery_counts", [{}], tenant_id=7)
        sql, args = recorder.statements[0]
        self.assertIn("tenant_id = %s", sql)
        self.assertEqual(args, (7,))


class DestinationStorageTests(unittest.TestCase):
    def test_config_is_encrypted_when_a_key_exists(self):
        with patch.dict(os.environ,
                        {"PYTRACKING_SECRET_KEY": Fernet.generate_key().decode()}):
            store = TenantStore(Recorder())
            store.save_destination(1, "meta", "live",
                                   {"pixel_id": "118", "access_token": "tok"})
            sql, args = store.connection.statements[0]
            self.assertIn("config_enc", sql)
            # config_json must be NULL and the token absent from plaintext.
            self.assertIsNone(args[3])
            self.assertIsNotNone(args[4])
            self.assertNotIn("tok", str(args[4]))
            decrypted = crypto.decrypt_json(args[4])
            self.assertEqual(decrypted["access_token"], "tok")

    def test_config_is_plaintext_when_no_key_is_configured(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PYTRACKING_SECRET_KEY", None)
            store = TenantStore(Recorder())
            store.save_destination(1, "ga4", "live",
                                   {"measurement_id": "G-1", "api_secret": "s"})
            sql, args = store.connection.statements[0]
            self.assertIsNotNone(args[3])
            self.assertIsNone(args[4])
            self.assertEqual(json.loads(args[3])["measurement_id"], "G-1")

    def test_list_destinations_prefers_and_flags_encrypted(self):
        with patch.dict(os.environ,
                        {"PYTRACKING_SECRET_KEY": Fernet.generate_key().decode()}):
            encrypted = crypto.encrypt_json({"pixel_id": "118", "access_token": "t"})
            row = (1, 1, "meta", "live", 1, None, encrypted, "2026-01-01")
            store = TenantStore(Recorder([[row]]))
            found = store.list_destinations(tenant_id=1)
            self.assertTrue(found[0]["encrypted"])
            self.assertEqual(found[0]["config"]["pixel_id"], "118")

    def test_undecryptable_config_does_not_raise(self):
        # Written under a different key: must degrade, not explode.
        with patch.dict(os.environ,
                        {"PYTRACKING_SECRET_KEY": Fernet.generate_key().decode()}):
            foreign = crypto.encrypt_json({"access_token": "t"})
        with patch.dict(os.environ,
                        {"PYTRACKING_SECRET_KEY": Fernet.generate_key().decode()}):
            row = (1, 1, "meta", "live", 1, None, foreign, "2026-01-01")
            store = TenantStore(Recorder([[row]]))
            found = store.list_destinations(tenant_id=1)
            self.assertEqual(found[0]["config"], {})


class AuditTests(unittest.TestCase):
    def test_audit_records_actor_and_target(self):
        store = AdminStore(Recorder())
        store.audit(tenant_id=1, actor={"id": 4, "email": "a@b.c"},
                    action="destination.update", target_type="destination",
                    target_id=2, detail="changed token", ip_hash="h")
        sql, args = store.connection.statements[0]
        self.assertIn("INSERT INTO audit_log", sql)
        self.assertEqual(args[0], 1)
        self.assertEqual(args[1], 4)
        self.assertEqual(args[2], "a@b.c")
        self.assertEqual(args[3], "destination.update")
        self.assertEqual(args[5], "2")

    def test_audit_truncates_long_detail(self):
        store = AdminStore(Recorder())
        store.audit(1, None, "x", detail="d" * 900)
        args = store.connection.statements[0][1]
        self.assertEqual(len(args[6]), 500)

    def test_audit_survives_a_missing_actor(self):
        store = AdminStore(Recorder())
        store.audit(1, None, "login.failed")
        args = store.connection.statements[0][1]
        self.assertIsNone(args[1])
        self.assertIsNone(args[2])


if __name__ == "__main__":
    unittest.main()

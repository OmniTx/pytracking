# SPDX-License-Identifier: Apache-2.0
"""Tenant isolation/authz: viewer read-only, scoped flush, debug/system
gating, disabled tenants, audit attribution/scope, invalid ?tenant=."""

import json
import os
import sqlite3
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import passenger_wsgi
from tests.test_admin_screens import FakeAdmin, FakeTenants, TENANT_A, TENANT_B, user
from tracker import forwarder as forwarder_mod
from tracker.forwarder import Forwarder
from tracker.store import MySQLStore


class IsoAdmin(FakeAdmin):
    def audit(self, tenant_id, actor, action, target_type=None, target_id=None,
              detail=None, ip_hash=None):
        self.audit_rows.append({
            "tenant_id": tenant_id, "action": action, "actor": actor,
            "actor_email": (actor or {}).get("email"),
            "target_type": target_type, "target_id": target_id,
            "detail": detail, "created_at": "2026-01-01"})

    def list_audit(self, tenant_id=None, limit=100):
        rows = self.audit_rows
        if tenant_id is not None:
            rows = [r for r in rows if r["tenant_id"] == tenant_id]
        return list(reversed(rows))[:limit]


class IsoTenants(FakeTenants):
    def delete_key(self, key_id, tenant_id):
        self.calls.append(("delete_key", tenant_id))
        return True

    def requeue_all_dead(self, tenant_id):
        self.calls.append(("requeue_all_dead", tenant_id))
        return 1


class CaptureConn:
    def __init__(self, rowcount=0):
        self.queries = []
        self.rowcount = rowcount
        self.commits = 0

    def cursor(self):
        outer = self

        class Cur:
            rowcount = outer.rowcount
            lastrowid = 1

            def execute(self, sql, args=None):
                outer.queries.append((" ".join(sql.split()), args))
                self.rowcount = outer.rowcount

            def fetchone(self):
                return None

            def fetchall(self):
                return []

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                pass
        return Cur()

    def commit(self):
        self.commits += 1

    def close(self):
        pass


class AdminIsoTests(unittest.TestCase):
    def setUp(self):
        self.admin = IsoAdmin()
        self.tenants = IsoTenants()
        self.stores = type("S", (), {"admin": self.admin,
                                     "tenants": self.tenants,
                                     "connection": object()})()
        p = patch("tracker.admin.get_stores", return_value=self.stores)
        p.start()
        self.addCleanup(p.stop)
        env = patch.dict(os.environ, {
            "PYTRACKING_SESSION_SECRET": "s" * 40,
            "PYTRACKING_IP_SALT": "salt",
        })
        env.start()
        self.addCleanup(env.stop)
        self.app = passenger_wsgi.application
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def login(self, account):
        self.admin.users[account["id"]] = account
        with self.client.session_transaction() as sess:
            sess["uid"] = account["id"]
            sess["csrf"] = "test-csrf"

    def viewer(self):
        return user(id_=3, tenant_id=TENANT_A, role="viewer",
                    email="v@example.com")

    # -- 1. viewer read-only ---------------------------------------------

    def test_viewer_gets_ok(self):
        self.login(self.viewer())
        for path in ("/admin/", "/admin/events", "/admin/destinations",
                     "/admin/deliveries", "/admin/settings", "/admin/debug",
                     "/admin/system", "/admin/audit", "/admin/profile"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)

    def test_viewer_posts_403_and_change_nothing(self):
        self.login(self.viewer())
        posts = [
            ("/admin/destinations/new", {"tenant": TENANT_A, "type": "meta",
                                         "pixel_id": "1"}),
            ("/admin/destinations/10", {"tenant": TENANT_A, "type": "meta",
                                        "pixel_id": "1"}),
            ("/admin/destinations/10/toggle", {"tenant": TENANT_A}),
            ("/admin/destinations/10/test", {"tenant": TENANT_A}),
            ("/admin/deliveries/requeue-all", {"tenant": TENANT_A}),
            ("/admin/deliveries/flush", {"tenant": TENANT_A}),
            ("/admin/deliveries/1/requeue", {"tenant": TENANT_A}),
            ("/admin/settings/keys", {"tenant": TENANT_A}),
            ("/admin/settings/keys/1/toggle", {"tenant": TENANT_A}),
            ("/admin/settings/keys/1/reveal", {"tenant": TENANT_A}),
            ("/admin/settings/keys/1/delete", {"tenant": TENANT_A}),
            ("/admin/settings/origins", {"tenant": TENANT_A,
                                         "origin": "https://x.test"}),
            ("/admin/settings/origins/1/delete", {"tenant": TENANT_A}),
            ("/admin/debug", {"tenant": TENANT_A, "mode": "send",
                              "event_name": "purchase"}),
        ]
        for path, data in posts:
            with self.subTest(path=path):
                data = dict(data, csrf_token="test-csrf")
                resp = self.client.post(path, data=data)
                self.assertEqual(resp.status_code, 403)
                self.assertIn("read-only", resp.get_data(as_text=True))
        self.assertEqual(self.tenants.calls, [])
        self.assertEqual(self.admin.audit_rows, [])

    def test_viewer_debug_preview_and_own_profile_allowed(self):
        self.login(self.viewer())
        resp = self.client.post("/admin/debug", data={
            "csrf_token": "test-csrf", "tenant": TENANT_A,
            "mode": "preview", "event_name": "purchase"})
        self.assertEqual(resp.status_code, 200)
        resp = self.client.post("/admin/profile", data={
            "csrf_token": "test-csrf", "action": "password",
            "current_password": "Good-Passw0rd!",
            "password": "New-Passw0rd!", "password_confirm": "New-Passw0rd!"})
        self.assertEqual(resp.status_code, 302)
        self.assertIn("password.change",
                      [r["action"] for r in self.admin.audit_rows])

    def test_tenant_admin_and_super_can_still_write(self):
        self.login(user(tenant_id=TENANT_A))
        resp = self.client.post("/admin/settings/keys", data={
            "csrf_token": "test-csrf", "tenant": TENANT_A})
        self.assertEqual(resp.status_code, 302)
        self.assertIn(("add_key", TENANT_A, "browser"), self.tenants.calls)

    # -- 2. flush scoping --------------------------------------------------

    def _flush_recorder(self):
        seen = {}

        class FakeFwd:
            def __init__(self, store, batch=50):
                seen["batch"] = batch

            def run_once(self, tenant_id=None):
                seen["tenant_id"] = tenant_id
                return {"delivered": 1, "retried": 0, "dead": 0,
                        "suppressed": 0}
        return seen, FakeFwd

    def test_admin_flush_scoped_to_caller_tenant(self):
        seen, fake = self._flush_recorder()
        self.login(user(tenant_id=TENANT_A))
        with patch.object(forwarder_mod, "Forwarder", fake):
            # Even naming another tenant cannot widen the flush.
            resp = self.client.post("/admin/deliveries/flush", data={
                "csrf_token": "test-csrf", "tenant": TENANT_B})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(seen["tenant_id"], TENANT_A)
        self.assertEqual(self.admin.audit_rows[-1]["tenant_id"], TENANT_A)

    def test_admin_flush_super_picked_tenant_and_global(self):
        seen, fake = self._flush_recorder()
        self.login(user(tenant_id=None, role="super_admin"))
        with patch.object(forwarder_mod, "Forwarder", fake):
            self.client.post("/admin/deliveries/flush", data={
                "csrf_token": "test-csrf", "tenant": TENANT_B})
            self.assertEqual(seen["tenant_id"], TENANT_B)
            self.client.post("/admin/deliveries/flush", data={
                "csrf_token": "test-csrf"})
            self.assertIsNone(seen["tenant_id"])  # global flush

    # -- 3. debug log / system gating -------------------------------------

    def test_debug_log_tail_super_only(self):
        with patch("tracker.admin._read_debug_log_tail",
                   return_value=["SECRET-LOG-LINE"]) as tail:
            self.login(user(tenant_id=TENANT_A))
            body = self.client.get("/admin/debug").get_data(as_text=True)
            self.assertNotIn("SECRET-LOG-LINE", body)
            self.assertNotIn("Debug Log Tail", body)
            tail.assert_not_called()
            self.login(user(tenant_id=None, role="super_admin"))
            body = self.client.get("/admin/debug").get_data(as_text=True)
            self.assertIn("SECRET-LOG-LINE", body)

    def test_system_env_panel_super_only_tenant_info_kept(self):
        self.login(user(tenant_id=TENANT_A))
        body = self.client.get("/admin/system").get_data(as_text=True)
        self.assertIn("System Health", body)
        self.assertNotIn("Environment &amp; Security Checks", body)
        self.assertNotIn("PYTRACKING_SECRET_KEY", body)
        self.login(user(tenant_id=None, role="super_admin"))
        body = self.client.get("/admin/system").get_data(as_text=True)
        self.assertIn("Environment &amp; Security Checks", body)
        self.assertIn("PYTRACKING_SECRET_KEY", body)

    # -- 4. disabled tenant: login/scope ----------------------------------

    def _disable(self, tenant_id):
        for t in self.tenants.tenants:
            if t["id"] == tenant_id:
                t["status"] = "disabled"

    def test_disabled_tenant_user_login_blocked(self):
        self._disable(TENANT_A)
        self.admin.users[1] = user(tenant_id=TENANT_A)
        self.client.get("/admin/login")
        with self.client.session_transaction() as sess:
            token = sess["csrf"]
        resp = self.client.post("/admin/login", data={
            "email": "a@example.com", "password": "Good-Passw0rd!",
            "csrf_token": token})
        self.assertEqual(resp.status_code, 200)
        self.assertIn("disabled", resp.get_data(as_text=True))
        with self.client.session_transaction() as sess:
            self.assertNotIn("uid", sess)
        self.assertIn("login.disabled_tenant",
                      [r["action"] for r in self.admin.audit_rows])

    def test_disabled_tenant_existing_session_blocked_super_ok(self):
        self._disable(TENANT_A)
        self.login(user(tenant_id=TENANT_A))
        resp = self.client.get("/admin/")
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/admin/login", resp.headers["Location"])
        # Super can still inspect/manage the disabled tenant.
        self.login(user(tenant_id=None, role="super_admin"))
        resp = self.client.get("/admin/?tenant={0}".format(TENANT_A))
        self.assertEqual(resp.status_code, 200)

    # -- 5. audit attribution + scope -------------------------------------

    def test_super_action_attributed_to_acted_tenant(self):
        self.login(user(tenant_id=None, role="super_admin"))
        self.client.post("/admin/settings/keys", data={
            "csrf_token": "test-csrf", "tenant": TENANT_B})
        row = self.admin.audit_rows[-1]
        self.assertEqual(row["action"], "key.create")
        self.assertEqual(row["tenant_id"], TENANT_B)

    def test_tenant_audit_scoped_super_sees_all_and_null(self):
        for tenant_id, action in ((TENANT_A, "act-a"), (TENANT_B, "act-b"),
                                  (None, "act-global")):
            self.admin.audit(tenant_id, {"email": "x@example.com"}, action)
        self.login(user(tenant_id=TENANT_A))
        body = self.client.get("/admin/audit").get_data(as_text=True)
        self.assertIn("act-a", body)
        self.assertNotIn("act-b", body)
        self.assertNotIn("act-global", body)  # historical NULL super-only
        self.assertIn("/admin/audit", body)   # nav visible to tenants
        self.login(user(tenant_id=None, role="super_admin"))
        body = self.client.get("/admin/audit").get_data(as_text=True)
        for action in ("act-a", "act-b", "act-global"):
            self.assertIn(action, body)
        body = self.client.get(
            "/admin/audit?tenant={0}".format(TENANT_B)).get_data(as_text=True)
        self.assertIn("act-b", body)
        self.assertNotIn("act-a", body)

    # -- 6. invalid ?tenant= ----------------------------------------------

    def test_invalid_tenant_param_no_500(self):
        self.login(user(tenant_id=None, role="super_admin"))
        for path in ("/admin/?tenant=999", "/admin/events?tenant=abc",
                     "/admin/destinations?tenant=-5",
                     "/admin/deliveries?tenant=999",
                     "/admin/debug?tenant=999", "/admin/system?tenant=999",
                     "/admin/audit?tenant=999"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)
        body = self.client.get("/admin/?tenant=999").get_data(as_text=True)
        self.assertIn("does not exist", body)
        resp = self.client.get("/admin/settings?tenant=999")
        self.assertIn(resp.status_code, (200, 302))
        resp = self.client.post("/admin/settings/keys", data={
            "csrf_token": "test-csrf", "tenant": "999"})
        self.assertEqual(resp.status_code, 302)
        self.assertNotIn(("add_key", 999, "browser"), self.tenants.calls)
        self.assertEqual(
            [c for c in self.tenants.calls if c[0] == "add_key"], [])


class StoreScopeTests(unittest.TestCase):
    def test_materialise_and_claim_tenant_clause_and_params(self):
        conn = CaptureConn()
        MySQLStore(conn).materialise(50, tenant_id=TENANT_B)
        sql, params = conn.queries[0]
        self.assertIn("e.tenant_id = %s", sql)
        self.assertIn("t.status = 'active'", sql)
        self.assertEqual(params, (TENANT_B, 50))

        conn = CaptureConn()
        MySQLStore(conn).claim(50, 120, tenant_id=TENANT_B)
        sql, params = conn.queries[0]
        self.assertIn("tenant_id = %s", sql)
        self.assertIn("SELECT id FROM tenants WHERE status = 'active'", sql)
        self.assertEqual(params[2:], (TENANT_B, 50))

        conn = CaptureConn()
        MySQLStore(conn).claim(50, 120)  # global: no tenant equality bound
        sql, params = conn.queries[0]
        self.assertNotIn("tenant_id = %s", sql)
        self.assertEqual(params[2:], (50,))

    def test_materialise_skips_disabled_and_other_tenant_sqlite(self):
        conn = CaptureConn()

        def emitted(**kwargs):
            conn.queries.clear()
            MySQLStore(conn).materialise(50, **kwargs)
            sql, params = conn.queries[0]
            sql = (sql.replace("INSERT IGNORE", "INSERT OR IGNORE")
                      .replace("NOW()", "CURRENT_TIMESTAMP")
                      .replace("%s", "?"))
            return sql, params

        db = sqlite3.connect(":memory:")
        db.executescript(
            "CREATE TABLE tenants (id INTEGER PRIMARY KEY, status TEXT);"
            "CREATE TABLE events (id INTEGER PRIMARY KEY, tenant_id INTEGER);"
            "CREATE TABLE destinations (id INTEGER PRIMARY KEY,"
            " tenant_id INTEGER, active INTEGER);"
            "CREATE TABLE deliveries (id INTEGER PRIMARY KEY,"
            " tenant_id INTEGER, event_row_id INTEGER,"
            " destination_id INTEGER, status TEXT, next_attempt_at TEXT,"
            " UNIQUE(event_row_id, destination_id));"
            "INSERT INTO tenants VALUES (1,'active'),(2,'disabled'),(3,'active');"
            "INSERT INTO events VALUES (1,1),(2,2),(3,3);"
            "INSERT INTO destinations VALUES (10,1,1),(20,2,1),(30,3,1);")
        # Global: disabled tenant 2 never materialises.
        db.execute(*emitted())
        rows = db.execute(
            "SELECT tenant_id FROM deliveries ORDER BY tenant_id").fetchall()
        self.assertEqual(rows, [(1,), (3,)])
        # Tenant-scoped: only tenant 3 (tenant 1 already done, still scoped).
        db.execute("DELETE FROM deliveries")
        db.execute(*emitted(tenant_id=3))
        rows = db.execute("SELECT tenant_id FROM deliveries").fetchall()
        self.assertEqual(rows, [(3,)])

    def test_forwarder_run_once_tenant_counts_only_that_tenant(self):
        calls = []

        class Store:
            def materialise(self, limit, event_row_id=None, tenant_id=None):
                calls.append(("materialise", tenant_id))
                return 1

            def claim(self, limit, lock_seconds, tenant_id=None):
                calls.append(("claim", tenant_id))
                rows = [{"id": 1, "tenant_id": TENANT_B, "event_row_id": 1,
                         "destination_id": 1, "attempts": 1}]
                return "tok", [r for r in rows
                               if tenant_id in (None, r["tenant_id"])]

            def load_event(self, event_row_id):
                return {"row_id": 1, "tenant_id": TENANT_B, "name": "purchase",
                        "payload": {}, "consent_state": 1}

            def load_destination(self, destination_id):
                return {"id": 1, "tenant_id": TENANT_B, "type": "meta",
                        "config": {}}

            def mark_delivered(self, delivery_id, status_code):
                pass

        class Adapter:
            def __init__(self, config):
                pass

            def deliver(self, event):
                from tracker.adapters.base import SUCCESS
                return 200, "{}", SUCCESS

        summary = Forwarder(Store(), adapter_getter=lambda t: Adapter,
                            ).run_once(tenant_id=TENANT_B)
        self.assertEqual(calls, [("materialise", TENANT_B),
                                 ("claim", TENANT_B)])
        self.assertEqual(summary["claimed"], 1)
        self.assertEqual(summary["delivered"], 1)


class ReceiverDisabledTests(unittest.TestCase):
    """Execute the exact resolver SQL (dialect-translated) on seeded rows."""

    def _emitted(self, fn, *args):
        conn = CaptureConn()
        # fetchone() is None, so the resolver raises after capturing SQL.
        with self.assertRaises(passenger_wsgi.UnknownWriteKey):
            fn(conn, *args)
        sql, params = conn.queries[0]
        sql = sql.replace("BINARY %s", "%s").replace("%s", "?")
        return sql, params

    def _db(self):
        db = sqlite3.connect(":memory:")
        db.executescript(
            "CREATE TABLE tenants (id INTEGER PRIMARY KEY, status TEXT);"
            "CREATE TABLE tenant_keys (tenant_id INTEGER, write_key TEXT,"
            " active INTEGER, kind TEXT, server_secret TEXT);"
            "CREATE TABLE tenant_origins (tenant_id INTEGER, origin TEXT);"
            "INSERT INTO tenants VALUES (1,'active'),(2,'disabled');"
            "INSERT INTO tenant_keys VALUES"
            " (1,'wk_a',1,'browser',NULL),(2,'wk_b',1,'browser',NULL);"
            "INSERT INTO tenant_origins VALUES"
            " (1,'https://a.test'),(2,'https://b.test');")
        return db

    def test_receiver_resolution_disabled_tenant_inactive(self):
        db = self._db()
        for wk, origin, expect_active in (
                ("wk_a", "https://a.test", 1), ("wk_b", "https://b.test", 0)):
            sql, _ = self._emitted(
                passenger_wsgi._find_tenant_for_receiver, wk, origin)
            row = db.execute(sql, (origin, wk)).fetchone()
            self.assertEqual(row[1], expect_active, wk)
            self.assertEqual(row[4], 1)  # origin still matches; active gates

    def test_webhook_resolution_disabled_tenant_inactive(self):
        db = self._db()
        for wk, expect_active in (("wk_a", 1), ("wk_b", 0)):
            sql, _ = self._emitted(
                passenger_wsgi._find_tenant_by_write_key, wk)
            row = db.execute(sql, (wk,)).fetchone()
            self.assertEqual(row[1], expect_active, wk)

    def test_disabled_tenant_receiver_silent_204_no_insert(self):
        # key_row active=False is what the folded SQL returns for a
        # disabled tenant; the endpoint must behave like an inactive key.
        from tests.test_receiver import DB_ENV, _Conn, _valid_body
        conn = _Conn()
        conn.key_row = (TENANT_B, False)
        conn.origins = ["https://b.test"]
        env = patch.dict(os.environ, DB_ENV)
        env.start()
        self.addCleanup(env.stop)
        with patch.object(passenger_wsgi.pymysql, "connect",
                          return_value=conn):
            payload, headers = _valid_body()
            resp = passenger_wsgi.application.test_client().post(
                "/api/v2/ev", data=payload,
                headers=dict(headers, Origin="https://b.test"))
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(conn.events, [])


if __name__ == "__main__":
    unittest.main()

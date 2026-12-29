# SPDX-License-Identifier: Apache-2.0
"""Admin screens through Flask's test client.

The stores are replaced with in-memory fakes, so these exercise routing,
guards, CSRF, tenant scoping and masking - the places where an access-control
slip would show up - without a database.
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.fernet import Fernet

import passenger_wsgi
from tracker import auth


TENANT_A = 1
TENANT_B = 2


def user(id_=1, tenant_id=TENANT_A, role="tenant_admin", email="a@example.com"):
    return {"id": id_, "tenant_id": tenant_id, "email": email,
            "password_hash": auth.hash_password("Good-Passw0rd!"),
            "role": role, "active": True}


class FakeAdmin:
    def __init__(self):
        self.users = {1: user()}
        self.audit_rows = []

    def find_user_by_email(self, email):
        for candidate in self.users.values():
            if candidate["email"] == email:
                return candidate
        return None

    def find_user(self, user_id):
        return self.users.get(user_id)

    def count_users(self):
        return len(self.users)

    def create_user(self, email, password_hash, role, tenant_id=None):
        new_id = max(self.users) + 1
        self.users[new_id] = {"id": new_id, "tenant_id": tenant_id,
                              "email": email, "password_hash": password_hash,
                              "role": role, "active": True}
        return new_id

    def recent_failures(self, email, ip_hash, since):
        return 0, 0

    def record(self, email, ip_hash, succeeded):
        pass

    def clear_failures(self, email):
        pass

    def touch_login(self, user_id):
        pass

    def set_password(self, user_id, password_hash):
        self.users[user_id]["password_hash"] = password_hash

    def audit(self, tenant_id, actor, action, target_type=None, target_id=None,
              detail=None, ip_hash=None):
        self.audit_rows.append({"tenant_id": tenant_id, "action": action,
                                "actor": actor, "target_id": target_id})

    def list_audit(self, tenant_id=None, limit=100):
        rows = self.audit_rows
        if tenant_id is not None:
            rows = [r for r in rows if r["tenant_id"] == tenant_id]
        return list(reversed(rows))[:limit]


class FakeTenants:
    def __init__(self):
        self.calls = []
        self.origins = {TENANT_A: [{"id": 1, "origin": "https://a.test"}]}
        self.destinations = {
            TENANT_A: [{"id": 10, "tenant_id": TENANT_A, "type": "meta",
                        "name": "live", "active": True,
                        "config": {"pixel_id": "118",
                                   "access_token": "tok-a"},
                        "created_at": "2026-01-01"}],
            TENANT_B: [{"id": 20, "tenant_id": TENANT_B, "type": "ga4",
                        "name": "live", "active": True,
                        "config": {"measurement_id": "G-B",
                                   "api_secret": "sec-b"},
                        "created_at": "2026-01-01"}],
        }
        self.tenants = [
            {"id": TENANT_A, "slug": "a", "name": "A", "status": "active",
             "created_at": None, "event_count": 2, "destination_count": 1},
            {"id": TENANT_B, "slug": "b", "name": "B", "status": "active",
             "created_at": None, "event_count": 1, "destination_count": 1},
        ]

    def list_tenants(self):
        return list(self.tenants)

    def get_tenant(self, tenant_id):
        for t in self.tenants:
            if t["id"] == tenant_id:
                return t
        return None

    def count_events(self, tenant_id=None, since=None):
        self.calls.append(("count_events", tenant_id))
        return sum(t["event_count"] for t in self.tenants
                   if tenant_id is None or t["id"] == tenant_id)

    def list_events(self, tenant_id=None, limit=50, offset=0, name=None):
        self.calls.append(("list_events", tenant_id))
        rows = [{"id": 1, "tenant_id": TENANT_A, "event_id": "e-a",
                 "name": "page_view", "received_at": "2026-01-01",
                 "source_origin": "https://a.test", "user_agent": "ua-a",
                 "consent_state": 1,
                 "user_data": {"em": "a" * 64}},
                {"id": 2, "tenant_id": TENANT_B, "event_id": "e-b",
                 "name": "purchase", "received_at": "2026-01-01",
                 "source_origin": "https://b.test", "user_agent": "ua-b",
                 "consent_state": 1,
                 "user_data": {"em": "b" * 64}}]
        if tenant_id is not None:
            rows = [r for r in rows if r["tenant_id"] == tenant_id]
        return rows[:limit]

    def event_names(self, tenant_id=None):
        return [{"name": "page_view", "count": 1}]

    def get_event(self, event_id, tenant_id=None):
        for row in self.list_events(tenant_id):
            if row["id"] == event_id:
                row = dict(row)
                row["payload"] = {"user_data": {"em": "a" * 64},
                                  "wk": "wk_secret"}
                row["client_ip_hash"] = "c" * 64
                return row
        return None

    def list_destinations(self, tenant_id=None):
        rows = []
        for key, items in self.destinations.items():
            if tenant_id is None or key == tenant_id:
                rows.extend(items)
        return [dict(r) for r in rows]

    def get_destination(self, destination_id, tenant_id=None):
        for row in self.list_destinations(tenant_id):
            if row["id"] == destination_id:
                return row
        return None

    def save_destination(self, tenant_id, dest_type, name, config,
                         destination_id=None):
        self.calls.append(("save_destination", tenant_id))
        return destination_id or 99

    def set_destination_active(self, destination_id, tenant_id, active):
        self.calls.append(("set_destination_active", tenant_id))
        return True

    def delete_destination(self, destination_id, tenant_id):
        return True

    def list_keys(self, tenant_id):
        return [{"id": 1, "write_key": "wk_0123456789abcdef", "active": True,
                 "created_at": "2026-01-01", "kind": "browser"}]

    def add_key(self, tenant_id, write_key, kind="browser", server_secret=None):
        self.calls.append(("add_key", tenant_id, kind))
        # A server key without a secret could never authenticate, so the caller
        # must always supply one; asserting here keeps that honest.
        if kind == "server":
            assert server_secret, "server key created without a secret"
        else:
            assert server_secret is None, "browser key should carry no secret"
        return 5

    def set_key_active(self, key_id, tenant_id, active):
        return True

    def list_origins(self, tenant_id):
        return list(self.origins.get(tenant_id, []))

    def add_origin(self, tenant_id, origin):
        self.calls.append(("add_origin", tenant_id))
        existing = self.origins.setdefault(tenant_id, [])
        if any(row["origin"] == origin for row in existing):
            return False
        existing.append({"id": 99, "origin": origin})
        return True

    def delete_origin(self, origin_id, tenant_id):
        return True

    def delivery_counts(self, tenant_id=None):
        return {"delivered": 2, "dead": 1}

    def list_deliveries(self, tenant_id=None, status=None, limit=50):
        rows = [{"id": 1, "tenant_id": TENANT_A, "destination_id": 10,
                 "destination_type": "meta", "status": "dead", "attempts": 3,
                 "next_attempt_at": None, "last_status_code": 400,
                 "last_error": "Invalid OAuth access token", "delivered_at": None}]
        if tenant_id is not None:
            rows = [r for r in rows if r["tenant_id"] == tenant_id]
        return rows

    def requeue_delivery(self, delivery_id, tenant_id=None):
        """Mirror the real store: a delivery belongs to tenant A here."""
        self.calls.append(("requeue_delivery", tenant_id))
        return tenant_id in (None, TENANT_A)


class AdminScreenTests(unittest.TestCase):
    def setUp(self):
        self.admin = FakeAdmin()
        self.tenants = FakeTenants()
        self.stores = type("S", (), {"admin": self.admin,
                                     "tenants": self.tenants})()
        patcher = patch("tracker.admin.get_stores", return_value=self.stores)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.env = patch.dict(os.environ, {
            "PYTRACKING_SESSION_SECRET": "s" * 40,
            "PYTRACKING_IP_SALT": "salt",
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.app = passenger_wsgi.application
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def login(self, account=None):
        """Sign in, and make sure the fake store actually holds that account."""
        account = account or self.admin.users[1]
        self.admin.users[account["id"]] = account
        with self.client.session_transaction() as sess:
            sess["uid"] = account["id"]
            sess["csrf"] = "test-csrf"

    def csrf(self):
        return "test-csrf"

    # -- guards -----------------------------------------------------------

    def test_every_admin_page_redirects_when_signed_out(self):
        for path in ("/admin/", "/admin/events", "/admin/destinations",
                     "/admin/deliveries", "/admin/settings"):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 302)
                self.assertIn("/admin/login", response.headers["Location"])

    def test_receiver_is_unaffected_by_admin(self):
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)

    def test_admin_refuses_without_a_session_secret(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PYTRACKING_SESSION_SECRET", None)
            response = self.client.get("/admin/login")
            self.assertEqual(response.status_code, 503)
            self.assertIn("not configured", response.get_data(as_text=True))

    # -- login ------------------------------------------------------------

    def test_login_page_renders_with_csrf(self):
        response = self.client.get("/admin/login")
        self.assertEqual(response.status_code, 200)
        self.assertIn("csrf_token", response.get_data(as_text=True))

    def test_bad_password_is_rejected_without_disclosing_why(self):
        self.client.get("/admin/login")  # seed the csrf token
        with self.client.session_transaction() as sess:
            token = sess["csrf"]
        response = self.client.post("/admin/login", data={
            "email": "a@example.com", "password": "wrong", "csrf_token": token})
        self.assertEqual(response.status_code, 200)
        self.assertIn("incorrect", response.get_data(as_text=True))

    def test_good_password_signs_in(self):
        self.client.get("/admin/login")
        with self.client.session_transaction() as sess:
            token = sess["csrf"]
        response = self.client.post("/admin/login", data={
            "email": "a@example.com", "password": "Good-Passw0rd!",
            "csrf_token": token})
        self.assertEqual(response.status_code, 302)
        with self.client.session_transaction() as sess:
            self.assertEqual(sess["uid"], 1)

    def test_login_post_without_csrf_is_refused(self):
        self.client.get("/admin/login")
        response = self.client.post("/admin/login", data={
            "email": "a@example.com", "password": "Good-Passw0rd!"})
        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertNotIn("uid", sess)

    # -- tenant scoping ---------------------------------------------------

    def test_tenant_user_cannot_read_another_tenants_destinations(self):
        self.login(user(tenant_id=TENANT_A))
        body = self.client.get("/admin/destinations").get_data(as_text=True)
        self.assertIn("118", body)          # their own pixel id
        self.assertNotIn("G-B", body)       # the other tenant's measurement id

    def test_tenant_user_cannot_override_tenant_parameter(self):
        self.login(user(tenant_id=TENANT_A))
        body = self.client.get(
            "/admin/destinations?tenant={0}".format(TENANT_B)).get_data(as_text=True)
        self.assertNotIn("G-B", body)

    def test_tenant_user_cannot_open_another_tenants_destination(self):
        self.login(user(tenant_id=TENANT_A))
        response = self.client.get("/admin/destinations/20")
        self.assertEqual(response.status_code, 302)  # bounced back to the list

    def test_super_admin_sees_every_tenant(self):
        self.login(user(tenant_id=None, role="super_admin"))
        body = self.client.get("/admin/destinations").get_data(as_text=True)
        self.assertIn("118", body)
        self.assertIn("G-B", body)

    # -- masking ----------------------------------------------------------

    def test_destination_page_never_renders_a_credential(self):
        self.login(user(tenant_id=TENANT_A))
        body = self.client.get("/admin/destinations").get_data(as_text=True)
        self.assertNotIn("tok-a", body)
        self.assertIn("access_token=set", body)

    def test_event_detail_masks_hashes_and_drops_secrets(self):
        self.login(user(tenant_id=TENANT_A))
        body = self.client.get("/admin/events/1").get_data(as_text=True)
        self.assertNotIn("a" * 64, body)
        self.assertNotIn("wk_secret", body)
        self.assertNotIn("c" * 64, body)

    def test_event_list_shows_only_a_hash_prefix(self):
        self.login(user(tenant_id=TENANT_A))
        body = self.client.get("/admin/events").get_data(as_text=True)
        self.assertNotIn("a" * 64, body)

    def test_settings_masks_the_write_key(self):
        self.login(user(tenant_id=TENANT_A))
        body = self.client.get("/admin/settings").get_data(as_text=True)
        self.assertNotIn("0123456789abcdef", body)

    # -- CSRF on state changes --------------------------------------------

    def test_post_without_csrf_changes_nothing(self):
        self.login(user(tenant_id=TENANT_A))
        response = self.client.post("/admin/settings/keys")
        self.assertEqual(response.status_code, 302)
        self.assertNotIn(("add_key", TENANT_A, "browser"), self.tenants.calls)

    def test_post_with_csrf_generates_a_key(self):
        self.login(user(tenant_id=TENANT_A))
        self.client.post("/admin/settings/keys",
                         data={"csrf_token": self.csrf()})
        self.assertIn(("add_key", TENANT_A, "browser"), self.tenants.calls)

    def test_server_key_carries_a_signing_secret(self):
        self.login(user(tenant_id=TENANT_A))
        self.client.post("/admin/settings/keys",
                         data={"csrf_token": self.csrf(), "kind": "server"})
        self.assertIn(("add_key", TENANT_A, "server"), self.tenants.calls)

    def test_origin_must_be_a_bare_origin(self):
        self.login(user(tenant_id=TENANT_A))
        self.client.post("/admin/settings/origins",
                         data={"csrf_token": self.csrf(),
                               "origin": "https://shop.test/"})
        # Trailing slash is refused, so no insert happened.
        self.assertNotIn(("add_origin", TENANT_A), self.tenants.calls)

    def test_valid_origin_is_accepted(self):
        self.login(user(tenant_id=TENANT_A))
        self.client.post("/admin/settings/origins",
                         data={"csrf_token": self.csrf(),
                               "origin": "https://shop.test"})
        body = self.client.get("/admin/settings").get_data(as_text=True)
        self.assertIn("shop.test", body)

    # -- dead-letter retry ------------------------------------------------

    def test_requeue_is_audited(self):
        self.login(user(tenant_id=TENANT_A))
        self.client.post("/admin/deliveries/1/requeue",
                         data={"csrf_token": self.csrf()})
        actions = [row["action"] for row in self.admin.audit_rows]
        self.assertIn("delivery.requeue", actions)

    def test_requeue_for_another_tenant_is_denied(self):
        # Tenant B asking to requeue tenant A's delivery (id 1) must be refused.
        self.login(user(tenant_id=TENANT_B))
        self.client.post("/admin/deliveries/1/requeue",
                         data={"csrf_token": self.csrf()})
        actions = [row["action"] for row in self.admin.audit_rows]
        self.assertIn("delivery.requeue_denied", actions)

    # -- audit screen -----------------------------------------------------

    def test_audit_screen_is_open_to_tenant_users_scoped(self):
        self.login(user(tenant_id=TENANT_A))
        response = self.client.get("/admin/audit")
        self.assertEqual(response.status_code, 200)

    def test_super_admin_can_read_the_audit_screen(self):
        self.login(user(tenant_id=None, role="super_admin"))
        self.assertEqual(self.client.get("/admin/audit").status_code, 200)


class SetupWizardTests(unittest.TestCase):
    def setUp(self):
        self.admin = FakeAdmin()
        self.admin.users.clear()          # no accounts yet
        self.tenants = FakeTenants()
        self.stores = type("S", (), {"admin": self.admin,
                                     "tenants": self.tenants})()
        patcher = patch("tracker.admin.get_stores", return_value=self.stores)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.env = patch.dict(os.environ, {
            "PYTRACKING_SESSION_SECRET": "s" * 40,
            "PYTRACKING_IP_SALT": "salt",
            "PYTRACKING_SECRET_KEY": Fernet.generate_key().decode(),
        })
        self.env.start()
        self.addCleanup(self.env.stop)
        self.app = passenger_wsgi.application
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def test_setup_is_refused_once_an_account_exists(self):
        self.admin.users[1] = user()
        response = self.client.get("/admin/setup")
        self.assertEqual(response.status_code, 302)

    def test_setup_blocks_without_an_encryption_key(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PYTRACKING_SECRET_KEY", None)
            body = self.client.get("/admin/setup").get_data(as_text=True)
            self.assertIn("cannot be encrypted", body)

    def test_weak_password_is_rejected(self):
        self.client.get("/admin/setup")
        with self.client.session_transaction() as sess:
            token = sess["csrf"]
        body = self.client.post("/admin/setup", data={
            "email": "new@example.com", "password": "weak",
            "password_confirm": "weak", "tenant_slug": "t",
            "csrf_token": token}).get_data(as_text=True)
        self.assertIn("at least", body)
        self.assertEqual(self.admin.users, {})


if __name__ == "__main__":
    unittest.main()

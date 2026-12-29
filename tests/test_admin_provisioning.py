# SPDX-License-Identifier: Apache-2.0
"""Tenant provisioning, user management, destination delete/validation,
key-tray tenant scoping, and headers_json masking."""

import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import passenger_wsgi
from tests.test_admin_screens import TENANT_A, TENANT_B, FakeTenants, user
from tests.test_tenant_isolation import CaptureConn, IsoAdmin
from tracker import auth, masking
from tracker.admin_store import AdminStore
from tracker.admin_tenants import TenantStore

CSRF = "test-csrf"
PW = "Good-Passw0rd!"


class ProvAdmin(IsoAdmin):
    def list_users(self, tenant_id=None):
        rows = list(self.users.values())
        if tenant_id is not None:
            rows = [r for r in rows if r.get("tenant_id") == tenant_id]
        return rows

    def create_user(self, email, password_hash, role, tenant_id=None,
                    username=None, name=None):
        if any(r["email"] == email for r in self.users.values()):
            raise Exception("Duplicate entry for key uk_user_email 1062")
        new_id = max(self.users) + 1 if self.users else 1
        self.users[new_id] = {
            "id": new_id, "tenant_id": tenant_id, "email": email,
            "password_hash": password_hash, "role": role, "active": True,
            "username": username, "name": name}
        return new_id

    def set_active(self, user_id, active):
        self.users[user_id]["active"] = bool(active)


class ProvTenants(FakeTenants):
    def __init__(self):
        super().__init__()
        for t in self.tenants:
            t["user_count"] = 3 if t["id"] == TENANT_A else 1
        self.destinations[TENANT_A].append({
            "id": 30, "tenant_id": TENANT_A, "type": "server_template",
            "name": "hook", "active": True,
            "config": {"endpoint_url": "https://hook.example/collect",
                       "method": "POST",
                       "headers_json": json.dumps(
                           {"X-API-Key": "literal-header-secret",
                            "Authorization": "Bearer {{secret}}"}),
                       "access_token": "tok-hook"},
            "created_at": "2026-01-01"})
        self.saved = []
        self.deleted_destinations = []
        self.added_keys = []
        self.duplicate_destination = False

    def get_tenant_by_slug(self, slug):
        for t in self.tenants:
            if t["slug"] == slug:
                return t
        return None

    def create_tenant(self, name, slug):
        if self.get_tenant_by_slug(slug):
            raise Exception("Duplicate entry for key slug 1062")
        new_id = max(t["id"] for t in self.tenants) + 1
        self.tenants.append({
            "id": new_id, "slug": slug, "name": name, "status": "active",
            "created_at": None, "event_count": 0, "destination_count": 0,
            "user_count": 0})
        self.destinations[new_id] = []
        self.origins[new_id] = []
        return new_id

    def rename_tenant(self, tenant_id, name):
        record = self.get_tenant(tenant_id)
        if record is None:
            return False
        record["name"] = name
        return True

    def set_tenant_status(self, tenant_id, status):
        record = self.get_tenant(tenant_id)
        if record is None:
            return False
        record["status"] = status
        return True

    def add_key(self, tenant_id, write_key, kind="browser", server_secret=None):
        self.added_keys.append((tenant_id, write_key, kind, server_secret))
        return super().add_key(tenant_id, write_key, kind=kind,
                               server_secret=server_secret)

    def save_destination(self, tenant_id, dest_type, name, config,
                         destination_id=None):
        if self.duplicate_destination and not destination_id:
            raise Exception("Duplicate entry for key uk_tenant_type_name 1062")
        self.saved.append({"tenant_id": tenant_id, "type": dest_type,
                           "name": name, "config": dict(config),
                           "destination_id": destination_id})
        if destination_id:
            row = self.get_destination(destination_id, tenant_id)
            if row is not None:
                for items in self.destinations.values():
                    for item in items:
                        if item["id"] == destination_id:
                            item["config"] = dict(config)
                            item["name"] = name
            return destination_id
        new_id = 99
        self.destinations.setdefault(tenant_id, []).append({
            "id": new_id, "tenant_id": tenant_id, "type": dest_type,
            "name": name, "active": True, "config": dict(config),
            "created_at": "2026-01-01"})
        return new_id

    def delete_destination(self, destination_id, tenant_id):
        self.deleted_destinations.append((destination_id, tenant_id))
        row = self.get_destination(destination_id, tenant_id)
        if row is None:
            return False
        self.destinations[row["tenant_id"]] = [
            r for r in self.destinations[row["tenant_id"]]
            if r["id"] != destination_id]
        return True


class ProvisioningTests(unittest.TestCase):
    def setUp(self):
        self.admin = ProvAdmin()
        self.tenants = ProvTenants()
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
            sess["csrf"] = CSRF

    def super_user(self, id_=9):
        return user(id_=id_, tenant_id=None, role="super_admin",
                    email="root@example.com")

    def post(self, path, data=None, follow=False):
        return self.client.post(path, data=dict(data or {}, csrf_token=CSRF),
                                follow_redirects=follow)

    def audits(self, action=None):
        rows = self.admin.audit_rows
        return [r for r in rows if action is None or r["action"] == action]

    # -- tenants screen ---------------------------------------------------

    def test_super_tenants_list_counts_and_nav(self):
        self.login(self.super_user())
        body = self.client.get("/admin/tenants").get_data(as_text=True)
        self.assertIn("Tenants", body)
        self.assertIn(">a<", body.replace("<code>", ">").replace("</code>", "<"))
        self.assertIn("Create tenant", body)
        self.assertIn("/admin/tenants", body)  # nav
        self.assertIn("/admin/users", body)

    def test_tenants_super_only(self):
        for account in (user(tenant_id=TENANT_A),
                        user(id_=3, tenant_id=TENANT_A, role="viewer",
                             email="v@example.com")):
            self.login(account)
            resp = self.client.get("/admin/tenants")
            self.assertEqual(resp.status_code, 302)
            self.assertIn("/admin/", resp.headers["Location"])
            body = self.client.get("/admin/").get_data(as_text=True)
            self.assertNotIn('href="/admin/tenants"', body)
            self.post("/admin/tenants", {"name": "Evil", "slug": "evil"})
            self.post("/admin/tenants/1/status", {"status": "disabled"})
            self.post("/admin/tenants/1/rename", {"name": "Evil"})
        self.assertEqual([t["slug"] for t in self.tenants.tenants], ["a", "b"])
        self.assertEqual(self.tenants.tenants[0]["status"], "active")
        self.assertEqual(self.tenants.tenants[0]["name"], "A")

    def test_create_tenant_happy_origin_keys_tray_audit(self):
        self.login(self.super_user())
        resp = self.post("/admin/tenants", {
            "name": "New Store", "slug": "New-Store",
            "origin": "https://shop.example.com"}, follow=True)
        body = resp.get_data(as_text=True)
        record = self.tenants.get_tenant_by_slug("new-store")
        self.assertIsNotNone(record)
        self.assertEqual(self.tenants.origins[record["id"]],
                         [{"id": 99, "origin": "https://shop.example.com"}])
        kinds = [(tid, kind) for tid, _k, kind, _s in self.tenants.added_keys]
        self.assertEqual(kinds, [(record["id"], "browser"),
                                 (record["id"], "server")])
        wk = self.tenants.added_keys[0][1]
        sk, secret = self.tenants.added_keys[1][1], self.tenants.added_keys[1][3]
        self.assertTrue(wk.startswith("wk_") and sk.startswith("sk_"))
        self.assertEqual(len(secret), 64)
        # Redirected to the new tenant's settings, tray labelled with slug.
        self.assertIn(wk, body)
        self.assertIn(sk, body)
        self.assertIn(secret, body)
        self.assertIn("tenant <code>new-store</code>", body)
        with self.client.session_transaction() as sess:
            tray = sess["new_keys"]
        self.assertEqual([(e["tenant_id"], e["slug"]) for e in tray],
                         [(record["id"], "new-store")] * 2)
        created = self.audits("tenant.create")
        self.assertEqual(created[-1]["tenant_id"], record["id"])
        self.assertEqual(created[-1]["detail"], "new-store")

    def test_create_tenant_validation_and_duplicate_slug(self):
        self.login(self.super_user())
        cases = [
            ({"name": "", "slug": "ok-slug"}, "tenant name"),
            ({"name": "X", "slug": "bad_slug!"}, "Slug must be"),
            ({"name": "X", "slug": "-lead"}, "Slug must be"),
            ({"name": "X", "slug": "trail-"}, "Slug must be"),
            ({"name": "X", "slug": "a"}, "already taken"),  # duplicate
            ({"name": "X", "slug": "fresh",
              "origin": "https://shop.example.com/"}, "exact origin"),
            ({"name": "X", "slug": "fresh",
              "origin": "https://shop.example.com/path"}, "exact origin"),
        ]
        for data, message in cases:
            with self.subTest(data=data):
                body = self.post("/admin/tenants", data,
                                 follow=True).get_data(as_text=True)
                self.assertIn(message, body)
        self.assertEqual([t["slug"] for t in self.tenants.tenants], ["a", "b"])
        self.assertEqual(self.tenants.added_keys, [])

    def test_tenant_rename_and_status_toggle_audit_no_delete(self):
        self.login(self.super_user())
        self.post("/admin/tenants/1/rename", {"name": "A Renamed"})
        self.assertEqual(self.tenants.tenants[0]["name"], "A Renamed")
        self.assertEqual(self.audits("tenant.rename")[-1]["tenant_id"], TENANT_A)
        body = self.post("/admin/tenants/1/status", {"status": "disabled"},
                         follow=True).get_data(as_text=True)
        self.assertEqual(self.tenants.tenants[0]["status"], "disabled")
        self.assertIn("disabled", body)
        self.assertEqual(self.audits("tenant.status")[-1]["detail"], "disabled")
        self.assertEqual(self.audits("tenant.status")[-1]["tenant_id"], TENANT_A)
        self.post("/admin/tenants/1/status", {"status": "active"})
        self.assertEqual(self.tenants.tenants[0]["status"], "active")
        # No tenant delete route exists.
        self.assertEqual(self.post("/admin/tenants/1/delete").status_code, 404)

    # -- users --------------------------------------------------------------

    def _seed_users(self):
        self.admin.users[1] = user(tenant_id=TENANT_A)
        self.admin.users[2] = user(id_=2, tenant_id=TENANT_B,
                                   email="b@example.com")
        self.admin.users[9] = self.super_user()

    def test_users_list_scoping(self):
        self._seed_users()
        self.login(self.admin.users[1])
        body = self.client.get("/admin/users").get_data(as_text=True)
        self.assertIn("a@example.com", body)
        self.assertNotIn("b@example.com", body)
        self.assertNotIn("root@example.com", body)
        self.assertNotIn("super_admin — manages", body)
        # Tenant param cannot widen a tenant admin's list.
        body = self.client.get("/admin/users?tenant=2").get_data(as_text=True)
        self.assertNotIn("b@example.com", body)
        self.login(self.super_user())
        body = self.client.get("/admin/users").get_data(as_text=True)
        self.assertIn("root@example.com", body)
        self.assertNotIn("a@example.com", body)  # super list only
        body = self.client.get("/admin/users?tenant=2").get_data(as_text=True)
        self.assertIn("b@example.com", body)
        self.assertIn("super_admin — manages", body)

    def test_viewer_cannot_access_users(self):
        self._seed_users()
        self.login(user(id_=3, tenant_id=TENANT_A, role="viewer",
                        email="v@example.com"))
        self.assertEqual(self.client.get("/admin/users").status_code, 403)
        for path, data in (
                ("/admin/users", {"email": "x@example.com", "role": "viewer",
                                  "password": PW, "password_confirm": PW}),
                ("/admin/users/1/toggle", {}),
                ("/admin/users/1/reset-password",
                 {"password": PW, "password_confirm": PW}),
                ("/admin/destinations/10/delete", {"tenant": TENANT_A})):
            with self.subTest(path=path):
                self.assertEqual(self.post(path, data).status_code, 403)
        self.assertTrue(self.admin.users[1]["active"])
        self.assertEqual(len(self.admin.users), 4)  # seeded 3 + viewer

    def test_tenant_admin_creates_own_users_not_super(self):
        self._seed_users()
        self.login(self.admin.users[1])
        # Naming another tenant in the form is ignored (pinned to own).
        self.post("/admin/users", {
            "tenant": TENANT_B, "email": "New@Example.com",
            "username": "New.User", "name": "New Person", "role": "viewer",
            "password": PW, "password_confirm": PW})
        created = [u for u in self.admin.users.values()
                   if u["email"] == "new@example.com"]
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0]["tenant_id"], TENANT_A)
        self.assertEqual(created[0]["username"], "new.user")
        self.assertEqual(created[0]["role"], "viewer")
        self.assertTrue(auth.verify_password(created[0]["password_hash"], PW))
        audit = self.audits("user.create")[-1]
        self.assertEqual(audit["tenant_id"], TENANT_A)
        self.assertNotIn(PW, audit["detail"])
        body = self.post("/admin/users", {
            "email": "evil@example.com", "role": "super_admin",
            "password": PW, "password_confirm": PW},
            follow=True).get_data(as_text=True)
        self.assertIn("cannot create", body)
        self.assertIsNone(self.admin.find_user_by_email("evil@example.com"))

    def test_user_create_validation(self):
        self._seed_users()
        self.login(self.admin.users[1])
        cases = [
            ({"email": "bad", "role": "viewer", "password": PW,
              "password_confirm": PW}, "valid email"),
            ({"email": "a@example.com", "role": "viewer", "password": PW,
              "password_confirm": PW}, "already in use"),
            ({"email": "n@example.com", "username": "x", "role": "viewer",
              "password": PW, "password_confirm": PW}, "Username must be"),
            ({"email": "n@example.com", "role": "viewer", "password": "short",
              "password_confirm": "short"}, "at least"),
            ({"email": "n@example.com", "role": "viewer", "password": PW,
              "password_confirm": PW + "x"}, "do not match"),
        ]
        for data, message in cases:
            with self.subTest(message=message):
                body = self.post("/admin/users", data,
                                 follow=True).get_data(as_text=True)
                self.assertIn(message, body)
        self.assertIsNone(self.admin.find_user_by_email("n@example.com"))

    def test_super_creates_super_and_tenant_users(self):
        self._seed_users()
        self.login(self.super_user())
        # Tenant role with no tenant picked is refused.
        body = self.post("/admin/users", {
            "email": "orphan@example.com", "role": "viewer",
            "password": PW, "password_confirm": PW},
            follow=True).get_data(as_text=True)
        self.assertIn("Pick a tenant first", body)
        self.assertIsNone(self.admin.find_user_by_email("orphan@example.com"))
        # Super role is global even from a tenant tab.
        self.post("/admin/users", {
            "tenant": TENANT_B, "email": "root2@example.com",
            "role": "super_admin", "password": PW, "password_confirm": PW})
        root2 = self.admin.find_user_by_email("root2@example.com")
        self.assertIsNone(root2["tenant_id"])
        self.assertIsNone(self.audits("user.create")[-1]["tenant_id"])
        # Tenant role lands in the picked tenant.
        self.post("/admin/users", {
            "tenant": TENANT_B, "email": "b2@example.com",
            "role": "tenant_admin", "password": PW, "password_confirm": PW})
        self.assertEqual(
            self.admin.find_user_by_email("b2@example.com")["tenant_id"],
            TENANT_B)
        self.assertEqual(self.audits("user.create")[-1]["tenant_id"], TENANT_B)

    def test_user_toggle_isolation_and_lockout_guards(self):
        self._seed_users()
        self.login(self.admin.users[1])  # tenant A admin
        # Other tenant's user and the super admin are untouchable.
        for target in (2, 9):
            body = self.post("/admin/users/{0}/toggle".format(target),
                             follow=True).get_data(as_text=True)
            self.assertIn("does not exist for this tenant", body)
            self.assertTrue(self.admin.users[target]["active"])
        # Self-deactivation refused.
        body = self.post("/admin/users/1/toggle",
                         follow=True).get_data(as_text=True)
        self.assertIn("cannot deactivate your own", body)
        self.assertTrue(self.admin.users[1]["active"])
        # Own tenant viewer: deactivate + reactivate, audited to tenant.
        self.admin.users[4] = user(id_=4, tenant_id=TENANT_A, role="viewer",
                                   email="va@example.com")
        self.post("/admin/users/4/toggle")
        self.assertFalse(self.admin.users[4]["active"])
        self.assertEqual(self.audits("user.deactivate")[-1]["tenant_id"],
                         TENANT_A)
        self.post("/admin/users/4/toggle")
        self.assertTrue(self.admin.users[4]["active"])
        self.assertEqual(self.audits("user.reactivate")[-1]["tenant_id"],
                         TENANT_A)
        # Super can deactivate another super, but then the remaining (self)
        # super cannot be deactivated: last-super lockout is prevented.
        self.admin.users[10] = user(id_=10, tenant_id=None,
                                    role="super_admin",
                                    email="root2@example.com")
        self.login(self.super_user())
        self.post("/admin/users/10/toggle")
        self.assertFalse(self.admin.users[10]["active"])
        body = self.post("/admin/users/9/toggle",
                         follow=True).get_data(as_text=True)
        self.assertIn("cannot deactivate your own", body)
        self.assertTrue(self.admin.users[9]["active"])

    def test_admin_password_reset_isolation_and_audit(self):
        self._seed_users()
        self.admin.users[4] = user(id_=4, tenant_id=TENANT_A, role="viewer",
                                   email="va@example.com")
        self.login(self.admin.users[1])
        # Other tenant: refused, hash unchanged.
        before = self.admin.users[2]["password_hash"]
        self.post("/admin/users/2/reset-password",
                  {"password": "Reset-Passw0rd!", "password_confirm": "Reset-Passw0rd!"})
        self.assertEqual(self.admin.users[2]["password_hash"], before)
        # Self: use Profile instead.
        body = self.post("/admin/users/1/reset-password",
                         {"password": "Reset-Passw0rd!",
                          "password_confirm": "Reset-Passw0rd!"},
                         follow=True).get_data(as_text=True)
        self.assertIn("Use Profile", body)
        # Own tenant user: works, audited without the password.
        self.post("/admin/users/4/reset-password",
                  {"password": "Reset-Passw0rd!",
                   "password_confirm": "Reset-Passw0rd!"})
        self.assertTrue(auth.verify_password(
            self.admin.users[4]["password_hash"], "Reset-Passw0rd!"))
        audit = self.audits("user.password_reset")[-1]
        self.assertEqual(audit["tenant_id"], TENANT_A)
        self.assertNotIn("Reset-Passw0rd!", audit["detail"] or "")
        # Weak/mismatched refused.
        body = self.post("/admin/users/4/reset-password",
                         {"password": "short", "password_confirm": "short"},
                         follow=True).get_data(as_text=True)
        self.assertIn("at least", body)

    # -- destinations --------------------------------------------------------

    def test_destination_delete_scope_and_audit(self):
        self.login(user(tenant_id=TENANT_A))
        # Other tenant's destination: refused, still there.
        body = self.post("/admin/destinations/20/delete",
                         {"tenant": TENANT_B}, follow=True).get_data(as_text=True)
        self.assertIn("does not exist for this tenant", body)
        self.assertIsNotNone(self.tenants.get_destination(20, TENANT_B))
        self.assertEqual(self.audits("destination.delete"), [])
        # Own destination: deleted, audited with tenant + name.
        body = self.post("/admin/destinations/10/delete",
                         {"tenant": TENANT_A}, follow=True).get_data(as_text=True)
        self.assertIn("deleted", body)
        self.assertIsNone(self.tenants.get_destination(10, TENANT_A))
        audit = self.audits("destination.delete")[-1]
        self.assertEqual(audit["tenant_id"], TENANT_A)
        self.assertIn("meta live", audit["detail"])
        # Super from the global list deletes any, attributed to its tenant.
        self.login(self.super_user())
        self.post("/admin/destinations/20/delete")
        self.assertIsNone(self.tenants.get_destination(20, TENANT_B))
        self.assertEqual(self.audits("destination.delete")[-1]["tenant_id"],
                         TENANT_B)

    def test_destination_create_validation(self):
        self.login(user(tenant_id=TENANT_A))
        cases = [
            ({"type": "meta", "name": "empty"}, "Pixel / dataset id"),
            ({"type": "meta", "name": "x", "pixel_id": "123"}, "Access token"),
            ({"type": "ga4", "name": "x", "measurement_id": "G-1"},
             "API secret"),
            ({"type": "google_ads", "name": "x", "customer_id": "1",
              "client_id": "a", "client_secret": "b", "refresh_token": "c",
              "developer_token": "d"}, "Conversion action"),
            ({"type": "nope", "name": "x"}, "Unknown destination type"),
            ({"type": "server_template", "name": "x"}, "Endpoint URL"),
        ]
        for data, message in cases:
            with self.subTest(data=data):
                body = self.post("/admin/destinations/new",
                                 dict(data, tenant=TENANT_A),
                                 follow=True).get_data(as_text=True)
                self.assertIn(message, body)
                self.assertIn("not added", body) if "Unknown" not in message else None
        self.assertEqual(self.tenants.saved, [])
        # Happy paths: meta complete; server_template secret optional.
        self.post("/admin/destinations/new", {
            "tenant": TENANT_A, "type": "meta", "name": "live2",
            "pixel_id": "123", "access_token": "tok"})
        self.post("/admin/destinations/new", {
            "tenant": TENANT_A, "type": "server_template", "name": "hook2",
            "endpoint_url": "https://hook.example/collect"})
        self.assertEqual([s["type"] for s in self.tenants.saved],
                         ["meta", "server_template"])
        # Duplicate (tenant, type, name) is a clear flash, not a 500.
        self.tenants.duplicate_destination = True
        body = self.post("/admin/destinations/new", {
            "tenant": TENANT_A, "type": "meta", "name": "live2",
            "pixel_id": "123", "access_token": "tok"},
            follow=True).get_data(as_text=True)
        self.assertIn("already exists", body)

    def test_destination_clear_optional_api_version(self):
        row = self.tenants.destinations[TENANT_A][0]
        row["config"]["api_version"] = "v19.0"
        row["config"]["test_event_code"] = "TEST1"
        self.login(user(tenant_id=TENANT_A))
        self.post("/admin/destinations/10", {
            "tenant": TENANT_A, "type": "meta", "name": "live",
            "pixel_id": "118", "api_version": "", "test_event_code": "",
            "access_token": ""})
        saved = self.tenants.saved[-1]["config"]
        self.assertNotIn("api_version", saved)
        self.assertNotIn("test_event_code", saved)
        self.assertEqual(saved["access_token"], "tok-a")  # kept when blank

    # -- key tray scoping ------------------------------------------------------

    def test_key_tray_scoped_to_tenant_and_labelled(self):
        self.login(self.super_user())
        self.post("/admin/settings/keys", {"tenant": TENANT_A, "kind": "pair"})
        wk = self.tenants.added_keys[0][1]
        secret = self.tenants.added_keys[1][3]
        body_b = self.client.get(
            "/admin/settings?tenant={0}".format(TENANT_B)).get_data(as_text=True)
        self.assertNotIn(wk, body_b)
        self.assertNotIn(secret, body_b)
        body_a = self.client.get(
            "/admin/settings?tenant={0}".format(TENANT_A)).get_data(as_text=True)
        self.assertIn(wk, body_a)
        self.assertIn("tenant <code>a</code>", body_a)
        # Reveal is scoped too.
        self.post("/admin/settings/keys/1/reveal", {"tenant": TENANT_B})
        body_b = self.client.get(
            "/admin/settings?tenant={0}".format(TENANT_B)).get_data(as_text=True)
        self.assertIn("wk_0123456789abcdef", body_b)
        self.assertIn("tenant <code>b</code>", body_b)
        self.assertNotIn(wk, body_b)

    def test_key_tray_dismiss_only_clears_that_tenant(self):
        self.login(self.super_user())
        with self.client.session_transaction() as sess:
            sess["new_keys"] = [
                {"key": "wk_aaa", "kind": "browser", "secret": None,
                 "revealed": False, "tenant_id": TENANT_A, "slug": "a"},
                {"key": "wk_bbb", "kind": "browser", "secret": None,
                 "revealed": False, "tenant_id": TENANT_B, "slug": "b"},
                {"key": "wk_legacy", "kind": "browser", "secret": None,
                 "revealed": False},
            ]
            sess["new_key"] = "wk_unscoped_legacy"
        # Legacy unscoped entries never render anywhere.
        body_a = self.client.get(
            "/admin/settings?tenant={0}".format(TENANT_A)).get_data(as_text=True)
        self.assertIn("wk_aaa", body_a)
        self.assertNotIn("wk_legacy", body_a)
        self.assertNotIn("wk_unscoped_legacy", body_a)
        self.post("/admin/settings/keys/dismiss", {"tenant": TENANT_A})
        body_a = self.client.get(
            "/admin/settings?tenant={0}".format(TENANT_A)).get_data(as_text=True)
        body_b = self.client.get(
            "/admin/settings?tenant={0}".format(TENANT_B)).get_data(as_text=True)
        self.assertNotIn("wk_aaa", body_a)
        self.assertIn("wk_bbb", body_b)  # other tenant's tray preserved

    def test_viewer_never_sees_tray(self):
        self.login(user(id_=3, tenant_id=TENANT_A, role="viewer",
                        email="v@example.com"))
        with self.client.session_transaction() as sess:
            sess["new_keys"] = [
                {"key": "wk_viewer_tray", "kind": "browser", "secret": "s3cr3t",
                 "revealed": False, "tenant_id": TENANT_A, "slug": "a"}]
        body = self.client.get("/admin/settings").get_data(as_text=True)
        self.assertNotIn("wk_viewer_tray", body)
        self.assertNotIn("s3cr3t", body)

    # -- headers_json masking --------------------------------------------------

    def test_headers_masking_unit(self):
        masked = masking.mask_headers_json(json.dumps(
            {"X-API-Key": "literal-secret",
             "Authorization": "Bearer {{secret}}"}))
        self.assertNotIn("literal-secret", masked)
        self.assertIn("X-API-Key", masked)
        self.assertIn(masking.MASKED_HEADER_VALUE, masked)
        self.assertIn("{{secret}}", masked)
        self.assertEqual(masking.mask_headers_json("not json secret"),
                         masking.MASKED_HEADER_VALUE)
        shown, _redacted = masking.mask_config(
            {"headers_json": '{"X": "abc123"}', "endpoint_url": "https://x"})
        self.assertNotIn("abc123", shown["headers_json"])

    def test_headers_never_rendered_and_masked_submit_preserves(self):
        self.login(user(tenant_id=TENANT_A))
        for path in ("/admin/destinations", "/admin/destinations/30"):
            body = self.client.get(path).get_data(as_text=True)
            self.assertNotIn("literal-header-secret", body, path)
            self.assertIn(masking.MASKED_HEADER_VALUE, body, path)
        # Submit the masked form unchanged (endpoint edited): stored
        # headers survive byte-for-byte in meaning.
        masked = masking.mask_headers_json(
            self.tenants.destinations[TENANT_A][1]["config"]["headers_json"])
        self.post("/admin/destinations/30", {
            "tenant": TENANT_A, "type": "server_template", "name": "hook",
            "endpoint_url": "https://hook.example/v2", "method": "POST",
            "headers_json": masked, "payload_template": "",
            "consent_signal": "", "access_token": ""})
        saved = self.tenants.saved[-1]["config"]
        self.assertEqual(json.loads(saved["headers_json"]),
                         {"X-API-Key": "literal-header-secret",
                          "Authorization": "Bearer {{secret}}"})
        self.assertEqual(saved["endpoint_url"], "https://hook.example/v2")
        # Editing one header while the other stays masked merges.
        edited = json.dumps({"X-API-Key": masking.MASKED_HEADER_VALUE,
                             "Authorization": "Bearer {{secret}}",
                             "X-New": "fresh-value"})
        self.post("/admin/destinations/30", {
            "tenant": TENANT_A, "type": "server_template", "name": "hook",
            "endpoint_url": "https://hook.example/v2", "method": "POST",
            "headers_json": edited, "payload_template": "",
            "consent_signal": "", "access_token": ""})
        saved = self.tenants.saved[-1]["config"]
        self.assertEqual(json.loads(saved["headers_json"])["X-API-Key"],
                         "literal-header-secret")
        self.assertEqual(json.loads(saved["headers_json"])["X-New"],
                         "fresh-value")
        # Clearing the field removes headers entirely.
        self.post("/admin/destinations/30", {
            "tenant": TENANT_A, "type": "server_template", "name": "hook",
            "endpoint_url": "https://hook.example/v2", "method": "POST",
            "headers_json": "", "payload_template": "",
            "consent_signal": "", "access_token": ""})
        self.assertNotIn("headers_json", self.tenants.saved[-1]["config"])


class StoreSqlTests(unittest.TestCase):
    def test_tenant_store_writes_and_user_count(self):
        conn = CaptureConn(rowcount=1)
        store = TenantStore(conn)
        store.create_tenant("New", "new")
        sql, args = conn.queries[-1]
        self.assertIn("INSERT INTO tenants", sql)
        self.assertEqual(args, ("New", "new"))
        store.rename_tenant(5, "Renamed")
        self.assertIn("UPDATE tenants SET name", conn.queries[-1][0])
        store.set_tenant_status(5, "disabled")
        self.assertEqual(conn.queries[-1][1], ("disabled", 5))
        with self.assertRaises(ValueError):
            store.set_tenant_status(5, "deleted")
        store.list_tenants()
        self.assertIn("FROM users u WHERE u.tenant_id = t.id",
                      conn.queries[-1][0])

    def test_admin_store_create_user_username_name(self):
        conn = CaptureConn(rowcount=1)
        AdminStore(conn).create_user(
            "n@example.com", "hash", "viewer", tenant_id=7,
            username="new.user", name="New Person")
        sql, args = conn.queries[-1]
        self.assertIn("username", sql)
        self.assertEqual(args, (7, "n@example.com", "hash", "viewer",
                                "New Person", "new.user"))


if __name__ == "__main__":
    unittest.main()

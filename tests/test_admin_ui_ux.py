# SPDX-License-Identifier: Apache-2.0
"""Admin UI/UX audit fixes: tenant switcher/context, tenant column,
settings picker, flash feedback, filtered totals, tabs and confirms."""

import os
import unittest
from unittest.mock import patch

import passenger_wsgi
from tests.test_admin_screens import TENANT_A, TENANT_B, FakeAdmin, FakeTenants, user


class UiTenants(FakeTenants):
    """FakeTenants with stateful toggles and filter-aware event counting."""

    def __init__(self):
        super().__init__()
        self.keys = [{"id": 1, "write_key": "wk_0123456789abcdef",
                      "active": True, "created_at": "2026-01-01",
                      "kind": "browser"}]
        self.counts = {"delivered": 2, "dead": 1, "pending": 0}

    # events: two rows, one per tenant/name
    def _event_rows(self):
        return [
            {"id": 1, "tenant_id": TENANT_A, "event_id": "e-a",
             "name": "page_view", "received_at": "2026-01-01",
             "source_origin": "https://a.test", "user_agent": "ua-a",
             "consent_state": 1, "user_data": {"em": "a" * 64}},
            {"id": 2, "tenant_id": TENANT_B, "event_id": "e-b",
             "name": "purchase", "received_at": "2026-01-01",
             "source_origin": "https://b.test", "user_agent": "ua-b",
             "consent_state": 1, "user_data": {"em": "b" * 64}},
        ]

    def _filtered(self, tenant_id, name=None, query=None):
        rows = self._event_rows()
        if tenant_id is not None:
            rows = [r for r in rows if r["tenant_id"] == tenant_id]
        if name:
            rows = [r for r in rows if r["name"] == name]
        if query:
            rows = [r for r in rows
                    if query in r["event_id"] or query in r["source_origin"]]
        return rows

    def count_events(self, tenant_id=None, since=None, name=None, query=None):
        return len(self._filtered(tenant_id, name=name, query=query))

    def list_events(self, tenant_id=None, limit=50, offset=0, name=None):
        return self._filtered(tenant_id, name=name)[offset:offset + limit]

    def search_events(self, tenant_id=None, limit=50, offset=0, name=None,
                      query=None):
        return self._filtered(tenant_id, name=name,
                              query=query)[offset:offset + limit]

    def event_names(self, tenant_id=None):
        return [{"name": "page_view", "count": 1},
                {"name": "purchase", "count": 1}]

    def delivery_counts(self, tenant_id=None):
        return dict(self.counts)

    def list_deliveries(self, tenant_id=None, status=None, limit=50):
        rows = [
            {"id": 1, "tenant_id": TENANT_A, "destination_id": 10,
             "destination_type": "meta", "status": "dead", "attempts": 3,
             "next_attempt_at": None, "last_status_code": 400,
             "last_error": "bad token", "delivered_at": None,
             "event_row_id": 1, "event_id": "e-a", "event_name": "page_view"},
            {"id": 2, "tenant_id": TENANT_B, "destination_id": 20,
             "destination_type": "ga4", "status": "delivered", "attempts": 1,
             "next_attempt_at": None, "last_status_code": 200,
             "last_error": None, "delivered_at": "2026-01-01",
             "event_row_id": 2, "event_id": "e-b", "event_name": "purchase"},
        ]
        if tenant_id is not None:
            rows = [r for r in rows if r["tenant_id"] == tenant_id]
        if status:
            rows = [r for r in rows if r["status"] == status]
        return rows[:limit]

    def set_destination_active(self, destination_id, tenant_id, active):
        for items in self.destinations.values():
            for row in items:
                if row["id"] == destination_id:
                    row["active"] = active
                    return True
        return False

    def list_keys(self, tenant_id):
        return [dict(k) for k in self.keys]

    def set_key_active(self, key_id, tenant_id, active):
        for key in self.keys:
            if key["id"] == key_id:
                key["active"] = active
                return True
        return False

    def delete_origin(self, origin_id, tenant_id):
        rows = self.origins.get(tenant_id, [])
        kept = [r for r in rows if r["id"] != origin_id]
        self.origins[tenant_id] = kept
        return len(kept) != len(rows)


class AdminUiUxTests(unittest.TestCase):
    def setUp(self):
        self.admin = FakeAdmin()
        self.tenants = UiTenants()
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

    def login_super(self):
        account = user(id_=9, tenant_id=None, role="super_admin",
                       email="root@example.com")
        self.admin.users[9] = account
        with self.client.session_transaction() as sess:
            sess["uid"] = 9
            sess["csrf"] = "test-csrf"

    def login_tenant(self):
        with self.client.session_transaction() as sess:
            sess["uid"] = 1
            sess["csrf"] = "test-csrf"

    def post(self, path, data=None, follow=True):
        payload = {"csrf_token": "test-csrf"}
        payload.update(data or {})
        return self.client.post(path, data=payload, follow_redirects=follow)

    # -- tenant switcher / context -------------------------------------

    def test_super_switcher_renders_all_and_tenants_preserving_endpoint(self):
        self.login_super()
        body = self.client.get("/admin/events").get_data(as_text=True)
        self.assertIn('id="tenant-switcher"', body)
        self.assertIn('action="/admin/events"', body)
        self.assertIn('<option value="all" selected>All tenants</option>', body)
        self.assertIn("A (a)", body)
        self.assertIn("B (b)", body)
        self.assertIn('<span class="tenant-tag">All tenants</span>', body)

    def test_tenant_user_gets_no_switcher(self):
        self.login_tenant()
        body = self.client.get("/admin/events").get_data(as_text=True)
        self.assertNotIn('id="tenant-switcher"', body)
        self.assertIn('<span class="tenant-tag">a</span>', body)

    def test_tenant_context_carries_through_brand_landing_audit(self):
        self.login_super()
        body = self.client.get(
            "/admin/events?tenant={0}".format(TENANT_B)).get_data(as_text=True)
        self.assertIn('href="/admin/?tenant=2"', body)          # brand/overview
        self.assertIn('href="/admin/landing?tenant=2"', body)
        self.assertIn('href="/admin/audit?tenant=2"', body)
        self.assertIn('<option value="2" selected>B (b)</option>', body)
        # Sticky: a bare URL keeps the picked tenant...
        body = self.client.get("/admin/").get_data(as_text=True)
        self.assertIn('<span class="tenant-tag">b</span>', body)
        # ...until All tenants is picked explicitly.
        self.client.get("/admin/?tenant=all")
        body = self.client.get("/admin/").get_data(as_text=True)
        self.assertIn('<span class="tenant-tag">All tenants</span>', body)

    def test_bare_post_stays_global_despite_sticky_tenant(self):
        # A form rendered on the All tenants view omits tenant to mean
        # global; the sticky context must not scope the action.
        self.login_super()
        self.client.get("/admin/deliveries?tenant={0}".format(TENANT_B))
        body = self.post("/admin/destinations/999/toggle").get_data(as_text=True)
        self.assertIn("does not exist", body)

    # -- tenant column ---------------------------------------------------

    def test_tenant_column_on_mixed_tables_only(self):
        self.admin.audit_rows.append(
            {"tenant_id": TENANT_A, "action": "key.create", "actor": None,
             "target_id": None})
        self.login_super()
        for path in ("/admin/events", "/admin/deliveries",
                     "/admin/destinations", "/admin/audit"):
            with self.subTest(path=path):
                body = self.client.get(path).get_data(as_text=True)
                self.assertIn('<th scope="col">Tenant</th>', body)
                self.assertIn('data-label="Tenant">A (a)</td>', body)
        body = self.client.get(
            "/admin/events?tenant={0}".format(TENANT_A)).get_data(as_text=True)
        self.assertNotIn('<th scope="col">Tenant</th>', body)

    def test_audit_tenant_column_labels_global_rows(self):
        self.admin.audit_rows.append(
            {"tenant_id": None, "action": "landing.save", "actor": None,
             "target_id": None})
        self.login_super()
        body = self.client.get("/admin/audit").get_data(as_text=True)
        self.assertIn('data-label="Tenant">Global</td>', body)

    # -- settings picker -------------------------------------------------

    def test_settings_no_tenant_renders_picker_not_bounce(self):
        self.login_super()
        resp = self.client.get("/admin/settings?tenant=all")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        self.assertIn("Pick a tenant", body)
        self.assertIn("/admin/settings?tenant=1", body)
        self.assertIn("/admin/settings?tenant=2", body)
        self.assertNotIn("tab-panel-keys", body)

    # -- flash feedback ----------------------------------------------------

    def test_destination_toggle_flash_and_not_found(self):
        self.login_super()
        body = self.post("/admin/destinations/10/toggle",
                         {"tenant": TENANT_A}).get_data(as_text=True)
        self.assertIn("Success:", body)
        self.assertIn("Destination live (meta) paused", body)
        self.assertIn('role="status"', body)
        body = self.post("/admin/destinations/10/toggle",
                         {"tenant": TENANT_A}).get_data(as_text=True)
        self.assertIn("Destination live (meta) enabled", body)
        body = self.post("/admin/destinations/999/toggle",
                         {"tenant": TENANT_A}).get_data(as_text=True)
        self.assertIn("Warning:", body)
        self.assertIn("does not exist", body)
        self.assertIn('role="alert"', body)

    def test_key_toggle_flash_and_not_found(self):
        self.login_tenant()
        body = self.post("/admin/settings/keys/1/toggle",
                         {"tenant": TENANT_A}).get_data(as_text=True)
        self.assertIn("disabled. Sites and webhooks", body)
        body = self.post("/admin/settings/keys/1/toggle",
                         {"tenant": TENANT_A}).get_data(as_text=True)
        self.assertIn("enabled. Sites and webhooks", body)
        body = self.post("/admin/settings/keys/999/toggle",
                         {"tenant": TENANT_A}).get_data(as_text=True)
        self.assertIn("That key was not found", body)

    def test_origin_delete_flash_and_not_found(self):
        self.login_tenant()
        body = self.post("/admin/settings/origins/1/delete",
                         {"tenant": TENANT_A}).get_data(as_text=True)
        self.assertIn("Origin https://a.test removed", body)
        body = self.post("/admin/settings/origins/1/delete",
                         {"tenant": TENANT_A}).get_data(as_text=True)
        self.assertIn("That origin was not found", body)

    # -- events filtered total -------------------------------------------

    def test_events_total_respects_name_and_search_filters(self):
        self.login_super()
        body = self.client.get("/admin/events?name=purchase").get_data(as_text=True)
        self.assertIn("1 matching", body)
        body = self.client.get("/admin/events?q=e-a").get_data(as_text=True)
        self.assertIn("1 matching", body)
        body = self.client.get("/admin/events").get_data(as_text=True)
        self.assertIn("2 total", body)

    # -- settings tabs -----------------------------------------------------

    def test_settings_tab_hash_and_aria_markup(self):
        self.login_tenant()
        body = self.client.get("/admin/settings").get_data(as_text=True)
        self.assertIn('role="tablist"', body)
        self.assertIn('role="tab" id="tab-origins"', body)
        self.assertIn('aria-controls="tab-panel-origins"', body)
        self.assertIn('id="tab-panel-origins" role="tabpanel"', body)
        self.assertIn("history.replaceState", body)
        self.assertIn("location.hash", body)
        self.assertIn("[data-tab-panel].hidden { display: block; }", body)

    # -- confirms / disabled states ---------------------------------------

    def test_confirm_dialogs_name_object_and_consequence(self):
        self.login_super()
        body = self.client.get("/admin/destinations").get_data(as_text=True)
        self.assertIn("Pause destination live (meta)?", body)
        self.assertIn("No test code is set, so it goes to live data", body)
        self.assertIn("unsaved edits to those fields will be overwritten", body)
        self.assertIn("Meta (Facebook) Conversions API (meta)", body)
        self.assertIn('<select id="new_ga4_debug_mode"', body)
        self.assertIn("Off (normal reporting)", body)

        body = self.client.get("/admin/settings?tenant=1").get_data(as_text=True)
        self.assertIn("Disable key wk_012", body)
        self.assertIn("Remove origin https://a.test?", body)
        self.assertIn('for="origin-input"', body)

        body = self.client.get("/admin/landing").get_data(as_text=True)
        self.assertIn("Reset the landing page to the default?", body)

        body = self.client.get("/admin/debug?tenant=1").get_data(as_text=True)
        self.assertIn("Send a live test event to every active destination", body)
        self.assertIn('for="debug-event-name"', body)

    def test_flush_and_paused_test_send_disabled(self):
        self.tenants.destinations[TENANT_A][0]["active"] = False
        self.login_super()
        body = self.client.get("/admin/deliveries").get_data(as_text=True)
        self.assertIn("Deliver queued / pending now (0)", body)
        self.assertIn("disabled", body)
        self.assertIn("btn btn-ghost", body)  # requeue-all demoted
        self.assertNotIn("btn-danger", body)
        body = self.client.get("/admin/destinations").get_data(as_text=True)
        self.assertIn("Enable this destination before sending a test event", body)

    def test_paused_destination_test_send_refused_server_side(self):
        self.tenants.destinations[TENANT_A][0]["active"] = False
        self.login_super()
        body = self.post("/admin/destinations/10/test",
                         {"tenant": TENANT_A}).get_data(as_text=True)
        self.assertIn("is paused. Enable it before sending", body)

    # -- truncation / no-data ---------------------------------------------

    def test_deliveries_and_audit_truncation_notes(self):
        self.tenants.counts = {"delivered": 150, "dead": 1, "pending": 0}
        self.login_super()
        body = self.client.get("/admin/deliveries").get_data(as_text=True)
        self.assertIn("latest 2 of 151 deliveries", body)
        for i in range(205):
            self.admin.audit_rows.append(
                {"tenant_id": TENANT_A, "action": "act-{0}".format(i),
                 "actor": None, "target_id": None})
        body = self.client.get("/admin/audit").get_data(as_text=True)
        self.assertIn("latest 200 audit entries", body)

    def test_overview_no_data_states(self):
        self.tenants.counts = {}
        with patch.object(UiTenants, "list_events", return_value=[]):
            self.login_tenant()
            body = self.client.get("/admin/").get_data(as_text=True)
        self.assertIn("no deliveries yet", body)
        self.assertIn("match quality cannot be calculated", body)
        self.assertNotIn("100%", body)

    # -- titles / a11y markup ----------------------------------------------

    def test_page_titles_and_a11y_markup(self):
        self.login_super()
        body = self.client.get("/admin/events/2").get_data(as_text=True)
        self.assertIn("<title>purchase event · pytracking</title>", body)
        self.assertIn('aria-label="Copy ingested payload JSON"', body)
        body = self.client.get("/admin/destinations/10").get_data(as_text=True)
        self.assertIn("<title>live (meta) destination · pytracking</title>", body)
        self.assertIn('class="skip-link" href="#main"', body)
        self.assertIn('aria-current="page"', body)
        self.assertIn('aria-pressed="false"', body)
        self.assertIn('name="color-scheme" content="light dark"', body)
        self.assertIn('id="copy-status" role="status" aria-live="polite"', body)
        body = self.client.get("/admin/events").get_data(as_text=True)
        self.assertIn('for="event-search"', body)
        self.assertNotIn('onchange="this.form.submit()" id="name"', body)
        self.assertNotIn('<select id="name" name="name" onchange', body)

    def test_css_tokens_and_dark_rules_present(self):
        css_path = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "static", "admin.css")
        with open(css_path, encoding="utf-8") as handle:
            css = handle.read()
        for needle in ("--mono:", "--radius-sm:", "--accent: #cdff32",
                       "--accent-text: #3f6212", "--accent-text: #cdff32", ".btn:disabled",
                       ".pill-suppressed", ".key-reveal",
                       ":focus-visible", ".notice-success",
                       "color-scheme: dark"):
            self.assertIn(needle, css)


if __name__ == "__main__":
    unittest.main()

# SPDX-License-Identifier: Apache-2.0
"""Tests for Stape-style features: webhooks, stealth loader, geo, stitching, rules, and UI."""

import base64
import hashlib
import hmac
import json
import os
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import passenger_wsgi
from tracker import webhooks
from tracker.adapters.base import Adapter, SUCCESS
from tracker.forwarder import Forwarder
from tests.test_admin_screens import FakeAdmin, FakeTenants, TENANT_A, TENANT_B, user
from tests.test_receiver import DB_ENV, _Conn


class WebhookTests(unittest.TestCase):
    def setUp(self):
        self.client = passenger_wsgi.application.test_client()
        self.env = patch.dict(os.environ, DB_ENV)
        self.env.start()
        self.addCleanup(self.env.stop)

    def _patch_conn(self, conn):
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)

    def test_shopify_webhook_verifies_hmac_and_hashes_pii(self):
        secret = "shopify-secret-xyz"
        payload = json.dumps({
            "id": 987654,
            "order_number": 1042,
            "total_price": "79.50",
            "currency": "usd",
            "email": "Buyer@Example.com",
            "billing_address": {
                "phone": "+1 (555) 123-4567",
                "country_code": "US",
                "city": "Austin",
            },
        }).encode("utf-8")
        sig = base64.b64encode(
            hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).digest()
        ).decode("ascii")

        conn = _Conn()
        conn.key_row = (5, 1, "server", secret)
        self._patch_conn(conn)

        resp = self.client.post(
            "/api/v2/wh/shopify?wk=sk_shop",
            data=payload,
            content_type="application/json",
            headers={
                "X-Shopify-Hmac-Sha256": sig,
                "X-Shopify-Topic": "orders/paid",
            },
        )
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(len(conn.events), 1)
        sql, params = conn.events[0]
        self.assertEqual(params[0], 5)
        self.assertEqual(params[1], "shopify-987654")
        self.assertEqual(params[2], "purchase")
        self.assertEqual(params[7], "webhook:shopify")
        stored = json.loads(params[3])
        self.assertNotIn("Buyer@Example.com", params[3])
        self.assertEqual(
            stored["user_data"]["em"],
            hashlib.sha256(b"buyer@example.com").hexdigest(),
        )
        self.assertEqual(
            stored["user_data"]["ph"],
            hashlib.sha256(b"+15551234567").hexdigest(),
        )
        self.assertEqual(stored["custom_data"]["value"], 79.5)

    def test_stripe_webhook_verifies_timestamp_and_signature(self):
        secret = "whsec_test"
        ts = str(int(time.time()))
        body = json.dumps({
            "id": "evt_123",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_123",
                    "amount_total": 4999,
                    "currency": "eur",
                    "customer_details": {
                        "email": "stripe@example.com",
                    },
                }
            },
        }).encode("utf-8")
        v1 = hmac.new(
            secret.encode("utf-8"),
            f"{ts}.".encode("utf-8") + body,
            hashlib.sha256,
        ).hexdigest()

        conn = _Conn()
        conn.key_row = (2, 1, "server", secret)
        self._patch_conn(conn)

        resp = self.client.post(
            "/api/v2/wh/stripe?wk=sk_stripe",
            data=body,
            content_type="application/json",
            headers={"Stripe-Signature": f"t={ts},v1={v1}"},
        )
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(len(conn.events), 1)
        stored = json.loads(conn.events[0][1][3])
        self.assertEqual(stored["custom_data"]["value"], 49.99)
        self.assertEqual(stored["custom_data"]["currency"], "EUR")

    def test_browser_key_cannot_authenticate_webhook(self):
        conn = _Conn()
        conn.key_row = (1, 1, "browser", None)
        self._patch_conn(conn)

        resp = self.client.post(
            "/api/v2/wh/shopify?wk=wk_browser",
            data=b'{"id": 1}',
            content_type="application/json",
            headers={"X-Shopify-Hmac-Sha256": "invalid"},
        )
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(conn.events, [])

    def test_woocommerce_signature_mismatch_writes_nothing(self):
        conn = _Conn()
        conn.key_row = (1, 1, "server", "wc-secret")
        self._patch_conn(conn)

        resp = self.client.post(
            "/api/v2/wh/woocommerce?wk=sk_wc",
            data=b'{"id": 55, "total": "10.00"}',
            content_type="application/json",
            headers={"X-WC-Webhook-Signature": "wrong"},
        )
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(conn.events, [])


class StealthLoaderAndGeoTests(unittest.TestCase):
    def setUp(self):
        self.client = passenger_wsgi.application.test_client()
        self.env = patch.dict(os.environ, DB_ENV)
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_stealth_sdk_routes_return_javascript(self):
        for path in ("/sdk.js", "/m/sdk.js"):
            with self.subTest(path=path):
                resp = self.client.get(path)
                self.assertEqual(resp.status_code, 200)
                self.assertIn("javascript", resp.content_type)
                self.assertIn(b"pytracking", resp.data)

    def test_stealth_collect_route_and_geo_enrichment(self):
        conn = _Conn()
        conn.key_row = (1, 1)
        conn.origins = ["https://shop.example.com"]
        with patch.object(passenger_wsgi.pymysql, "connect", return_value=conn):
            resp = self.client.post(
                "/c/ev",
                data=json.dumps({
                    "wk": "wk_live",
                    "event_id": "geo-1",
                    "name": "page_view",
                    "user_data": {},
                }),
                content_type="text/plain;charset=UTF-8",
                headers={
                    "Origin": "https://shop.example.com",
                    "CF-IPCountry": "US",
                    "CF-IPCity": "New York",
                    "CF-Region": "NY",
                },
            )
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(len(conn.events), 1)
        stored = json.loads(conn.events[0][1][3])
        self.assertEqual(stored["user_data"]["country"], "us")
        self.assertEqual(stored["user_data"]["ct"], "new york")
        self.assertEqual(stored["user_data"]["st"], "ny")

    def test_server_key_can_forward_buyer_client_ip(self):
        secret = "server-secret-ip"
        ts = str(int(time.time()))
        body = json.dumps({
            "wk": "sk_live",
            "event_id": "wc-999",
            "name": "purchase",
            "client_ip": "198.51.100.42",
        })
        sig = hmac.new(
            secret.encode("utf-8"),
            f"{ts}.{body}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        conn = _Conn()
        conn.key_row = (1, 1, "server", secret)
        with patch.object(passenger_wsgi.pymysql, "connect", return_value=conn):
            resp = self.client.post(
                "/api/v2/ev",
                data=body,
                content_type="application/json",
                headers={"X-PT-Timestamp": ts, "X-PT-Signature": sig},
            )
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(len(conn.events), 1)
        self.assertEqual(conn.events[0][1][8], "198.51.100.42")


class _FakeAdapter(Adapter):
    type = "fake"
    seen = []

    def map(self, event):
        _FakeAdapter.seen.append((event["name"], dict(event["payload"].get("user_data") or {})))
        return {"name": event["name"]}

    def send(self, payload):
        return 200, "ok"


class _RuleStore:
    def __init__(self, event, dest_config):
        self.event = event
        self.dest_config = dest_config
        self.outcomes = []

    def materialise(self, limit):
        return 0

    def claim(self, limit, lock_seconds):
        return "tok", [{"id": 1, "tenant_id": 1, "event_row_id": 1, "destination_id": 1, "attempts": 1}]

    def load_event(self, event_row_id):
        return self.event

    def load_destination(self, destination_id):
        return {"id": 1, "tenant_id": 1, "type": "fake", "config": self.dest_config}

    def stitch_visitor_profile(self, tenant_id, event):
        ud = event["payload"].setdefault("user_data", {})
        if ud.get("client_id") == "pt_123" and not ud.get("em"):
            ud["em"] = "stitched_email_hash"

    def mark_delivered(self, delivery_id, status_code):
        self.outcomes.append(("delivered", status_code))

    def mark_suppressed(self, delivery_id, reason):
        self.outcomes.append(("suppressed", reason))

    def mark_retry(self, *args):
        self.outcomes.append(("retry", args))

    def mark_dead(self, *args):
        self.outcomes.append(("dead", args))


class ForwarderRoutingTests(unittest.TestCase):
    def test_event_filter_suppresses_non_matching_events(self):
        _FakeAdapter.seen = []
        store = _RuleStore(
            {"row_id": 1, "name": "page_view", "payload": {"user_data": {}}, "consent_state": 1},
            {"event_filter": "purchase,checkout"},
        )
        summary = Forwarder(store, adapter_getter=lambda _: _FakeAdapter).run_once()
        self.assertEqual(summary["suppressed"], 1)
        self.assertEqual(_FakeAdapter.seen, [])

    def test_event_map_and_visitor_stitching(self):
        _FakeAdapter.seen = []
        store = _RuleStore(
            {"row_id": 1, "name": "signup", "payload": {"user_data": {"client_id": "pt_123"}}, "consent_state": 1},
            {"event_filter": "!page_view", "event_map": '{"signup":"CompleteRegistration"}'},
        )
        summary = Forwarder(store, adapter_getter=lambda _: _FakeAdapter).run_once()
        self.assertEqual(summary["delivered"], 1)
        self.assertEqual(_FakeAdapter.seen[0][0], "CompleteRegistration")
        self.assertEqual(_FakeAdapter.seen[0][1]["em"], "stitched_email_hash")


class StapeAdminScreensTests(unittest.TestCase):
    def setUp(self):
        self.admin = FakeAdmin()
        self.tenants = FakeTenants()
        self.stores = type("S", (), {"admin": self.admin, "tenants": self.tenants})()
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
        with self.client.session_transaction() as sess:
            sess["uid"] = 1
            sess["csrf"] = "test-csrf"

    def test_overview_renders_emq_panel(self):
        body = self.client.get("/admin/").get_data(as_text=True)
        self.assertIn("Event Match Quality", body)

    def test_debug_simulator_and_system_health_render(self):
        self.assertEqual(self.client.get("/admin/debug").status_code, 200)
        resp = self.client.post("/admin/debug", data={
            "csrf_token": "test-csrf",
            "event_name": "purchase",
        })
        self.assertEqual(resp.status_code, 200)
        self.assertIn("Purchase", resp.get_data(as_text=True))
        sys_resp = self.client.get("/admin/system")
        self.assertEqual(sys_resp.status_code, 200)
        self.assertIn("System Health", sys_resp.get_data(as_text=True))

    def test_events_search_filters_by_query(self):
        body = self.client.get("/admin/events?q=e-a").get_data(as_text=True)
        self.assertIn("e-a", body)

    def test_woocommerce_plugin_download_requires_login_and_serves_php(self):
        resp = self.client.get("/admin/settings/woocommerce-plugin.php")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Pytracking_WooCommerce", resp.data)
        self.assertIn(b"meta_pixel_id", resp.data)
        self.assertIn(b"woocommerce_order_status_processing", resp.data)
        self.assertIn(b"_ptMetaInited", resp.data)
        self.assertIn(b"data-no-optimize", resp.data)
        self.assertIn(b"wcf-key", resp.data)
        self.assertIn(b"gtm_id", resp.data)
        self.assertIn(b"pytracking_order_insights", resp.data)
        self.assertIn(b"chatgpt.com", resp.data)
        self.assertIn(b"_pt_attr", resp.data)
        self.assertIn(b"woocommerce_add_to_cart_fragments", resp.data)
        self.assertIn(b"pt-atc-data", resp.data)
        self.assertIn(b"_wc_order_attribution_source_type", resp.data)
        self.assertIn(b"googlequicksearchbox", resp.data)
        self.assertIn(b"content_id_mode", resp.data)
        self.assertIn(b"get_catalog_id", resp.data)

    def test_event_detail_shows_per_destination_mapped_payload(self):
        body = self.client.get("/admin/events/1").get_data(as_text=True)
        self.assertIn("What data went to what destination", body)
        self.assertIn("PageView", body)
        self.assertNotIn("tok-a", body)

    def test_event_detail_shows_full_client_ip_and_geo_enrichment(self):
        from tracker import geo

        orig_get = self.tenants.get_event
        ev = dict(orig_get(1, TENANT_A))
        ev["client_ip"] = "203.0.113.42"
        self.tenants.get_event = lambda eid, tid=None: ev if eid == 1 else orig_get(eid, tid)

        mocked_geo = {
            "country": "bd",
            "country_name": "Bangladesh",
            "region": "Dhaka",
            "city": "Dhaka",
            "isp": "ExampleISP",
        }
        with patch.object(geo, "lookup_ip_geo", return_value=mocked_geo):
            body = self.client.get("/admin/events/1").get_data(as_text=True)
        self.assertIn("203.0.113.42", body)
        self.assertIn("client_ip_address", body)
        self.assertIn("Client IP", body)
        self.assertIn("Dhaka, Bangladesh", body)
        self.assertIn("ExampleISP", body)

        # Ensure private/RFC5737 test IPs never trigger external geo requests
        self.assertFalse(geo.is_public_ip("203.0.113.42"))
        self.assertTrue(geo.is_public_ip("8.8.8.8"))

    def test_debug_send_live_test_event(self):
        with patch("tracker.adapters.meta.MetaAdapter.deliver",
                   return_value=(200, '{"events_received":1}', SUCCESS)):
            resp = self.client.post("/admin/debug", data={
                "csrf_token": "test-csrf",
                "event_name": "purchase",
                "mode": "send",
            })
        self.assertEqual(resp.status_code, 200)
        text = resp.get_data(as_text=True)
        self.assertIn("events_received", text)
        self.assertIn("HTTP 200", text)

    def test_woocommerce_webhook_maps_names_and_items(self):
        body = {
            "id": 42,
            "number": "1042",
            "total": "99.00",
            "currency": "USD",
            "billing": {
                "email": "woo@example.com",
                "first_name": "Ada",
                "last_name": "Lovelace",
            },
            "line_items": [
                {"sku": "SKU-1", "name": "Widget", "quantity": 2, "price": "49.50"},
            ],
        }
        norm = webhooks.normalize_webhook("woocommerce", body)
        self.assertEqual(norm["event_id"], "wc-42")
        self.assertEqual(norm["payload"]["user_data"]["fn"],
                         hashlib.sha256(b"ada").hexdigest())
        self.assertEqual(norm["payload"]["user_data"]["ln"],
                         hashlib.sha256(b"lovelace").hexdigest())
        self.assertEqual(norm["payload"]["custom_data"]["items"][0]["item_id"], "SKU-1")

    def test_meta_adapter_maps_items_to_contents_and_content_ids(self):
        from tracker.adapters.meta import MetaAdapter

        mapped = MetaAdapter({"pixel_id": "118", "access_token": "tok"}).map({
            "row_id": 1,
            "tenant_id": 1,
            "event_id": "wc-42",
            "name": "purchase",
            "received_at_unix": 1730000000,
            "payload": {
                "user_data": {"em": "a" * 64},
                "custom_data": {
                    "value": 99.0,
                    "currency": "USD",
                    "items": [{"item_id": "SKU-1", "quantity": 2, "price": 49.5}],
                },
            },
        })
        custom = mapped["data"][0]["custom_data"]
        self.assertEqual(custom["content_ids"], ["SKU-1"])
        self.assertEqual(custom["content_type"], "product")
        self.assertEqual(custom["contents"], [{"id": "SKU-1", "quantity": 2, "item_price": 49.5}])

    def test_password_reset_with_recovery_key_and_change_password(self):
        secret_key = "test-recovery-fernet-key-value"
        admin = FakeAdmin()
        tenants = FakeTenants()
        stores = type("S", (), {"admin": admin, "tenants": tenants})()
        cleared = []
        admin.clear_failures = lambda email: cleared.append(email)

        with patch("tracker.admin.get_stores", return_value=stores), \
             patch.dict(os.environ, {
                 "PYTRACKING_SESSION_SECRET": "s" * 40,
                 "PYTRACKING_IP_SALT": "salt",
                 "PYTRACKING_SECRET_KEY": secret_key,
             }):
            client = passenger_wsgi.application.test_client()
            client.get("/admin/reset")
            with client.session_transaction() as sess:
                token = sess["csrf"]

            # Wrong recovery key must fail
            bad = client.post("/admin/reset", data={
                "email": "a@example.com",
                "recovery_key": "wrong-key",
                "password": "newpass8",
                "password_confirm": "newpass8",
                "csrf_token": token,
            })
            self.assertEqual(bad.status_code, 200)
            self.assertIn("Invalid email or recovery key", bad.get_data(as_text=True))

            # Valid recovery key resets password and clears failures
            ok = client.post("/admin/reset", data={
                "email": "a@example.com",
                "recovery_key": secret_key,
                "password": "newpass8",
                "password_confirm": "newpass8",
                "csrf_token": token,
            })
            self.assertEqual(ok.status_code, 302)
            self.assertIn("a@example.com", cleared)
            from tracker import auth as _auth
            self.assertTrue(_auth.verify_password(admin.users[1]["password_hash"], "newpass8"))

            # Signed-in password change
            with client.session_transaction() as sess:
                sess["uid"] = 1
                sess["csrf"] = "c1"
            chg = client.post("/admin/password", data={
                "current_password": "newpass8",
                "password": "nextpass",
                "password_confirm": "nextpass",
                "csrf_token": "c1",
            })
            self.assertEqual(chg.status_code, 302)
            self.assertTrue(_auth.verify_password(admin.users[1]["password_hash"], "nextpass"))

    def test_profile_page_updates_name_username_email_and_login_by_username(self):
        admin = FakeAdmin()
        tenants = FakeTenants()
        updated = []

        def update_profile(user_id, email, name=None, username=None):
            updated.append((user_id, email, name, username))
            admin.users[user_id]["email"] = email
            admin.users[user_id]["name"] = name
            admin.users[user_id]["username"] = username

        admin.update_profile = update_profile
        admin.find_user_for_login = lambda ident: next(
            (u for u in admin.users.values()
             if u.get("email") == ident or u.get("username") == ident),
            None,
        )
        stores = type("S", (), {"admin": admin, "tenants": tenants})()

        with patch("tracker.admin.get_stores", return_value=stores), \
             patch.dict(os.environ, {
                 "PYTRACKING_SESSION_SECRET": "s" * 40,
                 "PYTRACKING_IP_SALT": "salt",
             }):
            client = passenger_wsgi.application.test_client()
            with client.session_transaction() as sess:
                sess["uid"] = 1
                sess["csrf"] = "c2"

            page = client.get("/admin/profile")
            self.assertEqual(page.status_code, 200)
            self.assertIn("Account details", page.get_data(as_text=True))

            save = client.post("/admin/profile", data={
                "action": "profile",
                "name": "Owner Name",
                "username": "owner_1",
                "email": "owner@example.com",
                "csrf_token": "c2",
            })
            self.assertEqual(save.status_code, 302)
            self.assertEqual(updated, [(1, "owner@example.com", "Owner Name", "owner_1")])

            # Sign out and sign back in using the username
            client.post("/admin/logout", data={"csrf_token": "c2"})
            client.get("/admin/login")
            with client.session_transaction() as sess:
                login_csrf = sess["csrf"]
            login_resp = client.post("/admin/login", data={
                "email": "owner_1",
                "password": "Good-Passw0rd!",
                "csrf_token": login_csrf,
            })
            self.assertEqual(login_resp.status_code, 302)
            with client.session_transaction() as sess:
                self.assertEqual(sess["uid"], 1)

    def test_instant_flush_and_admin_deliveries_flush(self):
        import threading
        from tracker import forwarder as forwarder_mod

        with patch.dict(os.environ, {"PYTRACKING_INSTANT_FORWARD": "0"}):
            self.assertEqual(forwarder_mod.instant_forwarding_mode(), "off")
            self.assertFalse(forwarder_mod.trigger_instant_flush(lambda: None))
        with patch.dict(os.environ, {"PYTRACKING_INSTANT_FORWARD": "1"}):
            self.assertEqual(forwarder_mod.instant_forwarding_mode(), "inline")
        with patch.dict(os.environ, {"PYTRACKING_INSTANT_FORWARD": "async"}):
            self.assertEqual(forwarder_mod.instant_forwarding_mode(), "async")

        ran = threading.Event()
        closed = threading.Event()

        class _Conn:
            def __init__(self):
                self.rolled_back = False

            def close(self):
                closed.set()

            def rollback(self):
                self.rolled_back = True

        class _FakeFwd:
            def __init__(self, store, batch=25):
                self.store = store

            def run_once(self):
                ran.set()
                return {"delivered": 1, "retried": 0, "dead": 0, "suppressed": 0}

        class _FailingFwd:
            def __init__(self, store, batch=25):
                pass

            def run_once(self):
                raise RuntimeError("boom")

        with patch.dict(os.environ, {"PYTRACKING_INSTANT_FORWARD": "1"}), \
             patch.object(forwarder_mod, "Forwarder", _FakeFwd):
            self.assertTrue(forwarder_mod.flush_connection_sync(_Conn()))
            self.assertTrue(ran.is_set())
            ran.clear()
            self.assertTrue(forwarder_mod.trigger_instant_flush(lambda: _Conn()))
            self.assertTrue(ran.wait(timeout=2.0))
            self.assertTrue(closed.wait(timeout=2.0))

        err_conn = _Conn()
        with patch.object(forwarder_mod, "Forwarder", _FailingFwd):
            self.assertFalse(forwarder_mod.flush_connection_sync(err_conn))
            self.assertTrue(err_conn.rolled_back)

        admin = FakeAdmin()
        admin.users[1] = user(1, role="super_admin", tenant_id=None)
        tenants = FakeTenants()
        stores = type("S", (), {"admin": admin, "tenants": tenants, "connection": object()})()

        with patch("tracker.admin.get_stores", return_value=stores), \
             patch.object(forwarder_mod, "Forwarder", _FakeFwd), \
             patch.dict(os.environ, {
                 "PYTRACKING_SESSION_SECRET": "s" * 40,
                 "PYTRACKING_IP_SALT": "salt",
             }):
            client = passenger_wsgi.application.test_client()
            with client.session_transaction() as sess:
                sess["uid"] = 1
                sess["csrf"] = "c3"
            resp = client.post("/admin/deliveries/flush", data={"csrf_token": "c3"})
            self.assertEqual(resp.status_code, 302)
            self.assertIn("delivery.flush", [a["action"] for a in admin.audit_rows])

    def test_customizable_landing_page_and_admin_editor(self):
        from tracker import landing as landing_mod

        saved_store = {}
        admin = FakeAdmin()
        admin.users[1] = user(1, role="super_admin", tenant_id=None)
        admin.get_landing = lambda: dict(saved_store or landing_mod.DEFAULT_LANDING)

        def save_landing(data):
            clean = landing_mod.normalize_landing(data)
            saved_store.clear()
            saved_store.update(clean)
            return clean

        admin.save_landing = save_landing
        tenants = FakeTenants()
        stores = type("S", (), {"admin": admin, "tenants": tenants})()

        with patch("tracker.admin.get_stores", return_value=stores), \
             patch.dict(os.environ, {
                 "PYTRACKING_SESSION_SECRET": "s" * 40,
                 "PYTRACKING_IP_SALT": "salt",
             }):
            client = passenger_wsgi.application.test_client()
            with client.session_transaction() as sess:
                sess["uid"] = 1
                sess["csrf"] = "c4"

            resp = client.get("/admin/landing")
            self.assertEqual(resp.status_code, 200)
            self.assertIn("Public Landing Page", resp.get_data(as_text=True))

            # Save custom page content (blocks javascript: CTA URL safely)
            save = client.post("/admin/landing", data={
                "csrf_token": "c4",
                "mode": "page",
                "title": "Store Telemetry",
                "badge": "Online",
                "headline": "Example Storefront",
                "description": "First-party analytics node.",
                "cta_label": "Shop Now",
                "cta_url": "https://shop.example.com",
                "footer": "Example Store",
            })
            self.assertEqual(save.status_code, 302)
            self.assertEqual(saved_store["headline"], "Example Storefront")
            self.assertEqual(saved_store["cta_url"], "https://shop.example.com")

            # Verify public GET / renders customized content without server leaks
            with patch("passenger_wsgi._load_public_landing", side_effect=admin.get_landing):
                pub = client.get("/")
                self.assertEqual(pub.status_code, 200)
                text = pub.get_data(as_text=True)
                self.assertIn("Example Storefront", text)
                self.assertIn("https://shop.example.com", text)
                self.assertNotIn("Worker pid", text)
                self.assertNotIn("DB_PASSWORD", text)

                # Switch to redirect mode
                admin.save_landing({"mode": "redirect", "redirect_url": "https://shop.example.com"})
                redir = client.get("/")
                self.assertEqual(redir.status_code, 302)
                self.assertEqual(redir.headers["Location"], "https://shop.example.com")

    def test_key_generation_copy_ui_and_delete(self):
        deleted = []
        admin = FakeAdmin()
        admin.users[1] = user(1, role="super_admin", tenant_id=None)
        tenants = FakeTenants()
        tenants.keys = {
            TENANT_A: [
                {"id": 7, "write_key": "wk_old_key_1234", "active": False,
                 "created_at": "2026-01-01", "kind": "browser"}
            ]
        }
        tenants.list_keys = lambda tid: list(tenants.keys.get(tid, []))
        tenants.add_key = lambda tid, wk, kind="browser", server_secret=None: (
            tenants.keys[tid].append({
                "id": 8, "write_key": wk, "active": True,
                "created_at": "2026-12-07", "kind": kind,
                "server_secret": server_secret,
            }) or 8
        )

        def delete_key(key_id, tenant_id):
            before = len(tenants.keys[tenant_id])
            tenants.keys[tenant_id] = [k for k in tenants.keys[tenant_id] if k["id"] != key_id]
            deleted.append((key_id, tenant_id))
            return len(tenants.keys[tenant_id]) < before

        tenants.delete_key = delete_key
        stores = type("S", (), {"admin": admin, "tenants": tenants})()

        with patch("tracker.admin.get_stores", return_value=stores), \
             patch.dict(os.environ, {
                 "PYTRACKING_SESSION_SECRET": "s" * 40,
                 "PYTRACKING_IP_SALT": "salt",
             }):
            client = passenger_wsgi.application.test_client()
            with client.session_transaction() as sess:
                sess["uid"] = 1
                sess["csrf"] = "c5"

            # Generate a 1-click store key pair (wk_ + sk_ + secret) — both stay visible together
            resp = client.post(
                "/admin/settings/keys",
                data={"csrf_token": "c5", "tenant": str(TENANT_A), "kind": "pair"},
                follow_redirects=True,
            )
            self.assertEqual(resp.status_code, 200)
            html = resp.get_data(as_text=True)
            self.assertIn('data-copy-target="new-key-value-1"', html)
            self.assertIn('data-copy-target="new-key-value-2"', html)
            self.assertIn('data-copy-target="new-key-secret-2"', html)
            created_wk = tenants.keys[TENANT_A][-2]
            created_sk = tenants.keys[TENANT_A][-1]
            self.assertTrue(created_wk["write_key"].startswith("wk_"))
            self.assertIn(created_wk["write_key"], html)
            self.assertTrue(created_sk["write_key"].startswith("sk_"))
            self.assertIn(created_sk["write_key"], html)
            self.assertEqual(len(created_sk["server_secret"]), 64)

            # Reveal existing browser key — keeps earlier pair keys in tray until Dismiss
            rev_resp = client.post(
                "/admin/settings/keys/7/reveal",
                data={"csrf_token": "c5", "tenant": str(TENANT_A)},
                follow_redirects=True,
            )
            self.assertEqual(rev_resp.status_code, 200)
            rev_html = rev_resp.get_data(as_text=True)
            self.assertIn("wk_old_key_1234", rev_html)
            self.assertIn(created_sk["write_key"], rev_html)

            # Dismiss clears the tray cleanly
            dis = client.post(
                "/admin/settings/keys/dismiss",
                data={"csrf_token": "c5", "tenant": str(TENANT_A)},
                follow_redirects=True,
            )
            self.assertNotIn("wk_old_key_1234", dis.get_data(as_text=True))

            # Delete the old disabled key
            del_resp = client.post(
                "/admin/settings/keys/7/delete",
                data={"csrf_token": "c5", "tenant": str(TENANT_A)},
            )
            self.assertEqual(del_resp.status_code, 302)
            self.assertEqual(deleted, [(7, TENANT_A)])
            self.assertNotIn(7, [k["id"] for k in tenants.keys[TENANT_A]])

    def test_server_template_crud_and_gtm_container_export(self):
        saved = []

        def fake_save_dest(tid, dtype, name, config, destination_id=None):
            row = {
                "id": destination_id or 99,
                "tenant_id": tid,
                "type": dtype,
                "name": name,
                "config": dict(config),
                "active": 1,
            }
            saved.append(row)
            return row["id"]

        self.tenants.save_destination = fake_save_dest
        self.tenants.get_destination = lambda did, tid: (
            saved[-1] if saved and did == 99 and tid == TENANT_A else None
        )

        # Create server_template from Destinations form
        resp = self.client.post(
            "/admin/destinations/new",
            data={
                "csrf_token": "test-csrf",
                "tenant": str(TENANT_A),
                "type": "server_template",
                "name": "sgtm-live",
                "endpoint_url": "https://sst.example.com/collect",
                "method": "POST",
                "headers_json": '{"X-Token":"{{secret}}"}',
                "payload_template": '{"ev":"{{event_name}}","val":{{value}}}',
                "access_token": "tok-sgtm",
            },
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(saved[-1]["type"], "server_template")
        self.assertEqual(saved[-1]["config"]["endpoint_url"], "https://sst.example.com/collect")

        # Edit existing server_template via destination_form + destination_save
        form_page = self.client.get("/admin/destinations/99").get_data(as_text=True)
        self.assertIn("Quick presets:", form_page)
        self.assertIn("payload_template", form_page)
        edit_resp = self.client.post(
            "/admin/destinations/99",
            data={
                "csrf_token": "test-csrf",
                "tenant": str(TENANT_A),
                "type": "server_template",
                "name": "sgtm-live",
                "endpoint_url": "https://sst.example.com/v2",
                "method": "PUT",
                "headers_json": "",
                "payload_template": '{"event":"{{event_name}}"}',
            },
            follow_redirects=False,
        )
        self.assertEqual(edit_resp.status_code, 302)
        self.assertEqual(saved[-1]["config"]["method"], "PUT")
        self.assertNotIn("headers_json", saved[-1]["config"])

        # Download GTM Web Container JSON export
        gtm = self.client.get("/admin/settings/gtm-container.json")
        self.assertEqual(gtm.status_code, 200)
        container = gtm.get_json()
        self.assertEqual(container["exportFormatVersion"], 2)
        triggers = [t["name"] for t in container["containerVersion"]["trigger"]]
        self.assertIn("CE - pt_purchase", triggers)
        dl_vars = [v["name"] for v in container["containerVersion"]["variable"]]
        self.assertIn("DLV - pt_event_id", dl_vars)


if __name__ == "__main__":
    unittest.main()

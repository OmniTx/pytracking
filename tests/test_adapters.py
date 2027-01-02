# SPDX-License-Identifier: Apache-2.0
"""Adapter tests: payload mapping and error classification.

Each adapter is pointed at a local fake HTTP server (stdlib http.server), so
``send`` runs for real over a socket without touching a provider. No network
beyond 127.0.0.1.
"""

import hashlib
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tracker import geo
from tracker.adapters import get_adapter, registered_types
from tracker.adapters.base import DEAD, MAX_RESPONSE_BYTES, RETRY, SUCCESS, post_json
from tracker.adapters.ga4 import GA4Adapter
from tracker.adapters.meta import MetaAdapter
from tracker.adapters.tiktok import TikTokAdapter
from tracker.forwarder import redact


def make_event(name="purchase", **overrides):
    event = {
        "row_id": 1,
        "tenant_id": 1,
        "event_id": "evt-1",
        "name": name,
        "received_at": None,
        "received_at_unix": 1730000000,
        "payload": {
            "event_time": 1730000000,
            "user_data": {
                "em": "a" * 64,
                "ph": "b" * 64,
                "fbp": "fb.1.111",
                "fbc": "fb.1.222",
                "client_user_agent": "unit-test-agent",
                "client_id": "pt-stable-1",
                "ga_client_id": "111222333.444555666",
                "ga_session_id": "1730000111",
            },
            "custom_data": {"value": 49.99, "currency": "USD"},
            "source": {"url": "https://shop.example/p/1"},
        },
        "user_agent": "unit-test-agent",
        "source_origin": "https://shop.example",
        "consent_state": 1,
    }
    event.update(overrides)
    return event


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.server.last_body = self.rfile.read(length)
        self.server.last_headers = dict(self.headers)
        self.server.last_path = self.path
        body, status = self.server.response
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


class HTTPServerFixture:
    """A throwaway HTTP server that returns a canned response."""

    def __init__(self, body="{}", status=200):
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.server.response = (body, status)
        self.server.last_body = b""
        self.server.last_headers = {}
        self.server.last_path = ""
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    @property
    def url(self):
        host, port = self.server.server_address
        return "http://{0}:{1}/collect".format(host, port)

    def body(self):
        return json.loads(self.server.last_body.decode("utf-8"))


class MetaAdapterTests(unittest.TestCase):
    class _Local(MetaAdapter):
        def __init__(self, config, url):
            super().__init__(config)
            self._url = url

        def endpoint(self):
            return self._url

    def make(self, url):
        return self._Local({"pixel_id": "123", "access_token": "secret-token",
                            "test_event_code": "TEST1"}, url)

    def test_map_uses_provider_event_names(self):
        adapter = self.make("http://127.0.0.1:1/")
        for internal, expected in (("page_view", "PageView"),
                                   ("add_to_cart", "AddToCart"),
                                   ("checkout", "InitiateCheckout"),
                                   ("purchase", "Purchase")):
            payload = adapter.map(make_event(internal))
            self.assertEqual(payload["data"][0]["event_name"], expected)

    def test_map_carries_event_id_and_time_for_dedupe(self):
        payload = self.make("http://127.0.0.1:1/").map(make_event())
        item = payload["data"][0]
        self.assertEqual(item["event_id"], "evt-1")
        self.assertEqual(item["event_time"], 1730000000)
        self.assertEqual(item["action_source"], "website")
        self.assertEqual(item["event_source_url"], "https://shop.example/p/1")
        self.assertEqual(payload["test_event_code"], "TEST1")

    def test_map_whitelists_user_data(self):
        event = make_event()
        event["payload"]["user_data"]["unexpected"] = "should-not-forward"
        payload = self.make("http://127.0.0.1:1/").map(event)
        self.assertNotIn("unexpected", payload["data"][0]["user_data"])
        self.assertEqual(payload["data"][0]["user_data"]["em"], "a" * 64)

    def test_map_normalizes_bd_phone_zp_and_hashes_geo(self):
        for phone in ("01712-290350", "+8801712-290350", "8801712290350"):
            event = make_event(); ud = event["payload"]["user_data"]
            ud.update({"ph": phone, "zp": "1205", "country": "BD", "ct": "Dhaka", "external_id": "42", "fn": " Md.  Imran "})
            out = self.make("http://127.0.0.1:1/").map(event)["data"][0]["user_data"]
            self.assertEqual(out["ph"], hashlib.sha256(b"8801712290350").hexdigest())
            self.assertEqual(out["zip"], hashlib.sha256(b"1205").hexdigest())
            self.assertEqual(out["country"], hashlib.sha256(b"bd").hexdigest())
            self.assertEqual(out["ct"], hashlib.sha256(b"dhaka").hexdigest())
            self.assertEqual(out["external_id"], hashlib.sha256(b"42").hexdigest())
            self.assertEqual(out["fn"], hashlib.sha256("md imran".encode()).hexdigest())
            self.assertNotIn("zp", out)

    def test_send_posts_body_with_access_token(self):
        with HTTPServerFixture('{"events_received":1}', 200) as server:
            status, body, verdict = self.make(server.url).deliver(make_event())
            self.assertEqual(status, 200)
            self.assertEqual(verdict, SUCCESS)
            sent = server.body()
            self.assertEqual(sent["access_token"], "secret-token")
            self.assertEqual(server.server.last_headers.get("Content-Type"),
                             "application/json")

    def test_5xx_is_retry(self):
        with HTTPServerFixture('{"error":"boom"}', 503) as server:
            status, body, verdict = self.make(server.url).deliver(make_event())
            self.assertEqual(status, 503)
            self.assertEqual(verdict, RETRY)

    def test_4xx_is_dead(self):
        with HTTPServerFixture('{"error":"bad"}', 400) as server:
            status, body, verdict = self.make(server.url).deliver(make_event())
            self.assertEqual(status, 400)
            self.assertEqual(verdict, DEAD)

    def test_429_is_retry(self):
        with HTTPServerFixture("{}", 429) as server:
            self.assertEqual(self.make(server.url).deliver(make_event())[2], RETRY)

    def test_400_rate_limit_code_is_retry(self):
        """Meta reports throttling as HTTP 400 with an error code in the body."""
        with HTTPServerFixture(
                '{"error":{"code":613,"message":"Calls to this api have exceeded the rate limit"}}',
                400) as server:
            status, body, verdict = self.make(server.url).deliver(make_event())
            self.assertEqual(status, 400)
            self.assertEqual(verdict, RETRY)

    def test_400_invalid_payload_code_is_dead(self):
        """The real response seen when data is malformed: permanent, not retried."""
        with HTTPServerFixture(
                '{"error":{"code":100,"message":"param data must be non-empty."}}',
                400) as server:
            self.assertEqual(self.make(server.url).deliver(make_event())[2], DEAD)


class GA4AdapterTests(unittest.TestCase):
    class _Local(GA4Adapter):
        def __init__(self, config, url):
            super().__init__(config)
            self._url = url

        def endpoint(self):
            return self._url

    def make(self, url):
        return self._Local({"measurement_id": "G-TEST",
                            "api_secret": "secret-value"}, url)

    def test_map_uses_ga_client_id_not_pt_id_or_fbp(self):
        payload = self.make("http://127.0.0.1:1/").map(make_event())
        self.assertEqual(payload["client_id"], "111222333.444555666")
        self.assertEqual(payload["events"][0]["params"]["session_id"], 1730000111)
        self.assertEqual(payload["events"][0]["name"], "purchase")
        self.assertEqual(payload["events"][0]["params"]["event_id"], "evt-1")

    def test_map_suppresses_without_ga_client_id(self):
        # _pt_id alone must not become a synthetic GA4 user: that is what
        # produced "(unassigned imported)" purchases with no source.
        event = make_event()
        del event["payload"]["user_data"]["ga_client_id"]
        self.assertIsNone(self.make("http://127.0.0.1:1/").map(event))
        event["payload"]["user_data"]["ga_client_id"] = "pt-stable-1"
        self.assertIsNone(self.make("http://127.0.0.1:1/").map(event))

    def test_map_carries_session_source_from_utm(self):
        event = make_event()
        event["payload"]["custom_data"].update(
            {"utm_source": "facebook", "utm_medium": "cpc", "utm_campaign": "eid-sale"})
        params = self.make("http://127.0.0.1:1/").map(event)["events"][0]["params"]
        self.assertEqual(params["session_source"], "facebook")
        self.assertEqual(params["session_medium"], "cpc")
        self.assertEqual(params["session_campaign"], "eid-sale")
        self.assertNotIn("utm_source", params)

    def test_map_adds_timestamp_user_shipping_tax_coupon(self):
        import time
        event = make_event(); event["payload"]["event_time"] = int(time.time())
        event["payload"]["user_data"]["external_id"] = "a" * 64
        event["payload"]["custom_data"]["user_id"] = "42"
        event["payload"]["custom_data"].update({"shipping_total": 60, "tax_total": 5, "coupon_code": "EID"})
        payload = self.make("http://127.0.0.1:1/").map(event)
        self.assertEqual(payload["user_id"], "42")
        self.assertIn("timestamp_micros", payload)
        self.assertNotIn("timestamp_micros", payload["events"][0])
        params = payload["events"][0]["params"]
        self.assertEqual((params["shipping"], params["tax"], params["coupon"]), (60, 5, "EID"))

    def test_map_normalizes_checkout_and_woocommerce_ecommerce_for_ga4(self):
        ev = make_event("checkout")
        payload = self.make("http://127.0.0.1:1/").map(ev)
        self.assertEqual(payload["events"][0]["name"], "begin_checkout")
        self.assertEqual(payload["events"][0]["params"]["page_location"], "https://shop.example/p/1")

        pur = make_event("purchase")
        pur["payload"]["custom_data"] = {
            "order_id": "2997",
            "value": 120.0,
            "currency": "BDT",
            "content_ids": ["SKU1"],
            "contents": [{"id": "SKU1", "quantity": 2, "item_price": 60.0}],
            "content_type": "product",
        }
        p_out = self.make("http://127.0.0.1:1/").map(pur)["events"][0]
        self.assertEqual(p_out["name"], "purchase")
        self.assertEqual(p_out["params"]["transaction_id"], "2997")
        self.assertEqual(p_out["params"]["items"], [{"item_id": "SKU1", "quantity": 2, "price": 60.0}])
        self.assertNotIn("content_ids", p_out["params"])
        self.assertNotIn("contents", p_out["params"])
        self.assertNotIn("content_type", p_out["params"])

    def test_204_is_success(self):
        with HTTPServerFixture("", 204) as server:
            status, body, verdict = self.make(server.url).deliver(make_event())
            self.assertEqual(status, 204)
            self.assertEqual(verdict, SUCCESS)

    def test_500_is_retry(self):
        with HTTPServerFixture("", 500) as server:
            self.assertEqual(self.make(server.url).deliver(make_event())[2], RETRY)


class TikTokAdapterTests(unittest.TestCase):
    def make(self):
        return TikTokAdapter({"pixel_code": "PIX1", "access_token": "tt-token"})

    def test_map_uses_tiktok_event_names(self):
        payload = self.make().map(make_event("purchase"))
        self.assertEqual(payload["data"][0]["event"], "CompletePayment")
        self.assertEqual(payload["event_source_id"], "PIX1")
        self.assertEqual(payload["data"][0]["user"]["email"], "a" * 64)
        self.assertEqual(payload["data"][0]["page"]["url"],
                         "https://shop.example/p/1")

    def test_200_with_code_zero_is_success(self):
        with HTTPServerFixture('{"code":0,"message":"OK"}', 200) as server:
            with patch("tracker.adapters.tiktok.EVENT_URL", server.url):
                status, body, verdict = self.make().deliver(make_event())
                self.assertEqual(status, 200)
                self.assertEqual(verdict, SUCCESS)
                self.assertEqual(server.server.last_headers.get("Access-Token"),
                                 "tt-token")

    def test_200_with_nonzero_code_is_dead(self):
        with HTTPServerFixture('{"code":40002,"message":"bad token"}', 200) as server:
            with patch("tracker.adapters.tiktok.EVENT_URL", server.url):
                self.assertEqual(self.make().deliver(make_event())[2], DEAD)

    def test_500_is_retry(self):
        with HTTPServerFixture("{}", 500) as server:
            with patch("tracker.adapters.tiktok.EVENT_URL", server.url):
                self.assertEqual(self.make().deliver(make_event())[2], RETRY)


class RegistryTests(unittest.TestCase):
    def test_builtin_types_registered(self):
        for name in ("meta", "ga4", "tiktok", "server_template"):
            self.assertIn(name, registered_types())
            self.assertTrue(issubclass(get_adapter(name), object))

    def test_unknown_type_raises(self):
        with self.assertRaises(KeyError):
            get_adapter("no-such-provider")


class ServerTemplateAdapterTests(unittest.TestCase):
    def test_custom_template_renders_and_posts(self):
        adapter_cls = get_adapter("server_template")
        template = (
            '{"event":"{{event_name}}","id":"{{event_id}}",'
            '"amount":{{value}},"items":{{items}},"em":"{{em}}"}'
        )
        headers_tpl = '{"X-Hook-Secret":"{{secret}}"}'
        with HTTPServerFixture('{"ok":true}', 200) as server:
            adapter = adapter_cls({
                "endpoint_url": server.url,
                "method": "POST",
                "headers_json": headers_tpl,
                "payload_template": template,
                "access_token": "sec-xyz",
            })
            ev = make_event()
            ev["payload"]["custom_data"]["items"] = [{"item_id": "SKU1", "price": 49.99, "quantity": 1}]
            status, body, verdict = adapter.deliver(ev)
            self.assertEqual(status, 200)
            self.assertEqual(verdict, SUCCESS)
            self.assertEqual(server.server.last_headers.get("X-Hook-Secret"), "sec-xyz")
            sent = json.loads(server.server.last_body.decode("utf-8"))
            self.assertEqual(sent["event"], "purchase")
            self.assertEqual(sent["id"], "evt-1")
            self.assertEqual(sent["amount"], 49.99)
            self.assertEqual(sent["items"][0]["item_id"], "SKU1")

    def test_respects_optional_consent_signal(self):
        adapter = get_adapter("server_template")({
            "endpoint_url": "https://example.invalid/collect",
            "consent_signal": "ad_user_data",
        })
        ev = make_event(consent_signals={"ad_user_data": "denied"})
        self.assertIsNone(adapter.map(ev))


class _FakeResponse:
    """Minimal urlopen response recording the read size it was asked for."""

    def __init__(self, body):
        self._body = body
        self.read_amount = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, amount=-1):
        self.read_amount = amount
        return self._body if amount is None or amount < 0 else self._body[:amount]


class AdapterIoTrimTests(unittest.TestCase):
    def test_post_json_uses_compact_separators(self):
        payload = {"event": "purchase", "value": 49.99, "items": [{"id": "SKU1", "qty": 2}]}
        with HTTPServerFixture('{"ok":true}', 200) as server:
            status, _body = post_json(server.url, payload)
            self.assertEqual(status, 200)
            self.assertEqual(
                server.server.last_body,
                json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            )

    def test_post_json_caps_success_response_read(self):
        with HTTPServerFixture("x" * (200 * 1024), 200) as server:
            status, body = post_json(server.url, {"a": 1})
            self.assertEqual(status, 200)
            self.assertEqual(len(body), MAX_RESPONSE_BYTES)

    def test_post_json_caps_http_error_response_read(self):
        with HTTPServerFixture("x" * (200 * 1024), 500) as server:
            status, body = post_json(server.url, {"a": 1})
            self.assertEqual(status, 500)
            self.assertEqual(len(body), MAX_RESPONSE_BYTES)

    def test_server_template_compact_and_capped(self):
        adapter = get_adapter("server_template")({"method": "POST"})
        payload = {"event": "purchase", "value": 49.99, "items": [{"id": "SKU1"}]}
        with HTTPServerFixture("x" * (200 * 1024), 200) as server:
            adapter.endpoint_url = server.url
            status, body = adapter.send(payload)
            self.assertEqual(status, 200)
            self.assertEqual(len(body), MAX_RESPONSE_BYTES)
            self.assertEqual(
                server.server.last_body,
                json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            )

    def test_google_ads_token_read_is_capped(self):
        adapter = get_adapter("google_ads")({
            "developer_token": "dev", "client_id": "cid",
            "client_secret": "secret", "refresh_token": "refresh",
            "customer_id": "1234567890",
            "conversion_action": "customers/1234567890/conversionActions/987",
        })
        fake = _FakeResponse(b'{"access_token": "tok-1"}')
        with patch("urllib.request.urlopen", return_value=fake):
            self.assertEqual(adapter._access_token(), "tok-1")
        self.assertEqual(fake.read_amount, MAX_RESPONSE_BYTES)

    def test_geo_lookup_read_is_capped(self):
        geo._CACHE.clear()
        fake = _FakeResponse(json.dumps(
            {"success": True, "country_code": "BD", "country": "Bangladesh",
             "region": "Dhaka", "city": "Dhaka", "connection": {"isp": "Example ISP"}}
        ).encode("utf-8"))
        with patch.object(geo.urllib.request, "urlopen", return_value=fake):
            result = geo.lookup_ip_geo("103.121.45.67")
        self.assertEqual(result.get("country"), "bd")
        self.assertEqual(fake.read_amount, MAX_RESPONSE_BYTES)
        geo._CACHE.clear()

    def test_geo_negative_cache_ttl_is_30_minutes(self):
        self.assertEqual(geo._FAIL_TTL, 1800)
        geo._CACHE.clear()
        with patch.object(
            geo.urllib.request, "urlopen", side_effect=OSError("boom")
        ) as mock_open:
            self.assertEqual(geo.lookup_ip_geo("103.121.45.68"), {})
            # Second lookup is served from the negative cache, no new request.
            self.assertEqual(geo.lookup_ip_geo("103.121.45.68"), {})
            self.assertEqual(mock_open.call_count, 1)
        geo._CACHE.clear()


class GA4SessionStitchingTests(unittest.TestCase):
    def test_prefers_ga_client_id_session_id_and_debug_mode(self):
        ev = make_event()
        ev["payload"]["user_data"]["ga_client_id"] = "123456.7890"
        ev["payload"]["user_data"]["ga_session_id"] = "1730000111"
        ev["payload"]["custom_data"]["test"] = True
        mapped = GA4Adapter({"measurement_id": "G-123", "api_secret": "sec"}).map(ev)
        self.assertEqual(mapped["client_id"], "123456.7890")
        params = mapped["events"][0]["params"]
        self.assertEqual(params["session_id"], 1730000111)
        self.assertEqual(params["debug_mode"], 1)


class RedactionTests(unittest.TestCase):
    def test_secrets_are_removed_from_error_text(self):
        text = ("HTTP 400 for https://www.google-analytics.com/mp/collect?"
                "measurement_id=G-1&api_secret=super-secret-value and "
                "access_token=abc123")
        cleaned = redact(text)
        self.assertNotIn("super-secret-value", cleaned)
        self.assertNotIn("abc123", cleaned)
        self.assertIn("api_secret=[redacted]", cleaned)


if __name__ == "__main__":
    unittest.main()

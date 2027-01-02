# SPDX-License-Identifier: Apache-2.0
"""Server-to-server ingest, adapter consent, and the new adapters.

Two things here are security-relevant and get most of the attention:

* a server key must be rejected unless the HMAC is right *and* the timestamp is
  fresh, because it bypasses the origin check entirely;
* a denied consent signal must stop the send, without turning into an error
  that would be retried forever.
"""

import hashlib
import hmac
import json
import os
import sys
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def sign(secret, body, timestamp):
    message = "{0}.{1}".format(timestamp, body).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def _event(**overrides):
    event = {
        "row_id": 1,
        "tenant_id": 1,
        "event_id": "evt-1",
        "name": "purchase",
        "received_at": None,
        "received_at_unix": 1730000000,
        "payload": {
            "user_data": {"em": "a" * 64, "client_id": "pt-stable-1", "ga_client_id": "111222333.444555666", "ga_session_id": "1730000111"},
            "custom_data": {"value": 49.99, "currency": "USD"},
            "source": {"url": "https://shop.example.com/thanks"},
        },
        "user_agent": "Mozilla/5.0",
        "source_origin": "https://shop.example.com",
        "consent_state": None,
        "client_ip": "203.0.113.42",
        "consent_signals": {},
    }
    event.update(overrides)
    return event


class SignatureTests(unittest.TestCase):
    """The signature check is the whole security boundary for a server key."""

    def setUp(self):
        import passenger_wsgi

        self.mod = passenger_wsgi
        self.secret = "s" * 64
        self.body = json.dumps({"event_id": "e", "name": "purchase"})
        self.now = int(time.time())

    def check(self, signature, timestamp):
        return self.mod._server_key_valid(
            self.secret, self.body, signature, timestamp)

    def test_valid_signature_accepted(self):
        ok, reason = self.check(
            sign(self.secret, self.body, self.now), str(self.now))
        self.assertTrue(ok, reason)

    def test_wrong_signature_rejected(self):
        ok, _ = self.check(sign("x" * 64, self.body, self.now), str(self.now))
        self.assertFalse(ok)

    def test_body_tampered_after_signing_rejected(self):
        signature = sign(self.secret, self.body, self.now)
        ok, _ = self.mod._server_key_valid(
            self.secret, self.body + " ", signature, str(self.now))
        self.assertFalse(ok)

    def test_stale_timestamp_rejected(self):
        """A captured request must not replay later."""
        old = self.now - self.mod.SERVER_SIGNATURE_WINDOW - 60
        ok, reason = self.check(sign(self.secret, self.body, old), str(old))
        self.assertFalse(ok)
        self.assertIn("window", reason)

    def test_future_timestamp_rejected(self):
        ahead = self.now + self.mod.SERVER_SIGNATURE_WINDOW + 60
        ok, _ = self.check(sign(self.secret, self.body, ahead), str(ahead))
        self.assertFalse(ok)

    def test_missing_parts_rejected(self):
        self.assertFalse(self.check(None, str(self.now))[0])
        self.assertFalse(self.check(sign(self.secret, self.body, self.now), None)[0])
        self.assertFalse(self.check("", "")[0])

    def test_no_secret_rejected(self):
        """A server key with no secret configured must never authenticate."""
        ok, _ = self.mod._server_key_valid(
            None, self.body, sign("x", self.body, self.now), str(self.now))
        self.assertFalse(ok)

    def test_garbage_timestamp_rejected(self):
        self.assertFalse(self.check("abc", "not-a-number")[0])


class ConsentSignalParsingTests(unittest.TestCase):
    def setUp(self):
        import passenger_wsgi

        self.mod = passenger_wsgi

    def test_known_signals_kept(self):
        parsed = self.mod._parse_consent_signals({
            "consent": {"ad_user_data": "denied",
                        "analytics_storage": "granted"}})
        self.assertEqual(json.loads(parsed),
                         {"ad_user_data": "denied",
                          "analytics_storage": "granted"})

    def test_unknown_signals_dropped(self):
        """A typo must not look like a signal and silently withhold data."""
        parsed = self.mod._parse_consent_signals({
            "consent": {"ad_userdata": "denied", "nonsense": "granted"}})
        self.assertIsNone(parsed)

    def test_invalid_values_dropped(self):
        self.assertIsNone(self.mod._parse_consent_signals(
            {"consent": {"ad_user_data": "yes"}}))

    def test_absent_consent_is_none(self):
        self.assertIsNone(self.mod._parse_consent_signals({}))
        self.assertIsNone(self.mod._parse_consent_signals({"consent": "denied"}))


class MetaConsentTests(unittest.TestCase):
    def setUp(self):
        from tracker.adapters.meta import MetaAdapter

        self.adapter = MetaAdapter({"pixel_id": "1", "access_token": "t"})

    def test_denied_ad_user_data_withholds(self):
        payload = self.adapter.map(_event(
            consent_signals={"ad_user_data": "denied"}))
        self.assertIsNone(payload)

    def test_absent_signal_still_sends(self):
        payload = self.adapter.map(_event(consent_signals={}))
        self.assertIsNotNone(payload)

    def test_granted_signal_sends(self):
        payload = self.adapter.map(_event(
            consent_signals={"ad_user_data": "granted"}))
        self.assertIsNotNone(payload)

    def test_client_ip_is_forwarded(self):
        payload = self.adapter.map(_event())
        self.assertEqual(
            payload["data"][0]["user_data"]["client_ip_address"],
            "203.0.113.42")

    def test_missing_ip_is_omitted_not_null(self):
        payload = self.adapter.map(_event(client_ip=None))
        self.assertNotIn("client_ip_address", payload["data"][0]["user_data"])


class MetaFbcTests(unittest.TestCase):
    def setUp(self):
        from tracker.adapters.meta import MetaAdapter

        self.adapter = MetaAdapter({"pixel_id": "1", "access_token": "t"})

    def test_fbc_synthesised_from_fbclid(self):
        payload = self.adapter.map(_event(
            payload={"user_data": {}, "custom_data": {},
                     "source": {"url": "https://shop.example.com/?fbclid=ABC123",
                                "referrer": None}}))
        fbc = payload["data"][0]["user_data"]["fbc"]
        self.assertTrue(fbc.startswith("fb.1."))
        self.assertTrue(fbc.endswith(".ABC123"))

    def test_existing_fbc_cookie_wins(self):
        """A real cookie carries the original click time; never overwrite it."""
        payload = self.adapter.map(_event(
            payload={"user_data": {"fbc": "fb.1.111.REAL"},
                     "custom_data": {},
                     "source": {"url": "https://shop.example.com/?fbclid=NEW"}}))
        self.assertEqual(payload["data"][0]["user_data"]["fbc"],
                         "fb.1.111.REAL")

    def test_no_fbclid_no_fbc(self):
        payload = self.adapter.map(_event())
        self.assertNotIn("fbc", payload["data"][0]["user_data"])


class GA4ConsentTests(unittest.TestCase):
    def setUp(self):
        from tracker.adapters.ga4 import GA4Adapter

        self.adapter = GA4Adapter({"measurement_id": "G-1", "api_secret": "s"})

    def test_denied_analytics_storage_withholds(self):
        self.assertIsNone(self.adapter.map(_event(
            consent_signals={"analytics_storage": "denied"})))

    def test_ip_goes_in_params_not_client_id(self):
        payload = self.adapter.map(_event())
        self.assertEqual(
            payload["events"][0]["params"]["ip_override"], "203.0.113.42")
        self.assertNotIn("203.0.113.42", str(payload["client_id"]))

    def test_pt_identity_alone_is_withheld_not_sent_as_ga_user(self):
        # Sending _pt_id as GA client_id invented an unseen GA4 user and
        # landed purchases in "(unassigned imported)".
        payload = self.adapter.map(_event(
            payload={"user_data": {"client_id": "first-party-id"},
                     "custom_data": {}, "source": {}}))
        self.assertIsNone(payload)


class SuppressedVerdictTests(unittest.TestCase):
    """A withheld event must close the delivery, not fail it."""

    def test_adapter_deliver_reports_suppressed(self):
        from tracker.adapters.base import SUPPRESSED
        from tracker.adapters.meta import MetaAdapter

        adapter = MetaAdapter({"pixel_id": "1", "access_token": "t"})
        status, body, verdict = adapter.deliver(_event(
            consent_signals={"ad_user_data": "denied"}))
        self.assertEqual(verdict, SUPPRESSED)
        self.assertIsNone(status)

    def test_suppressed_is_not_retried_by_the_forwarder(self):
        from tracker.forwarder import Forwarder

        class Store:
            def __init__(self):
                self.suppressed = []
                self.retried = []

            def materialise(self, limit):
                return 0

            def claim(self, limit, lock_seconds):
                return "t", [{"id": 9, "tenant_id": 1, "event_row_id": 1,
                              "destination_id": 1, "attempts": 1}]

            def load_event(self, row_id):
                return _event(consent_signals={"ad_user_data": "denied"})

            def load_destination(self, destination_id):
                return {"id": 1, "tenant_id": 1, "type": "meta", "config": {}}

            def mark_suppressed(self, delivery_id, reason):
                self.suppressed.append((delivery_id, reason))

            def mark_retry(self, *a):
                self.retried.append(a)

            def mark_dead(self, *a):
                raise AssertionError("withheld consent is not an error")

            def mark_delivered(self, *a):
                raise AssertionError("nothing was sent")

        store = Store()
        summary = Forwarder(store, adapter_getter=lambda name: __import__(
            "tracker.adapters.meta", fromlist=["MetaAdapter"]).MetaAdapter
        ).run_once()
        self.assertEqual(len(store.suppressed), 1)
        self.assertEqual(store.retried, [])
        self.assertEqual(summary["suppressed"], 1)


class NewAdapterShapeTests(unittest.TestCase):
    """Each new adapter must produce a payload with its required keys.

    These check shape, not correctness against the live provider - none of
    these has been run against a real account. A green test here means the
    request is well-formed, not that the provider accepted it.
    """

    def test_klaviyo_needs_an_identifier(self):
        from tracker.adapters.klaviyo import KlaviyoAdapter

        adapter = KlaviyoAdapter({"company_id": "c", "private_key": "k"})
        self.assertIsNone(adapter.map(_event(payload={"user_data": {}})))
        payload = adapter.map(_event())
        self.assertEqual(payload["data"]["attributes"]["metric"]
                         ["data"]["attributes"]["name"], "Placed Order")

    def test_pinterest_names_purchase_as_checkout(self):
        from tracker.adapters.pinterest import PinterestAdapter

        adapter = PinterestAdapter({"ad_account_id": "1", "access_token": "t"})
        payload = adapter.map(_event())
        self.assertEqual(payload["data"][0]["event_name"], "checkout")

    def test_snap_uses_its_own_vocabulary(self):
        from tracker.adapters.snap import SnapAdapter

        adapter = SnapAdapter({"pixel_id": "1", "access_token": "t"})
        payload = adapter.map(_event())
        self.assertEqual(payload["data"]["event_type"], "PURCHASE")
        self.assertEqual(payload["pixel_id"], "1")

    def test_linkedin_needs_an_identifier(self):
        from tracker.adapters.linkedin import LinkedInAdapter

        adapter = LinkedInAdapter({"access_token": "t",
                                   "conversion_urn": "urn:x"})
        # No email and no IP: nothing LinkedIn could attribute.
        self.assertIsNone(adapter.map(_event(
            payload={"user_data": {}, "custom_data": {}, "source": {}},
            client_ip=None)))
        payload = adapter.map(_event())
        self.assertEqual(payload["conversion"], "urn:x")
        self.assertEqual(payload["conversionHappenedAt"], 1730000000000)

    def test_google_ads_needs_a_gclid(self):
        from tracker.adapters.google_ads import GoogleAdsAdapter

        adapter = GoogleAdsAdapter({"customer_id": "1",
                                    "conversion_action": "ca"})
        # No gclid anywhere: cannot attribute, so withheld.
        self.assertIsNone(adapter.map(_event()))
        payload = adapter.map(_event(
            payload={"user_data": {},
                     "custom_data": {"value": 10, "currency": "USD"},
                     "source": {"url": "https://shop.example.com/?gclid=G1"}}))
        self.assertEqual(payload["conversions"][0]["gclid"], "G1")

    def test_every_new_adapter_respects_consent(self):
        from tracker.adapters import BUILTIN_ADAPTERS

        denied = {"ad_user_data": "denied"}
        for name in ("klaviyo", "pinterest", "snap", "linkedin", "google_ads"):
            with self.subTest(adapter=name):
                adapter = BUILTIN_ADAPTERS[name]({})
                self.assertIsNone(adapter.map(_event(consent_signals=denied)))


class StoredEventPathTests(unittest.TestCase):
    """The IP must survive the real store -> adapter chain, not just a fixture.

    The admin's test button builds its own sample event, so a 200 from it says
    nothing about whether a stored row's columns reach the adapter. That gap
    was live: the test event showed "Email, User agent" with no IP, and it
    looked like the enrichment worked.
    """

    #: A row exactly as migration 005 leaves it: client_ip at index 9,
    #: consent_signals at index 10.
    ROW = (
        1,
        1,
        "ord-1042",
        "purchase",
        None,
        '{"user_data":{"em":"' + "a" * 64 + '","client_id":"pt-stable-1","ga_client_id":"111222333.444555666"},"custom_data":'
        '{"value":49.99,"currency":"USD"},'
        '"source":{"url":"https://example.com/thanks"}}',
        "Mozilla/5.0 (iPhone)",
        "https://example.com",
        None,
        "203.0.113.42",
        '{"ad_user_data":"granted"}',
    )

    def _load(self):
        from tracker.store import MySQLStore

        row = self.ROW

        class Cursor:
            def execute(self, *a, **k):
                pass

            def fetchone(self):
                return row

            def __enter__(self):
                return self

            def __exit__(self, *a):
                pass

        class Connection:
            def cursor(self):
                return Cursor()

        return MySQLStore(Connection()).load_event(1)

    def test_store_reads_the_new_columns(self):
        event = self._load()
        self.assertEqual(event["client_ip"], "203.0.113.42")
        self.assertEqual(event["consent_signals"], {"ad_user_data": "granted"})

    def test_meta_receives_the_ip_from_a_stored_row(self):
        from tracker.adapters.meta import MetaAdapter

        payload = MetaAdapter({"pixel_id": "118", "access_token": "t"}).map(
            self._load())
        user = payload["data"][0]["user_data"]
        self.assertEqual(user["client_ip_address"], "203.0.113.42")
        self.assertIn("em", user)
        self.assertIn("client_user_agent", user)

    def test_ga4_receives_the_ip_override_from_a_stored_row(self):
        from tracker.adapters.ga4 import GA4Adapter

        payload = GA4Adapter({"measurement_id": "G-X", "api_secret": "s"}).map(
            self._load())
        self.assertEqual(
            payload["events"][0]["params"]["ip_override"], "203.0.113.42")

    def test_a_denied_signal_withholds_a_stored_row(self):
        from tracker.adapters.meta import MetaAdapter

        event = self._load()
        event["consent_signals"] = {"ad_user_data": "denied"}
        self.assertIsNone(
            MetaAdapter({"pixel_id": "1", "access_token": "t"}).map(event))


class AdminTestEventTests(unittest.TestCase):
    """The admin's test event must carry the same shape as a live one."""

    def test_sample_event_includes_client_ip(self):
        import inspect

        from tracker import admin

        source = inspect.getsource(admin.destination_test)
        self.assertIn('"client_ip"', source,
                      "the test event omits the IP, so that field is untested")
        self.assertIn("203.0.113.", source,
                      "use a documentation-range address, never a real one")


class RegistryTests(unittest.TestCase):
    def test_all_expected_types_registered(self):
        from tracker.adapters import registered_types

        for name in ("meta", "ga4", "tiktok", "klaviyo", "pinterest", "snap",
                     "linkedin", "google_ads"):
            self.assertIn(name, registered_types())


if __name__ == "__main__":
    unittest.main()

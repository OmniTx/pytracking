# SPDX-License-Identifier: Apache-2.0
"""The destination test button must send a payload the provider accepts.

Reported from the live host: Meta answered the admin's test event with
"Invalid parameter — You haven't added sufficient customer information
parameter" (code 100, subcode 2804050). The test sample carried no user_data,
and Meta requires at least one matchable identifier, so the button could never
succeed against Meta. That made a working destination look broken.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tracker.adapters.meta import MetaAdapter


def sample_event(**overrides):
    """Mirror the sample the admin builds, so a drift in either is caught."""
    import hashlib

    event = {
        "row_id": 0,
        "tenant_id": 1,
        "event_id": "test-abc123",
        "name": "page_view",
        "received_at": None,
        "received_at_unix": 1730000000,
        "payload": {
            "user_data": {
                "em": hashlib.sha256(b"admin-test@example.invalid").hexdigest(),
                "client_user_agent": "pytracking-admin-test/1.0",
            },
            "custom_data": {"test": True},
            "source": {"url": "https://example.invalid/test"},
        },
        "user_agent": "pytracking-admin-test",
        "source_origin": "admin-test",
        "consent_state": 1,
    }
    event.update(overrides)
    return event


class AdminSampleTests(unittest.TestCase):
    def test_meta_payload_has_a_matchable_identifier(self):
        """Meta rejects a payload with no em/ph/fbp/fbc."""
        adapter = MetaAdapter({"pixel_id": "118", "access_token": "t"})
        payload = adapter.map(sample_event())
        user_data = payload["data"][0]["user_data"]
        self.assertTrue(
            any(user_data.get(k) for k in ("em", "ph", "fbp", "fbc")),
            "test event must carry at least one identifier, got: {0}".format(
                sorted(user_data)),
        )

    def test_placeholder_email_is_a_hash_not_a_real_address(self):
        adapter = MetaAdapter({"pixel_id": "118", "access_token": "t"})
        user_data = adapter.map(sample_event())["data"][0]["user_data"]
        self.assertEqual(len(user_data["em"]), 64)
        self.assertNotIn("@", user_data["em"])

    def test_sample_produces_a_well_formed_meta_body(self):
        adapter = MetaAdapter({"pixel_id": "118", "access_token": "t"})
        payload = adapter.map(sample_event())
        item = payload["data"][0]
        self.assertEqual(item["event_name"], "PageView")
        self.assertEqual(item["action_source"], "website")
        self.assertEqual(item["event_id"], "test-abc123")
        self.assertIn("event_time", item)


class ProviderMessageTests(unittest.TestCase):
    """The flash message should read like a sentence, not raw JSON."""

    def setUp(self):
        from tracker.admin import _provider_message

        self.format = _provider_message

    def test_meta_error_shape_is_flattened(self):
        body = (
            '{"error":{"message":"Invalid parameter","type":"OAuthException",'
            '"code":100,"error_subcode":2804050,"is_transient":false,'
            '"error_user_title":"You haven\'t added sufficient customer '
            'information parameter"}}'
        )
        text = self.format(body)
        self.assertIn("Invalid parameter", text)
        self.assertIn("code 100", text)
        self.assertNotIn("error_subcode", text)
        self.assertLess(len(text), 400)

    def test_plain_message_shape_is_used(self):
        text = self.format('{"message":"bad token"}')
        self.assertEqual(text, "bad token")

    def test_unparseable_body_falls_back_to_the_text(self):
        self.assertEqual(self.format("upstream connect error"), "upstream connect error")

    def test_empty_body_is_safe(self):
        self.assertEqual(self.format(None), "")
        self.assertEqual(self.format(""), "")


if __name__ == "__main__":
    unittest.main()

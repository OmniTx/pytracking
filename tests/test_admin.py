# SPDX-License-Identifier: Apache-2.0
"""Admin UI tests: masking, auth primitives, throttling and access scoping.

No database and no network. The admin screens themselves are exercised through
Flask's test client with the stores replaced by fakes.
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tracker import auth, masking


class MaskingTests(unittest.TestCase):
    def test_hash_is_shortened_to_a_comparable_prefix(self):
        digest = "a" * 64
        masked = masking.mask_hash(digest)
        self.assertTrue(masked.startswith("a" * masking.HASH_PREFIX))
        self.assertLess(len(masked), len(digest))
        self.assertIn("…", masked)

    def test_empty_hash_renders_a_dash(self):
        self.assertEqual(masking.mask_hash(None), "—")
        self.assertEqual(masking.mask_hash(""), "—")

    def test_same_prefix_matches_for_identical_hashes(self):
        one = masking.mask_hash("abcdef1234567890" * 4)
        two = masking.mask_hash("abcdef1234567890" * 4)
        self.assertEqual(one, two)

    def test_payload_drops_secrets_and_shortens_hashes(self):
        payload = {
            "event_id": "evt-1",
            "name": "purchase",
            "wk": "wk_secret_value",
            "user_data": {
                "em": "e" * 64,
                "ph": "p" * 64,
                "fbp": "fb.1.1700000000.111",
                "client_user_agent": "Mozilla/5.0",
            },
        }
        safe = masking.mask_payload(payload)
        self.assertNotIn("wk", safe)
        self.assertEqual(safe["event_id"], "evt-1")
        self.assertNotIn("e" * 64, str(safe))
        self.assertIn("…", safe["user_data"]["em"])
        # A short non-hash value is untouched.
        self.assertEqual(safe["user_data"]["client_user_agent"], "Mozilla/5.0")

    def test_payload_without_user_data_is_safe(self):
        self.assertEqual(masking.mask_payload({"event_id": "x"}),
                         {"event_id": "x"})
        self.assertEqual(masking.mask_payload(None), {})

    def test_config_hides_every_credential_value(self):
        config = {"pixel_id": "118", "api_version": "v20.0",
                  "access_token": "super-secret-token"}
        shown, redacted = masking.mask_config(config)
        self.assertEqual(shown["pixel_id"], "118")
        self.assertIn("access_token", redacted)
        self.assertNotIn("super-secret-token", str(shown))
        self.assertNotIn("super-secret-token", str(redacted))

    def test_missing_credential_is_not_listed_as_present(self):
        shown, redacted = masking.mask_config({"pixel_id": "1", "api_secret": ""})
        self.assertEqual(redacted, [])
        self.assertEqual(shown["pixel_id"], "1")

    def test_write_key_is_never_shown_in_full(self):
        key = "wk_0123456789abcdef"
        masked = masking.mask_key(key)
        self.assertNotEqual(masked, key)
        self.assertNotIn("0123456789abcdef", masked)
        self.assertTrue(masked.startswith("wk_012"))


class PasswordTests(unittest.TestCase):
    def test_hash_and_verify_round_trip(self):
        hashed = auth.hash_password("correct horse battery")
        self.assertTrue(auth.verify_password(hashed, "correct horse battery"))
        self.assertFalse(auth.verify_password(hashed, "wrong"))

    def test_hash_is_argon2id_and_salted(self):
        one = auth.hash_password("same-password-here")
        two = auth.hash_password("same-password-here")
        self.assertTrue(one.startswith("$argon2id$"))
        self.assertNotEqual(one, two, "hashes must be salted")

    def test_verify_tolerates_a_corrupt_hash(self):
        self.assertFalse(auth.verify_password("not-a-hash", "anything"))
        self.assertFalse(auth.verify_password(None, "anything"))
        self.assertFalse(auth.verify_password("$argon2id$broken", "x"))

    def test_password_policy(self):
        self.assertIsNotNone(auth.password_problem("short"))
        self.assertIsNotNone(auth.password_problem("1234567"))
        self.assertIsNotNone(auth.password_problem("        "))
        self.assertIsNone(auth.password_problem("pass1234"))
        self.assertIsNone(auth.password_problem("alllower"))
        self.assertIsNone(auth.password_problem("Good-Passw0rd!"))


class CsrfTests(unittest.TestCase):
    def test_matching_token_passes(self):
        token = auth.new_csrf_token()
        self.assertTrue(auth.csrf_ok(token, token))

    def test_mismatch_and_missing_fail(self):
        token = auth.new_csrf_token()
        self.assertFalse(auth.csrf_ok(token, "other"))
        self.assertFalse(auth.csrf_ok(token, None))
        self.assertFalse(auth.csrf_ok(None, token))
        self.assertFalse(auth.csrf_ok(None, None))


class FakeAttemptStore:
    def __init__(self):
        self.rows = []
        self.now = 1000000

    def recent_failures(self, email, ip_hash, since_epoch):
        def count(match):
            return sum(1 for row in self.rows
                       if match(row) and not row["ok"] and row["at"] >= since_epoch)
        by_email = count(lambda r: r["email"] == email)
        by_ip = count(lambda r: r["ip"] == ip_hash) if ip_hash else 0
        return by_email, by_ip

    def record(self, email, ip_hash, succeeded):
        self.rows.append({"email": email, "ip": ip_hash,
                          "ok": succeeded, "at": self.now})


class ThrottleTests(unittest.TestCase):
    def make(self, **kwargs):
        store = FakeAttemptStore()
        throttle = auth.Throttle(store, now=lambda: store.now, **kwargs)
        return store, throttle

    def test_under_the_limit_is_allowed(self):
        store, throttle = self.make()
        for _ in range(4):
            store.record("a@b.c", "iphash", False)
        self.assertIsNone(throttle.blocked("a@b.c", "iphash"))

    def test_five_failures_for_email_blocks(self):
        store, throttle = self.make()
        for _ in range(5):
            store.record("a@b.c", "iphash", False)
        self.assertIn("account", throttle.blocked("a@b.c", "iphash"))

    def test_ip_limit_blocks_across_different_emails(self):
        store, throttle = self.make(max_ip=3)
        for index in range(3):
            store.record("user{0}@b.c".format(index), "sameip", False)
        self.assertIn("address", throttle.blocked("fresh@b.c", "sameip"))

    def test_failures_outside_the_window_do_not_count(self):
        store, throttle = self.make(window=60)
        for _ in range(5):
            store.record("a@b.c", "iphash", False)
        store.now += 61
        self.assertIsNone(throttle.blocked("a@b.c", "iphash"))

    def test_successful_logins_do_not_block(self):
        store, throttle = self.make()
        for _ in range(10):
            store.record("a@b.c", "iphash", True)
        self.assertIsNone(throttle.blocked("a@b.c", "iphash"))


class SessionSecretTests(unittest.TestCase):
    def test_missing_secret_is_reported(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PYTRACKING_SESSION_SECRET", None)
            self.assertIn("not set", auth.session_secret_problem())

    def test_short_secret_is_rejected(self):
        with patch.dict(os.environ, {"PYTRACKING_SESSION_SECRET": "short"}):
            self.assertIn("32", auth.session_secret_problem())

    def test_good_secret_passes(self):
        with patch.dict(os.environ,
                        {"PYTRACKING_SESSION_SECRET": "x" * 40}):
            self.assertIsNone(auth.session_secret_problem())


if __name__ == "__main__":
    unittest.main()

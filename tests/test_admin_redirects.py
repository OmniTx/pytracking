# SPDX-License-Identifier: Apache-2.0
"""Redirect safety: the sign-in bounce and the ``next`` target.

Two separate defects are covered here:

* a raw ``//`` in the query string is rejected by the web server in front of
  the app, so bouncing to ``/admin/`` while signed out returned 500 instead of
  the login form;
* ``?next=`` was used unvalidated, which is an open redirect after sign-in.
"""

import os
import sys
import unittest
from unittest.mock import patch
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import passenger_wsgi
from tracker import admin, auth


def _user():
    return {"id": 1, "tenant_id": 1, "email": "a@example.com",
            "password_hash": auth.hash_password("Good-Passw0rd!"),
            "role": "tenant_admin", "active": True}


class FakeAdmin:
    def __init__(self, users=None):
        self.users = users or {}
        self.audit_rows = []

    def find_user(self, user_id):
        return self.users.get(user_id)

    def find_user_by_email(self, email):
        return next((u for u in self.users.values() if u["email"] == email), None)

    def count_users(self):
        return len(self.users)

    def recent_failures(self, email, ip_hash, since):
        return 0, 0

    def record(self, email, ip_hash, succeeded):
        pass

    def clear_failures(self, email):
        pass

    def touch_login(self, user_id):
        pass

    def set_password(self, user_id, password_hash):
        pass

    def audit(self, *args, **kwargs):
        self.audit_rows.append(args)


class BounceTests(unittest.TestCase):
    def setUp(self):
        self.stores = type("S", (), {"admin": FakeAdmin(), "tenants": None})()
        patcher = patch("tracker.admin.get_stores", return_value=self.stores)
        patcher.start()
        self.addCleanup(patcher.stop)
        env = patch.dict(os.environ, {
            "PYTRACKING_SESSION_SECRET": "s" * 40,
            "PYTRACKING_IP_SALT": "salt",
        })
        env.start()
        self.addCleanup(env.stop)
        self.app = passenger_wsgi.application
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def test_signing_out_of_admin_root_does_not_emit_a_raw_double_slash(self):
        """The reported 500: /admin/ while signed out."""
        response = self.client.get("/admin/")
        self.assertEqual(response.status_code, 302)
        location = response.headers["Location"]
        # The query value must be percent-encoded, so no raw // reaches the
        # web server's URL parser.
        self.assertIn("next=%2Fadmin%2F", location)
        self.assertNotIn("next=/admin/", location)

    def test_bounce_target_round_trips(self):
        response = self.client.get("/admin/events")
        location = response.headers["Location"]
        self.assertIn("next=%2Fadmin%2Fevents", location)

    def test_bounce_includes_the_query_string(self):
        response = self.client.get("/admin/events?tenant=2")
        location = response.headers["Location"]
        self.assertIn("next=%2Fadmin%2Fevents%3Ftenant%3D2", location)


class SafeNextTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            "PYTRACKING_SESSION_SECRET": "s" * 40,
            "PYTRACKING_IP_SALT": "salt",
        })
        env.start()
        self.addCleanup(env.stop)

    def test_local_paths_are_allowed(self):
        for value in ("/admin/", "/admin/events", "/admin/events?x=1"):
            with self.subTest(value=value):
                self.assertEqual(admin.safe_next(value), value)

    def test_absolute_urls_are_rejected(self):
        for value in ("https://evil.example", "http://evil.example/x",
                      "//evil.example", "javascript:alert(1)",
                      "ftp://evil.example", "evil.example"):
            with self.subTest(value=value):
                self.assertIsNone(admin.safe_next(value))

    def test_empty_is_rejected(self):
        self.assertIsNone(admin.safe_next(None))
        self.assertIsNone(admin.safe_next(""))

    def test_sign_in_with_a_hostile_next_falls_back_to_overview(self):
        users = {1: _user()}
        stores = type("S", (), {"admin": FakeAdmin(users), "tenants": None})()
        with patch("tracker.admin.get_stores", return_value=stores):
            app = passenger_wsgi.application
            app.config["TESTING"] = True
            client = app.test_client()
            client.get("/admin/login")
            with client.session_transaction() as sess:
                token = sess["csrf"]
            response = client.post(
                "/admin/login?next=https://evil.example",
                data={"email": "a@example.com", "password": "Good-Passw0rd!",
                      "csrf_token": token})
            self.assertEqual(response.status_code, 302)
            self.assertNotIn("evil.example", response.headers["Location"])
            self.assertTrue(response.headers["Location"].endswith("/admin/"))


if __name__ == "__main__":
    unittest.main()

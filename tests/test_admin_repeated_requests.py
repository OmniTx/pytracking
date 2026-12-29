# SPDX-License-Identifier: Apache-2.0
"""The admin must survive repeated requests, not just the first.

Reported from the live host: every admin page 500'd after a restart with
``AssertionError: The setup method 'teardown_appcontext' can no longer be
called on the application``. The teardown hook was registered from
``get_stores()``, which runs at request time - so the first request worked and
the second raised. Any test that only issues one request would have missed it.
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import passenger_wsgi


class _FakeCursor:
    def execute(self, sql, args=None):
        self._last = sql
        self._args = args

    def fetchone(self):
        if "COUNT" in getattr(self, "_last", ""):
            return (1,)
        return None

    def fetchall(self):
        return []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


class _FakeConnection:
    def __init__(self):
        self.closed = 0

    def cursor(self):
        return _FakeCursor()

    def commit(self):
        pass

    def close(self):
        self.closed += 1

    open = True


class RepeatedRequestTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {
            "PYTRACKING_SESSION_SECRET": "s" * 40,
            "PYTRACKING_IP_SALT": "salt",
            "DB_HOST": "h", "DB_NAME": "d", "DB_USER": "u", "DB_PASSWORD": "p",
        })
        env.start()
        self.addCleanup(env.stop)
        self.app = passenger_wsgi.application
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def test_repeated_requests_do_not_raise(self):
        """The reported failure: request two raises, not request one.

        TESTING is off here on purpose: Flask only enforces the
        "setup cannot be called after first request" rule when testing is
        disabled, which is why the crash only appeared on the real host.
        """
        connections = []

        def fake_connect():
            connection = _FakeConnection()
            connections.append(connection)
            return connection

        from tracker import admin
        self.app.config["TESTING"] = False
        self.app.config["PROPAGATE_EXCEPTIONS"] = False
        try:
            with patch.object(admin, "connect", fake_connect):
                for attempt in range(5):
                    response = self.client.get("/admin/")
                    self.assertEqual(
                        response.status_code, 302,
                        "request {0} failed; the teardown hook must be "
                        "registered once at import, not per request".format(
                            attempt + 1))
        finally:
            self.app.config["TESTING"] = True

    def test_connection_is_closed_at_the_end_of_each_request(self):
        """A signed-in request opens a connection and must close it.

        Signed out, current_user() returns before touching the database, so a
        session is seeded here to exercise the real path.
        """
        connections = []

        def fake_connect():
            connection = _FakeConnection()
            connections.append(connection)
            return connection

        from tracker import admin
        with patch.object(admin, "connect", fake_connect):
            for _ in range(3):
                with self.client.session_transaction() as sess:
                    sess["uid"] = 1
                    sess["csrf"] = "t"
                self.client.get("/admin/")
        self.assertTrue(connections, "expected connections to be opened")
        self.assertTrue(all(c.closed >= 1 for c in connections),
                        "each request must close its connection")

    def test_teardown_handler_is_registered_exactly_once(self):
        """Guards against re-registering, which is what Flask forbids."""
        from tracker import admin

        count = sum(1 for fn in self.app.teardown_appcontext_funcs
                    if fn is admin._close_stores)
        self.assertEqual(count, 1)


class CurrentUserMemoTests(unittest.TestCase):
    """current_user() is memoised per request, never across requests.

    The guard, the view, audit() and the template context processor each ask
    for the user, so one page used to run the same find_user query several
    times. The memo must not outlive the request or a credential change: a
    deactivated account or changed password has to take effect immediately.
    """

    def setUp(self):
        from flask import Flask

        from tracker import admin

        self.admin = admin
        self.queries = []
        self.users = {
            7: {"id": 7, "tenant_id": 1, "email": "a@b.c",
                "password_hash": "hash-7", "role": "super_admin",
                "active": 1},
            9: {"id": 9, "tenant_id": 2, "email": "d@e.f",
                "password_hash": "hash-9", "role": "tenant_admin",
                "active": 1},
        }
        outer = self

        class _FakeAdminStore:
            def find_user(self, user_id):
                outer.queries.append(user_id)
                user = outer.users.get(user_id)
                return dict(user) if user else None

        class _FakeStores:
            admin = _FakeAdminStore()

        patcher = patch.object(admin, "get_stores", lambda: _FakeStores())
        patcher.start()
        self.addCleanup(patcher.stop)
        self.app = Flask(__name__)
        self.app.secret_key = "s" * 40

    def _request(self, uid=7):
        from flask import session

        context = self.app.test_request_context("/admin/")
        context.push()
        self.addCleanup(context.pop)
        if uid is not None:
            session["uid"] = uid
        return session

    def test_repeated_calls_in_one_request_query_once(self):
        self._request()
        users = [self.admin.current_user() for _ in range(4)]
        self.assertEqual(self.queries, [7])
        self.assertTrue(all(user["id"] == 7 for user in users))
        # The profile screens verify against this; it stays selected.
        self.assertEqual(users[0]["password_hash"], "hash-7")

    def test_next_request_re_reads_the_user(self):
        # The second context is pushed while the first is still live, so
        # Flask reuses the same app context (and flask.g): the memo is keyed
        # by the request environ precisely so this cannot serve stale data.
        self._request()
        self.admin.current_user()
        self.users[7]["active"] = 0  # deactivated between requests
        session = self._request()
        self.assertIsNone(self.admin.current_user())
        self.assertEqual(self.queries, [7, 7])
        self.assertNotIn("uid", session)

    def test_switching_user_in_one_request_does_not_serve_the_previous(self):
        session = self._request()
        self.assertEqual(self.admin.current_user()["id"], 7)
        session["uid"] = 9
        self.assertEqual(self.admin.current_user()["id"], 9)
        session.clear()
        self.assertIsNone(self.admin.current_user())
        self.assertEqual(self.queries, [7, 9])

    def test_forgetting_forces_a_re_read_after_a_credential_change(self):
        self._request()
        self.admin.current_user()
        self.users[7]["password_hash"] = "hash-new"
        # Login/logout/password/profile paths call this before audit().
        self.admin._forget_current_user()
        self.assertEqual(
            self.admin.current_user()["password_hash"], "hash-new")
        self.assertEqual(self.queries, [7, 7])


if __name__ == "__main__":
    unittest.main()

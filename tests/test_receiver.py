# SPDX-License-Identifier: Apache-2.0
"""Phase 1 receiver tests — data-protection scenarios.

All tests use mocked PyMySQL connections; no database or network is touched.
"""

import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pymysql.err import IntegrityError

import passenger_wsgi


DB_ENV = {
    "DB_HOST": "db.test.local",
    "DB_NAME": "pytracking_test",
    "DB_USER": "pytracking_test_user",
    "DB_PASSWORD": "replaceme-db-pass",
    "PYTRACKING_IP_SALT": "test-salt-for-hmac",
}


class _Conn:
    """Isolated per-query mock connection.

    Usage::

        conn = _Conn()
        conn.key_row = ("key-ok", 1)          # result of SELECT by write_key
        conn.origins = ["https://ok.com"]     # result of SELECT origins
        conn.events = []                      # records executed INSERTs

    *query()* accepts (sql, args) and appends to *events*.
    """

    def __init__(self):
        self.key_row = None              # (tenant_id, active, kind, secret)
        self.origins = []                # origin strings for SELECT ... tenant_origins
        self.events = []                 # [(query, args)] for tracking inserts
        self.open = True

    def cursor(self):
        return _Cursor(self)

    def commit(self):
        pass

    def close(self):
        pass


class _Cursor:
    """Per-call cursor attached to a *_Conn*."""

    def __init__(self, conn):
        self.conn = conn
        self._last = ""
        self._args = None

    def execute(self, query, args=None):
        self._last = query
        self._args = args
        if "INSERT INTO events" in query:
            self.conn.events.append((query, args))
            return 1
        # other queries record nothing here; results come from conn.*
        return 0

    def fetchone(self):
        # _origin_registered(): does any tenant allow this exact origin?
        if "SELECT 1 FROM tenant_origins" in self._last:
            origin = self._args[0] if self._args else None
            return (1,) if origin in self.conn.origins else None
        if self.conn.key_row is None:
            return None
        # Normalise the shorthand used by most tests: (tenant_id, active)
        # expands to a browser key with no secret, which is the real shape of
        # nearly every row. Tests that care about server keys pass all four.
        row = self.conn.key_row
        if len(row) == 2:
            return (row[0], row[1], "browser", None)
        return row

    def fetchall(self):
        # Real PyMySQL returns a sequence of row tuples; mirror that.
        return [(o,) for o in self.conn.origins]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def _payload_with_size(content_len):
    """Build JSON whose raw length is roughly *content_len* bytes."""
    base = '{"wk":"v","event_id":"e","name":"n"}'
    fill = content_len - len(base)
    if fill <= 0:
        return base
    return base + ' "f":"' + "x" * fill + '"'


def _valid_body(**overrides):
    defaults = {"wk": "valid-key", "event_id": "evt-001", "name": "page_view"}
    defaults.update(overrides)
    return json.dumps(defaults), {"Content-Type": "application/json"}


# ---------------------------------------------------------------------------
# Unknown/inactive key writes nothing
# ---------------------------------------------------------------------------

class UnknownKeyTests(unittest.TestCase):

    def setUp(self):
        self.client = passenger_wsgi.application.test_client()
        self.env_patch = patch.dict(os.environ, DB_ENV)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def test_unknown_key_silent_204(self):
        conn = _Conn()
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, headers = _valid_body()
        resp = self.client.post("/api/v2/ev", data=payload, headers=headers)
        self.assertEqual(resp.status_code, 204)

    def test_no_insert_on_unknown_key(self):
        conn = _Conn()                       # key_row stays None → lookup fails
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, headers = _valid_body()
        self.client.post("/api/v2/ev", data=payload, headers=headers)
        for q, _ in conn.events:
            self.assertNotIn("INSERT", q)

    def test_inactive_key_silent_204(self):
        conn = _Conn()
        conn.key_row = (99, False)           # inactive tenant
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, headers = _valid_body()
        resp = self.client.post("/api/v2/ev", data=payload, headers=headers)
        self.assertEqual(resp.status_code, 204)

    def test_no_insert_on_inactive_key(self):
        conn = _Conn()
        conn.key_row = (99, False)
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, headers = _valid_body()
        self.client.post("/api/v2/ev", data=payload, headers=headers)
        for q, _ in conn.events:
            self.assertNotIn("INSERT", q)


# ---------------------------------------------------------------------------
# Bad origin writes nothing
# ---------------------------------------------------------------------------

class BadOriginTests(unittest.TestCase):

    def setUp(self):
        self.client = passenger_wsgi.application.test_client()
        self.env_patch = patch.dict(os.environ, DB_ENV)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def test_mismatched_origin_rejected(self):
        conn = _Conn()
        conn.key_row = (1, 1)               # active tenant
        conn.origins = ["https://allowed.example.com"]
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        merged = {**hdrs, "Origin": "https://evil.example.com"}
        resp = self.client.post("/api/v2/ev", data=payload, headers=merged)
        self.assertEqual(resp.status_code, 204)

    def test_no_insert_on_bad_origin(self):
        conn = _Conn()
        conn.key_row = (1, 1)
        conn.origins = ["https://allowed.example.com"]
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        merged = {**hdrs, "Origin": "https://evil.example.com"}
        self.client.post("/api/v2/ev", data=payload, headers=merged)
        for q, _ in conn.events:
            self.assertNotIn("INSERT", q)


# ---------------------------------------------------------------------------
# Oversize body returns 413
# ---------------------------------------------------------------------------

class OversizeBodyTests(unittest.TestCase):

    def setUp(self):
        self.client = passenger_wsgi.application.test_client()
        self.env_patch = patch.dict(os.environ, DB_ENV)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def test_over_16kb_returns_413(self):
        payload = _payload_with_size(22000)
        headers = {"Content-Type": "application/json"}
        p = patch.object(passenger_wsgi.pymysql, "connect")
        p.start()
        self.addCleanup(p.stop)
        resp = self.client.post("/api/v2/ev", data=payload, headers=headers)
        self.assertEqual(resp.status_code, 413)
        passenger_wsgi.pymysql.connect.assert_not_called()

    def test_below_limit_reaches_db(self):
        conn = _Conn()                     # unknown key → silent 204
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload = json.dumps({"wk": "", "event_id": "e", "name": "n"})
        headers = {"Content-Type": "application/json"}
        resp = self.client.post("/api/v2/ev", data=payload, headers=headers)
        self.assertNotEqual(resp.status_code, 413)


# ---------------------------------------------------------------------------
# Duplicate event_id stores one row
# ---------------------------------------------------------------------------

class _UniqueDb:
    """Fake DB that enforces UNIQUE(tenant_id, event_id) like MySQL.

    Rows are stored in *rows* so tests can assert what was persisted.
    """

    def __init__(self, key_row=(1, 1), origins=None):
        self.key_row = key_row
        self.origins = origins or []
        self.rows = {}                   # (tenant_id, event_id) -> args tuple
        self.insert_attempts = 0
        self.open = True

    def cursor(self):
        return _UniqueCursor(self)

    def commit(self):
        pass

    def close(self):
        pass


class _UniqueCursor:
    def __init__(self, db):
        self.db = db

    def execute(self, query, args=None):
        self._last = query
        self._args = args
        if "INSERT INTO events" in query:
            self.db.insert_attempts += 1
            key = (args[0], args[1])     # (tenant_id, event_id)
            if key in self.db.rows:
                raise IntegrityError(1062, "Duplicate entry")
            self.db.rows[key] = args
            return 1
        return 0

    def fetchone(self):
        if "SELECT 1 FROM tenant_origins" in getattr(self, "_last", ""):
            origin = self._args[0] if self._args else None
            return (1,) if origin in self.db.origins else None
        row = self.db.key_row
        if row is None:
            return None
        if len(row) == 2:
            return (row[0], row[1], "browser", None)
        return row

    def fetchall(self):
        # Real PyMySQL returns a sequence of row tuples; mirror that.
        return [(o,) for o in self.db.origins]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


class DuplicateEventIdTests(unittest.TestCase):

    def setUp(self):
        self.client = passenger_wsgi.application.test_client()
        self.env_patch = patch.dict(os.environ, DB_ENV)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def test_duplicate_event_id_returns_204(self):
        """Replaying the same event_id is accepted (204), not an error."""
        db = _UniqueDb(origins=["https://shop.example.com"])
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=db)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        merged = {**hdrs, "Origin": "https://shop.example.com"}
        resp1 = self.client.post("/api/v2/ev", data=payload, headers=merged)
        resp2 = self.client.post("/api/v2/ev", data=payload, headers=merged)
        self.assertEqual(resp1.status_code, 204)
        self.assertEqual(resp2.status_code, 204)

    def test_only_one_row_stored_on_dedupe(self):
        """Three posts of the same event_id persist exactly one row."""
        db = _UniqueDb(origins=["https://shop.example.com"])
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=db)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        merged = {**hdrs, "Origin": "https://shop.example.com"}
        for _ in range(3):
            resp = self.client.post("/api/v2/ev", data=payload, headers=merged)
            self.assertEqual(resp.status_code, 204)

        self.assertEqual(len(db.rows), 1)
        self.assertEqual(db.insert_attempts, 3)  # every replay hit the INSERT


# ---------------------------------------------------------------------------
# Raw IP never appears in stored row
# ---------------------------------------------------------------------------

class ClientIpStorageTests(unittest.TestCase):
    """The plaintext IP is stored on purpose (D10 superseded by D37).

    This used to assert the address never appeared in the row. The owner
    changed that deliberately: Meta and GA4 both use the client IP as a match
    key, and withholding it measurably reduced reported conversions. What
    still holds is that the hash is computed and stored alongside, so existing
    data and any hash-based joins keep working.
    """

    def setUp(self):
        self.client = passenger_wsgi.application.test_client()
        self.env_patch = patch.dict(os.environ, DB_ENV)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def test_ip_is_stored_and_hashed(self):
        remote_ip = "203.0.113.42"

        conn = _Conn()
        conn.key_row = (1, 1)
        conn.origins = ["https://shop.example.com"]

        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)

        payload, hdrs = _valid_body()
        merged = {**hdrs, "Origin": "https://shop.example.com"}
        resp = self.client.post(
            "/api/v2/ev", data=payload, headers=merged,
            environ_base={"REMOTE_ADDR": remote_ip},
        )
        self.assertEqual(resp.status_code, 204)

        self.assertEqual(len(conn.events), 1)
        query, args = conn.events[0]
        stored_hash = args[5]  # client_ip_hash
        stored_ip = args[8]    # client_ip

        self.assertEqual(len(stored_hash), 64)
        self.assertRegex(stored_hash, r'^[0-9a-f]{64}$')
        # The deliberate change: the address itself is kept for match quality.
        self.assertEqual(stored_ip, remote_ip)

    def test_hash_is_not_the_address(self):
        """The hash must stay a real digest, not a trivially reversible echo."""
        digest = passenger_wsgi.hash_client_ip("203.0.113.42")
        self.assertNotEqual(digest, "203.0.113.42")
        self.assertEqual(len(digest), 64)

    def test_different_ips_produce_different_hashes(self):
        h1 = passenger_wsgi.hash_client_ip("10.0.0.1")
        h2 = passenger_wsgi.hash_client_ip("10.0.0.2")
        self.assertNotEqual(h1, h2)

    def test_same_ip_always_same_hash(self):
        self.assertEqual(passenger_wsgi.hash_client_ip("1.2.3.4"),
                         passenger_wsgi.hash_client_ip("1.2.3.4"))

    def test_write_key_not_stored_in_payload(self):
        """The write key must never be persisted in the stored payload."""
        secret_key = "super-secret-write-key"
        conn = _Conn()
        conn.key_row = (1, 1)
        conn.origins = ["https://shop.example.com"]
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)

        payload, hdrs = _valid_body(wk=secret_key, event_id="evt-9", name="purchase")
        merged = {**hdrs, "Origin": "https://shop.example.com"}
        resp = self.client.post("/api/v2/ev", data=payload, headers=merged)
        self.assertEqual(resp.status_code, 204)

        self.assertEqual(len(conn.events), 1)
        query, args = conn.events[0]
        stored_payload = args[3]  # payload_json is the 4th positional arg
        self.assertNotIn(secret_key, stored_payload)
        self.assertNotIn("wk", json.loads(stored_payload))

    # --- the 204 framing the host requires (decision D21) -------------------

    def _assert_bare_204(self, resp, cors=False):
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(resp.data, b"")
        headers = dict(resp.headers)
        # LiteSpeed answers 500 for a 204 without Content-Length, so it must
        # be present; everything else (Content-Type, Set-Cookie, X-*) must not.
        self.assertEqual(headers.pop("Content-Length", None), "0")
        # CORS headers are permitted on a granted origin; Vary supports them.
        # A granted origin also receives the first-party identity cookie (D38),
        # which is why that is tolerated here and asserted below.
        if cors:
            headers.pop("Access-Control-Allow-Origin", None)
            headers.pop("Access-Control-Allow-Methods", None)
            headers.pop("Access-Control-Allow-Headers", None)
            headers.pop("Access-Control-Max-Age", None)
            headers.pop("Access-Control-Allow-Credentials", None)
            headers.pop("Vary", None)
            headers.pop("Set-Cookie", None)
        self.assertEqual(headers, {})

    def test_granted_origin_sets_identity_cookie(self):
        """The receiver hands out a first-party id the SDK can read back."""
        conn = _Conn()
        conn.key_row = (1, 1)
        conn.origins = ["https://shop.example.com"]
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        merged = {**hdrs, "Origin": "https://shop.example.com"}
        resp = self.client.post("/api/v2/ev", data=payload, headers=merged)

        joined = " ".join(resp.headers.getlist("Set-Cookie"))
        self.assertIn("_pt_id=", joined)
        self.assertIn("Secure", joined)
        self.assertIn("SameSite=Lax", joined)
        # HttpOnly must stay off: the SDK reads this cookie on the page.
        self.assertNotIn("HttpOnly", joined)

    def test_cookie_domain_comes_from_the_request_host(self):
        """Scoped to the registrable domain so a sibling subdomain shares it."""
        self.assertEqual(
            passenger_wsgi._registrable_domain("my.herbsworld.net"),
            ".herbsworld.net")
        self.assertEqual(
            passenger_wsgi._registrable_domain("track.herbsworld.net"),
            ".herbsworld.net")
        # A bare registrable domain has no parent to scope to.
        self.assertIsNone(passenger_wsgi._registrable_domain("herbsworld.net"))
        # An IP cannot carry a domain cookie.
        self.assertIsNone(passenger_wsgi._registrable_domain("127.0.0.1"))
        # The override wins, for the multi-part suffixes the guess gets wrong.
        with patch.dict(os.environ,
                        {"PYTRACKING_COOKIE_DOMAIN": ".herbsworld.net"}):
            self.assertEqual(
                passenger_wsgi._registrable_domain("localhost"),
                ".herbsworld.net")

    def test_rejected_origin_sets_no_cookie(self):
        """A refused request must not be handed any state at all."""
        conn = _Conn()
        conn.key_row = (1, 1)
        conn.origins = ["https://shop.example.com"]
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        merged = {**hdrs, "Origin": "https://evil.example.net"}
        resp = self.client.post("/api/v2/ev", data=payload, headers=merged)
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(resp.headers.getlist("Set-Cookie"), [])

    def test_204_carries_content_length(self):
        resp = self.client.post("/api/v2/ev", json={})
        self.assertEqual(resp.headers.get("Content-Length"), "0")

    def test_no_content_helper_sets_content_length(self):
        """Werkzeug strips Content-Length on 204; the host then answers 500."""
        resp = passenger_wsgi.application.test_client().get("/diag/no-content")
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(resp.headers.get("Content-Length"), "0")
        self.assertEqual(resp.data, b"")

    def test_successful_event_returns_bare_204(self):
        conn = _Conn()
        conn.key_row = (1, 1)
        conn.origins = ["https://shop.example.com"]
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        merged = {**hdrs, "Origin": "https://shop.example.com"}
        self._assert_bare_204(
            self.client.post("/api/v2/ev", data=payload, headers=merged),
            cors=True)

    def test_duplicate_returns_bare_204(self):
        db = _UniqueDb(origins=["https://shop.example.com"])
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=db)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        merged = {**hdrs, "Origin": "https://shop.example.com"}
        self.client.post("/api/v2/ev", data=payload, headers=merged)
        self._assert_bare_204(
            self.client.post("/api/v2/ev", data=payload, headers=merged),
            cors=True)

    def test_unknown_key_returns_bare_204(self):
        conn = _Conn()  # key_row None -> unknown
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        self._assert_bare_204(self.client.post("/api/v2/ev", data=payload, headers=hdrs))

    def test_inactive_key_returns_bare_204(self):
        conn = _Conn()
        conn.key_row = (99, False)
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        self._assert_bare_204(self.client.post("/api/v2/ev", data=payload, headers=hdrs))

    def test_bad_origin_returns_bare_204(self):
        conn = _Conn()
        conn.key_row = (1, 1)
        conn.origins = ["https://allowed.example.com"]
        p = patch.object(passenger_wsgi.pymysql, "connect", return_value=conn)
        p.start()
        self.addCleanup(p.stop)
        payload, hdrs = _valid_body()
        merged = {**hdrs, "Origin": "https://evil.example.com"}
        self._assert_bare_204(self.client.post("/api/v2/ev", data=payload, headers=merged))

    def test_missing_key_returns_bare_204(self):
        self._assert_bare_204(self.client.post("/api/v2/ev", json={}))


# ---------------------------------------------------------------------------
# CORS preflight (Phase 2: the SDK posts cross-origin)
# ---------------------------------------------------------------------------

class CorsTests(unittest.TestCase):

    ORIGIN = "http://localhost:8000"

    def setUp(self):
        self.client = passenger_wsgi.application.test_client()
        self.env_patch = patch.dict(os.environ, DB_ENV)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def _conn(self, registered=True):
        conn = _Conn()
        conn.origins = [self.ORIGIN] if registered else ["https://other.example"]
        return conn

    def _patch_conn(self, conn):
        patcher = patch.object(passenger_wsgi.pymysql, "connect",
                               return_value=conn)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_preflight_grants_registered_origin(self):
        self._patch_conn(self._conn(registered=True))
        resp = self.client.options(
            "/api/v2/ev",
            headers={
                "Origin": self.ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(resp.headers.get("Access-Control-Allow-Origin"), self.ORIGIN)
        self.assertIn("POST", resp.headers.get("Access-Control-Allow-Methods", ""))
        self.assertIn("OPTIONS", resp.headers.get("Access-Control-Allow-Methods", ""))
        self.assertIn("Content-Type",
                      resp.headers.get("Access-Control-Allow-Headers", ""))
        # D21: the framing must survive the CORS headers.
        self.assertEqual(resp.headers.get("Content-Length"), "0")
        self.assertEqual(resp.data, b"")

    def test_preflight_denies_unregistered_origin(self):
        self._patch_conn(self._conn(registered=False))
        resp = self.client.options(
            "/api/v2/ev",
            headers={"Origin": self.ORIGIN,
                     "Access-Control-Request-Method": "POST"},
        )
        self.assertEqual(resp.status_code, 204)
        self.assertIsNone(resp.headers.get("Access-Control-Allow-Origin"))
        self.assertEqual(resp.headers.get("Content-Length"), "0")

    def test_preflight_without_origin_grants_nothing(self):
        self._patch_conn(self._conn(registered=True))
        resp = self.client.options("/api/v2/ev")
        self.assertEqual(resp.status_code, 204)
        self.assertIsNone(resp.headers.get("Access-Control-Allow-Origin"))

    def test_preflight_fails_closed_on_db_error(self):
        patcher = patch.object(passenger_wsgi.pymysql, "connect",
                               side_effect=RuntimeError("db down"))
        patcher.start()
        self.addCleanup(patcher.stop)
        resp = self.client.options(
            "/api/v2/ev", headers={"Origin": self.ORIGIN})
        self.assertEqual(resp.status_code, 204)
        self.assertIsNone(resp.headers.get("Access-Control-Allow-Origin"))

    def test_post_success_echoes_origin(self):
        conn = self._conn(registered=True)
        conn.key_row = (1, 1)
        self._patch_conn(conn)
        resp = self.client.post(
            "/api/v2/ev",
            json={"wk": "valid-key", "event_id": "e1", "name": "page_view"},
            headers={"Origin": self.ORIGIN},
        )
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(resp.headers.get("Access-Control-Allow-Origin"), self.ORIGIN)
        self.assertEqual(resp.headers.get("Content-Length"), "0")
        self.assertEqual(len(conn.events), 1)

    def test_post_bad_origin_grants_nothing(self):
        conn = self._conn(registered=False)
        conn.key_row = (1, 1)
        self._patch_conn(conn)
        resp = self.client.post(
            "/api/v2/ev",
            json={"wk": "valid-key", "event_id": "e1", "name": "page_view"},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(resp.status_code, 204)
        self.assertIsNone(resp.headers.get("Access-Control-Allow-Origin"))
        self.assertEqual(conn.events, [])


# ---------------------------------------------------------------------------
# Beacon bodies: sendBeacon(string) arrives as text/plain
# ---------------------------------------------------------------------------

class BeaconBodyTests(unittest.TestCase):

    ORIGIN = "https://shop.example.com"

    def setUp(self):
        self.client = passenger_wsgi.application.test_client()
        self.env_patch = patch.dict(os.environ, DB_ENV)
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def _patch_conn(self, key_row=(1, 1), origins=None):
        conn = _Conn()
        conn.key_row = key_row
        conn.origins = origins if origins is not None else [self.ORIGIN]
        patcher = patch.object(passenger_wsgi.pymysql, "connect",
                               return_value=conn)
        patcher.start()
        self.addCleanup(patcher.stop)
        return conn

    def test_text_plain_json_is_accepted(self):
        """sendBeacon(string) sends text/plain; the receiver must still parse."""
        conn = self._patch_conn()
        body = json.dumps({"wk": "valid-key", "event_id": "b1",
                           "name": "purchase"})
        resp = self.client.post(
            "/api/v2/ev",
            data=body,
            content_type="text/plain;charset=UTF-8",
            headers={"Origin": self.ORIGIN},
        )
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(len(conn.events), 1)
        self.assertEqual(resp.headers.get("Access-Control-Allow-Origin"),
                         self.ORIGIN)

    def test_text_plain_garbage_is_400(self):
        self._patch_conn()
        resp = self.client.post(
            "/api/v2/ev",
            data="not json at all",
            content_type="text/plain;charset=UTF-8",
            headers={"Origin": self.ORIGIN},
        )
        self.assertEqual(resp.status_code, 400)

    def test_json_content_type_still_works(self):
        conn = self._patch_conn()
        resp = self.client.post(
            "/api/v2/ev",
            json={"wk": "valid-key", "event_id": "b2", "name": "checkout"},
            headers={"Origin": self.ORIGIN},
        )
        self.assertEqual(resp.status_code, 204)
        self.assertEqual(len(conn.events), 1)

    def test_oversize_text_plain_is_413(self):
        self._patch_conn()
        body = '{"wk":"v","event_id":"e","name":"n","pad":"' + ("z" * 20000) + '"}'
        resp = self.client.post(
            "/api/v2/ev",
            data=body,
            content_type="text/plain",
            headers={"Origin": self.ORIGIN},
        )
        self.assertEqual(resp.status_code, 413)


if __name__ == "__main__":
    unittest.main()

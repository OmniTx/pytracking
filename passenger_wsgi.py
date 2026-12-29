# SPDX-License-Identifier: Apache-2.0
"""pytracking receiver: tenant resolution, origin or signature validation,
deduplication, consent handling, and client-IP capture.

All secrets are read from environment variables; none are stored in code.
"""

import hashlib
import hmac
import json
import os
import platform
import secrets
import sys
import time

import pymysql
from flask import Flask, Response, jsonify, redirect, request

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from tracker import tz  # noqa: E402
from tracker.env import load_env  # noqa: E402
from tracker.forwarder import (  # noqa: E402
    flush_connection_sync,
    instant_forwarding_mode,
    trigger_instant_flush,
)

load_env()

application = Flask(__name__)


# Session signing and the admin UI. Imported here rather than at module scope
# so the receiver's routes are registered before the blueprint's, and a failure
# in the admin import cannot take the public receiver down.
def _register_admin(app):
    from tracker.admin import bp as admin_bp

    app.config.setdefault(
        "SESSION_COOKIE_NAME", "pytracking_admin")
    app.config.setdefault("SESSION_COOKIE_HTTPONLY", True)
    app.config.setdefault("SESSION_COOKIE_SAMESITE", "Lax")
    secure_cookies = os.environ.get("PYTRACKING_INSECURE_COOKIES") != "1"
    app.config.setdefault("SESSION_COOKIE_SECURE", secure_cookies)
    app.secret_key = os.environ.get("PYTRACKING_SESSION_SECRET") or "unset-" + (
        "0" * 32)
    app.register_blueprint(admin_bp)


try:
    _register_admin(application)
except Exception as _admin_error:  # pragma: no cover - guarded at startup
    # Leave a marker the landing page can surface instead of crashing.
    application.config["ADMIN_IMPORT_ERROR"] = repr(_admin_error)

BUILD_MARKER = "pytracking"

# Validation limits
MAX_BODY_BYTES = 16384  # 16 KB
MAX_WEBHOOK_BYTES = 262144  # 256 KB
MAX_EVENT_ID_LEN = 64
MAX_NAME_LEN = 64
MAX_USER_AGENT_LEN = 255

_WORKER_DB = None


def _open_db():
    """Return a MySQL connection, reusing a worker-local one in production."""
    global _WORKER_DB
    if application.config.get("TESTING") or hasattr(pymysql.connect, "mock_calls"):
        return pymysql.connect(
            host=os.environ["DB_HOST"],
            database=os.environ["DB_NAME"],
            user=os.environ["DB_USER"],
            password=os.environ["DB_PASSWORD"],
            connect_timeout=5,
            charset="utf8mb4",
            init_command=tz.mysql_init_command(),
        ), False

    if _WORKER_DB is not None and getattr(_WORKER_DB, "open", False):
        try:
            _WORKER_DB.ping(reconnect=True)
            return _WORKER_DB, True
        except Exception:
            try:
                _WORKER_DB.close()
            except Exception:
                pass
            _WORKER_DB = None

    _WORKER_DB = pymysql.connect(
        host=os.environ["DB_HOST"],
        database=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        connect_timeout=5,
        charset="utf8mb4",
        init_command=tz.mysql_init_command(),
    )
    return _WORKER_DB, True


def _release_db(connection, pooled, failed=False):
    global _WORKER_DB
    if connection is None:
        return
    if pooled:
        if failed:
            try:
                connection.rollback()
            except Exception:
                try:
                    connection.close()
                except Exception:
                    pass
                _WORKER_DB = None
        return
    if getattr(connection, "open", False):
        connection.close()


def _open_fresh_db():
    """Short-lived standalone DB connection for background forwarding."""
    return pymysql.connect(
        host=os.environ["DB_HOST"],
        database=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        connect_timeout=5,
        charset="utf8mb4",
        init_command=tz.mysql_init_command(),
    )


def _schedule_instant_flush(connection=None, event_row_id=None):
    """Flush pending deliveries right after commit without failing the 204.

    *event_row_id* scopes the inline pass's materialisation to the event
    just inserted. The async path stays global: its single-flight worker
    coalesces concurrent events, so scoping it to one would strand the
    others until cron.
    """
    if application.config.get("TESTING") or hasattr(pymysql.connect, "mock_calls"):
        return False

    mode = instant_forwarding_mode()
    if mode == "off":
        return False

    def _on_err(_exc):
        if os.environ.get("PYTRACKING_DEBUG") == "1":
            _log_traceback()

    if mode == "inline" and connection is not None:
        return flush_connection_sync(connection, batch=10, debug_logger=_on_err,
                                     event_row_id=event_row_id)

    return trigger_instant_flush(_open_fresh_db, debug_logger=_on_err)


def _enrich_geo_from_headers(payload, headers, environ=None):
    """Populate geo fields in ``user_data`` from proxy/server headers when absent."""
    env = environ or {}
    country = (
        headers.get("CF-IPCountry")
        or headers.get("CloudFront-Viewer-Country")
        or headers.get("X-Vercel-IP-Country")
        or headers.get("X-Country-Code")
        or env.get("GEOIP_COUNTRY_CODE")
        or ""
    ).strip().lower()
    city = (
        headers.get("CF-IPCity")
        or headers.get("X-Vercel-IP-City")
        or env.get("GEOIP_CITY")
        or ""
    ).strip().lower()
    region = (
        headers.get("CF-Region")
        or headers.get("CF-Region-Code")
        or headers.get("X-Vercel-IP-Country-Region")
        or env.get("GEOIP_REGION_NAME")
        or env.get("GEOIP_REGION")
        or ""
    ).strip().lower()
    if not (country or city or region):
        return
    user_data = payload.get("user_data")
    if not isinstance(user_data, dict):
        user_data = {}
        payload["user_data"] = user_data
    if country and len(country) == 2 and country != "xx" and not user_data.get("country"):
        user_data["country"] = country
    if city and not user_data.get("ct"):
        user_data["ct"] = city[:64]
    if region and not user_data.get("st"):
        user_data["st"] = region[:64]

# CORS: how long a browser may cache a successful preflight, in seconds.
CORS_MAX_AGE = 600

# Server-to-server callers sign ``timestamp + "." + body``; allow this much
# clock skew in either direction before rejecting the request.
SERVER_SIGNATURE_WINDOW = 300

# The first-party cookie the receiver sets. Scoped to the registrable domain so
# a sibling subdomain (e.g. shop.example.com) can read it as first-party state.
IDENTITY_COOKIE = "_pt_id"
IDENTITY_COOKIE_MAX_AGE = 63072000  # 2 years, in seconds


def _log_note(message):
    """Append a one-line note to pytracking-debug.log beside this file.

    Only called when PYTRACKING_DEBUG=1. Reject reasons never reach the client
    (every failure is a silent 204), so without this there is no way to tell a
    bad signature from a clock-skew problem.
    """
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "pytracking-debug.log")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("--- {0} ---\n{1}\n".format(
                tz.now_str(), message))
    except Exception:
        pass


def _log_traceback():
    """Append the current traceback to pytracking-debug.log beside this file."""
    import traceback

    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "pytracking-debug.log")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("--- {0} ---\n".format(
                tz.now_str()))
            traceback.print_exc(file=handle)
    except Exception:
        pass


class _NoContentResponse(Response):
    """A 204 that carries ``Content-Length: 0``.

    Werkzeug strips Content-Length from 204 (RFC 7230), and some proxies
    (such as LiteSpeed) reject a 204 without it. Re-adding the header after
    Werkzeug's own processing ensures compatibility without changing the status
    code or body.
    """

    def get_wsgi_headers(self, environ):
        headers = super().get_wsgi_headers(environ)
        headers["Content-Length"] = "0"
        return headers


def _no_content():
    """A 204 with no body, no tracking headers, and Content-Length: 0."""
    response = _NoContentResponse(status=204)
    response.headers.pop("Content-Type", None)
    return response


def _ip_salt():
    """Return the HMAC salt from the ``PYTRACKING_IP_SALT`` environment variable."""
    salt = os.environ.get("PYTRACKING_IP_SALT")
    if not salt:
        raise RuntimeError(
            "PYTRACKING_IP_SALT environment variable is not set. "
            "Generate one with ``python -c 'import secrets; print(secrets.token_hex(32))'``"
        )
    return salt.encode("utf-8")


def hash_client_ip(remote_addr):
    """Return an HMAC-SHA256 hex digest of *remote_addr* (64 chars).

    Never stores or echoes the raw address.
    """
    return hmac.new(
        _ip_salt(),
        remote_addr.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _insert_event(connection, tenant_id, event_id, name, payload_json,
                  consent_state, client_ip_hash, user_agent, source_origin,
                  client_ip=None, consent_signals=None):
    """Insert a single event row. Returns the new row id, or None.

    Raises pymysql.err.IntegrityError on a duplicate (tenant_id, event_id).
    All other exceptions are reraised.
    """
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO events "
            "(tenant_id, event_id, name, received_at, payload_json, "
            " consent_state, client_ip_hash, user_agent, source_origin, "
            " client_ip, consent_signals) "
            "VALUES (%s, %s, %s, NOW(), %s, %s, %s, %s, %s, %s, %s)",
            (
                tenant_id,
                event_id,
                name,
                payload_json,
                consent_state,
                client_ip_hash,
                user_agent,
                source_origin,
                client_ip,
                consent_signals,
            ),
        )
        # None (driver without lastrowid) makes the inline flush fall back
        # to the global materialise, exactly as before.
        return getattr(cursor, "lastrowid", None) or None


#: Consent Mode v2 signal names, and the only values each may take.
CONSENT_SIGNALS = ("ad_storage", "ad_user_data", "ad_personalization",
                   "analytics_storage")


def _parse_consent_signals(body):
    """Return validated consent signals as JSON text, or None.

    Anything unrecognised is dropped rather than stored: a typo must not look
    like a signal and silently withhold data.
    """
    raw = body.get("consent")
    if not isinstance(raw, dict):
        return None
    signals = {}
    for name in CONSENT_SIGNALS:
        value = raw.get(name)
        if value in ("granted", "denied"):
            signals[name] = value
    if not signals:
        return None
    return json.dumps(signals, separators=(",", ":"))


class UnknownWriteKey(Exception):
    """Raised when a write key does not resolve to a tenant."""


def _find_tenant_by_write_key(conn, write_key):
    """Resolve *write_key* to ``(tenant_id, active, kind, server_secret)``.

    Raises :class:`UnknownWriteKey` when the key matches nothing. Older rows
    predate the ``kind`` column, so a missing value reads as ``'browser'``:
    the strict behaviour either way. A disabled tenant folds into
    ``active=False``, so its keys reject exactly like an inactive key.
    """
    with conn.cursor() as cursor:
        cursor.execute(
            "SELECT k.tenant_id, (k.active AND EXISTS "
            "(SELECT 1 FROM tenants t WHERE t.id = k.tenant_id "
            "AND t.status = 'active')), k.kind, k.server_secret "
            "FROM tenant_keys k WHERE k.write_key = %s LIMIT 1",
            (write_key,),
        )
        row = cursor.fetchone()
    if row is None:
        raise UnknownWriteKey(write_key)
    kind = row[2] or "browser"
    return row[0], bool(row[1]), kind, row[3]


def _find_tenant_for_receiver(conn, write_key, origin):
    """Resolve *write_key* and check *origin* in a single query.

    Returns ``(tenant_id, active, kind, server_secret, origin_allowed)`` and
    raises :class:`UnknownWriteKey` exactly like
    :func:`_find_tenant_by_write_key`. Folding the allowlist check in saves
    the receiver's second round trip on every browser event.

    ``EXISTS`` is load-bearing: it tests the origin against *every* row the
    tenant allowlisted. A plain ``LEFT JOIN tenant_origins`` with
    ``fetchone()`` would only see whichever origin row came back first and
    would reject a valid origin that was not that row.

    ``BINARY`` is load-bearing too. ``tenant_origins`` uses a
    case-insensitive collation, so a plain ``origin = %s`` would accept case
    variants (and trailing-space variants) that the old Python-side
    ``origin in allowed`` check rejected. The binary comparison keeps the
    match byte-exact. A missing Origin (``None``) never matches, and a
    tenant with no configured origins matches nothing: fail closed, as
    before. Server keys ignore the flag and authenticate by signature.
    A disabled tenant folds into ``active=False`` (silent 204, exactly
    like an inactive key), in the same single query.
    """
    with conn.cursor() as cursor:
        cursor.execute(
            "SELECT k.tenant_id, (k.active AND EXISTS "
            "(SELECT 1 FROM tenants t WHERE t.id = k.tenant_id "
            "AND t.status = 'active')), k.kind, k.server_secret, "
            "EXISTS (SELECT 1 FROM tenant_origins o "
            "WHERE o.tenant_id = k.tenant_id AND o.origin = BINARY %s) "
            "FROM tenant_keys k WHERE k.write_key = %s LIMIT 1",
            (origin, write_key),
        )
        row = cursor.fetchone()
    if row is None:
        raise UnknownWriteKey(write_key)
    kind = row[2] or "browser"
    return row[0], bool(row[1]), kind, row[3], bool(row[4])


def _server_key_valid(secret, body, signature, timestamp):
    """Verify an HMAC-SHA256 signature from a server-to-server caller.

    A server key cannot present an ``Origin`` header, so it proves itself with
    ``sha256_hmac(secret, timestamp + "." + raw_body)`` instead. The timestamp
    is part of the signed text so a captured request cannot be replayed later;
    a five-minute window is allowed for clock skew.

    Returns ``(ok, reason)``. *reason* is for debug logging only and is never
    returned to the caller, who always gets a silent 204.
    """
    if not secret:
        return False, "server key has no secret"
    if not signature or not timestamp:
        return False, "missing X-PT-Signature or X-PT-Timestamp"
    try:
        sent_at = int(timestamp)
    except (TypeError, ValueError):
        return False, "unparseable timestamp"
    if abs(int(time.time()) - sent_at) > SERVER_SIGNATURE_WINDOW:
        return False, "timestamp outside the allowed window"

    signed = "{0}.{1}".format(timestamp, body).encode("utf-8")
    expected = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature.strip().lower()):
        return False, "signature mismatch"
    return True, "ok"


def _origin_registered(conn, origin):
    """True when *origin* belongs to any tenant.

    A preflight carries no request body, so there is no write key to resolve a
    tenant from. The browser only needs to know whether this origin may speak
    to us at all; the POST itself still enforces the tenant-specific match.
    """
    with conn.cursor() as cursor:
        cursor.execute(
            "SELECT 1 FROM tenant_origins WHERE origin = %s LIMIT 1",
            (origin,),
        )
        return cursor.fetchone() is not None


def _apply_cors(response, origin):
    """Echo *origin* in Access-Control-Allow-Origin, plus methods and headers.

    Only call this once the origin is known to be legitimate: the header is the
    grant, and reflecting an unknown origin would let any page post.
    """
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        response.headers["Access-Control-Max-Age"] = str(CORS_MAX_AGE)
        # Required so the browser sends and stores the first-party identity
        # cookie on a cross-subdomain request. Safe to grant: the origin is
        # already proven to belong to this tenant, and the value echoed is
        # that exact origin, never "*".
        response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Vary"] = "Origin"
    return response


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------


@application.route("/api/v2/ev", methods=["POST", "OPTIONS"])
@application.route("/c/ev", methods=["POST", "OPTIONS"])
def receive_event():
    """Event receiver endpoint.

    Order matters: size and shape checks first, then tenant resolution.

        0. OPTIONS preflight: grant CORS only to registered origins.
        1. Reject bodies over 16 KB with 413.
        2. Parse JSON; reject malformed with 400.
        3. Missing/malformed/unknown/inactive write key -> silent 204.
        4. Require event_id (str <= 64) and name (str <= 64), else 400.
        5. Origin (or HMAC signature for server keys) must validate, else silent 204.
        6. Insert row; dedupe on (tenant_id, event_id) -> 204 on conflict.
        7. Always return 204 with no body and no tracking headers.
    """

    # --- 0. CORS preflight ---------------------------------------------------
    # Browsers send OPTIONS before a cross-origin POST with a JSON body. There
    # is no request body here, so the write key cannot be resolved; grant only
    # when the origin is registered for some tenant. The POST below still
    # enforces the tenant-specific match.
    if request.method == "OPTIONS":
        origin = request.headers.get("Origin")
        if not origin:
            return _no_content()
        connection = None
        pooled = False
        failed = False
        try:
            connection, pooled = _open_db()
            if _origin_registered(connection, origin):
                return _apply_cors(_no_content(), origin)
        except Exception:
            failed = True
            if os.environ.get("PYTRACKING_DEBUG") == "1":
                _log_traceback()
        finally:
            _release_db(connection, pooled, failed=failed)
        # Unregistered origin: no CORS headers, so the browser blocks the POST.
        return _no_content()

    # --- 1. Body size --------------------------------------------------------
    # Check size first: an oversize body is 413 regardless of its shape.
    # Use Content-Length when available; fall back to raw body byte length.
    content_length = request.content_length
    if content_length is None:
        content_length = len(request.get_data(cache=True))
    if content_length > MAX_BODY_BYTES:
        return Response(status=413)  # Request Entity Too Large

    # --- 2. Parse JSON -------------------------------------------------------
    # Parsed from the raw body rather than request.get_json(), because
    # navigator.sendBeacon(string) sends Content-Type: text/plain;charset=UTF-8
    # and get_json() refuses to parse that. Malformed JSON is still a 400.
    try:
        body = json.loads(request.get_data(as_text=True))
    except Exception:
        body = None
    if not isinstance(body, dict):
        return jsonify({"error": "invalid request body"}), 400

    # --- 3. Write key: missing, malformed, unknown, or inactive all get a
    #        silent 204 so clients cannot probe key validity. ---------------
    wk = body.get("wk")
    if not isinstance(wk, str) or not wk:
        return _no_content()

    # --- 4. Required event fields (400 on missing/invalid) ------------------
    event_id = body.get("event_id")
    if event_id is None:
        return jsonify({"error": "missing field: event_id"}), 400
    if not isinstance(event_id, str) or len(event_id) > MAX_EVENT_ID_LEN:
        return jsonify({"error": "invalid field: event_id"}), 400

    name = body.get("name")
    if name is None:
        return jsonify({"error": "missing field: name"}), 400
    if not isinstance(name, str) or len(name) > MAX_NAME_LEN:
        return jsonify({"error": "invalid field: name"}), 400

    # --- 5. Resolve write key & validate -------------------------------------
    connection = None
    pooled = False
    failed = False
    # Set only once the origin is proven legitimate for this tenant; the CORS
    # grant is applied after the try block so every exit path is covered.
    cors_origin = None
    try:
        connection, pooled = _open_db()

        # One query resolves the key and, for a browser caller, whether this
        # Origin is on the tenant's allowlist (see _find_tenant_for_receiver).
        origin_header = request.headers.get("Origin")
        (tenant_id, active, key_kind, server_secret,
         origin_allowed) = _find_tenant_for_receiver(
            connection, wk, origin_header)
        if not active:
            # Key exists but is inactive → silent reject.
            return _no_content()

        # --- 5. Authenticate caller --------------------------------------------
        # A browser key proves itself with an Origin the tenant allowlisted; a
        # server key has no Origin, so it signs the body instead. Both fail to
        # a silent 204, so a caller cannot tell which check rejected it.
        raw_body = request.get_data(as_text=True)

        if key_kind == "server":
            signed_ok, reason = _server_key_valid(
                server_secret,
                raw_body,
                request.headers.get("X-PT-Signature"),
                request.headers.get("X-PT-Timestamp"),
            )
            if not signed_ok:
                if os.environ.get("PYTRACKING_DEBUG") == "1":
                    _log_note("server key rejected: " + reason)
                return _no_content()
            # A server call has no browser origin; record where it came from
            # without pretending it is an allowlisted one.
            source_origin = "server"
            cors_origin = None
        else:
            # Fail closed: the Origin must be in the tenant's allow-list. No
            # configured origins means nothing can match → silent reject.
            if not origin_allowed:
                return _no_content()
            # The origin is legitimate for this tenant, so a cross-origin fetch
            # caller may read the response. Only granted from here on.
            cors_origin = origin_header
            source_origin = (origin_header or "").strip()

        # --- 6. Build & insert -------------------------------------------------
        client_ip = request.remote_addr or "0.0.0.0"
        if key_kind == "server":
            ud = body.get("user_data") if isinstance(body.get("user_data"), dict) else {}
            supplied_ip = body.get("client_ip") or ud.get("client_ip_address")
            if isinstance(supplied_ip, str) and 3 <= len(supplied_ip.strip()) <= 45:
                client_ip = supplied_ip.strip()
        client_ip_hash = hash_client_ip(client_ip)

        user_agent = (request.headers.get("User-Agent") or "")[:MAX_USER_AGENT_LEN]

        # Persist the payload with the write key removed: the key is a secret
        # and must not be stored in every event row.
        stored_payload = {k: v for k, v in body.items() if k != "wk"}
        _enrich_geo_from_headers(stored_payload, request.headers, request.environ)
        payload_json = json.dumps(stored_payload, separators=(",", ":"))

        consent_state = body.get("consent_state")
        if isinstance(consent_state, bool):
            consent_state = 1 if consent_state else 0
        elif consent_state not in (None, 0, 1):
            consent_state = None
        consent_signals = _parse_consent_signals(body)

        event_row_id = _insert_event(
            connection,
            tenant_id,
            event_id,
            name,
            payload_json,
            consent_state,
            client_ip_hash,
            user_agent,
            source_origin,
            client_ip=client_ip,
            consent_signals=consent_signals,
        )
        connection.commit()
        _schedule_instant_flush(connection, event_row_id)

    except pymysql.err.IntegrityError:
        # Duplicate (tenant_id, event_id) → treat as success.
        pass
    except UnknownWriteKey:
        # Unknown write key → silent reject, do not reveal key validity.
        pass
    except Exception:
        failed = True
        # Unexpected failure. With PYTRACKING_DEBUG=1 the traceback is written
        # next to the app, because Passenger may not capture stderr here and
        # an HTTP 500 alone gives no way to tell what happened.
        if os.environ.get("PYTRACKING_DEBUG") == "1":
            _log_traceback()
            return _no_content()
        raise
    finally:
        _release_db(connection, pooled, failed=failed)

    response = _no_content()
    if cors_origin:
        _apply_cors(response, cors_origin)
        # Set the first-party identity cookie only for a browser caller whose
        # origin was proven. A server key must not set cookies: it is not
        # talking on behalf of a browser, and the response is not read by one.
        _set_identity_cookie(response, body)
    return response


def _set_identity_cookie(response, body):
    """Set or refresh the cross-subdomain first-party identity cookie.

    Scoped to the registrable domain so a sibling subdomain reads the same
    value, which keeps it first-party. Refreshing Max-Age on each hit counters
    browser 7-day JS cookie caps while keeping ``HttpOnly=False`` so the SDK
    can read it back.
    """
    existing = request.cookies.get(IDENTITY_COOKIE)
    if existing and existing.isalnum() and len(existing) <= 64:
        value = existing
    else:
        value = body.get("client_id")
        if not isinstance(value, str) or not value.isalnum() or len(value) > 64:
            value = secrets.token_hex(16)
    parent = _registrable_domain(request.host)
    response.set_cookie(
        IDENTITY_COOKIE,
        value,
        max_age=IDENTITY_COOKIE_MAX_AGE,
        domain=parent,
        path="/",
        secure=(os.environ.get("PYTRACKING_INSECURE_COOKIES") != "1"),
        httponly=False,  # the SDK reads it to reuse the same id
        samesite="Lax",
    )


def _registrable_domain(host):
    """Return ``.example.com`` for ``www.example.com``, or None for a bare host.

    Deliberately simple: it takes the last two labels. That works for standard
    domains (e.g. ``example.com``) and not for multi-part suffixes like
    ``co.uk``, where browsers reject setting a cookie on ``.co.uk``. Set
    ``PYTRACKING_COOKIE_DOMAIN`` explicitly when needed.
    """
    override = os.environ.get("PYTRACKING_COOKIE_DOMAIN")
    if override:
        return override
    if not host or host.replace(".", "").isdigit():
        return None  # bare IP: a domain cookie is meaningless
    labels = host.split(".")
    if len(labels) < 3:
        return None  # already a bare registrable domain
    return "." + ".".join(labels[-2:])


@application.route("/api/v2/wh/<provider>", methods=["POST"])
@application.route("/c/wh/<provider>", methods=["POST"])
def receive_webhook(provider):
    """Receive and normalise signed commerce/CRM webhooks (Shopify, Woo, Stripe)."""
    from tracker import webhooks

    if provider not in webhooks.SUPPORTED_PROVIDERS:
        return _no_content()

    raw_bytes = request.get_data(cache=True)
    if len(raw_bytes) > MAX_WEBHOOK_BYTES:
        return Response(status=413)

    wk = (request.args.get("wk") or request.headers.get("X-PT-Key") or "").strip()
    if not wk:
        return _no_content()

    try:
        body = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return jsonify({"error": "invalid request body"}), 400
    if not isinstance(body, dict):
        return jsonify({"error": "invalid request body"}), 400

    connection = None
    pooled = False
    failed = False
    try:
        connection, pooled = _open_db()
        tenant_id, active, key_kind, server_secret = _find_tenant_by_write_key(
            connection, wk)
        if not active or key_kind != "server":
            return _no_content()

        ok, reason = webhooks.verify_signature(
            provider, server_secret, raw_bytes, request.headers)
        if not ok:
            if os.environ.get("PYTRACKING_DEBUG") == "1":
                _log_note("webhook {0} rejected: {1}".format(provider, reason))
            return _no_content()

        normalised = webhooks.normalize_webhook(provider, body, request.headers)
        if not normalised:
            return _no_content()

        client_ip = request.remote_addr or "0.0.0.0"
        client_ip_hash = hash_client_ip(client_ip)
        user_agent = (request.headers.get("User-Agent") or "")[:MAX_USER_AGENT_LEN]
        payload_json = json.dumps(normalised["payload"], separators=(",", ":"))

        event_row_id = _insert_event(
            connection,
            tenant_id,
            normalised["event_id"],
            normalised["name"],
            payload_json,
            1,
            client_ip_hash,
            user_agent,
            "webhook:" + provider,
            client_ip=client_ip,
            consent_signals=None,
        )
        connection.commit()
        _schedule_instant_flush(connection, event_row_id)
    except pymysql.err.IntegrityError:
        pass
    except UnknownWriteKey:
        pass
    except Exception:
        failed = True
        if os.environ.get("PYTRACKING_DEBUG") == "1":
            _log_traceback()
            return _no_content()
        raise
    finally:
        _release_db(connection, pooled, failed=failed)

    return _no_content()


@application.get("/sdk.js")
@application.get("/m/sdk.js")
def stealth_sdk():
    """Serve the browser SDK from ad-blocker-resistant first-party paths.

    The SDK is a static file served verbatim: no per-tenant data is
    interpolated, so one strong ETag (SHA-256 of the exact bytes) is
    correct for every caller. Cache-Control is unchanged; the ETag only
    lets a revalidation after max-age expiry answer 304 with no body
    instead of resending the whole script.
    """
    sdk_path = os.path.join(_HERE, "static", "pytracking.js")
    with open(sdk_path, "rb") as handle:
        content = handle.read()
    resp = Response(content, mimetype="application/javascript; charset=utf-8")
    resp.headers["Cache-Control"] = "public, max-age=3600"
    resp.set_etag(hashlib.sha256(content).hexdigest())
    # Handles If-None-Match (exact, weak, list, and *) for GET/HEAD.
    return resp.make_conditional(request)


def _register_custom_paths():
    """Register optional PYTRACKING_SDK_PATH and PYTRACKING_COLLECT_PATH aliases."""
    sdk_alias = (os.environ.get("PYTRACKING_SDK_PATH") or "").strip()
    if sdk_alias and sdk_alias.startswith("/") and sdk_alias not in ("/sdk.js", "/m/sdk.js"):
        application.add_url_rule(sdk_alias, endpoint="custom_sdk", view_func=stealth_sdk, methods=["GET"])
    collect_alias = (os.environ.get("PYTRACKING_COLLECT_PATH") or "").strip()
    if collect_alias and collect_alias.startswith("/") and collect_alias not in ("/api/v2/ev", "/c/ev"):
        application.add_url_rule(collect_alias, endpoint="custom_collect", view_func=receive_event, methods=["POST", "OPTIONS"])


_register_custom_paths()


@application.get("/healthz")
def healthz():
    return jsonify({"ok": True})


def _flask_version():
    """Return the installed Flask version without the deprecated attribute."""
    try:
        from importlib.metadata import version

        return version("flask")
    except Exception:
        return "unknown"


@application.get("/diag/status")
def diag_status():
    """Operator diagnostic page proving Flask & admin registration state.

    Deliberately reports only *whether* each secret is set, never its value.
    """
    env_names = [
        "DB_HOST",
        "DB_NAME",
        "DB_USER",
        "DB_PASSWORD",
        "PYTRACKING_IP_SALT",
        "PYTRACKING_SESSION_SECRET",
        "PYTRACKING_SECRET_KEY",
    ]
    env_rows = "".join(
        '<tr><td>{0}</td><td class="{1}">{2}</td></tr>'.format(
            name,
            "ok" if os.environ.get(name) else "missing",
            "set" if os.environ.get(name) else "MISSING",
        )
        for name in env_names
    )

    module_file = getattr(sys.modules.get(__name__), "__file__", "unknown")
    try:
        stat = os.stat(module_file)
        file_info = "{0} ({1} bytes, mtime {2})".format(
            module_file,
            stat.st_size,
            time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(stat.st_mtime)),
        )
    except OSError:
        file_info = "{0} (stat failed)".format(module_file)

    # The admin blueprint is registered defensively so a broken import cannot
    # take the public receiver down. That makes failures invisible unless they
    # are surfaced here: a missing /admin otherwise looks like a routing bug.
    admin_error = application.config.get("ADMIN_IMPORT_ERROR")
    admin_rules = [r for r in application.url_map.iter_rules()
                   if r.rule.startswith("/admin")]
    if admin_error:
        admin_status = ('<span class="missing">FAILED TO LOAD</span>'
                        '<br><code>{0}</code>'.format(admin_error))
    elif admin_rules:
        admin_status = '<span class="ok">registered ({0} routes)</span>'.format(
            len(admin_rules))
    else:
        admin_status = '<span class="missing">not registered</span>'

    # The process identity matters: an intermittent 500 usually means only some
    # Passenger workers are misconfigured, and the pid proves which one answered.
    worker = os.getpid()

    html = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>pytracking is running</title>
<style>
  body {{ font: 15px/1.6 -apple-system, Segoe UI, Roboto, sans-serif;
         margin: 0; padding: 2.5rem; color: #161616; background: #f4f4f4; }}
  h1 {{ margin: 0 0 .25rem; font-size: 1.5rem; }}
  .ok {{ color: #0f6b3f; font-weight: 600; }}
  .missing {{ color: #b32d0f; font-weight: 600; }}
  table {{ border-collapse: collapse; margin: .75rem 0 1.5rem; }}
  td {{ padding: .3rem 1.25rem .3rem 0; }}
  code {{ background: #e8e8e8; padding: .1rem .35rem; }}
  dt {{ font-weight: 600; margin-top: .6rem; }}
  dd {{ margin: 0 0 .2rem 0; }}
</style>
</head>
<body>
<h1>pytracking receiver is running</h1>
<p>Flask served this page, so Passenger is routing requests to Python.</p>
<table>
  <tr><td>Build marker</td><td><code>{marker}</code></td></tr>
  <tr><td>Python</td><td>{py}</td></tr>
  <tr><td>Flask</td><td>{flask_version}</td></tr>
  <tr><td>Executing file</td><td><code>{file_info}</code></td></tr>
  <tr><td>Worker pid</td><td><code>{worker}</code></td></tr>
  <tr><td>Admin</td><td>{admin_status}</td></tr>
</table>
<h2>Environment variables</h2>
<p>Values are never shown here &mdash; only whether each one is set.</p>
<table>{env_rows}</table>
<h2>Routes</h2>
<dl>
  <dt>GET /</dt><dd>this page</dd>
  <dt>GET /healthz</dt><dd><code>{{"ok": true}}</code></dd>
  <dt>POST /api/v2/ev</dt><dd>event receiver (204) &mdash; also aliased at <code>/c/ev</code></dd>
  <dt>POST /api/v2/wh/&lt;provider&gt;</dt><dd>webhook receiver (shopify, woocommerce, stripe, generic)</dd>
  <dt>GET /static/pytracking.js</dt><dd>browser SDK &mdash; also served at <code>/m/sdk.js</code></dd>
  <dt>GET /admin</dt><dd>admin console</dd>
  <dt>GET /diag/no-content</dt><dd>204 framing check</dd>
</dl>
</body>
</html>""".format(
        marker=BUILD_MARKER,
        py=platform.python_version(),
        flask_version=_flask_version(),
        file_info=file_info,
        worker=worker,
        admin_status=admin_status,
        env_rows=env_rows,
    )
    return Response(html, mimetype="text/html")


@application.get("/diag/no-content")
def diag_no_content():
    """Return a bare 204, to confirm the host proxy accepts our 204 framing."""
    return _no_content()


def _load_public_landing():
    from tracker import landing as landing_mod

    if (
        application.config.get("TESTING")
        or hasattr(pymysql.connect, "mock_calls")
        or not os.environ.get("DB_HOST")
    ):
        return dict(landing_mod.DEFAULT_LANDING)

    connection = None
    pooled = False
    failed = False
    try:
        connection, pooled = _open_db()
        return landing_mod.load_landing(connection)
    except Exception:
        failed = True
        return dict(landing_mod.DEFAULT_LANDING)
    finally:
        _release_db(connection, pooled, failed=failed)


@application.get("/")
def landing():
    """Serve the customizable public landing page (or redirect)."""
    from tracker import landing as landing_mod

    cfg = _load_public_landing()
    if cfg.get("mode") == "redirect" and cfg.get("redirect_url"):
        return redirect(cfg["redirect_url"], code=302)
    return Response(landing_mod.render_landing_html(cfg), mimetype="text/html")


if __name__ == "__main__":
    application.run()

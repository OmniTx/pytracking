# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Phase 6: match quality and server-side ingest

### Added

- **Server-to-server keys** (D36). A key now has a `kind`. A **server** key
  authenticates with `HMAC-SHA256(secret, timestamp + "." + body)` instead of an
  origin header, so PHP, a GTM server container or a webhook can post. The
  timestamp is inside the signed text and must be within five minutes, so a
  captured request cannot be replayed; comparison uses `compare_digest`. A
  server key with no secret is refused rather than skipping the check.
  Generated in admin → Settings alongside the browser key.
- **Consent Mode v2** (D37): `ad_storage`, `ad_user_data`, `ad_personalization`
  and `analytics_storage` are stored per event and gate per destination -
  `ad_user_data` for the ad platforms, `analytics_storage` for GA4. A missing
  signal still forwards.
- **A `suppressed` delivery status.** A withheld event is neither delivered nor
  an error, so it is closed without retries and kept out of the dead-letter
  queue. Shown as a tab on the Deliveries screen.
- **Client IP for match quality** (D37, superseding D10): stored in clear in
  `events.client_ip` and forwarded as `client_ip_address` (Meta) and
  `ip_override` (GA4). The hash is still computed and stored.
- **`fbc` synthesised from `fbclid`** when no `_fbc` cookie was supplied, so a
  click still attributes after the cookie expires. An existing cookie always
  wins: it carries the original click time.
- **First-party identity cookie** (D38): the receiver sets `_pt_id` scoped to
  `Domain=.herbsworld.net` with `Secure`/`SameSite=Lax`, and the SDK reuses it
  as GA4's `client_id`. Same-site subdomains make it first-party, so
  third-party blocking does not apply. `Access-Control-Allow-Credentials: true`
  accompanies it, always echoing the exact proven origin and never `*`.
- **Five adapters** (D39): Klaviyo, Pinterest, Snapchat, LinkedIn and Google
  Ads, alongside Meta, GA4 and TikTok. Written to their published specs and
  **not verified against live accounts**.
- Migration `005_match_quality.sql`: `events.client_ip`,
  `events.consent_signals`, `tenant_keys.kind`/`server_secret`, an index on
  `events.received_at`, the `suppressed` status, and the extended
  destination-type enum. All additive and re-runnable.
- Tests: 215 total, 32 new - signature validation (wrong secret, tampered body,
  stale and future timestamps, missing parts), consent gating per adapter, the
  suppressed path, `fbc` synthesis, cookie scope derivation, and each new
  adapter's required identifiers. The signature tests were mutation-checked:
  accepting any signature, and skipping the timestamp window, each fail.

### Fixed

- **`tenant_id` was read from the wrong column.** `_find_tenant_by_write_key`
  selected `tenant_keys.id` and used it as the tenant id. Those coincide only
  when a key's row id happens to equal its tenant's id - true in the current
  single-tenant database, which is why it appeared to work, and silently wrong
  the moment a second tenant's key exists. It now selects `tenant_id`.

## [Unreleased]

### Added

- Phase 0 host-validation receiver in `passenger_wsgi.py`:
  - `POST /api/v2/ev` returns `204 No Content` with an empty body and no
    response headers.
  - `GET /healthz` returns `{"ok": true}`.
  - `GET /diag/db` opens a PyMySQL connection using `DB_*` environment
    variables and returns `{"db": "ok"}` or
    `{"db": "error", "message": ...}`; the password is never echoed.
  - `GET /diag/outbound` performs one HTTPS GET to
    `https://graph.facebook.com/` with a 5-second timeout and returns the
    HTTP status code and elapsed milliseconds, or the exception class and
    message on transport failure.
- `tests/test_phase0.py`: offline tests for all Phase 0 routes using the
  Flask test client, with the database and outbound calls mocked.
- Project scaffolding: pinned `requirements.txt`, `.env.example`,
  `.gitignore`, Apache 2.0 `LICENSE`, `NOTICE`, `README.md`,
  `DECISIONS.md`, and SPDX headers on all source files.

- **Phase 1 receiver** in `passenger_wsgi.py`: `POST /api/v2/ev` now resolves
  write keys to tenants, enforces a fail-closed Origin allowlist, validates
  `event_id`/`name` (each string, max 64), deduplicates on
  `(tenant_id, event_id)`, and stores events via PyMySQL with HMAC-SHA256
  client-IP hashing (raw IP never stored). Bodies over 16 KB return 413;
  invalid event fields return 400; every write-key problem (missing, unknown,
  inactive) returns a silent 204. Responses remain 204 with no body and no
  tracking headers. The stored payload omits the `wk` write key.
- `db/migrations/001_init.sql`: idempotent schema for `tenants`,
  `tenant_keys`, `tenant_origins`, and `events` (utf8mb4/InnoDB, with the
  `(tenant_id, event_id)` unique key and `(tenant_id, received_at)` index).
- `db/run_migration.py`: runs a migration SQL file using `DB_*` env vars.
- `tests/test_receiver.py`: offline data-protection tests covering unknown-key
  writes, bad-origin writes, oversize-body 413, duplicate-event dedupe, raw-IP
  sanitisation, and write-key redaction from the stored payload.
- `.env.example`: added `PYTRACKING_IP_SALT`.

### Fixed

- **204 responses returned 500 on the real host.** LiteSpeed (behind the
  `Pro Cloudify` proxy) rejects a 204 with no `Content-Length`, and Werkzeug
  strips that header per RFC 7230. `_no_content()` now subclasses `Response`
  and re-adds `Content-Length: 0` after Werkzeug's header processing, so
  silent rejects and successful ingests both deliver as 204. Found by
  measurement via `/diag/204?mode=`, not by guessing. Seven tests pin the
  header so it cannot regress.
- `POST /api/v2/ev` 204 responses were again carrying `Content-Type: text/html`
  after the Phase 1 rewrite, contradicting decision D6 ("no tracking
  headers"). All 204s now go through a `_no_content()` helper that strips it,
  and the tests assert the response carries no tracking headers in every
  branch (success, duplicate, unknown key, inactive key, bad origin, missing
  key).
- `.env.example` entries for the deployed host were the source of a 1045
  "Access denied": the host's `DB_USER` was a truncated cPanel user name.
  Recorded in DECISIONS.md as D18.

### Added

- `smoke.py`: runs the Phase 0 acceptance checks on the host itself, via
  Flask's test client against the real MySQL and network. Works from the
  panel's script box (path only, no arguments) and needs no HTTP routing,
  so it validates the deployment even when the vhost is misrouted. Creates
  and removes a throwaway tenant, and prints PASS/FAIL per check.
- `diagnose.py`: environment probe reporting interpreters, dependencies, env
  presence, repository files, DB connectivity and tables, the loaded WSGI
  module with its routes, and any `Passenger*` directives in nearby
  `.htaccess` files. Redacts the DB password from error messages.

### Removed

- **Public diagnostic routes** (decision D23): `GET /diag/db` and
  `GET /diag/outbound` exposed database and outbound-egress status on an
  unauthenticated URL. Both are gone, along with the temporary `/diag/204`
  probe from D21 and their tests. `/diag/no-content` stays because it returns
  a bare 204 and reveals nothing.
- `smoke.py`: it drove Flask's test client in-process, duplicating the unit
  tests and - critically - unable to observe host framing problems (D21).
  `acceptance.py` covers the deployment path instead.

### Added

- `DEPLOY.md`: the live cPanel layout (PassengerAppRoot, startup file, where
  the Git checkout lives, which module actually serves), the rule that the
  Python panel's Save button rewrites `passenger_wsgi.py` with a
  self-recursive stub, how to verify the startup file after a pull, and the
  requirement to keep exactly one copy of the code.
- `tests/test_phase0.py` now asserts the removed diagnostics stay removed, so
  they cannot quietly return.

### Added - Phase 2

- **Phase 2 browser SDK**, `static/pytracking.js`, served at
  `/static/pytracking.js`. Vanilla IIFE, no dependencies, no build step.
  `pytracking.init({url, writeKey, debug, consent, autoPageView})`, `track()`,
  and `pageView()`/`addToCart()`/`checkout()`/`purchase()` helpers; auto
  `page_view` on init unless disabled. Generates `event_id` with
  `crypto.randomUUID()` (fallback, reused on retry), reads `_fbp`/`_fbc`
  cookies, and hashes email and phone with SHA-256 in the browser so raw PII
  never leaves the page. Sends `text/plain` (a CORS simple request, and what
  sendBeacon produces) with `fetch(..., keepalive)` and a `sendBeacon` flush on
  `pagehide`/`visibilitychange`. Measured 7,915 bytes raw, 5,106 bytes with
  comments and layout stripped (4.99 KB).
- **CORS support in the receiver** (D24): `OPTIONS /api/v2/ev` grants
  `Access-Control-Allow-Origin` only for origins registered in
  `tenant_origins`, with methods `POST, OPTIONS`, header `Content-Type`,
  `Max-Age` 600 and `Vary: Origin`; the POST echoes the origin only after the
  tenant-specific origin check passes. Preflight responses keep
  `Content-Length: 0` (D21).
- The receiver now parses the raw body as JSON rather than requiring
  `application/json`, so `navigator.sendBeacon` payloads are accepted;
  malformed JSON is still 400.
- `static/test.html`: test page that fires all four events and shows a replay
  button, usable cross-origin (from `http://localhost:8000`) or same-origin
  (`https://my.herbsworld.net/static/test.html`).
- Tests: CORS preflight (registered vs unregistered origin, no-origin, DB
  failure fails closed, POST echo), and beacon bodies (`text/plain` accepted,
  garbage 400, JSON still works, oversize 413). 36 tests total.

### Removed

- Dead code: `tracker.adapters.base.truncate` and `MAX_ERROR_LEN` (defined but
  never called; the forwarder slices the error inline), and the unused `DEAD`
  import in `tracker/forwarder.py`.
- `forwarder.log` added to `.gitignore` (runtime log).

### Added - Phase 3

- **Forwarder and provider adapters.** `forwarder.py` runs one pass and exits,
  for cron to start every minute; it materialises deliveries, claims due rows,
  sends, backs off, and dead-letters.
- `db/migrations/002_deliveries.sql`: `destinations` (type, name, config JSON,
  active, unique per tenant/type/name) and `deliveries` (status, attempts,
  next_attempt_at, lock and claim columns, last status/error, unique on
  `(event_row_id, destination_id)`).
- `tracker/adapters/`: `Adapter` base with `map`, `send`, `classify_error`, and
  built-in `meta` (Conversions API), `ga4` (Measurement Protocol) and `tiktok`
  (Events API 1.3) adapters. Private add-ons load through the
  `tracker.adapters` entry-point group; the core never imports them, and a
  broken plugin cannot stop a run. Outbound HTTP uses stdlib `urllib`.
- `tracker/store.py`: MySQL store. Materialisation is one idempotent
  `INSERT IGNORE ... SELECT`; claiming is `UPDATE ... ORDER BY ... LIMIT` with
  a per-run token and `locked_until`, so concurrent runs cannot take the same
  delivery and a crashed run releases its rows.
- Retry policy: `attempts` increments at claim time; delays are
  `base * 2^(attempts-1)` capped (defaults 60s, cap 3600s, 8 attempts). 2xx is
  success; 408/425/429 and 5xx retry; other 4xx dead-letter; transport errors
  retry.
- Error text is passed through a redactor that strips `api_secret=` and
  `access_token=` before it reaches `deliveries.last_error`.
- `db/run_migration.py` now applies every migration in filename order when
  given no `--file`, so the panel needs only a path.
- Tests: adapters against a local fake HTTP server (payload mapping, provider
  event names, user-data whitelisting, 2xx/4xx/5xx/429 classification, TikTok
  body-code handling, registry, redaction) and forwarder logic against an
  in-memory store (success, retry with backoff, attempt exhaustion, immediate
  dead-letter, transport failure, unknown adapter, missing rows, and two runs
  never claiming the same delivery). 67 tests total.

### Added - Phase 4

- **Admin UI at `/admin`** on the existing app: setup wizard, overview with
  per-tenant metrics, events list and detail with PII masked, destinations
  CRUD with a send-test-event button, delivery queue with requeue, tenant
  settings for write keys and origins, and an audit log (super admin only).
- `db/migrations/003_admin.sql`: `users` (tenant-scoped, argon2 hashes,
  `super_admin`/`tenant_admin`/`viewer`), `audit_log`, `login_attempts`.
- `db/migrations/004_destination_encryption.sql`: `config_enc` beside
  `config_json`, closing the deferred D25 work.
- `tracker/auth.py`: argon2id hashing, password policy, constant-time CSRF,
  and a throttle counting failures per email and per hashed IP.
- `tracker/crypto.py`: Fernet wrappers with graceful degradation - a missing,
  rotated, or tampered key yields an empty config so the forwarder
  dead-letters instead of crashing.
- `tracker/admin_store.py`, `tracker/admin_tenants.py`: tenant-scoped data
  access; every mutating call takes the tenant id from `scoped_tenant`.
- `tracker/masking.py`: hashes shown as a comparable prefix, credentials only
  as `set`, write keys as a short prefix, `wk`/token keys dropped from
  payloads. Applied in Python before rendering.
- `tracker/admin.py` + `tracker/templates/admin/`: the blueprint and screens,
  with `static/admin.css` and a no-op `htmx.min.js` placeholder so forms work
  without it (progressive enhancement only).
- `db/run_migration.py`: skips statements that fail because the object already
  exists, so migrations stay idempotent without `IF NOT EXISTS` (which this
  server's MariaDB rejected for `ADD COLUMN`).
- Dependencies now include `argon2-cffi` and `cryptography` (decision D26).
- Tests: 132 total. New suites cover masking, password hashing and policy,
  CSRF, throttling windows, encryption round-trip and every failure mode,
  tenant scoping reaching the SQL, and the screens through Flask's client
  (signed-out guards, bad password, CSRF-less POSTs, cross-tenant access,
  credential and hash masking, requeue auditing). Mutation-checked: breaking
  tenant scoping fails 6 tests, unmasking hashes fails 4, leaking a credential
  fails 2, disabling CSRF fails 1.

### Added - Phase 5

- **Retention purge**, `purge.py` + `tracker/retention.py`, run by cron
  (D33). Deletes delivered deliveries and the events they no longer need,
  older than `PYTRACKING_RETENTION_DAYS` (default 90). Dead and pending
  deliveries are never deleted, and events are removed only when no delivery
  references them, so unsent work cannot disappear. One bounded batch per run;
  a malformed window falls back to the default rather than disabling the purge.
  `--dry-run` reports without deleting.
- **Consent enforcement** in the forwarder (D34): `consent_state = 0` blocks
  the send and dead-letters the delivery with `consent withheld`; `NULL` still
  forwards, because treating an absent signal as refusal would drop every event
  from a site that never sends one.
- `SECURITY.md`: what the system already protects (ingest, credentials, admin),
  known limitations stated plainly, and a hardening checklist derived from
  faults this project actually hit.
- `INSTALL.md`: cPanel install from an empty account — database, Python app,
  clone, environment variables, dependencies, document-root bootstrap,
  migrations, first sign-in, cron, upgrade, backup, and a troubleshooting
  table.
- `CONTRIBUTING.md`: DCO sign-off, the dependency rule and its two documented
  exceptions, layout, and how to write a test that would actually fail.
- `NOTICE` completed: copyright holder, and third-party licences (Flask,
  PyMySQL, argon2-cffi, cryptography) plus a note that no third-party CSS or
  JavaScript is vendored.
- `README.md` rewritten for the finished system: status table across all five
  phases, current layout, retention and consent sections.
- Tests: 178 total. New coverage for the retention window (default, valid,
  malformed, whitespace), batch and "more remains" reporting, the exact SQL
  that decides what is deleted, and consent (0 blocks, NULL forwards, 1
  forwards).

### Verified

- **Phase 4 accepted on the live host (2026-11-23).** Signed in to `/admin`,
  both destinations listed with credentials shown only as `set`, and editing a
  destination persisted `test_event_code=TEST62327` (`test mode` badge shown).
  "Send test event" then reached Meta with the code attached: Events Manager
  switched from "Waiting for activity" to **"Receiving activity"**, and the
  event appeared with **Received From: Server**, **Setup Method: Manual Setup**
  and **User data keys: Email, User agent**. That is the Conversions API path
  working, distinct from the browser pixel that had been appearing before.

- **Phase 3 accepted against real providers (2026-11-23).** A live `page_view`
  event (`live-c4e8825e6fe4`, origin `https://my.herbsworld.net`, hashed email
  in `user_data`) produced two deliveries, both delivered on the first attempt:
  Meta returned **200**, GA4 returned **204**. This exercises the whole chain
  in production: ingest, materialisation, claim, adapter send, provider
  acceptance, status recording. An earlier attempt dead-lettered correctly on
  Meta's `Invalid OAuth access token` (400), and a stale GA4 delivery succeeded
  on its second attempt, so retry and dead-letter have both run for real.
- **Phase 2 accepted in a real browser against the live host (2026-11-23).**
  Headless Edge loaded the test page from `http://localhost:8000` (a true
  cross-origin peer) and:
  - a `text/plain` fetch returned a readable 204 (simple request);
  - an `application/json` fetch returned 204, which is only possible if the
    preflight succeeded;
  - the SDK loaded, `crypto.subtle` was available, and its `purchase` sent
    538 bytes.
  MySQL then showed three rows with `source_origin = http://localhost:8000`:
  `page_view`, `add_to_cart`, and `purchase` carrying
  `user_data.em = 6a6c2619...` and `user_data.ph = 602cd7fb...` - exactly
  SHA-256 of the trimmed/lowercased email and normalised phone, with no raw
  PII stored. The `sdk-test` tenant and its events were removed afterwards.

- **Phase 0 and Phase 1 accepted over public HTTPS (2026-11-23), 12/12
  checks.** `acceptance.py` posts real HTTP to `https://my.herbsworld.net`:
  `/healthz` 200, 204 framing with `Content-Length: 0`, `/diag/db` `{"db":"ok"}`,
  a valid key returning 204, the event landing in MySQL, a 64-character IP
  hash, `user_agent`/`source_origin` stored, `consent_state` recorded,
  the write key absent from the payload, duplicate suppression, a bad origin
  writing nothing, and an oversize body returning 413. Fixture removed.

- **Phase 0 acceptance cleared on the real host (2026-11-23), 8/8 checks.**
  `smoke.py` against the deployed app, real MySQL, and real outbound network:
  health returns `{"ok": true}`, `/diag/db` returns `{"db": "ok"}`, and
  `/diag/outbound` reports `status=400` in 268.7 ms (the expected success
  signal - any HTTP response proves egress). `POST /api/v2/ev` returns a bare
  204, one row is written, a duplicate `event_id` adds nothing, the stored
  client IP is a 64-character HMAC, and `user_agent`/`source_origin` are
  stored. Phase 1 schema and ingestion are therefore verified end-to-end.

### Changed

- `POST /api/v2/ev` replaces the Phase 0 no-op stub; an empty request body now
  returns a silent 204 rather than unconditionally 204 (same status, now with
  validation behind it).
- `db/run_migration.py`: `--file` is now optional and defaults to
  `migrations/001_init.sql` resolved relative to the script, so the migration
  can be run from a hosting panel that accepts only a script path. Progress
  and failure messages go to stdout.

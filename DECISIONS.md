# Decisions

Ambiguities in `plan.md` and how they were resolved during Phase 0, plus
open questions for the project owner. Per the plan rules, each decision
below was written down instead of silently guessed.

## Resolved

### D1: Repository root layout

The requested tree shows a `pytracking/` root containing the files. This
checkout is already named `pytracking`, so the files were created directly
at the repository root (no nested `pytracking/pytracking/`).

### D2: Diagnostics report failures in the JSON body with HTTP 200

`/diag/db` and `/diag/outbound` return HTTP 200 in both success and failure
cases and carry the result in the JSON payload (`{"db": "error", ...}` /
`{"error": ..., "message": ...}`). The Phase 0 acceptance criterion is
"diagnostic reports status", so the JSON body is the report. If you prefer
503 on failure for monitoring purposes, say so and it becomes a one-line
change.

### D3: `/diag/outbound` treats any HTTP response as connectivity success

The check exists to prove outbound HTTPS works from the host.
`https://graph.facebook.com/` itself answers with an HTTP error (the root is
not a valid API call), so any HTTP response, including 4xx/5xx, is reported
as `{"status": <code>, "elapsed_ms": ...}`. Only transport failures (DNS,
TLS, timeout, connection refused) report
`{"error": <ExceptionClass>, "message": ..., "elapsed_ms": ...}`.

### D4: Outbound HTTPS uses the standard library

The rule "no dependencies beyond flask and PyMySQL" rules out `requests`,
so `/diag/outbound` uses `urllib.request` from the standard library.

### D5: `POST /api/v2/ev` is a Phase 0 stub

It accepts any request body and always returns 204 with an empty body and
no response headers. Validation, tenant resolution, dedupe, hashing, and
rate limiting are Phase 1 work.

### D6: The 204 response carries no tracking headers

To keep the 204 empty, the route strips the default `Content-Type` header, and
the tests assert there is no `Content-Type`, `Set-Cookie`, or `X-*` header.
The response does carry `Content-Length: 0`, which is not a tracking header
and is required by this host - see D21, which supersedes the earlier "no
headers at all" wording.

### D7: Tests run on stdlib `unittest`

Only flask and PyMySQL are allowed as dependencies, so
`tests/test_phase0.py` uses `unittest` + `unittest.mock`. The tests are
plain `unittest.TestCase` classes, so `pytest` also works if installed.

### D8: `/diag/db` connection settings

The diagnostic connects with `connect_timeout=5` and PyMySQL defaults,
then closes the connection immediately. The schema work in Phase 1 will
pin `charset="utf8mb4"` for real connections.

### D9: `/diag/*` unauthenticated in Phase 0, removed before Phase 2

`plan.md` line 12 calls `/diag/outbound` an "admin-only route", but no auth or
user system exists until Phase 4. Owner decision (2026-11-22): keep the routes
unauthenticated for Phase 0 so the host checks could run immediately.

**Resolved 2026-11-23:** rather than add auth early, the public diagnostics
were removed once Phase 0 and Phase 1 were accepted over HTTPS (see D23). Only
`/diag/no-content` remains, which reveals nothing about the system.

### D10: Any write-key problem returns silent 204

Missing, empty, non-string, unknown, and inactive write keys all return a
bare 204 with no body. Per the Phase 1 spec, the receiver "must not reveal key
validity", so it cannot distinguish these cases to the caller. Only the event
fields (`event_id`, `name`) produce a 400 on missing/invalid input.

### D11: Origin check fails closed

The request `Origin` header must appear in the tenant's `tenant_origins`
rows. If the header is absent, or the tenant has no configured origins, there
is nothing to match, so the request gets a silent 204 and nothing is written.
Failing open was rejected: it would let anyone post events for an
unconfigured tenant. Owner decision (2026-11-23): keep fail-closed. Add
origins via the admin UI / SQL when onboarding a tenant.

### D12: Migration is idempotent, never destructive

`db/migrations/001_init.sql` contains only `CREATE TABLE IF NOT EXISTS`
statements — no `DROP TABLE`. Re-running the runner is a no-op on an existing
schema and never deletes data. Production migrations that alter existing
tables will be added as new numbered files, not by editing 001.

### D13: Rate-limiting deferred with TODO

Phase 1 plan items include rate limits, but Passenger on cPanel spawns multiple
processes, making an in-process limiter unreliable. A code-level TODO
(`TODO(#rate-limit)` in `passenger_wsgi.py`) defers this to a later phase using
an external store (e.g. Redis-backed token bucket or a MySQL window table).

### D14: Only four tables in Phase 1

Per explicit instruction, Phase 1 creates only tenants, tenant_keys,
tenant_origins, and events. Deliveries, users, and audit_log are deferred to
the phases that consume them.

### D15: The stored payload excludes the write key

`events.payload_json` stores the request body with the `wk` field removed. The
write key is a long-lived secret; persisting it in every event row would leak
it into backups, logs, and the admin UI. `event_id` and `name` are also
promoted to their own columns for indexing.

### D16: Runs on Python 3.13.5, matching the plan

`plan.md` line 1 asks for 3.12 or 3.13. The host's Python panel first showed
3.9.23 and creating the app appeared to use it, but the app's actual
virtualenv (`virtualenv/repositories/pytracking/3.13`) runs **3.13.5** -
confirmed by `diagnose.py` reporting `sys.executable` and `VIRTUAL_ENV`. No
version deviation; the panel label was stale. The code stays 3.9-compatible
anyway, since that costs nothing.

### D16a: Confirmed the Python side is healthy; 404s are vhost routing

`diagnose.py` run in the app's venv prints `flask 3.1.3`, `pymysql 1.2.4`,
our real `passenger_wsgi.py` (12,599 bytes, not cPanel's 488-byte stub),
`marker pytracking-phase1-landing`, and all six routes. Therefore the
LiteSpeed 404s on `my.herbsworld.net` are not application faults: that vhost
never hands the request to Passenger. Diagnosing this took one panel script
run, where HTTP probing could not distinguish "broken app" from "unrouted
vhost" - the reason `diagnose.py` exists.

### D17: No cPanel Terminal - everything runs from the panel UI

The host has no Terminal access. The operational path is panel-only:

- **Pip install**: the "Run Pip Install" button (reads `requirements.txt`).
- **Migration**: `db/run_migration.py` takes the SQL file as an optional
  argument and defaults to `migrations/001_init.sql` resolved from its own
  location, so cPanel's "Execute python script" box works with just the
  script path. Results print to stdout, since the panel may not surface
  stderr.
- **Schema inspection / seeding**: phpMyAdmin.

Consequence: seeding a tenant (`tenants`, `tenant_keys`, `tenant_origins`)
must be done by hand in phpMyAdmin, because the setup wizard is Phase 4.
`smoke.py` works around this for acceptance testing by creating and removing
its own throwaway tenant.

### D18: The 1045 "Access denied" was a truncated cPanel DB user name

The host's MySQL user is cut off mid-word in the panel (`..._du`), which is
normal for cPanel's 10-character prefix limit but looked like a typo. It was
the credential itself that had been reset, not the code. Verified by
`diagnose.py` reporting `connect OK` with all four tables. Lesson: when 1045
appears, confirm the exact user via `diagnose.py` (which prints `DB_USER`)
before touching the application.

### D19: Phase 0 acceptance is proven in-process, not over HTTP

`plan.md` line 27 requires the cPanel smoke test against the real host. The
vhost for `my.herbsworld.net` does not hand requests to Passenger (LiteSpeed
serves the docroot statically), which is a host configuration issue outside
this codebase. `smoke.py` therefore runs the same view functions through
Flask's test client inside the app's own virtualenv, against the real MySQL
database and the real outbound network. That exercises everything the HTTP
route would except Passenger's routing layer, so the application is validated
even while the domain is misrouted.

**Accepted on the real host, 2026-11-23: 8/8 checks passed.**

```
[PASS] GET /healthz returns {"ok": true}
[PASS] GET /diag/db returns {"db": "ok"}
[PASS] GET /diag/outbound reports a status   (status=400, 268.7ms)
[PASS] POST /api/v2/ev returns 204 with no body   (headers=none)
[PASS] the event was written to the database      (1 row)
[PASS] a duplicate event_id stores nothing extra  (still 1 row)
[PASS] the raw client IP is not stored            (64-char HMAC)
[PASS] user_agent and source_origin are stored
```

`/diag/outbound` returning 400 is the expected outcome (see D3): the root of
graph.facebook.com is not a valid API call, but receiving any HTTP response
proves TLS, DNS, and egress all work from the host. The throwaway tenant was
created and removed, so the database was left as found.

Consequence: Phase 0 acceptance and Phase 1 schema/ingestion are proven on the
host. The only unproven link is Passenger's HTTP routing, which is host
configuration rather than code.

**Superseded by D22:** routing was subsequently fixed and the checks now run
over the public HTTPS URL, not only in-process.

### D22: Phase 0 and Phase 1 accepted over the public HTTPS URL

`acceptance.py` posts real HTTP to `https://my.herbsworld.net`, so Passenger,
LiteSpeed, the proxies and MySQL are all exercised - the combination that
exposed the missing-`Content-Length` bug (D21), which the in-process tests
could not see.

Result, 2026-11-23: **12 of 12 checks passed.**

```
[PASS] GET /healthz over HTTPS             200 {"ok":true}
[PASS] 204 framing accepted by the host    204, Content-Length: 0
[PASS] GET /diag/db                        200 {"db":"ok"}
[PASS] valid key returns 204 over HTTPS    204
[PASS] the event landed in MySQL           1 row
[PASS] client IP stored as a 64-char hash  len=64
[PASS] user_agent and source_origin stored
[PASS] consent_state recorded as 1
[PASS] write key absent from the stored payload
[PASS] duplicate event_id stores nothing extra    rows=1
[PASS] bad origin writes nothing                  rows=1
[PASS] oversize body returns 413
```

The stored payload reads
`{"event_id":"acc-...","name":"page_view","consent_state":true}`, confirming
the write key is redacted (D15). The throwaway tenant was removed afterwards.

Two acceptance paths now exist and both matter: `smoke.py` (in-process, fast,
proves the code) and `acceptance.py` (over HTTPS, proves the deployment). Only
the second would have caught D21.

### D21: A 204 must carry Content-Length: 0 on this host

LiteSpeed (behind the `Pro Cloudify` proxy) answers **500** for a 204 response
with no `Content-Length`. Werkzeug strips that header from 204 per RFC 7230,
so the receiver's silent rejects arrived as 500s while every `jsonify` path
worked, and the same code returned 204 under Flask's test client.

Established by measurement, not deduction: `GET /diag/204?mode=` returned
`plain` 500, `content-type` 500 (interrupted, inconclusive), `content-length`
**204**, and `empty-200` 200. `_no_content()` therefore subclasses `Response`
and re-adds `Content-Length: 0` in `get_wsgi_headers`, after Werkzeug's own
processing, which is the only place the header survives.

Consequence for tests: the 204 assertion changed from "no headers at all" to
"`Content-Length: 0` and nothing else". Seven tests fail if the header is
removed, so the requirement is pinned. Setting the header on a plain
`Response` does not work - it is stripped again - which is why the earlier
attempt appeared to change nothing.

### D20: Resolved - the deployed layout on `my.herbsworld.net`

Settled 2026-11-23. `DEPLOY.md` holds the operational detail; the essentials:

| Piece | Path |
| --- | --- |
| Passenger application root | `/home/herbswor/my.herbsworld.net` |
| Startup file (thin bootstrap) | `/home/herbswor/my.herbsworld.net/passenger_wsgi.py` |
| Git checkout (real code) | `/home/herbswor/repositories/pytracking` |
| Module that serves | `/home/herbswor/repositories/pytracking/passenger_wsgi.py` |
| Python / venv | `/home/herbswor/virtualenv/my.herbsworld.net/3.13/bin/python` |

`PassengerAppRoot` points at the **domain directory**, not the checkout. The
docroot holds only `.htaccess` and a small bootstrap (repo file
`deploy/passenger_wsgi.py`) that loads the checkout's module by absolute path.
The landing page's "Executing file" line reports the
`~/repositories/pytracking` copy, which is how this was confirmed.

That is option B from the original write-up, chosen because the checkout stays
a clean git tree and the bootstrap is immune to cPanel rewriting the startup
file with its own placeholder.

**One copy of the code only.** The checkout is the deployed copy; the docroot
must contain no second copy, or a fix could land in a folder that is not being
served.

Background: a known-good app on the same host (`~/crawler.herbsworld.net/`)
keeps its files directly in the domain directory, and its `.htaccess` sets
`PassengerAppRoot` to that directory. Its `stderr.log` also exposed cPanel's
placeholder startup file:

```python
import imp
wsgi = imp.load_source('wsgi', 'passenger_wsgi.py')
```

which re-imports itself until `RecursionError`. cPanel rewrites it on every
Save, which is why `DEPLOY.md` says never to press Save.

### D23: Public diagnostic routes removed before Phase 2

`/diag/db` and `/diag/outbound` reported database and outbound-egress status on
an unauthenticated public URL. They existed to get Phase 0 accepted on a host
whose routing was broken; that is done (D22), so both routes and their tests
are removed and `/diag/204` (a temporary probe from D21) with them.

`/diag/no-content` stays: it returns a bare 204 and reveals nothing, and it is
the check that catches a regression in the host-specific 204 framing.

`diagnose.py`, `smoke.py` and `acceptance.py` are development tools and must
not sit on the public host. `smoke.py` was deleted - it drove Flask's test
client in-process, which duplicated the unit tests and, more importantly, could
not see host framing problems (D21). `acceptance.py` is kept in the repo and
run against a staging copy; `diagnose.py` remains for environment checks. See
`DEPLOY.md`.

### D24: Phase 2 - browser hashing, CORS, and the beacon body type

Settled 2026-11-23.

**Email and phone are hashed in the browser.** Owner decision. The SDK
normalises (email trimmed and lowercased; phone reduced to digits with a
leading `+` if present) and applies SHA-256 via `crypto.subtle`, sending
`user_data.em` / `user_data.ph`. Raw values never leave the page and the
receiver stores only hashes inside `payload_json`. Consequence: hashing is
skipped when `crypto.subtle` is unavailable, which on a real site means a
plain-http page (secure context is required).

**Event payload contract** (what the SDK sends, and therefore what
`payload_json` holds, minus `wk`):

```
{
  "wk": "<write key>",                 // stripped before storage (D15)
  "event_id": "<32 hex chars>",        // crypto.randomUUID(), reused on retry
  "name": "page_view|add_to_cart|checkout|purchase|custom",
  "event_time": 1730000000,            // unix seconds
  "consent_state": true | false | null,
  "user_data": {"em": "<sha256>", "ph": "<sha256>",
                "fbp": "...", "fbc": "...", "client_user_agent": "..."},
  "custom_data": {"value": 49.99, "currency": "USD", ...},
  "source": {"url": "...", "referrer": "..."}
}
```

The dedicated columns (`name`, `event_id`, `user_agent`, `source_origin`,
`consent_state`, `client_ip_hash`) are still filled by the receiver from the
request itself, so the payload duplicates a little of that on purpose: the
stored payload should be self-describing for the Phase 3 forwarder.

**CORS.** A preflight carries no body, so no write key exists to resolve a
tenant from. `OPTIONS /api/v2/ev` therefore grants `Access-Control-Allow-Origin`
when the request origin appears in `tenant_origins` **for any tenant**; the POST
itself still enforces the tenant-specific match (D11). The grant is echoed only
for a legitimate origin, never `*`, and `Vary: Origin` is set so caches do not
serve one origin's answer to another. Allowed methods `POST, OPTIONS`, allowed
headers `Content-Type`, `Access-Control-Max-Age` 600. Preflight responses still
go through `_no_content()`, so the `Content-Length: 0` requirement (D21) holds.
On a POST, the grant is added only after the origin matches the resolved
tenant's allowlist.

**The SDK sends `text/plain`.** `sendBeacon(string)` uses
`text/plain;charset=UTF-8`, and a `text/plain` cross-origin POST is a CORS
"simple request", so no preflight round trip is needed and beacon delivery is
not at risk from a failed preflight on unload. The receiver therefore parses
the raw body as JSON instead of trusting `Content-Type` (malformed JSON is
still 400). `OPTIONS` support remains for clients that do send
`application/json`.

**SDK delivery.** Served by Flask from `static/pytracking.js` at
`/static/pytracking.js`, so it versions with the app. Measured size: 7,915
bytes raw, **5,106 bytes with comments and layout stripped (4.99 KB)** - under
the 10 KB budget. No build step; the readable file is the artifact.

**Test origins.** Two, both for a throwaway test tenant only:

- `http://localhost:8000` - cross-origin. Serve `static/test.html` with
  `python -m http.server 8000` from the folder containing it. This exercises
  preflight and the origin check for real.
- `https://my.herbsworld.net` - same-origin, proving the production-like HTTPS
  path. Open `https://my.herbsworld.net/static/test.html`.

A `file://` page sends `Origin: null` and will not match. Origins must be
stored exactly (`scheme://host:port`, no trailing slash). Remove these rows
before go-live; adding `localhost` to a real tenant would let any local page
post for that tenant.

**Phase 2 accepted 2026-11-23** in a real browser (headless Edge) against the
live host, from a cross-origin page at `http://localhost:8000`. Both fetches -
`text/plain` and `application/json` - returned a readable 204, the latter
proving the preflight passed; the SDK loaded with `crypto.subtle` available and
sent its event. The stored rows confirmed tenant resolution from the write key
(`source_origin` was the merchant origin, not the collector's), and
`user_data.em` / `user_data.ph` matched SHA-256 of the normalised email and
phone, with no raw PII anywhere in `payload_json`. The test tenant, its key,
both origins and its events were deleted afterwards.

Note: `_fbp` / `_fbc` were absent from that run because the headless profile
had no Meta cookies. The SDK does read them - verified in the Node contract
test, which sent `fbp=fb.1.1700000000.111` and `fbc=fb.1.1700000000.222` - but
a live browser only has them after a Meta pixel has set them.

### D25: Phase 3 - destinations table, forwarder materialises, encryption deferred

Settled 2026-11-23.

**Destinations are a table, not env vars.** Migration `002_deliveries.sql` adds
`destinations(tenant_id, type, name, config_json, active)` with a unique key on
`(tenant_id, type, name)`. Phase 4's CRUD screen builds on it, and a tenant can
have several destinations of the same type (for example a live and a test
pixel).

**The forwarder materialises deliveries; the receiver is untouched.** At the
end of each pass it runs one idempotent statement:

```sql
INSERT IGNORE INTO deliveries (tenant_id, event_row_id, destination_id, ...)
SELECT e.tenant_id, e.id, d.id, ...
FROM events e JOIN destinations d ON d.tenant_id = e.tenant_id AND d.active = 1
LEFT JOIN deliveries dl ON dl.event_row_id = e.id AND dl.destination_id = d.id
WHERE dl.id IS NULL LIMIT ?
```

The unique key `(event_row_id, destination_id)` makes repeats no-ops. Ingest
keeps its Phase 1 performance and accepted behaviour, and a newly added
destination back-fills from existing events on the next pass.

**Retry policy.** `attempts` increments when a delivery is claimed, so a crash
still counts as an attempt. On a retryable failure the next attempt is
`base * 2^(attempts-1)` seconds, capped: defaults 60s base, 3600s cap, 8
attempts, then dead-letter. Success is a 2xx; `408`, `425`, `429` and any 5xx
retry; other 4xx dead-letter immediately; transport failures (DNS, TLS,
timeout) retry. Two adapters inspect the body because status alone is
misleading:

- **Meta** returns HTTP 400 for throttling (`code` 4, 17, 32, 341, 613,
  80004) and transient trouble (1, 2), so those codes retry while other 400s
  dead-letter. This matters: a blanket "400 is permanent" dead-letters rate
  limits that would have succeeded seconds later.
- **TikTok** returns 200 with a `code` in the body, so `code == 0` is success
  and a non-zero code is dead unless it is one of its rate-limit codes.

Live probe note: a dataset-scoped CAPI token can **write** events but cannot
`GET /{dataset_id}`. That read returns `(#100) Missing Permission` even for a
working token, so token validity must be checked by POSTing a deliberately
invalid payload (`{"data": []}`) and confirming the error is about the payload
(`param data must be non-empty`), not about permissions.

**Concurrency is a claim, not `SKIP LOCKED`.** One statement takes the work:

```sql
UPDATE deliveries SET status='processing', claim_token=?, locked_until=NOW()+INTERVAL ? SECOND,
       attempts=attempts+1
WHERE status IN ('pending','processing') AND next_attempt_at <= NOW()
  AND (locked_until IS NULL OR locked_until < NOW())
ORDER BY next_attempt_at, id LIMIT ?
```

InnoDB locks the rows it touches, so a second run cannot claim them, and a run
that dies leaves `locked_until` in the past so the rows return after the lock
window. `SELECT ... FOR UPDATE SKIP LOCKED` was avoided because it needs MySQL
8 / MariaDB 10.6+, which this host's version is not confirmed to provide.

**Adapters implement `map`, `send`, `classify_error`** and live in
`tracker.adapters`. Private add-ons register under the `tracker.adapters`
entry-point group and are loaded on demand; the core never imports them
(plan.md line 9), and a broken plugin cannot stop a run. Built-ins: `meta`,
`ga4`, `tiktok`. Outbound HTTP uses `urllib` from the standard library, per D4.

Event names are translated per provider: Meta uses `PageView`/`AddToCart`/
`InitiateCheckout`/`Purchase`, TikTok uses `ViewContent`/`AddToCart`/
`InitiateCheckout`/`CompletePayment`, GA4 keeps the internal snake_case names.

**Secrets are stored in clear for now.** plan.md line 7 asks for encryption at
rest with a key from an environment variable, but that needs the `cryptography`
package and the rule for this build allows only flask and PyMySQL. Owner
decision: defer to Phase 5, which already covers the security review. The gap
is real and recorded rather than hidden: `destinations.config_json` holds
provider tokens in plaintext. Two mitigations are already in place - the GA4
`api_secret` travels in a query string, so it is stripped from any stored error
text by `redact()`, and Meta's access token is sent in the body rather than the
URL.

Open for Phase 5: encrypt `config_json`, and decide whether credentials also
need rotating on a schedule.

**Phase 3 accepted 2026-11-23** against the live host and real providers. One
`page_view` event posted to the receiver (`live-c4e8825e6fe4`, origin
`https://my.herbsworld.net`, hashed email in `user_data`) produced two
deliveries, both on the **first attempt**:

```
delivery 4  dest 1 (meta)  delivered  attempts=1  code=200
delivery 5  dest 2 (ga4)   delivered  attempts=1  code=204
```

That is the full chain in production: receiver ingest, forwarder
materialisation, claim, adapter `map`/`send`, provider acceptance, and status
recording. Before this, a first attempt failed with Meta `Invalid OAuth access
token` (400, `code 190`) and dead-lettered at attempts=1 - correct behaviour
for a permanent credential fault, and the reason the dead-letter path was
trustworthy enough to diagnose from. Replacing the stored token fixed it.

GA4 returned 204, which as noted above is not proof of ingestion; only the
GA4 Realtime view confirms a recorded hit.

Also observed in production: the GA4 delivery for the earlier stale event
succeeded on its **second** attempt, so the backoff-and-retry path has run for
real, not only in tests.

## Open questions

None. Phase 3's one open item (credential encryption) is closed by D26.
Phase 5 (security review, retention, packaging) opens its own.

### D26: Phase 4 - argon2, /admin, per-tenant users, encrypted credentials

Settled 2026-11-23. Owner decisions: argon2-cffi, `/admin` on the existing
domain, users scoped to a tenant with a super-admin role.

**Dependencies now include argon2-cffi and cryptography.** The two-dependency
rule held through Phase 3 and ends here because Phase 4 cannot do password
hashing without one, and folding in the overdue D25 encryption avoided a
second dependency later. Both are pinned in `requirements.txt`.

**Destination credentials are encrypted at rest** (closes D25). Migration 004
adds `destinations.config_enc`; the admin writes the Fernet-encrypted JSON
there and leaves `config_json` NULL. The forwarder prefers `config_enc` and
falls back to `config_json`, so rows written before this still work.
Decryption failure is not fatal: a missing key, a rotated key, or a tampered
value yields an empty config, the adapter reports the credential as missing,
and the delivery dead-letters with a clear error instead of crashing the run.
Losing `PYTRACKING_SECRET_KEY` therefore costs the stored tokens, not the app.

**Sessions are cookie-only.** The session holds the user id and a CSRF token,
signed with `PYTRACKING_SESSION_SECRET`. The user row is re-read on every
request, so deactivating an account or changing a password takes effect
immediately rather than at cookie expiry. If the secret is missing, `/admin`
returns 503 with an explanation rather than silently signing with a default.

**CSRF is checked on every state-changing POST** through a session token and
compared with `hmac.compare_digest`. The login form also carries one, so a
cross-site login CSRF is not possible. Missing-token POSTs change nothing and
are audited.

**Login throttling counts both email and hashed client IP** over a 15-minute
rolling window (5 per email, 20 per IP). Email-only lets one attacker spray
many accounts; IP-only lets a botnet behind one NAT hammer a single account.
Failures are recorded in `login_attempts`, and a successful sign-in clears the
email's failures. Both an unknown account and a wrong password produce the
same message, so the form does not disclose which emails exist.

**Tenant scoping is enforced in `scoped_tenant`, not in templates.** A tenant
user is pinned to their own tenant; a `?tenant=` parameter naming another
tenant is ignored. A super admin (`role='super_admin'`, `tenant_id` NULL) may
pass any tenant id or none for all. Every mutating store call takes the tenant
id from that function, so a screen cannot cross tenants even if its URL is
edited. Tests assert the filter reaches the SQL, not merely the result set.

**PII in the admin is masked centrally** (`tracker/masking.py`): hashes render
as a comparable 10-character prefix, credentials appear only as `set`, write
keys as a short prefix, and any `wk`/token key is dropped from payloads. The
masking happens in Python before the template sees it, so a template edit
cannot accidentally print a full digest.

**`/admin` shares the receiver's domain.** Accepted trade-off: no second
Passenger app to keep in sync, at the cost of the admin surface living beside
public traffic. Isolate it later by moving the blueprint if that becomes
undesirable.

**Migration 004 originally used `ADD COLUMN IF NOT EXISTS`,** which this
server's MariaDB rejected. The runner now skips statements whose error is
"already exists" (codes 1050/1060/1061/1091), so migrations stay idempotent
with portable SQL. Verified: a re-run skips the existing column and still
applies the `MODIFY`, while a genuine syntax error still aborts the run.

### D33: Retention purges delivered history only, 90 days by default

Owner decision. `purge.py` deletes **delivered** deliveries and the events they
no longer need, older than `PYTRACKING_RETENTION_DAYS` (default 90):

- **dead** deliveries are never purged: a dead letter is the only record of
  what failed and why, and it is what an operator needs after an outage;
- **pending** deliveries are never purged: that is unsent work;
- events are deleted only when no delivery references them, via a
  `LEFT JOIN ... WHERE d.id IS NULL`, so the forwarder cannot lose a row it
  still needs to send.

A malformed or non-positive `PYTRACKING_RETENTION_DAYS` falls back to the
default rather than raising or deleting everything — a typo in a hosting panel
should not turn into data loss. One bounded batch per run, reporting whether
more remains, so a large table is not removed in one transaction.

### D34: Consent enforcement blocks only on an explicit refusal

Owner decision. A stored `consent_state` of **0** stops the forwarder: the
delivery is dead-lettered with `consent withheld` and nothing is sent to the
provider.

`NULL` still forwards. Strict "only 1 forwards" was rejected because every
event written before the SDK started sending `consent` has `NULL`, so the
stricter rule would silently stop forwarding for a site that never opted into
sending a signal at all. Sites that collect consent should send
`consent: true/false` from the SDK; the admin's destinations screen does not
set it.

The check runs before the adapter is chosen, so a withheld event never reaches
provider code at all.

### D35: Phase 5 packaging decisions

Owner decisions: keep the project name `pytracking`, and the GitHub repository
as it is.

- **`NOTICE` names the copyright holder and lists third-party licences**
  (Flask BSD-3-Clause, PyMySQL MIT, argon2-cffi MIT, cryptography
  Apache-2.0/BSD-3-Clause). It also records that no third-party CSS or
  JavaScript is vendored — `static/htmx.min.js` is a no-op placeholder — so a
  reader is not left wondering where the minified bundle came from.
- **`SECURITY.md` states limitations rather than only protections.** The
  deferred ingest rate limit (D13), the shared admin domain (D26), the
  plaintext `config_json` rows written before migration 004, and the key-loss
  consequence are all listed. A security policy that only lists strengths is
  not useful to a reporter.
- **The hardening checklist is derived from this project's own faults** —
  stale test origins, a leftover `test_event_code` diverting live traffic, a
  missing document-root `.htaccess`, Pip Install reading the wrong directory.

### D32: `tenant_id = NULL` matched nothing, so super-admin saves did nothing

Reported repeatedly: the destination edit form accepted a `test_event_code`,
said "Destination saved", and the list kept showing "live data (no test code)".

Cause: a super admin acts with `tenant_id=None`, meaning "any tenant". The
store built ``WHERE id = %s AND tenant_id = %s`` and bound `None`, so the
statement was ``tenant_id = NULL``. **In SQL that is never true** - not even
for NULL - so the UPDATE matched zero rows and changed nothing, while the route
reported success.

Nothing caught it because every fake until now returned a row regardless of the
filter, so the tenant clause was never actually exercised. The real fix is to
omit the clause when the tenant is `None`, via a single `_scope()` helper now
used by every tenanted write: save, toggle, delete, key and origin operations.
Creating a destination still requires a real tenant, since an INSERT with a
NULL tenant would be nonsense.

Regression tests assert the bound parameters, not just the result: a `None`
tenant must produce no `tenant_id = %s` clause and no trailing NULL, while a
real tenant must still be restricted. This matters - dropping the clause is
correct for a super admin and would be a security hole for anyone else.

**Accepted 2026-11-23:** with the fix deployed, the edit persisted
`test_event_code=TEST62327`, the list showed `test mode`, and "Send test event"
produced a Meta event that Events Manager reported as *Received From: Server /
Manual Setup* with *User data keys: Email, User agent*. That is the full CAPI
path working, distinct from the browser pixel that was appearing before.

### D30: Per-request state lives on `flask.g`, and teardown is registered once

Reported from the live host: every admin page 500'd after a restart with
`AssertionError: The setup method 'teardown_appcontext' can no longer be called
on the application once it has handled its first request`.

`get_stores()` cached the connection on `current_app` and registered the
teardown hook there too. The hook was therefore added during request handling,
so request one worked and request two raised. Two changes:

- the stores are cached on `flask.g`, which is per-request, so a connection
  cannot leak across requests;
- the teardown hook is registered once, at blueprint registration, through
  `bp.record_once`.

Flask only enforces the "no setup after first request" rule when `TESTING` is
off, which is why the unit tests passed and the host failed. The regression
test therefore runs with `TESTING` disabled on purpose. Mutation-checked by
restoring the per-request registration: two tests fail, one on the connection
leak and one on the registration count.

### D31: The destination form exposes every adapter field

`test_event_code` was supported by the Meta adapter but had no input, so it
could not be set from the UI - it required editing the database. The add and
edit forms now render every field the adapter understands, even when unset,
driven by `DESTINATION_FIELDS` so the two cannot drift apart again.

Clearing the field removes the key rather than keeping a stale value: a
leftover test code keeps sending real events to Events Manager's Test Events
and they never reach live data, which is a confusing thing to debug.

### D29: The test-event button sends a matchable identifier

Reported from the live host: "Send test event" against Meta returned
`(#100) Invalid parameter — You haven't added sufficient customer information
parameter` (subcode 2804050). The synthetic event carried no `user_data`, and
Meta requires at least one of `em`/`ph`/`fbp`/`fbc`, so the button could never
succeed against Meta — a working destination looked broken.

The sample now carries a fixed placeholder hashed email
(`sha256("admin-test@example.invalid")`), which is not a real customer but
satisfies the identifier requirement. A test asserts the mapped payload always
contains one of the four identifiers, so this cannot regress.

The flash message also flattens provider errors now: Meta and TikTok nest the
reason inside `error`, and printing raw JSON buried the one useful sentence.

### D28: The setup wizard attaches to an existing tenant by slug

Reported from the live host: submitting the wizard with slug `herbsworld`,
which already existed from Phase 1, returned 500 with a duplicate-key error.
That is the *normal* path whenever the receiver was deployed before the admin,
so the wizard was wrong, not the input.

It now looks the slug up first:

- **Slug absent** - create the tenant, its first write key and origin, as
  before, and show the new key once.
- **Slug present** - create only the super-admin account and attach it to the
  existing tenant. No second tenant, no second key, and the existing write
  keys, origins and destinations are untouched.

The form warns before submitting when the slug is already taken, naming the
tenant it will attach to. A failed write now reports the exception in the page
instead of surfacing as a 500.

### D27: Two redirect defects found on the live host

**A raw `//` in a query string is a 500 before Flask runs.** Signed out,
`/admin/` bounced to `/admin/login?next=/admin/`, and LiteSpeed rejected the
URL: `next=/admin/` gave 500, `next=/admin` gave 200, `next=%2Fadmin%2F` gave
200. Flask itself handles the raw form fine (verified with its test client),
so the failure is entirely in the web server in front. The bounce now
percent-encodes the target, which fixes it without changing the flow. Worth
remembering: an unencoded value in a query string can fail at the server
before any application code is reached, so this class of bug is invisible to
in-process tests.

**`?next=` was an open redirect.** After a successful sign-in the code did
`redirect(request.args.get("next"))` with no validation, so
`/admin/login?next=https://evil.example` would have sent the user to an
attacker's site with a freshly authenticated session in their browser. It now
passes through `safe_next()`, which allows only local paths: anything
absolute, protocol-relative (`//evil.example`), or carrying a scheme falls
back to the overview. Both fixes are mutation-checked - reverting either one
fails the suite.

**Pip Install installed nothing, successfully.** cPanel's button reads
`requirements.txt` from the Application root, which for this deployment is the
document root, not the checkout. It reported success while installing nothing
from the repository, and `/admin` then failed with `ModuleNotFoundError:
No module named 'argon2'`. `install_deps.py` runs pip with the interpreter
already executing, against the repository's requirements file, and prints each
dependency's import status before and after so a no-op cannot pass for
success.

### D36: A server key signs its request, because a server has no Origin

Reaching parity with a hosted GTM container needed one thing the origin check
made impossible: **a server cannot post**. It has no `Origin` header, so every
server-to-server call got a silent 204 and wrote nothing.

A key now has a `kind`:

- **browser** (default, unchanged) proves itself with an `Origin` the tenant
  allowlisted. The key alone is not enough, which is what stops a copied key
  being used from anywhere.
- **server** proves itself with `HMAC-SHA256(server_secret, timestamp + "." +
  raw_body)`, sent as `X-PT-Timestamp` and `X-PT-Signature`.

The timestamp is inside the signed text and must be within five minutes, so a
captured request cannot be replayed. The comparison is `hmac.compare_digest`,
not `==`, so a wrong signature leaks no timing information. A server key with
no secret configured is refused outright rather than degrading to "no check".

Both failure modes return the same silent 204, so a caller cannot learn which
check rejected it. With `PYTRACKING_DEBUG=1` the reason is written to
`pytracking-debug.log`, because a silent 204 with no log is impossible to debug.

**This deliberately weakens the origin guarantee for server keys only.** A
server key is a bearer credential: whoever holds it and the secret can post.
Treat `sk_` keys like a database password, and prefer one per integration so a
leaked key is scoped and revocable.

### D37: The client IP is stored in clear, superseding D10

Owner decision, made with the cost stated: D10 said the address was never
stored, only an HMAC digest. Meta and GA4 both use the client IP as a match
key, and withholding it reduces reported conversions - which is the number the
whole system exists to improve.

So `events.client_ip` now holds the address, and it is forwarded as
`client_ip_address` (Meta) and `ip_override` (GA4). The hash is still computed
and stored, so existing joins keep working and a hash cannot be reversed by the
column's arrival.

Consequences, recorded rather than buried:

- The database now holds personal data in clear. Retention (D33) is what limits
  how long, at 90 days by default.
- `SECURITY.md` and the hardening checklist say so plainly.
- A tenant that promises otherwise should not receive this. Forwarding is
  unconditional today; per-tenant opt-out would be the next step if needed.

**Consent Mode v2** arrived with it. `events.consent_signals` holds Google's
four signals. A signal of `denied` withholds the event *from that destination*:
`ad_user_data` for Meta, Pinterest, Snap, LinkedIn, Klaviyo and Google Ads;
`analytics_storage` for GA4. A missing signal still forwards, for the same
reason as D34 - silence means the site never asked, and treating silence as
refusal would stop every site that has not adopted Consent Mode.

A withheld event is not an error. It gets its own terminal status,
`suppressed`, so it is not retried forever and does not pollute the dead-letter
queue with things that never failed.

### D38: Cookie kitting works here because the site is a subdomain

`my.herbsworld.net` and the shop share the registrable domain `herbsworld.net`,
so a cookie set with `Domain=.herbsworld.net` is **first-party** on both. That
is what makes this possible at all: browser third-party cookie blocking does
not apply, because the browser does not consider it third-party.

The receiver sets `_pt_id` on a granted origin only:

- `Secure`, `SameSite=Lax`, `HttpOnly=false` (the SDK must read it),
- two years,
- scoped to the registrable domain, derived from the request host.

Deriving it is deliberately naive - last two labels - which is right for
`herbsworld.net` and wrong for multi-part suffixes like `co.uk`. A wrong guess
sets a cookie on `.co.uk`, which browsers reject, so the failure is safe rather
than silent. `PYTRACKING_COOKIE_DOMAIN` overrides the guess.

The cookie is only set when the origin check passed. A rejected request gets no
state at all, which a test asserts.

`Access-Control-Allow-Credentials: true` accompanies it, only ever with the
exact proven origin echoed back - never `*`, which would be invalid with
credentials and would also mean any site could read the response.

### D39: Additional adapters are written to spec, not verified live

Six adapters were added: Klaviyo, Pinterest, Snapchat, LinkedIn, Google Ads,
alongside the original Meta, GA4 and TikTok.

**None of the six has been exercised against a live account.** They follow each
provider's published documentation and the existing adapter shape, and their
tests assert the request *shape* - keys, names, consent gating, identifier
requirements. A green test means "well-formed", not "the provider accepted it".

TikTok and Meta earned their error classification from real responses during
Phase 3. These did not. When one is wired up, check `last_error` on a dead
delivery rather than assuming the code is the problem - the same lesson as the
`tenant_id = NULL` bug, where the query looked right and matched nothing.

Two behaviours worth knowing:

- **Google Ads withholds an event that has no `gclid`.** Without a click id it
  cannot be attributed, so sending it would spend quota for nothing.
- **LinkedIn withholds an event with no email and no IP**, for the same reason.

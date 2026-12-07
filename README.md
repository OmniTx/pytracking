# pytracking

Server-side conversion tracking receiver and forwarder built for shared
hosting: Python 3.12/3.13 on cPanel with Passenger (WSGI), MySQL via
PyMySQL, Flask, and no Node build step.

Sends events from your own page to Meta Conversions API, GA4 Measurement
Protocol and TikTok Events API, with per-tenant write keys and origin
allowlists, browser-side PII hashing, and a durable retry queue.

## Status

**Phases 0-5 complete and accepted on a live cPanel host.**

| Phase | Scope |
| --- | --- |
| 0 | Host validation: Flask on Passenger, health and diagnostics |
| 1 | Schema and ingestion: tenants, keys, origins, events |
| 2 | Browser SDK, CORS, browser-side hashing |
| 3 | Forwarder and Meta / GA4 / TikTok adapters |
| 4 | Admin UI: setup, events, destinations, deliveries, audit |
| 5 | Hardening: retention, consent, security review, packaging |

Installation: [`INSTALL.md`](INSTALL.md). Deployment layout on this host:
[`DEPLOY.md`](DEPLOY.md). Every judgement call: [`DECISIONS.md`](DECISIONS.md).

## Quick start

```sh
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
python db/run_migration.py
python passenger_wsgi.py
```

Then seed a tenant, key and origin (`README` → Database setup below) and open
`/admin` for the setup wizard.

## Layout

```
passenger_wsgi.py       WSGI entry point (Passenger), defines `application`
forwarder.py            One forwarder pass, started by cron
purge.py                One retention pass, started by cron
genkeys.py              Generate the two admin secrets
install_deps.py         Install requirements into the app venv
diagnose.py             Environment/queue inspection (not served)
acceptance.py           End-to-end check over real HTTP (not served)
requirements.txt        Pinned dependencies
tracker/adapters/       Adapter base + meta, ga4, tiktok
tracker/forwarder.py    Queue logic: claim, send, back off, dead-letter
tracker/retention.py    Retention window and purge policy
tracker/store.py        MySQL store for the forwarder
tracker/admin*.py       Admin blueprint and stores
db/migrations/          Numbered schema migrations, applied in order
db/run_migration.py     Applies migrations (all of them by default)
static/pytracking.js    Browser SDK
static/test.html        SDK test page
tests/                  Offline tests, no network beyond 127.0.0.1
INSTALL.md              cPanel install, upgrade and backup guide
DEPLOY.md               The live layout on this host, and why
SECURITY.md             What is protected, and the hardening checklist
CONTRIBUTING.md         How to work on this
DECISIONS.md            Ambiguities resolved and open questions
CHANGELOG.md            Change history
```

## Configuration

All secrets come from environment variables. Copy `.env.example` to `.env`
and fill in real values. `.env` is git-ignored and must never be committed.

| Variable            | Purpose                                          |
| ------------------- | ------------------------------------------------ |
| `DB_HOST`           | MySQL host                                       |
| `DB_NAME`           | Database name                                    |
| `DB_USER`           | Database user                                    |
| `DB_PASSWORD`       | Database password                                |
| `PYTRACKING_IP_SALT`| HMAC salt for client-IP hashing (keep secret)    |
| `PYTRACKING_SESSION_SECRET` | Signs the admin session cookie; 32+ chars |
| `PYTRACKING_SECRET_KEY` | Fernet key encrypting destination credentials |

Generate a salt with:

```sh
python -c "import secrets; print(secrets.token_hex(32))"
```

## Database setup

```sh
python db/run_migration.py
```

The SQL file defaults to `db/migrations/001_init.sql` (resolved relative to
the script), so this also works from a hosting panel that accepts only a
script path. The migration is idempotent (`CREATE TABLE IF NOT EXISTS`) and
never drops data. Then insert a tenant, a write key, and at least one allowed
origin:

```sql
INSERT INTO tenants (name, slug, status) VALUES ('Demo', 'demo', 'active');
INSERT INTO tenant_keys (tenant_id, write_key, active)
    VALUES (1, 'demo-write-key', 1);
INSERT INTO tenant_origins (tenant_id, origin)
    VALUES (1, 'https://demo.example.com');
```

## Running the checks

```sh
python -m venv venv
# Windows: venv\Scripts\activate
# Linux/macOS: source venv/bin/activate
pip install -r requirements.txt

# Run the offline test suite (mocks DB and outbound calls, no network)
python -m unittest discover -s tests -v

# Start the dev server (not for production; Passenger serves passenger_wsgi.py)
python passenger_wsgi.py
```

With the server running:

```sh
# 204 for a valid event; 204 silently for bad key/origin; 400 bad fields;
# 413 for bodies over 16 KB
curl -i -X POST http://127.0.0.1:5000/api/v2/ev \
  -H 'Content-Type: application/json' \
  -H 'Origin: https://demo.example.com' \
  -d '{"wk":"demo-write-key","event_id":"evt-1","name":"page_view"}'

curl http://127.0.0.1:5000/healthz            # {"ok":true}
curl -i http://127.0.0.1:5000/diag/no-content # 204, Content-Length: 0
```

## Routes

| Route | Purpose |
| --- | --- |
| `POST /api/v2/ev` | event receiver (204 on success and on silent rejects) |
| `OPTIONS /api/v2/ev` | CORS preflight for browser clients |
| `GET /healthz` | health check, `{"ok": true}` |
| `GET /` | landing page with build marker and env-var presence |
| `GET /static/pytracking.js` | browser SDK |
| `GET /static/test.html` | SDK test page |
| `GET /diag/no-content` | confirms the host accepts our 204 framing |

Public diagnostics `/diag/db` and `/diag/outbound` were removed before Phase 2
because they exposed database and egress status; see `DECISIONS.md` D23.

## Browser SDK

```html
<script src="https://my.herbsworld.net/static/pytracking.js"></script>
<script>
  pytracking.init({
    url: "https://my.herbsworld.net/api/v2/ev",
    writeKey: "wk_...",          // tenant write key
    consent: true                // optional; sent as consent_state
  });
  pytracking.addToCart({ value: 19.5, currency: "EUR", email: "a@b.c" });
  pytracking.purchase({ value: 49.99, currency: "USD",
                        email: "a@b.c", phone: "+1 555 0100" });
</script>
```

`init()` sends a `page_view` automatically unless `autoPageView: false`.
Email and phone are SHA-256 hashed in the browser, so raw values are never
transmitted. The receiver only accepts origins listed in `tenant_origins` for
that tenant; see `DECISIONS.md` D24 for the CORS policy and payload shape.

## Admin

Served at `/admin` on the same app. On a fresh install it redirects to a
setup wizard that creates the first tenant, its write key and origin, and a
super-admin account.

- Users are scoped to a tenant; `super_admin` accounts span tenants.
- Passwords are argon2id. Every state-changing form carries a CSRF token.
- Sign-in is throttled per email and per hashed client IP.
- Event hashes are shown truncated, credentials only as `set`.
- Destinations can be tested with one synthetic event from the UI.

`PYTRACKING_SESSION_SECRET` and `PYTRACKING_SECRET_KEY` are required; without
them `/admin` returns 503 explaining which is missing. Losing
`PYTRACKING_SECRET_KEY` makes stored provider credentials unreadable — the
forwarder dead-letters rather than crashing, but the tokens must be re-entered.

## Forwarder

The receiver never calls a provider. `forwarder.py` does all outbound work and
is meant to be started by cron every minute:

```sh
python forwarder.py                  # one pass
python forwarder.py --limit 100      # claim more per pass
```

One pass materialises missing deliveries, claims what is due, sends, retries
with exponential backoff, and dead-letters after the attempt limit. Delivery
rows live in the `deliveries` table; provider settings in `destinations`:

```sql
INSERT INTO destinations (tenant_id, type, name, config_json, active) VALUES
  (1, 'meta', 'live', JSON_OBJECT(
     'pixel_id', '1234567890', 'access_token', 'EAAB...'), 1),
  (1, 'ga4', 'live', JSON_OBJECT(
     'measurement_id', 'G-XXXXXXX', 'api_secret', '...'), 1);
```

## Adapters

| Type | Endpoint | Notes |
| --- | --- | --- |
| `meta` | Conversions API | retries rate-limit codes; `fbc` built from `fbclid` |
| `ga4` | Measurement Protocol | IP sent as `ip_override` |
| `tiktok` | Events API 1.3 | reads its code from the body |
| `klaviyo` | Events API | needs a hashed email on the event |
| `pinterest` | Conversions API v5 | |
| `snap` | Marketing API v2 | |
| `linkedin` | Marketing API | needs an email or an IP |
| `google_ads` | `uploadClickConversions` | withheld with no `gclid` |

Private adapters can be installed under the `tracker.adapters` entry point; the
core never imports them.

**The last five are written to their providers' published documentation and have
not been run against a live account.** Their tests assert request shape, not
provider acceptance. Verify with a real credential before trusting one, and read
`last_error` on a failed delivery rather than assuming the adapter is correct.

## Consent

Two separate mechanisms, because Google split the concept:

**The blunt switch.** A stored `consent_state` of **0** stops the forwarder
entirely: the delivery is closed as `suppressed`. `NULL` still forwards.

**Consent Mode v2.** A `consent` map with any of `ad_storage`, `ad_user_data`,
`ad_personalization`, `analytics_storage` set to `granted` or `denied`. A
`denied` signal withholds the event from the destinations that depend on it —
`ad_user_data` for the ad platforms, `analytics_storage` for GA4. A signal that
was never sent does not withhold anything.

A withheld event is not an error: it gets its own `suppressed` status, so it is
never retried and does not appear in the dead-letter queue.

## Server-to-server

A browser key is checked against the origin allowlist. A **server key** has no
origin, so it signs instead:

```sh
TS=$(date +%s)
BODY='{"event_id":"ord-1042","name":"purchase","custom_data":{"value":49.99,"currency":"USD"}}'
SIG=$(printf '%s' "$TS.$BODY" | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $2}')

curl -X POST https://my.herbsworld.net/api/v2/ev \
  -H "Content-Type: application/json" \
  -H "X-PT-Timestamp: $TS" \
  -H "X-PT-Signature: $SIG" \
  --data "$BODY"
```

The timestamp is part of the signed text and must be within five minutes, so a
captured request cannot be replayed. Generate a server key in admin → Settings;
the secret is shown once.

## Retention

`purge.py` deletes history older than `PYTRACKING_RETENTION_DAYS` (default 90),
run by cron:

```sh
python purge.py --dry-run    # report the window, delete nothing
python purge.py              # one batch
```

- **Delivered** deliveries are deleted with their events.
- **Dead** and **pending** deliveries are always kept: a dead letter is the
  only record of a failure, and a pending row is unsent work.
- Events are deleted only once they have no delivery left, so nothing the
  forwarder still needs can disappear.
- One bounded batch per run; it says whether more remains.

## The blunt consent switch

Separate from Consent Mode above: a stored `consent_state` of **0** stops the
forwarder regardless of destination. `NULL` means the site supplied no signal
and still forwards. Set it from the SDK with `consent: false` when a visitor
refuses everything.

## Deployment

cPanel/Passenger deployment is documented in `DEPLOY.md`: the live layout, why
you must never press Save in the Python panel, and how to verify the startup
file after a pull.

On cPanel, Passenger loads `passenger_wsgi.py` and uses the `application`
object as the WSGI entry point.

## Acceptance testing

`acceptance.py` posts real HTTP to a deployed URL and verifies the whole path
through Passenger, the proxies and MySQL. Run it against staging:

```sh
PYTRACKING_BASE_URL=https://staging.example.net python acceptance.py
```

## License

Apache License 2.0. See `LICENSE` and `NOTICE`. Every source file carries an
SPDX header. Commits require a DCO sign-off (`git commit -s`).

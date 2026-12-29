# pytracking

Server-side conversion tracking receiver, admin UI, and async forwarder built
for **cPanel shared hosting with Python & Flask** (Passenger WSGI + MySQL/MariaDB
via PyMySQL, no Node build step, no long-running workers, no Docker required).
Also runs cleanly on any standard Linux, macOS, or Windows Python server.

Captures first-party browser and server-to-server events and forwards them to
Meta Conversions API, GA4 Measurement Protocol, TikTok Events API, Klaviyo,
Pinterest, Snapchat, LinkedIn, Google Ads, and custom HTTP/sGTM Server
Templates (`server_template`) with per-tenant write keys, origin allowlists,
browser-side PII hashing, Consent Mode v2 gating, automatic IP geolocation,
and a durable retry queue plus built-in WooCommerce + GTM integration.

## cPanel (Python + Flask + Passenger) setup

Designed for cPanel's **Setup Python App** (Python 3.11–3.13, Passenger WSGI):

1. **Create MySQL DB & user** in cPanel -> **MySQL Databases**.
2. **Clone repo** in **Git Version Control** to `repositories/pytracking`.
3. **Create Python App** in **Setup Python App**:
   - **Application root:** `repositories/pytracking`
   - **Application startup file:** `passenger_wsgi.py`
   - **Application Entry point:** `application`
4. **Generate secrets & install deps** via **Execute python script**:
   - Run `repositories/pytracking/genkeys.py` and add `DB_HOST`, `DB_NAME`,
     `DB_USER`, `DB_PASSWORD`, `PYTRACKING_IP_SALT`,
     `PYTRACKING_SESSION_SECRET`, and `PYTRACKING_SECRET_KEY` in Environment
     variables (click **Update**).
   - Run `repositories/pytracking/install_deps.py` to install Flask, PyMySQL,
     argon2-cffi, and cryptography into the app's virtualenv.
   - If your domain document root is separate from `repositories/pytracking`,
     copy `deploy/passenger_wsgi.py` into the document root.
5. **Run migrations** via **Execute python script**:
   `repositories/pytracking/db/run_migration.py`.
6. **Open `/admin`** to create your super-admin account, tenant, write key, and
   allowed origin, then add cron jobs for `forwarder.py` (every minute) and
   `purge.py` (daily).

Full step-by-step cPanel instructions, upgrades, backups, and troubleshooting:
[`INSTALL.md`](INSTALL.md).

Full Meta Pixel + CAPI, GA4, Google Tag Manager, Cloudflare Gateway, and
WooCommerce tracking setup guide: [`SETUP_GUIDE.md`](SETUP_GUIDE.md).

**Documentation site:** [`docs/index.html`](docs/index.html) — searchable,
self-contained, no build step. Open it locally or publish the `docs/` folder
with GitHub Pages.

## Easy CLI install (VPS / local)

Works on Linux, macOS, and Windows with Python 3.10+ and MySQL/MariaDB:

```sh
git clone https://github.com/OmniTx/pytracking.git
cd pytracking
python install.py
```

`install.py` handles everything in one step:

1. Creates `venv/` and installs `requirements.txt`.
2. Creates `.env` and automatically generates random values for
   `PYTRACKING_IP_SALT`, `PYTRACKING_SESSION_SECRET`, and `PYTRACKING_SECRET_KEY`.
3. Prompts for your MySQL credentials (`DB_HOST`, `DB_NAME`, `DB_USER`,
   `DB_PASSWORD`) and runs `db/run_migration.py`.

For non-interactive / scripted setups:

```sh
python install.py --yes --db-host localhost --db-name pytracking --db-user pytracking_user --db-password 'your-password'
```

Then start the app and open `/admin` in your browser to finish the first-time
setup wizard (creates your super-admin account, first tenant, write key, and
allowed origin):

```sh
# Linux / macOS
venv/bin/python passenger_wsgi.py

# Windows
venv\Scripts\python passenger_wsgi.py
```

For shared cPanel hosting (no terminal / Passenger setup), see
[`INSTALL.md`](INSTALL.md).

## Manual setup

```sh
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # Fill in DB_* and secrets (or run: python genkeys.py)
python db/run_migration.py
python passenger_wsgi.py
```

`passenger_wsgi.py`, `forwarder.py`, `purge.py`, and `db/run_migration.py`
automatically load `.env` from the repository root when variables are not
already set in the process environment.

## Layout

```
install.py              One-step cross-platform installer
passenger_wsgi.py       WSGI entry point (defines `application`) and receiver
forwarder.py            One forwarder pass (run via cron)
purge.py                One retention pass (run via cron)
genkeys.py              Generate IP salt, session secret, and Fernet key
reset_password.py       Reset an admin password and clear sign-in lockouts
install_deps.py         Install requirements into the active cPanel venv
diagnose.py             Environment and queue inspection script
acceptance.py           End-to-end HTTP verification script
requirements.txt        Pinned dependencies
tracker/                Core app: admin blueprint, store, crypto, forwarder, adapters
tracker/adapters/       Built-in provider adapters and base class
db/migrations/          Consolidated idempotent schema (`001_init.sql`)
db/run_migration.py     Applies schema cleanly to MySQL/MariaDB
static/pytracking.js    Zero-dependency browser SDK
static/test.html        Interactive SDK test page
tests/                  Offline unittest suite (no live DB or network needed)
deploy/passenger_wsgi.py Bootstrap file for cPanel separate-docroot setups
INSTALL.md              cPanel install, upgrade, and backup guide
SECURITY.md             Security model and hardening checklist
CONTRIBUTING.md         How to contribute
```

## Configuration

| Variable | Required | Purpose |
| --- | --- | --- |
| `DB_HOST` | Yes | MySQL host (usually `localhost`) |
| `DB_NAME` | Yes | Database name |
| `DB_USER` | Yes | Database user |
| `DB_PASSWORD` | Yes | Database password |
| `PYTRACKING_IP_SALT` | Yes | HMAC salt for client-IP hashing |
| `PYTRACKING_SESSION_SECRET` | Yes | Signs admin session cookies (32+ chars) |
| `PYTRACKING_SECRET_KEY` | Yes | Fernet key encrypting destination credentials at rest |
| `PYTRACKING_TIMEZONE` | No | Display & DB timezone offset or IANA zone (default `+06:00`) |
| `PYTRACKING_INSTANT_FORWARD` | No | Instant post-ingest delivery (`1`/`inline` default, `async`, or `0`) |
| `PYTRACKING_IP_GEO` | No | Automatic IP geolocation lookup (`1` default, `0` to disable) |
| `PYTRACKING_RETENTION_DAYS` | No | Days of history kept by `purge.py` (default `90`) |
| `PYTRACKING_COOKIE_DOMAIN` | No | Override cookie domain for multi-part TLDs (e.g. `.example.co.uk`) |
| `PYTRACKING_SDK_PATH` | No | Custom URL path alias for the browser SDK (default `/m/sdk.js`, `/sdk.js`) |
| `PYTRACKING_COLLECT_PATH` | No | Custom URL path alias for the collector (default `/c/ev`) |
| `PYTRACKING_INSECURE_COOKIES` | No | Set to `1` only for local HTTP-only testing without HTTPS |
| `PYTRACKING_DEBUG` | No | Set to `1` to write receiver tracebacks to `pytracking-debug.log` |

## Routes

| Route | Purpose |
| --- | --- |
| `POST /api/v2/ev` | Event receiver (`204` on success and silent rejects; aliased at `/c/ev`) |
| `OPTIONS /api/v2/ev` | CORS preflight for browser clients |
| `POST /api/v2/wh/<provider>` | Signed webhook receiver (`shopify`, `woocommerce`, `stripe`, `generic`) |
| `GET /healthz` | Health check (`{"ok": true}`) |
| `GET /` | Customizable public landing page (editable in Admin → Landing; hides internal details) |
| `GET /admin` | Admin console (Overview + EMQ, Events, Deliveries, Destinations, Sources & SDK + WooCommerce/GTM export, Tenants (super admin), Users, Debugger, System Health, Landing, Audit, Profile) |
| `GET /static/pytracking.js` | Browser SDK (also served at `/m/sdk.js` and `/sdk.js`) |
| `GET /static/test.html` | Interactive SDK test page |
| `GET /diag/no-content` | Confirms host proxy accepts framed `204` responses |

## Browser SDK

```html
<script src="https://track.example.com/static/pytracking.js"></script>
<script>
  pytracking.init({
    url: "https://track.example.com/api/v2/ev",
    writeKey: "wk_...",          // tenant write key
    consent: true                // optional; sent as consent_state
  });
  pytracking.addToCart({ value: 19.5, currency: "EUR", email: "a@b.c" });
  pytracking.purchase({
    value: 49.99,
    currency: "USD",
    email: "a@b.c",
    phone: "+1 555 0100"
  });
</script>
```

`init()` sends a `page_view` automatically unless `autoPageView: false`. Email,
phone, first name, and last name are SHA-256 hashed in the browser so raw
values are never transmitted. Browser requests are accepted only from origins
listed in `tenant_origins` for that tenant.

Pass `dataLayer: true` in `pytracking.init()` to push events with `pt_event_id`
into `window.dataLayer` for Google Tag Manager, or use the returned `event_id`
from `pytracking.track()` / `pytracking.purchase()` to deduplicate alongside
browser pixels (`fbq`).

## WooCommerce + GTM integration

A ready-to-install single-file WordPress plugin lives at
`integrations/woocommerce/pytracking-woocommerce.php` (also downloadable directly
from **Admin -> Sources & SDK -> WooCommerce & GTM**):

- Tracks `page_view`, `view_item`, `add_to_cart` (including AJAX shop-grid fragments),
  `checkout`, `purchase`, and `delivered_purchase` with deterministic
  `event_id` (`wc-<order_id>`, delivered: `wc-<order_id>-delivered`).
- **COD hybrid model:** `purchase` fires at order placement for ad learning;
  `delivered_purchase` fires once when the order is marked Completed
  (delivered + cash collected) as the revenue truth signal.
- **Once-only browser Purchase:** order meta guard stops reloads, new tabs,
  and new sessions from refiring browser Purchase; server Purchase is sent
  separately and deduplicates by `event_id` in Meta Test Events.
- **EMQ identity:** persistent first-party `_pt_id` cookie as `external_id`,
  known email/phone hashes remembered after checkout/login, and stored
  `fbclid` passed server-side so Meta derives `fbc` without the cookie.
- Matches **WooCommerce Product ID** by default (or optional **Product SKU**)
  across `content_ids` / `contents` so **CTX Feed** Facebook & Google Catalog
  feeds stay in sync for Meta Advantage+ Catalog Ads.
- SHA-256 hashes billing email, phone, first name, and last name before sending,
  and enriches **Order Attribution & Insights** inside WooCommerce Edit Order
  (Paid Ads, Organic Google/App Search, AI Assistants, Social, UTMs, Click IDs).
- Syncs `pt_event_id` + `pt_ga4_event` to GTM `dataLayer` (export starter
  `pytracking-gtm-container.json` from **Admin -> Sources & SDK**: GA4 config
  and event tags, `pt_begin_checkout` trigger, ecommerce variables; replace
  the `G-XXXX` placeholder after import) and passes
  `{eventID}` to `fbq()` so browser + server events deduplicate cleanly.
- Supports direct server-to-server order completion hooks and/or WooCommerce
  webhooks (`/api/v2/wh/woocommerce?wk=sk_...`).

See [`SETUP_GUIDE.md`](SETUP_GUIDE.md) for full Meta Pixel/CAPI, GA4, GTM,
Cloudflare Google Tag Gateway, and **CTX Feed → Meta Catalog** instructions.

## Admin UI

Served at `/admin` with a modern SaaS UI (monochrome graphite with acid-lime
accents, light/dark theme toggle, sharp 2px corners, mono labels) covering Overview, Events, Deliveries, Destinations,
Sources & SDK, Tenants, Users, Debugger, System, Landing, Audit, and Profile. The public
landing page at `/` uses the same visual language. On a fresh install it redirects to a setup wizard that
creates the first tenant, its write key and allowed origin, and a `super_admin`
account.

- Users are scoped to a tenant; `super_admin` accounts span tenants. Super
  admins provision tenants (name, slug, optional first origin, browser+server
  key pair shown once) and can rename or disable/enable them; tenants are
  never deleted from the UI. Tenant admins manage their own tenant's users
  (create, deactivate/reactivate, password reset); viewers are read-only.
- Passwords use argon2id; every state-changing form carries a CSRF token.
- Sign-in is throttled per email and per hashed client IP.
- Event hashes are masked in the UI; provider tokens are stored encrypted and
  displayed only as `set`.
- Destinations can be tested with a synthetic event directly from the UI,
  and deleted with confirmation. Creating one requires its provider
  identifier and credential, so empty destinations cannot be saved.

Losing `PYTRACKING_SECRET_KEY` makes stored provider credentials unreadable
(the forwarder dead-letters deliveries rather than crashing, and tokens must
be re-entered).

## Forwarder and cron

The receiver never calls external APIs. `forwarder.py` handles all outbound
deliveries and is designed to run every minute via cron:

```sh
python forwarder.py                  # one pass (default batch 50)
python forwarder.py --limit 100      # claim more per pass
```

One pass materialises pending deliveries, claims due rows with a per-run lock,
sends to each active destination, retries transient failures with exponential
backoff, and dead-letters after the attempt limit.

`purge.py` deletes delivered history older than `PYTRACKING_RETENTION_DAYS`
(default `90`) while preserving pending and dead-letter rows. Run it once a
day via cron:

```sh
python purge.py --dry-run    # report the window, delete nothing
python purge.py              # delete one bounded batch
```

On cPanel, schedule both with absolute paths and no leading `cd` (`cd` takes
a directory, so `cd /path/python script.py` fails before Python ever runs):

```cron
* * * * *  /home/<user>/virtualenv/repositories/pytracking/<ver>/bin/python /home/<user>/repositories/pytracking/forwarder.py >> /home/<user>/repositories/pytracking/forwarder.log 2>&1
17 3 * * * /home/<user>/virtualenv/repositories/pytracking/<ver>/bin/python /home/<user>/repositories/pytracking/purge.py >> /home/<user>/repositories/pytracking/purge.log 2>&1
```

Each script self-rotates its cron log at startup: once `forwarder.log` or
`purge.log` passes 5 MB it is trimmed in place to the last 256 KB tail, so
the logs stay bounded without external rotation.

## Adapters

| Type | Endpoint | Notes |
| --- | --- | --- |
| `meta` | Conversions API | Retries rate-limit codes; `fbc` built from `fbclid` |
| `ga4` | Measurement Protocol | Stitches `_ga` `client_id` + `_ga_*` `session_id`, `ip_override`, and `DebugView` mode |
| `tiktok` | Events API 1.3 | Reads status code from response body |
| `klaviyo` | Events API | Requires a hashed email on the event |
| `pinterest` | Conversions API v5 | |
| `snap` | Marketing API v2 | |
| `linkedin` | Marketing API | Requires an email or an IP |
| `google_ads` | `uploadClickConversions` | Withheld when `gclid` is absent |
| `server_template` | Custom HTTP / sGTM | Admin-editable JSON payload/header template, presets, Bearer/secret injection |

Private adapters can be installed via the `tracker.adapters` Python entry-point
group without modifying core code.

> **Note:** `klaviyo`, `pinterest`, `snap`, `linkedin`, and `google_ads` were
> written to their providers' published specifications and have not been run
> against live accounts. Test with real credentials and inspect `last_error` in
> the delivery queue before relying on them in production.

## Consent

Two mechanisms are supported:

- **Global switch (`consent_state`):** Setting `consent: false` in the SDK
  stores `consent_state = 0`, which stops forwarding for all destinations. `NULL`
  still forwards.
- **Consent Mode v2 (`consent` map):** Signals `ad_storage`, `ad_user_data`,
  `ad_personalization`, and `analytics_storage` (`granted` or `denied`). A
  `denied` signal withholds the event from destinations that depend on it
  (`ad_user_data` for ad platforms, `analytics_storage` for GA4) and marks the
  delivery `suppressed` rather than failed.

## Server-to-server & webhooks

A browser key (`wk_...`) validates the `Origin` header. A server key
(`sk_...`, created in **Admin -> Sources & SDK**) authenticates via HMAC-SHA256:

```sh
TS=$(date +%s)
BODY='{"wk":"sk_...","event_id":"ord-1042","name":"purchase","custom_data":{"value":49.99,"currency":"USD"}}'
SIG=$(printf '%s' "$TS.$BODY" | openssl dgst -sha256 -hmac "$SECRET" -hex | awk '{print $2}')

curl -X POST https://track.example.com/api/v2/ev \
  -H "Content-Type: application/json" \
  -H "X-PT-Timestamp: $TS" \
  -H "X-PT-Signature: $SIG" \
  --data "$BODY"
```

Timestamps must be within 5 minutes of server time to prevent replay.

**Commerce webhooks** can also post directly to `/api/v2/wh/<provider>?wk=sk_...`
using your `sk_...` signing secret:

- `shopify` (`X-Shopify-Hmac-Sha256`)
- `woocommerce` (`X-WC-Webhook-Signature`)
- `stripe` (`Stripe-Signature`)
- `generic` (`X-PT-Timestamp` + `X-PT-Signature`)

Customer emails and phones are SHA-256 hashed on ingest before storage.

## Running tests

The test suite runs completely offline (MySQL and HTTP calls are faked/local):

```sh
python -m unittest discover -s tests -v
```

To run end-to-end checks against a live server and database:

```sh
PYTRACKING_BASE_URL=https://staging.example.com python acceptance.py
```

## License

Apache License 2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

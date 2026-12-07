# Deployment

How `my.herbsworld.net` is actually wired, and how to change it without
breaking it. Recorded from the live host (decisions D20 and D22).

## Live layout

| Piece | Path |
| --- | --- |
| Passenger application root | `/home/herbswor/my.herbsworld.net` |
| Passenger config | `/home/herbswor/my.herbsworld.net/.htaccess` |
| Startup file (thin bootstrap) | `/home/herbswor/my.herbsworld.net/passenger_wsgi.py` |
| Git checkout (the real code) | `/home/herbswor/repositories/pytracking` |
| Module that actually serves | `/home/herbswor/repositories/pytracking/passenger_wsgi.py` |
| Virtualenv / Python | `/home/herbswor/virtualenv/my.herbsworld.net/3.13/bin/python` |

`PassengerAppRoot` points at the **domain directory**, not the checkout. The
docroot holds only `.htaccess` plus a small bootstrap
(`deploy/passenger_wsgi.py` in this repo) which loads the checkout's module by
absolute path. The landing page's "Executing file" line is the proof: it
reports the `~/repositories/pytracking` copy.

**One copy of the code only.** The checkout is the deployed copy. Do not leave
a second copy in the docroot - a fix could land in the folder that is not
being served. The docroot should contain exactly `.htaccess` and the
bootstrap.

## Never press Save in the Python panel

Saving (or destroying and re-creating) the Python app makes cPanel rewrite
`passenger_wsgi.py`, usually with this placeholder:

```python
import imp
wsgi = imp.load_source('wsgi', 'passenger_wsgi.py')
```

That re-imports itself until `RecursionError`, so the app cannot start. It
appeared once already as a 488-byte file.

If you must save, restore the file afterwards:

- docroot `passenger_wsgi.py` -> the bootstrap (about 20 lines, uses
  `importlib` to load from `~/repositories/pytracking`)
- repo `passenger_wsgi.py` -> unchanged from git

## After every pull

```sh
# in the checkout
git status --short          # should be clean
wc -c passenger_wsgi.py     # must be the real module (several KB), not 488 bytes
```

Then run `diagnose.py` (from the checkout, via the panel's *Execute python
script* box). It reports the startup file state directly:

```
--- startup file ---
passenger_wsgi.py          real WSGI module
```

If it says `CPANEL STUB - app cannot start`, restore the file as above.

## Environment variables

Set in cPanel's Python panel and **Update** to apply. The code reads
`os.environ` only; it does not load `.env`.

| Name | Notes |
| --- | --- |
| `DB_HOST` | `localhost` on cPanel |
| `DB_NAME` | e.g. `herbswor_tracking_db` |
| `DB_USER` | cPanel prefixes and truncates user names |
| `DB_PASSWORD` | rotate periodically; never commit |
| `PYTRACKING_IP_SALT` | HMAC salt for client-IP hashing |
| `PYTRACKING_DEBUG` | optional; `1` logs receiver tracebacks to `pytracking-debug.log` |

## Deploying a change

1. Push to `main`.
2. cPanel -> Git Version Control -> pytracking -> **Update from Remote**.
3. Restart the app in the Python panel.
4. Run `acceptance.py` from the checkout (see below).

## What must not live on the public host

`diagnose.py`, `acceptance.py`, and any other tooling stay **out of the
docroot** and should be removed from the served tree once a deployment is
verified. They are development tools, not part of the application.

Run them from the checkout directory only; never copy them into
`~/my.herbsworld.net/`.

## Acceptance testing

`acceptance.py` posts real HTTP to the deployed URL and verifies the whole
path through Passenger, LiteSpeed, the proxies and MySQL.

- Against **staging**, not production, once Phase 2 lands.
- It creates and removes its own tenant, key, origin and events.
- Override the target with `PYTRACKING_BASE_URL`.

```sh
PYTRACKING_BASE_URL=https://staging.example.net python acceptance.py
```

## Browser SDK (Phase 2)

The SDK ships as part of the app and is served by Flask:

```
https://my.herbsworld.net/static/pytracking.js
https://my.herbsworld.net/static/test.html
```

Both live in the checkout's `static/` directory, so they deploy with a normal
`git pull` and need no extra web-server configuration. No build step: the
file in `static/` is the artifact (4.99 KB with comments and layout stripped).

### Prepare the test tenant

Use a throwaway tenant and key. Never add test origins to a real tenant.

```sql
INSERT INTO tenants (name, slug, status)
VALUES ('SDK Test', 'sdk-test', 'active');

-- put the id from the previous statement here
INSERT INTO tenant_keys (tenant_id, write_key, active)
VALUES (<id>, 'wk_sdk_test_001', 1);

INSERT INTO tenant_origins (tenant_id, origin) VALUES
  (<id>, 'http://localhost:8000'),      -- cross-origin test page
  (<id>, 'https://my.herbsworld.net');  -- same-origin test page
```

Origins must match exactly: scheme, host and port, no trailing slash.
`file://` sends `Origin: null` and will not match.

### Cross-origin test (exercises CORS)

```sh
cd <folder containing static/test.html>
python -m http.server 8000
```

Then open `http://localhost:8000/test.html?wk=wk_sdk_test_001`.

The test page disables the SDK's automatic `page_view` so every event is a
deliberate click; the production default still fires one on `init()`.

### Same-origin test (production-like HTTPS)

Open
`https://my.herbsworld.net/static/test.html?wk=wk_sdk_test_001`.

### Verify what landed

```sql
SELECT id, tenant_id, event_id, name, received_at,
       JSON_EXTRACT(payload_json, '$.user_data.em') AS email_hash,
       JSON_EXTRACT(payload_json, '$.user_data.fbp') AS fbp,
       source_origin, user_agent
FROM events
WHERE tenant_id = <id>
ORDER BY id DESC
LIMIT 20;
```

Each click should add exactly one row. Clicking **replay last event_id** must
not add another. The `email_hash` should be 64 hex characters, and no raw
email or phone should appear anywhere in `payload_json`.

### Clean up before go-live

```sql
DELETE FROM events   WHERE tenant_id = <id>;
DELETE FROM tenant_keys   WHERE tenant_id = <id>;
DELETE FROM tenant_origins WHERE tenant_id = <id>;
DELETE FROM tenants  WHERE id = <id>;
```

## Forwarder and destinations (Phase 3)

### Apply the migration

```sh
python db/run_migration.py
```

With no `--file` it applies every migration in `migrations/` in order, so this
adds `destinations` and `deliveries` on top of the Phase 1 tables. Every
migration uses `CREATE TABLE IF NOT EXISTS`, so re-running is safe.

### Add a destination

Credentials live in `destinations.config_json`. Pick the fields the adapter
needs:

```sql
-- Meta Conversions API
INSERT INTO destinations (tenant_id, type, name, config_json, active) VALUES
  (<tenant id>, 'meta', 'live', JSON_OBJECT(
     'pixel_id', '<pixel id>',
     'access_token', '<system user token>',
     'api_version', 'v20.0'), 1);

-- GA4 Measurement Protocol
INSERT INTO destinations (tenant_id, type, name, config_json, active) VALUES
  (<tenant id>, 'ga4', 'live', JSON_OBJECT(
     'measurement_id', 'G-XXXXXXX',
     'api_secret', '<measurement protocol secret>'), 1);

-- TikTok Events API
INSERT INTO destinations (tenant_id, type, name, config_json, active) VALUES
  (<tenant id>, 'tiktok', 'live', JSON_OBJECT(
     'pixel_code', '<pixel code>',
     'access_token', '<events api token>'), 1);
```

A meta destination can also take `"test_event_code"` to send to the Events
Manager test view. `active = 0` stops new deliveries without deleting history.

### Cron

cPanel -> Cron Jobs -> once per minute:

```
/home/herbswor/virtualenv/my.herbsworld.net/3.13/bin/python /home/herbswor/repositories/pytracking/forwarder.py >/dev/null 2>&1
```

The script adds its own directory to `sys.path`, so it does not depend on the
working directory cron uses.

### Verify without waiting for cron

Run it from the panel (path only) or over SSH:

```
/home/herbswor/repositories/pytracking/forwarder.py
```

It prints one pass:

```
materialised: 3
claimed: 3
delivered: 3
retried: 0
dead: 0
```

Then inspect the queue:

```sql
SELECT status, COUNT(*) FROM deliveries GROUP BY status;

SELECT id, destination_id, status, attempts, next_attempt_at,
       last_status_code, LEFT(last_error, 120) AS error
FROM deliveries
ORDER BY id DESC LIMIT 20;
```

A delivery is due again once `next_attempt_at` passes and its lock has expired.
Requeue a dead letter after fixing the cause:

```sql
UPDATE deliveries SET status = 'pending', attempts = 0,
       next_attempt_at = NOW(), locked_until = NULL, claim_token = NULL
WHERE id = <delivery id>;
```

A stuck row (a run killed mid-send) becomes claimable again when
`locked_until` passes; nothing else is needed.

### Inspect without writing SQL

`diagnose.py` (run from the panel, path only) now includes a read-only
summary after the connection check: tenants with active-key counts and
origins, destinations with their identifier settings, credential keys reported
only as `set`/`MISSING`, delivery counts by status, and the last ten
deliveries with their status code and error. Nothing secret is printed, so
its output is safe to share.

```
--- tenancy ---
tenant     id=1 slug='herbsworld' active active_keys=1
origins    https://herbsworld.net, https://my.herbsworld.net

--- destinations ---
destination  id=1 tenant=1 type=meta name='live' active=1
config       pixel_id='118...', api_version='v20.0'
credentials  access_token=set

--- deliveries ---
by status  delivered=2
delivery   id=5 dest=2(ga4) delivered attempts=1 code=204
delivery   id=4 dest=1(meta) delivered attempts=1 code=200
```


## Admin UI (Phase 4)

### Before first use

Apply the migrations and set the two new variables:

```sh
python db/run_migration.py      # applies 001-004
```

| Variable | Generate with |
| --- | --- |
| `PYTRACKING_SESSION_SECRET` | `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `PYTRACKING_SECRET_KEY` | `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"` |

Add both in the Python panel and **Update**, then restart. With either
missing, `/admin` returns 503 naming the one it needs.

**Re-run Pip Install** first — `argon2-cffi` and `cryptography` are new.

> **The Pip Install button reads the wrong file.** It installs from the
> *Application root*, which here is the document root `~/my.herbsworld.net`;
> the requirements file lives in the checkout. It reports success while
> installing nothing useful, and `/admin` then fails with
> `ModuleNotFoundError: No module named 'argon2'`.
>
> Use `install_deps.py` instead, from the panel's script box:
>
> ```
> /home/herbswor/repositories/pytracking/install_deps.py
> ```
>
> It runs pip with the interpreter already executing (the app's venv), against
> the repository's `requirements.txt`, then prints which imports work before
> and after. If anything is still missing it says so rather than reporting
> success.

### Generating the secrets without a terminal

```
/home/herbswor/repositories/pytracking/genkeys.py
```

Prints `PYTRACKING_SESSION_SECRET` and `PYTRACKING_SECRET_KEY` once, using only
the standard library, so it works before `cryptography` is installed. Paste
both into the Environment variables section, then click **Update** — adding a
variable without Update does nothing.

### First run

Open `https://my.herbsworld.net/admin`. With no accounts it redirects to the
setup wizard, which creates the tenant, a write key, an origin and a
super-admin account. The write key is shown once.

### Encrypting an existing destination

Migration 004 adds `config_enc` but leaves `config_json` alone, so existing
rows keep working. To move them across, open each destination in the admin and
save it — the config is re-written encrypted. Find any that are still plain:

```sql
SELECT id, type, name FROM destinations WHERE config_enc IS NULL;
```

Saves require the credential fields to be re-entered (they are shown only as
`set`). Keep `PYTRACKING_SECRET_KEY` backed up: without it, `config_enc` cannot
be decrypted and the tokens must be regenerated with each provider. The
forwarder dead-letters rather than crashing, so nothing is lost silently.

### What the screens do

| Path | Purpose |
| --- | --- |
| `/admin/` | per-tenant metrics and recent events |
| `/admin/events` | filterable list, hashes truncated |
| `/admin/events/<id>` | full payload with PII masked, plus its deliveries |
| `/admin/destinations` | CRUD, enable/disable, send a test event |
| `/admin/deliveries` | queue by status, requeue dead letters |
| `/admin/settings` | write keys, allowed origins, snippet |
| `/admin/audit` | super admin only |

### Operational notes

- **Sign-in throttling:** 5 failures per email, 20 per client IP, in 15
  minutes. Counters live in `login_attempts`; clear an email's with
  `DELETE FROM login_attempts WHERE email = '...' AND succeeded = 0;`.
- **Sessions are cookie-only** and re-read the user each request, so
  deactivating an account takes effect immediately. There is no session table
  to purge.
- **The admin shares the receiver's domain.** Accepted for now (D26); moving
  the blueprint to its own vhost is the isolation step if needed.
- **HTMX is a placeholder.** `static/htmx.min.js` is a no-op, so every form
  works as an ordinary POST. Requeueing reloads the page. Drop the real htmx
  bundle in that path to get the partial update.

## Public routes

| Route | Purpose |
| --- | --- |
| `POST /api/v2/ev` | event receiver |
| `OPTIONS /api/v2/ev` | CORS preflight for browsers |
| `GET /healthz` | health check |
| `GET /` | landing page |
| `GET /static/pytracking.js` | browser SDK |
| `GET /static/test.html` | SDK test page |
| `GET /diag/no-content` | confirms the host accepts our 204 framing |

`/diag/db` and `/diag/outbound` were removed before Phase 2 (decision D23):
they exposed database and egress status on a public URL.

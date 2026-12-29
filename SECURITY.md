# Security policy

## Reporting a vulnerability

Report vulnerabilities privately rather than in a public issue. Use GitHub's
**Report a vulnerability** button on the Security tab of this repository to open
a private advisory, and include:

- what you can do that you should not be able to,
- the smallest request or page that demonstrates it,
- the version or commit you tested.

## Scope

In scope: this repository's code — the receiver, browser SDK, forwarder, admin
UI, and database schema.

Out of scope: the hosting platform (cPanel, LiteSpeed, Passenger, reverse
proxies), provider behaviour (Meta, Google, TikTok, etc.), and anything
reachable only with valid credentials you already hold.

## Security model

**Ingest**
- Write keys resolve to a tenant; an unknown, missing, inactive, or malformed
  key returns a silent `204`, so key validity cannot be probed.
- Browser keys require the `Origin` header to appear in that tenant's
  `tenant_origins` allowlist (fail-closed: no configured origins means no
  writes).
- Bodies over 16 KB are rejected with `413`.
- `(tenant_id, event_id)` is unique, so a replay stores one row.
- The visitor's IP is stored in `events.client_ip` because Meta and GA4 use it
  as a match key; an HMAC-SHA256 digest is also stored in `client_ip_hash`.
  Retention (`PYTRACKING_RETENTION_DAYS`, default 90) bounds how long data is
  kept.
- Consent Mode v2 signals are honoured per destination, and withheld events are
  closed as `suppressed` rather than forwarded.
- The `wk` write key is stripped from the stored `payload_json`.

**Server keys**
- A key with `kind = 'server'` bypasses the browser `Origin` check and
  authenticates by HMAC-SHA256 (`X-PT-Timestamp` + `X-PT-Signature`). Treat
  `sk_` keys and `server_secret` like database passwords.
- The signed text includes a timestamp that must be within 5 minutes, and
  signature comparison is constant-time (`hmac.compare_digest`).
- A server key with no secret configured is refused.

**Credentials**
- Destination configs are encrypted at rest with Fernet (`PYTRACKING_SECRET_KEY`).
- Provider tokens are masked in every admin response and shown only as `set`.
- Error text is redacted before being stored in `deliveries.last_error`.

**Admin**
- Passwords use argon2id; sessions use signed cookies re-validated against the
  database on each request so account deactivation takes effect immediately.
- Every state-changing `POST` requires a CSRF token compared in constant time.
- Sign-in is throttled per email (5 failures / 15 min) and per hashed IP (20
  failures / 15 min).
- Tenant scoping is enforced in `scoped_tenant()` and applied to every query.
- `?next=` redirects are restricted to local paths to prevent open redirects.
- PII in the admin UI is masked before rendering.

**Known limitations**
- **Credential encryption depends on backing up `PYTRACKING_SECRET_KEY`.**
  Losing the key makes stored tokens unreadable; the forwarder dead-letters
  deliveries rather than crashing, and tokens must be re-entered.
- **The admin UI shares the receiver's Flask app.** Isolate `/admin` behind a
  separate virtual host or access control at the proxy layer if required.
- **No built-in rate limiting on `/api/v2/ev`.** Because multi-worker WSGI
  deployments do not share in-process memory, apply rate limiting at the reverse
  proxy / WAF layer.
- **Legacy `config_json` plaintext rows** written prior to migration 004 stay
  plaintext until re-saved in the admin UI (`SELECT id FROM destinations WHERE
  config_enc IS NULL;`).
- **HTMX is a no-op placeholder.** `static/htmx.min.js` is intentionally a
  placeholder so forms work as standard HTTP POSTs without vendoring external
  minified bundles.

## Hardening checklist

- [ ] `PYTRACKING_SECRET_KEY` set, backed up, and identical across all workers.
- [ ] `PYTRACKING_SESSION_SECRET` set (at least 32 characters).
- [ ] `PYTRACKING_IP_SALT` set and unique to this deployment.
- [ ] Database user granted only the privileges needed (not `root`).
- [ ] No test origins (`localhost`) left in `tenant_origins` for live tenants.
- [ ] No `test_event_code` left on a live destination.
- [ ] `SELECT id FROM destinations WHERE config_enc IS NULL;` returns nothing.
- [ ] Write keys are random and never shared between tenants.
- [ ] Cron runs both `forwarder.py` and `purge.py`.
- [ ] Logs rotated (`forwarder.log` and `purge.log` self-trim past 5 MB;
  `pytracking-debug.log` still needs external rotation).
- [ ] HTTPS enforced (`PYTRACKING_INSECURE_COOKIES` unset).
- [ ] Database and `PYTRACKING_SECRET_KEY` backed up together.
- [ ] `PYTRACKING_COOKIE_DOMAIN` set if using a multi-part TLD (e.g. `.co.uk`).
- [ ] Unverified adapters (`klaviyo`, `pinterest`, `snap`, `linkedin`,
      `google_ads`) tested with real credentials before production use.

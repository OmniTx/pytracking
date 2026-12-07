# Security policy

## Reporting a vulnerability

Report privately, not in a public issue. Use GitHub's **Report a
vulnerability** button on the Security tab of this repository, which opens a
private advisory. Please include:

- what you can do that you should not be able to,
- the smallest request or page that demonstrates it,
- the version or commit you tested.

You will get an acknowledgement, an assessment, and a fix or a reasoned
refusal. There is no bounty.

## Scope

In scope: this repository's code as deployed — the receiver, the browser SDK,
the forwarder, the admin UI, and the schema.

Out of scope: the hosting platform (cPanel, LiteSpeed, Passenger), provider
behaviour (Meta, Google, TikTok), and anything reachable only with valid
credentials the reporter already holds.

## What the system already does

Recorded here so a report can be judged against intent rather than guesswork.

**Ingest**
- Write keys resolve to a tenant; an unknown, missing, inactive or malformed
  key returns a silent 204, so validity cannot be probed.
- The `Origin` header must appear in that tenant's `tenant_origins`, or nothing
  is written. Fail-closed: no configured origins means no writes.
- Bodies over 16 KB are rejected with 413.
- `(tenant_id, event_id)` is unique, so a replay stores one row.
- **The visitor's IP is stored in clear** (`events.client_ip`) because Meta and
  GA4 use it as a match key. An HMAC-SHA256 digest is stored alongside it. This
  supersedes the original hash-only rule: read D37 before deploying to a tenant
  that promises otherwise. Retention (90 days by default) is what bounds it.
- Consent Mode v2 signals are honoured per destination, and a withheld event is
  closed as `suppressed` rather than sent (D37).
- The write key is stripped from the stored payload (D15).

**Server keys**
- A key with `kind = 'server'` bypasses the origin check and authenticates by
  HMAC instead (D36). That weakens the guarantee for that key alone: it is a
  bearer credential, so treat `sk_` keys like a database password.
- The signed text includes a timestamp that must be within five minutes, so a
  captured request cannot be replayed. Signature comparison is constant-time.
- A server key with no secret configured is refused, not accepted unchecked.

**Credentials**
- Destination configs are encrypted at rest with Fernet, keyed from
  `PYTRACKING_SECRET_KEY` (D26).
- Provider tokens are masked in every admin response; only `set` is shown.
- Error text is passed through a redactor before it is stored, so a token in a
  URL cannot leak into `deliveries.last_error`.

**Admin**
- Passwords are argon2id; sessions are signed cookies re-validated against the
  database each request, so deactivation takes effect immediately.
- Every state-changing POST requires a CSRF token, compared in constant time.
- Sign-in is throttled per email and per hashed client IP.
- Tenant scoping is enforced in `scoped_tenant()` and applied to every query; a
  tenant user cannot reach another tenant's rows by editing a URL.
- `?next=` is restricted to local paths, so sign-in cannot be used as an open
  redirect.
- PII in the UI is masked before rendering: hashes as a prefix, credentials as
  `set`, write keys as a short prefix.

**Known limitations, recorded rather than hidden**
- **Credential encryption is only as good as the key's backup.** Losing
  `PYTRACKING_SECRET_KEY` makes stored tokens unreadable; the forwarder
  dead-letters rather than crashing, and tokens must be re-entered.
- **The admin shares the receiver's domain** (D26). Accepted trade-off; moving
  the blueprint to its own vhost is the isolation step.
- **No rate limiting on ingest** (D13). Passenger spawns multiple processes, so
  an in-process limiter would be unreliable; an external store is needed.
- **`config_json` may still hold plaintext** for rows written before migration
  004. `SELECT id FROM destinations WHERE config_enc IS NULL;` finds them.
- **HTMX is a placeholder.** `static/htmx.min.js` is a no-op so every form
  works as a plain POST; no third-party minified bundle is vendored.

## Hardening checklist

Run through this before exposing a new deployment. Each item is a thing that
has actually gone wrong on this project or on the host it runs on.

- [ ] `PYTRACKING_SECRET_KEY` set, backed up, and identical on every worker.
- [ ] `PYTRACKING_SESSION_SECRET` set, at least 32 characters.
- [ ] `PYTRACKING_IP_SALT` set and not reused from another system.
- [ ] Database user has only the privileges it needs; not `root`.
- [ ] `DB_PASSWORD` rotated since it was first written down.
- [ ] No test origins (`localhost`) left in `tenant_origins` for a real tenant.
- [ ] No `test_event_code` left set on a live destination — events with a code
      go to Test Events and never reach live data.
- [ ] `SELECT id FROM destinations WHERE config_enc IS NULL;` returns nothing.
- [ ] Write keys are random and not reused between tenants.
- [ ] `/admin` reachable; the landing page reports `Admin: registered`.
- [ ] Cron runs both `forwarder.py` and `purge.py`.
- [ ] Logs rotated: `forwarder.log`, `pytracking-debug.log`, `stderr.log`.
- [ ] `acceptance.py` and `diagnose.py` removed from the served tree.
- [ ] HTTPS enforced; `SESSION_COOKIE_SECURE` stays on.
- [ ] Backups taken of the database **and** `PYTRACKING_SECRET_KEY` together.
- [ ] Reviewed that `events.client_ip` holds real addresses, and that the
      retention window is acceptable for the privacy promise you make (D37).
- [ ] Any `sk_` server key is scoped to one integration, and `server_secret` is
      kept out of the repository and out of logs.
- [ ] `PYTRACKING_COOKIE_DOMAIN` set if the app is served from a host whose
      registrable domain the naive last-two-labels guess gets wrong.
- [ ] New adapters (Klaviyo, Pinterest, Snap, LinkedIn, Google Ads) verified
      against a real account before being trusted in production (D39).

# Contributing

## Ground rules

- **Every source file carries an `# SPDX-License-Identifier: Apache-2.0`
  header**, including SQL and JavaScript.
- **Commits need a DCO sign-off.** Use `git commit -s`; the trailer
  `Signed-off-by: Name <email>` asserts you have the right to submit the work.
- **A phase is not done without tests and a CHANGELOG entry.**
- **Decisions go in `DECISIONS.md`.** If the plan does not cover a case, write
  the options down and pick one with a reason, rather than choosing silently.

## Dependencies

The build started with a deliberate two-dependency limit (flask and PyMySQL).
It was relaxed exactly twice, both recorded:

- `argon2-cffi` for password hashing (D26);
- `cryptography` for encrypting destination credentials (D26, closing D25).

Adding a third needs the same treatment: a reason in `DECISIONS.md` and a pin
in `requirements.txt`. Outbound HTTP uses the standard library on purpose (D4).

## Layout

```
passenger_wsgi.py   WSGI entry point; the receiver and health routes
forwarder.py        one forwarder pass (cron)
purge.py            one retention pass (cron)
genkeys.py          generate the two admin secrets
install_deps.py     install requirements into the app venv
diagnose.py         environment and queue inspection (not served)
acceptance.py       end-to-end check over real HTTP (not served)
tracker/            adapters, forwarder logic, store, admin blueprint
  adapters/         base + meta, ga4, tiktok
  templates/admin/  screens
db/migrations/      numbered .sql, applied in order by db/run_migration.py
static/             browser SDK, test page, admin CSS
tests/              offline unittest suite
```

## Running the tests

```sh
python -m unittest discover -s tests -v
```

The suite is offline by design: MySQL, providers and the network are faked.
Adapter tests use a local `http.server` on 127.0.0.1 rather than a mock, so the
serialisation and status handling are exercised for real.

**Write tests that fail when the code is wrong.** Several bugs on this project
survived a green suite because the fake returned a plausible row regardless of
the query — a `tenant_id = NULL` filter matched nothing and nothing noticed.
When a test asserts behaviour, assert the *mechanism* (the SQL and its
parameters, the headers, the payload) rather than only the return value.

Quick way to check a test earns its place: break the code deliberately and
confirm the test fails.

## Style

- Match the surrounding code; it is plain, readable Python with type hints
  omitted in favour of docstrings.
- Comments explain *why*, not *what*. No comment is better than a stale one.
- Small functions over clever ones. A little duplication beats a premature
  abstraction.
- Keep the receiver's ingest path free of new queries; it is on a 100 ms budget.

## What not to send

- Do not commit `.env`, tokens, keys, or a database dump.
- Do not add a minified third-party bundle without a reason in `DECISIONS.md`
  (see the `htmx.min.js` placeholder for the current stance).
- Do not widen tenant scoping. Every new query that reads tenant data must
  take its scope from `scoped_tenant()`.

## Pull requests

- One topic per pull request; keep the diff readable.
- Say what the change does and why, and what you ran to check it.
- Update `CHANGELOG.md` under `Unreleased`.
- Sign off (`git commit -s`).

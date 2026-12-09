# Contributing

## Ground rules

- **Every source file carries an `SPDX-License-Identifier: Apache-2.0` header**,
  including Python, SQL, HTML templates, and JavaScript.
- **Commits need a DCO sign-off.** Use `git commit -s` (`Signed-off-by: Name <email>`).
- **Keep dependencies minimal.** Runtime dependencies are pinned in
  `requirements.txt` (`flask`, `PyMySQL`, `argon2-cffi`, `cryptography`).
  Outbound HTTP uses the Python standard library (`urllib`).

## Layout

```
install.py          cross-platform setup script
passenger_wsgi.py   WSGI entry point; receiver and health routes
forwarder.py        one forwarder pass (cron)
purge.py            one retention pass (cron)
genkeys.py          generate required secrets
install_deps.py     install requirements into the active cPanel venv
diagnose.py         environment and queue inspection
acceptance.py       end-to-end check over real HTTP
tracker/            adapters, forwarder logic, store, env loader, admin blueprint
  adapters/         base + provider adapters
  templates/admin/  Jinja2 templates
db/migrations/      consolidated schema SQL (`001_init.sql`), applied by db/run_migration.py
static/             browser SDK, test page, admin CSS
tests/              offline unittest suite
```

## Running the tests

```sh
python -m unittest discover -s tests -v
```

The suite is offline by design: MySQL, providers, and external networks are
faked. Adapter tests use a local `http.server` on `127.0.0.1` so serialisation
and status handling are exercised over real HTTP.

When writing tests, assert the *mechanism* (the SQL and its parameters, the
headers, the payload) rather than only a return value.

## Style

- Match the surrounding code: plain, readable Python with concise docstrings.
- Comments explain *why*, not *what*.
- Keep the receiver's ingest path free of extra queries; it is designed for
  sub-100 ms responses.
- Never commit `.env`, tokens, keys, logs, or database dumps.
- Never widen tenant scoping: every query reading or mutating tenant data must
  take its scope from `scoped_tenant()`.

## Pull requests

- Keep one topic per pull request with a readable diff.
- Describe what changed, why, and which tests you ran.
- Update `CHANGELOG.md` under `Unreleased`.
- Sign off commits (`git commit -s`).

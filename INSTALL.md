# Installing on cPanel

A first-time install, start to finish, on shared cPanel with Passenger. It
assumes no terminal: everything below is a panel button except where noted.

If you already have the receiver deployed, skip to [Upgrading](#upgrading).

## What you need

- a cPanel account with **Setup Python App** and **Git Version Control**
- a MySQL database and user
- a domain or subdomain you can point at the app
- about 30 minutes

## 1. Create the database

cPanel → **MySQL Databases**:

1. Create a database, e.g. `herbswor_tracking`.
2. Create a user with a long random password.
3. Add the user to the database with **All Privileges**.

Note the three values exactly as cPanel spells them — it prefixes and
truncates names, which catches people out. `DB_USER` will look something like
`herbswor_tracking_du`.

## 2. Create the Python application

cPanel → **Setup Python App** → **Create Application**:

| Field | Value |
| --- | --- |
| Python version | 3.11 or newer (3.13 recommended) |
| Application root | `repositories/pytracking` |
| Application URL | your domain or subdomain |
| Application startup file | `passenger_wsgi.py` |
| Application Entry point | `application` |

Click **Create**. cPanel writes a `.htaccess` in the document root and makes a
virtualenv.

> **The Application root is the checkout, and the document root is separate.**
> That is fine, but it means the document root needs a small bootstrap file —
> step 6 — and that cPanel's **Run Pip Install** button reads
> `requirements.txt` from the *document root*, where it does not exist. That
> button will report success while installing nothing. Use `install_deps.py`
> instead.

## 3. Get the code

cPanel → **Git Version Control** → **Create**:

- Clone URL: `https://github.com/OmniTx/pytracking.git`
- Repository path: `repositories/pytracking`

**Update from Remote** pulls later changes.

## 4. Set the environment variables

Still in **Setup Python App**, scroll to **Environment variables**. Add each of
these, then click **Update** — adding a variable without Update does nothing:

| Name | Value |
| --- | --- |
| `DB_HOST` | `localhost` |
| `DB_NAME` | from step 1 |
| `DB_USER` | from step 1 |
| `DB_PASSWORD` | from step 1 |
| `PYTRACKING_IP_SALT` | generate in step 5 |
| `PYTRACKING_SESSION_SECRET` | generate in step 5 |
| `PYTRACKING_SECRET_KEY` | generate in step 5 |
| `PYTRACKING_RETENTION_DAYS` | optional, default `90` |

To generate the three secrets, use the panel's **Execute python script** box
with the path `repositories/pytracking/genkeys.py` and **Run Script**. It
prints them once. **Back up `PYTRACKING_SECRET_KEY`**: without it, stored
provider credentials cannot be decrypted.

## 5. Install the dependencies

**Execute python script** → `repositories/pytracking/install_deps.py` →
**Run Script**.

Expect a table ending in `argon2 ok` and `cryptography ok`. If anything still
says MISSING, the venv is not writable — check the interpreter path it prints.

## 6. Put the bootstrap in the document root

The document root (where the `.htaccess` cPanel created lives) needs one file.
Copy `deploy/passenger_wsgi.py` from the repository into it, named
`passenger_wsgi.py`.

It loads the real module from the checkout by absolute path. If your checkout is
not `~/repositories/pytracking`, set `PYTRACKING_APP_DIR` to its location.

## 7. Create the schema

**Execute python script** → `repositories/pytracking/db/run_migration.py` →
**Run Script**.

Four `MIGRATION OK` lines. Every migration is idempotent, so this is safe to
re-run and safe to run after pulling an update.

## 8. Check it came up

Open `https://your-domain/`. The landing page reports:

```
Build marker   pytracking-phase5
Python         3.13.x
Executing file /home/you/repositories/pytracking/passenger_wsgi.py
Admin          registered (20 routes)
```

If **Admin** says `FAILED TO LOAD`, the message names the missing import — most
often a dependency from step 5.

## 9. First sign-in

Open `https://your-domain/admin`. With no accounts it shows a setup wizard:
your email, a password, and the tenant to create.

If the tenant slug already exists — which it does when the receiver was
deployed first — the wizard attaches the new admin to that tenant instead of
making a second one, and says so.

## 10. Cron

cPanel → **Cron Jobs**, two entries, both **once per minute**:

```
/home/<user>/virtualenv/repositories/pytracking/<ver>/bin/python /home/<user>/repositories/pytracking/forwarder.py >> /home/<user>/repositories/pytracking/forwarder.log 2>&1
```

```
/home/<user>/virtualenv/repositories/pytracking/<ver>/bin/python /home/<user>/repositories/pytracking/purge.py >> /home/<user>/repositories/pytracking/purge.log 2>&1
```

Replace `<ver>` with the Python version directory cPanel created. Redirect to a
file rather than `/dev/null` until you trust it: a forwarder failure is
otherwise invisible.

## 11. Confirm the pipeline

From the admin, add a destination with its credentials, then **Send test
event**. Meta and GA4 answer 200/204 respectively.

For a real end-to-end check, run `acceptance.py` from the panel — it creates its
own tenant, posts over HTTPS, verifies the row, and cleans up.

## Upgrading

1. **Git Version Control → Update from Remote.**
2. **Execute python script** → `install_deps.py` (dependencies may have changed).
3. **Execute python script** → `db/run_migration.py`.
4. **Restart** the app in Setup Python App.
5. Reload `/` and confirm the build marker and `Admin: registered`.

> **Never press Save in Setup Python App after installation.** Saving rewrites
> `passenger_wsgi.py` with a self-recursive stub
> (`imp.load_source('wsgi', 'passenger_wsgi.py')`) that fails with
> `RecursionError`. If you must save, re-copy `deploy/passenger_wsgi.py` into
> the document root afterwards and restart.

## Backups

Back up these together, on the same schedule:

- the MySQL database (`mysqldump` or cPanel → Backup),
- `PYTRACKING_SECRET_KEY`,
- `PYTRACKING_SESSION_SECRET`.

A database backup without the key restores event history but not destination
credentials: those rows cannot be decrypted, and every token must be re-entered
with each provider. Test a restore once — an untested backup is a guess.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Landing page is a directory listing | `.htaccess` missing in the document root | create the app in the panel (step 2), or restore `.htaccess` |
| `500` with no detail | an exception in the app | set `PYTRACKING_DEBUG=1`, reload, read the traceback |
| `Admin: FAILED TO LOAD` | a dependency is missing from the venv | run `install_deps.py` |
| `ModuleNotFoundError: No module named 'argon2'` right after a successful Pip Install | the button read the document root, not the checkout | use `install_deps.py` |
| Receiver returns 204 but no events appear | origin not allowlisted, or key wrong | check `tenant_origins`; both failures are deliberately silent |
| Deliveries stuck in `pending` | cron not running | check the cron entry and `forwarder.log` |
| `Invalid OAuth access token` | provider token wrong or expired | update the destination credential |
| Events appear in Test Events, not live | `test_event_code` still set | clear it on the destination and save |

## Where to read more

- `README.md` — what the system does, API shape
- `DEPLOY.md` — the live layout on this host, and why it is shaped that way
- `DECISIONS.md` — every judgement call, with reasons
- `SECURITY.md` — what is protected, and the hardening checklist

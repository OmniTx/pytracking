# Installing on cPanel

Step-by-step installation on shared cPanel hosting with Passenger. No terminal
is required: everything below uses cPanel panel screens.

For local, VPS, or CLI-based installations, see [`README.md`](README.md) and
run `python install.py`. For Meta Pixel + CAPI, GA4, GTM, and WooCommerce
tracking setup, see [`SETUP_GUIDE.md`](SETUP_GUIDE.md).

## Prerequisites

- A cPanel account with **Setup Python App** and **Git Version Control**
- A MySQL database and user
- A domain or subdomain pointed at the app

## 1. Create the database

cPanel -> **MySQL Databases**:

1. Create a database, e.g. `youruser_tracking`.
2. Create a user with a long random password.
3. Add the user to the database with **All Privileges**.

Note the three values exactly as cPanel displays them (cPanel prefixes and
truncates database and user names).

## 2. Create the Python application

cPanel -> **Setup Python App** -> **Create Application**:

| Field | Value |
| --- | --- |
| Python version | 3.11 or newer (3.12/3.13 recommended) |
| Application root | `repositories/pytracking` |
| Application URL | Your domain or subdomain |
| Application startup file | `passenger_wsgi.py` |
| Application Entry point | `application` |

Click **Create**. cPanel writes a `.htaccess` in the domain document root and
creates a virtualenv.

> **Important:** If your **Application root** is separate from the domain
> document root, cPanel's **Run Pip Install** button reads `requirements.txt`
> from the document root instead of the checkout and installs nothing. Use
> `install_deps.py` in step 5 instead.

## 3. Clone the repository

cPanel -> **Git Version Control** -> **Create**:

- Clone URL: `https://github.com/OmniTx/pytracking.git`
- Repository path: `repositories/pytracking`

Use **Update from Remote** whenever pulling future updates.

## 4. Generate secrets and set environment variables

In **Setup Python App**, use **Execute python script** to run:

```
repositories/pytracking/genkeys.py
```

It prints `PYTRACKING_IP_SALT`, `PYTRACKING_SESSION_SECRET`, and
`PYTRACKING_SECRET_KEY` once. **Back up `PYTRACKING_SECRET_KEY`**: without it,
stored provider credentials cannot be decrypted.

Scroll to **Environment variables**, add each variable below, and click
**Update**:

| Name | Value |
| --- | --- |
| `DB_HOST` | `localhost` |
| `DB_NAME` | From step 1 |
| `DB_USER` | From step 1 |
| `DB_PASSWORD` | From step 1 |
| `PYTRACKING_IP_SALT` | Generated above |
| `PYTRACKING_SESSION_SECRET` | Generated above |
| `PYTRACKING_SECRET_KEY` | Generated above |
| `PYTRACKING_RETENTION_DAYS` | Optional, default `90` |

## 5. Install dependencies

**Execute python script** -> `repositories/pytracking/install_deps.py` ->
**Run Script**.

Expect a summary ending with `flask ok`, `pymysql ok`, `argon2 ok`, and
`cryptography ok`.

## 6. Document-root bootstrap (if docroot != checkout)

If cPanel points `PassengerAppRoot` at your domain document root rather than
`repositories/pytracking`, copy `deploy/passenger_wsgi.py` into that document
root as `passenger_wsgi.py`. It loads the real `passenger_wsgi.py` from
`~/repositories/pytracking` (override with `PYTRACKING_APP_DIR` if your
checkout is elsewhere). Keep only `.htaccess` and this bootstrap in the docroot
so there is never a stale duplicate copy of the code.

## 7. Create the database schema

**Execute python script** -> `repositories/pytracking/db/run_migration.py` ->
**Run Script**.

Expect `MIGRATION OK` for each SQL file. Migrations are idempotent and safe to
re-run.

## 8. Verify startup

Open `https://your-domain/`. The status page reports the Python version,
executing file path, `Admin: registered`, and `set` for every required
environment variable.

## 9. First sign-in

Open `https://your-domain/admin`. On a fresh database it shows the setup wizard
for your super-admin email/password, first tenant, write key, and allowed origin.
If a tenant with that slug already exists, the wizard attaches your admin user
to it.

## 10. Schedule cron jobs

cPanel -> **Cron Jobs**, add:

- Forwarder (**once per minute**):
  ```
  /home/<user>/virtualenv/repositories/pytracking/<ver>/bin/python /home/<user>/repositories/pytracking/forwarder.py >> /home/<user>/repositories/pytracking/forwarder.log 2>&1
  ```
- Retention purge (**once per day**, e.g. 03:00):
  ```
  /home/<user>/virtualenv/repositories/pytracking/<ver>/bin/python /home/<user>/repositories/pytracking/purge.py >> /home/<user>/repositories/pytracking/purge.log 2>&1
  ```

Replace `<user>` and `<ver>` with the paths shown by `install_deps.py` or
`diagnose.py`. Each script trims its own log at startup once it passes
5 MB, keeping the last 256 KB, so the cron logs stay bounded.

## Upgrading

1. **Git Version Control -> Update from Remote**.
2. **Execute python script** -> `repositories/pytracking/install_deps.py`.
3. **Execute python script** -> `repositories/pytracking/db/run_migration.py`.
4. **Restart** the app in **Setup Python App**.

> **Never press Save in Setup Python App after installation.** Saving overwrites
> the docroot `passenger_wsgi.py` with a self-recursive cPanel stub that fails
> with `RecursionError`. If you must save, re-copy `deploy/passenger_wsgi.py`
> into the document root and restart.

## Backups

Back up these together on the same schedule:

- The MySQL database (`mysqldump` or cPanel -> Backup)
- `PYTRACKING_SECRET_KEY`
- `PYTRACKING_SESSION_SECRET`

A database backup without `PYTRACKING_SECRET_KEY` restores event history but
cannot decrypt stored destination credentials.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Directory listing at `/` | `.htaccess` missing in docroot | Re-check step 2 or restore `.htaccess` |
| `500` with no detail | App exception | Set `PYTRACKING_DEBUG=1`, reload, inspect `pytracking-debug.log` |
| `Admin: FAILED TO LOAD` | Missing dependency in venv | Run `install_deps.py` |
| `No module named 'argon2'` after Pip Install | Panel read docroot instead of checkout | Run `install_deps.py` |
| Receiver returns `204` but no events stored | Origin not allowlisted or bad write key | Check `tenant_origins` in Admin -> Settings |
| Deliveries stuck in `pending` | Cron not running | Check cron path and `forwarder.log` |
| Forgot admin password or locked out | Forgotten password or failed-attempt throttle | Use `/admin/reset` with `PYTRACKING_SECRET_KEY`, or run `reset_password.py` via Execute python script |
| Events appear in Test Events, not live | `test_event_code` still set | Clear `test_event_code` on the destination |


## Updating the WooCommerce integration

Replace the whole snippet/plugin file from GitHub (paste or Code Snippets
import), preserve settings, verify the imported copy, then deactivate the old
one. Do not piecemeal-edit the live snippet; partial edits drift from the repo.


## cPanel Git deploy (`.cpanel.yml`)

The repo ships `.cpanel.yml` so **Git Version Control → Pull or Deploy →
Deploy HEAD Commit** works. App code stays in `~/repositories/pytracking`;
deploy only ensures the Passenger bootstrap exists in the domain docroot
(`cp -n`, never overwrites) and touches `tmp/restart.txt` to restart the app.
The deploy script auto-detects the docroot holding the pytracking bootstrap; set `PYTRACKING_DEPLOYPATH` to override.

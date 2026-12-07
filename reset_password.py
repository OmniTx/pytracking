# SPDX-License-Identifier: Apache-2.0
"""Reset an admin password and clear sign-in lockouts.

Works in a terminal with flags or interactively, AND with zero arguments in
cPanel's "Execute python script" box (resets the first active super_admin to
a generated temporary password and prints it once)::

    python reset_password.py --email admin@example.com --password newpass8
    python reset_password.py
"""

import argparse
import getpass
import os
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import pymysql  # noqa: E402

from tracker import auth  # noqa: E402
from tracker import tz  # noqa: E402
from tracker.admin_store import AdminStore  # noqa: E402
from tracker.env import load_env  # noqa: E402

load_env()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Reset a pytracking admin password.")
    parser.add_argument("--email", default=os.environ.get("RESET_EMAIL"),
                        help="Account email (defaults to first super_admin if omitted)")
    parser.add_argument("--password", default=os.environ.get("RESET_PASSWORD"),
                        help="New password (min 8 chars; auto-generated if non-interactive)")
    return parser.parse_args(argv)


def connect():
    return pymysql.connect(
        host=os.environ["DB_HOST"],
        database=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        connect_timeout=5,
        charset="utf8mb4",
        init_command=tz.mysql_init_command(),
    )


def main(argv=None):
    args = parse_args(argv)
    connection = connect()
    try:
        store = AdminStore(connection)
        email = (args.email or "").strip().lower()
        if email:
            user = store.find_user_by_email(email)
        else:
            users = store.list_users(tenant_id=None)
            supers = [u for u in users if u["role"] == "super_admin" and u["active"]]
            user = supers[0] if supers else (users[0] if users else None)

        if not user:
            print("No matching admin user found. Visit /admin/setup to create one.")
            return 1

        password = args.password
        generated = False
        if not password and sys.stdin.isatty():
            password = getpass.getpass("New password for {0} (min 8 chars): ".format(user["email"]))
        if not password:
            password = secrets.token_urlsafe(9)[:12]
            generated = True

        problem = auth.password_problem(password)
        if problem:
            print("Invalid password: {0}".format(problem))
            return 1

        store.set_password(user["id"], auth.hash_password(password))
        store.clear_failures(user["email"])
        store.audit(user["tenant_id"], user, "password.cli_reset",
                    target_type="user", target_id=user["id"])

        print("Password reset OK for: {0}".format(user["email"]))
        if generated:
            print("Temporary password:    {0}".format(password))
            print("Sign in at /admin/login and change it under System -> Change password.")
        return 0
    finally:
        if connection.open:
            connection.close()


if __name__ == "__main__":
    sys.exit(main())

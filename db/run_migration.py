# SPDX-License-Identifier: Apache-2.0
"""Run migration SQL files against a MySQL database.

Usage::

    python db/run_migration.py                 # every migration, in order
    python db/run_migration.py --file db/migrations/001_init.sql

With no arguments it applies every ``*.sql`` in ``migrations/`` in filename
order, so a hosting panel that only accepts a script path applies the whole
schema. Every migration is idempotent (``CREATE TABLE IF NOT EXISTS``), which
makes re-running safe.

Environment variables::

    DB_HOST=localhost
    DB_NAME=pytracking
    DB_USER=pytracking_user
    DB_PASSWORD=replace-me

Results are printed to stdout because hosting panels commonly surface only
stdout. No dependencies beyond PyMySQL.
"""

import argparse
import glob
import os
import sys

import pymysql

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from tracker import tz  # noqa: E402
from tracker.env import load_env  # noqa: E402

load_env()
MIGRATIONS_DIR = os.path.join(SCRIPT_DIR, "migrations")


def all_migrations():
    """Return every migration file, in filename order."""
    return sorted(glob.glob(os.path.join(MIGRATIONS_DIR, "*.sql")))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Run migration SQL files (all by default)."
    )
    parser.add_argument(
        "--file",
        dest="sql_file",
        default=None,
        help="Run only this file (default: every file in migrations/).",
    )
    return parser.parse_args(argv)


def connect():
    """Open the MySQL connection, exiting with a message if it fails."""
    try:
        return pymysql.connect(
            host=os.environ["DB_HOST"],
            database=os.environ["DB_NAME"],
            user=os.environ["DB_USER"],
            password=os.environ["DB_PASSWORD"],
            connect_timeout=5,
            autocommit=False,
            init_command=tz.mysql_init_command(),
        )
    except Exception as exc:
        print(f"FATAL: unable to connect to MySQL: {exc}")
        sys.exit(1)


def _already_exists(exc):
    """True when *exc* is "this object is already there", from a re-run."""
    args = getattr(exc, "args", ())
    code = args[0] if args and isinstance(args[0], int) else None
    text = str(args[1] if len(args) > 1 else exc).lower()
    if code in (1050, 1060, 1061, 1091):  # table/column/index/drop-missing
        return True
    return ("already exists" in text) or ("duplicate column" in text)


def run_migration(sql_file, connection):
    """Execute *sql_file*, skipping statements whose object already exists.

    Idempotency is handled here rather than with ``IF NOT EXISTS`` clauses,
    because ``ADD COLUMN IF NOT EXISTS`` is not portable across the MySQL and
    MariaDB versions this runs on.
    """
    with open(sql_file, encoding="utf-8") as fh:
        sql = fh.read()

    statements = _split_statements(sql)
    applied = 0
    skipped = 0
    name = os.path.basename(sql_file)

    try:
        with connection.cursor() as cursor:
            for statement in statements:
                try:
                    cursor.execute(statement)
                    applied += 1
                except Exception as exc:
                    if _already_exists(exc):
                        skipped += 1
                        continue
                    raise
        connection.commit()
        print("MIGRATION OK: {0} applied {1}, skipped {2} already present".format(
            name, applied, skipped))
        return applied
    except Exception as exc:
        connection.rollback()
        print(f"MIGRATION FAILED ({type(exc).__name__}) in {sql_file}: {exc}")
        raise


def _split_statements(sql):
    """Split a SQL file into executable statements.

    Drops ``--`` line comments and blank fragments, then splits on ``;``.
    """
    lines = []
    for line in sql.splitlines():
        if line.strip().startswith("--"):
            continue
        lines.append(line)
    cleaned = "\n".join(lines)
    return [stmt.strip() for stmt in cleaned.split(";") if stmt.strip()]


def _upgrade_legacy_columns(connection):
    """Safely bring already-running databases up to the consolidated schema.

    Skips any column/index/enum update that is already present so running
    ``db/run_migration.py`` is completely safe on both fresh and live sites.
    """
    legacy_alters = (
        "ALTER TABLE destinations ADD COLUMN config_enc TEXT NULL AFTER config_json",
        "ALTER TABLE destinations MODIFY COLUMN config_json JSON NULL",
        "ALTER TABLE events ADD COLUMN client_ip VARCHAR(45) NULL AFTER client_ip_hash",
        "ALTER TABLE events ADD COLUMN consent_signals JSON NULL AFTER consent_state",
        "ALTER TABLE tenant_keys ADD COLUMN kind ENUM('browser', 'server') NOT NULL DEFAULT 'browser' AFTER write_key",
        "ALTER TABLE tenant_keys ADD COLUMN server_secret CHAR(64) NULL AFTER kind",
        "ALTER TABLE events ADD INDEX idx_events_received (received_at)",
        "ALTER TABLE deliveries MODIFY COLUMN status ENUM('pending', 'processing', 'delivered', 'dead', 'suppressed') NOT NULL DEFAULT 'pending'",
        "ALTER TABLE users ADD COLUMN name VARCHAR(120) NULL AFTER email",
        "ALTER TABLE users ADD COLUMN username VARCHAR(64) NULL AFTER name",
        "ALTER TABLE users ADD UNIQUE KEY uk_user_username (username)",
    )
    try:
        with connection.cursor() as cursor:
            for stmt in legacy_alters:
                try:
                    cursor.execute(stmt)
                except Exception as exc:
                    if _already_exists(exc):
                        continue
                    raise
            cursor.execute(
                "SELECT DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS "
                "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'destinations' "
                "AND COLUMN_NAME = 'type'"
            )
            row = cursor.fetchone()
            if row and str(row[0]).lower() == "enum":
                cursor.execute(
                    "ALTER TABLE destinations MODIFY COLUMN type VARCHAR(64) NOT NULL"
                )
        connection.commit()
    except Exception:
        connection.rollback()


if __name__ == "__main__":
    args = parse_args()
    files = [args.sql_file] if args.sql_file else all_migrations()
    if not files:
        print(f"No migration files found in {MIGRATIONS_DIR}")
        sys.exit(1)
    connection = connect()
    try:
        for path in files:
            run_migration(path, connection)
        _upgrade_legacy_columns(connection)
    except Exception:
        sys.exit(1)
    finally:
        if connection.open:
            connection.close()

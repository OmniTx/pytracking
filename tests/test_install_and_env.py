# SPDX-License-Identifier: Apache-2.0
"""Tests for the zero-dependency .env loader and cross-platform installer."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.fernet import Fernet

import install
from tracker import env as tracker_env


class EnvLoaderTests(unittest.TestCase):
    def test_loads_values_quotes_and_skips_comments(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env_file = os.path.join(tmpdir, ".env")
            with open(env_file, "w", encoding="utf-8") as handle:
                handle.write(
                    "# comment\n"
                    "\n"
                    "DB_HOST=127.0.0.1\n"
                    "export DB_NAME='tracking_db'\n"
                    'DB_USER="user name"\n'
                    "PYTRACKING_RETENTION_DAYS=30 # inline comment\n"
                )
            with patch.dict(os.environ, {}, clear=True):
                loaded = tracker_env.load_env(env_file)
                self.assertEqual(loaded, 4)
                self.assertEqual(os.environ["DB_HOST"], "127.0.0.1")
                self.assertEqual(os.environ["DB_NAME"], "tracking_db")
                self.assertEqual(os.environ["DB_USER"], "user name")
                self.assertEqual(os.environ["PYTRACKING_RETENTION_DAYS"], "30")

    def test_existing_environment_variable_wins(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env_file = os.path.join(tmpdir, ".env")
            with open(env_file, "w", encoding="utf-8") as handle:
                handle.write("DB_HOST=from-file\nDB_NAME=from-file\n")
            with patch.dict(os.environ, {"DB_HOST": "from-env"}, clear=True):
                loaded = tracker_env.load_env(env_file)
                self.assertEqual(loaded, 1)
                self.assertEqual(os.environ["DB_HOST"], "from-env")
                self.assertEqual(os.environ["DB_NAME"], "from-file")

    def test_missing_file_returns_zero(self):
        self.assertEqual(tracker_env.load_env("/nonexistent/path/.env"), 0)


class InstallerTests(unittest.TestCase):
    def test_configure_env_generates_valid_secrets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = os.path.join(tmpdir, ".env")
            args = install.parse_args([
                "--yes", "--skip-deps", "--skip-migrate",
                "--db-host", "db.local",
                "--db-name", "mydb",
                "--db-user", "myuser",
                "--db-password", "s3cr3t",
            ])
            with patch.object(install, "ENV_PATH", env_path):
                has_pw = install.configure_env(args, interactive=False)
            self.assertTrue(has_pw)
            parsed = install._read_env_file(env_path)
            self.assertEqual(parsed["DB_HOST"], "db.local")
            self.assertEqual(parsed["DB_NAME"], "mydb")
            self.assertEqual(parsed["DB_USER"], "myuser")
            self.assertEqual(parsed["DB_PASSWORD"], "s3cr3t")
            self.assertEqual(len(parsed["PYTRACKING_IP_SALT"]), 64)
            self.assertGreaterEqual(len(parsed["PYTRACKING_SESSION_SECRET"]), 32)
            # Validate generated secret key is a real Fernet key.
            Fernet(parsed["PYTRACKING_SECRET_KEY"].encode("utf-8"))

    def test_configure_env_preserves_existing_secrets(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            env_path = os.path.join(tmpdir, ".env")
            existing_fernet = Fernet.generate_key().decode("ascii")
            with open(env_path, "w", encoding="utf-8") as handle:
                handle.write(
                    "DB_HOST=localhost\n"
                    "DB_NAME=pytracking\n"
                    "DB_USER=pytracking_user\n"
                    "DB_PASSWORD=keep-pw\n"
                    "PYTRACKING_IP_SALT=keep-salt\n"
                    "PYTRACKING_SESSION_SECRET=" + ("s" * 40) + "\n"
                    "PYTRACKING_SECRET_KEY=" + existing_fernet + "\n"
                )
            args = install.parse_args(["--yes", "--skip-deps", "--skip-migrate"])
            with patch.object(install, "ENV_PATH", env_path):
                has_pw = install.configure_env(args, interactive=False)
            self.assertTrue(has_pw)
            parsed = install._read_env_file(env_path)
            self.assertEqual(parsed["DB_PASSWORD"], "keep-pw")
            self.assertEqual(parsed["PYTRACKING_IP_SALT"], "keep-salt")
            self.assertEqual(parsed["PYTRACKING_SESSION_SECRET"], "s" * 40)
            self.assertEqual(parsed["PYTRACKING_SECRET_KEY"], existing_fernet)

    def test_consolidated_init_sql_is_clean_and_complete(self):
        from db import run_migration

        files = run_migration.all_migrations()
        self.assertEqual([os.path.basename(p) for p in files], ["001_init.sql"])
        with open(files[0], encoding="utf-8") as fh:
            sql = fh.read()
        stmts = run_migration._split_statements(sql)
        self.assertEqual(len(stmts), 11)
        for stmt in stmts:
            self.assertTrue(stmt.upper().startswith("CREATE TABLE IF NOT EXISTS "))
        for tbl in (
            "tenants", "tenant_keys", "tenant_origins", "events",
            "destinations", "deliveries", "users", "audit_log",
            "login_attempts", "visitor_profiles", "site_settings",
        ):
            self.assertIn(f"CREATE TABLE IF NOT EXISTS {tbl}", sql)

    def test_upgrade_legacy_columns_handles_existing_db_safely(self):
        from db import run_migration

        executed = []

        class _Cursor:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql):
                executed.append(sql)
                if "ADD COLUMN config_enc" in sql:
                    raise RuntimeError("Duplicate column name 'config_enc'")

            def fetchone(self):
                return ("enum",)

        class _Conn:
            committed = False

            def cursor(self):
                return _Cursor()

            def commit(self):
                self.committed = True

            def rollback(self):
                raise AssertionError("rollback should not run")

        conn = _Conn()
        run_migration._upgrade_legacy_columns(conn)
        self.assertTrue(conn.committed)
        self.assertTrue(any("MODIFY COLUMN type VARCHAR(64)" in s for s in executed))


if __name__ == "__main__":
    unittest.main()

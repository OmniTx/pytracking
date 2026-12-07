# SPDX-License-Identifier: Apache-2.0
"""Cross-platform installer for pytracking.

Sets up a virtual environment (unless already inside one or ``--no-venv`` is
passed), installs Python dependencies, generates ``.env`` with cryptographically
random secrets, and optionally runs database migrations.

Uses only the Python standard library so it works on a fresh system.

Usage::

    python install.py                    # interactive setup
    python install.py --yes              # non-interactive with defaults
    python install.py --no-venv --yes    # install into the active Python
"""

import argparse
import base64
import getpass
import os
import secrets
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REQUIREMENTS = os.path.join(HERE, "requirements.txt")
ENV_PATH = os.path.join(HERE, ".env")
MIGRATION_SCRIPT = os.path.join(HERE, "db", "run_migration.py")

PLACEHOLDER_VALUES = {
    "",
    "replace-with-real-password",
    "generate-a-new-secret-hex-string",
    "replace-with-a-long-random-value",
    "replace-with-a-fernet-key",
}


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Set up pytracking (virtualenv, dependencies, .env, migrations)."
    )
    parser.add_argument(
        "-y", "--yes", "--non-interactive",
        dest="non_interactive",
        action="store_true",
        help="Accept defaults without prompting.",
    )
    parser.add_argument(
        "--no-venv",
        action="store_true",
        help="Install into the current Python instead of creating venv/.",
    )
    parser.add_argument(
        "--skip-deps",
        action="store_true",
        help="Skip creating venv and running pip install.",
    )
    parser.add_argument(
        "--skip-migrate",
        action="store_true",
        help="Skip running database migrations.",
    )
    parser.add_argument("--db-host", default=None, help="MySQL host (default: localhost)")
    parser.add_argument("--db-name", default=None, help="MySQL database name")
    parser.add_argument("--db-user", default=None, help="MySQL user")
    parser.add_argument("--db-password", default=None, help="MySQL password")
    return parser.parse_args(argv)


def _in_virtualenv():
    return sys.prefix != getattr(sys, "base_prefix", sys.prefix)


def _venv_python(venv_dir):
    if os.name == "nt":
        return os.path.join(venv_dir, "Scripts", "python.exe")
    return os.path.join(venv_dir, "bin", "python")


def ensure_python_env(no_venv=False):
    """Return the Python executable to use (creating ``venv/`` if needed)."""
    if no_venv or _in_virtualenv():
        return sys.executable

    for candidate in ("venv", ".venv"):
        venv_dir = os.path.join(HERE, candidate)
        py = _venv_python(venv_dir)
        if os.path.isfile(py):
            print(f"[ok] Using existing virtualenv: {candidate}/")
            return py

    venv_dir = os.path.join(HERE, "venv")
    print("[..] Creating virtual environment in venv/ ...")
    subprocess.check_call([sys.executable, "-m", "venv", venv_dir])
    py = _venv_python(venv_dir)
    print("[ok] Virtual environment created.")
    return py


def install_dependencies(python_exe):
    """Install ``requirements.txt`` using *python_exe*."""
    if not os.path.isfile(REQUIREMENTS):
        raise FileNotFoundError(f"Missing {REQUIREMENTS}")
    print("[..] Installing dependencies from requirements.txt ...")
    subprocess.check_call([python_exe, "-m", "pip", "install", "-r", REQUIREMENTS])
    print("[ok] Dependencies installed.")


def _read_env_file(path):
    values = {}
    if not os.path.isfile(path):
        return values
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                val = val[1:-1]
            values[key] = val
    return values


def _prompt(label, default, secret=False):
    suffix = f" [{default}]" if default and not secret else ""
    if secret:
        hint = " (leave blank to keep/skip)" if not default else " (press Enter to keep existing)"
        val = getpass.getpass(f"  {label}{hint}: ")
    else:
        val = input(f"  {label}{suffix}: ").strip()
    return val if val else default


def _generate_fernet_key():
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def _format_env_value(value):
    if any(ch in value for ch in (" ", "#", '"', "'")):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def configure_env(args, interactive):
    """Create or update ``.env`` with DB settings and generated secrets."""
    existing = _read_env_file(ENV_PATH)

    db_host = args.db_host or existing.get("DB_HOST") or "localhost"
    db_name = args.db_name or existing.get("DB_NAME") or "pytracking"
    db_user = args.db_user or existing.get("DB_USER") or "pytracking_user"
    db_password = args.db_password
    if db_password is None:
        prev_pw = existing.get("DB_PASSWORD", "")
        db_password = "" if prev_pw in PLACEHOLDER_VALUES else prev_pw

    if interactive:
        print("\nDatabase configuration (MySQL / MariaDB):")
        if args.db_host is None:
            db_host = _prompt("DB_HOST", db_host)
        if args.db_name is None:
            db_name = _prompt("DB_NAME", db_name)
        if args.db_user is None:
            db_user = _prompt("DB_USER", db_user)
        if args.db_password is None:
            db_password = _prompt("DB_PASSWORD", db_password, secret=True)

    if not db_password:
        db_password = "replace-with-real-password"

    ip_salt = existing.get("PYTRACKING_IP_SALT", "")
    if ip_salt in PLACEHOLDER_VALUES:
        ip_salt = secrets.token_hex(32)

    session_secret = existing.get("PYTRACKING_SESSION_SECRET", "")
    if session_secret in PLACEHOLDER_VALUES:
        session_secret = secrets.token_urlsafe(48)

    secret_key = existing.get("PYTRACKING_SECRET_KEY", "")
    if secret_key in PLACEHOLDER_VALUES:
        secret_key = _generate_fernet_key()

    insecure_cookies = existing.get("PYTRACKING_INSECURE_COOKIES", "")
    if interactive and not insecure_cookies:
        ans = input("  Enable PYTRACKING_INSECURE_COOKIES=1 for local HTTP-only testing? [y/N]: ").strip().lower()
        if ans in ("y", "yes"):
            insecure_cookies = "1"

    lines = [
        "# Generated by install.py — never commit this file.",
        f"DB_HOST={_format_env_value(db_host)}",
        f"DB_NAME={_format_env_value(db_name)}",
        f"DB_USER={_format_env_value(db_user)}",
        f"DB_PASSWORD={_format_env_value(db_password)}",
        f"PYTRACKING_IP_SALT={ip_salt}",
        f"PYTRACKING_SESSION_SECRET={session_secret}",
        f"PYTRACKING_SECRET_KEY={secret_key}",
    ]

    # Preserve any optional settings already present in .env.
    preserved_keys = (
        "PYTRACKING_RETENTION_DAYS",
        "PYTRACKING_COOKIE_DOMAIN",
        "PYTRACKING_DEBUG",
    )
    for key in preserved_keys:
        if key in existing and existing[key]:
            lines.append(f"{key}={_format_env_value(existing[key])}")
    if insecure_cookies:
        lines.append(f"PYTRACKING_INSECURE_COOKIES={_format_env_value(insecure_cookies)}")

    with open(ENV_PATH, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    try:
        os.chmod(ENV_PATH, 0o600)
    except OSError:
        pass
    print(f"[ok] Wrote configuration to {ENV_PATH}")
    return db_password not in PLACEHOLDER_VALUES


def run_migrations(python_exe):
    """Run ``db/run_migration.py`` and return True if it succeeded."""
    print("[..] Running database migrations ...")
    proc = subprocess.run([python_exe, MIGRATION_SCRIPT])
    if proc.returncode == 0:
        print("[ok] Database schema is up to date.")
        return True
    print("[!!] Migration did not complete. Check your MySQL database/credentials in .env,")
    print(f"     then re-run: {python_exe} db/run_migration.py")
    return False


def _display_python(python_exe):
    rel = os.path.relpath(python_exe, HERE)
    return rel if not rel.startswith("..") else python_exe


def main(argv=None):
    args = parse_args(argv)
    if sys.version_info < (3, 10):
        print("Python 3.10 or newer is required (3.12/3.13 recommended).")
        return 1

    interactive = sys.stdin.isatty() and not args.non_interactive

    print("=" * 64)
    print("pytracking installer")
    print("=" * 64)

    if args.skip_deps:
        python_exe = sys.executable
    else:
        try:
            python_exe = ensure_python_env(no_venv=args.no_venv)
            install_dependencies(python_exe)
        except Exception as exc:
            print(f"[!!] Failed to set up dependencies: {exc}")
            return 1

    has_db_password = configure_env(args, interactive)

    migrated = False
    if not args.skip_migrate and has_db_password:
        should_migrate = True
        if interactive:
            ans = input("\nRun database migrations now? [Y/n]: ").strip().lower()
            should_migrate = ans in ("", "y", "yes")
        if should_migrate:
            migrated = run_migrations(python_exe)
    elif not args.skip_migrate and not has_db_password:
        print("[--] Skipping migrations (DB_PASSWORD is still a placeholder in .env).")

    py_cmd = _display_python(python_exe)
    print("\n" + "=" * 64)
    print("Setup complete! Next steps:")
    if not has_db_password:
        print("  1. Set DB_PASSWORD (and DB_* settings) in .env")
        print(f"  2. Run migrations:  {py_cmd} db/run_migration.py")
        step = 3
    elif not migrated:
        print(f"  1. Run migrations:  {py_cmd} db/run_migration.py")
        step = 2
    else:
        step = 1
    print(f"  {step}. Start the server: {py_cmd} passenger_wsgi.py")
    print(f"  {step + 1}. Open /admin in your browser to finish the first-time setup wizard.")
    print(f"  {step + 2}. Schedule cron jobs (every minute / daily):")
    print(f"     * * * * * {os.path.abspath(python_exe)} {os.path.join(HERE, 'forwarder.py')} >> {os.path.join(HERE, 'forwarder.log')} 2>&1")
    print(f"     0 3 * * * {os.path.abspath(python_exe)} {os.path.join(HERE, 'purge.py')} >> {os.path.join(HERE, 'purge.log')} 2>&1")
    print("=" * 64)
    return 0


if __name__ == "__main__":
    sys.exit(main())

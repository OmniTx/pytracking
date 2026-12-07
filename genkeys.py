# SPDX-License-Identifier: Apache-2.0
"""Generate the secrets pytracking requires.

Run directly or from a hosting panel's "Execute python script" box::

    python genkeys.py

Prints the values once so they can be copied into ``.env`` or your hosting
panel's Environment variables section. Nothing is written to disk and nothing is
sent anywhere.

Uses only the standard library so it works before dependencies are installed.
"""

import base64
import secrets

WIDTH = 72


def show(name, value, note):
    print()
    print("-" * WIDTH)
    print(name)
    print("-" * WIDTH)
    print(value)
    print()
    print(note)


def main():
    print("=" * WIDTH)
    print("pytracking - secret generator")
    print("=" * WIDTH)
    print("Copy each value into .env or your hosting panel's Environment variables,")
    print("then update and restart the app. Shown once; nothing is saved.")

    show(
        "PYTRACKING_IP_SALT",
        secrets.token_hex(32),
        "HMAC salt for client-IP hashing. Keep secret and consistent.",
    )

    show(
        "PYTRACKING_SESSION_SECRET",
        secrets.token_urlsafe(48),
        "Signs the admin session cookie. Changing it signs everyone out.",
    )

    show(
        "PYTRACKING_SECRET_KEY",
        base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii"),
        "Encrypts destination credentials at rest. BACK THIS UP somewhere safe:\n"
        "without it, stored provider tokens cannot be decrypted and must be\n"
        "re-entered. Changing it has the same effect.",
    )

    print()
    print("=" * WIDTH)
    print("Set these variables before starting the app or opening /admin.")
    print("Check https://<your-domain>/ - all variables should show 'set'.")
    print("=" * WIDTH)


if __name__ == "__main__":
    main()

# SPDX-License-Identifier: Apache-2.0
"""Generate the two secrets the admin UI needs.

Run from the hosting panel's "Execute python script" box, which takes a path::

    /home/<user>/repositories/pytracking/genkeys.py

Prints the values once so they can be pasted into the Python panel's
Environment variables section. Nothing is written to disk and nothing is sent
anywhere.

Uses only the standard library, deliberately: a Fernet key is urlsafe-base64
of 32 random bytes, which is exactly what ``Fernet.generate_key()`` produces,
so this works before ``cryptography`` is installed.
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
    print("pytracking - admin secrets")
    print("=" * WIDTH)
    print("Copy each value into cPanel > Setup Python App > Environment variables")
    print("as a NEW variable, then click Update and restart the app.")
    print("These are shown once; this script stores nothing.")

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
    print("Both variables must exist BEFORE /admin is used.")
    print("After adding them: Update, then Restart in the Python panel.")
    print("Check https://<your-domain>/ - the Admin row should say 'registered'.")
    print("=" * WIDTH)


if __name__ == "__main__":
    main()

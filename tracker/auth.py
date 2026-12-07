# SPDX-License-Identifier: Apache-2.0
"""Admin authentication: password hashing, sessions, CSRF, login throttling.

Design choices:

* argon2id for passwords (``argon2-cffi``), with its parameters left at the
  library defaults rather than hand-tuned.
* A server-side session table is *not* used. The session holds only the user
  id plus a CSRF token in a signed cookie, so a password change or deactivation
  takes effect on the next request, and there is less to clean up.
* Login throttling counts failures by email **and** by hashed client IP over a
  rolling window. Both are needed: email-only lets one attacker spray many
  accounts, IP-only lets a botnet behind one NAT hit one account.
"""

import hmac
import os
import secrets
import time

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError

_hasher = PasswordHasher()

#: Failures allowed per email within the window before the account is refused.
MAX_FAILURES_PER_EMAIL = 5
#: Failures allowed per client IP within the window.
MAX_FAILURES_PER_IP = 20
#: Rolling window for both counters, in seconds.
FAILURE_WINDOW_SECONDS = 900
#: Minimum password length accepted when creating or changing one.
MIN_PASSWORD_LENGTH = 8


def hash_password(password):
    """Return an argon2id hash for *password*."""
    return _hasher.hash(password)


def verify_password(password_hash, password):
    """True when *password* matches *password_hash*.

    Any argon2 verification problem (wrong password, malformed hash) is a
    failure rather than an exception, so a corrupt row cannot 500 the login.
    """
    if not password_hash or not password:
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, Exception):
        return False


def needs_rehash(password_hash):
    """True when the stored hash uses outdated parameters and should be redone."""
    try:
        return _hasher.check_needs_rehash(password_hash)
    except Exception:
        return False


def password_problem(password):
    """Return a human message when *password* is unacceptable, else None."""
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        return "Use at least {0} characters.".format(MIN_PASSWORD_LENGTH)
    if not password.strip():
        return "Password cannot be only spaces."
    return None


def recovery_key_matches(supplied):
    """Constant-time check against ``PYTRACKING_RECOVERY_KEY`` or ``PYTRACKING_SECRET_KEY``."""
    expected = (
        os.environ.get("PYTRACKING_RECOVERY_KEY")
        or os.environ.get("PYTRACKING_SECRET_KEY")
        or ""
    ).strip()
    candidate = (supplied or "").strip()
    if not expected or not candidate:
        return False
    return hmac.compare_digest(expected, candidate)


def new_csrf_token():
    """A fresh CSRF token for a form."""
    return secrets.token_urlsafe(32)


def csrf_ok(expected, supplied):
    """Constant-time CSRF comparison; a missing either side is a failure."""
    if not expected or not supplied:
        return False
    return hmac.compare_digest(str(expected), str(supplied))


class Throttle:
    """Failure-window bookkeeping backed by the ``login_attempts`` table.

    The store is any object with ``recent_failures(email, ip_hash, since)``
    returning ``(by_email, by_ip)`` and ``record(email, ip_hash, succeeded)``.
    """

    def __init__(self, store, now=None,
                 max_email=MAX_FAILURES_PER_EMAIL,
                 max_ip=MAX_FAILURES_PER_IP,
                 window=FAILURE_WINDOW_SECONDS):
        self.store = store
        self.now = now or time.time
        self.max_email = max_email
        self.max_ip = max_ip
        self.window = window

    def blocked(self, email, ip_hash):
        """Return a reason string when this attempt must be refused."""
        since = int(self.now()) - self.window
        by_email, by_ip = self.store.recent_failures(email, ip_hash, since)
        if by_email >= self.max_email:
            return "Too many failed attempts for this account. Try again later."
        if by_ip >= self.max_ip:
            return "Too many failed attempts from this address. Try again later."
        return None

    def record(self, email, ip_hash, succeeded):
        self.store.record(email, ip_hash, succeeded)


def hash_ip(ip_hash_salt, addr):
    """HMAC the client IP the same way the receiver does, never storing it raw."""
    import hashlib

    if not addr:
        return None
    return hmac.new(
        ip_hash_salt.encode("utf-8"), addr.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def session_secret_problem():
    """Return a message when the session signing key is missing or too short."""
    secret = os.environ.get("PYTRACKING_SESSION_SECRET") or ""
    if not secret:
        return "PYTRACKING_SESSION_SECRET is not set."
    if len(secret) < 32:
        return "PYTRACKING_SESSION_SECRET must be at least 32 characters."
    return None

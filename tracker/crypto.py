# SPDX-License-Identifier: Apache-2.0
"""Fernet encryption for destination credentials (decision D26).

plan.md line 7 asks for secrets encrypted at rest with a key from an
environment variable. ``destinations.config_json`` holds provider tokens, so
the whole config blob is encrypted into ``config_enc`` and the plaintext
column is left NULL.

Decrypting degrades gracefully: if the key is missing or the value cannot be
decrypted (key rotated without re-encrypting), the forwarder treats the
destination as unconfigured and dead-letters rather than crashing the run.
"""

import os

_FERNET = None
_LOADED_KEY = None


class MissingKey(RuntimeError):
    """Raised when encryption is needed but no key is configured."""


def _key():
    """Return the Fernet key from ``PYTRACKING_SECRET_KEY``, or raise."""
    raw = os.environ.get("PYTRACKING_SECRET_KEY")
    if not raw:
        raise MissingKey(
            "PYTRACKING_SECRET_KEY is not set. Generate one with "
            "python -c \"from cryptography.fernet import Fernet; "
            "print(Fernet.generate_key().decode())\""
        )
    return raw.encode("utf-8")


def _fernet():
    """Return a cached Fernet for the current key (rebuilt if the key changes)."""
    global _FERNET, _LOADED_KEY
    key = _key()
    if _FERNET is None or _LOADED_KEY != key:
        from cryptography.fernet import Fernet

        _FERNET = Fernet(key)
        _LOADED_KEY = key
    return _FERNET


def available():
    """True when a key is configured, so the UI can choose the storage form."""
    return bool(os.environ.get("PYTRACKING_SECRET_KEY"))


def encrypt(plaintext):
    """Encrypt *plaintext* (str) and return a token string."""
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt(token):
    """Decrypt *token*, returning the plaintext string.

    Raises MissingKey if no key is set, and
    ``cryptography.fernet.InvalidToken`` if the value is not decryptable.
    """
    return _fernet().decrypt(token.encode("utf-8")).decode("utf-8")


def encrypt_json(config):
    """Serialise *config* and encrypt it."""
    import json

    return encrypt(json.dumps(config, separators=(",", ":")))


def decrypt_json(token):
    """Decrypt and parse a config, returning a dict (empty on any failure)."""
    import json

    if not token:
        return {}
    try:
        parsed = json.loads(decrypt(token))
    except Exception:
        return {}
    return parsed if isinstance(parsed, dict) else {}

# SPDX-License-Identifier: Apache-2.0
"""Minimal zero-dependency ``.env`` loader.

Loads ``KEY=VALUE`` pairs from ``.env`` into ``os.environ`` without overwriting
variables that are already set by the host environment (cPanel, systemd,
Docker, or shell exports).
"""

import os


def _unquote(value):
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        return value[1:-1]
    # Strip inline comments on unquoted values (only when preceded by space).
    for idx, ch in enumerate(value):
        if ch == "#" and idx > 0 and value[idx - 1].isspace():
            return value[:idx].rstrip()
    return value


def load_env(path=None):
    """Populate ``os.environ`` from *path* (defaults to ``<repo>/.env``).

    Existing environment variables always win. Returns the number of variables
    loaded, or 0 if the file does not exist.
    """
    if path is None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        path = os.path.join(root, ".env")
    if not os.path.isfile(path):
        return 0

    loaded = 0
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            if not key:
                continue
            value = _unquote(value.strip())
            if key not in os.environ:
                os.environ[key] = value
                loaded += 1
    return loaded

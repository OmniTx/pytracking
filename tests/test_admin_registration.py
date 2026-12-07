# SPDX-License-Identifier: Apache-2.0
"""The landing page must report the admin blueprint's state.

The blueprint is registered inside a try/except so a broken import cannot take
the public receiver down. The cost of that guard is that a missing dependency
looks exactly like a routing bug - a plain 404 on /admin. These tests pin the
landing page to reporting which it is.
"""

import builtins
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ENV = {
    "DB_HOST": "h", "DB_NAME": "d", "DB_USER": "u", "DB_PASSWORD": "p",
    "PYTRACKING_IP_SALT": "s", "PYTRACKING_SESSION_SECRET": "s" * 40,
}

ADMIN_MODULES = ("argon2", "cryptography", "tracker", "passenger_wsgi")


def _load_app(block_imports=()):
    """Import passenger_wsgi fresh, optionally making some imports fail."""
    for name in list(sys.modules):
        if name.split(".")[0] in ADMIN_MODULES:
            del sys.modules[name]

    real_import = builtins.__import__
    blocked = set(block_imports)

    def guarded(name, *args, **kwargs):
        if name.split(".")[0] in blocked:
            raise ModuleNotFoundError("No module named {0!r}".format(name))
        return real_import(name, *args, **kwargs)

    builtins.__import__ = guarded
    try:
        import passenger_wsgi
    finally:
        builtins.__import__ = real_import
    for key, value in ENV.items():
        os.environ.setdefault(key, value)
    return passenger_wsgi


class AdminVisibilityTests(unittest.TestCase):
    def test_landing_reports_admin_registered(self):
        app = _load_app()
        page = app.application.test_client().get("/").get_data(as_text=True)
        self.assertIn("registered", page)
        self.assertNotIn("FAILED TO LOAD", page)
        self.assertNotIn("ADMIN_IMPORT_ERROR", app.application.config)

    def test_missing_dependency_is_reported_not_hidden(self):
        app = _load_app(block_imports=("argon2", "cryptography"))
        error = app.application.config.get("ADMIN_IMPORT_ERROR")
        self.assertIsNotNone(error, "import failure should be recorded")
        self.assertIn("ModuleNotFoundError", error)

        page = app.application.test_client().get("/").get_data(as_text=True)
        self.assertIn("FAILED TO LOAD", page)
        self.assertIn("ModuleNotFoundError", page)

    def test_receiver_survives_a_broken_admin_import(self):
        app = _load_app(block_imports=("argon2", "cryptography"))
        client = app.application.test_client()
        self.assertEqual(client.get("/healthz").status_code, 200)
        rules = [r.rule for r in app.application.url_map.iter_rules()
                 if r.rule.startswith("/admin")]
        self.assertEqual(rules, [])
        # And the landing page still renders, describing the failure.
        self.assertEqual(client.get("/").status_code, 200)


if __name__ == "__main__":
    unittest.main()

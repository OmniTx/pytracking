# SPDX-License-Identifier: Apache-2.0
"""The landing page must report the admin blueprint's state.

The blueprint is registered inside a try/except so a broken import cannot take
the public receiver down. The cost of that guard is that a missing dependency
looks exactly like a routing bug - a plain 404 on /admin. These tests pin the
landing page to reporting which it is.

Each test loads the app into a *subprocess*. Reloading `passenger_wsgi` in
process would evict `tracker` from `sys.modules` for every other test in the
run, so isolation here is not optional.
"""

import json
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

#: Runs inside the subprocess: import the app, optionally breaking imports.
PROBE = r"""
import builtins, json, os, sys

blocked = set(json.loads(sys.argv[1]))
real_import = builtins.__import__

def guarded(name, *args, **kwargs):
    if name.split(".")[0] in blocked:
        raise ModuleNotFoundError("No module named %r" % name)
    return real_import(name, *args, **kwargs)

os.environ.update(DB_HOST="", DB_NAME="d", DB_USER="u", DB_PASSWORD="p",
                  PYTRACKING_IP_SALT="s", PYTRACKING_SESSION_SECRET="s" * 40)
builtins.__import__ = guarded
import passenger_wsgi

app = passenger_wsgi.application
client = app.test_client()
rules = [r.rule for r in app.url_map.iter_rules() if r.rule.startswith("/admin")]
print(json.dumps({
    "error": app.config.get("ADMIN_IMPORT_ERROR"),
    "admin_rules": len(rules),
    "healthz": client.get("/healthz").status_code,
    "landing": client.get("/").status_code,
    "landing_page": client.get("/").get_data(as_text=True),
    "page": client.get("/diag/status").get_data(as_text=True),
}))
"""


def probe(blocked=()):
    """Load the app in a subprocess and return what it reported."""
    result = subprocess.run(
        [sys.executable, "-c", PROBE, json.dumps(list(blocked))],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        raise AssertionError("probe failed:\n" + (result.stderr or "")[-2000:])
    return json.loads(result.stdout.strip().splitlines()[-1])


class AdminVisibilityTests(unittest.TestCase):
    def test_landing_reports_admin_registered(self):
        report = probe()
        self.assertIsNone(report["error"])
        # 33 + tenants (4) + users (4) + destination delete (1)
        self.assertEqual(report["admin_rules"], 42)
        self.assertIn("registered", report["page"])
        self.assertNotIn("FAILED TO LOAD", report["page"])
        self.assertNotIn("Worker pid", report["landing_page"])
        self.assertNotIn("PYTRACKING_IP_SALT", report["landing_page"])

    def test_missing_dependency_is_reported_not_hidden(self):
        report = probe(blocked=("argon2", "cryptography"))
        self.assertIsNotNone(report["error"], "import failure should be recorded")
        self.assertIn("ModuleNotFoundError", report["error"])
        self.assertIn("FAILED TO LOAD", report["page"])
        self.assertIn("ModuleNotFoundError", report["page"])

    def test_receiver_survives_a_broken_admin_import(self):
        report = probe(blocked=("argon2", "cryptography"))
        self.assertEqual(report["healthz"], 200)
        self.assertEqual(report["admin_rules"], 0)
        self.assertEqual(report["landing"], 200)


if __name__ == "__main__":
    unittest.main()



if __name__ == "__main__":
    unittest.main()

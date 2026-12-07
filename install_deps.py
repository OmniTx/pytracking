# SPDX-License-Identifier: Apache-2.0
"""Install this app's dependencies into its own virtualenv.

Run from the hosting panel's "Execute python script" box, which takes a path::

    /home/<user>/repositories/pytracking/install_deps.py

cPanel's "Run Pip Install" button reads requirements.txt from the Application
root, which here is the *document root* - not this checkout. So new
dependencies were never installed from the repository's requirements.txt even
though the button reported success.

This runs pip from the interpreter that is already executing (the app's venv,
when launched from the panel) against the requirements file next to this
script, then reports whether the imports now work.
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REQUIREMENTS = os.path.join(HERE, "requirements.txt")

#: Modules to verify after installing, by import name rather than package name.
CHECKS = [
    ("flask", "flask"),
    ("pymysql", "PyMySQL"),
    ("argon2", "argon2-cffi"),
    ("cryptography", "cryptography"),
]


def imports_ok(module):
    try:
        __import__(module)
        return True
    except Exception:
        return False


def report(title):
    print("--- {0} ---".format(title))
    for module, package in CHECKS:
        print("  {0:<14} {1}".format(
            module, "ok" if imports_ok(module) else "MISSING ({0})".format(package)))


def main():
    print("python:      {0}".format(sys.version.split()[0]))
    print("executable:  {0}".format(sys.executable))
    in_venv = sys.prefix != getattr(sys, "base_prefix", sys.prefix)
    print("virtualenv:  {0}".format("yes" if in_venv else "NO - running outside a venv"))
    print("requirements: {0} ({1})".format(
        REQUIREMENTS, "found" if os.path.isfile(REQUIREMENTS) else "MISSING"))
    print()

    report("before")

    if not os.path.isfile(REQUIREMENTS):
        print("\nCannot continue: no requirements.txt next to this script.")
        return 1

    if all(imports_ok(module) for module, _ in CHECKS):
        print("\nEverything is already installed; nothing to do.")
        return 0

    print("\n--- pip install ---")
    print("running: {0} -m pip install -r {1}".format(sys.executable, REQUIREMENTS))
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--upgrade", "-r", REQUIREMENTS],
            capture_output=True, text=True, timeout=600,
        )
    except Exception as exc:
        print("pip could not be started: {0}: {1}".format(type(exc).__name__, exc))
        return 1

    # Only the tail matters: pip is verbose and the failure is at the end.
    for line in (result.stdout or "").strip().splitlines()[-8:]:
        print("  " + line)
    if result.returncode != 0:
        print("\npip exited {0}".format(result.returncode))
        for line in (result.stderr or "").strip().splitlines()[-15:]:
            print("  " + line)

    print()
    report("after")

    missing = [package for module, package in CHECKS if not imports_ok(module)]
    print()
    if missing:
        print("STILL MISSING: {0}".format(", ".join(missing)))
        print("If pip reported success, the venv may be read-only or the")
        print("interpreter above is not the app's. Restart the app and re-run.")
        return 1
    print("All dependencies import. Restart the app in the Python panel.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

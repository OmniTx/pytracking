#!/bin/bash
# Generic cPanel deploy: find the docroot already holding the pytracking
# Passenger bootstrap, ensure it exists, and trigger an app restart.
# Override with PYTRACKING_DEPLOYPATH=/path/to/docroot if auto-detect fails.
set -e
DEPLOYPATH="${PYTRACKING_DEPLOYPATH:-}"
if [ -z "$DEPLOYPATH" ]; then
  for d in "$HOME"/*/; do
    if [ -f "$d/passenger_wsgi.py" ] && grep -q "pytracking" "$d/passenger_wsgi.py" 2>/dev/null; then
      DEPLOYPATH="${d%/}"
      break
    fi
  done
fi
DEPLOYPATH="${DEPLOYPATH:-$HOME/public_html}"
mkdir -p "$DEPLOYPATH/tmp"
cp -n deploy/passenger_wsgi.py "$DEPLOYPATH/passenger_wsgi.py"
touch "$DEPLOYPATH/tmp/restart.txt"
echo "pytracking deployed to $DEPLOYPATH"

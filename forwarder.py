# SPDX-License-Identifier: Apache-2.0
"""Run one forwarder pass.

Started by cron every minute. It materialises deliveries, claims what is due,
sends it, and exits; there is no long-running process. Runs with no arguments by
default, so a hosting panel's "Execute python script" box works with just the
script path.

Output goes to stdout because the panel shows stdout.
"""

import argparse
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from tracker import tz  # noqa: E402
from tracker.env import load_env  # noqa: E402
from tracker.forwarder import (  # noqa: E402
    DEFAULT_BASE_DELAY,
    DEFAULT_BATCH,
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_MAX_DELAY,
    Forwarder,
)
from tracker.logrotate import rotate_own_log  # noqa: E402
from tracker.store import MySQLStore  # noqa: E402

load_env()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Run one forwarder pass.")
    parser.add_argument("--limit", type=int, default=DEFAULT_BATCH,
                        help="deliveries to claim this pass (default: %(default)s)")
    parser.add_argument("--max-attempts", type=int, default=DEFAULT_MAX_ATTEMPTS,
                        help="attempts before dead-lettering (default: %(default)s)")
    parser.add_argument("--base-delay", type=int, default=DEFAULT_BASE_DELAY,
                        help="first retry delay in seconds (default: %(default)s)")
    parser.add_argument("--max-delay", type=int, default=DEFAULT_MAX_DELAY,
                        help="retry delay cap in seconds (default: %(default)s)")
    parser.add_argument("--max-seconds", type=int, default=0,
                        help="drain batches up to N seconds per cron run (default: 0 = single batch)")
    return parser.parse_args(argv)


def connect():
    import pymysql

    return pymysql.connect(
        host=os.environ["DB_HOST"],
        database=os.environ["DB_NAME"],
        user=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        connect_timeout=5,
        charset="utf8mb4",
        init_command=tz.mysql_init_command(),
    )


def main(argv=None):
    rotate_own_log(__file__, "forwarder.log")
    args = parse_args(argv)
    connection = connect()
    try:
        forwarder = Forwarder(
            MySQLStore(connection),
            batch=args.limit,
            max_attempts=args.max_attempts,
            base_delay=args.base_delay,
            max_delay=args.max_delay,
        )
        totals = {
            "materialised": 0,
            "claimed": 0,
            "delivered": 0,
            "retried": 0,
            "dead": 0,
            "suppressed": 0,
            "errors": [],
        }
        deadline = time.monotonic() + max(0, args.max_seconds)
        while True:
            batch_summary = forwarder.run_once()
            for key in ("materialised", "claimed", "delivered", "retried", "dead", "suppressed"):
                totals[key] += batch_summary.get(key, 0)
            totals["errors"].extend(batch_summary.get("errors", []))
            if args.max_seconds <= 0 or batch_summary.get("claimed", 0) < args.limit:
                break
            if time.monotonic() >= deadline:
                break
        summary = totals
    finally:
        connection.close()

    for key in ("materialised", "claimed", "delivered", "retried", "dead", "suppressed"):
        print("{0}: {1}".format(key, summary.get(key, 0)))
    for message in summary.get("errors", []):
        print("error: {0}".format(message))
    return 0


if __name__ == "__main__":
    sys.exit(main())

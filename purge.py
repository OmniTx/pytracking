# SPDX-License-Identifier: Apache-2.0
"""Delete history older than the retention window.

Run from cron, like the forwarder. Takes a path only, so the hosting panel's
"Execute python script" box can start it::

    /home/<user>/repositories/pytracking/purge.py

Deletes one batch and says whether more remains; run again to drain a large
table.

Environment::

    PYTRACKING_RETENTION_DAYS   window in days, default 90
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from tracker import tz  # noqa: E402
from tracker.env import load_env  # noqa: E402
from tracker.retention import (  # noqa: E402
    DEFAULT_BATCH,
    Purge,
    retention_days,
)
from tracker.logrotate import rotate_own_log  # noqa: E402
from tracker.store import MySQLStore  # noqa: E402

load_env()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Delete events and deliveries older than the window.")
    parser.add_argument("--days", type=int, default=None,
                        help="window in days (default: PYTRACKING_RETENTION_DAYS "
                             "or 90)")
    parser.add_argument("--batch", type=int, default=DEFAULT_BATCH,
                        help="rows to delete this pass (default: %(default)s)")
    parser.add_argument("--dry-run", action="store_true",
                        help="report the window and batch, delete nothing")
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
    args = parse_args(argv)
    days = args.days if args.days is not None else retention_days()

    if args.dry_run:
        print("retention: {0} days".format(days))
        print("batch: {0}".format(args.batch))
        print("dry run: nothing deleted")
        return 0

    rotate_own_log(__file__, "purge.log")
    connection = connect()
    try:
        summary = Purge(MySQLStore(connection), days=days,
                        batch=args.batch).run_once()
    finally:
        connection.close()

    print("retention: {0} days".format(summary["days"]))
    print("deliveries deleted: {0}".format(summary["deliveries"]))
    print("events deleted: {0}".format(summary["events"]))
    if summary["more_likely"]:
        print("more remains: run again to continue")
    return 0


if __name__ == "__main__":
    sys.exit(main())

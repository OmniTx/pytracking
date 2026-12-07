# SPDX-License-Identifier: Apache-2.0
"""Retention purge.

Deletes event and delivery history older than a configured window. Intended
for cron, like the forwarder: it runs one pass and exits.

Chosen policy (decision D33):

* **events** and their **deliveries** older than ``retention_days`` (default
  90) are removed, so the receiver's table does not grow without bound;
* **delivered** deliveries go with them;
* **dead** and **pending** deliveries are *kept*, whatever their age: a dead
  letter is the only record of what failed and why, and a pending row is work
  not yet done. Purging either would erase information the operator needs.

One option per run, so a large backlog is not deleted in a single transaction:
``batch`` rows, oldest first. Run it more than once to drain a big table.
"""

DEFAULT_RETENTION_DAYS = 90
DEFAULT_BATCH = 5000


def retention_days():
    """Return the configured window, falling back to the default.

    A malformed or non-positive value falls back rather than raising, so a typo
    in the panel cannot silently stop the purge or make it delete everything.
    """
    import os

    raw = os.environ.get("PYTRACKING_RETENTION_DAYS")
    if not raw:
        return DEFAULT_RETENTION_DAYS
    try:
        days = int(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_RETENTION_DAYS
    return days if days >= 1 else DEFAULT_RETENTION_DAYS


class Purge:
    """One retention pass over a store.

    The store implements ``delete_old_deliveries(cutoff, limit)`` and
    ``delete_orphan_events(cutoff, limit)``; see ``tracker.store.MySQLStore``.
    """

    def __init__(self, store, days=None, batch=DEFAULT_BATCH):
        self.store = store
        self.days = retention_days() if days is None else int(days)
        self.batch = batch

    def run_once(self):
        """Delete one batch. Returns a summary dict."""
        deleted_deliveries = self.store.delete_old_deliveries(self.days, self.batch)
        deleted_events = self.store.delete_orphan_events(self.days, self.batch)
        return {
            "days": self.days,
            "deliveries": deleted_deliveries,
            "events": deleted_events,
            # A full batch means there is probably more: the caller should run
            # again rather than assume one pass drained the table.
            "more_likely": (deleted_deliveries >= self.batch
                            or deleted_events >= self.batch),
        }

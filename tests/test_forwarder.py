# SPDX-License-Identifier: Apache-2.0
"""Forwarder tests: backoff, retry, dead-letter, and claim safety.

The store is an in-memory fake implementing the same methods as
``tracker.store.MySQLStore``, so the run logic is tested without MySQL. The
claim fake models the row lock: claimed rows leave the due list, which is what
makes a second concurrent run pick up different work.
"""

import copy
import os
import sqlite3
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tracker import forwarder as forwarder_mod
from tracker.forwarder import Forwarder, backoff_seconds, redact
from tracker.store import MySQLStore


EVENT = {
    "row_id": 1,
    "tenant_id": 1,
    "event_id": "evt-1",
    "name": "purchase",
    "received_at": None,
    "received_at_unix": 1730000000,
    "payload": {},
    "user_agent": None,
    "source_origin": None,
    "consent_state": 1,
}
DESTINATION = {"id": 1, "tenant_id": 1, "type": "fake", "config": {}}


class FakeStore:
    """In-memory stand-in for MySQLStore."""

    def __init__(self, due, events=None, destinations=None, materialised=0):
        self.due = list(due)
        self.events = events if events is not None else {1: EVENT}
        self.destinations = (destinations if destinations is not None
                             else {1: DESTINATION})
        self.materialised = materialised
        self.materialise_calls = []
        self.delivered = []
        self.retried = []
        self.dead = []

    def materialise(self, limit, event_row_id=None):
        self.materialise_calls.append((limit, event_row_id))
        return self.materialised

    def claim(self, limit, lock_seconds):
        taken, self.due = self.due[:limit], self.due[limit:]
        for row in taken:
            row["attempts"] = row.get("attempts", 0) + 1
        return "token", [dict(row) for row in taken]

    def load_event(self, row_id):
        return self.events.get(row_id)

    def load_destination(self, destination_id):
        return self.destinations.get(destination_id)

    def mark_delivered(self, delivery_id, status_code):
        self.delivered.append((delivery_id, status_code))

    def mark_retry(self, delivery_id, delay, error, status_code):
        self.retried.append((delivery_id, delay, error, status_code))

    def mark_dead(self, delivery_id, error, status_code):
        self.dead.append((delivery_id, error, status_code))


def adapter_getter(verdict="success", status=200, body="ok", raises=None):
    class FakeAdapter:
        type = "fake"

        def __init__(self, config=None):
            self.config = config

        def deliver(self, event):
            if raises:
                raise raises
            return status, body, verdict

    return lambda type_name: FakeAdapter


def make_forwarder(store, **kwargs):
    kwargs.setdefault("base_delay", 10)
    kwargs.setdefault("max_delay", 40)
    kwargs.setdefault("max_attempts", 3)
    return Forwarder(store, adapter_getter=adapter_getter(**kwargs.pop("adapter", {})),
                     **kwargs)


def due_row(delivery_id=1, attempts=0, event_row_id=1, destination_id=1):
    return {"id": delivery_id, "tenant_id": 1, "event_row_id": event_row_id,
            "destination_id": destination_id, "attempts": attempts}


class SuccessTests(unittest.TestCase):
    def test_success_marks_delivered(self):
        store = FakeStore([due_row()], materialised=1)
        summary = make_forwarder(store).run_once()
        self.assertEqual(store.delivered, [(1, 200)])
        self.assertEqual(summary["delivered"], 1)
        self.assertEqual(summary["materialised"], 1)
        self.assertEqual(store.retried, [])
        self.assertEqual(store.dead, [])


class RetryTests(unittest.TestCase):
    def test_5xx_retries_with_backoff(self):
        store = FakeStore([due_row()])
        make_forwarder(store, adapter={"verdict": "retry", "status": 503}).run_once()
        self.assertEqual(len(store.retried), 1)
        delivery_id, delay, error, status = store.retried[0]
        self.assertEqual(delivery_id, 1)
        self.assertEqual(delay, 10)          # base * 2^0
        self.assertEqual(status, 503)
        self.assertEqual(store.dead, [])

    def test_backoff_doubles_and_caps(self):
        self.assertEqual(backoff_seconds(1, base=10, max_delay=1000), 10)
        self.assertEqual(backoff_seconds(2, base=10, max_delay=1000), 20)
        self.assertEqual(backoff_seconds(3, base=10, max_delay=1000), 40)
        self.assertEqual(backoff_seconds(9, base=10, max_delay=1000), 1000)
        self.assertEqual(backoff_seconds(0, base=10, max_delay=1000), 10)

    def test_attempts_exhausted_dead_letters(self):
        # max_attempts=3; the row has already been attempted twice.
        store = FakeStore([due_row(attempts=2)])
        summary = make_forwarder(store,
                                 adapter={"verdict": "retry", "status": 503}).run_once()
        self.assertEqual(store.retried, [])
        self.assertEqual(len(store.dead), 1)
        self.assertIn("gave up after 3 attempt(s)", store.dead[0][1])
        self.assertEqual(summary["dead"], 1)

    def test_transport_exception_is_retried(self):
        store = FakeStore([due_row()])
        make_forwarder(store, adapter={"raises": TimeoutError("timed out")}).run_once()
        self.assertEqual(len(store.retried), 1)
        self.assertIn("TimeoutError", store.retried[0][2])
        self.assertEqual(store.dead, [])


class DeadTests(unittest.TestCase):
    def test_4xx_dead_letters_immediately(self):
        store = FakeStore([due_row()])
        summary = make_forwarder(store,
                                 adapter={"verdict": "dead", "status": 400,
                                          "body": "bad request"}).run_once()
        self.assertEqual(len(store.dead), 1)
        self.assertEqual(store.dead[0][0], 1)
        self.assertIn("bad request", store.dead[0][1])
        self.assertEqual(store.retried, [])
        self.assertEqual(summary["dead"], 1)

    def test_unknown_adapter_type_dead_letters(self):
        store = FakeStore([due_row()])

        def getter(type_name):
            raise KeyError("no adapter for 'nope'")

        summary = Forwarder(store, adapter_getter=getter).run_once()
        self.assertEqual(len(store.dead), 1)
        self.assertIn("no adapter", store.dead[0][1])
        self.assertEqual(summary["dead"], 1)

    def test_missing_event_dead_letters(self):
        store = FakeStore([due_row(event_row_id=999)])
        make_forwarder(store).run_once()
        self.assertEqual(len(store.dead), 1)
        self.assertIn("event row not found", store.dead[0][1])

    def test_missing_destination_dead_letters(self):
        store = FakeStore([due_row(destination_id=999)])
        make_forwarder(store).run_once()
        self.assertEqual(len(store.dead), 1)
        self.assertIn("destination missing", store.dead[0][1])


class ClaimSafetyTests(unittest.TestCase):
    def test_two_runs_never_take_the_same_delivery(self):
        store = FakeStore([due_row(delivery_id=1), due_row(delivery_id=2)])
        first = make_forwarder(store, batch=1)
        second = make_forwarder(store, batch=1)

        first.run_once()
        second.run_once()

        delivered_ids = sorted(delivery_id for delivery_id, _ in store.delivered)
        self.assertEqual(delivered_ids, [1, 2])
        self.assertEqual(store.due, [])

    def test_a_third_run_finds_nothing(self):
        store = FakeStore([due_row()])
        make_forwarder(store).run_once()
        summary = make_forwarder(store).run_once()
        self.assertEqual(summary["claimed"], 0)
        self.assertEqual(len(store.delivered), 1)


class _CaptureCursor:
    rowcount = 0

    def __init__(self, sink, update_rowcount=0, claimed_rows=()):
        self.sink = sink
        self.update_rowcount = update_rowcount
        self.claimed_rows = claimed_rows

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        self.sink.append((sql, params))
        self.rowcount = self.update_rowcount if sql.startswith("UPDATE") else 0

    def fetchall(self):
        return list(self.claimed_rows)


class _CaptureConnection:
    def __init__(self, update_rowcount=0, claimed_rows=()):
        self.queries = []
        self.commits = 0
        self.update_rowcount = update_rowcount
        self.claimed_rows = claimed_rows

    def cursor(self):
        return _CaptureCursor(
            self.queries, self.update_rowcount, self.claimed_rows)

    def commit(self):
        self.commits += 1


class MaterialiseScopeTests(unittest.TestCase):
    """Inline materialise is scoped to the just-inserted event; the cron
    pass stays global so it still backfills anything missed."""

    def test_global_materialise_has_no_event_scope(self):
        conn = _CaptureConnection()
        MySQLStore(conn).materialise(50)
        sql, params = conn.queries[0]
        self.assertNotIn("e.id = %s", sql)
        self.assertEqual(params, (50,))

    def test_scoped_materialise_filters_to_one_event(self):
        conn = _CaptureConnection()
        MySQLStore(conn).materialise(10, event_row_id=4242)
        sql, params = conn.queries[0]
        self.assertIn("e.id = %s", sql)
        self.assertEqual(params, (4242, 10))

    def test_materialise_and_claim_commit_once(self):
        # run_once always claims on the same connection right after
        # materialising, so the claim's commit covers the insert too:
        # one commit per run, not two, on both the cron (global) and
        # inline (scoped) paths.
        for kwargs in ({}, {"event_row_id": 7}):
            conn = _CaptureConnection()
            store = MySQLStore(conn)
            store.materialise(50, **kwargs)
            self.assertEqual(conn.commits, 0)
            store.claim(50, 120)
            self.assertEqual(conn.commits, 1)
            # Idle claim (UPDATE rowcount 0): no SELECT, but the commit
            # still covers the materialise insert.
            self.assertEqual(
                [sql.split()[0] for sql, _ in conn.queries],
                ["INSERT", "UPDATE"])

    def test_claim_skips_select_when_nothing_claimed(self):
        conn = _CaptureConnection(update_rowcount=0)
        token, rows = MySQLStore(conn).claim(50, 120)
        self.assertTrue(token)
        self.assertEqual(rows, [])
        self.assertEqual(
            [sql.split()[0] for sql, _ in conn.queries], ["UPDATE"])
        self.assertEqual(conn.commits, 1)

    def test_claim_selects_by_token_when_rows_claimed(self):
        claimed = [(1, 10, 100, 1000, 1), (2, 10, 101, 1000, 3)]
        conn = _CaptureConnection(update_rowcount=2, claimed_rows=claimed)
        token, rows = MySQLStore(conn).claim(50, 120)
        self.assertEqual(
            [sql.split()[0] for sql, _ in conn.queries], ["UPDATE", "SELECT"])
        # The SELECT looks up exactly the token the UPDATE stamped.
        self.assertEqual(conn.queries[0][1][0], token)
        self.assertEqual(conn.queries[1][1], (token,))
        self.assertEqual(rows, [
            {"id": 1, "tenant_id": 10, "event_row_id": 100,
             "destination_id": 1000, "attempts": 1},
            {"id": 2, "tenant_id": 10, "event_row_id": 101,
             "destination_id": 1000, "attempts": 3},
        ])
        self.assertEqual(conn.commits, 1)

    def test_run_once_passes_scope_only_when_given(self):
        store = FakeStore([])
        make_forwarder(store).run_once()
        make_forwarder(store).run_once(event_row_id=7)
        self.assertEqual(store.materialise_calls, [(50, None), (50, 7)])

    def test_inline_flush_passes_event_row_id(self):
        seen = {}

        class FakeFwd:
            def __init__(self, store, batch=10):
                seen["batch"] = batch

            def run_once(self, event_row_id=None):
                seen["event_row_id"] = event_row_id
                return {}

        with patch.object(forwarder_mod, "Forwarder", FakeFwd):
            self.assertTrue(forwarder_mod.flush_connection_sync(
                object(), batch=10, event_row_id=99))
        self.assertEqual(seen, {"batch": 10, "event_row_id": 99})

    def test_scoped_query_skips_history_global_backfills(self):
        # Run the exact SQL the store emits (dialect-translated) against a
        # seeded history: 200 delivered events, one older event missing a
        # delivery, and the just-inserted event missing all of them.
        def emitted(event_row_id=None):
            conn = _CaptureConnection()
            MySQLStore(conn).materialise(10, event_row_id=event_row_id)
            sql, params = conn.queries[0]
            sql = (sql.replace("INSERT IGNORE", "INSERT OR IGNORE")
                      .replace("NOW()", "CURRENT_TIMESTAMP")
                      .replace("%s", "?"))
            return sql, params

        db = sqlite3.connect(":memory:")
        db.executescript(
            "CREATE TABLE tenants (id INTEGER PRIMARY KEY, status TEXT);"
            "INSERT INTO tenants VALUES (1, 'active');"
            "CREATE TABLE events (id INTEGER PRIMARY KEY, tenant_id INTEGER);"
            "CREATE TABLE destinations (id INTEGER PRIMARY KEY,"
            " tenant_id INTEGER, active INTEGER);"
            "CREATE TABLE deliveries (id INTEGER PRIMARY KEY,"
            " tenant_id INTEGER, event_row_id INTEGER,"
            " destination_id INTEGER, status TEXT, next_attempt_at TEXT,"
            " UNIQUE(event_row_id, destination_id));"
        )
        db.executemany("INSERT INTO destinations VALUES (?, 1, 1)",
                       [(1,), (2,)])
        db.executemany("INSERT INTO events VALUES (?, 1)",
                       [(e,) for e in range(1, 203)])
        db.executemany(
            "INSERT INTO deliveries (tenant_id, event_row_id,"
            " destination_id, status) VALUES (1, ?, ?, 'delivered')",
            [(e, d) for e in range(1, 201) for d in (1, 2)]
            + [(201, 1)],  # older event 201 lacks destination 2
        )
        # Just-inserted event 202 has no deliveries yet.
        sql, params = emitted(event_row_id=202)
        cursor = db.execute(sql, params)
        self.assertEqual(cursor.rowcount, 2)
        self.assertEqual(
            db.execute("SELECT COUNT(*) FROM deliveries"
                       " WHERE event_row_id = 201").fetchone()[0], 1)
        # Idempotent: a second scoped pass inserts nothing.
        self.assertEqual(db.execute(sql, params).rowcount, 0)
        # The global (cron) pass still backfills the older gap.
        sql, params = emitted()
        self.assertEqual(db.execute(sql, params).rowcount, 1)
        self.assertEqual(
            db.execute("SELECT COUNT(*) FROM deliveries"
                       " WHERE event_row_id = 201").fetchone()[0], 2)


class CountingStore(FakeStore):
    """FakeStore with lookup counters and a stitch that enriches ``em``."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.load_event_calls = 0
        self.load_destination_calls = 0
        self.stitch_calls = 0
        self.suppressed = []

    def load_event(self, row_id):
        self.load_event_calls += 1
        # Fresh copy per load, like the real store parsing payload_json.
        return copy.deepcopy(super().load_event(row_id))

    def load_destination(self, destination_id):
        self.load_destination_calls += 1
        return copy.deepcopy(super().load_destination(destination_id))

    def stitch_visitor_profile(self, tenant_id, event):
        self.stitch_calls += 1
        event["payload"].setdefault("user_data", {})["em"] = "stitched-hash"

    def mark_suppressed(self, delivery_id, reason):
        self.suppressed.append((delivery_id, reason))


def capturing_adapter(seen, mutate=False):
    class CapturingAdapter:
        def __init__(self, config=None):
            self.config = config
            seen.append(("config", dict(config or {})))
            if mutate and config is not None:
                config["mutated"] = True

        def deliver(self, event):
            seen.append(("em", event["payload"]["user_data"].get("em")))
            if mutate:
                event["payload"]["user_data"]["em"] = "adapter-mutated"
            return 200, "ok", "success"

    return lambda type_name: CapturingAdapter


class PerRunMemoTests(unittest.TestCase):
    """Repeated lookups memoise within one run_once, never across runs."""

    def _store(self, due):
        events = {1: dict(EVENT, payload={"user_data": {"client_id": "pt-1"}}),
                  2: dict(EVENT, row_id=2,
                          payload={"user_data": {"client_id": "pt-1"}})}
        destinations = {1: dict(DESTINATION), 2: dict(DESTINATION, id=2)}
        return CountingStore(due, events=events, destinations=destinations)

    def test_lookups_memoised_within_run_only(self):
        due = [due_row(1, event_row_id=1, destination_id=1),
               due_row(2, event_row_id=1, destination_id=2),
               due_row(3, event_row_id=2, destination_id=1),
               due_row(4, event_row_id=2, destination_id=2)]
        store = self._store(due)
        seen = []
        forwarder = Forwarder(store, adapter_getter=capturing_adapter(seen))
        summary = forwarder.run_once()
        self.assertEqual(summary["delivered"], 4)
        self.assertEqual(store.load_event_calls, 2)        # not 4
        self.assertEqual(store.load_destination_calls, 2)  # not 4
        self.assertEqual(store.stitch_calls, 2)            # once per event
        # Replayed stitch still enriches the second destination's copy.
        self.assertEqual([v for k, v in seen if k == "em"],
                         ["stitched-hash"] * 4)

        # Same Forwarder, next run (cron drain reuses the instance):
        # memo tables are rebuilt, so lookups happen again.
        store.due = [due_row(5, event_row_id=1, destination_id=1)]
        forwarder.run_once()
        self.assertEqual(store.load_event_calls, 3)
        self.assertEqual(store.load_destination_calls, 3)
        self.assertEqual(store.stitch_calls, 3)

    def test_adapter_mutation_does_not_leak_to_next_destination(self):
        due = [due_row(1, event_row_id=1, destination_id=1),
               due_row(2, event_row_id=1, destination_id=1)]
        store = self._store(due)
        seen = []
        Forwarder(store,
                  adapter_getter=capturing_adapter(seen, mutate=True)).run_once()
        self.assertEqual([v for k, v in seen if k == "em"],
                         ["stitched-hash", "stitched-hash"])
        self.assertEqual([v for k, v in seen if k == "config"], [{}, {}])

    def test_filtered_first_destination_still_stitches_for_second(self):
        store = self._store([due_row(1, event_row_id=1, destination_id=1),
                             due_row(2, event_row_id=1, destination_id=2)])
        store.destinations[1] = dict(
            DESTINATION, config={"event_filter": "!purchase"})
        seen = []
        summary = Forwarder(store,
                            adapter_getter=capturing_adapter(seen)).run_once()
        self.assertEqual(summary["suppressed"], 1)
        self.assertEqual(summary["delivered"], 1)
        self.assertEqual(store.stitch_calls, 1)
        self.assertEqual([v for k, v in seen if k == "em"], ["stitched-hash"])

    def test_missing_event_lookup_memoised(self):
        store = self._store([due_row(1, event_row_id=999),
                             due_row(2, event_row_id=999)])
        summary = make_forwarder(store).run_once()
        self.assertEqual(summary["dead"], 2)
        self.assertEqual(store.load_event_calls, 1)


class _StitchCursor:
    def __init__(self, conn):
        self.conn = conn
        self.rowcount = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        self.conn.queries.append(sql)

    def fetchone(self):
        return self.conn.profile_row


class _StitchConnection:
    def __init__(self, profile_row):
        self.profile_row = profile_row
        self.queries = []
        self.commits = 0

    def cursor(self):
        return _StitchCursor(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        pass


class StitchSkipWriteTests(unittest.TestCase):
    """No-change stitch is SELECT-only; a change or new profile writes."""

    def _stitch(self, profile_row, user_data):
        conn = _StitchConnection(profile_row)
        event = {"payload": {"user_data": dict(user_data)}}
        MySQLStore(conn).stitch_visitor_profile(1, event)
        return conn, event

    def test_unchanged_profile_skips_insert_and_commit(self):
        # Event lacks em; profile supplies it, so merged == stored.
        conn, event = self._stitch(
            ("hash-em", None, None, "bd", None, "dhaka", None),
            {"client_id": "pt-1", "country": "bd", "ct": "dhaka"})
        self.assertEqual(event["payload"]["user_data"]["em"], "hash-em")
        self.assertEqual(len(conn.queries), 1)
        self.assertIn("SELECT", conn.queries[0])
        self.assertEqual(conn.commits, 0)

    def test_changed_profile_still_upserts_and_commits(self):
        conn, _ = self._stitch(
            ("old-hash", None, None, "bd", None, "dhaka", None),
            {"client_id": "pt-1", "em": "new-hash",
             "country": "bd", "ct": "dhaka"})
        self.assertEqual(len(conn.queries), 2)
        self.assertIn("INSERT INTO visitor_profiles", conn.queries[1])
        self.assertEqual(conn.commits, 1)

    def test_new_profile_still_inserts_even_when_fields_empty(self):
        conn, _ = self._stitch(None, {"client_id": "pt-1"})
        self.assertEqual(len(conn.queries), 2)
        self.assertIn("INSERT INTO visitor_profiles", conn.queries[1])
        self.assertEqual(conn.commits, 1)


class RedactionTests(unittest.TestCase):
    def test_redact_is_none_safe(self):
        self.assertIsNone(redact(None))

    def test_redact_keeps_ordinary_text(self):
        self.assertEqual(redact("connection refused"), "connection refused")


if __name__ == "__main__":
    unittest.main()

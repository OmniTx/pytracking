# SPDX-License-Identifier: Apache-2.0
"""Retention and consent: the two ways data can disappear wrongly.

Retention must not delete work that has not been sent, and consent must not
silently drop every event from a site that simply never sends a signal. Both
are easy to get subtly wrong and impossible to notice later, so they are
pinned here.
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tracker.forwarder import Forwarder
from tracker.retention import DEFAULT_RETENTION_DAYS, Purge, retention_days


class FakePurgeStore:
    def __init__(self, deliveries=0, events=0):
        self.deliveries = deliveries
        self.events = events
        self.calls = []

    def delete_old_deliveries(self, days, limit):
        self.calls.append(("deliveries", days, limit))
        return self.deliveries

    def delete_orphan_events(self, days, limit):
        self.calls.append(("events", days, limit))
        return self.events


class RetentionWindowTests(unittest.TestCase):
    def test_default_when_unset(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("PYTRACKING_RETENTION_DAYS", None)
            self.assertEqual(retention_days(), DEFAULT_RETENTION_DAYS)

    def test_configured_value_is_used(self):
        with patch.dict(os.environ, {"PYTRACKING_RETENTION_DAYS": "30"}):
            self.assertEqual(retention_days(), 30)

    def test_malformed_value_falls_back(self):
        """A typo must not disable the purge or make it delete everything."""
        for value in ("ninety", "", "0", "-5", "3.5"):
            with self.subTest(value=value):
                with patch.dict(os.environ, {"PYTRACKING_RETENTION_DAYS": value}):
                    self.assertEqual(retention_days(), DEFAULT_RETENTION_DAYS)

    def test_whitespace_is_tolerated(self):
        with patch.dict(os.environ, {"PYTRACKING_RETENTION_DAYS": "  60  "}):
            self.assertEqual(retention_days(), 60)


class PurgeRunTests(unittest.TestCase):
    def test_passes_the_window_and_batch_to_the_store(self):
        store = FakePurgeStore()
        summary = Purge(store, days=14, batch=100).run_once()
        self.assertEqual(store.calls[0], ("deliveries", 14, 100))
        self.assertEqual(store.calls[1], ("events", 14, 100))
        self.assertEqual(summary["days"], 14)

    def test_reports_when_more_remains(self):
        store = FakePurgeStore(deliveries=100, events=0)
        summary = Purge(store, days=14, batch=100).run_once()
        self.assertTrue(summary["more_likely"],
                        "a full batch means run again")

    def test_quiet_when_nothing_deleted(self):
        store = FakePurgeStore(deliveries=3, events=2)
        summary = Purge(store, days=14, batch=100).run_once()
        self.assertFalse(summary["more_likely"])

    def test_events_batch_of_exactly_the_limit_still_signals_more(self):
        store = FakePurgeStore(deliveries=0, events=100)
        summary = Purge(store, days=14, batch=100).run_once()
        self.assertTrue(summary["more_likely"])


class FakeStore:
    """In-memory store for the forwarder, with consent control."""

    def __init__(self, consent_state):
        self.event = {
            "row_id": 1, "tenant_id": 1, "event_id": "e1", "name": "purchase",
            "received_at": None, "received_at_unix": 1730000000,
            "payload": {"user_data": {"em": "a" * 64}},
            "user_agent": None, "source_origin": None,
            "consent_state": consent_state,
        }
        self.destination = {"id": 1, "tenant_id": 1, "type": "fake",
                            "config": {}}
        self.delivered = []
        self.dead = []

    def materialise(self, limit):
        return 0

    def claim(self, limit, lock_seconds):
        return "t", [{"id": 1, "tenant_id": 1, "event_row_id": 1,
                      "destination_id": 1, "attempts": 1}]

    def load_event(self, row_id):
        return self.event

    def load_destination(self, destination_id):
        return self.destination

    def mark_delivered(self, delivery_id, status_code):
        self.delivered.append(delivery_id)

    def mark_retry(self, *args):
        raise AssertionError("must not retry when consent is withheld")

    def mark_dead(self, delivery_id, error, status_code):
        self.dead.append((delivery_id, error))


def getter(type_name):
    class _Adapter:
        type = "fake"

        def __init__(self, config=None):
            self.config = config

        def deliver(self, event):
            return 200, "ok", "success"

    return _Adapter


class ConsentTests(unittest.TestCase):
    def run_with(self, consent_state):
        store = FakeStore(consent_state)
        summary = Forwarder(store, adapter_getter=getter).run_once()
        return store, summary

    def test_explicit_zero_blocks_delivery(self):
        """consent_state = 0 means the visitor refused: send nothing."""
        store, summary = self.run_with(0)
        self.assertEqual(store.delivered, [])
        self.assertEqual(len(store.dead), 1)
        self.assertIn("consent withheld", store.dead[0][1])
        self.assertEqual(summary["dead"], 1)

    def test_null_consent_still_forwards(self):
        """NULL means the site sent no signal; dropping it would lose everything."""
        store, summary = self.run_with(None)
        self.assertEqual(store.delivered, [1])
        self.assertEqual(store.dead, [])
        self.assertEqual(summary["delivered"], 1)

    def test_explicit_one_forwards(self):
        store, summary = self.run_with(1)
        self.assertEqual(store.delivered, [1])
        self.assertEqual(summary["delivered"], 1)


if __name__ == "__main__":
    unittest.main()

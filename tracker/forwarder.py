# SPDX-License-Identifier: Apache-2.0
"""Forwarder: materialise deliveries, claim due rows, send, back off, dead-letter.

Runs to completion and exits; cron starts it every minute, so there is no
long-running worker process. Concurrency safety comes from a claim: an UPDATE
takes the rows it will work on and stamps them with a per-run token, so a
second run cannot pick up the same delivery.
"""

import copy
import json
import os
import re
import threading

from . import geo  # noqa: E402
from .adapters import get_adapter
from .adapters.base import RETRY, SUCCESS, SUPPRESSED
from .store import MySQLStore


def _event_allowed(event_name, rule):
    """Evaluate a destination's ``event_filter`` rule.

    Supports comma-separated allowlists (``"purchase,checkout"``) and
    ``!``-prefixed blocklists (``"!page_view,!scroll"``). Empty/None allows all.
    """
    if not rule or not str(rule).strip():
        return True
    tokens = [t.strip() for t in str(rule).split(",") if t.strip()]
    if not tokens:
        return True
    excludes = {t[1:].strip() for t in tokens if t.startswith("!") and t[1:].strip()}
    includes = {t for t in tokens if not t.startswith("!")}
    if event_name in excludes:
        return False
    if includes:
        return event_name in includes
    return True


def _mapped_event_name(event_name, event_map):
    """Return a renamed event name when configured in ``event_map``."""
    if not event_map:
        return event_name
    if isinstance(event_map, str):
        try:
            event_map = json.loads(event_map)
        except (TypeError, ValueError):
            return event_name
    if isinstance(event_map, dict) and event_name in event_map:
        mapped = str(event_map[event_name]).strip()
        if mapped:
            return mapped
    return event_name

DEFAULT_BATCH = 50
DEFAULT_MAX_ATTEMPTS = 8
DEFAULT_BASE_DELAY = 60       # seconds; doubles per attempt
DEFAULT_MAX_DELAY = 3600      # cap, one hour
DEFAULT_LOCK_SECONDS = 120    # a crashed run releases its rows after this

_SECRET_PATTERNS = [
    re.compile(r"(api_secret=)[^&\s]+"),
    re.compile(r"(access_token=)[^&\s]+"),
    re.compile(r"(Access-Token:\s*)\S+", re.IGNORECASE),
]


def redact(text):
    """Remove credential-looking fragments from error text before storing it."""
    if text is None:
        return None
    cleaned = str(text)
    for pattern in _SECRET_PATTERNS:
        cleaned = pattern.sub(r"\1[redacted]", cleaned)
    return cleaned


def backoff_seconds(attempts, base=DEFAULT_BASE_DELAY, max_delay=DEFAULT_MAX_DELAY):
    """Delay before the next attempt: base, base*2, base*4... capped.

    *attempts* is the number already made, so the first retry waits ``base``.
    """
    attempts = max(1, int(attempts))
    delay = base * (2 ** (attempts - 1))
    return min(delay, max_delay)


class Forwarder:
    """One pass over the delivery queue.

    *store* is any object implementing the methods used below; see
    ``tracker.store.MySQLStore``. Tests substitute an in-memory fake.
    """

    def __init__(self, store, adapter_getter=get_adapter,
                 batch=DEFAULT_BATCH,
                 max_attempts=DEFAULT_MAX_ATTEMPTS,
                 base_delay=DEFAULT_BASE_DELAY,
                 max_delay=DEFAULT_MAX_DELAY,
                 lock_seconds=DEFAULT_LOCK_SECONDS):
        self.store = store
        self.adapter_getter = adapter_getter
        self.batch = batch
        self.max_attempts = max_attempts
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.lock_seconds = lock_seconds
        # Per-run memo tables; created by run_once, dropped when it returns.
        # None outside a run, so nothing is ever cached across runs (the
        # cron drain loop reuses one Forwarder for several run_once calls).
        self._event_memo = None
        self._destination_memo = None
        self._stitch_memo = None

    def run_once(self, event_row_id=None, tenant_id=None):
        """Materialise, claim and process one batch. Returns a summary dict.

        *event_row_id* scopes materialisation to the just-inserted event
        (inline flush); claiming due deliveries stays global either way.
        Without it, materialisation is global (cron backfill).
        *tenant_id* scopes both materialisation and claiming to one
        tenant (a tenant-scoped admin flush), so the summary counts
        describe that tenant only. Scope kwargs are passed only when
        set, keeping older store doubles working on the global path.
        """
        materialise_kwargs = {}
        if event_row_id is not None:
            materialise_kwargs["event_row_id"] = event_row_id
        if tenant_id is not None:
            materialise_kwargs["tenant_id"] = tenant_id
        materialised = self.store.materialise(
            self.batch, **materialise_kwargs)
        if tenant_id is not None:
            token, rows = self.store.claim(
                self.batch, self.lock_seconds, tenant_id=tenant_id)
        else:
            token, rows = self.store.claim(self.batch, self.lock_seconds)
        summary = {
            "materialised": materialised,
            "claimed": len(rows),
            "delivered": 0,
            "retried": 0,
            "dead": 0,
            "suppressed": 0,
            "errors": [],
        }
        # One event usually fans out to several destinations and one
        # destination serves many events, so the same load_event /
        # load_destination / stitch repeats within a batch. Memoise those
        # lookups for this run only: a destination edited or deactivated
        # mid-batch takes effect from the next run, not halfway through.
        self._event_memo = {}
        self._destination_memo = {}
        self._stitch_memo = {}
        try:
            for row in rows:
                outcome = self._process(row)
                summary[outcome] = summary.get(outcome, 0) + 1
        finally:
            self._event_memo = None
            self._destination_memo = None
            self._stitch_memo = None
        return summary

    # -- internals --------------------------------------------------------

    def _load_event(self, event_row_id):
        # Deep copies out: stitching enriches the event in place and an
        # adapter may mutate its payload, neither may leak into the next
        # destination's copy of the same event.
        if self._event_memo is None:
            return self.store.load_event(event_row_id)
        if event_row_id not in self._event_memo:
            self._event_memo[event_row_id] = self.store.load_event(event_row_id)
        return copy.deepcopy(self._event_memo[event_row_id])

    def _load_destination(self, destination_id):
        # Also saves re-decrypting the destination config per delivery.
        if self._destination_memo is None:
            return self.store.load_destination(destination_id)
        if destination_id not in self._destination_memo:
            self._destination_memo[destination_id] = \
                self.store.load_destination(destination_id)
        return copy.deepcopy(self._destination_memo[destination_id])

    def _stitch(self, tenant_id, event_row_id, event):
        """Stitch once per (tenant, event) per run; replay the result after.

        Keyed by event, not visitor: a later event from the same visitor
        still stitches for real, so newly observed match keys persist and
        enrichment sees the profile the earlier event just updated.
        """
        stitcher = getattr(self.store, "stitch_visitor_profile", None)
        if stitcher is None:
            return event
        if self._stitch_memo is None:
            stitcher(tenant_id, event)
            return event
        key = (tenant_id, event_row_id)
        if key in self._stitch_memo:
            return copy.deepcopy(self._stitch_memo[key])
        stitcher(tenant_id, event)
        # Snapshot before the adapter sees the event, so adapter mutation
        # of the shared payload cannot pollute the replayed copy.
        self._stitch_memo[key] = copy.deepcopy(event)
        return event

    def _process(self, row):
        delivery_id = row["id"]
        attempts = int(row.get("attempts") or 1)

        event = self._load_event(row["event_row_id"])
        if event is None:
            self.store.mark_dead(delivery_id, "event row not found", None)
            return "dead"

        destination = self._load_destination(row["destination_id"])
        if destination is None:
            self.store.mark_dead(delivery_id, "destination missing or inactive", None)
            return "dead"

        # Consent enforcement: an explicit 0 means the visitor refused, so
        # nothing is sent. NULL means the site never supplied a consent signal,
        # which must not silently drop every event.
        if event.get("consent_state") == 0:
            self.store.mark_dead(
                delivery_id, "consent withheld (consent_state = 0)", None)
            return "dead"

        dest_config = destination.get("config") or {}
        if not _event_allowed(event.get("name"), dest_config.get("event_filter")):
            self.store.mark_suppressed(
                delivery_id, "filtered by destination rule")
            return "suppressed"

        event = self._stitch(row["tenant_id"], row["event_row_id"], event)

        mapped_name = _mapped_event_name(
            event.get("name"), dest_config.get("event_map"))
        deliver_event = dict(event)
        deliver_event["name"] = mapped_name
        if event.get("client_ip"):
            payload = dict(event.get("payload") or {})
            payload["user_data"] = geo.enrich_user_data_geo(
                payload.get("user_data"), event["client_ip"]
            )
            deliver_event["payload"] = payload

        try:
            adapter_class = self.adapter_getter(destination["type"])
            adapter = adapter_class(dest_config)
            status_code, body, verdict = adapter.deliver(deliver_event)
        except KeyError as exc:
            # No adapter registered for this destination type.
            self.store.mark_dead(delivery_id, redact(exc), None)
            return "dead"
        except Exception as exc:
            # Transport failure: DNS, TLS, timeout, connection reset.
            status_code, body, verdict = None, None, RETRY
            self.store.mark_retry(
                delivery_id,
                self._delay(attempts),
                redact("{0}: {1}".format(type(exc).__name__, exc)),
                None,
            )
            return "retried"

        if verdict == SUCCESS:
            self.store.mark_delivered(delivery_id, status_code)
            return "delivered"

        if verdict == SUPPRESSED:
            # The adapter chose not to send (consent withheld). Close the
            # delivery without an error: nothing failed, and retrying would
            # keep re-evaluating the same refusal forever.
            self.store.mark_suppressed(delivery_id, "withheld by adapter")
            return "suppressed"

        error = redact((body or "")[:500])

        if verdict == RETRY:
            if attempts >= self.max_attempts:
                self.store.mark_dead(
                    delivery_id,
                    "gave up after {0} attempt(s): {1}".format(attempts, error),
                    status_code,
                )
                return "dead"
            self.store.mark_retry(delivery_id, self._delay(attempts), error,
                                  status_code)
            return "retried"

        self.store.mark_dead(delivery_id, error, status_code)
        return "dead"

    def _delay(self, attempts):
        return backoff_seconds(attempts, self.base_delay, self.max_delay)


_FLUSH_LOCK = threading.Lock()
_FLUSH_RUNNING = False
_FLUSH_PENDING = False


def instant_forwarding_mode():
    """Return ``'inline'`` (default), ``'async'``, or ``'off'``."""
    raw = (os.environ.get("PYTRACKING_INSTANT_FORWARD") or "1").strip().lower()
    if raw in ("0", "off", "false", "no", "cron"):
        return "off"
    if raw in ("async", "thread"):
        return "async"
    return "inline"


def instant_forwarding_enabled():
    """True unless explicitly disabled via ``PYTRACKING_INSTANT_FORWARD=0``."""
    return instant_forwarding_mode() != "off"


def flush_connection_sync(connection, batch=10, debug_logger=None,
                          event_row_id=None):
    """Materialise and send one small batch on an already-open DB connection.

    Runs inside the request before returning ``204`` so hosts like cPanel
    LiteSpeed/CloudLinux (which freeze daemon threads after a response ends)
    deliver conversions in under a second while browser beacons/fetch remain
    non-blocking. Returns ``True`` if the pass completed without error.

    *event_row_id* is the just-inserted event: materialisation is scoped to
    it instead of anti-joining all retained history on every request. The
    cron pass stays global and backfills anything missed.
    """
    try:
        forwarder = Forwarder(MySQLStore(connection), batch=batch)
        if event_row_id is not None:
            forwarder.run_once(event_row_id=event_row_id)
        else:
            forwarder.run_once()
        return True
    except Exception as exc:
        try:
            connection.rollback()
        except Exception:
            pass
        if debug_logger is not None:
            try:
                debug_logger(exc)
            except Exception:
                pass
        return False


def trigger_instant_flush(connect_fn, debug_logger=None, max_rounds=4):
    """Schedule a non-blocking single-flight forwarder pass in the background.

    At most one daemon thread runs per worker process at any moment. Concurrent
    events set a dirty flag so the active worker drains them on its next pass
    without spawning unbounded threads; the 1-minute cron remains the safety
    net for retries and recycled workers.
    """
    global _FLUSH_RUNNING, _FLUSH_PENDING
    if not instant_forwarding_enabled():
        return False

    with _FLUSH_LOCK:
        _FLUSH_PENDING = True
        if _FLUSH_RUNNING:
            return False
        _FLUSH_RUNNING = True

    def _worker():
        global _FLUSH_RUNNING, _FLUSH_PENDING
        rounds = 0
        try:
            while rounds < max_rounds:
                with _FLUSH_LOCK:
                    if not _FLUSH_PENDING:
                        _FLUSH_RUNNING = False
                        return
                    _FLUSH_PENDING = False
                rounds += 1
                conn = None
                try:
                    conn = connect_fn()
                    Forwarder(MySQLStore(conn), batch=25).run_once()
                except Exception as exc:
                    if debug_logger is not None:
                        try:
                            debug_logger(exc)
                        except Exception:
                            pass
                    break
                finally:
                    if conn is not None:
                        try:
                            conn.close()
                        except Exception:
                            pass
        finally:
            with _FLUSH_LOCK:
                _FLUSH_RUNNING = False
                _FLUSH_PENDING = False

    thread = threading.Thread(
        target=_worker, name="pytracking-instant-forward", daemon=True
    )
    thread.start()
    return True

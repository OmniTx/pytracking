# SPDX-License-Identifier: Apache-2.0
"""MySQL-backed store for the forwarder.

Every method is one short statement so a run holds no long transaction. The
claim is an ``UPDATE ... ORDER BY ... LIMIT``: InnoDB locks the rows it
touches, so two concurrent runs cannot take the same delivery, and a run that
dies leaves ``locked_until`` in the past so the rows come back.
"""

import json
import secrets

from . import tz


def _destination_config(config_json, config_enc):
    """Return the destination config, preferring the encrypted column.

    Falls back to plaintext ``config_json`` for legacy rows. An encrypted value
    that cannot be decrypted (key rotated, key missing) yields an empty config,
    so the adapter reports a missing credential and dead-letters instead of
    the run crashing.
    """
    if config_enc:
        from . import crypto

        return crypto.decrypt_json(config_enc)
    if not config_json:
        return {}
    try:
        parsed = json.loads(config_json)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


class MySQLStore:
    def __init__(self, connection):
        self.connection = connection

    # -- queue ------------------------------------------------------------

    def materialise(self, limit, event_row_id=None, tenant_id=None):
        """Create pending deliveries for events that lack one. Idempotent.

        With *event_row_id* set (the inline flush right after an insert),
        only that event is considered, so the anti-join probes its active
        destinations instead of every retained event. Without it (cron,
        async flush, admin flush) the scan stays global, which is what
        backfills anything the inline pass missed. With *tenant_id* set
        (a tenant-scoped admin flush) only that tenant's events are
        considered. Events of a disabled tenant never materialise.

        Deliberately does not commit: the only caller is
        ``Forwarder.run_once``, which claims on this same connection
        immediately after, and the claim's commit covers this insert too.
        Committing here as well would cost a second round trip (and fsync)
        per run for no durability gain. If the claim fails, the rollback
        discards these rows and the next run re-materialises them, which
        is safe because the insert is idempotent (``INSERT IGNORE`` on the
        ``(event_row_id, destination_id)`` unique key). A future caller
        that materialises without a following claim must commit itself.
        """
        conditions = ["dl.id IS NULL"]
        params = []
        if event_row_id is not None:
            conditions.append("e.id = %s")
            params.append(event_row_id)
        if tenant_id is not None:
            conditions.append("e.tenant_id = %s")
            params.append(tenant_id)
        scope = "WHERE " + " AND ".join(conditions) + " "
        params = tuple(params) + (limit,)
        with self.connection.cursor() as cursor:
            cursor.execute(
                "INSERT IGNORE INTO deliveries "
                "(tenant_id, event_row_id, destination_id, status, next_attempt_at) "
                "SELECT e.tenant_id, e.id, d.id, 'pending', NOW() "
                "FROM events e "
                "JOIN tenants t "
                "  ON t.id = e.tenant_id AND t.status = 'active' "
                "JOIN destinations d "
                "  ON d.tenant_id = e.tenant_id AND d.active = 1 "
                "LEFT JOIN deliveries dl "
                "  ON dl.event_row_id = e.id AND dl.destination_id = d.id "
                + scope
                + "LIMIT %s",
                params,
            )
            inserted = cursor.rowcount
        # No commit here: claim() on this connection commits both. See above.
        return inserted

    def claim(self, limit, lock_seconds, tenant_id=None):
        """Take up to *limit* due deliveries. Returns ``(token, rows)``.

        With *tenant_id* set only that tenant's deliveries are claimed
        (a tenant-scoped admin flush). Deliveries of a disabled tenant
        are never claimed, so disabling a tenant also stops its queued
        sends; the IN subquery keeps this a single-table UPDATE, which
        is what allows ORDER BY/LIMIT.
        """
        token = secrets.token_hex(16)
        tenant_clause = "  AND tenant_id = %s " if tenant_id is not None else ""
        params = (token, lock_seconds)
        if tenant_id is not None:
            params += (tenant_id,)
        params += (limit,)
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE deliveries "
                "SET status = 'processing', claim_token = %s, "
                "    locked_until = DATE_ADD(NOW(), INTERVAL %s SECOND), "
                "    attempts = attempts + 1 "
                "WHERE status IN ('pending', 'processing') "
                "  AND next_attempt_at <= NOW() "
                "  AND (locked_until IS NULL OR locked_until < NOW()) "
                "  AND tenant_id IN "
                "      (SELECT id FROM tenants WHERE status = 'active') "
                + tenant_clause
                + "ORDER BY next_attempt_at, id "
                "LIMIT %s",
                params,
            )
            # Skip the SELECT when the UPDATE claimed nothing: an idle run
            # (the common cron case) then costs one round trip less.
            # rowcount is changed rows here -- no connection in this
            # codebase passes CLIENT_FOUND_ROWS, so PyMySQL/MySQL report
            # rows actually changed, not rows matched. That is exact for
            # this UPDATE: every matched row necessarily changes, because
            # attempts always increments and claim_token is a fresh random
            # token. So rowcount == 0 means no row was claimed, and the
            # SELECT by that token could only return []. The commit below
            # still runs either way: it also commits materialise().
            if cursor.rowcount:
                cursor.execute(
                    "SELECT id, tenant_id, event_row_id, destination_id, attempts "
                    "FROM deliveries WHERE claim_token = %s ORDER BY id",
                    (token,),
                )
                rows = [
                    {
                        "id": row[0],
                        "tenant_id": row[1],
                        "event_row_id": row[2],
                        "destination_id": row[3],
                        "attempts": row[4],
                    }
                    for row in cursor.fetchall()
                ]
            else:
                rows = []
        self.connection.commit()
        return token, rows

    # -- reads ------------------------------------------------------------

    def load_event(self, event_row_id):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, tenant_id, event_id, name, received_at, payload_json, "
                "       user_agent, source_origin, consent_state, client_ip, "
                "       consent_signals "
                "FROM events WHERE id = %s",
                (event_row_id,),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        received_at = row[4]
        payload = {}
        if row[5]:
            try:
                payload = json.loads(row[5])
            except (TypeError, ValueError):
                payload = {}
        signals = None
        if row[10]:
            try:
                signals = json.loads(row[10])
            except (TypeError, ValueError):
                signals = None
        return {
            "row_id": row[0],
            "tenant_id": row[1],
            "event_id": row[2],
            "name": row[3],
            "received_at": received_at,
            "received_at_unix": tz.to_unix(received_at),
            "payload": payload if isinstance(payload, dict) else {},
            "user_agent": row[6],
            "source_origin": row[7],
            "consent_state": row[8],
            "client_ip": row[9],
            "consent_signals": signals if isinstance(signals, dict) else {},
        }

    def load_destination(self, destination_id):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, tenant_id, type, config_json, config_enc "
                "FROM destinations WHERE id = %s AND active = 1",
                (destination_id,),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        config = _destination_config(row[3], row[4])
        return {
            "id": row[0],
            "tenant_id": row[1],
            "type": row[2],
            "config": config,
        }

    # -- outcomes ---------------------------------------------------------

    def mark_delivered(self, delivery_id, status_code):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE deliveries SET status = 'delivered', "
                "    delivered_at = NOW(), last_status_code = %s, last_error = NULL, "
                "    claim_token = NULL, locked_until = NULL "
                "WHERE id = %s",
                (status_code, delivery_id),
            )
        self.connection.commit()

    def mark_suppressed(self, delivery_id, reason):
        """Close a delivery that an adapter chose not to send.

        Not 'dead': nothing failed, and it must not appear in the dead-letter
        queue as if it had.
        """
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE deliveries SET status = 'suppressed', "
                "    last_error = %s, last_status_code = NULL, "
                "    claim_token = NULL, locked_until = NULL "
                "WHERE id = %s",
                (reason, delivery_id),
            )
        self.connection.commit()

    def mark_retry(self, delivery_id, delay_seconds, error, status_code):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE deliveries SET status = 'pending', "
                "    next_attempt_at = DATE_ADD(NOW(), INTERVAL %s SECOND), "
                "    last_error = %s, last_status_code = %s, "
                "    claim_token = NULL, locked_until = NULL "
                "WHERE id = %s",
                (int(delay_seconds), error, status_code, delivery_id),
            )
        self.connection.commit()

    def mark_dead(self, delivery_id, error, status_code):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE deliveries SET status = 'dead', last_error = %s, "
                "    last_status_code = %s, claim_token = NULL, locked_until = NULL "
                "WHERE id = %s",
                (error, status_code, delivery_id),
            )
        self.connection.commit()

    # -- retention --------------------------------------------------------

    def delete_old_deliveries(self, days, limit):
        """Delete *delivered* rows older than *days*; keep dead and pending.

        A dead letter is the only record of a failure, and a pending row is
        outstanding work, so neither is purged regardless of age.
        """
        with self.connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM deliveries "
                "WHERE status = 'delivered' "
                "  AND delivered_at IS NOT NULL "
                "  AND delivered_at < DATE_SUB(NOW(), INTERVAL %s DAY) "
                "ORDER BY delivered_at "
                "LIMIT %s",
                (int(days), int(limit)),
            )
            deleted = cursor.rowcount
        self.connection.commit()
        return deleted

    def delete_orphan_events(self, days, limit):
        """Delete events older than *days* that have no delivery left.

        Deliberately orphan-only: an event whose delivery is still pending or
        dead must survive, or the forwarder would lose the row it needs to send.
        """
        with self.connection.cursor() as cursor:
            cursor.execute(
                "DELETE e FROM events e "
                "LEFT JOIN deliveries d ON d.event_row_id = e.id "
                "WHERE e.received_at < DATE_SUB(NOW(), INTERVAL %s DAY) "
                "  AND d.id IS NULL "
                "LIMIT %s",
                (int(days), int(limit)),
            )
            deleted = cursor.rowcount
        self.connection.commit()
        return deleted

    # -- visitor profile stitching ---------------------------------------

    def stitch_visitor_profile(self, tenant_id, event):
        """Upsert known match keys for ``client_id`` and enrich *event* in-place.

        Degrades silently if ``visitor_profiles`` has not been migrated yet so
        upgrades remain zero-downtime.
        """
        payload = event.get("payload")
        if not isinstance(payload, dict):
            return
        user_data = payload.get("user_data")
        if not isinstance(user_data, dict):
            user_data = {}
            payload["user_data"] = user_data
        pt_id = user_data.get("client_id")
        if not pt_id or not isinstance(pt_id, str) or len(pt_id) > 64:
            return

        fields = (
            ("em", "em_hash"),
            ("ph", "ph_hash"),
            ("external_id", "external_id"),
            ("country", "country"),
            ("st", "region"),
            ("ct", "city"),
            ("zp", "zip"),
        )
        try:
            with self.connection.cursor() as cursor:
                cursor.execute(
                    "SELECT em_hash, ph_hash, external_id, country, region, city, zip "
                    "FROM visitor_profiles WHERE tenant_id = %s AND pt_id = %s LIMIT 1",
                    (tenant_id, pt_id),
                )
                row = cursor.fetchone()
                stored = {}
                if row:
                    for idx, (_, col) in enumerate(fields):
                        if row[idx]:
                            stored[col] = row[idx]

                # Enrich the outgoing event with any missing fields from the profile.
                for payload_key, col in fields:
                    if not user_data.get(payload_key) and stored.get(col):
                        user_data[payload_key] = stored[col]

                # Persist any newly observed fields back to the profile.
                merged = {
                    col: user_data.get(payload_key) or stored.get(col)
                    for payload_key, col in fields
                }
                if row is not None and all(
                        (merged[col] or None) == (row[idx] or None)
                        for idx, (_, col) in enumerate(fields)):
                    # Nothing new to persist: skip the upsert and its
                    # commit. last_seen_at alone is not worth a write per
                    # delivery; it refreshes on the next real change. A
                    # missing profile row still inserts below, even when
                    # every field is empty.
                    return
                cursor.execute(
                    "INSERT INTO visitor_profiles "
                    "(tenant_id, pt_id, em_hash, ph_hash, external_id, country, region, city, zip, last_seen_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NOW()) "
                    "ON DUPLICATE KEY UPDATE "
                    "  em_hash = COALESCE(VALUES(em_hash), em_hash), "
                    "  ph_hash = COALESCE(VALUES(ph_hash), ph_hash), "
                    "  external_id = COALESCE(VALUES(external_id), external_id), "
                    "  country = COALESCE(VALUES(country), country), "
                    "  region = COALESCE(VALUES(region), region), "
                    "  city = COALESCE(VALUES(city), city), "
                    "  zip = COALESCE(VALUES(zip), zip), "
                    "  last_seen_at = NOW()",
                    (
                        tenant_id,
                        pt_id,
                        merged["em_hash"],
                        merged["ph_hash"],
                        merged["external_id"],
                        merged["country"],
                        merged["region"],
                        merged["city"],
                        merged["zip"],
                    ),
                )
            self.connection.commit()
        except Exception:
            try:
                self.connection.rollback()
            except Exception:
                pass

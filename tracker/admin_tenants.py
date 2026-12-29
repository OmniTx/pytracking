# SPDX-License-Identifier: Apache-2.0
"""Tenant-scoped reads for the admin UI.

Separate from ``admin_store`` so the data queries can be reviewed on their own:
each one takes a ``tenant_id`` filter and a super admin passes ``None``.
"""

import json

from . import crypto


def _scope(tenant_id, column="tenant_id"):
    """Return ``(clause, args)`` limiting a statement to *tenant_id*.

    A super admin acts with ``tenant_id=None`` meaning "any tenant". Building
    ``AND tenant_id = %s`` with ``None`` produced ``tenant_id = NULL``, which is
    never true in SQL: every UPDATE matched zero rows, so saving a destination
    silently did nothing while reporting success. Skipping the clause entirely
    is what "any tenant" has to mean.
    """
    if tenant_id is None:
        return "", ()
    return " AND {0} = %s".format(column), (tenant_id,)


def _scoped_where(tenant_id, column="tenant_id"):
    """Same as :func:`_scope` but as a leading WHERE fragment."""
    if tenant_id is None:
        return "", ()
    return " WHERE {0} = %s".format(column), (tenant_id,)


class TenantStore:
    def __init__(self, connection):
        self.connection = connection

    # -- tenants ----------------------------------------------------------

    def list_tenants(self):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT t.id, t.slug, t.name, t.status, t.created_at, "
                "  (SELECT COUNT(*) FROM events e WHERE e.tenant_id = t.id), "
                "  (SELECT COUNT(*) FROM destinations d WHERE d.tenant_id = t.id "
                "     AND d.active = 1), "
                "  (SELECT COUNT(*) FROM users u WHERE u.tenant_id = t.id) "
                "FROM tenants t ORDER BY t.id"
            )
            return [
                {
                    "id": row[0],
                    "slug": row[1],
                    "name": row[2],
                    "status": row[3],
                    "created_at": row[4],
                    "event_count": row[5],
                    "destination_count": row[6],
                    "user_count": row[7] if len(row) > 7 else 0,
                }
                for row in cursor.fetchall()
            ]

    def get_tenant(self, tenant_id):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, slug, name, status, created_at FROM tenants "
                "WHERE id = %s",
                (tenant_id,),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        return {
            "id": row[0],
            "slug": row[1],
            "name": row[2],
            "status": row[3],
            "created_at": row[4],
        }

    def get_tenant_by_slug(self, slug):
        """Look a tenant up by slug, used by the setup wizard."""
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, slug, name, status, created_at FROM tenants "
                "WHERE slug = %s",
                (slug,),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        return {
            "id": row[0],
            "slug": row[1],
            "name": row[2],
            "status": row[3],
            "created_at": row[4],
        }

    def create_tenant(self, name, slug):
        """Insert an active tenant; the unique slug raises on a duplicate."""
        with self.connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO tenants (name, slug, status) "
                "VALUES (%s, %s, 'active')",
                (name, slug),
            )
            tenant_id = cursor.lastrowid
        self.connection.commit()
        return tenant_id

    def rename_tenant(self, tenant_id, name):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE tenants SET name = %s WHERE id = %s",
                (name, tenant_id),
            )
            affected = cursor.rowcount
        self.connection.commit()
        return bool(affected)

    def set_tenant_status(self, tenant_id, status):
        """Enable/disable a tenant. There is deliberately no delete: a
        tenant row anchors events, keys, destinations and users, and
        disabling already cuts off access and ingestion."""
        if status not in ("active", "disabled"):
            raise ValueError("tenant status must be active or disabled")
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE tenants SET status = %s WHERE id = %s",
                (status, tenant_id),
            )
            affected = cursor.rowcount
        self.connection.commit()
        return bool(affected)

    # -- events -----------------------------------------------------------

    def count_events(self, tenant_id=None, since=None, name=None, query=None):
        """Count events, honouring the same name/search filters as the list
        screen so its total and pager describe the filtered result."""
        sql = "SELECT COUNT(*) FROM events"
        clauses, args = [], []
        if tenant_id is not None:
            clauses.append("tenant_id = %s")
            args.append(tenant_id)
        if since is not None:
            clauses.append("received_at >= %s")
            args.append(since)
        if name:
            clauses.append("name = %s")
            args.append(name)
        if query:
            like = "%{0}%".format(query)
            clauses.append("(event_id LIKE %s OR source_origin LIKE %s)")
            args.extend([like, like])
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        with self.connection.cursor() as cursor:
            cursor.execute(sql, tuple(args))
            return cursor.fetchone()[0]

    def list_events(self, tenant_id=None, limit=50, offset=0, name=None):
        """Rows for the list screen. Payload is summarised, never rendered raw."""
        sql = (
            "SELECT id, tenant_id, event_id, name, received_at, source_origin, "
            "       user_agent, consent_state, "
            "       JSON_EXTRACT(payload_json, '$.user_data') AS user_data "
            "FROM events"
        )
        clauses, args = [], []
        if tenant_id is not None:
            clauses.append("tenant_id = %s")
            args.append(tenant_id)
        if name:
            clauses.append("name = %s")
            args.append(name)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC LIMIT %s OFFSET %s"
        args.extend([int(limit), int(offset)])
        with self.connection.cursor() as cursor:
            cursor.execute(sql, tuple(args))
            return [
                {
                    "id": row[0],
                    "tenant_id": row[1],
                    "event_id": row[2],
                    "name": row[3],
                    "received_at": row[4],
                    "source_origin": row[5],
                    "user_agent": row[6],
                    "consent_state": row[7],
                    "user_data": _parse(row[8]),
                }
                for row in cursor.fetchall()
            ]

    def get_event(self, event_id, tenant_id=None):
        clause = " AND tenant_id = %s" if tenant_id is not None else ""
        args = (event_id, tenant_id) if tenant_id is not None else (event_id,)
        row = None
        has_extra = True
        with self.connection.cursor() as cursor:
            try:
                cursor.execute(
                    "SELECT id, tenant_id, event_id, name, received_at, payload_json, "
                    "       source_origin, user_agent, consent_state, client_ip_hash, "
                    "       client_ip, consent_signals "
                    "FROM events WHERE id = %s" + clause,
                    args,
                )
                row = cursor.fetchone()
            except Exception:
                has_extra = False
                cursor.execute(
                    "SELECT id, tenant_id, event_id, name, received_at, payload_json, "
                    "       source_origin, user_agent, consent_state, client_ip_hash "
                    "FROM events WHERE id = %s" + clause,
                    args,
                )
                row = cursor.fetchone()
        if row is None:
            return None
        return {
            "id": row[0],
            "tenant_id": row[1],
            "event_id": row[2],
            "name": row[3],
            "received_at": row[4],
            "payload": _parse(row[5]),
            "source_origin": row[6],
            "user_agent": row[7],
            "consent_state": row[8],
            "client_ip_hash": row[9],
            "client_ip": row[10] if has_extra and len(row) > 10 else None,
            "consent_signals": _parse(row[11]) if has_extra and len(row) > 11 else {},
        }

    def event_names(self, tenant_id=None):
        sql = "SELECT name, COUNT(*) FROM events"
        args = ()
        if tenant_id is not None:
            sql += " WHERE tenant_id = %s"
            args = (tenant_id,)
        sql += " GROUP BY name ORDER BY name"
        with self.connection.cursor() as cursor:
            cursor.execute(sql, args)
            return [{"name": row[0], "count": row[1]} for row in cursor.fetchall()]

    # -- destinations -----------------------------------------------------

    def list_destinations(self, tenant_id=None):
        sql = ("SELECT id, tenant_id, type, name, active, config_json, config_enc, "
               "created_at FROM destinations")
        args = ()
        if tenant_id is not None:
            sql += " WHERE tenant_id = %s"
            args = (tenant_id,)
        sql += " ORDER BY id"
        with self.connection.cursor() as cursor:
            cursor.execute(sql, args)
            rows = cursor.fetchall()
        return [_destination_row(row) for row in rows]

    def get_destination(self, destination_id, tenant_id=None):
        """Fetch one destination by id, tenant-scoped like the list.

        Filtering in SQL instead of listing every destination and matching in
        Python: the list form also decrypts every row's config, so opening
        one destination paid for all of them.
        """
        clause, scope_args = _scope(tenant_id)
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, tenant_id, type, name, active, config_json, "
                "config_enc, created_at FROM destinations "
                "WHERE id = %s" + clause,
                (destination_id,) + scope_args,
            )
            row = cursor.fetchone()
        return _destination_row(row) if row is not None else None

    def save_destination(self, tenant_id, dest_type, name, config,
                         destination_id=None):
        """Create or update, encrypting the config when a key is configured."""
        encrypted = crypto.available()
        config_enc = crypto.encrypt_json(config) if encrypted else None
        config_json = None if encrypted else json.dumps(
            config, separators=(",", ":"))

        with self.connection.cursor() as cursor:
            if destination_id:
                clause, scope_args = _scope(tenant_id)
                cursor.execute(
                    "UPDATE destinations SET type = %s, name = %s, "
                    "  config_json = %s, config_enc = %s "
                    "WHERE id = %s" + clause,
                    (dest_type, name, config_json, config_enc,
                     destination_id) + scope_args,
                )
                affected = cursor.rowcount
            else:
                if tenant_id is None:
                    raise ValueError(
                        "a tenant is required to create a destination")
                cursor.execute(
                    "INSERT INTO destinations "
                    "(tenant_id, type, name, config_json, config_enc, active) "
                    "VALUES (%s, %s, %s, %s, %s, 1)",
                    (tenant_id, dest_type, name, config_json, config_enc),
                )
                affected = 1
                destination_id = cursor.lastrowid
        self.connection.commit()
        return destination_id if affected else None

    def set_destination_active(self, destination_id, tenant_id, active):
        clause, scope_args = _scope(tenant_id)
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE destinations SET active = %s WHERE id = %s" + clause,
                (1 if active else 0, destination_id) + scope_args,
            )
            affected = cursor.rowcount
        self.connection.commit()
        return bool(affected)

    def delete_destination(self, destination_id, tenant_id):
        clause, scope_args = _scope(tenant_id)
        with self.connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM destinations WHERE id = %s" + clause,
                (destination_id,) + scope_args,
            )
            affected = cursor.rowcount
        self.connection.commit()
        return bool(affected)

    # -- keys and origins -------------------------------------------------

    def list_keys(self, tenant_id):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, write_key, active, created_at, kind FROM tenant_keys "
                "WHERE tenant_id = %s ORDER BY id",
                (tenant_id,),
            )
            return [
                {"id": row[0], "write_key": row[1], "active": bool(row[2]),
                 "created_at": row[3], "kind": row[4] or "browser"}
                for row in cursor.fetchall()
            ]

    def add_key(self, tenant_id, write_key, kind="browser", server_secret=None):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO tenant_keys "
                "(tenant_id, write_key, active, kind, server_secret) "
                "VALUES (%s, %s, 1, %s, %s)",
                (tenant_id, write_key, kind, server_secret),
            )
            key_id = cursor.lastrowid
        self.connection.commit()
        return key_id

    def set_key_active(self, key_id, tenant_id, active):
        clause, scope_args = _scope(tenant_id)
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE tenant_keys SET active = %s WHERE id = %s" + clause,
                (1 if active else 0, key_id) + scope_args,
            )
            affected = cursor.rowcount
        self.connection.commit()
        return bool(affected)

    def delete_key(self, key_id, tenant_id):
        clause, scope_args = _scope(tenant_id)
        with self.connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM tenant_keys WHERE id = %s" + clause,
                (key_id,) + scope_args,
            )
            affected = cursor.rowcount
        self.connection.commit()
        return bool(affected)

    def list_origins(self, tenant_id):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, origin FROM tenant_origins WHERE tenant_id = %s "
                "ORDER BY origin",
                (tenant_id,),
            )
            return [{"id": row[0], "origin": row[1]} for row in cursor.fetchall()]

    def add_origin(self, tenant_id, origin):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "INSERT IGNORE INTO tenant_origins (tenant_id, origin) "
                "VALUES (%s, %s)",
                (tenant_id, origin),
            )
            added = cursor.rowcount
        self.connection.commit()
        return bool(added)

    def delete_origin(self, origin_id, tenant_id):
        clause, scope_args = _scope(tenant_id)
        with self.connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM tenant_origins WHERE id = %s" + clause,
                (origin_id,) + scope_args,
            )
            affected = cursor.rowcount
        self.connection.commit()
        return bool(affected)

    # -- deliveries -------------------------------------------------------

    def delivery_counts(self, tenant_id=None):
        sql = "SELECT status, COUNT(*) FROM deliveries"
        args = ()
        if tenant_id is not None:
            sql += " WHERE tenant_id = %s"
            args = (tenant_id,)
        sql += " GROUP BY status"
        with self.connection.cursor() as cursor:
            cursor.execute(sql, args)
            return {row[0]: row[1] for row in cursor.fetchall()}

    def list_deliveries(self, tenant_id=None, status=None, limit=50):
        sql = (
            "SELECT d.id, d.tenant_id, d.destination_id, dest.type, d.status, "
            "       d.attempts, d.next_attempt_at, d.last_status_code, "
            "       d.last_error, d.delivered_at, d.event_row_id, "
            "       e.event_id, e.name "
            "FROM deliveries d "
            "LEFT JOIN destinations dest ON dest.id = d.destination_id "
            "LEFT JOIN events e ON e.id = d.event_row_id"
        )
        clauses, args = [], []
        if tenant_id is not None:
            clauses.append("d.tenant_id = %s")
            args.append(tenant_id)
        if status:
            clauses.append("d.status = %s")
            args.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY d.id DESC LIMIT %s"
        args.append(int(limit))
        with self.connection.cursor() as cursor:
            cursor.execute(sql, tuple(args))
            return [
                {
                    "id": row[0], "tenant_id": row[1], "destination_id": row[2],
                    "destination_type": row[3], "status": row[4],
                    "attempts": row[5], "next_attempt_at": row[6],
                    "last_status_code": row[7], "last_error": row[8],
                    "delivered_at": row[9], "event_row_id": row[10],
                    "event_id": row[11], "event_name": row[12],
                }
                for row in cursor.fetchall()
            ]

    def list_deliveries_for_event(self, event_row_id, tenant_id=None):
        """Return all delivery rows belonging to a single event."""
        sql = (
            "SELECT d.id, d.tenant_id, d.destination_id, dest.type, dest.name, "
            "       d.status, d.attempts, d.next_attempt_at, d.last_status_code, "
            "       d.last_error, d.delivered_at, d.event_row_id "
            "FROM deliveries d "
            "LEFT JOIN destinations dest ON dest.id = d.destination_id "
            "WHERE d.event_row_id = %s"
        )
        args = [event_row_id]
        if tenant_id is not None:
            sql += " AND d.tenant_id = %s"
            args.append(tenant_id)
        sql += " ORDER BY d.id"
        with self.connection.cursor() as cursor:
            cursor.execute(sql, tuple(args))
            return [
                {
                    "id": row[0], "tenant_id": row[1], "destination_id": row[2],
                    "destination_type": row[3], "destination_name": row[4],
                    "status": row[5], "attempts": row[6],
                    "next_attempt_at": row[7], "last_status_code": row[8],
                    "last_error": row[9], "delivered_at": row[10],
                    "event_row_id": row[11],
                }
                for row in cursor.fetchall()
            ]

    def delivery_summary_by_event(self, event_row_ids, tenant_id=None):
        """Return ``{event_row_id: {status: count}}`` for a batch of events."""
        if not event_row_ids:
            return {}
        placeholders = ", ".join(["%s"] * len(event_row_ids))
        sql = (
            "SELECT event_row_id, status, COUNT(*) "
            "FROM deliveries WHERE event_row_id IN (" + placeholders + ")"
        )
        args = list(event_row_ids)
        if tenant_id is not None:
            sql += " AND tenant_id = %s"
            args.append(tenant_id)
        sql += " GROUP BY event_row_id, status"
        summary = {}
        with self.connection.cursor() as cursor:
            cursor.execute(sql, tuple(args))
            for event_row_id, status, count in cursor.fetchall():
                summary.setdefault(event_row_id, {})[status] = count
        return summary

    def requeue_delivery(self, delivery_id, tenant_id=None):
        sql = ("UPDATE deliveries SET status = 'pending', attempts = 0, "
               "  next_attempt_at = NOW(), locked_until = NULL, "
               "  claim_token = NULL, last_error = NULL "
               "WHERE id = %s")
        args = [delivery_id]
        if tenant_id is not None:
            sql += " AND tenant_id = %s"
            args.append(tenant_id)
        with self.connection.cursor() as cursor:
            cursor.execute(sql, tuple(args))
            affected = cursor.rowcount
        self.connection.commit()
        return bool(affected)

    def requeue_all_dead(self, tenant_id=None):
        """Reset all dead deliveries for *tenant_id* back to pending."""
        where_clause, args = _scoped_where(tenant_id)
        if where_clause:
            sql = ("UPDATE deliveries SET status = 'pending', attempts = 0, "
                   "  next_attempt_at = NOW(), locked_until = NULL, "
                   "  claim_token = NULL, last_error = NULL "
                   + where_clause + " AND status = 'dead'")
        else:
            sql = ("UPDATE deliveries SET status = 'pending', attempts = 0, "
                   "  next_attempt_at = NOW(), locked_until = NULL, "
                   "  claim_token = NULL, last_error = NULL "
                   "WHERE status = 'dead'")
        with self.connection.cursor() as cursor:
            cursor.execute(sql, args)
            affected = cursor.rowcount
        self.connection.commit()
        return affected

    def search_events(self, tenant_id=None, limit=50, offset=0, name=None, query=None):
        """List events with optional text search on event_id or source_origin."""
        if not query:
            return self.list_events(tenant_id=tenant_id, limit=limit,
                                    offset=offset, name=name)
        sql = (
            "SELECT id, tenant_id, event_id, name, received_at, source_origin, "
            "       user_agent, consent_state, "
            "       JSON_EXTRACT(payload_json, '$.user_data') AS user_data "
            "FROM events"
        )
        clauses, args = [], []
        if tenant_id is not None:
            clauses.append("tenant_id = %s")
            args.append(tenant_id)
        if name:
            clauses.append("name = %s")
            args.append(name)
        like = "%{0}%".format(query)
        clauses.append("(event_id LIKE %s OR source_origin LIKE %s)")
        args.extend([like, like])
        sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY id DESC LIMIT %s OFFSET %s"
        args.extend([int(limit), int(offset)])
        with self.connection.cursor() as cursor:
            cursor.execute(sql, tuple(args))
            return [
                {
                    "id": row[0],
                    "tenant_id": row[1],
                    "event_id": row[2],
                    "name": row[3],
                    "received_at": row[4],
                    "source_origin": row[5],
                    "user_agent": row[6],
                    "consent_state": row[7],
                    "user_data": _parse(row[8]),
                }
                for row in cursor.fetchall()
            ]

    def match_quality_stats(self, tenant_id=None, limit=200):
        """Compute match-key coverage percentages across recent events."""
        where_clause, args = _scoped_where(tenant_id)
        sql = (
            "SELECT user_agent, payload_json FROM events"
            + where_clause + " ORDER BY id DESC LIMIT %s"
        )
        with self.connection.cursor() as cursor:
            cursor.execute(sql, args + (int(limit),))
            rows = cursor.fetchall()
        total = len(rows)
        counts = {"em": 0, "ph": 0, "ua": 0, "fbp_fbc": 0, "client_id": 0, "geo": 0}
        for ua, raw_payload in rows:
            payload = _parse(raw_payload)
            ud = payload.get("user_data") if isinstance(payload, dict) else {}
            if not isinstance(ud, dict):
                ud = {}
            if ud.get("em"):
                counts["em"] += 1
            if ud.get("ph"):
                counts["ph"] += 1
            if ua or ud.get("client_user_agent"):
                counts["ua"] += 1
            if ud.get("fbp") or ud.get("fbc") or ud.get("fbclid"):
                counts["fbp_fbc"] += 1
            if ud.get("client_id"):
                counts["client_id"] += 1
            if ud.get("country") or ud.get("ct"):
                counts["geo"] += 1
        pct = {
            k: (round(v * 100 / total) if total else 0)
            for k, v in counts.items()
        }
        return {"total": total, "counts": counts, "pct": pct}

    def count_visitor_profiles(self, tenant_id=None):
        """Return stitched visitor profile count, or 0 if table is absent."""
        where_clause, args = _scoped_where(tenant_id)
        try:
            with self.connection.cursor() as cursor:
                cursor.execute(
                    "SELECT COUNT(*) FROM visitor_profiles" + where_clause,
                    args,
                )
                return cursor.fetchone()[0]
        except Exception:
            return 0

    def last_delivery_activity(self, tenant_id=None):
        """Return the most recent ``delivered_at`` timestamp, or None."""
        where_clause, args = _scoped_where(tenant_id)
        try:
            with self.connection.cursor() as cursor:
                cursor.execute(
                    "SELECT MAX(delivered_at) FROM deliveries" + where_clause,
                    args,
                )
                return cursor.fetchone()[0]
        except Exception:
            return None


def _parse(value):
    if value is None:
        return {}
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return {}


def _destination_row(row):
    return {
        "id": row[0],
        "tenant_id": row[1],
        "type": row[2],
        "name": row[3],
        "active": bool(row[4]),
        # Decrypted only so the form can show identifiers; the
        # template masks every credential field.
        "config": _destination_config(row[5], row[6]),
        "encrypted": bool(row[6]),
        "created_at": row[7],
    }


def _destination_config(config_json, config_enc):
    if config_enc:
        return crypto.decrypt_json(config_enc)
    return _parse(config_json)

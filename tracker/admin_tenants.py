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
                "     AND d.active = 1) "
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
        """Look a tenant up by slug, used by the setup wizard (D28)."""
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

    # -- events -----------------------------------------------------------

    def count_events(self, tenant_id=None, since=None):
        sql = "SELECT COUNT(*) FROM events"
        clauses, args = [], []
        if tenant_id is not None:
            clauses.append("tenant_id = %s")
            args.append(tenant_id)
        if since is not None:
            clauses.append("received_at >= %s")
            args.append(since)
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
        sql = (
            "SELECT id, tenant_id, event_id, name, received_at, payload_json, "
            "       source_origin, user_agent, consent_state, client_ip_hash "
            "FROM events WHERE id = %s"
        )
        args = [event_id]
        if tenant_id is not None:
            sql += " AND tenant_id = %s"
            args.append(tenant_id)
        with self.connection.cursor() as cursor:
            cursor.execute(sql, tuple(args))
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
        return [
            {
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
            for row in rows
        ]

    def get_destination(self, destination_id, tenant_id=None):
        for dest in self.list_destinations(tenant_id):
            if dest["id"] == destination_id:
                return dest
        return None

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
            "       d.last_error, d.delivered_at "
            "FROM deliveries d "
            "LEFT JOIN destinations dest ON dest.id = d.destination_id"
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
                    "delivered_at": row[9],
                }
                for row in cursor.fetchall()
            ]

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


def _parse(value):
    if value is None:
        return {}
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return {}


def _destination_config(config_json, config_enc):
    if config_enc:
        return crypto.decrypt_json(config_enc)
    return _parse(config_json)

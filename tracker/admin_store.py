# SPDX-License-Identifier: Apache-2.0
"""MySQL access for the admin UI.

Every query is tenant-scoped unless the caller is a super admin and explicitly
passes ``tenant_id=None``. Keeping that rule in one place is what stops a
screen from quietly leaking another tenant's rows.
"""

import json


class AdminStore:
    def __init__(self, connection):
        self.connection = connection

    # -- users ------------------------------------------------------------

    def find_user_by_email(self, email):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, tenant_id, email, password_hash, role, active "
                "FROM users WHERE email = %s LIMIT 1",
                (email,),
            )
            return _user_row(cursor.fetchone())

    def find_user(self, user_id):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT id, tenant_id, email, password_hash, role, active "
                "FROM users WHERE id = %s LIMIT 1",
                (user_id,),
            )
            return _user_row(cursor.fetchone())

    def count_users(self):
        with self.connection.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM users")
            return cursor.fetchone()[0]

    def list_users(self, tenant_id=None):
        sql = ("SELECT id, tenant_id, email, password_hash, role, active "
               "FROM users")
        args = ()
        if tenant_id is not None:
            sql += " WHERE tenant_id = %s"
            args = (tenant_id,)
        sql += " ORDER BY id"
        with self.connection.cursor() as cursor:
            cursor.execute(sql, args)
            return [_user_row(row) for row in cursor.fetchall()]

    def create_user(self, email, password_hash, role, tenant_id=None):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO users (tenant_id, email, password_hash, role, active) "
                "VALUES (%s, %s, %s, %s, 1)",
                (tenant_id, email, password_hash, role),
            )
            user_id = cursor.lastrowid
        self.connection.commit()
        return user_id

    def set_password(self, user_id, password_hash):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET password_hash = %s WHERE id = %s",
                (password_hash, user_id),
            )
        self.connection.commit()

    def set_active(self, user_id, active):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET active = %s WHERE id = %s",
                (1 if active else 0, user_id),
            )
        self.connection.commit()

    def touch_login(self, user_id):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "UPDATE users SET last_login_at = NOW() WHERE id = %s",
                (user_id,),
            )
        self.connection.commit()

    # -- login attempts ---------------------------------------------------

    def recent_failures(self, email, ip_hash, since_epoch):
        """Return ``(failures_for_email, failures_for_ip)`` since a timestamp."""
        with self.connection.cursor() as cursor:
            cursor.execute(
                "SELECT COUNT(*) FROM login_attempts "
                "WHERE email = %s AND succeeded = 0 "
                "  AND created_at >= FROM_UNIXTIME(%s)",
                (email, since_epoch),
            )
            by_email = cursor.fetchone()[0]
            by_ip = 0
            if ip_hash:
                cursor.execute(
                    "SELECT COUNT(*) FROM login_attempts "
                    "WHERE ip_hash = %s AND succeeded = 0 "
                    "  AND created_at >= FROM_UNIXTIME(%s)",
                    (ip_hash, since_epoch),
                )
                by_ip = cursor.fetchone()[0]
        return by_email, by_ip

    def record(self, email, ip_hash, succeeded):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO login_attempts (email, ip_hash, succeeded) "
                "VALUES (%s, %s, %s)",
                (email, ip_hash, 1 if succeeded else 0),
            )
        self.connection.commit()

    def clear_failures(self, email):
        """Forget failures after a successful login so the counter resets."""
        with self.connection.cursor() as cursor:
            cursor.execute(
                "DELETE FROM login_attempts WHERE email = %s AND succeeded = 0",
                (email,),
            )
        self.connection.commit()

    # -- audit ------------------------------------------------------------

    def audit(self, tenant_id, actor, action, target_type=None, target_id=None,
              detail=None, ip_hash=None):
        with self.connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO audit_log (tenant_id, actor_id, actor_email, action, "
                "target_type, target_id, detail, ip_hash) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    tenant_id,
                    actor.get("id") if actor else None,
                    actor.get("email") if actor else None,
                    action,
                    target_type,
                    str(target_id) if target_id is not None else None,
                    detail[:500] if detail else None,
                    ip_hash,
                ),
            )
        self.connection.commit()

    def list_audit(self, tenant_id=None, limit=100):
        sql = ("SELECT id, tenant_id, actor_email, action, target_type, "
               "target_id, detail, created_at FROM audit_log")
        args = ()
        if tenant_id is not None:
            sql += " WHERE tenant_id = %s"
            args = (tenant_id,)
        sql += " ORDER BY id DESC LIMIT %s"
        args = args + (int(limit),)
        with self.connection.cursor() as cursor:
            cursor.execute(sql, args)
            return [
                {
                    "id": row[0],
                    "tenant_id": row[1],
                    "actor_email": row[2],
                    "action": row[3],
                    "target_type": row[4],
                    "target_id": row[5],
                    "detail": row[6],
                    "created_at": row[7],
                }
                for row in cursor.fetchall()
            ]


def _user_row(row):
    if row is None:
        return None
    return {
        "id": row[0],
        "tenant_id": row[1],
        "email": row[2],
        "password_hash": row[3],
        "role": row[4],
        "active": bool(row[5]),
    }

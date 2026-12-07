-- SPDX-License-Identifier: Apache-2.0
-- pytracking - Phase 4 schema: admin users, audit log.
-- Idempotent: every CREATE uses IF NOT EXISTS, so re-running is a no-op.
--
-- Users are scoped to a tenant. A super_admin row has tenant_id NULL and can
-- act across tenants; everyone else sees only their own tenant's data.

CREATE TABLE IF NOT EXISTS users (
    id             BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    tenant_id      BIGINT UNSIGNED NULL,
    email          VARCHAR(255) NOT NULL,
    password_hash  VARCHAR(255) NOT NULL,
    role           ENUM('super_admin', 'tenant_admin', 'viewer')
                   NOT NULL DEFAULT 'tenant_admin',
    active         TINYINT(1) NOT NULL DEFAULT 1,
    created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at  DATETIME NULL,
    UNIQUE KEY uk_user_email (email),
    KEY idx_user_tenant (tenant_id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Every state change an admin makes. actor_email is stored alongside actor_id
-- so the record survives the account being deleted.
CREATE TABLE IF NOT EXISTS audit_log (
    id           BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    tenant_id    BIGINT UNSIGNED NULL,
    actor_id     BIGINT UNSIGNED NULL,
    actor_email  VARCHAR(255) NULL,
    action       VARCHAR(64) NOT NULL,
    target_type  VARCHAR(32) NULL,
    target_id    VARCHAR(64) NULL,
    detail       VARCHAR(500) NULL,
    ip_hash      CHAR(64) NULL,
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_audit_tenant_time (tenant_id, created_at),
    KEY idx_audit_time (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Failed attempts are counted separately from users so a locked-out account
-- is still auditable and the counter can be reset without touching history.
CREATE TABLE IF NOT EXISTS login_attempts (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    email       VARCHAR(255) NOT NULL,
    ip_hash     CHAR(64) NULL,
    succeeded   TINYINT(1) NOT NULL DEFAULT 0,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_login_email_time (email, created_at),
    KEY idx_login_ip_time (ip_hash, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

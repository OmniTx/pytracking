-- SPDX-License-Identifier: Apache-2.0
-- Consolidated initial schema for pytracking (MySQL 8.0+ / MariaDB 10.3+).
-- Idempotent: every statement uses CREATE TABLE IF NOT EXISTS, zero seed rows.
-- Tables: utf8mb4 / InnoDB throughout.

CREATE TABLE IF NOT EXISTS tenants (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(255) NOT NULL,
    slug        VARCHAR(128) NOT NULL UNIQUE,
    status      ENUM('active', 'disabled') NOT NULL DEFAULT 'active',
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS tenant_keys (
    id            BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    tenant_id     BIGINT UNSIGNED NOT NULL,
    write_key     VARCHAR(128) NOT NULL UNIQUE,
    kind          ENUM('browser', 'server') NOT NULL DEFAULT 'browser',
    server_secret CHAR(64) NULL,
    active        TINYINT(1) NOT NULL DEFAULT 1,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS tenant_origins (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    tenant_id   BIGINT UNSIGNED NOT NULL,
    origin      VARCHAR(255) NOT NULL,
    UNIQUE KEY uk_tenant_origin (tenant_id, origin),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS events (
    id              BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    tenant_id       BIGINT UNSIGNED NOT NULL,
    event_id        VARCHAR(64) NOT NULL,
    name            VARCHAR(64) NOT NULL,
    received_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    payload_json    JSON,
    consent_state   TINYINT DEFAULT NULL,
    consent_signals JSON NULL,
    client_ip_hash  CHAR(64) NOT NULL,
    client_ip       VARCHAR(45) NULL,
    user_agent      VARCHAR(255),
    source_origin   VARCHAR(255),
    UNIQUE KEY uk_tenant_event (tenant_id, event_id),
    INDEX idx_tenant_received (tenant_id, received_at),
    INDEX idx_events_received (received_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS destinations (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    tenant_id   BIGINT UNSIGNED NOT NULL,
    type        VARCHAR(64) NOT NULL,
    name        VARCHAR(128) NOT NULL DEFAULT 'default',
    config_json JSON NULL,
    config_enc  TEXT NULL,
    active      TINYINT(1) NOT NULL DEFAULT 1,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uk_tenant_type_name (tenant_id, type, name),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS deliveries (
    id               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    tenant_id        BIGINT UNSIGNED NOT NULL,
    event_row_id     BIGINT UNSIGNED NOT NULL,
    destination_id   BIGINT UNSIGNED NOT NULL,
    status           ENUM('pending', 'processing', 'delivered', 'dead', 'suppressed')
                     NOT NULL DEFAULT 'pending',
    attempts         INT NOT NULL DEFAULT 0,
    next_attempt_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    locked_until     DATETIME NULL,
    claim_token      CHAR(32) NULL,
    last_status_code INT NULL,
    last_error       VARCHAR(500) NULL,
    delivered_at     DATETIME NULL,
    created_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                     ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_event_destination (event_row_id, destination_id),
    INDEX idx_due (status, next_attempt_at),
    INDEX idx_claim (claim_token),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    FOREIGN KEY (event_row_id) REFERENCES events(id)
        ON DELETE CASCADE ON UPDATE CASCADE,
    FOREIGN KEY (destination_id) REFERENCES destinations(id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS users (
    id             BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    tenant_id      BIGINT UNSIGNED NULL,
    email          VARCHAR(255) NOT NULL,
    name           VARCHAR(120) NULL,
    username       VARCHAR(64) NULL,
    password_hash  VARCHAR(255) NOT NULL,
    role           ENUM('super_admin', 'tenant_admin', 'viewer')
                   NOT NULL DEFAULT 'tenant_admin',
    active         TINYINT(1) NOT NULL DEFAULT 1,
    created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at  DATETIME NULL,
    UNIQUE KEY uk_user_email (email),
    UNIQUE KEY uk_user_username (username),
    KEY idx_user_tenant (tenant_id),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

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

CREATE TABLE IF NOT EXISTS login_attempts (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    email       VARCHAR(255) NOT NULL,
    ip_hash     CHAR(64) NULL,
    succeeded   TINYINT(1) NOT NULL DEFAULT 0,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_login_email_time (email, created_at),
    KEY idx_login_ip_time (ip_hash, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS visitor_profiles (
    id           BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    tenant_id    BIGINT UNSIGNED NOT NULL,
    pt_id        VARCHAR(64) NOT NULL,
    em_hash      CHAR(64) NULL,
    ph_hash      CHAR(64) NULL,
    external_id  VARCHAR(128) NULL,
    country      VARCHAR(16) NULL,
    region       VARCHAR(64) NULL,
    city         VARCHAR(128) NULL,
    zip          VARCHAR(32) NULL,
    last_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                 ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_tenant_ptid (tenant_id, pt_id),
    INDEX idx_profile_em (tenant_id, em_hash),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
        ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS site_settings (
    setting_key VARCHAR(64) NOT NULL PRIMARY KEY,
    value_json  MEDIUMTEXT NOT NULL,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

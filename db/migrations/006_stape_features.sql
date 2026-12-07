-- SPDX-License-Identifier: Apache-2.0
-- Visitor profile stitching (server-side match-key enrichment).
-- Idempotent: safe to re-run via db/run_migration.py.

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

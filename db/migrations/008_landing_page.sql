-- SPDX-License-Identifier: Apache-2.0
-- Server-wide site settings (such as customizable root landing page).
-- Idempotent when executed via db/run_migration.py.

CREATE TABLE IF NOT EXISTS site_settings (
    setting_key VARCHAR(64) NOT NULL PRIMARY KEY,
    value_json  MEDIUMTEXT NOT NULL,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

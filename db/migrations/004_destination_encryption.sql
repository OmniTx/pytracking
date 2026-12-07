-- SPDX-License-Identifier: Apache-2.0
-- pytracking - Phase 4: encrypted destination credentials (decision D26).
--
-- config_enc holds the Fernet-encrypted JSON. config_json stays for rows
-- written before this migration; the forwarder prefers config_enc and falls
-- back to config_json, so applying this is backward compatible.
--
-- ADD COLUMN IF NOT EXISTS is not portable (MySQL 8.0+ / MariaDB only), so the
-- runner applies this file with "skip if the error says it already exists".
-- Re-running is therefore safe.

ALTER TABLE destinations
    ADD COLUMN config_enc TEXT NULL AFTER config_json;

ALTER TABLE destinations
    MODIFY COLUMN config_json JSON NULL;

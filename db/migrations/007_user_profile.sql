-- SPDX-License-Identifier: Apache-2.0
-- Add display name and optional login username to admin users.
-- Idempotent when executed via db/run_migration.py.

ALTER TABLE users
    ADD COLUMN name VARCHAR(120) NULL AFTER email;

ALTER TABLE users
    ADD COLUMN username VARCHAR(64) NULL AFTER name;

ALTER TABLE users
    ADD UNIQUE KEY uk_user_username (username);

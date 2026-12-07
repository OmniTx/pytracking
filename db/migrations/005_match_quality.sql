-- SPDX-License-Identifier: Apache-2.0
-- pytracking - Phase 6: match quality and server-side ingest (D36-D38).
--
-- Three additions, all nullable, so every existing row keeps working and the
-- migration is safe to re-run (the runner skips "already exists").
--
-- 1. events.client_ip - the visitor's address, in clear, because Meta and GA4
--    both use it as a match key. Supersedes the hash-only rule of D10; the
--    hash stays, so a stored hash cannot be reversed by adding this column.
--    Read SECURITY.md before enabling it on a tenant that promises otherwise.
--
-- 2. events.consent_signals - Google Consent Mode v2 signals as JSON, e.g.
--    {"ad_user_data":"denied","analytics_storage":"granted"}. Kept beside the
--    existing consent_state byte, which remains the blunt "refused entirely"
--    switch.
--
-- 3. tenant_keys.kind / server_secret - a 'server' key authenticates by HMAC
--    signature instead of an Origin header, so a server-to-server caller
--    (PHP, a GTM server container, a webhook) can post. Browser keys keep the
--    origin check unchanged.

ALTER TABLE events
    ADD COLUMN client_ip VARCHAR(45) NULL AFTER client_ip_hash;

ALTER TABLE events
    ADD COLUMN consent_signals JSON NULL AFTER consent_state;

ALTER TABLE tenant_keys
    ADD COLUMN kind ENUM('browser', 'server') NOT NULL DEFAULT 'browser'
    AFTER write_key;

-- The shared secret a server key signs with. NULL for browser keys, which
-- need no secret beyond the write key itself.
ALTER TABLE tenant_keys
    ADD COLUMN server_secret CHAR(64) NULL AFTER kind;

-- Retention and the delivery join both filter on this.
ALTER TABLE events
    ADD INDEX idx_events_received (received_at);

-- A withheld event is not a failure and must not be retried forever, so it
-- needs its own terminal status. 'dead' would misreport consent as an error.
ALTER TABLE deliveries
    MODIFY COLUMN status
        ENUM('pending', 'processing', 'delivered', 'dead', 'suppressed')
        NOT NULL DEFAULT 'pending';

-- Destinations are no longer limited to three providers (D39).
ALTER TABLE destinations
    MODIFY COLUMN type
        ENUM('meta', 'ga4', 'tiktok', 'klaviyo', 'pinterest', 'snap',
             'linkedin', 'google_ads')
        NOT NULL;

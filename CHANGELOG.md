# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/2.0.0.html).

## [Unreleased]

### Added

- **Tenant provisioning and user management:** super-only Tenants screen
  (list with destination/user counts, create with validated unique slug and
  optional first origin plus a browser+server key pair shown once, rename,
  disable/enable with confirmation; no tenant delete) and a Users screen
  (tenant admins manage their own tenant, super admins any tenant or the
  super-admin accounts; create, deactivate/reactivate with self/last-super
  lockout guards, admin password reset). Destination delete with
  confirmation, and destination creation now requires the provider
  identifier and credential instead of saving empty destinations.

- **COD hybrid `delivered_purchase`:** `purchase` at order placement for ad
  learning, `delivered_purchase` once on order Completed as revenue truth.
- **EMQ identity boost:** persistent `_pt_id` external_id, known email/phone
  hashes after checkout/login, stored `fbclid` passed to server Purchase.
- **Modern SaaS admin UI and landing page:** monochrome graphite theme with
  acid-lime accents, light/dark toggle, sharp 2px corners, mono labels, all
  existing features and routes preserved.
- **Cron log self-rotation:** `forwarder.log` and `purge.log` trim in place
  once past 5 MB, keeping the last 256 KB tail, so cron logs stay bounded
  without external rotation.
- **GTM starter container:** GA4 config/event tags, `pt_begin_checkout`
  trigger, ecommerce dataLayer variables (`G-XXXX` placeholder).
- **Documentation site:** searchable self-contained `docs/index.html`.

### Fixed

- **Key tray tenant scoping and header masking:** newly created/revealed
  keys render only on their own tenant's settings page (labelled by slug),
  and literal `headers_json` values are masked in destination list/form
  display, with masked submits preserving the stored headers.
- **Duplicate browser Purchase on reload:** server-side once-only order-meta
  guard; verified in Meta Test Events (Browser Processed, Server
  Deduplicated, reloads PageView only).

### Added

- **Custom Server Tag / GTM Template Editor & GTM Web Container Export (`tracker/adapters/server_template.py`, `tracker/admin.py`, `destinations.html`, `destination_form.html`, `settings.html`)**:
  - Added the `server_template` destination adapter so operators can create,
    edit, preset, and test custom HTTP/JSON server tag endpoints (e.g. sGTM
    server endpoints, custom webhooks, Slack/Discord alerts) directly from the
    Web UI with `{{event_name}}`, `{{event_id}}`, `{{value}}`, `{{currency}}`,
    `{{order_id}}`, `{{items}}`, `{{user_data}}`, `{{secret}}`, and optional
    Consent Mode gating.
  - Added **Download GTM Web Container (.json)** (`/admin/settings/gtm-container.json`)
    in **Sources & SDK → WooCommerce & GTM** pre-configured with `pt_*` triggers
    and `pt_event_id` / `ecommerce` DataLayer variables.
- **WooCommerce AJAX Add-to-Cart full payload capture (`integrations/woocommerce/pytracking-woocommerce.php`)**:
  - Added `woocommerce_loop_add_to_cart_args` data attributes and
    `woocommerce_add_to_cart_fragments` (`pt-atc-data`) so shop-grid / category
    AJAX `added_to_cart` events send exact product `value`, `currency`,
    `content_name`, `content_ids`, and `contents` matching single-product ATC.
- **WooCommerce Order Attribution & Insights metabox (`integrations/woocommerce/pytracking-woocommerce.php`)**:
  - Added client + server first/last-touch attribution capture (`_pt_attr`
    cookie, compatible with LiteSpeed full-page cache) classifying Paid Ads
    (`fbclid`, `gclid`, `ttclid`, `msclkid`, UTM mediums), AI Assistants & AI
    Search (`chatgpt.com`, `perplexity.ai`, `claude.ai`, `gemini.google.com`,
    `copilot.microsoft.com`, `grok.com`, `deepseek.com`, `meta.ai`, etc.),
    Organic Search/Social, Messaging (WhatsApp/Telegram), Email, Referral, and
    Direct traffic.
  - Added **pytracking Attribution & Insights** metabox inside WooCommerce Edit
    Order (HPOS & legacy), plus a **Source** column in the Orders list, showing
    landing page, referrer, UTMs, click IDs, pages viewed, device/OS/browser,
    IP, match keys, and an **Inspect in pytracking** link.
- **Full Client IP + automatic Geo enrichment (`tracker/geo.py`, `tracker/forwarder.py`, `tracker/admin.py`, `event_detail.html`)**:
  - Added cached public IP geolocation (`tracker/geo.py`, configurable via
    `PYTRACKING_IP_GEO=1` default) plus Apache/LiteSpeed `GEOIP_*` header
    support in `passenger_wsgi.py`, enriching `country` / `ct` / `st` before
    delivering to Meta/TikTok even when Cloudflare headers aren't present.
  - Event Detail now displays the **full `Client IP`**, **Location (Geo)**
    (city, region, country, ISP), `Client IP` + `Geo` match pills, and the
    actual unmasked `client_ip_address` / `ip_override` forwarded to providers.
- **GA4 ecommerce normalization & built-in GTM loader (`tracker/adapters/ga4.py`, `integrations/woocommerce/pytracking-woocommerce.php`)**:
  - Normalized `checkout` → `begin_checkout`, copied `order_id` → `transaction_id`, stripped Meta-only params (`content_ids`/`contents`/`content_type`), synthesized GA4 `items` when only Meta `contents`/`content_ids` are present, and forwarded `page_location`/`page_referrer`.
  - Added `items` to WooCommerce `view_item` and `add_to_cart` events and added an optional **GTM Container ID (`GTM-XXXXXXX`)** loader setting directly in **WooCommerce → pytracking**.
- **Write/Server key management (`tracker/admin.py`, `tracker/admin_tenants.py`, `settings.html`, `static/admin.css`)**:
  added **+ Store key pair (`wk_` + `sk_`)** one-click generation, persistent
  multi-key banner tray with **Dismiss** (so generating/revealing keys never
  hides earlier keys before you copy them), **Delete** and **Reveal** actions,
  high-contrast `.key-reveal` styling, and one-click **Copy** buttons.
- **Customizable root landing page (`GET /`, `/admin/landing`, `db/migrations/008_landing_page.sql`)**:
  - Replaced the public server-diagnostics dump at `GET /` with a clean public
    landing page that exposes no file paths, worker PIDs, route inventories, or
    environment variable status (internal diagnostics moved to `/diag/status`).
  - Added **Admin → Landing** (`/admin/landing`, linked from the top nav and
    **System**) allowing super admins to edit title, badge, headline,
    description, CTA button, footer, and Admin link visibility, redirect `/`
    to a storefront URL (`302`), or serve custom HTML.
- **Instant non-blocking forwarding & Deliveries flush (`tracker/forwarder.py`, `passenger_wsgi.py`, `tracker/admin.py`, `deliveries.html`)**:
  - Updated default instant forwarding (`PYTRACKING_INSTANT_FORWARD=1` / `inline`) to flush immediately on the already-open DB connection inside `/api/v2/ev`, `/c/ev`, and `/api/v2/wh/<provider>` before returning `204`, ensuring reliable `<1s` delivery on cPanel LiteSpeed/CloudLinux hosts that freeze daemon threads after HTTP responses (set `async` for daemon thread or `0` for cron-only).
  - Always show **Deliver queued / pending now** on **Admin -> Deliveries** even before events are materialised into `deliveries` rows.
- **WooCommerce built-in Meta Pixel loader (`integrations/woocommerce/pytracking-woocommerce.php`)**:
  consolidated `fbq('init')` into a single `<head>` initialization (including
  order customer match keys on Thank You pages to avoid duplicate-pixel
  warnings), added cache/defer bypass attributes (`data-no-optimize`,
  `data-cfasync="false"`, `nowprocket`) for LiteSpeed/WP Rocket compatibility,
  and added `?pt_debug=1` browser console verification logging (including
  blocked-pixel detection) plus CartFlows (`wcf-key`) Thank You page support.
- **Configurable display & MySQL session timezone (`tracker/tz.py`)**: defaults
  to `UTC+06:00` (`PYTRACKING_TIMEZONE=+06:00`, accepting offsets like `+06:00`,
  `6+`, `UTC+6`, or IANA names like `Asia/Dhaka`), sets MySQL session
  `time_zone` on every connection via `init_command`, keeps Unix epoch conversion
  for Meta/GA4 accurate regardless of server OS timezone, and displays the active
  timezone in the footer and **Admin -> System**.

- **WooCommerce + GTM integration (`integrations/woocommerce/pytracking-woocommerce.php`)**:
  single-file WordPress/WooCommerce plugin (also downloadable from **Admin ->
  Sources & SDK**) with `dataLayer` sync, Meta Pixel `eventID` deduplication,
  order-completion server fallback, and WooCommerce webhook support.
- **Per-event delivery & payload audit (`tracker/admin.py`, `event_detail.html`)**:
  fixed event-detail delivery filtering to scope strictly to the selected event,
  added hit/miss summaries on Events, and added per-destination mapped payload
  inspection ("what data went to what destination") plus **Send live test
  event** in Live Debugger.
- **Stape-style Admin Console overhaul**:
  - Modern sidebar console UI (`static/admin.css` + updated templates) with
    no external build step.
  - **Event Match Quality (EMQ)** coverage bars on Overview and match-key
    indicators on Event Detail.
  - **Live Debugger** (`/admin/debug`) with payload-mapping simulator and
    redacted log tail, plus **System Health** (`/admin/system`).
  - Dynamic provider-specific destination creation form, **Requeue all dead**
    bulk action, event search (`?q=`), and tabbed **Sources & SDK** screen with
    stealth loader and `.htaccess` / Cloudflare Worker proxy snippets.
- **Webhook Ingest (`/api/v2/wh/<provider>`)**: signed ingestion and PII
  hashing for Shopify, WooCommerce, Stripe, and generic webhooks (`tracker/webhooks.py`).
- **Visitor Profile Stitching (`006_stape_features.sql`, `tracker/store.py`)**:
  enriches events sharing a `_pt_id` with previously observed match keys.
- **Destination Routing Rules (`tracker/forwarder.py`)**: per-destination
  `event_filter` (allowlist/blocklist) and `event_map` event renaming, plus
  `--max-seconds` cron drain mode in `forwarder.py`.
- **Stealth Loader, Cookie Keeper & Geo Enrichment (`passenger_wsgi.py`, `static/pytracking.js`)**:
  first-party aliases `/m/sdk.js`, `/sdk.js`, `/c/ev` (and `PYTRACKING_SDK_PATH`
  / `PYTRACKING_COLLECT_PATH`), rolling `_pt_id` refresh, proxy geo header
  capture, click-ID capture (`fbclid`/`gclid`/`ttclid`), and worker-local MySQL
  connection reuse.
- Cross-platform `install.py` script for one-step installation (virtual
  environment creation, dependency install, `.env` generation with random
  secrets, and database migrations).
- Zero-dependency `.env` loader (`tracker/env.py`) invoked automatically by the
  WSGI receiver, forwarder, retention purge, migration runner, and diagnostics.
- `PYTRACKING_INSECURE_COOKIES=1` opt-in for local HTTP-only development.

### Changed

- **Admin Profile page (`/admin/profile`, `007_user_profile.sql`)**: edit
  display name, optional login username, email, and password in one place,
  with support for signing in via either email or username.
- Lowered admin password requirement from 12 characters with mixed-case/digit
  rules to 8+ characters, and added easy password recovery via `/admin/reset`
  (using `PYTRACKING_SECRET_KEY` / `PYTRACKING_RECOVERY_KEY`), `/admin/password`
  under System, and `reset_password.py` (works in CLI or zero-arg in cPanel).
- Updated `genkeys.py` to also generate `PYTRACKING_IP_SALT`.
- Updated `static/test.html` to default to the active origin instead of a
  hardcoded domain.
- Cleaned up internal development notes, host-specific references, and obsolete
  planning documents.

## [1.0.0] - 2026-11-23

### Added

- **Event receiver (`passenger_wsgi.py`)**:
  - `POST /api/v2/ev` and `OPTIONS /api/v2/ev` with fail-closed CORS, 16 KB body
    limit (`413`), field validation (`400`), silent `204` on key/origin failures
    with `Content-Length: 0`, `(tenant_id, event_id)` deduplication, client-IP
    capture + HMAC-SHA256 hashing, and first-party `_pt_id` identity cookie.
  - Server-to-server keys (`sk_...`) authenticated via HMAC-SHA256
    (`X-PT-Timestamp` + `X-PT-Signature`) with a 5-minute replay window.
  - `GET /healthz`, `GET /`, and `GET /diag/no-content`.
- **Browser SDK (`static/pytracking.js`, `static/test.html`)**:
  - Dependency-free IIFE with `init()`, `track()`, `pageView()`, `addToCart()`,
    `checkout()`, and `purchase()`.
  - Browser-side SHA-256 hashing of email and phone, `_fbp`/`_fbc`/`_pt_id`
    cookie forwarding, Consent Mode v2 support, and `fetch`/`sendBeacon`
    delivery.
- **Forwarder & Adapters (`forwarder.py`, `tracker/`)**:
  - Cron-driven batch forwarder with atomic claim locking, exponential backoff,
    dead-lettering, credential redaction in error logs, and `suppressed`
    status for consent-withheld events.
  - Built-in adapters for `meta`, `ga4`, `tiktok`, `klaviyo`, `pinterest`,
    `snap`, `linkedin`, and `google_ads`, plus `tracker.adapters` entry-point
    plugin loading.
  - Consent Mode v2 per-destination gating and global `consent_state = 0`
    enforcement.
- **Admin UI (`/admin`, `tracker/admin.py`)**:
  - First-time setup wizard, tenant-scoped dashboard, masked event inspection,
    Fernet-encrypted destination CRUD with live test-event dispatch, delivery
    queue & dead-letter requeue, key/origin management, and audit log.
  - Argon2id password hashing, CSRF protection, and email + IP login
    throttling.
- **Retention & Operations**:
  - `purge.py` and `tracker/retention.py` for bounded retention cleanup.
  - Idempotent numbered MySQL migrations in `db/migrations/` and
    `db/run_migration.py`.
  - `diagnose.py`, `acceptance.py`, `install_deps.py`, and `genkeys.py`.

# Tracking Setup Guide (Meta Pixel + CAPI, GA4, GTM & WooCommerce)

Complete step-by-step setup instructions for connecting a new store (or upgrading an existing store) to **pytracking** without Stape or PixelYourSite.

---

## Does pulling the merged SQL break my running site?

**No — it is safe on both new and already-running databases.**

- `db/migrations/001_init.sql` uses `CREATE TABLE IF NOT EXISTS` for all 11 tables, so MySQL leaves existing tables, rows, keys, and users untouched.
- Running `python db/run_migration.py` (or via cPanel **Execute python script**) also runs `_upgrade_legacy_columns()` to safely add any missing columns/indexes and upgrade `destinations.type` so `server_template` works on older live databases too.

---

## Step 1: Prepare Tenant Keys & Allowed Origins in pytracking

Log in to your pytracking dashboard (`/admin`):

1. **Sources & SDK → Tenants / Keys**:
   - Create/select your store tenant.
   - Generate a **Key Pair** (1 `wk_...` Browser Write Key + 1 `sk_...` Server Key + Secret).
2. **Sources & SDK → Allowed Origins (CORS)**:
   - Add your exact storefront URL without a trailing slash, e.g. `https://yourstore.com` (and `https://www.yourstore.com` if used).
3. **Sources & SDK → WooCommerce & GTM**:
   - Click **Download WooCommerce Plugin (`pytracking-woocommerce.php`)**.
   - Click **Download GTM Web Container (`pytracking-gtm-container.json`)**.

---

## Step 2: Meta (Facebook) Pixel + Conversions API Setup

1. Open **Meta Events Manager** (`https://business.facebook.com/events_manager2`):
   - Go to **Data Sources** → select your **Dataset / Pixel**.
   - Under **Settings**, copy your **Dataset ID / Pixel ID** (15–16 digits).
   - Scroll to **Conversions API → Set up direct integration → Generate access token** and copy the token.
2. In **pytracking → Destinations → Add destination**:
   - **Provider:** `meta`
   - **Pixel / dataset id:** paste your Pixel ID
   - **API version:** `v20.0`
   - **access_token:** paste the Meta CAPI token
   - **Test event code:** paste your `TEST...` code from **Events Manager → Test Events** while testing; **leave blank for live data**.
3. Click **Send test event** in **Destinations** and confirm `PageView` appears in **Events Manager → Test Events**.
4. Once verified, edit `meta` → clear **Test event code** → Save (`live data`).

> **Prevent duplicate Meta events:** If your WordPress site previously ran **PixelYourSite**, **Stape Conversion Tracking**, or **Meta for WooCommerce**, **deactivate them** in WordPress Plugins (or disable pixel/CAPI tracking in them) so `pytracking` alone controls both Browser Pixel (`fbq`) and Server CAPI with matching `event_id` deduplication (`wc-<order_id>` on purchases).

---

## Step 3: Google Analytics 4 (GA4) Setup

1. Open **Google Analytics** (`https://analytics.google.com`) and select your store property.
2. Click **Admin** (bottom-left gear) → **Data collection and modification → Data streams** → click your web stream.
   - Copy the **Measurement ID** (`G-XXXXXXXXXX`).
3. Scroll down on the stream details page → **Measurement Protocol API secrets**:
   - Click **Create**, name it `pytracking`, and copy the **Secret value**.
4. In **pytracking → Destinations → Add destination**:
   - **Provider:** `ga4`
   - **Measurement id:** `G-XXXXXXXXXX`
   - **api_secret:** paste the Measurement Protocol secret
   - **Event filter:** `purchase` *(Recommended when using GTM for browser events so GTM sends `page_view` / `view_item` / `add_to_cart` / `begin_checkout`, and pytracking sends adblock-proof `purchase` stitched via `_ga` `client_id` + `session_id` with zero duplicates!)*
   - **DebugView mode:** temporarily set `1` while testing, then clear back to blank for live traffic.
5. Click **Send test event** on `ga4` and confirm `page_view` arrives in **GA4 → Admin → Data display → DebugView**.

---

## Step 4: Google Tag Manager (GTM) Setup

1. Open **Google Tag Manager** (`https://tagmanager.google.com`) and open your **Web** container (`GTM-XXXXXXX`).
2. Import the starter triggers & variables:
   - Go to **Admin → Import Container**.
   - Select `pytracking-gtm-container.json` downloaded in Step 1.
   - Choose **Existing Workspace → Default Workspace → Merge** *(never Overwrite)* → **Rename conflicting tags, triggers, and variables** → **Confirm**.
   - This adds:
     - Triggers: `CE - pt_page_view`, `CE - pt_view_item`, `CE - pt_add_to_cart`, `CE - pt_checkout`, `CE - pt_purchase`
     - Variables: `DLV - pt_event_id`, `DLV - pt_ga4_event`, `DLV - ecommerce`, `DLV - ecommerce.*`
3. Create **Tag 1 — Base Google Tag**:
   - **Workspace → Tags → New**
   - Name: `Google Tag - GA4 Base`
   - **Tag Configuration → Google Analytics → Google Tag**
   - **Tag ID:** `G-XXXXXXXXXX`
   - **Triggering:** `Initialization - All Pages` → **Save**.
4. Create **Tag 2 — GA4 Ecommerce Events**:
   - **Workspace → Tags → New**
   - Name: `GA4 - pytracking Ecommerce`
   - **Tag Configuration → Google Analytics → GA4 Event**
   - **Measurement ID:** `G-XXXXXXXXXX`
   - **Event Name:** click `+` and select `{{DLV - pt_ga4_event}}`
   - **Event Parameters → Add parameter:** `event_id` = `{{DLV - pt_event_id}}`
   - **More Settings → Ecommerce:** check **Send Ecommerce data** (`Data Layer`)
   - **Triggering:** select `CE - pt_view_item`, `CE - pt_add_to_cart`, and `CE - pt_checkout` *(leave out `CE - pt_purchase` if pytracking `ga4` handles `purchase` server-side)* → **Save**.
5. **Preview & Publish**:
   - Temporarily pause any ad-blocker extension (AdGuard / uBlock) on your storefront and `tagassistant.google.com`, then click **Preview** in GTM.
   - Open a product, click **Add to Cart**, and proceed to Checkout. Confirm `Google Tag - GA4 Base` and `GA4 - pytracking Ecommerce` appear under **Hits Sent / Tags Fired**, and events appear in **GA4 → DebugView**.
   - Click **Submit → Publish** (top right in GTM) so changes go live.
6. *(Optional Cloudflare first-party mode)*: In **GTM → Admin → Google tag gateway**, connect Cloudflare so `gtm.js` serves through your own domain automatically.

---

## Step 5: Install & Configure the WooCommerce Plugin

1. Upload and activate `pytracking-woocommerce.php` in **WordPress → Plugins → Add Plugin → Upload Plugin** *(zip it first if WP requires `.zip`, or drop into `wp-content/plugins/pytracking-woocommerce/`)*.
2. Go to **WooCommerce → pytracking**:
   - **pytracking Server URL:** `https://track.yourstore.com` (no trailing slash)
   - **Browser Write Key (`wk_...`):** paste your browser key
   - **Stealth Endpoints:** checked (`/m/sdk.js` & `/c/ev`)
   - **GTM & Pixel Deduplication:** check both **Push events with `pt_event_id` to `window.dataLayer`** and **Automatically pass matching `eventID` to `fbq()`**
   - **Catalog Content ID:** select **WooCommerce Product ID** *(default — matches CTX Feed defaults)* or **Product SKU** *(if your catalog uses SKUs as `id`)*
   - **Meta Pixel ID:** paste your Pixel ID (leave blank only if you load Meta Pixel via GTM instead)
   - **GTM Container ID:** paste `GTM-XXXXXXX` *(leave blank if GTM4WP loads it — never load the same GTM container twice)*
   - **Server Key (`sk_...`) & Server Signing Secret:** paste both so confirmed orders always fire `purchase` server-side from PHP
   - Click **Save pytracking Settings**.
3. **Deactivate conflicting plugins:** Remove/deactivate **PixelYourSite**, **Stape Conversion Tracking**, **GTM4WP** (if pytracking loads GTM), and **Meta for WooCommerce** (if using **CTX Feed** for Meta Catalog sync).
4. **Purge caches:** Click **LiteSpeed Cache → Purge All** in WordPress and **Purge Everything** in Cloudflare so visitors immediately receive the updated head/footer scripts.

---

## Step 5b: Meta Product Catalog Sync with CTX Feed (Dynamic Ads)

If you deactivated **Meta for WooCommerce** to avoid duplicate `Partner integration` events, sync your catalog cleanly with **CTX Feed**:

1. **In WordPress → CTX Feed → Make Feed:**
   - **Country:** your store country (sets currency rules)
   - **Template:** `Facebook Catalog / Instagram`
   - **File Type:** `XML` (e.g. `meta.xml`), **Include Variations:** `All Variations`, **Update Interval:** `Every 24 Hours`
   - **Key field mappings in Config:**
     - `Product Id [id]` → `Product Id` *(keep synced with **WooCommerce → pytracking → Catalog Content ID = WooCommerce Product ID**; if you map `id` → `Product SKU`, switch `pytracking` to `Product SKU` too)*.
     - `Regular Price [price]` → `Regular Price` (Output: `Price`, with currency suffix e.g. `BDT`).
     - `Sale Price [sale_price]` → `Sale Price` *(not generic `Price`, so non-discounted items don't duplicate sale prices)*.
     - `Condition [condition]` → `new`.
     - `Manufacturer [brand]` → WooCommerce Brand attribute (or `Text` with your store brand name if any product has no brand set).
   - Click **Save & generate**, turn **Auto Update** ON, and copy the generated XML feed URL.
2. **In Meta Commerce Manager (`https://business.facebook.com/commerce`):**
   - Create or open your Catalog → **Catalog → Data sources → Add items → Data feed → Use a URL**.
   - Paste your **CTX Feed XML URL**, set the default currency, choose daily sync, and upload.
   - Open **Catalog → Events** (Event Sources) and link your Meta Pixel/Dataset ID.
   - Verify any item's **Content ID** in **Catalog → Products** matches `content_ids` in **pytracking → Events**; note Meta's **Catalog match rate** chart updates roughly once every 24 hours.

---

## Step 6: Custom Server Templates (`server_template`, Optional)

To forward events to custom sGTM endpoints, n8n, Slack/Discord alerts, or custom webhooks:

1. Go to **pytracking → Destinations → Add destination → `server_template`**.
2. Click one of the starter presets (**sGTM Server Endpoint**, **Full JSON Webhook**, **Slack / Discord Alert**) or edit **Endpoint URL**, **HTTP method**, **Custom headers (JSON)**, and **JSON payload template** directly in the UI.
3. Click **Send test event** to verify the outbound request and inspect payloads under **Events → Event Detail**.


---

## Step 7: Verify with Meta Test Events (do not skip)

The Events Manager overview is aggregated and lags minutes to hours. Use
**Test Events** with a test event code for near real-time proof:

1. Set the test event code on the `meta` destination.
2. View a product, add to cart: each event should show **Browser: Processed**
   and **Server: Deduplicated** with the same `event_id`.
3. Place a COD test order and reload the order-received page twice: exactly
   one Purchase pair; reloads produce PageView only.
4. Mark the order **Completed**: `delivered_purchase` fires once. Then cancel
   the test order.
5. Revisit a product: server match keys should now include email, phone,
   external_id, click id, and browser id.
6. **Remove the test event code** and confirm the destination is back to
   live data before running ads.

## Step 8: COD hybrid workflow

- `purchase` at order placement: optimize ads on this now for learning volume.
- `delivered_purchase` on Completed: revenue truth. Mark Completed **only**
  when delivered and cash is collected; cancel fake orders fast.
- Watch delivered vs purchase ratio as your COD success rate. When delivered
  volume is steady (about 50+/week), switch optimization to a
  `delivered_purchase` custom conversion.

## Step 9: Domain verification and catalog match

1. Business Settings → Domains: add and verify your domain (meta tag method).
2. Commerce Manager: link the catalog to your dataset.
3. Confirm one catalog Content ID equals the `content_ids` in a pytracking
   event. Feed ID mode and pytracking Catalog Content ID mode must agree.
4. Catalog match rate refreshes roughly daily; judge it over a week.

Documentation site: [`docs/index.html`](docs/index.html).

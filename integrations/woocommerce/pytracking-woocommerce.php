<?php
/**
 * Plugin Name: pytracking for WooCommerce
 * Description: First-party server-side tracking, GTM dataLayer sync, and Meta/GA4/TikTok deduplication for WooCommerce.
 * Version: 1.0.0
 * License: Apache-2.0
 * SPDX-License-Identifier: Apache-2.0
 */

if (!defined('ABSPATH')) {
    exit;
}

class Pytracking_WooCommerce {
    const OPTION_KEY = 'pytracking_wc_settings';

    public function __construct() {
        add_action('admin_menu', array($this, 'add_admin_menu'));
        add_action('admin_init', array($this, 'register_settings'));
        add_action('wp_head', array($this, 'render_head_sdk'), 20);
        add_action('wp_footer', array($this, 'render_footer_events'), 20);
        add_action('woocommerce_add_to_cart', array($this, 'capture_add_to_cart'), 20, 6);
        add_action('woocommerce_checkout_create_order', array($this, 'save_order_attribution_meta'), 20, 2);
        add_action('woocommerce_store_api_checkout_update_order_meta', array($this, 'save_order_attribution_meta_blocks'), 20);
        add_action('woocommerce_payment_complete', array($this, 'send_server_purchase'), 20);
        add_action('woocommerce_order_status_processing', array($this, 'send_server_purchase'), 20);
        add_action('woocommerce_order_status_completed', array($this, 'send_server_purchase'), 20);
    }

    public function capture_add_to_cart($cart_item_key, $product_id, $quantity, $variation_id, $variation, $cart_item_data) {
        if (wp_doing_ajax() || !function_exists('WC') || !WC()->session) {
            return;
        }
        $pid = $variation_id ? $variation_id : $product_id;
        $product = wc_get_product($pid);
        if (!$product) {
            return;
        }
        $sku_or_id = (string) ($product->get_sku() ?: $product->get_id());
        $qty = max(1, (int) $quantity);
        $unit_price = (float) $product->get_price();
        $queued = WC()->session->get('_pytracking_atc_queue', array());
        $queued[] = array(
            'name' => 'add_to_cart',
            'meta' => 'AddToCart',
            'props' => array(
                'currency'     => get_woocommerce_currency(),
                'value'        => round($unit_price * $qty, 2),
                'content_ids'  => array($sku_or_id),
                'content_name' => $product->get_name(),
                'content_type' => 'product',
                'quantity'     => $qty,
                'items'        => array(array(
                    'item_id'   => $sku_or_id,
                    'item_name' => $product->get_name(),
                    'quantity'  => $qty,
                    'price'     => $unit_price,
                )),
            ),
        );
        WC()->session->set('_pytracking_atc_queue', $queued);
    }

    public function save_order_attribution_meta($order, $data = array()) {
        if (!$order || !is_a($order, 'WC_Order')) {
            return;
        }
        if (!empty($_COOKIE['_pt_id'])) {
            $order->update_meta_data('_pt_id', sanitize_text_field(wp_unslash($_COOKIE['_pt_id'])));
        }
        if (!empty($_COOKIE['_fbp'])) {
            $order->update_meta_data('_pt_fbp', sanitize_text_field(wp_unslash($_COOKIE['_fbp'])));
        }
        if (!empty($_COOKIE['_fbc'])) {
            $order->update_meta_data('_pt_fbc', sanitize_text_field(wp_unslash($_COOKIE['_fbc'])));
        }
        if (!empty($_SERVER['HTTP_USER_AGENT'])) {
            $order->update_meta_data('_pt_ua', substr(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])), 0, 255));
        }
        if (class_exists('WC_Geolocation')) {
            $ip = WC_Geolocation::get_ip_address();
            if ($ip) {
                $order->update_meta_data('_pt_ip', sanitize_text_field($ip));
            }
        }
    }

    public function save_order_attribution_meta_blocks($order) {
        $this->save_order_attribution_meta($order);
        if ($order && is_a($order, 'WC_Order')) {
            $order->save_meta_data();
        }
    }

    public static function defaults() {
        return array(
            'server_url'    => '',
            'write_key'     => '',
            'stealth_mode'  => 1,
            'datalayer'     => 1,
            'meta_dedupe'   => 1,
            'meta_pixel_id' => '',
            'gtm_id'        => '',
            'server_key'    => '',
            'server_secret' => '',
        );
    }

    public static function settings() {
        $saved = get_option(self::OPTION_KEY, array());
        return wp_parse_args(is_array($saved) ? $saved : array(), self::defaults());
    }

    public function add_admin_menu() {
        add_submenu_page(
            'woocommerce',
            'pytracking',
            'pytracking',
            'manage_woocommerce',
            'pytracking-wc',
            array($this, 'render_settings_page')
        );
    }

    public function register_settings() {
        register_setting('pytracking_wc_group', self::OPTION_KEY, array($this, 'sanitize'));
    }

    public function sanitize($input) {
        $out = self::defaults();
        $out['server_url']    = rtrim(esc_url_raw(isset($input['server_url']) ? $input['server_url'] : ''), '/');
        $out['write_key']     = sanitize_text_field(isset($input['write_key']) ? $input['write_key'] : '');
        $out['stealth_mode']  = !empty($input['stealth_mode']) ? 1 : 0;
        $out['datalayer']     = !empty($input['datalayer']) ? 1 : 0;
        $out['meta_dedupe']   = !empty($input['meta_dedupe']) ? 1 : 0;
        $out['meta_pixel_id'] = preg_replace('/[^0-9]/', '', isset($input['meta_pixel_id']) ? (string) $input['meta_pixel_id'] : '');
        $raw_gtm = strtoupper(preg_replace('/[^A-Za-z0-9-]/', '', isset($input['gtm_id']) ? (string) $input['gtm_id'] : ''));
        $out['gtm_id'] = preg_match('/^GTM-[A-Z0-9]+$/', $raw_gtm) ? $raw_gtm : '';
        $out['server_key']    = sanitize_text_field(isset($input['server_key']) ? $input['server_key'] : '');
        $out['server_secret'] = sanitize_text_field(isset($input['server_secret']) ? $input['server_secret'] : '');
        return $out;
    }

    public function render_settings_page() {
        if (!current_user_can('manage_woocommerce')) {
            return;
        }
        $s = self::settings();
        ?>
        <div class="wrap">
            <h1>pytracking for WooCommerce</h1>
            <p>First-party server-side conversion tracking with GTM <code>dataLayer</code> and browser pixel deduplication.</p>
            <form method="post" action="options.php">
                <?php settings_fields('pytracking_wc_group'); ?>
                <table class="form-table">
                    <tr>
                        <th scope="row"><label for="pt_url">pytracking Server URL</label></th>
                        <td>
                            <input id="pt_url" type="url" class="regular-text" name="<?php echo esc_attr(self::OPTION_KEY); ?>[server_url]" value="<?php echo esc_attr($s['server_url']); ?>" placeholder="https://track.example.com" required>
                            <p class="description">Base URL of your pytracking installation (no trailing slash).</p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="pt_wk">Browser Write Key (<code>wk_...</code>)</label></th>
                        <td>
                            <input id="pt_wk" type="text" class="regular-text" name="<?php echo esc_attr(self::OPTION_KEY); ?>[write_key]" value="<?php echo esc_attr($s['write_key']); ?>" placeholder="wk_..." required>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">Stealth Endpoints</th>
                        <td>
                            <label><input type="checkbox" name="<?php echo esc_attr(self::OPTION_KEY); ?>[stealth_mode]" value="1" <?php checked($s['stealth_mode'], 1); ?>> Use <code>/m/sdk.js</code> &amp; <code>/c/ev</code> (recommended to reduce ad-blocker blocking)</label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row">GTM &amp; Pixel Deduplication</th>
                        <td>
                            <label><input type="checkbox" name="<?php echo esc_attr(self::OPTION_KEY); ?>[datalayer]" value="1" <?php checked($s['datalayer'], 1); ?>> Push events with <code>pt_event_id</code> to <code>window.dataLayer</code> for GTM</label><br>
                            <label><input type="checkbox" name="<?php echo esc_attr(self::OPTION_KEY); ?>[meta_dedupe]" value="1" <?php checked($s['meta_dedupe'], 1); ?>> Automatically pass matching <code>eventID</code> to <code>fbq()</code> if Meta Pixel is active</label>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="pt_pixel">Meta Pixel ID (optional)</label></th>
                        <td>
                            <input id="pt_pixel" type="text" class="regular-text" name="<?php echo esc_attr(self::OPTION_KEY); ?>[meta_pixel_id]" value="<?php echo esc_attr($s['meta_pixel_id']); ?>" placeholder="e.g. 1180740448241297">
                            <p class="description">Recommended if you removed PixelYourSite and do not load Meta Pixel via GTM. Loads <code>fbevents.js</code> cleanly and sends paired Browser + Server events with the exact same <code>event_id</code>.</p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="pt_gtm">GTM Container ID (optional)</label></th>
                        <td>
                            <input id="pt_gtm" type="text" class="regular-text" name="<?php echo esc_attr(self::OPTION_KEY); ?>[gtm_id]" value="<?php echo esc_attr($s['gtm_id']); ?>" placeholder="GTM-XXXXXXX">
                            <p class="description">Optional: loads Google Tag Manager in <code>&lt;head&gt;</code> automatically (replaces GTM4WP / manual snippets) while pytracking pushes <code>pt_page_view</code>, <code>pt_view_item</code>, <code>pt_add_to_cart</code>, <code>pt_checkout</code>, and <code>pt_purchase</code> into <code>window.dataLayer</code>.</p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="pt_sk">Server Key (<code>sk_...</code>, optional)</label></th>
                        <td>
                            <input id="pt_sk" type="text" class="regular-text" name="<?php echo esc_attr(self::OPTION_KEY); ?>[server_key]" value="<?php echo esc_attr($s['server_key']); ?>" placeholder="sk_...">
                            <p class="description">Optional: also sends purchases directly from PHP on payment completion (deduplicated with Thank You page using <code>wc-&lt;order_id&gt;</code>).</p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="pt_sec">Server Signing Secret (optional)</label></th>
                        <td>
                            <input id="pt_sec" type="password" class="regular-text" name="<?php echo esc_attr(self::OPTION_KEY); ?>[server_secret]" value="<?php echo esc_attr($s['server_secret']); ?>" autocomplete="off">
                        </td>
                    </tr>
                </table>
                <?php submit_button('Save pytracking Settings'); ?>
            </form>
        </div>
        <?php
    }

    private function get_received_order() {
        $order_id = 0;
        if (function_exists('is_order_received_page') && is_order_received_page()) {
            $order_id = absint(get_query_var('order-received'));
            if (!$order_id && !empty($_GET['key'])) {
                $order_id = wc_get_order_id_by_order_key(sanitize_text_field(wp_unslash($_GET['key'])));
            }
        } elseif (!empty($_GET['wcf-key'])) {
            $wcf_key = sanitize_text_field(wp_unslash($_GET['wcf-key']));
            $order_id = wc_get_order_id_by_order_key($wcf_key);
        } elseif (!empty($_GET['key']) && !empty($_GET['order_id'])) {
            $key = sanitize_text_field(wp_unslash($_GET['key']));
            $order_id = wc_get_order_id_by_order_key($key);
        }
        $order = $order_id ? wc_get_order($order_id) : false;
        if (!$order || !is_a($order, 'WC_Order') || $order->has_status(array('failed', 'cancelled', 'trash'))) {
            return false;
        }
        return $order;
    }

    private function order_user_data($order) {
        $data = array();
        if ($order->get_billing_email()) $data['em'] = $this->sha256_norm($order->get_billing_email());
        if ($order->get_billing_phone()) $data['ph'] = $this->sha256_norm($order->get_billing_phone(), true);
        if ($order->get_billing_first_name()) $data['fn'] = $this->sha256_norm($order->get_billing_first_name());
        if ($order->get_billing_last_name()) $data['ln'] = $this->sha256_norm($order->get_billing_last_name());
        if ($order->get_billing_country()) $data['country'] = strtolower($order->get_billing_country());
        if ($order->get_billing_state()) $data['st'] = strtolower($order->get_billing_state());
        if ($order->get_billing_city()) $data['ct'] = strtolower($order->get_billing_city());
        if ($order->get_billing_postcode()) $data['zp'] = strtolower($order->get_billing_postcode());
        if ($order->get_customer_id()) $data['external_id'] = (string) $order->get_customer_id();
        return $data;
    }

    public function render_head_sdk() {
        if (is_admin()) {
            return;
        }
        $s = self::settings();
        if (empty($s['server_url']) || empty($s['write_key'])) {
            return;
        }
        $sdk_url = $s['server_url'] . (!empty($s['stealth_mode']) ? '/m/sdk.js' : '/static/pytracking.js');
        $collect_url = $s['server_url'] . (!empty($s['stealth_mode']) ? '/c/ev' : '/api/v2/ev');
        $pixel_id = !empty($s['meta_pixel_id']) ? preg_replace('/[^0-9]/', '', (string) $s['meta_pixel_id']) : '';
        $gtm_id = (!empty($s['gtm_id']) && preg_match('/^GTM-[A-Z0-9]+$/', (string) $s['gtm_id'])) ? (string) $s['gtm_id'] : '';
        $adv_match = array();
        $received_order = $this->get_received_order();
        if ($received_order) {
            $adv_match = $this->order_user_data($received_order);
        } elseif (is_user_logged_in()) {
            $u = wp_get_current_user();
            if (!empty($u->user_email)) {
                $adv_match['em'] = $this->sha256_norm($u->user_email);
            }
        }
        $debug_mode = !empty($_GET['pt_debug']);
        if ($gtm_id !== '') : ?>
        <script data-no-optimize="1" data-cfasync="false" nowprocket>
        if (!window._ptGtmInited) {
            window._ptGtmInited = true;
            window.dataLayer = window.dataLayer || [];
            (function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':new Date().getTime(),event:'gtm.js'});
            var f=d.getElementsByTagName(s)[0],j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';
            j.async=true;j.src='https://www.googletagmanager.com/gtm.js?id='+i+dl;
            f.parentNode.insertBefore(j,f);})(window,document,'script','dataLayer',<?php echo wp_json_encode($gtm_id); ?>);
        }
        </script>
        <?php endif;
        if ($pixel_id !== '') : ?>
        <script data-no-optimize="1" data-cfasync="false" nowprocket>
        !function(f,b,e,v,n,t,s){if(f.fbq)return;n=f.fbq=function(){n.callMethod?
        n.callMethod.apply(n,arguments):n.queue.push(arguments)};if(!f._fbq)f._fbq=n;
        n.push=n;n.loaded=!0;n.version='2.0';n.queue=[];t=b.createElement(e);t.async=!0;
        t.onerror=function(){if(window.location&&window.location.search.indexOf('pt_debug=1')!==-1&&window.console){console.error('[pytracking-wc] BLOCKED: https://connect.facebook.net/en_US/fbevents.js could not load (disable ad-blocker / Edge Tracking Prevention)');}};
        t.src=v;s=b.getElementsByTagName(e)[0];s.parentNode.insertBefore(t,s)}(window,
        document,'script','https://connect.facebook.net/en_US/fbevents.js');
        if (!window._ptMetaInited) {
            window._ptMetaInited = true;
            fbq('init', <?php echo wp_json_encode($pixel_id); ?><?php if (!empty($adv_match)) : ?>, <?php echo wp_json_encode($adv_match); ?><?php endif; ?>);
        }
        </script>
        <?php endif; ?>
        <script src="<?php echo esc_url($sdk_url); ?>" data-no-optimize="1" data-cfasync="false" nowprocket></script>
        <script data-no-optimize="1" data-cfasync="false" nowprocket>
        window._ptDebug = <?php echo $debug_mode ? 'true' : 'false'; ?> || (window.location && window.location.search.indexOf('pt_debug=1') !== -1);
        if (window.pytracking) {
            window.pytracking.init({
                url: <?php echo wp_json_encode($collect_url); ?>,
                writeKey: <?php echo wp_json_encode($s['write_key']); ?>,
                dataLayer: <?php echo !empty($s['datalayer']) ? 'true' : 'false'; ?>,
                debug: window._ptDebug,
                autoPageView: false
            });
            var _ptPvId = window.pytracking.pageView();
            var _ptFbReady = typeof window.fbq === 'function';
            if (<?php echo !empty($s['meta_dedupe']) ? 'true' : 'false'; ?> && _ptFbReady && _ptPvId) {
                window.fbq('track', 'PageView', {}, { eventID: _ptPvId });
            }
            if (window._ptDebug && window.console) {
                console.log('[pytracking-wc] PageView', { eventID: _ptPvId, fbqReady: _ptFbReady, pixelId: <?php echo wp_json_encode($pixel_id); ?> });
            }
        }
        </script>
        <?php
    }

    private function sha256_norm($val, $is_phone = false) {
        $val = trim((string) $val);
        if ($val === '') {
            return '';
        }
        if ($is_phone) {
            $prefix = (strpos($val, '+') === 0) ? '+' : '';
            $digits = preg_replace('/[^0-9]/', '', $val);
            if ($digits === '') {
                return '';
            }
            $val = $prefix . $digits;
        } else {
            $val = strtolower($val);
        }
        return hash('sha256', $val);
    }

    public function render_footer_events() {
        if (is_admin() || !function_exists('WC')) {
            return;
        }
        $s = self::settings();
        if (empty($s['server_url']) || empty($s['write_key'])) {
            return;
        }
        $meta_dedupe = !empty($s['meta_dedupe']);
        $events_to_fire = array();

        if (WC()->session) {
            $atc_queued = WC()->session->get('_pytracking_atc_queue', array());
            if (!empty($atc_queued) && is_array($atc_queued)) {
                foreach ($atc_queued as $atc_ev) {
                    $events_to_fire[] = $atc_ev;
                }
                WC()->session->set('_pytracking_atc_queue', array());
            }
        }

        if (function_exists('is_product') && is_product()) {
            global $product;
            if (!$product || !is_a($product, 'WC_Product')) {
                $product = wc_get_product(get_the_ID());
            }
            if ($product && is_a($product, 'WC_Product')) {
                $pid_or_sku = (string) ($product->get_sku() ?: $product->get_id());
                $price = (float) $product->get_price();
                $events_to_fire[] = array(
                    'name' => 'view_item',
                    'meta' => 'ViewContent',
                    'props' => array(
                        'currency'     => get_woocommerce_currency(),
                        'value'        => $price,
                        'content_ids'  => array($pid_or_sku),
                        'content_name' => $product->get_name(),
                        'content_type' => 'product',
                        'contents'     => array(array(
                            'id'         => $pid_or_sku,
                            'quantity'   => 1,
                            'item_price' => $price,
                        )),
                        'items'        => array(array(
                            'item_id'   => $pid_or_sku,
                            'item_name' => $product->get_name(),
                            'quantity'  => 1,
                            'price'     => $price,
                        )),
                    ),
                );
            }
        } else {
            $order = $this->get_received_order();
            if ($order) {
                $items = array();
                $contents = array();
                $ids = array();
                $num_items = 0;
                foreach ($order->get_items() as $item) {
                    $prod = $item->get_product();
                    $sku_or_id = (string) ($prod ? ($prod->get_sku() ?: $prod->get_id()) : $item->get_product_id());
                    $qty = max(1, (int) $item->get_quantity());
                    $unit_price = (float) $order->get_item_total($item, false, false);
                    $ids[] = $sku_or_id;
                    $num_items += $qty;
                    $contents[] = array(
                        'id'         => $sku_or_id,
                        'quantity'   => $qty,
                        'item_price' => $unit_price,
                    );
                    $items[] = array(
                        'item_id'   => $sku_or_id,
                        'item_name' => $item->get_name(),
                        'quantity'  => $qty,
                        'price'     => $unit_price,
                    );
                }
                $props = array_merge(array(
                    'event_id'    => 'wc-' . $order->get_id(),
                    'order_id'    => (string) $order->get_order_number(),
                    'value'       => (float) $order->get_total(),
                    'currency'    => $order->get_currency(),
                    'content_ids' => $ids,
                    'content_type'=> 'product',
                    'contents'    => $contents,
                    'num_items'   => $num_items,
                    'items'       => $items,
                ), $this->order_user_data($order));

                $events_to_fire[] = array('name' => 'purchase', 'meta' => 'Purchase', 'props' => $props);
            } elseif (function_exists('is_checkout') && is_checkout() && WC()->cart) {
            $items = array();
            $ids = array();
            $num_items = 0;
            foreach (WC()->cart->get_cart() as $cart_item) {
                $prod = $cart_item['data'];
                if ($prod) {
                    $cid = (string) ($prod->get_sku() ?: $prod->get_id());
                    $qty = max(1, (int) $cart_item['quantity']);
                    $ids[] = $cid;
                    $num_items += $qty;
                    $items[] = array(
                        'item_id'   => $cid,
                        'item_name' => $prod->get_name(),
                        'quantity'  => $qty,
                        'price'     => (float) $prod->get_price(),
                    );
                }
            }
            $events_to_fire[] = array(
                'name' => 'checkout',
                'meta' => 'InitiateCheckout',
                'props' => array(
                    'value'       => (float) WC()->cart->get_total('edit'),
                    'currency'    => get_woocommerce_currency(),
                    'content_ids' => $ids,
                    'content_type'=> 'product',
                    'num_items'   => $num_items,
                    'items'       => $items,
                ),
            );
            }
        }
        ?>
        <script data-no-optimize="1" data-cfasync="false" nowprocket>
        (function () {
            if (!window.pytracking) return;
            var metaDedupe = <?php echo $meta_dedupe ? 'true' : 'false'; ?>;
            var queued = <?php echo wp_json_encode($events_to_fire); ?>;
            queued.forEach(function (ev) {
                if (ev.name === 'purchase' && ev.props && ev.props.event_id && window.sessionStorage) {
                    var seenKey = 'pt_sent_' + ev.props.event_id;
                    if (sessionStorage.getItem(seenKey)) return;
                    sessionStorage.setItem(seenKey, '1');
                }
                var eid = window.pytracking.track(ev.name, ev.props);
                var fbReady = typeof window.fbq === 'function';
                if (metaDedupe && fbReady && eid) {
                    var fbProps = {};
                    if (ev.props.value !== undefined) fbProps.value = ev.props.value;
                    if (ev.props.currency) fbProps.currency = ev.props.currency;
                    if (ev.props.content_ids) fbProps.content_ids = ev.props.content_ids;
                    if (ev.props.content_type) fbProps.content_type = ev.props.content_type;
                    if (ev.props.contents) fbProps.contents = ev.props.contents;
                    if (ev.props.num_items !== undefined) fbProps.num_items = ev.props.num_items;
                    if (ev.props.content_name) fbProps.content_name = ev.props.content_name;
                    window.fbq('track', ev.meta, fbProps, { eventID: eid });
                }
                if (window._ptDebug && window.console) {
                    console.log('[pytracking-wc]', ev.meta, { eventID: eid, fbqFired: metaDedupe && fbReady && !!eid });
                }
            });

            if (window.jQuery) {
                window.jQuery(document.body).on('added_to_cart', function (e, fragments, hash, button) {
                    var props = { currency: <?php echo wp_json_encode(get_woocommerce_currency()); ?> };
                    if (button && button.data('product_id')) {
                        props.content_ids = [String(button.data('product_id'))];
                        props.content_type = 'product';
                    }
                    var eid = window.pytracking.addToCart(props);
                    var fbReady = typeof window.fbq === 'function';
                    if (metaDedupe && fbReady && eid) {
                        window.fbq('track', 'AddToCart', props, { eventID: eid });
                    }
                    if (window._ptDebug && window.console) {
                        console.log('[pytracking-wc] AddToCart', { eventID: eid, fbqFired: metaDedupe && fbReady && !!eid });
                    }
                });
            }
        })();
        </script>
        <?php
    }

    public function send_server_purchase($order_id) {
        $s = self::settings();
        if (empty($s['server_url']) || empty($s['server_key']) || empty($s['server_secret'])) {
            return;
        }
        $order = wc_get_order($order_id);
        if (!$order || $order->get_meta('_pytracking_sent')) {
            return;
        }
        $user_data = $this->order_user_data($order);
        $pt_id = $order->get_meta('_pt_id');
        $fbp   = $order->get_meta('_pt_fbp');
        $fbc   = $order->get_meta('_pt_fbc');
        $ua    = $order->get_meta('_pt_ua');
        $ip    = $order->get_meta('_pt_ip');
        if ($pt_id) $user_data['client_id'] = $pt_id;
        if ($fbp) $user_data['fbp'] = $fbp;
        if ($fbc) $user_data['fbc'] = $fbc;
        if ($ua) $user_data['client_user_agent'] = $ua;

        $items = array();
        foreach ($order->get_items() as $item) {
            $prod = $item->get_product();
            $items[] = array(
                'item_id'   => (string) ($prod ? ($prod->get_sku() ?: $prod->get_id()) : $item->get_product_id()),
                'item_name' => $item->get_name(),
                'quantity'  => (int) $item->get_quantity(),
                'price'     => (float) $order->get_item_total($item, false, false),
            );
        }

        $body_data = array(
            'wk'         => $s['server_key'],
            'event_id'   => 'wc-' . $order->get_id(),
            'name'       => 'purchase',
            'event_time' => time(),
            'consent_state' => 1,
            'user_data'  => $user_data,
            'custom_data'=> array(
                'order_id' => (string) $order->get_order_number(),
                'value'    => (float) $order->get_total(),
                'currency' => $order->get_currency(),
                'items'    => $items,
            ),
            'source' => array('url' => home_url('/')),
        );
        if ($ip) {
            $body_data['client_ip'] = $ip;
        }
        $payload = wp_json_encode($body_data);

        $ts = (string) time();
        $sig = hash_hmac('sha256', $ts . '.' . $payload, $s['server_secret']);
        $endpoint = $s['server_url'] . (!empty($s['stealth_mode']) ? '/c/ev' : '/api/v2/ev');

        wp_remote_post($endpoint, array(
            'timeout'  => 4,
            'blocking' => false,
            'headers'  => array(
                'Content-Type'   => 'application/json',
                'X-PT-Timestamp' => $ts,
                'X-PT-Signature' => $sig,
            ),
            'body' => $payload,
        ));
        $order->update_meta_data('_pytracking_sent', 1);
        $order->save_meta_data();
    }
}

new Pytracking_WooCommerce();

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
    private $pending_ajax_atc = null;

    public function __construct() {
        add_action('admin_menu', array($this, 'add_admin_menu'));
        add_action('admin_init', array($this, 'register_settings'));
        add_action('wp_head', array($this, 'render_head_sdk'), 20);
        add_action('wp_footer', array($this, 'render_footer_events'), 20);
        add_action('woocommerce_add_to_cart', array($this, 'capture_add_to_cart'), 20, 6);
        add_filter('woocommerce_loop_add_to_cart_args', array($this, 'add_loop_button_attributes'), 20, 2);
        add_filter('woocommerce_add_to_cart_fragments', array($this, 'add_ajax_atc_fragment'), 20);
        add_action('woocommerce_checkout_create_order', array($this, 'save_order_attribution_meta'), 20, 2);
        add_action('woocommerce_checkout_order_created', array($this, 'save_order_attribution_meta_after_create'), 25, 1);
        add_action('woocommerce_store_api_checkout_update_order_meta', array($this, 'save_order_attribution_meta_blocks'), 20);
        add_action('woocommerce_after_order_notes', array($this, 'render_checkout_capture_fields'));
        add_action('woocommerce_payment_complete', array($this, 'send_server_purchase'), 20);
        add_action('woocommerce_order_status_processing', array($this, 'send_server_purchase'), 20);
        add_action('woocommerce_order_status_completed', array($this, 'send_delivered_purchase'), 20);
        add_action('add_meta_boxes', array($this, 'register_order_metabox'));
        add_filter('manage_woocommerce_page_wc-orders_columns', array($this, 'add_orders_source_column'));
        add_action('manage_woocommerce_page_wc-orders_custom_column', array($this, 'render_orders_source_column_hpos'), 20, 2);
        add_filter('manage_edit-shop_order_columns', array($this, 'add_orders_source_column'));
        add_action('manage_shop_order_posts_custom_column', array($this, 'render_orders_source_column_legacy'), 20, 2);
    }

    private function get_catalog_id($product, $fallback_id = 0) {
        $s = self::settings();
        $mode = isset($s['content_id_mode']) ? $s['content_id_mode'] : 'id';
        if ($product && is_a($product, 'WC_Product')) {
            if ($mode === 'sku') {
                $sku = (string) $product->get_sku();
                if ($sku !== '') {
                    return $sku;
                }
            }
            return (string) $product->get_id();
        }
        return (string) $fallback_id;
    }

    private function build_add_to_cart_props($product, $quantity = 1) {
        $sku_or_id = $this->get_catalog_id($product);
        $qty = max(1, (int) $quantity);
        $unit_price = (float) $product->get_price();
        return array(
            'currency'     => get_woocommerce_currency(),
            'value'        => round($unit_price * $qty, 2),
            'content_ids'  => array($sku_or_id),
            'content_name' => $product->get_name(),
            'content_type' => 'product',
            'contents'     => array(array(
                'id'         => $sku_or_id,
                'quantity'   => $qty,
                'item_price' => $unit_price,
            )),
            'num_items'    => $qty,
            'quantity'     => $qty,
            'items'        => array(array(
                'item_id'   => $sku_or_id,
                'item_name' => $product->get_name(),
                'quantity'  => $qty,
                'price'     => $unit_price,
            )),
        );
    }

    public function add_loop_button_attributes($args, $product) {
        if (!$product || !is_a($product, 'WC_Product')) {
            return $args;
        }
        if (!isset($args['attributes']) || !is_array($args['attributes'])) {
            $args['attributes'] = array();
        }
        $args['attributes']['data-pt-sku'] = $this->get_catalog_id($product);
        $args['attributes']['data-pt-name'] = (string) $product->get_name();
        $args['attributes']['data-pt-price'] = (string) ((float) $product->get_price());
        return $args;
    }

    public function add_ajax_atc_fragment($fragments) {
        if (!empty($this->pending_ajax_atc) && is_array($this->pending_ajax_atc)) {
            $fragments['span.pt-atc-data'] = '<span class="pt-atc-data" style="display:none" data-pt-atc="' . esc_attr(wp_json_encode($this->pending_ajax_atc)) . '"></span>';
            $this->pending_ajax_atc = null;
        }
        return $fragments;
    }

    public function capture_add_to_cart($cart_item_key, $product_id, $quantity, $variation_id, $variation, $cart_item_data) {
        $pid = $variation_id ? $variation_id : $product_id;
        $product = wc_get_product($pid);
        if (!$product) {
            return;
        }
        $props = $this->build_add_to_cart_props($product, $quantity);
        if (wp_doing_ajax()) {
            $this->pending_ajax_atc = $props;
            return;
        }
        if (!function_exists('WC') || !WC()->session) {
            return;
        }
        $queued = WC()->session->get('_pytracking_atc_queue', array());
        $queued[] = array(
            'name' => 'add_to_cart',
            'meta' => 'AddToCart',
            'props' => $props,
        );
        WC()->session->set('_pytracking_atc_queue', $queued);
    }

    private function classify_traffic_source($touch) {
        $utm_source = strtolower(trim((string) (isset($touch['utm_source']) ? $touch['utm_source'] : '')));
        $utm_medium = strtolower(trim((string) (isset($touch['utm_medium']) ? $touch['utm_medium'] : '')));
        $sbjs_type  = strtolower(trim((string) (isset($touch['sbjs_type']) ? $touch['sbjs_type'] : '')));
        $ref        = trim((string) (isset($touch['referrer']) ? $touch['referrer'] : ''));
        $host       = $ref ? strtolower((string) wp_parse_url($ref, PHP_URL_HOST)) : '';
        if (!$host && stripos($ref, 'android-app://') === 0) {
            $rest = substr($ref, 14);
            $slash = strpos($rest, '/');
            $host = strtolower($slash === false ? $rest : substr($rest, 0, $slash));
        }
        $host       = preg_replace('/^www\./', '', $host);
        $path       = $ref ? strtolower((string) wp_parse_url($ref, PHP_URL_PATH)) : '';

        if ($utm_source === '(direct)' || $utm_source === '(none)') $utm_source = '';
        if ($utm_medium === '(none)' || $utm_medium === '(not set)') $utm_medium = '';

        $ai_map = array(
            'chatgpt.com'           => 'AI Assistant · ChatGPT',
            'chat.openai.com'       => 'AI Assistant · ChatGPT',
            'openai.com'            => 'AI Assistant · ChatGPT',
            'perplexity.ai'         => 'AI Search · Perplexity',
            'labs.perplexity.ai'    => 'AI Search · Perplexity',
            'claude.ai'             => 'AI Assistant · Claude',
            'gemini.google.com'     => 'AI Assistant · Google Gemini',
            'bard.google.com'       => 'AI Assistant · Google Gemini',
            'copilot.microsoft.com' => 'AI Assistant · Microsoft Copilot',
            'grok.com'              => 'AI Assistant · Grok',
            'x.ai'                  => 'AI Assistant · Grok',
            'deepseek.com'          => 'AI Assistant · DeepSeek',
            'chat.deepseek.com'     => 'AI Assistant · DeepSeek',
            'poe.com'               => 'AI Assistant · Poe',
            'you.com'               => 'AI Search · You.com',
            'phind.com'             => 'AI Search · Phind',
            'meta.ai'               => 'AI Assistant · Meta AI',
            'mistral.ai'            => 'AI Assistant · Mistral',
        );

        foreach (array($host, $utm_source) as $cand) {
            if (!$cand) continue;
            if (isset($ai_map[$cand])) {
                return $ai_map[$cand];
            }
            foreach ($ai_map as $domain => $label) {
                if ($cand === $domain || substr($cand, -strlen('.' . $domain)) === '.' . $domain) {
                    return $label;
                }
            }
        }
        if ($host === 'bing.com' && strpos($path, '/chat') === 0) {
            return 'AI Assistant · Microsoft Copilot';
        }

        $is_paid_medium = in_array($utm_medium, array('cpc', 'ppc', 'paid', 'paid_social', 'paidsocial', 'ads', 'display', 'cpm'), true);
        if (!empty($touch['fbclid'])) {
            return 'Paid Social · Meta Ads';
        }
        if (!empty($touch['gclid']) || !empty($touch['gbraid']) || !empty($touch['wbraid'])) {
            return 'Paid Search · Google Ads';
        }
        if (!empty($touch['ttclid'])) {
            return 'Paid Social · TikTok Ads';
        }
        if (!empty($touch['msclkid'])) {
            return 'Paid Search · Bing Ads';
        }
        if ($is_paid_medium || in_array($utm_source, array('fb_ads', 'meta_ads', 'google_ads', 'tiktok_ads'), true)) {
            if (in_array($utm_source, array('fb', 'ig', 'facebook', 'instagram', 'meta', 'fb_ads', 'meta_ads'), true)) {
                return 'Paid Social · Meta Ads';
            }
            if (in_array($utm_source, array('google', 'google_ads', 'adwords'), true)) {
                return 'Paid Search · Google Ads';
            }
            if (in_array($utm_source, array('tiktok', 'tiktok_ads'), true)) {
                return 'Paid Social · TikTok Ads';
            }
            return 'Paid Ads' . ($utm_source ? ' · ' . $utm_source : '');
        }
        if (!empty($touch['srsltid'])) {
            return 'Organic Shopping · Google';
        }

        if (in_array($utm_medium, array('email', 'newsletter'), true) || in_array($host, array('mail.google.com', 'outlook.live.com', 'mail.yahoo.com'), true)) {
            return 'Email';
        }

        if ($host) {
            if (preg_match('/(^|\.)google\./', $host) || strpos($host, 'googlequicksearchbox') !== false) return 'Organic Search · Google';
            if ($host === 'bing.com' || substr($host, -9) === '.bing.com') return 'Organic Search · Bing';
            if ($host === 'duckduckgo.com') return 'Organic Search · DuckDuckGo';
            if (preg_match('/(^|\.)yahoo\./', $host)) return 'Organic Search · Yahoo';
            if ($host === 'search.brave.com') return 'Organic Search · Brave';
            if (preg_match('/(^|\.)yandex\./', $host)) return 'Organic Search · Yandex';
            if ($host === 'baidu.com') return 'Organic Search · Baidu';

            if (preg_match('/(^|\.)(facebook\.com|fb\.com|instagram\.com|threads\.net)$/', $host)) return 'Organic Social · Meta';
            if (preg_match('/(^|\.)(youtube\.com|youtu\.be)$/', $host)) return 'Organic Social · YouTube';
            if (preg_match('/(^|\.)tiktok\.com$/', $host)) return 'Organic Social · TikTok';
            if (in_array($host, array('t.co', 'x.com', 'twitter.com'), true)) return 'Organic Social · X';
            if (preg_match('/(^|\.)linkedin\.com$/', $host)) return 'Organic Social · LinkedIn';
            if (preg_match('/(^|\.)pinterest\./', $host)) return 'Organic Social · Pinterest';
            if (preg_match('/(^|\.)reddit\.com$/', $host)) return 'Organic Social · Reddit';
            if (in_array($host, array('wa.me', 'whatsapp.com', 'l.whatsapp.com', 'web.whatsapp.com', 't.me'), true)) {
                return 'Messaging · ' . (strpos($host, 't.me') !== false ? 'Telegram' : 'WhatsApp');
            }
            return 'Referral · ' . $host;
        }

        if ($utm_medium === 'organic' || $sbjs_type === 'organic') {
            if (strpos($utm_source, 'google') !== false || $utm_source === '') return 'Organic Search · Google';
            if (strpos($utm_source, 'bing') !== false) return 'Organic Search · Bing';
            if (strpos($utm_source, 'duckduckgo') !== false) return 'Organic Search · DuckDuckGo';
            if (strpos($utm_source, 'yahoo') !== false) return 'Organic Search · Yahoo';
            if (strpos($utm_source, 'yandex') !== false) return 'Organic Search · Yandex';
            return 'Organic Search · ' . ucfirst($utm_source);
        }

        if ($utm_source) {
            if (in_array($utm_source, array('fb', 'ig', 'facebook', 'instagram', 'meta'), true)) {
                return 'Organic Social · Meta';
            }
            if ($utm_source === 'youtube') return 'Organic Social · YouTube';
            if ($utm_source === 'tiktok') return 'Organic Social · TikTok';
            if ($utm_source === 'whatsapp') return 'Messaging · WhatsApp';
            return 'Campaign · ' . $utm_source . ($utm_medium ? ' / ' . $utm_medium : '');
        }
        return 'Direct';
    }

    private function parse_sbjs_kv($raw) {
        $out = array();
        if (!is_string($raw) || $raw === '') {
            return $out;
        }
        $decoded = urldecode($raw);
        foreach (explode('|||', $decoded) as $pair) {
            $eq = strpos($pair, '=');
            if ($eq === false) continue;
            $k = trim(substr($pair, 0, $eq));
            $v = trim(substr($pair, $eq + 1));
            if ($v !== '' && $v !== '(none)' && $v !== '(direct)' && $v !== '(not set)') {
                $out[$k] = $v;
            }
        }
        return $out;
    }

    private function extract_wc_attribution_touch($order = null) {
        $touch = array();
        $pv = 0;

        if ($order && is_a($order, 'WC_Order')) {
            $src_type = (string) $order->get_meta('_wc_order_attribution_source_type');
            $utm_src  = (string) $order->get_meta('_wc_order_attribution_utm_source');
            $utm_med  = (string) $order->get_meta('_wc_order_attribution_utm_medium');
            $utm_cmp  = (string) $order->get_meta('_wc_order_attribution_utm_campaign');
            $utm_cnt  = (string) $order->get_meta('_wc_order_attribution_utm_content');
            $utm_trm  = (string) $order->get_meta('_wc_order_attribution_utm_term');
            $ref      = (string) $order->get_meta('_wc_order_attribution_referrer');
            $entry    = (string) $order->get_meta('_wc_order_attribution_session_entry');
            $sess_pgs = (int) $order->get_meta('_wc_order_attribution_session_pages');

            if ($src_type && $src_type !== 'typein') $touch['sbjs_type'] = $src_type;
            if ($utm_src && $utm_src !== '(direct)') $touch['utm_source'] = $utm_src;
            if ($utm_med && $utm_med !== '(none)') $touch['utm_medium'] = $utm_med;
            if ($utm_cmp && $utm_cmp !== '(none)') $touch['utm_campaign'] = $utm_cmp;
            if ($utm_cnt && $utm_cnt !== '(none)') $touch['utm_content'] = $utm_cnt;
            if ($utm_trm && $utm_trm !== '(none)') $touch['utm_term'] = $utm_trm;
            if ($ref) $touch['referrer'] = $ref;
            if ($entry) $touch['landing'] = $entry;
            if ($sess_pgs > 0) $pv = $sess_pgs;
        }

        if (empty($touch['utm_source']) && empty($touch['referrer']) && (!empty($_COOKIE['sbjs_current']) || !empty($_COOKIE['sbjs_first']))) {
            $cur = !empty($_COOKIE['sbjs_current']) ? $this->parse_sbjs_kv(wp_unslash($_COOKIE['sbjs_current'])) : array();
            $fst = !empty($_COOKIE['sbjs_first']) ? $this->parse_sbjs_kv(wp_unslash($_COOKIE['sbjs_first'])) : array();
            $src = (!empty($cur['typ']) && $cur['typ'] !== 'typein') ? $cur : $fst;
            if (!empty($src['typ']) && $src['typ'] !== 'typein') $touch['sbjs_type'] = $src['typ'];
            if (!empty($src['src'])) $touch['utm_source'] = $src['src'];
            if (!empty($src['mdm'])) $touch['utm_medium'] = $src['mdm'];
            if (!empty($src['cmp'])) $touch['utm_campaign'] = $src['cmp'];
            if (!empty($src['cnt'])) $touch['utm_content'] = $src['cnt'];
            if (!empty($src['trm'])) $touch['utm_term'] = $src['trm'];
        }
        if (empty($touch['referrer']) && (!empty($_COOKIE['sbjs_current_add']) || !empty($_COOKIE['sbjs_first_add']))) {
            $add = $this->parse_sbjs_kv(wp_unslash(!empty($_COOKIE['sbjs_current_add']) ? $_COOKIE['sbjs_current_add'] : $_COOKIE['sbjs_first_add']));
            if (!empty($add['rf'])) $touch['referrer'] = $add['rf'];
            if (empty($touch['landing']) && !empty($add['ep'])) $touch['landing'] = $add['ep'];
        }
        if ($pv <= 0 && !empty($_COOKIE['sbjs_session'])) {
            $sess = $this->parse_sbjs_kv(wp_unslash($_COOKIE['sbjs_session']));
            if (!empty($sess['pgs'])) $pv = max(1, (int) $sess['pgs']);
        }

        if (empty($touch)) {
            return array();
        }
        $clean = $this->sanitize_touch($touch);
        if ($pv > 0) {
            $clean['_pv'] = $pv;
        }
        return $clean;
    }

    private function sanitize_touch($raw) {
        if (!is_array($raw)) {
            return array();
        }
        $clean = array();
        foreach (array('sbjs_type', 'landing', 'referrer', 'utm_source', 'utm_medium', 'utm_campaign', 'utm_content', 'utm_term', 'fbclid', 'gclid', 'ttclid', 'msclkid', 'gbraid', 'wbraid', 'srsltid') as $key) {
            if (!empty($raw[$key])) {
                $clean[$key] = substr(sanitize_text_field((string) $raw[$key]), 0, 500);
            }
        }
        $clean['channel'] = $this->classify_traffic_source($clean);
        return $clean;
    }

    private function summarize_device($ua) {
        $ua = (string) $ua;
        if ($ua === '') {
            return '';
        }
        $type = preg_match('/ipad|tablet/i', $ua) ? 'Tablet' : (preg_match('/mobi|android|iphone|ipod/i', $ua) ? 'Mobile' : 'Desktop');
        $os = 'Other OS';
        if (preg_match('/iphone|ipad|ipod/i', $ua)) $os = 'iOS';
        elseif (preg_match('/android/i', $ua)) $os = 'Android';
        elseif (preg_match('/windows/i', $ua)) $os = 'Windows';
        elseif (preg_match('/mac os x|macintosh/i', $ua)) $os = 'macOS';
        elseif (preg_match('/linux/i', $ua)) $os = 'Linux';

        $browser = 'Browser';
        if (preg_match('/edg\//i', $ua)) $browser = 'Edge';
        elseif (preg_match('/opr\/|opera/i', $ua)) $browser = 'Opera';
        elseif (preg_match('/chrome|crios/i', $ua)) $browser = 'Chrome';
        elseif (preg_match('/firefox|fxios/i', $ua)) $browser = 'Firefox';
        elseif (preg_match('/safari/i', $ua)) $browser = 'Safari';
        return $type . ' · ' . $os . ' · ' . $browser;
    }

    public function render_checkout_capture_fields() {
        // Filled by head JS at submit time (fresh _ga/_fbp read + stored
        // first/last touch). Classic checkout posts these; block checkout
        // relies on the _pt_ids/_pt_attr cookies the same JS refreshes.
        foreach (array('pt_ga_cid', 'pt_ga_sid', 'pt_fbp', 'pt_fbc', 'pt_id', 'pt_attr') as $field) {
            echo '<input type="hidden" name="' . esc_attr($field) . '" id="' . esc_attr($field) . '" value="">';
        }
    }

    public function save_order_attribution_meta($order, $data = array()) {
        if (!$order || !is_a($order, 'WC_Order')) {
            return;
        }
        // Identity capture priority: hidden checkout fields (JS re-reads
        // _ga/_ga_*/_fbp/_fbc at submit time, after GTM/Meta async load and
        // consent) > _pt_ids cookie (same JS, refreshed delayed) > raw
        // cookies on the checkout POST. Raw-cookie-only capture lost GA ids
        // whenever checkout ran before those cookies existed or the POST
        // came through a path that stripped them (order3126 defect).
        $posted_ids = array();
        foreach (array('pt_ga_cid', 'pt_ga_sid', 'pt_fbp', 'pt_fbc', 'pt_id') as $field) {
            if (!empty($_POST[$field]) && is_string($_POST[$field])) { // phpcs:ignore WordPress.Security.NonceVerification -- WooCommerce verifies checkout nonce; values format-validated below.
                $posted_ids[$field] = sanitize_text_field(wp_unslash($_POST[$field]));
            }
        }
        if (empty($posted_ids) && !empty($_COOKIE['_pt_ids'])) {
            $ids_decoded = json_decode(wp_unslash($_COOKIE['_pt_ids']), true);
            if (!is_array($ids_decoded)) {
                $ids_decoded = json_decode(urldecode(wp_unslash($_COOKIE['_pt_ids'])), true);
            }
            if (is_array($ids_decoded)) {
                foreach (array('ga_cid' => 'pt_ga_cid', 'ga_sid' => 'pt_ga_sid', 'fbp' => 'pt_fbp', 'fbc' => 'pt_fbc', 'pt_id' => 'pt_id') as $k => $field) {
                    if (!empty($ids_decoded[$k]) && is_string($ids_decoded[$k])) {
                        $posted_ids[$field] = sanitize_text_field($ids_decoded[$k]);
                    }
                }
            }
        }
        if (!empty($posted_ids['pt_id'])) {
            $order->update_meta_data('_pt_id', $posted_ids['pt_id']);
        } elseif (!empty($_COOKIE['_pt_id'])) {
            $order->update_meta_data('_pt_id', sanitize_text_field(wp_unslash($_COOKIE['_pt_id'])));
        }
        $fbp_val = !empty($posted_ids['pt_fbp']) ? $posted_ids['pt_fbp'] : (!empty($_COOKIE['_fbp']) ? sanitize_text_field(wp_unslash($_COOKIE['_fbp'])) : '');
        if ($fbp_val && preg_match('/^fb\.\d+\.\d+\./', $fbp_val)) {
            $order->update_meta_data('_pt_fbp', $fbp_val);
        }
        $fbc_val = !empty($posted_ids['pt_fbc']) ? $posted_ids['pt_fbc'] : (!empty($_COOKIE['_fbc']) ? sanitize_text_field(wp_unslash($_COOKIE['_fbc'])) : '');
        if ($fbc_val && preg_match('/^fb\.\d+\.\d+\./', $fbc_val)) {
            $order->update_meta_data('_pt_fbc', $fbc_val);
        }
        if (!empty($posted_ids['pt_ga_cid']) && preg_match('/^\d+\.\d+$/', $posted_ids['pt_ga_cid'])) {
            $order->update_meta_data('_pt_ga_cid', $posted_ids['pt_ga_cid']);
        } elseif (!empty($_COOKIE['_ga'])) {
            $ga_parts = explode('.', sanitize_text_field(wp_unslash($_COOKIE['_ga'])));
            if (count($ga_parts) >= 4 && ctype_digit($ga_parts[2]) && ctype_digit($ga_parts[3])) {
                $order->update_meta_data('_pt_ga_cid', $ga_parts[2] . '.' . $ga_parts[3]);
            }
        }
        if (!empty($posted_ids['pt_ga_sid']) && ctype_digit($posted_ids['pt_ga_sid'])) {
            $order->update_meta_data('_pt_ga_sid', $posted_ids['pt_ga_sid']);
        }
        // Several GA4 streams can each leave a _ga_<id> cookie; cookie order
        // is arbitrary, so keep the newest session instead of the first.
        $best_ga_sid = $order->get_meta('_pt_ga_sid') ? (int) $order->get_meta('_pt_ga_sid') : 0;
        foreach ($_COOKIE as $ckey => $cval) {
            if (strpos((string) $ckey, '_ga_') === 0 && is_string($cval)) {
                $gs = sanitize_text_field(wp_unslash($cval));
                if (preg_match('/^GS[12]\.\d+\.(\d+)\./', $gs, $gm) || preg_match('/(?:^|\.)s(\d+)/', $gs, $gm)) {
                    $best_ga_sid = max($best_ga_sid, (int) $gm[1]);
                }
            }
        }
        if ($best_ga_sid > 0) {
            $order->update_meta_data('_pt_ga_sid', (string) $best_ga_sid);
        }
        $ua = '';
        if (!empty($_SERVER['HTTP_USER_AGENT'])) {
            $ua = substr(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])), 0, 255);
            $order->update_meta_data('_pt_ua', $ua);
            $order->update_meta_data('_pt_device', $this->summarize_device($ua));
        }
        if (class_exists('WC_Geolocation')) {
            $ip = WC_Geolocation::get_ip_address();
            if ($ip) {
                $order->update_meta_data('_pt_ip', sanitize_text_field($ip));
            }
        }

        $attr = array();
        $raw_attr_source = '';
        if (!empty($_POST['pt_attr']) && is_string($_POST['pt_attr'])) { // phpcs:ignore WordPress.Security.NonceVerification -- WooCommerce verifies checkout nonce; sanitized via sanitize_touch.
            $raw_attr_source = wp_unslash($_POST['pt_attr']);
        } elseif (!empty($_COOKIE['_pt_attr'])) {
            $raw_attr_source = wp_unslash($_COOKIE['_pt_attr']);
        }
        if ($raw_attr_source !== '') {
            $raw_cookie = $raw_attr_source;
            $decoded = json_decode($raw_cookie, true);
            if (!is_array($decoded)) {
                $decoded = json_decode(urldecode($raw_cookie), true);
            }
            if (is_array($decoded)) {
                $first = $this->sanitize_touch(isset($decoded['first']) ? $decoded['first'] : array());
                $last  = $this->sanitize_touch(isset($decoded['last']) ? $decoded['last'] : array());
                $pages = array();
                if (!empty($decoded['pages']) && is_array($decoded['pages'])) {
                    foreach (array_slice($decoded['pages'], -8) as $pg) {
                        if (is_string($pg) && $pg !== '') {
                            $pages[] = substr(sanitize_text_field($pg), 0, 200);
                        }
                    }
                }
                $attr = array(
                    'first' => $first,
                    'last'  => $last,
                    'pv'    => isset($decoded['pv']) ? max(1, (int) $decoded['pv']) : count($pages),
                    'pages' => $pages,
                );
            }
        }
        if (empty($attr)) {
            $fallback = $this->sanitize_touch(array(
                'referrer' => !empty($_SERVER['HTTP_REFERER']) ? wp_unslash($_SERVER['HTTP_REFERER']) : '',
            ));
            $attr = array('first' => $fallback, 'last' => $fallback, 'pv' => 1, 'pages' => array());
        }

        // Fallback/enrich from WooCommerce native Order Attribution (_wc_order_attribution_*)
        // and SourceBuster (sbjs_*) cookies when _pt_attr fell back to Direct (e.g. app referrer
        // or cached landing page).
        $wc_touch = $this->extract_wc_attribution_touch($order);
        if (!empty($wc_touch)) {
            $wc_pv = !empty($wc_touch['_pv']) ? (int) $wc_touch['_pv'] : 0;
            unset($wc_touch['_pv']);
            if ($wc_pv > (int) $attr['pv']) {
                $attr['pv'] = $wc_pv;
            }
            if (empty($attr['last']['channel']) || $attr['last']['channel'] === 'Direct') {
                if (!empty($wc_touch['channel']) && $wc_touch['channel'] !== 'Direct') {
                    $attr['last'] = array_merge($attr['last'], $wc_touch);
                    if (empty($attr['first']['channel']) || $attr['first']['channel'] === 'Direct') {
                        $attr['first'] = $attr['last'];
                    }
                }
            }
        }

        $primary = (!empty($attr['last']['channel']) && $attr['last']['channel'] !== 'Direct')
            ? $attr['last']
            : $attr['first'];
        $order->update_meta_data('_pt_attr', wp_json_encode($attr));
        $order->update_meta_data('_pt_channel', !empty($primary['channel']) ? $primary['channel'] : 'Direct');
        if (!empty($attr['first']['channel'])) $order->update_meta_data('_pt_first_channel', $attr['first']['channel']);
        if (!empty($primary['landing'])) $order->update_meta_data('_pt_landing', $primary['landing']);
        if (!empty($primary['referrer'])) $order->update_meta_data('_pt_referrer', $primary['referrer']);
        if (!empty($primary['utm_source'])) $order->update_meta_data('_pt_utm_source', $primary['utm_source']);
        if (!empty($primary['utm_medium'])) $order->update_meta_data('_pt_utm_medium', $primary['utm_medium']);
        if (!empty($primary['utm_campaign'])) $order->update_meta_data('_pt_utm_campaign', $primary['utm_campaign']);
        if (!empty($primary['utm_content'])) $order->update_meta_data('_pt_utm_content', $primary['utm_content']);
        if (!empty($primary['utm_term'])) $order->update_meta_data('_pt_utm_term', $primary['utm_term']);
        if (!empty($primary['fbclid'])) $order->update_meta_data('_pt_fbclid', $primary['fbclid']);
        if (!empty($primary['gclid'])) $order->update_meta_data('_pt_gclid', $primary['gclid']);
        if (!empty($primary['ttclid'])) $order->update_meta_data('_pt_ttclid', $primary['ttclid']);
        if (!empty($attr['pv'])) $order->update_meta_data('_pt_pv_count', (int) $attr['pv']);
    }

    public function register_order_metabox() {
        $screens = array('shop_order');
        if (function_exists('wc_get_page_screen_id')) {
            $hpos_screen = wc_get_page_screen_id('shop-order');
            if ($hpos_screen && !in_array($hpos_screen, $screens, true)) {
                $screens[] = $hpos_screen;
            }
        }
        foreach ($screens as $screen) {
            add_meta_box(
                'pytracking_order_insights',
                'pytracking Attribution & Insights',
                array($this, 'render_order_metabox'),
                $screen,
                'side',
                'default'
            );
        }
    }

    public function render_order_metabox($post_or_order) {
        $order = is_a($post_or_order, 'WC_Order') ? $post_or_order : wc_get_order($post_or_order->ID);
        if (!$order) {
            echo '<p>Order attribution unavailable.</p>';
            return;
        }
        $attr_json = $order->get_meta('_pt_attr');
        $attr = $attr_json ? json_decode($attr_json, true) : array();
        $channel = $order->get_meta('_pt_channel') ?: 'Direct';
        $first_ch = $order->get_meta('_pt_first_channel');
        $landing = $order->get_meta('_pt_landing');
        $ref = $order->get_meta('_pt_referrer');
        $utm_src = $order->get_meta('_pt_utm_source');
        $utm_med = $order->get_meta('_pt_utm_medium');
        $utm_cmp = $order->get_meta('_pt_utm_campaign');
        $utm_cnt = $order->get_meta('_pt_utm_content');
        $utm_trm = $order->get_meta('_pt_utm_term');
        $fbclid = $order->get_meta('_pt_fbclid');
        $gclid = $order->get_meta('_pt_gclid');
        $ttclid = $order->get_meta('_pt_ttclid');
        $pv = $order->get_meta('_pt_pv_count');

        // Live backfill for historical orders or checkouts where WooCommerce's native
        // Order Attribution ran after _pt_channel=Direct was stored.
        if ($channel === 'Direct' || !$landing || !$pv) {
            $wc_fb = $this->extract_wc_attribution_touch($order);
            if (!empty($wc_fb)) {
                if ($channel === 'Direct' && !empty($wc_fb['channel']) && $wc_fb['channel'] !== 'Direct') {
                    $channel = $wc_fb['channel'];
                }
                if (!$landing && !empty($wc_fb['landing'])) $landing = $wc_fb['landing'];
                if (!$ref && !empty($wc_fb['referrer'])) $ref = $wc_fb['referrer'];
                if (!$utm_src && !empty($wc_fb['utm_source'])) $utm_src = $wc_fb['utm_source'];
                if (!$utm_med && !empty($wc_fb['utm_medium'])) $utm_med = $wc_fb['utm_medium'];
                if (!$utm_cmp && !empty($wc_fb['utm_campaign'])) $utm_cmp = $wc_fb['utm_campaign'];
                if (!$utm_cnt && !empty($wc_fb['utm_content'])) $utm_cnt = $wc_fb['utm_content'];
                if (!$utm_trm && !empty($wc_fb['utm_term'])) $utm_trm = $wc_fb['utm_term'];
                if (!$pv && !empty($wc_fb['_pv'])) $pv = $wc_fb['_pv'];
            }
        }
        $device = $order->get_meta('_pt_device') ?: $this->summarize_device($order->get_meta('_pt_ua'));
        $ip = $order->get_meta('_pt_ip');
        $pt_id = $order->get_meta('_pt_id');
        $fbp = $order->get_meta('_pt_fbp');
        $fbc = $order->get_meta('_pt_fbc');
        $sent = (bool) $order->get_meta('_pytracking_sent');
        $pages = (!empty($attr['pages']) && is_array($attr['pages'])) ? $attr['pages'] : array();
        $s = self::settings();
        $event_id = 'wc-' . $order->get_id();
        $inspect_url = !empty($s['server_url'])
            ? $s['server_url'] . '/admin/events?q=' . rawurlencode($event_id)
            : '';
        ?>
        <style>
        .pt-box-row{margin:0 0 8px;padding-bottom:8px;border-bottom:1px solid #ececec;font-size:12px;line-height:1.45}
        .pt-box-row:last-child{border-bottom:0;margin-bottom:0;padding-bottom:0}
        .pt-box-lbl{display:block;font-weight:600;color:#50575e;font-size:11px;text-transform:uppercase;letter-spacing:.03em;margin-bottom:2px}
        .pt-badge{display:inline-block;padding:2px 8px;border-radius:3px;font-weight:600;font-size:12px;background:#edf5ff;color:#0043ce}
        .pt-badge.ok{background:#defbe6;color:#0e6027}
        .pt-code{word-break:break-all;font-family:monospace;font-size:11px;background:#f6f7f7;padding:1px 4px;border-radius:2px}
        </style>
        <div class="pt-box-row">
          <span class="pt-box-lbl">Traffic Source / Channel</span>
          <span class="pt-badge"><?php echo esc_html($channel); ?></span>
          <?php if ($first_ch && $first_ch !== $channel) : ?>
            <div style="margin-top:4px;color:#646970">First touch: <strong><?php echo esc_html($first_ch); ?></strong></div>
          <?php endif; ?>
        </div>
        <?php if ($landing || $ref) : ?>
        <div class="pt-box-row">
          <?php if ($landing) : ?>
            <span class="pt-box-lbl">Landing Page</span>
            <code class="pt-code"><?php echo esc_html($landing); ?></code>
          <?php endif; ?>
          <?php if ($ref) : ?>
            <span class="pt-box-lbl" style="margin-top:6px">Referrer URL</span>
            <code class="pt-code"><?php echo esc_html($ref); ?></code>
          <?php endif; ?>
        </div>
        <?php endif; ?>
        <?php if ($utm_src || $utm_med || $utm_cmp || $utm_cnt || $utm_trm) : ?>
        <div class="pt-box-row">
          <span class="pt-box-lbl">UTM Parameters</span>
          <?php if ($utm_src) : ?><div>Source: <code><?php echo esc_html($utm_src); ?></code></div><?php endif; ?>
          <?php if ($utm_med) : ?><div>Medium: <code><?php echo esc_html($utm_med); ?></code></div><?php endif; ?>
          <?php if ($utm_cmp) : ?><div>Campaign: <code><?php echo esc_html($utm_cmp); ?></code></div><?php endif; ?>
          <?php if ($utm_cnt) : ?><div>Content: <code><?php echo esc_html($utm_cnt); ?></code></div><?php endif; ?>
          <?php if ($utm_trm) : ?><div>Term: <code><?php echo esc_html($utm_trm); ?></code></div><?php endif; ?>
        </div>
        <?php endif; ?>
        <?php if ($fbclid || $gclid || $ttclid) : ?>
        <div class="pt-box-row">
          <span class="pt-box-lbl">Ad Click IDs</span>
          <?php if ($fbclid) : ?><div>fbclid: <code class="pt-code"><?php echo esc_html(substr($fbclid, 0, 28)); ?>…</code></div><?php endif; ?>
          <?php if ($gclid) : ?><div>gclid: <code class="pt-code"><?php echo esc_html(substr($gclid, 0, 28)); ?>…</code></div><?php endif; ?>
          <?php if ($ttclid) : ?><div>ttclid: <code class="pt-code"><?php echo esc_html(substr($ttclid, 0, 28)); ?>…</code></div><?php endif; ?>
        </div>
        <?php endif; ?>
        <div class="pt-box-row">
          <span class="pt-box-lbl">Journey &amp; Device</span>
          <?php if ($pv) : ?><div>Pages viewed: <strong><?php echo esc_html((string) $pv); ?></strong></div><?php endif; ?>
          <?php if ($device) : ?><div>Device: <?php echo esc_html($device); ?></div><?php endif; ?>
          <?php if ($ip) : ?><div>IP: <code class="pt-code"><?php echo esc_html($ip); ?></code></div><?php endif; ?>
          <?php if (!empty($pages)) : ?>
            <div style="margin-top:4px;color:#646970">Pages: <?php echo esc_html(implode(' → ', $pages)); ?></div>
          <?php endif; ?>
        </div>
        <div class="pt-box-row">
          <span class="pt-box-lbl">Match Keys &amp; Server Sync</span>
          <div>Event ID: <code class="pt-code"><?php echo esc_html($event_id); ?></code></div>
          <div>Server hook: <span class="pt-badge <?php echo $sent ? 'ok' : ''; ?>"><?php echo $sent ? 'Sent' : 'Browser / Thank You'; ?></span></div>
          <div>_pt_id: <code class="pt-code"><?php echo esc_html($pt_id ?: '—'); ?></code></div>
          <div>_fbp: <code class="pt-code"><?php echo esc_html($fbp ?: '—'); ?></code></div>
          <?php if ($fbc) : ?><div>_fbc: <code class="pt-code"><?php echo esc_html($fbc); ?></code></div><?php endif; ?>
          <?php if ($inspect_url) : ?>
            <p style="margin:8px 0 0"><a class="button button-secondary button-small" href="<?php echo esc_url($inspect_url); ?>" target="_blank" rel="noopener">Inspect in pytracking →</a></p>
          <?php endif; ?>
        </div>
        <?php
    }

    public function add_orders_source_column($columns) {
        $out = array();
        foreach ($columns as $key => $label) {
            $out[$key] = $label;
            if ($key === 'order_status') {
                $out['pt_source'] = 'Source';
            }
        }
        if (!isset($out['pt_source'])) {
            $out['pt_source'] = 'Source';
        }
        return $out;
    }

    public function render_orders_source_column_hpos($column, $order) {
        if ($column !== 'pt_source' || !$order || !is_a($order, 'WC_Order')) {
            return;
        }
        $ch = $order->get_meta('_pt_channel');
        if (!$ch || $ch === 'Direct') {
            $wc_fb = $this->extract_wc_attribution_touch($order);
            if (!empty($wc_fb['channel']) && $wc_fb['channel'] !== 'Direct') {
                $ch = $wc_fb['channel'];
            }
        }
        echo $ch ? '<span>' . esc_html($ch) . '</span>' : '<span style="color:#8c8f94">—</span>';
    }

    public function save_order_attribution_meta_after_create($order) {
        if (!$order || !is_a($order, 'WC_Order')) {
            return;
        }
        $ch = $order->get_meta('_pt_channel');
        if (!$ch || $ch === 'Direct') {
            $this->save_order_attribution_meta($order);
            $order->save_meta_data();
        }
    }

    public function render_orders_source_column_legacy($column, $post_id) {
        if ($column !== 'pt_source') {
            return;
        }
        $order = wc_get_order($post_id);
        if ($order) {
            $this->render_orders_source_column_hpos($column, $order);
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
            'server_url'      => '',
            'write_key'       => '',
            'stealth_mode'    => 1,
            'datalayer'       => 1,
            'meta_dedupe'     => 1,
            'content_id_mode' => 'id',
            'meta_pixel_id'   => '',
            'gtm_id'          => '',
            'server_key'      => '',
            'server_secret'   => '',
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
            'manage_options',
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
        $cid_mode = isset($input['content_id_mode']) ? sanitize_key($input['content_id_mode']) : 'id';
        $out['content_id_mode'] = in_array($cid_mode, array('id', 'sku'), true) ? $cid_mode : 'id';
        $out['meta_pixel_id'] = preg_replace('/[^0-9]/', '', isset($input['meta_pixel_id']) ? (string) $input['meta_pixel_id'] : '');
        $raw_gtm = strtoupper(preg_replace('/[^A-Za-z0-9-]/', '', isset($input['gtm_id']) ? (string) $input['gtm_id'] : ''));
        $out['gtm_id'] = preg_match('/^GTM-[A-Z0-9]+$/', $raw_gtm) ? $raw_gtm : '';
        $existing = self::settings();
        $new_key = sanitize_text_field(isset($input['server_key']) ? $input['server_key'] : '');
        $new_secret = sanitize_text_field(isset($input['server_secret']) ? $input['server_secret'] : '');
        $out['server_key'] = $new_key !== '' ? $new_key : $existing['server_key'];
        $out['server_secret'] = $new_secret !== '' ? $new_secret : $existing['server_secret'];
        return $out;
    }

    public function render_settings_page() {
        if (!current_user_can('manage_options')) {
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
                        <th scope="row"><label for="pt_cid_mode">Catalog Content ID</label></th>
                        <td>
                            <select id="pt_cid_mode" name="<?php echo esc_attr(self::OPTION_KEY); ?>[content_id_mode]">
                                <option value="id" <?php selected($s['content_id_mode'], 'id'); ?>>WooCommerce Product ID (recommended for CTX Feed defaults)</option>
                                <option value="sku" <?php selected($s['content_id_mode'], 'sku'); ?>>Product SKU (falls back to Product ID)</option>
                            </select>
                            <p class="description">Must match the <code>id</code> field in your CTX Feed / Meta Catalog so Dynamic Product Ads match 100%.</p>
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
                            <input id="pt_sk" type="password" class="regular-text" name="<?php echo esc_attr(self::OPTION_KEY); ?>[server_key]" value="" placeholder="<?php echo !empty($s['server_key']) ? 'Saved - leave blank to keep' : 'sk_...'; ?>" autocomplete="off">
                            <p class="description">Optional: also sends purchases directly from PHP on payment completion (deduplicated with Thank You page using <code>wc-&lt;order_id&gt;</code>).</p>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><label for="pt_sec">Server Signing Secret (optional)</label></th>
                        <td>
                            <input id="pt_sec" type="password" class="regular-text" name="<?php echo esc_attr(self::OPTION_KEY); ?>[server_secret]" value="" placeholder="<?php echo !empty($s['server_secret']) ? 'Saved - leave blank to keep' : ''; ?>" autocomplete="off">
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

    /**
     * Derive missing Meta geo fields (ct/st/zp/country) from a one-line BD
     * address. WooCommerce COD checkouts here collect a single address line,
     * so city/state/postcode are usually empty and Meta match quality loses
     * three fields. Rules: explicit Woo fields always win; postcode is only
     * taken when written in the address or when the named area has a single
     * well-known postcode; ambiguous areas yield city/district only, never a
     * guessed postcode. Returns canonical English values; hashing happens in
     * order_user_data so browser advanced matching and server CAPI agree.
     */
    private function derive_bd_address_fields($order) {
        $country = strtoupper((string) $order->get_billing_country());
        $address = trim($order->get_billing_address_1() . ' ' . $order->get_billing_address_2());
        if ($address === '' && method_exists($order, 'get_shipping_address_1')) {
            $address = trim($order->get_shipping_address_1() . ' ' . $order->get_shipping_address_2());
            if ($country === '') $country = strtoupper((string) $order->get_shipping_country());
        }
        if ($address === '' || ($country !== '' && $country !== 'BD')) {
            return array();
        }
        $hay = ' ' . strtolower(preg_replace('/\s+/', ' ', $address)) . ' ';
        // District => division (Meta "st" is the state equivalent).
        $districts = array(
            'dhaka' => 'dhaka', 'gazipur' => 'dhaka', 'narayanganj' => 'dhaka',
            'narsingdi' => 'dhaka', 'tangail' => 'dhaka', 'kishoreganj' => 'dhaka',
            'manikganj' => 'dhaka', 'munshiganj' => 'dhaka', 'rajbari' => 'dhaka',
            'madaripur' => 'dhaka', 'gopalganj' => 'dhaka', 'faridpur' => 'dhaka',
            'shariatpur' => 'dhaka',
            'chattogram' => 'chattogram', 'chittagong' => 'chattogram',
            'cox\'s bazar' => 'chattogram', 'coxs bazar' => 'chattogram',
            'cumilla' => 'chattogram', 'comilla' => 'chattogram',
            'feni' => 'chattogram', 'brahmanbaria' => 'chattogram',
            'rangamati' => 'chattogram', 'noakhali' => 'chattogram',
            'chandpur' => 'chattogram', 'lakshmipur' => 'chattogram',
            'khagrachhari' => 'chattogram', 'bandarban' => 'chattogram',
            'khulna' => 'khulna', 'jashore' => 'khulna', 'jessore' => 'khulna',
            'satkhira' => 'khulna', 'meherpur' => 'khulna', 'narail' => 'khulna',
            'chuadanga' => 'khulna', 'kushtia' => 'khulna', 'magura' => 'khulna',
            'bagerhat' => 'khulna', 'jhenaidah' => 'khulna',
            'rajshahi' => 'rajshahi', 'sirajganj' => 'rajshahi',
            'pabna' => 'rajshahi', 'bogura' => 'rajshahi', 'bogra' => 'rajshahi',
            'natore' => 'rajshahi', 'joypurhat' => 'rajshahi',
            'chapainawabganj' => 'rajshahi', 'naogaon' => 'rajshahi',
            'barishal' => 'barishal', 'barisal' => 'barishal',
            'jhalokati' => 'barishal', 'patuakhali' => 'barishal',
            'pirojpur' => 'barishal', 'bhola' => 'barishal', 'barguna' => 'barishal',
            'sylhet' => 'sylhet', 'moulvibazar' => 'sylhet',
            'habiganj' => 'sylhet', 'sunamganj' => 'sylhet',
            'rangpur' => 'rangpur', 'panchagarh' => 'rangpur',
            'dinajpur' => 'rangpur', 'lalmonirhat' => 'rangpur',
            'nilphamari' => 'rangpur', 'gaibandha' => 'rangpur',
            'thakurgaon' => 'rangpur', 'kurigram' => 'rangpur',
            'mymensingh' => 'mymensingh', 'sherpur' => 'mymensingh',
            'jamalpur' => 'mymensingh', 'netrokona' => 'mymensingh',
            // Bangla-script district names customers commonly type.
            'ঢাকা' => 'dhaka', 'গাজীপুর' => 'dhaka', 'নারায়ণগঞ্জ' => 'dhaka',
            'চট্টগ্রাম' => 'chattogram', 'কুমিল্লা' => 'chattogram',
            'খুলনা' => 'khulna', 'রাজশাহী' => 'rajshahi',
            'বরিশাল' => 'barishal', 'সিলেট' => 'sylhet',
            'রংপুর' => 'rangpur', 'ময়মনসিংহ' => 'mymensingh',
        );
        // Area/upazila => array(city, district, postcode-or-empty). Postcode
        // only where the area has one dominant code; multi-code areas
        // (Mirpur, Dhanmondi, Mohammadpur...) intentionally leave it empty.
        $areas = array(
            'savar' => array('savar', 'dhaka', '1340'),
            'সাভার' => array('savar', 'dhaka', '1340'),
            'uttara' => array('uttara', 'dhaka', '1230'),
            'gulshan' => array('gulshan', 'dhaka', '1212'),
            'banani' => array('banani', 'dhaka', '1213'),
            'mirpur' => array('mirpur', 'dhaka', ''),
            'dhanmondi' => array('dhanmondi', 'dhaka', ''),
            'mohammadpur' => array('mohammadpur', 'dhaka', ''),
            'badda' => array('badda', 'dhaka', ''),
            'jatrabari' => array('jatrabari', 'dhaka', ''),
            'keraniganj' => array('keraniganj', 'dhaka', ''),
            'tongi' => array('tongi', 'gazipur', '1710'),
            'ashulia' => array('ashulia', 'dhaka', '1341'),
            'hemayetpur' => array('hemayetpur', 'dhaka', ''),
            'narayanganj sadar' => array('narayanganj', 'narayanganj', '1400'),
            'gazipur sadar' => array('gazipur', 'gazipur', '1700'),
            'cumilla sadar' => array('cumilla', 'cumilla', '3500'),
            'comilla sadar' => array('cumilla', 'cumilla', '3500'),
        );
        $out = array();
        $district = '';
        $division = '';
        // Longest names first so "narayanganj sadar" beats "narayanganj".
        $area_names = array_keys($areas);
        usort($area_names, function ($a, $b) { return strlen($b) - strlen($a); });
        foreach ($area_names as $name) {
            if (preg_match('/(?<![a-z])' . preg_quote($name, '/') . '(?![a-z])/u', $hay)) {
                $out['ct'] = $areas[$name][0];
                $district = $areas[$name][1];
                if ($areas[$name][2] !== '') $out['zp'] = $areas[$name][2];
                break;
            }
        }
        if ($district === '') {
            $district_names = array_keys($districts);
            usort($district_names, function ($a, $b) { return strlen($b) - strlen($a); });
            foreach ($district_names as $name) {
                if (preg_match('/(?<![a-z])' . preg_quote($name, '/') . '(?![a-z])/u', $hay)) {
                    $district = $name;
                    $division = $districts[$name];
                    break;
                }
            }
        } elseif (isset($districts[$district])) {
            $division = $districts[$district];
        }
        if (empty($out['ct']) && $district !== '') {
            // Canonical English district as city when no area matched;
            // Bangla-script keys map through their division only if the
            // district itself is not ASCII-safe for Meta hashing.
            $out['ct'] = preg_match('/^[a-z ]+$/', $district) ? $district : $division;
        }
        if ($division !== '') $out['st'] = $division;
        // Explicit postcode in the address beats any area-derived one.
        // Labelled ("post code 1340") or trailing standalone 4-digit token;
        // house/road numbers are excluded by requiring it not be followed
        // by road/house/block words and not be part of a phone number.
        $explicit_zip = '';
        if (preg_match('/(?:post\s*code|postcode|zip)\s*[:\-]?\s*(\d{4})\b/i', $address, $zm)) {
            $explicit_zip = $zm[1];
        } elseif (preg_match('/(?:^|[,\s])(\d{4})\s*$/', trim($address), $zm)) {
            $explicit_zip = $zm[1];
        } elseif (preg_match('/[,\s](\d{4})(?=[,\s]|$)(?!\s*(?:road|rd|house|block|sector|avenue|lane|floor|holding))/i', $address, $zm)
                  && ($district !== '' || !empty($out['ct']))) {
            $explicit_zip = $zm[1];
        }
        if ($explicit_zip !== '' && $explicit_zip[0] !== '0') {
            $out['zp'] = $explicit_zip;
        }
        if (!empty($out) && $country === '') {
            $out['country'] = 'bd';
        }
        return $out;
    }

    private function order_user_data($order) {
        $data = array();
        if ($order->get_billing_email()) $data['em'] = $this->sha256_norm($order->get_billing_email());
        if ($order->get_billing_phone()) $data['ph'] = $this->sha256_norm($order->get_billing_phone(), true, $order->get_billing_country());
        if ($order->get_billing_first_name()) $data['fn'] = $this->sha256_norm($order->get_billing_first_name());
        if ($order->get_billing_last_name()) $data['ln'] = $this->sha256_norm($order->get_billing_last_name());
        if ($order->get_billing_country()) $data['country'] = $this->sha256_norm($order->get_billing_country(), false, '', true);
        if ($order->get_billing_state()) $data['st'] = $this->sha256_norm($order->get_billing_state(), false, '', true);
        if ($order->get_billing_city()) $data['ct'] = $this->sha256_norm($order->get_billing_city(), false, '', true);
        if ($order->get_billing_postcode()) $data['zp'] = $this->sha256_norm($order->get_billing_postcode(), false, '', true);
        // Fill only what Woo left empty, derived from the one-line address.
        // Same function feeds browser advanced matching and server purchase,
        // so both sides hash identical ct/st/zp values.
        if (empty($data['ct']) || empty($data['st']) || empty($data['zp']) || empty($data['country'])) {
            foreach ($this->derive_bd_address_fields($order) as $field => $value) {
                if (empty($data[$field]) && $value !== '') {
                    $data[$field] = $this->sha256_norm($value, false, '', true);
                }
            }
        }
        if ($order->get_customer_id()) $data['external_id'] = $this->sha256_norm((string) $order->get_customer_id());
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
            $adv_match['external_id'] = $this->sha256_norm((string) $u->ID);
            $cust = new WC_Customer($u->ID);
            if ($cust && $cust->get_billing_phone()) {
                $adv_match['ph'] = $this->sha256_norm($cust->get_billing_phone(), true, $cust->get_billing_country());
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
        <?php if (!empty($adv_match['em']) || !empty($adv_match['ph'])) : ?>
        <script data-no-optimize="1" data-cfasync="false" nowprocket>
        try {
          <?php if (!empty($adv_match['em'])) : ?>localStorage.setItem('pt_em', <?php echo wp_json_encode($adv_match['em']); ?>);<?php endif; ?>
          <?php if (!empty($adv_match['ph'])) : ?>localStorage.setItem('pt_ph', <?php echo wp_json_encode($adv_match['ph']); ?>);<?php endif; ?>
        } catch (e) {}
        </script>
        <?php endif; ?>
        <script src="<?php echo esc_url($sdk_url); ?>" data-no-optimize="1" data-cfasync="false" nowprocket></script>
        <script data-no-optimize="1" data-cfasync="false" nowprocket>
        (function () {
            // Attribution + identity capture. Runs in head, but GTM/Meta load
            // async and consent may delay _ga/_fbp, so identity is re-read
            // delayed and again at checkout submit. First touch is never
            // stuck on a signal-less Direct visit, and a Direct visit never
            // overwrites a signal last touch (UTM-stripped defect).
            var secureFlag = window.location.protocol === 'https:' ? '; Secure' : '';
            function readCookie(name) {
                var m = document.cookie.match(new RegExp('(?:^|; )' + name + '=([^;]*)'));
                if (!m) return '';
                try { return decodeURIComponent(m[1]); } catch (e) { return m[1]; }
            }
            function writeCookie(name, value, maxAge) {
                document.cookie = name + '=' + encodeURIComponent(value) + '; path=/; max-age=' + maxAge + '; SameSite=Lax' + secureFlag;
            }
            function lsGet(k) { try { return window.localStorage ? localStorage.getItem(k) : null; } catch (e) { return null; } }
            function lsSet(k, v) { try { if (window.localStorage) localStorage.setItem(k, v); } catch (e) {} }
            function parseJson(raw) { try { var o = JSON.parse(raw || ''); return (o && typeof o === 'object') ? o : {}; } catch (e) { return {}; } }
            function hasSignal(t) {
                return !!(t && (t.referrer || t.utm_source || t.utm_medium || t.utm_campaign || t.fbclid || t.gclid || t.ttclid || t.msclkid || t.gbraid || t.wbraid || t.srsltid));
            }
            function readIds() {
                var ids = {};
                var ga = readCookie('_ga').split('.');
                if (ga.length >= 4 && /^\d+$/.test(ga[2]) && /^\d+$/.test(ga[3])) ids.ga_cid = ga[2] + '.' + ga[3];
                var re = /(?:^|; )_ga_[A-Z0-9]+=([^;]*)/g, m, best = 0;
                while ((m = re.exec(document.cookie)) !== null) {
                    var gs = m[1]; try { gs = decodeURIComponent(gs); } catch (e) {}
                    var gm = gs.match(/^GS[12]\.\d+\.(\d+)\./) || gs.match(/(?:^|\.)s(\d+)/);
                    if (gm) best = Math.max(best, parseInt(gm[1], 10) || 0);
                }
                if (best > 0) ids.ga_sid = String(best);
                var fbp = readCookie('_fbp'); if (/^fb\.\d+\.\d+\./.test(fbp)) ids.fbp = fbp;
                var fbc = readCookie('_fbc'); if (/^fb\.\d+\.\d+\./.test(fbc)) ids.fbc = fbc;
                var pt = readCookie('_pt_id'); if (pt) ids.pt_id = pt;
                return ids;
            }
            function persistIds() {
                try {
                    var prev = parseJson(readCookie('_pt_ids') || lsGet('_pt_ids') || '');
                    var ids = readIds();
                    for (var k in prev) { if (!ids[k] && prev[k]) ids[k] = prev[k]; }
                    var raw = JSON.stringify(ids);
                    writeCookie('_pt_ids', raw, 2592000);
                    lsSet('_pt_ids', raw);
                    return ids;
                } catch (e) { return {}; }
            }
            function fillCheckoutFields() {
                try {
                    var ids = persistIds();
                    var map = { pt_ga_cid: ids.ga_cid, pt_ga_sid: ids.ga_sid, pt_fbp: ids.fbp, pt_fbc: ids.fbc, pt_id: ids.pt_id,
                                pt_attr: readCookie('_pt_attr') || lsGet('_pt_attr') || '' };
                    for (var id in map) {
                        var el = document.getElementById(id);
                        if (el && map[id]) el.value = map[id];
                    }
                } catch (e) {}
            }
            try {
                var attr = parseJson(readCookie('_pt_attr') || '');
                var lsAttr = parseJson(lsGet('_pt_attr') || '');
                // Cookie truncated/blocked on some paths: localStorage is the
                // backup; prefer whichever copy carries a signal touch.
                if (!hasSignal(attr.last) && hasSignal(lsAttr.last)) attr = lsAttr;
                if (!hasSignal(attr.first) && hasSignal(lsAttr.first)) attr.first = lsAttr.first;
                var q = new URLSearchParams(window.location.search || '');
                var touch = { landing: (window.location.pathname || '/') + (window.location.search || '').slice(0, 200) };
                ['utm_source','utm_medium','utm_campaign','utm_content','utm_term','fbclid','gclid','ttclid','msclkid','gbraid','wbraid','srsltid'].forEach(function (k) {
                    var v = q.get(k);
                    if (v) touch[k] = v.slice(0, 200);
                });
                var ref = document.referrer || '';
                if (ref) {
                    try {
                        var curHost = (window.location.hostname || '').replace(/^www\./, '');
                        var refHost = ref.indexOf('android-app://') === 0
                            ? (ref.slice(14).split('/')[0] || '')
                            : new URL(ref).hostname.replace(/^www\./, '');
                        if (refHost && refHost !== curHost) touch.referrer = ref.slice(0, 300);
                    } catch (e) {}
                }
                var sbjsRead = function (name) {
                    var raw = readCookie(name);
                    if (!raw) return {};
                    var res = {};
                    raw.split('|||').forEach(function (part) {
                        var idx = part.indexOf('=');
                        if (idx > 0) {
                            var k = part.slice(0, idx), v = part.slice(idx + 1);
                            if (v && v !== '(none)' && v !== '(direct)' && v !== '(not set)') res[k] = v;
                        }
                    });
                    return res;
                };
                if (!hasSignal(touch)) {
                    var sc = sbjsRead('sbjs_current');
                    if (sc.typ && sc.typ !== 'typein') {
                        touch.sbjs_type = sc.typ;
                        if (sc.src) touch.utm_source = sc.src;
                        if (sc.mdm) touch.utm_medium = sc.mdm;
                        if (sc.cmp) touch.utm_campaign = sc.cmp;
                        var sa = sbjsRead('sbjs_current_add');
                        if (sa.rf) touch.referrer = sa.rf.slice(0, 300);
                    }
                }
                var signal = hasSignal(touch);
                if (!attr.first || (!hasSignal(attr.first) && signal)) attr.first = touch;
                if (!attr.last || signal) attr.last = touch;
                var sbjsPgs = parseInt(sbjsRead('sbjs_session').pgs || 0, 10) || 0;
                attr.pv = Math.max((parseInt(attr.pv || 0, 10) || 0) + 1, sbjsPgs);
                var pages = Array.isArray(attr.pages) ? attr.pages : [];
                var curPath = (window.location.pathname || '/').slice(0, 120);
                if (!pages.length || pages[pages.length - 1] !== curPath) {
                    pages.push(curPath);
                    if (pages.length > 5) pages = pages.slice(pages.length - 5);
                }
                attr.pages = pages;
                var attrRaw = JSON.stringify(attr);
                writeCookie('_pt_attr', attrRaw, 2592000);
                lsSet('_pt_attr', attrRaw);
            } catch (e) {}
            persistIds();
            // GTM/Meta/consent may set _ga/_fbp after head runs.
            setTimeout(persistIds, 1500);
            setTimeout(persistIds, 4000);
            document.addEventListener('DOMContentLoaded', fillCheckoutFields);
            document.addEventListener('submit', fillCheckoutFields, true);
            document.addEventListener('visibilitychange', function () {
                if (document.visibilityState === 'hidden') persistIds();
            });
        })();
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

    private function sha256_norm($val, $is_phone = false, $country = '', $geo = false) {
        $val = trim((string) $val);
        if ($val === '') return '';
        if (preg_match('/^[0-9a-f]{64}$/i', $val)) return strtolower($val);
        if ($is_phone) {
            $digits = preg_replace('/[^0-9]/', '', $val);
            if ($digits === '') return '';
            if (strlen($digits) === 11 && strpos($digits, '01') === 0 && (strtoupper((string)$country) === 'BD' || $country === '')) {
                $digits = '880' . substr($digits, 1);
            } else {
                $digits = ltrim($digits, '0');
            }
            $val = $digits;
        } elseif ($geo) {
            $val = preg_replace('/[^a-z0-9]/', '', strtolower($val));
        } elseif (strpos($val, '@') !== false) {
            $val = strtolower($val);
        } else {
            $val = preg_replace('/\s+/', ' ', trim(preg_replace('/[^\p{L}\p{N} ]/u', '', strtolower($val))));
        }
        return $val === '' ? '' : hash('sha256', $val);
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
                $pid_or_sku = $this->get_catalog_id($product);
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
            if ($order && $this->is_test_order($order)) {
                $order = false;
            }
            if ($order && !$order->get_meta('_pt_browser_purchase_sent')) {
                // Server-side once-only guard: order-received reloads must not
                // refire browser Purchase (localStorage alone proved unreliable
                // with delayed JS). Server Purchase is sent separately.
                $order->update_meta_data('_pt_browser_purchase_sent', time());
                $order->save();
                $items = array();
                $contents = array();
                $ids = array();
                $num_items = 0;
                foreach ($order->get_items() as $item) {
                    $prod = $item->get_product();
                    $sku_or_id = $this->get_catalog_id($prod, $item->get_variation_id() ?: $item->get_product_id());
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
                    'shipping'    => (float) $order->get_shipping_total(),
                    'tax'         => (float) $order->get_total_tax(),
                    'coupon'      => implode(',', $order->get_coupon_codes()),
                    'user_id'     => $order->get_customer_id() ? (string) $order->get_customer_id() : '',
                ), $this->order_user_data($order));

                $events_to_fire[] = array('name' => 'purchase', 'meta' => 'Purchase', 'props' => $props);
            } elseif (function_exists('is_checkout') && is_checkout() && !(function_exists('is_order_received_page') && is_order_received_page()) && !(function_exists('is_checkout_pay_page') && is_checkout_pay_page()) && WC()->cart && !WC()->cart->is_empty()) {
            $items = array();
            $ids = array();
            $num_items = 0;
            foreach (WC()->cart->get_cart() as $cart_item) {
                $prod = $cart_item['data'];
                if ($prod) {
                    $cid = $this->get_catalog_id($prod, isset($cart_item['variation_id']) && $cart_item['variation_id'] ? $cart_item['variation_id'] : $cart_item['product_id']);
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
        <span class="pt-atc-data" style="display:none"></span>
        <script data-no-optimize="1" data-cfasync="false" nowprocket>
        (function () {
            if (!window.pytracking) return;
            var metaDedupe = <?php echo $meta_dedupe ? 'true' : 'false'; ?>;
            var queued = <?php echo wp_json_encode($events_to_fire); ?>;
            function toFbProps(p) {
                var fbProps = {};
                if (!p) return fbProps;
                if (p.value !== undefined) fbProps.value = p.value;
                if (p.currency) fbProps.currency = p.currency;
                if (p.content_ids) fbProps.content_ids = p.content_ids;
                if (p.content_type) fbProps.content_type = p.content_type;
                if (p.contents) fbProps.contents = p.contents;
                if (p.num_items !== undefined) fbProps.num_items = p.num_items;
                if (p.content_name) fbProps.content_name = p.content_name;
                return fbProps;
            }
            function readAjaxFragment(fragments) {
                try {
                    var html = fragments && fragments['span.pt-atc-data'];
                    if (!html) return null;
                    var tmp = document.createElement('div');
                    tmp.innerHTML = html;
                    var el = tmp.querySelector('[data-pt-atc]');
                    return el ? JSON.parse(el.getAttribute('data-pt-atc')) : null;
                } catch (err) {
                    return null;
                }
            }
            queued.forEach(function (ev) {
                if (ev.name === 'purchase' && ev.props && ev.props.event_id) {
                    var seenKey = 'pt_sent_' + ev.props.event_id;
                    window.__ptSent = window.__ptSent || {};
                    if (window.__ptSent[seenKey]) return;
                    try {
                        if (window.localStorage && localStorage.getItem(seenKey)) return;
                        if (window.localStorage) localStorage.setItem(seenKey, '1');
                    } catch (err) {}
                    window.__ptSent[seenKey] = 1;
                }
                var eid = window.pytracking.track(ev.name, ev.props);
                var fbReady = typeof window.fbq === 'function';
                if (metaDedupe && fbReady && eid) {
                    window.fbq('track', ev.meta, toFbProps(ev.props), { eventID: eid });
                }
                if (window._ptDebug && window.console) {
                    console.log('[pytracking-wc]', ev.meta, { eventID: eid, fbqFired: metaDedupe && fbReady && !!eid });
                }
            });

            if (window.jQuery) {
                window.jQuery(document.body).on('added_to_cart', function (e, fragments, hash, button) {
                    var props = readAjaxFragment(fragments);
                    if (!props) {
                        var currency = <?php echo wp_json_encode(get_woocommerce_currency()); ?>;
                        var cid = button && (button.data('ptSku') || button.data('product_id')) ? String(button.data('ptSku') || button.data('product_id')) : '';
                        var qty = button && button.data('quantity') ? Math.max(1, parseInt(button.data('quantity'), 10) || 1) : 1;
                        var price = button && button.data('ptPrice') !== undefined ? parseFloat(button.data('ptPrice')) : NaN;
                        var pname = button && button.data('ptName') ? String(button.data('ptName')) : '';
                        props = { currency: currency, content_type: 'product', quantity: qty, num_items: qty };
                        if (cid) props.content_ids = [cid];
                        if (pname) props.content_name = pname;
                        if (!isNaN(price)) {
                            props.value = Math.round(price * qty * 100) / 100;
                            if (cid) {
                                props.contents = [{ id: cid, quantity: qty, item_price: price }];
                                props.items = [{ item_id: cid, item_name: pname || cid, quantity: qty, price: price }];
                            }
                        }
                    }
                    var eid = window.pytracking.addToCart(props);
                    var fbReady = typeof window.fbq === 'function';
                    if (metaDedupe && fbReady && eid) {
                        window.fbq('track', 'AddToCart', toFbProps(props), { eventID: eid });
                    }
                    if (window._ptDebug && window.console) {
                        console.log('[pytracking-wc] AddToCart', { eventID: eid, fbqFired: metaDedupe && fbReady && !!eid, props: props });
                    }
                });
            }
        })();
        </script>
        <?php
    }

    private function is_test_order($order) {
        // Manual/admin orders and explicitly flagged test orders must not
        // train Meta or pollute GA4 revenue. Storefront test checkouts can
        // opt out per order with the _pt_test_order meta or this filter.
        if ($order->get_meta('_pt_test_order')) {
            return true;
        }
        $created_via = method_exists($order, 'get_created_via') ? (string) $order->get_created_via() : '';
        $is_test = in_array($created_via, array('admin', 'manual'), true);
        return (bool) apply_filters('pytracking_is_test_order', $is_test, $order);
    }

    public function send_delivered_purchase($order_id) {
        // Hybrid COD: Purchase fires at order for optimization volume;
        // delivered_purchase fires once on Completed for clean reporting /
        // future optimization once volume allows.
        $this->send_server_purchase($order_id, true);
    }

    public function send_server_purchase($order_id, $delivered = false) {
        $s = self::settings();
        if (empty($s['server_url']) || empty($s['server_key']) || empty($s['server_secret'])) {
            return;
        }
        $order = wc_get_order($order_id);
        if (!$order || $order->get_meta($delivered ? '_pt_delivered_sent' : '_pytracking_sent')) {
            return;
        }
        if ($this->is_test_order($order)) {
            return;
        }
        $user_data = $this->order_user_data($order);
        $pt_id   = $order->get_meta('_pt_id');
        $ga_cid  = $order->get_meta('_pt_ga_cid');
        $ga_sid  = $order->get_meta('_pt_ga_sid');
        $fbp     = $order->get_meta('_pt_fbp');
        $fbc     = $order->get_meta('_pt_fbc');
        $gclid   = $order->get_meta('_pt_gclid');
        $ttclid  = $order->get_meta('_pt_ttclid');
        $ua      = $order->get_meta('_pt_ua');
        $ip      = $order->get_meta('_pt_ip');
        $landing = $order->get_meta('_pt_landing');
        $ref_url = $order->get_meta('_pt_referrer');
        $ch      = $order->get_meta('_pt_channel');
        if ($pt_id) $user_data['client_id'] = $pt_id;
        if ($ga_cid) $user_data['ga_client_id'] = $ga_cid;
        if ($ga_sid) $user_data['ga_session_id'] = $ga_sid;
        if ($fbp) $user_data['fbp'] = $fbp;
        if ($fbc) $user_data['fbc'] = $fbc;
        $fbclid = $order->get_meta('_pt_fbclid');
        if ($fbclid && !$fbc) $user_data['fbclid'] = $fbclid;
        if ($gclid) $user_data['gclid'] = $gclid;
        if ($ttclid) $user_data['ttclid'] = $ttclid;
        if ($ua) $user_data['client_user_agent'] = $ua;

        $items = array();
        $contents = array();
        $ids = array();
        foreach ($order->get_items() as $item) {
            $prod = $item->get_product();
            $cid = $this->get_catalog_id($prod, $item->get_variation_id() ?: $item->get_product_id());
            $qty = max(1, (int) $item->get_quantity());
            $unit_price = (float) $order->get_item_total($item, false, false);
            $ids[] = $cid;
            $contents[] = array(
                'id'         => $cid,
                'quantity'   => $qty,
                'item_price' => $unit_price,
            );
            $items[] = array(
                'item_id'   => $cid,
                'item_name' => $item->get_name(),
                'quantity'  => $qty,
                'price'     => $unit_price,
            );
        }

        $source_obj = array(
            'url' => $landing ? (strpos($landing, 'http') === 0 ? $landing : home_url($landing)) : $order->get_checkout_order_received_url(),
        );
        if ($ref_url) {
            $source_obj['referrer'] = $ref_url;
        }
        $custom_data = array(
            'order_id'     => (string) $order->get_order_number(),
            'transaction_id' => (string) $order->get_id(),
            'value'        => (float) $order->get_total(),
            'currency'     => $order->get_currency(),
            'content_ids'  => $ids,
            'content_type' => 'product',
            'contents'     => $contents,
            'items'        => $items,
            'shipping'     => (float) $order->get_shipping_total(),
            'tax'          => (float) $order->get_total_tax(),
            'coupon'       => implode(',', $order->get_coupon_codes()),
            'user_id'      => $order->get_customer_id() ? (string) $order->get_customer_id() : '',
        );
        if ($ch && $ch !== 'Direct') {
            $custom_data['traffic_source'] = $ch;
        }
        foreach (array('utm_source', 'utm_medium', 'utm_campaign', 'utm_content', 'utm_term') as $utm_key) {
            $utm_val = $order->get_meta('_pt_' . $utm_key);
            if ($utm_val) {
                $custom_data[$utm_key] = $utm_val;
            }
        }

        $body_data = array(
            'wk'         => $s['server_key'],
            'event_id'   => 'wc-' . $order->get_id() . ($delivered ? '-delivered' : ''),
            'name'       => $delivered ? 'delivered_purchase' : 'purchase',
            'event_time' => time(),
            'consent_state' => 1,
            'user_data'  => $user_data,
            'custom_data'=> $custom_data,
            'source'     => $source_obj,
        );
        if ($ip) {
            $body_data['client_ip'] = $ip;
        }
        $payload = wp_json_encode($body_data);

        $ts = (string) time();
        $sig = hash_hmac('sha256', $ts . '.' . $payload, $s['server_secret']);
        $endpoint = $s['server_url'] . (!empty($s['stealth_mode']) ? '/c/ev' : '/api/v2/ev');

        $response = wp_remote_post($endpoint, array(
            'timeout'  => 5,
            'blocking' => true,
            'headers'  => array(
                'Content-Type'   => 'application/json',
                'X-PT-Timestamp' => $ts,
                'X-PT-Signature' => $sig,
            ),
            'body' => $payload,
        ));
        if (is_wp_error($response)) return;
        $code = (int) wp_remote_retrieve_response_code($response);
        if ($code < 200 || $code >= 300) return;
        $order->update_meta_data($delivered ? '_pt_delivered_sent' : '_pytracking_sent', 1);
        $order->save_meta_data();
    }
}

new Pytracking_WooCommerce();

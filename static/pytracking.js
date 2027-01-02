/* SPDX-License-Identifier: Apache-2.0 */
/*!
 * pytracking browser SDK.
 * Vanilla JS, zero dependencies. Posts events to {url} with client-side PII
 * hashing, click-ID capture, and optional GTM dataLayer push for deduplication.
 */
(function (window, document) {
  "use strict";

  var MAX_BODY = 16000;
  var config = {
    url: "",
    writeKey: "",
    debug: false,
    consent: null,
    consentSignals: null,
    autoPageView: true,
    dataLayer: false
  };
  var queue = [];

  function log() {
    if (config.debug && window.console && console.log) {
      console.log.apply(console, ["[pytracking]"].concat([].slice.call(arguments)));
    }
  }

  function uuid() {
    if (window.crypto && crypto.randomUUID) {
      try { return crypto.randomUUID().replace(/-/g, ""); } catch (e) {}
    }
    var out = "";
    for (var i = 0; i < 32; i++) out += Math.floor(Math.random() * 16).toString(16);
    return out;
  }

  function cookie(name) {
    if (!document.cookie) return undefined;
    var m = document.cookie.match(new RegExp("(?:^|; )" + name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "=([^;]*)"));
    if (!m) return undefined;
    try { return decodeURIComponent(m[1]); } catch (e) { return m[1]; }
  }

  function clip(v, max) {
    if (v === undefined || v === null || v === "") return undefined;
    var s = String(v);
    return s.length > max ? s.slice(0, max) : s;
  }

  function isHex64(v) {
    return typeof v === "string" && /^[0-9a-f]{64}$/i.test(v);
  }

  function normalizeText(v) {
    return String(v).trim().toLowerCase().replace(/\s+/g, " ");
  }
  function normalizeName(v) {
    return normalizeText(v).replace(/[^\p{L}\p{N} ]/gu, "").replace(/\s+/g, " ").trim();
  }
  function normalizeGeo(v) {
    return normalizeText(v).replace(/[^a-z0-9]/g, "");
  }
  function normalizePhone(v) {
    var digits = String(v).replace(/[^0-9]/g, "");
    if (!digits) return "";
    if (digits.length === 11 && digits.indexOf("01") === 0) return "880" + digits.slice(1);
    return digits.replace(/^0+/, "");
  }

  function sha256(value) {
    if (isHex64(value)) return Promise.resolve(value.toLowerCase());
    var subtle = window.crypto && window.crypto.subtle;
    if (!subtle || !window.TextEncoder) {
      log("crypto.subtle unavailable; skipping hash");
      return Promise.resolve(undefined);
    }
    var bytes = new TextEncoder().encode(value);
    return subtle.digest("SHA-256", bytes).then(
      function (buf) {
        var view = new Uint8Array(buf), hex = "";
        for (var i = 0; i < view.length; i++) hex += ("0" + view[i].toString(16)).slice(-2);
        return hex;
      },
      function () { return undefined; }
    );
  }

  function queryParam(name) {
    try {
      return new URLSearchParams((window.location && window.location.search) || "").get(name) || undefined;
    } catch (e) {
      return undefined;
    }
  }

  var USER_KEYS = {
    email: 1, em: 1, phone: 1, ph: 1, first_name: 1, fn: 1, last_name: 1, ln: 1,
    country: 1, city: 1, ct: 1, state: 1, st: 1, zip: 1, zp: 1, external_id: 1, user_id: 1, event_id: 1
  };

  function basePayload(name, props) {
    props = props || {};
    var userData = {
      fbp: cookie("_fbp"),
      fbc: cookie("_fbc"),
      client_user_agent: clip(window.navigator && window.navigator.userAgent, 255)
    };
    var fbclid = queryParam("fbclid"), gclid = queryParam("gclid"), ttclid = queryParam("ttclid");
    if (fbclid) userData.fbclid = clip(fbclid, 200);
    if (gclid) userData.gclid = clip(gclid, 200);
    if (ttclid) userData.ttclid = clip(ttclid, 200);
    var identity = cookie("_pt_id");
    if (!identity) {
      identity = uuid();
      try {
        document.cookie = "_pt_id=" + identity + "; max-age=63072000; path=/; SameSite=Lax" +
          (window.location.protocol === "https:" ? "; Secure" : "");
      } catch (e) {}
    }
    userData.client_id = identity;
    if (!props.external_id && !props.user_id) userData.external_id = identity;
    try {
      var knownEm = window.localStorage && localStorage.getItem("pt_em");
      var knownPh = window.localStorage && localStorage.getItem("pt_ph");
      if (isHex64(knownEm)) userData.em = knownEm.toLowerCase();
      if (isHex64(knownPh)) userData.ph = knownPh.toLowerCase();
    } catch (e) {}
    var gaCookie = cookie("_ga");
    if (gaCookie) {
      var gaParts = gaCookie.split(".");
      if (gaParts.length >= 4 && /^\d+$/.test(gaParts[2]) && /^\d+$/.test(gaParts[3])) {
        userData.ga_client_id = gaParts[2] + "." + gaParts[3];
      }
    }
    if (document.cookie) {
      // Several GA4 streams can each leave a _ga_<id> cookie; keep the
      // newest session instead of whichever cookie comes first.
      var gaSessRe = /(?:^|; )_ga_[A-Z0-9]+=([^;]*)/g, gaSessMatch, bestGaSid = 0;
      while ((gaSessMatch = gaSessRe.exec(document.cookie)) !== null) {
        var gs = decodeURIComponent(gaSessMatch[1]);
        var gsDot = gs.match(/^GS[12]\.\d+\.(\d+)\./) || gs.match(/(?:^|\.)s(\d+)/);
        if (gsDot && gsDot[1]) bestGaSid = Math.max(bestGaSid, parseInt(gsDot[1], 10) || 0);
      }
      if (bestGaSid > 0) userData.ga_session_id = String(bestGaSid);
    }

    if (props.country) userData.country = clip(String(props.country).toLowerCase(), 16);
    if (props.city || props.ct) userData.ct = clip(String(props.city || props.ct).toLowerCase(), 64);
    if (props.state || props.st) userData.st = clip(String(props.state || props.st).toLowerCase(), 64);
    if (props.zip || props.zp) userData.zp = clip(String(props.zip || props.zp).toLowerCase(), 32);
    if (props.external_id || props.user_id) userData.external_id = clip(props.external_id || props.user_id, 128);
    if (props.em || props.email) userData.em = clip(props.em || props.email, 128);
    if (props.ph || props.phone) userData.ph = clip(props.ph || props.phone, 64);

    var custom = {};
    for (var key in props) {
      if (Object.prototype.hasOwnProperty.call(props, key) && !USER_KEYS[key]) {
        custom[key] = props[key];
      }
    }

    return {
      payload: {
        event_id: clip(props.event_id, 64) || uuid(),
        name: name,
        event_time: Math.floor(Date.now() / 1000),
        user_data: userData,
        custom_data: custom,
        source: {
          url: clip(window.location && window.location.href, 500),
          referrer: clip(document.referrer, 500)
        }
      },
      email: props.email || props.em,
      phone: props.phone || props.ph,
      fn: props.first_name || props.fn,
      ln: props.last_name || props.ln
    };
  }

  function removeItem(item) {
    var i = queue.indexOf(item);
    if (i !== -1) queue.splice(i, 1);
  }

  function beacon(item) {
    var nav = window.navigator;
    if (!nav || !nav.sendBeacon) return false;
    try {
      if (nav.sendBeacon(config.url, new Blob([item.body], { type: "text/plain;charset=UTF-8" }))) {
        removeItem(item); return true;
      }
    } catch (e) {}
    try {
      if (nav.sendBeacon(config.url, item.body)) {
        removeItem(item); return true;
      }
    } catch (e) {}
    return false;
  }

  function deliver(item) {
    if (!window.fetch) { beacon(item); return; }
    try {
      fetch(config.url, {
        method: "POST",
        body: item.body,
        keepalive: true,
        credentials: "include",
        headers: { "Content-Type": "text/plain;charset=UTF-8" }
      }).then(
        function () { removeItem(item); log("sent", item.body.length, "bytes"); },
        function (err) { log("send failed", err && err.message); }
      );
    } catch (err) { log("fetch threw", err && err.message); }
  }

  function flushBeacons() {
    var pending = queue.slice();
    for (var i = 0; i < pending.length; i++) {
      if (!beacon(pending[i])) deliver(pending[i]);
    }
  }

  function enqueue(payload) {
    var body = JSON.stringify(payload);
    if (body.length > MAX_BODY) {
      log("event dropped: exceeds 16KB limit", body.length);
      return;
    }
    var item = { body: body };
    queue.push(item);
    if (document.visibilityState !== "hidden") deliver(item);
  }

  function pushDataLayer(name, payload) {
    if (!config.dataLayer) return;
    window.dataLayer = window.dataLayer || [];
    if (payload.custom_data && (payload.custom_data.items || payload.custom_data.value !== undefined)) {
      window.dataLayer.push({ ecommerce: null });
    }
    var ga4Name = name === "checkout" ? "begin_checkout" : name;
    var custom = payload.custom_data || {};
    var entry = {
      event: "pt_" + name,
      pt_event_id: payload.event_id,
      pt_ga4_event: ga4Name,
      pt_value: custom.value,
      pt_currency: custom.currency,
      pt_items: custom.items,
      pt_transaction_id: custom.transaction_id || custom.order_id,
      pt_user_id: custom.user_id || (payload.user_data && payload.user_data.external_id),
      ecommerce: payload.custom_data
    };
    window.dataLayer.push(entry);
    if (name === "checkout") {
      var alias = {}; for (var k in entry) alias[k] = entry[k];
      alias.event = "pt_begin_checkout";
      window.dataLayer.push(alias);
    }
  }

  function hashField(jobs, rawVal, normalizer, target, key) {
    if (!rawVal) return;
    if (isHex64(rawVal)) { target[key] = rawVal.toLowerCase(); return; }
    var norm = normalizer(rawVal);
    if (!norm) return;
    jobs.push(sha256(norm).then(function (h) { if (h) target[key] = h; }));
  }

  function track(name, props) {
    if (!config.url || !config.writeKey) {
      log("init() must be called before track()");
      return undefined;
    }
    if (typeof name !== "string" || !name) return undefined;

    var built = basePayload(name, props);
    var payload = built.payload;
    if (config.consent !== null && config.consent !== undefined) payload.consent_state = config.consent;
    if (config.consentSignals) payload.consent = config.consentSignals;
    payload.wk = config.writeKey;

    pushDataLayer(name, payload);

    var jobs = [];
    hashField(jobs, built.email, normalizeText, payload.user_data, "em");
    hashField(jobs, built.phone, normalizePhone, payload.user_data, "ph");
    hashField(jobs, built.fn, normalizeName, payload.user_data, "fn");
    hashField(jobs, built.ln, normalizeName, payload.user_data, "ln");
    ["country", "ct", "st", "zp", "external_id"].forEach(function (key) {
      if (payload.user_data[key]) hashField(jobs, payload.user_data[key], key === "external_id" ? normalizeText : normalizeGeo, payload.user_data, key);
    });

    if (!jobs.length) enqueue(payload);
    else Promise.all(jobs).then(function () { enqueue(payload); });
    return payload.event_id;
  }

  var api = {
    init: function (options) {
      options = options || {};
      if (options.url) config.url = String(options.url);
      if (options.writeKey) config.writeKey = String(options.writeKey);
      config.debug = !!options.debug;
      config.autoPageView = options.autoPageView !== false;
      config.dataLayer = !!options.dataLayer;
      config.consent = options.consent === undefined ? null : options.consent;
      config.consentSignals = options.consentSignals || null;
      config._ready = !!(config.url && config.writeKey);
      log("initialized", config.url, "autoPageView=" + config.autoPageView);
      if (config._ready && config.autoPageView) track("page_view", options.pageProps || {});
      return api;
    },
    track: track,
    pageView: function (props) { return track("page_view", props); },
    viewItem: function (props) { return track("view_item", props); },
    addToCart: function (props) { return track("add_to_cart", props); },
    checkout: function (props) { return track("checkout", props); },
    purchase: function (props) { return track("purchase", props); },
    config: config
  };

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "hidden") flushBeacons();
  });
  window.addEventListener("pagehide", flushBeacons);

  window.pytracking = api;
})(window, document);

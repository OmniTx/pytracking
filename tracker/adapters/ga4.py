# SPDX-License-Identifier: Apache-2.0
"""GA4 Measurement Protocol adapter."""

import re
import time
import urllib.parse

from .base import (
    Adapter,
    client_ip,
    client_user_agent,
    consent_denied,
    custom_data,
    event_time,
    post_json,
    source,
    user_data,
)

MEASUREMENT_URL = "https://www.google-analytics.com/mp/collect"

# GA4 uses ``begin_checkout`` where our SDK/WooCommerce plugin uses ``checkout``.
GA4_EVENT_NAMES = {
    "checkout": "begin_checkout",
}
_META_ONLY_PARAMS = frozenset(["content_ids", "content_type", "contents", "content_name", "num_items"])
# Internal pytracking fields: useful in our own store, noise (or worse,
# misattribution) as GA4 event parameters.
_INTERNAL_PARAMS = frozenset([
    "order_id", "traffic_source", "user_id", "test",
    "utm_source", "utm_medium", "utm_campaign", "utm_content", "utm_term",
])
_GA_CLIENT_ID = re.compile(r"^\d+\.\d+$")


class GA4Adapter(Adapter):
    type = "ga4"

    def __init__(self, config=None, timeout=10):
        super().__init__(config, timeout)
        self.measurement_id = str(self.config.get("measurement_id") or "")
        self.api_secret = str(self.config.get("api_secret") or "")
        self.debug_mode = str(self.config.get("debug_mode") or "").strip().lower() in ("1", "true", "yes", "on")

    def endpoint(self):
        # The Measurement Protocol requires the secret in the query string.
        # Keep this URL out of logs and error text.
        query = urllib.parse.urlencode(
            {"measurement_id": self.measurement_id, "api_secret": self.api_secret}
        )
        return "{0}?{1}".format(MEASUREMENT_URL, query)

    def map(self, event):
        # Consent Mode v2: analytics_storage governs whether Google may store
        # analytics state, so a denied signal withholds the event here.
        if consent_denied(event, "analytics_storage"):
            return None
        data = user_data(event)
        # Only a real GA client_id (from the _ga cookie / gtag) can join the
        # buyer's GA4 session. Falling back to our own _pt_id invents a user
        # GA4 has never seen: the purchase lands as "(unassigned imported)"
        # with no source/medium. Withhold the GA4 copy instead; Meta and
        # other destinations still receive the event.
        client_id = str(data.get("ga_client_id") or "")
        if not _GA_CLIENT_ID.match(client_id):
            return None
        raw_custom = custom_data(event)
        params = {k: v for k, v in raw_custom.items()
                  if k not in _META_ONLY_PARAMS and k not in _INTERNAL_PARAMS}
        if "order_id" in raw_custom and "transaction_id" not in params:
            params["transaction_id"] = str(raw_custom["order_id"])
        if "items" not in params:
            if isinstance(raw_custom.get("contents"), list) and raw_custom["contents"]:
                params["items"] = [
                    {
                        "item_id": str(c.get("id") or ""),
                        "quantity": int(c.get("quantity") or 1),
                        **({"price": c["item_price"]} if c.get("item_price") is not None else {}),
                    }
                    for c in raw_custom["contents"]
                    if isinstance(c, dict) and c.get("id")
                ]
            elif isinstance(raw_custom.get("content_ids"), list) and raw_custom["content_ids"]:
                params["items"] = [
                    {
                        "item_id": str(cid),
                        **({"item_name": str(raw_custom["content_name"])} if raw_custom.get("content_name") else {}),
                        "quantity": int(raw_custom.get("quantity") or 1),
                    }
                    for cid in raw_custom["content_ids"]
                    if cid
                ]
        src = source(event)
        if src.get("url") and "page_location" not in params:
            params["page_location"] = src["url"]
        if src.get("referrer") and "page_referrer" not in params:
            params["page_referrer"] = src["referrer"]
        params["event_id"] = event["event_id"]
        for dst, srcs in (("shipping", ("shipping", "shipping_total")), ("tax", ("tax", "tax_total")), ("coupon", ("coupon", "coupon_code"))):
            if dst not in params:
                for src in srcs:
                    if raw_custom.get(src) is not None: params[dst] = raw_custom[src]; break
        # Carry captured source so a server purchase whose session join is
        # imperfect still reports its campaign instead of (direct)/(none).
        # utm_* custom params do not set GA4 source; session_* do.
        for dst, src_key in (("session_source", "utm_source"),
                             ("session_medium", "utm_medium"),
                             ("session_campaign", "utm_campaign")):
            if raw_custom.get(src_key) and dst not in params:
                params[dst] = str(raw_custom[src_key])[:100]
        if data.get("ga_session_id"):
            try:
                params.setdefault("session_id", int(data["ga_session_id"]))
            except (TypeError, ValueError):
                pass
        if self.debug_mode or raw_custom.get("test") is True:
            params["debug_mode"] = 1
        agent = client_user_agent(event)
        if agent:
            params.setdefault("user_agent", agent)
        # Engagement time is required for some GA4 reports to attribute the
        # event; a server-side call has no session, so state it plainly.
        params.setdefault("engagement_time_msec", 1)

        event_name = GA4_EVENT_NAMES.get(event["name"], event["name"])
        item = {"name": event_name, "params": params}
        # Measurement Protocol accepts an IP override per event.
        ip = client_ip(event)
        if ip:
            params["ip_override"] = ip
        out = {"client_id": client_id, "events": [item]}
        # timestamp_micros is a top-level MP field, not an event field.
        # Session attribution needs it inside the buyer's session window;
        # nested in the event it was ignored and GA4 used arrival time.
        ts = event_time(event)
        if ts and abs(int(time.time()) - ts) <= 72 * 3600:
            out["timestamp_micros"] = ts * 1000000
        # Only an explicit GA user_id: external_id here is a hashed Meta
        # match key, and sending it splits the GA4 user identity.
        uid = data.get("user_id") or raw_custom.get("user_id")
        if uid: out["user_id"] = str(uid)
        return out

    def send(self, payload):
        return post_json(self.endpoint(), payload, timeout=self.timeout)

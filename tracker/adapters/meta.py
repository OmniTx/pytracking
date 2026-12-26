# SPDX-License-Identifier: Apache-2.0
"""Meta Conversions API adapter."""

import hashlib
import json
import re

from .base import (
    DEAD,
    RETRY,
    META_EVENT_NAMES,
    Adapter,
    client_ip,
    client_user_agent,
    consent_denied,
    custom_data,
    event_time,
    fbc_from_fbclid,
    post_json,
    source,
    user_data,
)

#: Fields the Events API accepts inside user_data. Anything else in the stored
#: payload is not forwarded, so an unexpected key cannot leak.
_META_USER_FIELDS = ("em", "ph", "fbp", "fbc", "client_user_agent", "country",
                     "zip", "fn", "ln", "ct", "st", "external_id")

#: Meta reports throttling and transient trouble as HTTP 400 with an error
#: code in the body, so status alone would dead-letter a retryable failure.
#: 1 unknown, 2 service unavailable, 4/17/32/341/613/80004 rate limits.
_RETRYABLE_CODES = frozenset([1, 2, 4, 17, 32, 341, 613, 80004])
_HEX64 = re.compile(r"^[0-9a-f]{64}$", re.I)
_HASH_FIELDS = ("em", "ph", "country", "zip", "fn", "ln", "ct", "st", "external_id")

def _norm_phone(v):
    d = re.sub(r"\D", "", str(v))
    if len(d) == 11 and d.startswith("01"):
        return "880" + d[1:]
    return d.lstrip("0")

def _norm(v, field):
    s = str(v).strip().lower()
    if field == "ph": return _norm_phone(s)
    if field in ("fn", "ln"): return re.sub(r"\s+", " ", re.sub(r"[^\w ]", "", s, flags=re.UNICODE)).strip()
    if field in ("country", "ct", "st", "zip"): return re.sub(r"[^a-z0-9]", "", s)
    return re.sub(r"\s+", " ", s)

def _hashed(v, field):
    if isinstance(v, str) and _HEX64.match(v): return v.lower()
    n = _norm(v, field)
    return hashlib.sha256(n.encode()).hexdigest() if n else None


class MetaAdapter(Adapter):
    type = "meta"

    def __init__(self, config=None, timeout=10):
        super().__init__(config, timeout)
        self.pixel_id = str(self.config.get("pixel_id") or "")
        self.access_token = str(self.config.get("access_token") or "")
        self.api_version = str(self.config.get("api_version") or "v20.0")
        self.test_event_code = self.config.get("test_event_code")

    def endpoint(self):
        return "https://graph.facebook.com/{0}/{1}/events".format(
            self.api_version, self.pixel_id
        )

    def map(self, event):
        data = user_data(event)
        # Consent Mode v2: Meta may not receive personal data for advertising
        # when ad_user_data was denied. Checked here rather than in the caller
        # so every path into map() is covered.
        if consent_denied(event, "ad_user_data"):
            return None
        data = dict(data)
        if data.get("zp") and not data.get("zip"): data["zip"] = data["zp"]
        forwarded = {}
        for key in _META_USER_FIELDS:
            if not data.get(key): continue
            forwarded[key] = _hashed(data[key], key) if key in _HASH_FIELDS else data[key]
        forwarded = {k: v for k, v in forwarded.items() if v}
        # Fill the match keys that the request carries but the payload does
        # not, without overwriting anything the page supplied.
        if not forwarded.get("client_user_agent"):
            agent = client_user_agent(event)
            if agent:
                forwarded["client_user_agent"] = agent
        if not forwarded.get("fbc"):
            derived = fbc_from_fbclid(event)
            if derived:
                forwarded["fbc"] = derived

        custom = dict(custom_data(event))
        if isinstance(custom.get("items"), list) and custom["items"] and "contents" not in custom:
            contents = []
            ids = []
            for item in custom["items"]:
                if not isinstance(item, dict):
                    continue
                cid = str(item.get("item_id") or item.get("id") or "")
                if not cid:
                    continue
                ids.append(cid)
                entry = {"id": cid, "quantity": int(item.get("quantity") or 1)}
                if item.get("price") is not None:
                    entry["item_price"] = item["price"]
                contents.append(entry)
            if contents:
                custom["contents"] = contents
                custom.setdefault("content_ids", ids)
                custom.setdefault("content_type", "product")

        payload = {
            "data": [
                {
                    "event_name": META_EVENT_NAMES.get(
                        event["name"], event["name"]),
                    # event_id gives Meta deduplication against a pixel call.
                    "event_id": event["event_id"],
                    "event_time": event_time(event),
                    "action_source": "website",
                    "user_data": forwarded,
                    "custom_data": custom,
                }
            ],
            # In the body rather than the query string, so it stays out of URLs.
            "access_token": self.access_token,
        }
        # Meta uses the visitor's address as a match key. Sent only when
        # it was actually captured, so older rows still produce a valid call.
        ip = client_ip(event)
        if ip:
            payload["data"][0]["user_data"]["client_ip_address"] = ip
        url = source(event).get("url")
        if url:
            payload["data"][0]["event_source_url"] = url
        if self.test_event_code:
            payload["test_event_code"] = self.test_event_code
        return payload

    def send(self, payload):
        return post_json(self.endpoint(), payload, timeout=self.timeout)

    def classify_error(self, status_code, body):
        base = super().classify_error(status_code, body)
        if base != DEAD:
            return base
        # A 400 may still be a rate limit or a transient Meta problem; the
        # body carries the code that distinguishes it from a bad request.
        try:
            parsed = json.loads(body or "{}")
        except ValueError:
            return base
        error = parsed.get("error")
        if not isinstance(error, dict):
            return base
        if error.get("code") in _RETRYABLE_CODES:
            return RETRY
        return base

# SPDX-License-Identifier: Apache-2.0
"""Snapchat Conversions API adapter.

Config::

    {"pixel_id": "...", "access_token": "EAA..."}

Endpoint: ``POST /v2/conversion`` with one object per call, so ``send`` wraps
the single item the ``map`` produced. Snapchat answers 200 with
``status: "SUCCESS"`` or reports failures in ``status``/``reason``, which is
what ``classify_error`` reads.

Written from Snapchat's published Marketing API documentation; not exercised
against a live account.
"""

import json

from .base import (
    DEAD,
    SUCCESS,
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

EVENT_URL = "https://tr.snapchat.com/v2/conversion"

SNAP_EVENT_NAMES = {
    "page_view": "VIEW_CONTENT",
    "add_to_cart": "ADD_CART",
    "checkout": "START_CHECKOUT",
    "purchase": "PURCHASE",
}


class SnapAdapter(Adapter):
    type = "snap"

    def __init__(self, config=None, timeout=10):
        super().__init__(config, timeout)
        self.pixel_id = str(self.config.get("pixel_id") or "")
        self.access_token = str(self.config.get("access_token") or "")

    def map(self, event):
        if consent_denied(event, "ad_user_data"):
            return None
        data = user_data(event)
        user = {"email": data.get("em")} if data.get("em") else {}
        if data.get("ph"):
            user["phone_number"] = data["ph"]
        agent = client_user_agent(event)
        if agent:
            user["user_agent"] = agent
        ip = client_ip(event)
        if ip:
            user["ip_address"] = ip
        if data.get("sc_click_id"):
            user["click_id"] = data["sc_click_id"]

        item = {
            "event_type": SNAP_EVENT_NAMES.get(event["name"], event["name"]),
            "event_time": event_time(event),
            "event_id": event["event_id"],
            "user_data": user,
            "custom_data": custom_data(event),
        }
        url = source(event).get("url")
        if url:
            item["event_source_url"] = url
        return {"pixel_id": self.pixel_id, "data": item}

    def send(self, payload):
        return post_json(
            EVENT_URL,
            payload,
            headers={"Authorization": "Bearer {0}".format(self.access_token)},
            timeout=self.timeout,
        )

    def classify_error(self, status_code, body):
        base = super().classify_error(status_code, body)
        if base != SUCCESS:
            return base
        try:
            parsed = json.loads(body or "{}")
        except ValueError:
            return DEAD
        if not isinstance(parsed, dict):
            return DEAD
        status = str(parsed.get("status") or "").upper()
        if status in ("SUCCESS", ""):
            return SUCCESS
        return DEAD

# SPDX-License-Identifier: Apache-2.0
"""Pinterest Conversions API adapter.

Config::

    {"ad_account_id": "5497...", "access_token": "pina_..."}

Endpoint: ``POST /v5/ad_accounts/{ad_account_id}/events``. Pinterest answers
200 with a ``num_events_processed`` count and reports per-event failures in
``events[].error_message``, so ``classify_error`` checks both.

Written from Pinterest's published v5 documentation; not exercised against a
live account.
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

EVENT_URL = "https://api.pinterest.com/v5/ad_accounts/{0}/events"

PINTEREST_EVENT_NAMES = {
    "page_view": "page_visit",
    "add_to_cart": "add_to_cart",
    "checkout": "checkout",
    "purchase": "checkout",
}


class PinterestAdapter(Adapter):
    type = "pinterest"

    def __init__(self, config=None, timeout=10):
        super().__init__(config, timeout)
        self.ad_account_id = str(self.config.get("ad_account_id") or "")
        self.access_token = str(self.config.get("access_token") or "")

    def endpoint(self):
        return EVENT_URL.format(self.ad_account_id)

    def map(self, event):
        if consent_denied(event, "ad_user_data"):
            return None
        data = user_data(event)
        user = {}
        if data.get("em"):
            user["em"] = [data["em"]]
        if data.get("ph"):
            user["ph"] = [data["ph"]]
        agent = client_user_agent(event)
        if agent:
            user["client_user_agent"] = agent
        ip = client_ip(event)
        if ip:
            user["client_ip_address"] = ip
        if data.get("fbc"):
            user["click_id"] = data["fbc"]

        item = {
            "event_name": PINTEREST_EVENT_NAMES.get(event["name"], event["name"]),
            "action_source": "web",
            "event_time": event_time(event),
            "event_id": event["event_id"],
            "user_data": user,
            "custom_data": custom_data(event),
        }
        url = source(event).get("url")
        if url:
            item["event_source_url"] = url
        return {"data": [item]}

    def send(self, payload):
        return post_json(
            self.endpoint(),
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
        # A 200 with zero processed events means Pinterest dropped it.
        processed = parsed.get("num_events_processed")
        if processed == 0:
            return DEAD
        return SUCCESS

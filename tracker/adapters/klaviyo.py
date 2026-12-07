# SPDX-License-Identifier: Apache-2.0
"""Klaviyo Events API adapter.

Klaviyo takes a server-side ``track`` call keyed on a company id and a profile
identifier. Its 2xx is a plain object, but it reports many failures inside that
object with ``"type": "error"``, so ``classify_error`` reads the body.

Config::

    {"company_id": "ABC123", "private_key": "pk_..."}

Endpoint shape is from Klaviyo's published API docs; this adapter has **not**
been exercised against a live account. Verify with a real key before trusting
it, and check `last_error` on a dead delivery rather than the HTTP status.
"""

import json

from .base import (
    DEAD,
    RETRY,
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

EVENT_URL = "https://a.klaviyo.com/api/events/"

#: Klaviyo event names are free-form but conventionally Title Case.
KLAVIYO_EVENT_NAMES = {
    "page_view": "Viewed Page",
    "add_to_cart": "Added to Cart",
    "checkout": "Started Checkout",
    "purchase": "Placed Order",
}


class KlaviyoAdapter(Adapter):
    type = "klaviyo"

    def __init__(self, config=None, timeout=10):
        super().__init__(config, timeout)
        self.company_id = str(self.config.get("company_id") or "")
        self.private_key = str(self.config.get("private_key") or "")

    def map(self, event):
        if consent_denied(event, "ad_user_data"):
            return None
        data = user_data(event)
        # Klaviyo needs one identifier per profile. The hashed email is the
        # only one we hold, and Klaviyo accepts a SHA-256 email in
        # ``external_id`` when no address is available in clear.
        email = data.get("em")
        if not email:
            return None  # nothing to attach the event to
        properties = dict(custom_data(event))
        properties["event_id"] = event["event_id"]
        url = source(event).get("url")
        if url:
            properties["$current_url"] = url
        item = {
            "type": "event",
            "attributes": {
                "metric": {
                    "data": {
                        "type": "metric",
                        "attributes": {
                            "name": KLAVIYO_EVENT_NAMES.get(
                                event["name"], event["name"])
                        },
                    }
                },
                "profile": {
                    "data": {
                        "type": "profile",
                        "attributes": {"external_id": email},
                    }
                },
                "properties": properties,
                "time": event_time(event),
                "value": custom_data(event).get("value"),
                "unique_id": event["event_id"],
            },
        }
        return {"data": item}

    def send(self, payload):
        return post_json(
            EVENT_URL,
            payload,
            headers={
                "Authorization": "Klaviyo-API-Key {0}".format(self.private_key),
                "revision": "2024-10-15",
            },
            timeout=self.timeout,
        )

    def classify_error(self, status_code, body):
        base = super().classify_error(status_code, body)
        if base != SUCCESS:
            return base
        # A 2xx can still carry an error object.
        try:
            parsed = json.loads(body or "{}")
        except ValueError:
            return base
        errors = parsed.get("errors") if isinstance(parsed, dict) else None
        if errors:
            return DEAD
        return SUCCESS

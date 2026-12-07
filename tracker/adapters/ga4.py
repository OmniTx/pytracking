# SPDX-License-Identifier: Apache-2.0
"""GA4 Measurement Protocol adapter."""

import urllib.parse

from .base import (
    Adapter,
    client_ip,
    client_user_agent,
    consent_denied,
    custom_data,
    post_json,
    user_data,
)

MEASUREMENT_URL = "https://www.google-analytics.com/mp/collect"


class GA4Adapter(Adapter):
    type = "ga4"

    def __init__(self, config=None, timeout=10):
        super().__init__(config, timeout)
        self.measurement_id = str(self.config.get("measurement_id") or "")
        self.api_secret = str(self.config.get("api_secret") or "")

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
        # GA4 keys everything on a client_id. A first-party identity cookie is
        # the best source (D38); fall back to the Meta browser id, then the
        # event id, so repeats stay consistent.
        client_id = (
            data.get("client_id")
            or event.get("client_id")
            or data.get("fbp")
            or event["event_id"]
        )
        params = dict(custom_data(event))
        params["event_id"] = event["event_id"]
        agent = client_user_agent(event)
        if agent:
            params.setdefault("user_agent", agent)
        # Engagement time is required for some GA4 reports to attribute the
        # event; a server-side call has no session, so state it plainly.
        params.setdefault("engagement_time_msec", 1)

        item = {"name": event["name"], "params": params}
        # Measurement Protocol accepts an IP override per event.
        ip = client_ip(event)
        if ip:
            params["ip_override"] = ip
        return {
            "client_id": client_id,
            "events": [item],
        }

    def send(self, payload):
        return post_json(self.endpoint(), payload, timeout=self.timeout)

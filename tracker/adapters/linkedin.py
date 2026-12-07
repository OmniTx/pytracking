# SPDX-License-Identifier: Apache-2.0
"""LinkedIn Conversions API adapter.

Config::

    {"access_token": "...", "conversion_urn":
     "urn:lla:llaPartnerConversion:123456"}

Endpoint: ``POST /rest/conversionEvents`` with ``LinkedIn-Version`` pinned, as
LinkedIn requires a version header on every REST call. It answers ``202`` with
no meaningful body on success and an ``error`` object otherwise.

Written from LinkedIn's published Marketing API documentation; not exercised
against a live account.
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

EVENT_URL = "https://api.linkedin.com/rest/conversionEvents"

#: LinkedIn requires an explicit API version; an unsupported one is rejected.
LINKEDIN_VERSION = "202411"


class LinkedInAdapter(Adapter):
    type = "linkedin"

    def __init__(self, config=None, timeout=10):
        super().__init__(config, timeout)
        self.access_token = str(self.config.get("access_token") or "")
        self.conversion_urn = str(self.config.get("conversion_urn") or "")

    def map(self, event):
        if consent_denied(event, "ad_user_data"):
            return None
        data = user_data(event)
        user = {}
        if data.get("em"):
            user["userIds"] = [
                {"type": "SHA256_EMAIL", "id": data["em"]},
            ]
        agent = client_user_agent(event)
        if agent:
            user["userAgent"] = agent
        ip = client_ip(event)
        if ip:
            user["ipAddress"] = ip
        if not user.get("userIds") and not ip:
            # LinkedIn needs at least one identifier to attribute anything.
            return None

        item = {
            "conversion": self.conversion_urn,
            "conversionHappenedAt": event_time(event) * 1000,  # milliseconds
            "eventId": event["event_id"],
            "user": user,
            "conversionValue": {
                "currencyCode": custom_data(event).get("currency") or "USD",
                "amount": str(custom_data(event).get("value") or "0"),
            },
        }
        url = source(event).get("url")
        if url:
            item["eventSourceUrl"] = url
        return item

    def send(self, payload):
        return post_json(
            EVENT_URL,
            payload,
            headers={
                "Authorization": "Bearer {0}".format(self.access_token),
                "LinkedIn-Version": LINKEDIN_VERSION,
                "X-Restli-Protocol-Version": "2.0.0",
            },
            timeout=self.timeout,
        )

    def classify_error(self, status_code, body):
        base = super().classify_error(status_code, body)
        if base != DEAD:
            return base
        # LinkedIn answers 400 for a stale version header, which is transient
        # from the caller's point of view only if it is a rate issue; treat
        # 429 as retryable and everything else as permanent.
        if status_code == 429:
            return RETRY
        try:
            parsed = json.loads(body or "{}")
        except ValueError:
            return base
        message = str(parsed.get("message") or "").lower()
        if "throttl" in message or "rate limit" in message:
            return RETRY
        return base

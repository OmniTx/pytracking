# SPDX-License-Identifier: Apache-2.0
"""Google Ads offline conversion adapter.

Google Ads has no plain "post an event" endpoint: a conversion needs a
``conversion_action`` resource name and, ideally, a ``gclid``. Without a click
id Google cannot attribute the conversion, so an event with no ``gclid`` is
withheld rather than sent and counted as an error.

Config::

    {"developer_token": "...", "client_id": "...", "client_secret": "...",
     "refresh_token": "...", "customer_id": "1234567890",
     "conversion_action": "customers/1234567890/conversionActions/987"}

The OAuth2 refresh is done per send. That is one extra round trip, but it means
no cached token can expire silently and there is no shared state between cron
runs.

Shape taken from Google's published documentation; not exercised against a live
account.
"""

import json
import urllib.parse

from .base import (
    DEAD,
    MAX_RESPONSE_BYTES,
    Adapter,
    click_id,
    consent_denied,
    custom_data,
    event_time,
    post_json,
)

TOKEN_URL = "https://oauth2.googleapis.com/token"


class GoogleAdsAdapter(Adapter):
    type = "google_ads"

    def __init__(self, config=None, timeout=10):
        super().__init__(config, timeout)
        self.developer_token = str(self.config.get("developer_token") or "")
        self.client_id = str(self.config.get("client_id") or "")
        self.client_secret = str(self.config.get("client_secret") or "")
        self.refresh_token = str(self.config.get("refresh_token") or "")
        self.customer_id = str(self.config.get("customer_id") or "")
        self.conversion_action = str(self.config.get("conversion_action") or "")

    def map(self, event):
        # Google Ads conversion data is advertising data.
        if consent_denied(event, "ad_user_data"):
            return None
        gclid = click_id(event, "gclid")
        if not gclid:
            # Without a click id the conversion cannot be attributed; sending
            # it anyway inflates nothing and wastes quota.
            return None
        return {
            "conversions": [
                {
                    "gclid": gclid,
                    "conversion_action": self.conversion_action,
                    "conversion_date_time": _google_timestamp(event_time(event)),
                    "conversion_value": custom_data(event).get("value"),
                    "currency_code": custom_data(event).get("currency"),
                    "order_id": event["event_id"],
                }
            ],
            "partial_failure": True,
        }

    def send(self, payload):
        token = self._access_token()
        url = (
            "https://googleads.googleapis.com/v17/customers/{0}:uploadClickConversions"
            .format(self.customer_id)
        )
        return post_json(
            url,
            payload,
            headers={
                "Authorization": "Bearer {0}".format(token),
                "developer-token": self.developer_token,
                "Content-Type": "application/json",
            },
            timeout=self.timeout,
        )

    def _access_token(self):
        """Exchange the refresh token for an access token.

        Uses form encoding rather than JSON, which is what Google's token
        endpoint requires. A failure raises, which the forwarder records as a
        transport error and retries.
        """
        import urllib.request

        data = urllib.parse.urlencode({
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "refresh_token": self.refresh_token,
            "grant_type": "refresh_token",
        }).encode("utf-8")
        request = urllib.request.Request(TOKEN_URL, data=data, method="POST")
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            parsed = json.loads(response.read(MAX_RESPONSE_BYTES).decode("utf-8"))
        token = parsed.get("access_token")
        if not token:
            raise RuntimeError("google token response had no access_token")
        return token

    def classify_error(self, status_code, body):
        base = super().classify_error(status_code, body)
        if base != DEAD:
            return base
        # Google returns per-operation errors inside a 200 or 400 body.
        try:
            parsed = json.loads(body or "{}")
        except ValueError:
            return base
        if parsed.get("partialFailureError"):
            return DEAD
        return base


def _google_timestamp(unix_seconds):
    """Format a Unix time as Google Ads expects: ``YYYY-MM-DD HH:MM:SS+00:00``."""
    import time

    return time.strftime("%Y-%m-%d %H:%M:%S+00:00", time.gmtime(unix_seconds))

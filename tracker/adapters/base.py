# SPDX-License-Identifier: Apache-2.0
"""Adapter base class and the shared HTTP helper.

An adapter does three things:

    map(event)               -> provider-shaped payload
    send(payload)            -> (status_code, body_text)
    classify_error(status, body) -> "success" | "retry" | "dead"

``deliver()`` composes them for the forwarder. Subclasses override ``map``
and often ``send``; ``classify_error`` defaults to the convention most
providers use and is overridden where they differ (TikTok answers 200 with a
non-zero ``code`` in the body).
"""

import json
import urllib.error
import urllib.request

SUCCESS = "success"
RETRY = "retry"
DEAD = "dead"

#: Returned by ``deliver`` when an adapter decides the event must not be sent -
#: consent withheld, for instance. Distinct from DEAD: nothing failed, and the
#: delivery is closed without an error.
SUPPRESSED = "suppressed"

# Statuses worth retrying: request timeout, too early, rate limited, server
# errors. Everything else in the 4xx range is a permanent request problem.
RETRYABLE_STATUSES = frozenset([408, 425, 429])

#: Provider responses are small JSON acknowledgements or error bodies; the
#: body is only kept for classification/logging. Cap reads so a broken or
#: hostile endpoint cannot make us buffer an unbounded response.
MAX_RESPONSE_BYTES = 64 * 1024


def post_json(url, payload, headers=None, timeout=10):
    """POST *payload* as JSON and return ``(status_code, body_text)``.

    ``HTTPError`` is a result, not an exception, so a 4xx/5xx can be
    classified. Transport failures (DNS, TLS, timeout) propagate and the
    forwarder treats them as retryable.
    """
    data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")


class Adapter:
    """Base class for provider adapters."""

    #: Provider key stored in ``destinations.type``.
    type = "base"

    def __init__(self, config=None, timeout=10):
        self.config = dict(config or {})
        self.timeout = timeout

    # -- to override ------------------------------------------------------

    def map(self, event):
        """Return the provider payload for *event*, or raise NotImplementedError.

        Return ``None`` to withhold the event: ``deliver`` then reports
        SUPPRESSED and nothing is sent. Adapters use this for consent.
        """
        raise NotImplementedError

    def send(self, payload):
        """Deliver *payload*; return ``(status_code, body_text)``."""
        raise NotImplementedError

    # -- usually inherited ------------------------------------------------

    def classify_error(self, status_code, body):
        """Decide whether a response is a success, a retry, or permanent."""
        if status_code is None:
            return RETRY
        if 200 <= status_code < 300:
            return SUCCESS
        if status_code in RETRYABLE_STATUSES or 500 <= status_code < 600:
            return RETRY
        return DEAD

    def deliver(self, event):
        """Map, send, and classify in one call.

        Returns ``(status_code, body, verdict)``. A ``None`` payload means the
        adapter withheld the event (consent), which reports SUPPRESSED without
        touching the network. Exceptions from ``send`` propagate so the
        forwarder can record the transport failure.
        """
        payload = self.map(event)
        if payload is None:
            return None, None, SUPPRESSED
        status_code, body = self.send(payload)
        return status_code, body, self.classify_error(status_code, body)


# Provider event names differ from the tracker's internal ones. Channels that
# require Meta's vocabulary share this table; GA4 keeps the internal names.
META_EVENT_NAMES = {
    "page_view": "PageView",
    "view_item": "ViewContent",
    "add_to_cart": "AddToCart",
    "checkout": "InitiateCheckout",
    "purchase": "Purchase",
}

TIKTOK_EVENT_NAMES = {
    "page_view": "ViewContent",
    "view_item": "ViewContent",
    "add_to_cart": "AddToCart",
    "checkout": "InitiateCheckout",
    "purchase": "CompletePayment",
}


def user_data(event):
    """Return the stored ``user_data`` mapping, or an empty dict."""
    payload = event.get("payload") or {}
    data = payload.get("user_data")
    return data if isinstance(data, dict) else {}


def custom_data(event):
    """Return the stored ``custom_data`` mapping, or an empty dict."""
    payload = event.get("payload") or {}
    data = payload.get("custom_data")
    return data if isinstance(data, dict) else {}


def source(event):
    """Return the stored ``source`` mapping, or an empty dict."""
    payload = event.get("payload") or {}
    data = payload.get("source")
    return data if isinstance(data, dict) else {}


def event_time(event):
    """Unix seconds for the event: the SDK's value, else the receive time."""
    payload = event.get("payload") or {}
    value = payload.get("event_time")
    if isinstance(value, (int, float)) and value > 0:
        return int(value)
    return int(event.get("received_at_unix") or 0)


# -- match-quality helpers ------------------------------------------------
#
# Every provider wants an IP, a user agent, and a click id. They arrive in
# different places depending on how the event was captured: a browser SDK call
# carries them in the payload, a server-to-server call in the request headers,
# which the receiver stores on the row. These helpers hide that difference so
# adapters ask once and get a consistent answer.

def client_ip(event):
    """The visitor's address in clear, or None.

    ``client_ip`` is stored so providers like Meta and GA4 can use it as a match
    key. Rows written before migration 005 have NULL here, which providers accept.
    """
    value = event.get("client_ip")
    return value if value else None


def client_user_agent(event):
    """The client's User-Agent: the row's header value, else the payload's."""
    data = user_data(event)
    return event.get("user_agent") or data.get("client_user_agent") or None


def click_id(event, name):
    """Return a click id from the payload, the row, or the landing URL.

    Order matters. An explicit payload value is most precise; the stored row is
    next; the query string of the landing URL is last, which is what makes an
    ``fbclid`` still usable after the ``_fbc`` cookie expired.
    """
    data = user_data(event)
    value = data.get(name)
    if value:
        return value
    from urllib.parse import parse_qs, urlparse

    url = source(event).get("url")
    if not url:
        return None
    try:
        params = parse_qs(urlparse(url).query)
    except ValueError:
        return None
    found = params.get(name)
    return found[0] if found else None


def fbc_from_fbclid(event):
    """Synthesise Meta's ``fbc`` from an ``fbclid`` query parameter.

    Meta's format is ``fb.1.<timestamp_ms>.<fbclid>``. Only built when no
    ``_fbc`` cookie was supplied, because the cookie carries the original
    click time and is more accurate.
    """
    data = user_data(event)
    if data.get("fbc"):
        return None
    fbclid = click_id(event, "fbclid")
    if not fbclid:
        return None
    return "fb.1.{0}.{1}".format(event_time(event) * 1000, fbclid)


def consent_signals(event):
    """Return the Consent Mode v2 signals stored on the row, or ``{}``.

    Kept separate from ``consent_state``: that byte is the blunt "this visitor
    refused everything" switch, while these are the per-purpose Google signals
    that decide which destinations may receive the event.
    """
    signals = event.get("consent_signals")
    return signals if isinstance(signals, dict) else {}


def consent_denied(event, purpose):
    """True when consent for *purpose* was explicitly withheld.

    ``'denied'`` blocks; a missing signal does not. Missing means the site never
    asked, and treating silence as refusal would stop forwarding for every site
    that has not adopted Consent Mode.
    """
    return consent_signals(event).get(purpose) == "denied"

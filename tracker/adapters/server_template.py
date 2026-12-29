# SPDX-License-Identifier: Apache-2.0
"""Custom HTTP / GTM Server Template adapter.

Lets operators define arbitrary server-side destination templates (for custom
sGTM endpoints, first-party webhooks, Slack/Discord alerts, CRMs, or custom ad
endpoints) directly from the admin UI without deploying code.

Config::

    {
        "endpoint_url": "https://sst.example.com/events",
        "method": "POST",                      # POST | PUT | PATCH
        "headers_json": "{\"X-Secret\": \"{{secret}}\"}",
        "payload_template": "{\"event\": \"{{event_name}}\", \"value\": {{value}}}",
        "access_token": "optional-bearer-or-template-secret",
        "consent_signal": ""                   # optional: ad_user_data | analytics_storage
    }
"""

import json
import re
import urllib.error
import urllib.request
from urllib.parse import urlparse

from .base import (
    MAX_RESPONSE_BYTES,
    Adapter,
    click_id,
    client_ip,
    client_user_agent,
    consent_denied,
    custom_data,
    event_time,
    source,
    user_data,
)

ALLOWED_METHODS = ("POST", "PUT", "PATCH")
_TOKEN_RE = re.compile(r"\{\{\s*([a-zA-Z0-9_]+)\s*\}\}")


def _validate_endpoint_url(url):
    """Ensure endpoint URL uses http:// or https:// with a valid host."""
    url = str(url or "").strip()
    if not url:
        raise ValueError("endpoint_url is required")
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError("endpoint_url must be an http:// or https:// URL")
    return url


def _render_json_template(template_text, context):
    """Render ``{{var}}`` tokens inside a JSON template cleanly.

    Tokens inside JSON string quotes are inserted as escaped string content;
    unquoted tokens are serialized with ``json.dumps`` so numbers, booleans,
    ``null``, arrays (``{{items}}``), and objects (``{{user_data}}``) keep
    their native JSON types.
    """
    out = []
    n = len(template_text)
    i = 0
    in_string = False
    escaped = False

    while i < n:
        ch = template_text[i]
        if in_string:
            if escaped:
                out.append(ch)
                escaped = False
                i += 1
                continue
            if ch == "\\":
                out.append(ch)
                escaped = True
                i += 1
                continue
            if ch == '"':
                out.append(ch)
                in_string = False
                i += 1
                continue
            if ch == "{" and template_text[i:i + 2] == "{{":
                m = _TOKEN_RE.match(template_text, i)
                if m:
                    key = m.group(1)
                    val = context.get(key)
                    if val is None:
                        text = ""
                    elif isinstance(val, (dict, list)):
                        text = json.dumps(val)
                    else:
                        text = str(val)
                    # Strip surrounding quotes from json.dumps to keep valid JSON string content.
                    out.append(json.dumps(text)[1:-1])
                    i = m.end()
                    continue
            out.append(ch)
            i += 1
        else:
            if ch == '"':
                out.append(ch)
                in_string = True
                i += 1
                continue
            if ch == "{" and template_text[i:i + 2] == "{{":
                m = _TOKEN_RE.match(template_text, i)
                if m:
                    key = m.group(1)
                    out.append(json.dumps(context.get(key)))
                    i = m.end()
                    continue
            out.append(ch)
            i += 1

    rendered = "".join(out)
    return json.loads(rendered)


class ServerTemplateAdapter(Adapter):
    type = "server_template"

    def __init__(self, config=None, timeout=10):
        super().__init__(config, timeout)
        self.endpoint_url = str(self.config.get("endpoint_url") or "").strip()
        method = str(self.config.get("method") or "POST").strip().upper()
        self.method = method if method in ALLOWED_METHODS else "POST"
        self.headers_json = str(self.config.get("headers_json") or "").strip()
        self.payload_template = str(self.config.get("payload_template") or "").strip()
        self.access_token = str(self.config.get("access_token") or "").strip()
        self.consent_signal = str(self.config.get("consent_signal") or "").strip()

    def _template_context(self, event):
        u = user_data(event)
        c = custom_data(event)
        s = source(event)
        ip = client_ip(event)
        ua = client_user_agent(event)
        items = c.get("items") or c.get("contents") or []
        return {
            "event_name": event.get("name"),
            "event_id": event.get("event_id"),
            "event_time": event_time(event),
            "value": c.get("value"),
            "currency": c.get("currency"),
            "order_id": c.get("order_id") or c.get("transaction_id"),
            "items": items if isinstance(items, list) else [],
            "user_data": u,
            "custom_data": c,
            "client_ip": ip,
            "user_agent": ua,
            "page_url": s.get("url"),
            "client_id": u.get("client_id") or u.get("external_id"),
            "fbp": u.get("fbp"),
            "fbc": u.get("fbc"),
            "gclid": click_id(event, "gclid"),
            "ttclid": click_id(event, "ttclid"),
            "em": u.get("em"),
            "ph": u.get("ph"),
            "country": u.get("country"),
            "city": u.get("ct"),
        }

    def map(self, event):
        if self.consent_signal and consent_denied(event, self.consent_signal):
            return None

        ctx = self._template_context(event)
        if not self.payload_template:
            return {
                "event_name": ctx["event_name"],
                "event_id": ctx["event_id"],
                "event_time": ctx["event_time"],
                "value": ctx["value"],
                "currency": ctx["currency"],
                "order_id": ctx["order_id"],
                "items": ctx["items"],
                "source_url": ctx["page_url"],
                "client_ip": ctx["client_ip"],
                "user_agent": ctx["user_agent"],
                "user_data": ctx["user_data"],
                "custom_data": ctx["custom_data"],
            }

        try:
            return _render_json_template(self.payload_template, ctx)
        except Exception as exc:
            raise ValueError("Invalid payload_template JSON: {0}".format(exc))

    def _build_headers(self):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        used_secret = False
        if self.headers_json:
            raw = _render_json_template(self.headers_json, {"secret": self.access_token})
            if not isinstance(raw, dict):
                raise ValueError("headers_json must decode to a JSON object")
            if "{{secret}}" in self.headers_json or "{{ secret }}" in self.headers_json:
                used_secret = True
            for key, val in raw.items():
                if val is not None and str(val) != "":
                    headers[str(key)] = str(val)
        if self.access_token and not used_secret:
            has_auth = any(k.lower() == "authorization" for k in headers)
            if not has_auth:
                headers["Authorization"] = "Bearer " + self.access_token
        return headers

    def send(self, payload):
        url = _validate_endpoint_url(self.endpoint_url)
        headers = self._build_headers()
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=data,
            method=self.method,
            headers=headers,
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                return response.status, response.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")

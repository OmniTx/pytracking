# SPDX-License-Identifier: Apache-2.0
"""Webhook verification and normalisation for server-side commerce/CRM feeds.

Supports ``shopify``, ``woocommerce``, ``stripe``, and ``generic`` payloads
using only the Python standard library. Customer PII (email, phone) is SHA-256
hashed before the event is written to the database.
"""

import base64
import hashlib
import hmac
import json
import time

SUPPORTED_PROVIDERS = ("shopify", "woocommerce", "stripe", "generic")
WEBHOOK_SIGNATURE_WINDOW = 300


def _sha256_text(value):
    if not value:
        return None
    cleaned = str(value).strip().lower()
    if not cleaned:
        return None
    if len(cleaned) == 64 and all(c in "0123456789abcdef" for c in cleaned):
        return cleaned
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def _sha256_phone(value):
    if not value:
        return None
    raw = str(value).strip()
    if len(raw) == 64 and all(c in "0123456789abcdef" for c in raw.lower()):
        return raw.lower()
    digits = "".join(ch for ch in raw if ch.isdigit())
    if not digits:
        return None
    norm = ("+" if raw.startswith("+") else "") + digits
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def verify_signature(provider, secret, raw_bytes, headers):
    """Verify the provider-specific HMAC signature. Returns ``(ok, reason)``."""
    if not secret:
        return False, "server key has no secret"

    lower_headers = {k.lower(): v for k, v in headers.items()}
    secret_bytes = secret.encode("utf-8")

    if provider == "shopify":
        sig = (lower_headers.get("x-shopify-hmac-sha256") or "").strip()
        if not sig:
            return False, "missing X-Shopify-Hmac-Sha256"
        expected = base64.b64encode(
            hmac.new(secret_bytes, raw_bytes, hashlib.sha256).digest()
        ).decode("ascii")
        if not hmac.compare_digest(expected, sig):
            return False, "shopify signature mismatch"
        return True, "ok"

    if provider == "woocommerce":
        sig = (lower_headers.get("x-wc-webhook-signature") or "").strip()
        if not sig:
            return False, "missing X-WC-Webhook-Signature"
        expected = base64.b64encode(
            hmac.new(secret_bytes, raw_bytes, hashlib.sha256).digest()
        ).decode("ascii")
        if not hmac.compare_digest(expected, sig):
            return False, "woocommerce signature mismatch"
        return True, "ok"

    if provider == "stripe":
        header = (lower_headers.get("stripe-signature") or "").strip()
        if not header:
            return False, "missing Stripe-Signature"
        parts = {}
        v1_sigs = []
        for item in header.split(","):
            if "=" not in item:
                continue
            k, _, v = item.strip().partition("=")
            if k == "v1":
                v1_sigs.append(v)
            else:
                parts[k] = v
        ts = parts.get("t")
        if not ts or not v1_sigs:
            return False, "malformed Stripe-Signature"
        try:
            sent_at = int(ts)
        except ValueError:
            return False, "unparseable Stripe timestamp"
        if abs(int(time.time()) - sent_at) > WEBHOOK_SIGNATURE_WINDOW:
            return False, "Stripe timestamp outside window"
        signed = "{0}.".format(ts).encode("utf-8") + raw_bytes
        expected = hmac.new(secret_bytes, signed, hashlib.sha256).hexdigest()
        if not any(hmac.compare_digest(expected, s.lower()) for s in v1_sigs):
            return False, "stripe signature mismatch"
        return True, "ok"

    if provider == "generic":
        sig = (lower_headers.get("x-pt-signature") or "").strip().lower()
        ts = (lower_headers.get("x-pt-timestamp") or "").strip()
        if not sig or not ts:
            return False, "missing X-PT-Signature or X-PT-Timestamp"
        try:
            sent_at = int(ts)
        except ValueError:
            return False, "unparseable timestamp"
        if abs(int(time.time()) - sent_at) > WEBHOOK_SIGNATURE_WINDOW:
            return False, "timestamp outside window"
        signed = "{0}.".format(ts).encode("utf-8") + raw_bytes
        expected = hmac.new(secret_bytes, signed, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return False, "signature mismatch"
        return True, "ok"

    return False, "unsupported provider"


def _float_or_none(val):
    try:
        return float(val) if val not in (None, "") else None
    except (TypeError, ValueError):
        return None


def normalize_webhook(provider, body, headers=None):
    """Map a verified provider JSON payload into a normalised event dict.

    Returns ``{"event_id": ..., "name": ..., "payload": ...}`` or ``None`` if
    the body cannot be mapped to a valid event.
    """
    if not isinstance(body, dict):
        return None
    lower_headers = {k.lower(): v for k, v in (headers or {}).items()}

    if provider == "shopify":
        topic = (lower_headers.get("x-shopify-topic") or "").lower()
        name = "checkout" if "checkout" in topic else "purchase"
        order_id = str(body.get("id") or body.get("token") or "")
        if not order_id:
            return None
        customer = body.get("customer") if isinstance(body.get("customer"), dict) else {}
        billing = body.get("billing_address") if isinstance(body.get("billing_address"), dict) else {}
        shipping = body.get("shipping_address") if isinstance(body.get("shipping_address"), dict) else {}
        addr = billing or shipping
        email = body.get("email") or customer.get("email") or body.get("contact_email")
        phone = body.get("phone") or customer.get("phone") or addr.get("phone")
        user_data = {}
        if email:
            user_data["em"] = _sha256_text(email)
        if phone:
            ph = _sha256_phone(phone)
            if ph:
                user_data["ph"] = ph
        if customer.get("id") is not None:
            user_data["external_id"] = str(customer["id"])
        if addr.get("country_code"):
            user_data["country"] = str(addr["country_code"]).lower()
        if addr.get("province_code"):
            user_data["st"] = str(addr["province_code"]).lower()
        if addr.get("city"):
            user_data["ct"] = str(addr["city"]).lower()
        if addr.get("zip"):
            user_data["zp"] = str(addr["zip"]).lower()
        if addr.get("first_name") or customer.get("first_name"):
            user_data["fn"] = _sha256_text(addr.get("first_name") or customer.get("first_name"))
        if addr.get("last_name") or customer.get("last_name"):
            user_data["ln"] = _sha256_text(addr.get("last_name") or customer.get("last_name"))

        items = []
        for li in (body.get("line_items") or [])[:50]:
            if isinstance(li, dict):
                items.append({
                    "item_id": str(li.get("sku") or li.get("product_id") or li.get("id") or ""),
                    "item_name": str(li.get("name") or "")[:120],
                    "quantity": int(li.get("quantity") or 1),
                    "price": _float_or_none(li.get("price")) or 0.0,
                })

        custom_data = {
            "order_id": str(body.get("order_number") or order_id),
            "currency": (body.get("currency") or "USD").upper(),
        }
        if items:
            custom_data["items"] = items
        val = _float_or_none(body.get("total_price"))
        if val is not None:
            custom_data["value"] = val

        return {
            "event_id": ("shopify-" + order_id)[:64],
            "name": name,
            "payload": {
                "event_time": int(time.time()),
                "user_data": user_data,
                "custom_data": custom_data,
                "source": {"provider": "shopify", "topic": topic or "webhook"},
            },
        }

    if provider == "woocommerce":
        order_id = str(body.get("id") or body.get("number") or "")
        if not order_id:
            return None
        status = str(body.get("status") or "").lower()
        name = "checkout" if status in ("pending", "checkout-draft") else "purchase"
        billing = body.get("billing") if isinstance(body.get("billing"), dict) else {}
        user_data = {}
        if billing.get("email"):
            user_data["em"] = _sha256_text(billing["email"])
        if billing.get("phone"):
            ph = _sha256_phone(billing["phone"])
            if ph:
                user_data["ph"] = ph
        if body.get("customer_id"):
            user_data["external_id"] = str(body["customer_id"])
        if billing.get("country"):
            user_data["country"] = str(billing["country"]).lower()
        if billing.get("state"):
            user_data["st"] = str(billing["state"]).lower()
        if billing.get("city"):
            user_data["ct"] = str(billing["city"]).lower()
        if billing.get("postcode"):
            user_data["zp"] = str(billing["postcode"]).lower()
        if billing.get("first_name"):
            user_data["fn"] = _sha256_text(billing["first_name"])
        if billing.get("last_name"):
            user_data["ln"] = _sha256_text(billing["last_name"])

        items = []
        for li in (body.get("line_items") or [])[:50]:
            if isinstance(li, dict):
                items.append({
                    "item_id": str(li.get("sku") or li.get("product_id") or li.get("id") or ""),
                    "item_name": str(li.get("name") or "")[:120],
                    "quantity": int(li.get("quantity") or 1),
                    "price": _float_or_none(li.get("price") or li.get("total")) or 0.0,
                })

        custom_data = {
            "order_id": str(body.get("number") or order_id),
            "currency": (body.get("currency") or "USD").upper(),
        }
        if items:
            custom_data["items"] = items
        val = _float_or_none(body.get("total"))
        if val is not None:
            custom_data["value"] = val

        return {
            "event_id": ("wc-" + order_id)[:64],
            "name": name,
            "payload": {
                "event_time": int(time.time()),
                "user_data": user_data,
                "custom_data": custom_data,
                "source": {"provider": "woocommerce", "status": status or "webhook"},
            },
        }

    if provider == "stripe":
        evt_type = str(body.get("type") or "")
        obj = (body.get("data") or {}).get("object")
        if not isinstance(obj, dict):
            obj = body
        event_id = str(body.get("id") or obj.get("id") or "")
        if not event_id:
            return None
        name = "checkout" if "checkout" in evt_type and "completed" not in evt_type else "purchase"
        details = obj.get("customer_details") if isinstance(obj.get("customer_details"), dict) else {}
        email = details.get("email") or obj.get("receipt_email")
        phone = details.get("phone")
        addr = details.get("address") if isinstance(details.get("address"), dict) else {}
        user_data = {}
        if email:
            user_data["em"] = _sha256_text(email)
        if phone:
            ph = _sha256_phone(phone)
            if ph:
                user_data["ph"] = ph
        if obj.get("customer"):
            user_data["external_id"] = str(obj["customer"])
        if addr.get("country"):
            user_data["country"] = str(addr["country"]).lower()
        if addr.get("city"):
            user_data["ct"] = str(addr["city"]).lower()
        if addr.get("postal_code"):
            user_data["zp"] = str(addr["postal_code"]).lower()

        amount_cents = obj.get("amount_total")
        if amount_cents is None:
            amount_cents = obj.get("amount_received") or obj.get("amount_paid") or obj.get("amount")
        custom_data = {
            "order_id": str(obj.get("id") or event_id),
            "currency": (obj.get("currency") or "USD").upper(),
        }
        if isinstance(amount_cents, (int, float)):
            custom_data["value"] = round(float(amount_cents) / 100.0, 2)

        return {
            "event_id": ("stripe-" + event_id)[:64],
            "name": name,
            "payload": {
                "event_time": int(body.get("created") or time.time()),
                "user_data": user_data,
                "custom_data": custom_data,
                "source": {"provider": "stripe", "type": evt_type or "webhook"},
            },
        }

    if provider == "generic":
        event_id = body.get("event_id")
        name = body.get("name")
        if not isinstance(event_id, str) or not event_id:
            digest = hashlib.sha256(
                json.dumps(body, sort_keys=True).encode("utf-8")
            ).hexdigest()[:24]
            event_id = "wh-" + digest
        if not isinstance(name, str) or not name:
            name = "purchase"
        user_data = dict(body.get("user_data") or {}) if isinstance(body.get("user_data"), dict) else {}
        if body.get("email") and not user_data.get("em"):
            user_data["em"] = _sha256_text(body["email"])
        if body.get("phone") and not user_data.get("ph"):
            ph = _sha256_phone(body["phone"])
            if ph:
                user_data["ph"] = ph
        stored = {k: v for k, v in body.items() if k not in ("wk", "email", "phone")}
        stored["user_data"] = user_data
        stored.setdefault("event_time", int(time.time()))
        return {
            "event_id": event_id[:64],
            "name": name[:64],
            "payload": stored,
        }

    return None

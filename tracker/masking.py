# SPDX-License-Identifier: Apache-2.0
"""Masking for the admin UI.

Event payloads hold hashed email/phone plus ids and user agents; none of it is
raw PII, but it is still identifying enough that the admin screens should not
print it in full. Everything renders through here rather than being cut in a
template, so the rules are reviewable in one place.

Hashes are shown as a short prefix so two events can be compared (same buyer,
same event) without exposing the full digest.
"""

HASH_PREFIX = 10

#: Placeholder shown in place of a literal custom-header value. The admin
#: form treats a submitted placeholder as "keep the stored value", so this
#: exact string is part of the save contract, not just display text.
MASKED_HEADER_VALUE = "••••••••"

#: Payload keys whose values are shortened to a prefix.
HASH_KEYS = ("em", "ph", "fn", "ln", "external_id", "fbp", "fbc", "client_ip_hash")

#: Payload keys that are dropped entirely rather than shown.
SECRET_KEYS = (
    "access_token", "api_secret", "token", "secret", "wk", "password",
    "private_key", "client_secret", "refresh_token", "developer_token",
)

#: Config keys whose values are never rendered, only reported as set.
CREDENTIAL_KEYS = (
    "access_token", "api_secret", "token", "secret",
    "private_key", "client_secret", "refresh_token", "developer_token",
)


def mask_hash(value):
    """Return the first ``HASH_PREFIX`` characters, or a placeholder."""
    if value is None or value == "":
        return "—"
    text = str(value)
    if len(text) <= HASH_PREFIX:
        return text + "…"
    return text[:HASH_PREFIX] + "…"


def mask_email_or_phone(value):
    """Same as :func:`mask_hash`; hashed identifiers carry no readable parts."""
    return mask_hash(value)


def mask_ip(value):
    """Mask the host portion of an IPv4/IPv6 address for safe display."""
    if not value:
        return "—"
    text = str(value).strip()
    if "." in text:
        parts = text.split(".")
        if len(parts) == 4:
            return ".".join(parts[:3]) + ".*"
    if ":" in text:
        parts = text.split(":")
        prefix = [p for p in parts[:3] if p]
        return (":".join(prefix) if prefix else "") + ":*"
    return mask_hash(text)


def _mask_header_value(value):
    """Mask literal parts of one header value, keeping ``{{token}}`` parts.

    ``Bearer {{secret}}`` keeps its template token (it names the stored
    secret, it is not one) while a pasted literal token never renders.
    """
    import re

    text = str(value)
    parts = re.split(r"(\{\{[^}]*\}\})", text)
    masked = []
    for part in parts:
        if part.startswith("{{") and part.endswith("}}"):
            masked.append(part)
        elif part.strip():
            lead = " " if part[:1].isspace() else ""
            trail = " " if part[-1:].isspace() else ""
            masked.append(lead + MASKED_HEADER_VALUE + trail)
        elif part:
            masked.append(" ")
    return "".join(masked) or MASKED_HEADER_VALUE


def mask_headers_json(value):
    """Return *value* (a headers_json string) safe to render.

    Header names stay visible so the shape is recognisable; every literal
    value is replaced by :data:`MASKED_HEADER_VALUE`. Anything that does not
    parse as a JSON object collapses to the placeholder alone rather than
    rendering raw, since it may still carry a literal credential.
    """
    import json

    if value is None or value == "":
        return ""
    if isinstance(value, dict):
        parsed = value
    else:
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return MASKED_HEADER_VALUE
    if not isinstance(parsed, dict):
        return MASKED_HEADER_VALUE
    if not parsed:
        return "{}"
    return json.dumps(
        {str(k): _mask_header_value(v) for k, v in parsed.items()},
        indent=2, sort_keys=True, ensure_ascii=False)


def mask_config(config, credential_keys=CREDENTIAL_KEYS):
    """Split a destination config into displayable and redacted parts.

    Returns ``(shown, redacted)``: ``shown`` maps identifier keys to their
    values, ``redacted`` lists credential keys that are present. No credential
    value is ever returned.
    """
    shown, redacted = {}, []
    if not isinstance(config, dict):
        return shown, redacted
    for key, value in config.items():
        if key in credential_keys:
            if value:
                redacted.append(key)
            continue
        if key == "headers_json" and value:
            # Custom headers routinely carry literal API keys; never render
            # them, in the list or in the edit form.
            shown[key] = mask_headers_json(value)
        elif isinstance(value, (str, int, float, bool)) or value is None:
            shown[key] = value
        else:
            shown[key] = "…"
    return shown, redacted


def _mask_value(value):
    if isinstance(value, dict):
        return _mask_dict(value)
    if isinstance(value, list):
        return [_mask_value(item) for item in value]
    return value


def _mask_dict(mapping):
    result = {}
    for key, value in mapping.items():
        if key in SECRET_KEYS:
            continue
        if key in HASH_KEYS and not isinstance(value, (dict, list)):
            result[key] = mask_hash(value)
        elif key in ("email", "phone") and isinstance(value, str) and len(value) == 64:
            result[key] = mask_hash(value)
        else:
            result[key] = _mask_value(value)
    return result


def mask_payload(payload):
    """Return a payload safe to render: hashes shortened, secrets removed."""
    if not isinstance(payload, dict):
        return {}
    return _mask_dict(payload)


def mask_user_agent(value, limit=60):
    """Trim a user agent, which is only useful for coarse identification."""
    if not value:
        return "—"
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "…"


def mask_key(write_key):
    """Write keys are shown once on creation, then only as a short prefix."""
    if not write_key:
        return "—"
    text = str(write_key)
    if len(text) <= 8:
        return text[:2] + "…"
    return text[:6] + "…" + text[-2:]

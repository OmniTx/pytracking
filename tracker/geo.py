# SPDX-License-Identifier: Apache-2.0
"""Lightweight IP geolocation enrichment (header-first, cached public lookup).

Cloudflare / LiteSpeed GeoIP headers populate ``country``, ``ct``, and ``st``
at zero cost when present. On hosts without edge geo headers, :func:`lookup_ip_geo`
performs a short, cached lookup for real public IPs (never touching RFC 1918
private or RFC 5737 test-net addresses) unless disabled via
``PYTRACKING_IP_GEO=0``.
"""

from collections import OrderedDict
import ipaddress
import json
import os
import threading
import time
import urllib.request

_CACHE = OrderedDict()
_CACHE_LOCK = threading.Lock()
_CACHE_MAX = 1024
_CACHE_TTL = 3600 * 6
# Negative results are cached for 30 minutes: a failed lookup is almost
# always a transient provider/network problem, and retrying every 2 minutes
# per IP just adds latency to event intake for no fresher answer.
_FAIL_TTL = 1800
_MAX_RESPONSE_BYTES = 64 * 1024


def enabled():
    """True unless disabled via ``PYTRACKING_IP_GEO=0``."""
    return (os.environ.get("PYTRACKING_IP_GEO") or "1").strip().lower() not in (
        "0", "off", "false", "no"
    )


def is_public_ip(ip_str):
    """True when *ip_str* is a globally routable public IPv4/IPv6 address."""
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False
    return bool(addr.is_global and not addr.is_reserved and not addr.is_multicast)


def lookup_ip_geo(ip_str, timeout=1.5):
    """Return ``{country, country_name, region, city, isp}`` or ``{}``."""
    if not enabled() or not is_public_ip(ip_str):
        return {}
    key = str(ip_str).strip()
    now = time.monotonic()

    with _CACHE_LOCK:
        cached = _CACHE.get(key)
        if cached is not None:
            expires_at, data = cached
            if expires_at > now:
                _CACHE.move_to_end(key)
                return dict(data)
            _CACHE.pop(key, None)

    result = {}
    ok = False
    try:
        url = "https://ipwho.is/{0}".format(key)
        req = urllib.request.Request(
            url, headers={"Accept": "application/json", "User-Agent": "pytracking/1.0"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(_MAX_RESPONSE_BYTES).decode("utf-8", "replace")
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and parsed.get("success") is not False:
            cc = str(parsed.get("country_code") or "").strip().lower()
            if len(cc) == 2:
                ok = True
                conn = parsed.get("connection") if isinstance(parsed.get("connection"), dict) else {}
                result = {
                    "country": cc,
                    "country_name": str(parsed.get("country") or "").strip()[:80],
                    "region": str(parsed.get("region") or "").strip()[:64],
                    "city": str(parsed.get("city") or "").strip()[:64],
                    "isp": str(conn.get("isp") or conn.get("org") or "").strip()[:80],
                }
    except Exception:
        ok = False

    with _CACHE_LOCK:
        _CACHE[key] = (now + (_CACHE_TTL if ok else _FAIL_TTL), dict(result))
        while len(_CACHE) > _CACHE_MAX:
            _CACHE.popitem(last=False)
    return dict(result)


def enrich_user_data_geo(user_data, ip_str):
    """Return a copy of *user_data* enriched with IP geo when ``country``/``ct`` are absent."""
    ud = dict(user_data) if isinstance(user_data, dict) else {}
    if ud.get("country") and ud.get("ct"):
        return ud
    geo = lookup_ip_geo(ip_str)
    if not geo:
        return ud
    if geo.get("country") and not ud.get("country"):
        ud["country"] = geo["country"]
    if geo.get("city") and not ud.get("ct"):
        ud["ct"] = geo["city"].lower()[:64]
    if geo.get("region") and not ud.get("st"):
        ud["st"] = geo["region"].lower()[:64]
    return ud

# SPDX-License-Identifier: Apache-2.0
"""Configured display and database session timezone helpers.

Shared hosting (cPanel) servers often run MySQL and Python in UTC or US server
timezones. Configure ``PYTRACKING_TIMEZONE`` (for example ``+06:00``, ``+6``,
``6+``, ``UTC+6``, or ``Asia/Dhaka``) to pin both MySQL session ``NOW()`` /
``CURRENT_TIMESTAMP`` values and Python timestamp formatting. Defaults to
``+06:00`` when unset or malformed.
"""

from datetime import datetime, timedelta, timezone
import os
import re

DEFAULT_TIMEZONE = "+06:00"

_DEFAULT_TZ = timezone(timedelta(hours=6))
_OFFSET_RE = re.compile(
    r"^(?:(?:UTC|GMT)\s*)?(?P<sign>[+-]?)(?P<hours>\d{1,2})"
    r"(?::?(?P<minutes>\d{2}))?(?P<trail>[+-]?)$",
    re.IGNORECASE,
)


def _format_offset(td):
    total_seconds = int(td.total_seconds())
    sign = "+" if total_seconds >= 0 else "-"
    total_minutes = abs(total_seconds) // 60
    hours, minutes = divmod(total_minutes, 60)
    return "{0}{1:02d}:{2:02d}".format(sign, hours, minutes)


def parse_timezone(spec=None):
    """Parse *spec* (or ``PYTRACKING_TIMEZONE``) into ``(tzinfo, label)``.

    Falls back cleanly to UTC+06:00 when unset or unrecognised.
    """
    raw = os.environ.get("PYTRACKING_TIMEZONE") if spec is None else spec
    cleaned = (raw or "").strip()
    if not cleaned:
        return _DEFAULT_TZ, "UTC+06:00"

    upper = cleaned.upper()
    if upper in ("UTC", "GMT", "Z"):
        return timezone.utc, "UTC+00:00"

    match = _OFFSET_RE.match(cleaned)
    if match:
        sign = match.group("sign") or match.group("trail") or "+"
        if match.group("sign") and match.group("trail"):
            sign = None
        hours = int(match.group("hours"))
        minutes = int(match.group("minutes") or 0)
        if sign is not None and minutes < 60:
            total = hours * 60 + minutes
            if sign == "-":
                total = -total
            # Standard global/MySQL timezones span -12:00 through +14:00.
            if -12 * 60 <= total <= 14 * 60:
                td = timedelta(minutes=total)
                return timezone(td), "UTC" + _format_offset(td)

    try:
        from zoneinfo import ZoneInfo

        zi = ZoneInfo(cleaned)
        offset = _format_offset(datetime.now(zi).utcoffset() or timedelta(0))
        return zi, "{0} (UTC{1})".format(cleaned, offset)
    except Exception:
        return _DEFAULT_TZ, "UTC+06:00"


def get_timezone(spec=None):
    """Return the configured ``tzinfo`` object."""
    return parse_timezone(spec)[0]


def timezone_label(spec=None):
    """Return a human-readable label for the configured timezone."""
    return parse_timezone(spec)[1]


def mysql_offset(spec=None):
    """Return a strict ``+HH:MM`` or ``-HH:MM`` offset string for MySQL."""
    tz = get_timezone(spec)
    td = datetime.now(tz).utcoffset() or timedelta(0)
    return _format_offset(td)


def mysql_init_command(spec=None):
    """Return a ``SET time_zone = '+HH:MM'`` SQL command for PyMySQL."""
    return "SET time_zone = '{0}'".format(mysql_offset(spec))


def now(spec=None):
    """Return the current aware ``datetime`` in the configured timezone."""
    return datetime.now(get_timezone(spec))


def now_str(fmt="%Y-%m-%d %H:%M:%S", spec=None):
    """Format the current local time in the configured timezone."""
    return now(spec).strftime(fmt)


def to_unix(value, spec=None):
    """Convert a DB ``datetime`` (or Unix int) to integer UTC epoch seconds.

    MySQL ``DATETIME`` values come back naive in the session's ``time_zone``.
    Attaching the configured timezone before calling ``timestamp()`` ensures
    the epoch sent to providers matches real UTC even when the host OS uses a
    different timezone.
    """
    if value is None:
        return 0
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=get_timezone(spec))
        return int(value.timestamp())
    return 0


def format_dt(value, fmt="%Y-%m-%d %H:%M:%S", spec=None):
    """Format a ``datetime`` or Unix timestamp for display."""
    if value is None or value == "":
        return ""
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(get_timezone(spec))
        return value.strftime(fmt)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=get_timezone(spec)).strftime(fmt)
    return str(value)

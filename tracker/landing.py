# SPDX-License-Identifier: Apache-2.0
"""Configurable public landing page for the root URL (``GET /``).

Replaces the diagnostic dump on ``/`` with a clean public page (or redirect /
custom HTML) managed from the admin UI, so internal environment status, file
paths, worker PIDs, and route inventories are never exposed publicly.
"""

import html
import json

LANDING_SETTING_KEY = "landing_page"

VALID_MODES = ("page", "redirect", "custom_html")

DEFAULT_LANDING = {
    "mode": "page",
    "title": "First-Party Measurement Endpoint",
    "badge": "Service Active",
    "headline": "First-Party Analytics & Measurement",
    "description": (
        "This domain serves first-party storefront telemetry and server-side "
        "conversion delivery."
    ),
    "cta_label": "",
    "cta_url": "",
    "footer": "",
    "show_admin_link": False,
    "redirect_url": "",
    "custom_html": "",
}


def _safe_http_url(value):
    cleaned = str(value or "").strip()
    if not cleaned:
        return ""
    lower = cleaned.lower()
    if lower.startswith("https://") or lower.startswith("http://"):
        return cleaned[:500]
    return ""


def normalize_landing(raw):
    """Validate and coerce raw landing settings into a safe dictionary."""
    data = dict(DEFAULT_LANDING)
    if not isinstance(raw, dict):
        return data

    mode = str(raw.get("mode") or "page").strip().lower()
    data["mode"] = mode if mode in VALID_MODES else "page"

    for key, limit in (
        ("title", 120),
        ("badge", 60),
        ("headline", 180),
        ("description", 1000),
        ("cta_label", 60),
        ("footer", 200),
    ):
        val = raw.get(key)
        if val is not None:
            data[key] = str(val).strip()[:limit]

    data["cta_url"] = _safe_http_url(raw.get("cta_url"))
    data["redirect_url"] = _safe_http_url(raw.get("redirect_url"))
    data["show_admin_link"] = bool(raw.get("show_admin_link"))

    custom_html = raw.get("custom_html")
    if custom_html is not None:
        data["custom_html"] = str(custom_html)[:65000]
    return data


def load_landing(connection=None):
    """Read landing settings from ``site_settings``, falling back to defaults."""
    if connection is None:
        return dict(DEFAULT_LANDING)
    try:
        with connection.cursor() as cursor:
            cursor.execute(
                "SELECT value_json FROM site_settings WHERE setting_key = %s",
                (LANDING_SETTING_KEY,),
            )
            row = cursor.fetchone()
    except Exception:
        return dict(DEFAULT_LANDING)

    if not row or not row[0]:
        return dict(DEFAULT_LANDING)
    try:
        parsed = json.loads(row[0])
    except (TypeError, ValueError):
        return dict(DEFAULT_LANDING)
    return normalize_landing(parsed)


def save_landing(connection, data):
    """Persist normalized landing settings to ``site_settings``."""
    clean = normalize_landing(data)
    encoded = json.dumps(clean, separators=(",", ":"))
    with connection.cursor() as cursor:
        cursor.execute(
            "INSERT INTO site_settings (setting_key, value_json) "
            "VALUES (%s, %s) "
            "ON DUPLICATE KEY UPDATE value_json = VALUES(value_json)",
            (LANDING_SETTING_KEY, encoded),
        )
    connection.commit()
    return clean


def render_landing_html(cfg):
    """Render the clean default/customized public landing page."""
    cfg = normalize_landing(cfg)
    if cfg["mode"] == "custom_html" and cfg["custom_html"].strip():
        return cfg["custom_html"]

    title = html.escape(cfg["title"] or DEFAULT_LANDING["title"])
    badge = html.escape(cfg["badge"])
    headline = html.escape(cfg["headline"] or cfg["title"] or DEFAULT_LANDING["headline"])
    description = html.escape(cfg["description"])
    cta_label = html.escape(cfg["cta_label"])
    cta_url = html.escape(cfg["cta_url"])
    footer = html.escape(cfg["footer"])

    badge_html = f'<span class="badge">{badge}</span>' if badge else ""
    cta_html = (
        f'<div class="actions"><a class="btn" href="{cta_url}">{cta_label or cta_url}</a></div>'
        if cta_url
        else ""
    )
    footer_parts = []
    if footer:
        footer_parts.append(f"<span>{footer}</span>")
    if cfg["show_admin_link"]:
        footer_parts.append('<a href="/admin">Admin sign in</a>')
    footer_html = (
        f'<footer class="foot">{" &middot; ".join(footer_parts)}</footer>'
        if footer_parts
        else ""
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>{title}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@500;700&family=Manrope:wght@500;600;700;800&display=swap" rel="stylesheet">
<style>
  *,*::before,*::after{{box-sizing:border-box}}
  body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1.5rem;color:#0a0a0a;background:#f7f7f5;font:15px/1.6 Manrope,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
  .card{{width:100%;max-width:34rem;background:#fff;border:1px solid #e3e5e0;border-radius:2px;padding:2.25rem}}
  .brand{{display:flex;align-items:center;gap:.6rem;margin-bottom:1.6rem;font-weight:800;letter-spacing:-.02em}}
  .logo{{width:30px;height:30px;display:grid;place-items:center;background:#cdff32;color:#111608;font-size:17px;border-radius:2px}}
  .eyebrow{{margin-left:auto;font-family:"JetBrains Mono",ui-monospace,monospace;font-size:.65rem;font-weight:700;letter-spacing:.16em;text-transform:uppercase;color:#5f6360}}
  .badge{{display:inline-flex;align-items:center;gap:.45rem;font-family:"JetBrains Mono",ui-monospace,monospace;font-size:.68rem;font-weight:700;letter-spacing:.12em;text-transform:uppercase;color:#3f6212;background:#eef7d6;border-radius:2px;padding:.32rem .6rem;margin-bottom:1rem}}
  .badge::before{{content:"";width:7px;height:7px;border-radius:50%;background:#65a30d}}
  h1{{margin:0 0 .65rem;font-size:1.85rem;font-weight:800;line-height:1.15;letter-spacing:-.035em}}
  p{{margin:0;color:#5f6360;white-space:pre-line}}
  .actions{{margin-top:1.5rem}}
  .btn{{display:inline-block;padding:.65rem 1.15rem;background:#cdff32;color:#111608;text-decoration:none;font-size:.9rem;font-weight:800;border-radius:2px}}
  .btn:hover{{background:#b8e62b}}
  .foot{{margin-top:1.75rem;padding-top:1rem;border-top:1px solid #e3e5e0;font-size:.85rem;color:#5f6360;display:flex;gap:.5rem;flex-wrap:wrap}}
  .foot a{{color:#3f6212;text-decoration:none;font-weight:700}}
  .foot a:hover{{text-decoration:underline}}
  @media(prefers-color-scheme:dark){{body{{color:#eef2ea;background:#0c0e0c}}.card{{background:#121612;border-color:#242a24}}p{{color:#a8b0a6}}.foot{{border-color:#242a24;color:#a8b0a6}}.foot a{{color:#cdff32}}.badge{{background:#26300f;color:#cdff32}}.badge::before{{background:#cdff32}}.eyebrow{{color:#8b938a}}}}
</style>
</head>
<body>
  <main class="card">
    <div class="brand"><span class="logo" aria-hidden="true">◈</span>pytracking<span class="eyebrow">Endpoint</span></div>
    {badge_html}
    <h1>{headline}</h1>
    <p>{description}</p>
    {cta_html}
    {footer_html}
  </main>
</body>
</html>"""

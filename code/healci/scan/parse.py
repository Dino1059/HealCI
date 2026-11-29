"""HTML and header parsing shared by the real fetcher and the lab simulator.

Only structural facts are extracted (asset URLs, form targets, meta generator).
Page text and form values are never stored.
"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

SECRET_HEADERS = {"set-cookie", "authorization", "cookie", "proxy-authorization"}
KEEP_HEADERS = {
    "server", "x-powered-by", "strict-transport-security", "content-security-policy",
    "content-security-policy-report-only", "x-frame-options", "x-content-type-options", "referrer-policy",
    "permissions-policy", "access-control-allow-origin", "access-control-allow-credentials", "content-type",
    "location", "cache-control", "x-generator", "x-aspnet-version", "x-aspnetmvc-version", "via", "cf-ray",
    "x-wix-request-id", "x-shopify-stage", "x-drupal-cache", "x-pingback", "link", "x-xss-protection",
}


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def registrable(host: str) -> str:
    """Crude registrable domain (last two labels, three for common second-level suffixes)."""
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"com", "net", "org", "edu", "gov", "co", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def clean_headers(headers: dict[str, str]) -> dict[str, str]:
    return {k.lower(): v[:400] for k, v in headers.items() if k.lower() in KEEP_HEADERS and k.lower() not in SECRET_HEADERS}


def parse_set_cookie(lines: list[str]) -> list[dict]:
    """Cookie names and flags only. Values are dropped here and never leave this function."""
    out = []
    for line in lines:
        parts = [p.strip() for p in line.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}
        out.append({"name": name, "secure": "secure" in attrs, "httponly": "httponly" in attrs,
                    "samesite": (str(attrs["samesite"]).lower() if "samesite" in attrs else None),
                    "session": not ("max-age" in attrs or "expires" in attrs)})
    return out


def parse_html(html: str, base_url: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    base_host = registrable(host_of(base_url))
    scripts, styles, frames, forms, mixed = [], [], [], [], []
    is_https = base_url.startswith("https://")

    def absu(u: str) -> str:
        return urljoin(base_url, u)

    for s in soup.find_all("script"):
        src = s.get("src")
        if not src:
            scripts.append({"src": None, "inline": True, "integrity": False, "third_party": False})
            continue
        u = absu(src)
        scripts.append({"src": u, "inline": False, "integrity": bool(s.get("integrity")),
                        "third_party": registrable(host_of(u)) != base_host})
        if is_https and u.startswith("http://"):
            mixed.append({"type": "script", "url": u, "active": True})
    for l in soup.find_all("link"):
        rel = " ".join(l.get("rel") or [])
        href = l.get("href")
        if href and "stylesheet" in rel:
            u = absu(href)
            styles.append({"href": u, "integrity": bool(l.get("integrity")), "third_party": registrable(host_of(u)) != base_host})
            if is_https and u.startswith("http://"):
                mixed.append({"type": "style", "url": u, "active": True})
    for f in soup.find_all("iframe"):
        if f.get("src"):
            u = absu(f["src"])
            frames.append({"src": u})
            if is_https and u.startswith("http://"):
                mixed.append({"type": "iframe", "url": u, "active": True})
    for im in soup.find_all("img"):
        if im.get("src"):
            u = absu(im["src"])
            if is_https and u.startswith("http://"):
                mixed.append({"type": "image", "url": u, "active": False})
    for fm in soup.find_all("form"):
        action = absu(fm.get("action") or base_url)
        forms.append({"action": action, "method": (fm.get("method") or "get").lower(),
                      "has_password": bool(fm.find("input", {"type": "password"}))})
    gen = soup.find("meta", attrs={"name": re.compile("^generator$", re.I)})
    title = soup.title.string.strip()[:120] if soup.title and soup.title.string else None
    return {"scripts": scripts, "styles": styles, "iframes": frames, "forms": forms, "mixed": mixed,
            "generator": gen.get("content")[:120] if gen and gen.get("content") else None, "title": title,
            "script_urls": [s["src"] for s in scripts if s["src"]], "style_urls": [s["href"] for s in styles],
            "n_inline_scripts": sum(1 for s in scripts if s["inline"])}


def body_digest(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()

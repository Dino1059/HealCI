"""Lab site simulator.

A *profile* is a JSON description of a small business website: server banner,
headers, cookies, TLS state, page content, files that leak. `site_response` turns
it into the bytes a browser would receive, so the real parsing, fingerprinting and
rules run unchanged on simulated sites. Healing patches are operations on the
profile (healing/ops.py), which makes a re-scan after a patch a faithful test of
the patch inside the simulation.

Everything under profile["truth"] and profile["constraints"] is hidden from the
scanner and the agents: truth is the evaluation label, constraints are what the
functional-regression verifier (V3) checks.
"""
from __future__ import annotations

import copy
from urllib.parse import urlparse

from ..scan.fetch import HttpResult

SIG_BODIES = {
    "/.git/HEAD": b"ref: refs/heads/main\n",
    "/.env": b"APP_ENV=production\nDB_PASSWORD=redacted-lab-value\n",
    "/phpinfo.php": b"<html><body><h1>PHP Version 7.4.3</h1></body></html>",
    "/backup.zip": b"PK\x03\x04lab-backup",
    "/backup.sql": b"-- MySQL dump 10.13\nCREATE TABLE users (id int);\n",
    "/db.sql": b"-- MySQL dump 10.13\nCREATE TABLE users (id int);\n",
    "/wp-config.php.bak": b"<?php define('DB_PASSWORD', 'lab');\n",
    "/wp-config.php~": b"<?php define('DB_PASSWORD', 'lab');\n",
    "/xmlrpc.php": b"XML-RPC server accepts POST requests only.",
    "/wp-json/wp/v2/users": b'[{"id":1,"name":"admin","slug":"admin"}]',
    "/phpmyadmin/": b"<html><title>phpMyAdmin</title></html>",
    "/server-status": b"<html><title>Apache Server Status for lab</title></html>",
    "/wp-content/uploads/": b"<html><title>Index of /wp-content/uploads</title><h1>Index of /wp-content/uploads</h1></html>",
}
SEC_TXT = b"Contact: mailto:security@lab.test\nExpires: 2030-01-01T00:00:00Z\n"


def build_html(p: dict, https: bool) -> bytes:
    h = p["html"]
    scheme = "https" if https else "http"
    base = f"{scheme}://{p['host']}"
    head = [f"<title>{p['site_id']}</title>"]
    if h.get("generator"):
        head.append(f'<meta name="generator" content="{h["generator"]}">')
    for s in h.get("styles", []):
        head.append(f'<link rel="stylesheet" href="{s}">')
    for pl in h.get("plugins", []):
        ver = f"?ver={pl['ver']}" if pl.get("ver") else ""
        head.append(f'<link rel="stylesheet" href="{base}/wp-content/plugins/{pl["slug"]}/assets/style.css{ver}">')
    for s in h.get("scripts", []):
        src = s["src"] if "://" in s["src"] else base + s["src"]
        integ = ' integrity="sha384-lab" crossorigin="anonymous"' if s.get("integrity") else ""
        head.append(f'<script src="{src}"{integ}></script>')
    body = []
    for i in range(h.get("inline_scripts", 0)):
        body.append(f"<script>var lab{i}=1;</script>")
    for f in h.get("forms", []):
        pw = '<input type="password" name="pw">' if f.get("password") else ""
        action = f["action"] if "://" in f["action"] else base + f["action"]
        body.append(f'<form action="{action}" method="post"><input name="q">{pw}</form>')
    for i in range(h.get("images_http", 0)):
        body.append(f'<img src="http://img{i}.lab.test/p.png">')
    for u in h.get("iframes", []):
        body.append(f'<iframe src="{u}"></iframe>')
    return ("<!doctype html><html><head><meta charset=utf-8>" + "".join(head) + "</head><body>" + "".join(body) + "</body></html>").encode()


def _cookie_lines(p: dict) -> list[str]:
    out = []
    for c in p["cookies"]:
        s = f"{c['name']}=lab-value; Path=/"
        if c.get("secure"):
            s += "; Secure"
        if c.get("httponly"):
            s += "; HttpOnly"
        if c.get("samesite"):
            s += f"; SameSite={c['samesite']}"
        out.append(s)
    return out


def site_response(p: dict, scheme: str, path: str, range_bytes: int | None = None) -> tuple[int, dict, list[str], bytes]:
    """Return (status, headers, set-cookie lines, body) for one request to the simulated site."""
    https = scheme == "https"
    hdrs = {"content-type": "text/html; charset=UTF-8"}
    if p.get("server"):
        hdrs["server"] = p["server"]
    if p.get("x_powered_by"):
        hdrs["x-powered-by"] = p["x_powered_by"]
    if p.get("platform") == "wix":
        hdrs["x-wix-request-id"] = "lab"
    if p.get("platform") == "cloudflare":
        hdrs["cf-ray"] = "lab-LAX"
    if path in ("", "/"):
        if not https and p.get("redirect_http") and p["https"]:
            return 301, {**hdrs, "location": f"https://{p['host']}/"}, [], b""
        for k, v in p["headers"].items():
            if k == "strict-transport-security" and not https:
                continue
            hdrs[k] = v
        return 200, hdrs, _cookie_lines(p), build_html(p, https)
    if any(path.startswith(b) for b in p.get("blocked", [])):
        return 403, {"content-type": "text/html"}, [], b"forbidden"
    if path == "/wp-content/uploads/" and p.get("no_indexes"):
        return 403, {"content-type": "text/html"}, [], b"forbidden"
    if path == "/.well-known/security.txt":
        return (200, {"content-type": "text/plain"}, [], SEC_TXT) if p.get("security_txt") else (404, {"content-type": "text/html"}, [], b"not found")
    if p["exposed"].get(path) and path in SIG_BODIES:
        body = SIG_BODIES[path]
        ctype = "application/json" if path.endswith("users") else "text/html" if path.endswith("/") or path.endswith(".php") else "application/octet-stream"
        if path == "/xmlrpc.php":
            return 405, {"content-type": "text/plain"}, [], body
        return 200, {"content-type": ctype}, [], body[:range_bytes] if range_bytes else body
    return 404, {"content-type": "text/html"}, [], b"not found"


class LabFetcher:
    """Implements the Fetcher protocol over an in-memory profile (no sockets)."""

    def __init__(self, profile: dict):
        self.p = profile

    def dns(self, host: str) -> dict:
        return {"host": host, "addresses": ["203.0.113.7"], "private": False, "error": None}

    def tls(self, host: str, port: int = 443) -> dict:
        if not self.p["https"]:
            return {"supported": False, "error": "ConnectionRefusedError", "verify_ok": None, "verify_error_class": None}
        t = self.p["tls"]
        vec = t.get("verify_error_class")
        out = {"supported": True, "error": None, "protocol": t["protocol"], "cipher": "TLS_AES_256_GCM_SHA384",
               "verify_ok": vec is None, "verify_error_class": vec,
               "cert": {"subject_cn": host, "issuer_cn": "Lab CA", "san": [host], "not_before": "2026-01-01T00:00:00+00:00",
                        "not_after": "2027-01-01T00:00:00+00:00", "days_left": t["days_left"], "key_type": t["key_type"],
                        "key_bits": t["key_bits"], "sig_hash": t["sig_hash"], "self_signed": vec == "self_signed"}}
        if vec:
            out["verify_error"] = {"expired": "certificate has expired", "self_signed": "self-signed certificate",
                                   "untrusted_issuer": "unable to get local issuer certificate",
                                   "hostname_mismatch": "Hostname mismatch"}.get(vec, vec)
        return out

    def http(self, url: str, *, method: str = "GET", max_bytes: int = 1 << 20, range_bytes: int | None = None) -> HttpResult:
        u = urlparse(url)
        if u.scheme == "https" and not self.p["https"]:
            return HttpResult(url, url, None, error="ConnectError")
        status, hdrs, cookies, body = site_response(self.p, u.scheme, u.path or "/", range_bytes)
        chain = [{"url": url, "status": status, "location": hdrs.get("location")}]
        if status == 301:
            loc = hdrs["location"]
            s2, h2, c2, b2 = site_response(self.p, "https", "/", range_bytes)
            chain.append({"url": loc, "status": s2, "location": None})
            return HttpResult(url, loc, s2, h2, c2, b2[:max_bytes], chain)
        return HttpResult(url, url, status, hdrs, cookies, body[:max_bytes], chain)


def clone(p: dict) -> dict:
    return copy.deepcopy(p)

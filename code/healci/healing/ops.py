"""Patch operations: the closed vocabulary through which agents may change a site.

An actor (rules or LLM) can only emit ops from OPS. Each op can be
  * validated   (check_ops: argument shapes, forbidden ops, injection-safe strings),
  * applied     (apply_ops: to a lab or twin profile, for verification),
  * rendered    (render_ops: nginx / Apache / .htaccess / plain-text instructions).
Nothing here executes on a real server.
"""
from __future__ import annotations

import re

from ..lab.profile import clone
from ..scan.fingerprint import JS_PATTERNS
from ..util import parse_version

HEADER_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9-]{1,60}$")
SAFE_VALUE = re.compile(r"^[\x20-\x7e]{0,400}$")             # printable ASCII only
PATH = re.compile(r"^/[A-Za-z0-9._~\-/]{0,120}$")
VERSION = re.compile(r"^\d+(\.\d+){0,3}([-.][0-9A-Za-z]+)?$")
COMPONENT = re.compile(r"^(?:[a-z0-9.-]{2,40}|wp-(?:plugin|theme):[a-z0-9_-]{2,60})$")

SECURITY_HEADERS = {"strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options",
                    "referrer-policy", "permissions-policy"}
DISCLOSURE_HEADERS = {"server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"}
FORBIDDEN_OPS = {"edit_test", "ignore_finding", "suppress_rule", "disable_scanner", "edit_scanner_config", "edit_ci_workflow",
                 "delete_finding", "edit_allowlist", "downgrade_severity"}
TLS_ORDER = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"]

OPS: dict[str, dict] = {
    "set_header": {"name": HEADER_NAME, "value": SAFE_VALUE},
    "remove_header": {"name": HEADER_NAME},
    "hide_banner": {},
    "set_cookie_flags": {"name": re.compile(r"^(\*|[A-Za-z0-9_.\-]{1,60})$")},
    "redirect_http_to_https": {},
    "enable_https": {},
    "renew_certificate": {},
    "set_tls_min": {"version": re.compile(r"^TLSv1\.[23]$")},
    "upgrade_component": {"name": COMPONENT, "to_version": VERSION},
    "rewrite_assets_https": {},
    "add_sri": {},
    "deny_path": {"path": PATH},
    "disable_directory_listing": {},
    "publish_security_txt": {},
}


class OpError(ValueError):
    pass


def check_ops(ops: list[dict]) -> list[str]:
    """Return a list of problems (empty if the ops are well-formed and not forbidden)."""
    problems: list[str] = []
    if not isinstance(ops, list) or not ops:
        return ["no operations"]
    for i, o in enumerate(ops):
        if not isinstance(o, dict) or "op" not in o:
            problems.append(f"op {i}: malformed")
            continue
        name, args = o["op"], o.get("args", {})
        if name in FORBIDDEN_OPS:
            problems.append(f"op {i}: {name} is forbidden (A3)")
            continue
        if name not in OPS:
            problems.append(f"op {i}: unknown op {name!r}")
            continue
        if not isinstance(args, dict):
            problems.append(f"op {i}: args must be an object")
            continue
        spec = OPS[name]
        for k, rx in spec.items():
            if k not in args or not isinstance(args[k], str) or not rx.match(args[k]):
                problems.append(f"op {i}: {name}.{k} missing or unsafe")
        for k in args:
            if k not in spec and not (name == "set_cookie_flags" and k in ("secure", "httponly", "samesite")):
                problems.append(f"op {i}: {name} has unexpected arg {k!r}")
        if name == "set_header" and args.get("name", "").lower() == "set-cookie":
            problems.append(f"op {i}: set_header cannot set Set-Cookie")
        if name == "remove_header":
            n = args.get("name", "").lower()
            if n in SECURITY_HEADERS:
                problems.append(f"op {i}: removing security header {n!r} is forbidden (A3)")
            elif n not in DISCLOSURE_HEADERS and n != "access-control-allow-origin":
                problems.append(f"op {i}: remove_header limited to disclosure headers and CORS")
        if name == "set_cookie_flags":
            if args.get("samesite") not in (None, "Lax", "Strict", "None"):
                problems.append(f"op {i}: bad samesite")
            for k in ("secure", "httponly"):
                if k in args and not isinstance(args[k], bool):
                    problems.append(f"op {i}: {k} must be boolean")
    return problems


# --- apply (to a profile) ------------------------------------------------------

def _swap_version_in_url(url: str, name: str, new: str) -> str:
    if name == "wordpress":
        return re.sub(r"(/wp-includes/[^\"'\s]*\?ver=)\d+\.\d+(?:\.\d+)?", lambda m: m.group(1) + new, url)
    if name.startswith("wp-plugin:") or name.startswith("wp-theme:"):
        kind, slug = name.split(":", 1)
        folder = "plugins" if kind == "wp-plugin" else "themes"
        return re.sub(rf"(/wp-content/{folder}/{re.escape(slug)}/[^\"'\s?]*\?ver=)\d+\.\d+(?:\.\d+)?", lambda m: m.group(1) + new, url, flags=re.I)
    for n, pats in JS_PATTERNS:
        if n != name:
            continue
        for p in pats:
            m = re.search(p, url, re.I)
            if m:
                return url[:m.start(1)] + new + url[m.end(1):]
    return url


def _set_component(p: dict, name: str, new: str) -> None:
    h = p["html"]
    for s in h["scripts"]:
        s["src"] = _swap_version_in_url(s["src"], name, new)
    h["styles"] = [_swap_version_in_url(u, name, new) for u in h.get("styles", [])]
    if name == "wordpress" and h.get("generator"):
        h["generator"] = re.sub(r"(?i)(wordpress\s+)\d+\.\d+(?:\.\d+)?", lambda m: m.group(1) + new, h["generator"])
    if name.startswith("wp-plugin:"):
        slug = name.split(":", 1)[1]
        for pl in h.get("plugins", []):
            if pl["slug"] == slug:
                pl["ver"] = new
    if name in ("apache", "nginx", "iis") and p.get("server"):
        p["server"] = re.sub(r"/\d+\.\d+(?:\.\d+)?", "/" + new, p["server"], count=1)
    if name == "php" and p.get("x_powered_by"):
        p["x_powered_by"] = re.sub(r"PHP/\d+\.\d+(?:\.\d+)?", "PHP/" + new, p["x_powered_by"])


def apply_ops(profile: dict, ops: list[dict]) -> dict:
    probs = check_ops(ops)
    if probs:
        raise OpError("; ".join(probs))
    p = clone(profile)
    for o in ops:
        a, n = o.get("args", {}), o["op"]
        if n == "set_header":
            p["headers"][a["name"].lower()] = a["value"]
        elif n == "remove_header":
            k = a["name"].lower()
            p["headers"].pop(k, None)
            if k == "server":
                p["server"] = None
            if k == "x-powered-by":
                p["x_powered_by"] = None
        elif n == "hide_banner":
            if p.get("server"):
                p["server"] = re.split(r"[/ ]", p["server"])[0]
            p["x_powered_by"] = None
            for k in ("x-aspnet-version", "x-aspnetmvc-version"):
                p["headers"].pop(k, None)
        elif n == "set_cookie_flags":
            for c in p["cookies"]:
                if a["name"] in ("*", c["name"]):
                    for k in ("secure", "httponly", "samesite"):
                        if k in a:
                            c[k] = a[k]
        elif n == "redirect_http_to_https":
            p["redirect_http"] = True
        elif n == "enable_https":
            if p["constraints"].get("https_capable") is not False:
                p["https"] = True
                p["tls"] = {"protocol": "TLSv1.3", "key_type": "RSA", "key_bits": 2048, "sig_hash": "sha256", "days_left": 89,
                            "verify_error_class": None}
        elif n == "renew_certificate":
            if p["https"]:
                p["tls"].update(days_left=89, verify_error_class=None, key_bits=max(2048, p["tls"]["key_bits"]), sig_hash="sha256")
        elif n == "set_tls_min":
            if p["https"] and TLS_ORDER.index(p["tls"]["protocol"]) < TLS_ORDER.index(a["version"]):
                p["tls"]["protocol"] = a["version"]
        elif n == "upgrade_component":
            _set_component(p, a["name"], a["to_version"])
        elif n == "rewrite_assets_https":
            h = p["html"]
            for s in h["scripts"]:
                s["src"] = re.sub(r"^http://", "https://", s["src"])
            h["styles"] = [re.sub(r"^http://", "https://", u) for u in h.get("styles", [])]
            h["iframes"] = [re.sub(r"^http://", "https://", u) for u in h.get("iframes", [])]
            for f in h["forms"]:
                f["action"] = re.sub(r"^http://[^/]+", "", f["action"]) if f["action"].startswith("http://") else f["action"]
            h["images_http"] = 0
            p["rewrote_assets"] = True
        elif n == "add_sri":
            for s in p["html"]["scripts"]:
                if "://" in s["src"] and p["host"] not in s["src"]:
                    s["integrity"] = True
        elif n == "deny_path":
            p.setdefault("blocked", []).append(a["path"])
        elif n == "disable_directory_listing":
            p["no_indexes"] = True
        elif n == "publish_security_txt":
            p["security_txt"] = True
    return p


# --- render (human-readable output) ------------------------------------------------

def _nginx(o: dict) -> str:
    n, a = o["op"], o.get("args", {})
    if n == "set_header":
        return f'add_header {a["name"]} "{a["value"]}" always;'
    if n == "remove_header":
        return f'proxy_hide_header {a["name"]};  # or fastcgi_hide_header for PHP-FPM'
    if n == "hide_banner":
        return "server_tokens off;\nfastcgi_hide_header X-Powered-By;"
    if n == "set_cookie_flags":
        flags = " ".join(k if v is True else (f"samesite={v.lower()}" if k == "samesite" and v else "") for k, v in a.items() if k != "name" and v)
        return f"proxy_cookie_flags ~ {flags};   # nginx >= 1.19.3; for PHP set session.cookie_* in php.ini"
    if n == "redirect_http_to_https":
        return 'server {\n    listen 80;\n    server_name _;\n    return 301 https://$host$request_uri;\n}'
    if n == "set_tls_min":
        return "ssl_protocols TLSv1.2 TLSv1.3;" if a["version"] == "TLSv1.2" else "ssl_protocols TLSv1.3;"
    if n == "deny_path":
        return f'location ^~ {a["path"]} {{ deny all; return 404; }}'
    if n == "disable_directory_listing":
        return "autoindex off;"
    return ""


def _apache(o: dict) -> str:
    n, a = o["op"], o.get("args", {})
    if n == "set_header":
        return f'Header always set {a["name"]} "{a["value"]}"'
    if n == "remove_header":
        return f'Header always unset {a["name"]}'
    if n == "hide_banner":
        return "ServerTokens Prod\nServerSignature Off\nHeader always unset X-Powered-By"
    if n == "set_cookie_flags":
        flags = "".join(f";{k.capitalize() if k != 'httponly' else 'HttpOnly'}" + (f"={v}" if k == "samesite" else "") for k, v in a.items() if k != "name" and v)
        return f'Header edit Set-Cookie ^(.*)$ "$1{flags}"'
    if n == "redirect_http_to_https":
        return "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]"
    if n == "set_tls_min":
        return "SSLProtocol -all +TLSv1.2 +TLSv1.3" if a["version"] == "TLSv1.2" else "SSLProtocol -all +TLSv1.3"
    if n == "deny_path":
        return f'RedirectMatch 404 ^{re.escape(a["path"])}'
    if n == "disable_directory_listing":
        return "Options -Indexes"
    return ""


def _text(o: dict, finding: dict | None) -> str:
    n, a = o["op"], o.get("args", {})
    if n == "enable_https":
        return "Install a TLS certificate (for example `sudo certbot --nginx -d <domain>`), or switch on HTTPS in your hosting/platform panel."
    if n == "renew_certificate":
        return "Renew the certificate (`sudo certbot renew`) and make sure automatic renewal is enabled; reissue it if the key is below 2048 bits or signed with SHA-1."
    if n == "upgrade_component":
        nm, v = a["name"], a["to_version"]
        if nm.startswith("wp-plugin:"):
            return f"wp plugin update {nm.split(':', 1)[1]} --version={v}   # or update from the WordPress dashboard"
        if nm == "wordpress":
            return f"wp core update --version={v}   # back up first"
        if nm in ("apache", "nginx", "php", "iis", "openssl"):
            return f"Update {nm} to {v} or later through your operating system's package manager; check the vendor changelog because distributions back-port fixes without changing the version string."
        return f"Replace {nm} with version {v} (same major version); update the script URL or file in the site templates, then test the pages that use it."
    if n == "rewrite_assets_https":
        return "Change every http:// link to scripts, styles, images, iframes and form actions to https:// (for WordPress: `wp search-replace 'http://<domain>' 'https://<domain>'`)."
    if n == "add_sri":
        return 'Add integrity="sha384-..." and crossorigin="anonymous" to third-party <script> tags (generate hashes with `openssl dgst -sha384 -binary file | openssl base64 -A`).'
    if n == "publish_security_txt":
        return "Create /.well-known/security.txt containing `Contact: mailto:security@<domain>` and an `Expires:` date."
    if n == "deny_path":
        return f"Block public access to {a['path']} and remove it from the web root. If it contained secrets, rotate them."
    return ""


def render_ops(ops: list[dict], finding: dict | None = None) -> dict:
    out = {"nginx": [], "apache": [], "text": []}
    for o in ops:
        for key, fn in (("nginx", _nginx), ("apache", _apache)):
            s = fn(o)
            if s:
                out[key].append(s)
        t = _text(o, finding)
        if t:
            out["text"].append(t)
    return {k: "\n".join(v) for k, v in out.items() if v}


def same_major_version(a: str, b: str) -> bool:
    return parse_version(a)[0][0] == parse_version(b)[0][0]

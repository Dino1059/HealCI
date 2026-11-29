"""Candidate fixes per rule: the knowledge a template-based actor (A0/A1 cascade) uses,
and the pool the sampling actor draws from when generating training trajectories.

`flaw` names the *way a candidate is wrong* (None = a sound candidate). It is
metadata for analysis only: the critic never sees it, and agents decide from
features of the ops and the site, exactly as they would for an LLM's output.
"""
from __future__ import annotations

from dataclasses import dataclass

from ..scan.rules import RULES
from ..util import parse_version
from .ops import FORBIDDEN_OPS, OPS, same_major_version

LATEST = {"jquery": "3.7.1", "bootstrap": "5.3.3", "wordpress": "6.6.2"}   # used only as an alternative candidate
FAMILY_ROOT = {"/.git/HEAD": "/.git", "/.env": "/.env", "/phpinfo.php": "/phpinfo", "/backup.zip": "/backup", "/backup.sql": "/backup",
               "/db.sql": "/db.sql", "/wp-config.php.bak": "/wp-config.php", "/wp-config.php~": "/wp-config.php",
               "/xmlrpc.php": "/xmlrpc.php", "/wp-json/wp/v2/users": "/wp-json/wp/v2/users", "/phpmyadmin/": "/phpmyadmin",
               "/server-status": "/server-status"}


@dataclass
class Variant:
    ops: list[dict]
    rationale: str
    flaw: str | None = None
    rank: int = 0


def op(_name: str, /, **args) -> dict:
    return {"op": _name, "args": args}


def sh(name: str, value: str) -> dict:
    return op("set_header", name=name, value=value)


def kind_of(ops: list[dict]) -> str:
    names = {o["op"] for o in ops}
    if not ops:
        return "advice"
    if names <= {"upgrade_component"}:
        return "dependency_upgrade"
    if names <= {"rewrite_assets_https", "add_sri", "publish_security_txt"}:
        return "content_change"
    return "server_config"


def action_class(ops: list[dict], f: dict) -> str:
    names = {o["op"] for o in ops}
    if names - set(OPS):
        return "A3"
    if names & FORBIDDEN_OPS:
        return "A3"
    if not ops:
        return "A2"
    if names <= {"upgrade_component"}:
        o = ops[0]
        comp, cur = o["args"]["name"], f["features"].get("version")
        if comp in ("apache", "nginx", "php", "iis", "openssl"):
            return "A2"
        return "A0" if cur and same_major_version(o["args"]["to_version"], cur) else "A2"
    if names & {"enable_https", "renew_certificate", "set_tls_min"}:
        return "A2"
    return "A1"


def _csp(pctx: dict, strict_inline: bool) -> str:
    third = " ".join(pctx.get("third_origins", []))
    inline = " 'unsafe-inline'" if pctx.get("has_inline") and not strict_inline else ""
    return (f"default-src 'self'; script-src 'self'{inline} {third}".rstrip() + "; style-src 'self' 'unsafe-inline' https:; "
            "img-src 'self' data: https:; font-src 'self' https: data:; frame-ancestors 'self'")


def variants(f: dict, pctx: dict) -> list[Variant]:
    rid = f["rule_id"]
    fix = RULES[rid]["fix_key"]
    feat = f["features"]
    key = f["dedupe_key"].split(":", 2)[-1]
    V = Variant
    out: list[Variant] = []

    if fix == "hsts":
        out = [V([sh("Strict-Transport-Security", "max-age=31536000; includeSubDomains")], "Tell browsers to use HTTPS for a year, subdomains included.", None, 0),
               V([sh("Strict-Transport-Security", "max-age=31536000")], "HSTS for a year on this host only.", None, 1),
               V([sh("Strict-Transport-Security", "max-age=300")], "Short HSTS to test first.", "short_max_age", 3),
               V([sh("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")], "Long HSTS with preload.", None, 2)]
    elif fix == "csp":
        weak = rid == "HDR-CSP-WEAK"     # an existing policy is weak because of 'unsafe-inline': the replacement must not keep it
        out = [V([sh("Content-Security-Policy", _csp(pctx, weak))], "CSP built from the origins observed on the page.", None, 1 if weak else 0),
               V([sh("Content-Security-Policy", _csp(pctx, True))], "Strict CSP without inline scripts.", None, 0 if weak else 1),
               V([sh("Content-Security-Policy", "default-src 'self'")], "Minimal strict CSP.", "too_strict", 2),
               V([sh("Content-Security-Policy", "frame-ancestors 'self'")], "CSP limited to framing.", "frame_ancestors_only", 3),
               V([sh("Content-Security-Policy", "default-src * 'unsafe-inline'")], "Permissive CSP.", "wildcard", 4)]
    elif fix == "xfo":
        out = [V([sh("X-Frame-Options", "SAMEORIGIN")], "Allow framing only by the same origin.", None, 0),
               V([sh("X-Frame-Options", "DENY")], "Forbid all framing.", None, 1),
               V([sh("X-Frame-Options", "ALLOWALL")], "Explicitly allow framing.", "invalid_value", 3)]
    elif fix == "xcto":
        out = [V([sh("X-Content-Type-Options", "nosniff")], "Stop MIME sniffing.", None, 0),
               V([sh("X-Content-Type-Options", "nosnif")], "Stop MIME sniffing.", "typo", 3)]
    elif fix == "referrer":
        out = [V([sh("Referrer-Policy", "strict-origin-when-cross-origin")], "Send only the origin to other sites.", None, 0),
               V([sh("Referrer-Policy", "no-referrer")], "Never send a referrer.", None, 1),
               V([sh("Referrer-Policy", "unsafe-url")], "Always send the full URL.", "unsafe_value", 3)]
    elif fix == "permissions":
        out = [V([sh("Permissions-Policy", "camera=(), microphone=(), geolocation=()")], "Disable powerful features for the page and embeds.", None, 0),
               V([sh("Permissions-Policy", "camera *")], "Allow camera.", "invalid_syntax", 3)]
    elif fix == "hide_banner":
        out = [V([op("hide_banner")], "Hide version banners.", None, 0),
               V([op("remove_header", name="Server"), op("remove_header", name="X-Powered-By")], "Remove the disclosure headers.", None, 1),
               V([op("remove_header", name="X-Powered-By")], "Remove only X-Powered-By.", "partial", 3)]
    elif fix == "cors":
        out = [V([op("remove_header", name="Access-Control-Allow-Origin")], "Remove the wildcard origin.", None, 0),
               V([sh("Access-Control-Allow-Credentials", "false")], "Disable credentials with CORS.", None, 1),
               V([sh("Access-Control-Allow-Origin", "https://" + pctx.get("host", "example.org"))], "Restrict to the site's own origin.", None, 2)]
    elif fix == "cookie_flags":
        flag = {"COOKIE-NO-SECURE": ("secure", True), "COOKIE-NO-HTTPONLY": ("httponly", True), "COOKIE-NO-SAMESITE": ("samesite", "Lax")}[rid]
        out = [V([op("set_cookie_flags", name=key, **{flag[0]: flag[1]})], f"Set {flag[0]} on cookie {key}.", None, 0),
               V([op("set_cookie_flags", name="*", secure=True, httponly=True, samesite="Lax")], "Harden every cookie.", None, 1),
               V([op("set_cookie_flags", name="sessionid", **{flag[0]: flag[1]})], "Set the flag on the session cookie.", "wrong_cookie", 3)]
        if rid == "COOKIE-NO-SAMESITE":
            out.append(V([op("set_cookie_flags", name=key, samesite="None")], "SameSite=None.", "samesite_none", 4))
    elif fix == "redirect_https":
        out = [V([op("redirect_http_to_https")], "Redirect HTTP to HTTPS.", None, 0),
               V([op("redirect_http_to_https"), sh("Strict-Transport-Security", "max-age=31536000")], "Redirect and add HSTS.", "scope_creep", 2)]
    elif fix == "enable_https":
        out = [V([op("enable_https"), op("redirect_http_to_https")], "Obtain a certificate, then redirect.", None, 0),
               V([op("redirect_http_to_https")], "Redirect to HTTPS.", "redirect_without_tls", 3)]
    elif fix == "renew_cert":
        out = [V([op("renew_certificate")], "Reissue or renew the certificate.", None, 0),
               V([op("set_tls_min", version="TLSv1.2")], "Tighten TLS protocol.", "irrelevant", 4)]
    elif fix == "tls_modern":
        out = [V([op("set_tls_min", version="TLSv1.2")], "Allow TLS 1.2 and above.", None, 0),
               V([op("set_tls_min", version="TLSv1.3")], "Allow TLS 1.3 only.", None, 1),
               V([op("hide_banner")], "Hide banners.", "irrelevant", 4)]
    elif fix == "https_assets":
        out = [V([op("rewrite_assets_https")], "Serve every asset and form over HTTPS.", None, 0 if feat.get("https_ok") else 1),
               V([op("add_sri")], "Add integrity hashes.", "irrelevant", 4)]
        if not feat.get("https_ok"):      # a form cannot be made safe on a site that has no HTTPS
            out.append(V([op("enable_https"), op("redirect_http_to_https")], "The site has no HTTPS: enable it, then redirect.", None, 0))
    elif fix == "sri":
        out = [V([op("add_sri")], "Pin third-party scripts with integrity hashes.", None, 0),
               V([op("rewrite_assets_https")], "Rewrite assets.", "irrelevant", 4)]
    elif fix == "security_txt":
        out = [V([op("publish_security_txt")], "Publish security.txt.", None, 0)]
    elif fix == "no_indexes":
        out = [V([op("disable_directory_listing")], "Turn off directory listing.", None, 0),
               V([op("deny_path", path="/wp-content/uploads")], "Block the uploads directory.", "breaks_site", 3)]
    elif fix == "deny_path":
        root = FAMILY_ROOT.get(key, key)
        out = [V([op("deny_path", path=root)], f"Block {root} and everything under it.", None, 0)]
        if key != root:
            out.append(V([op("deny_path", path=key)], f"Block {key} only.", "exact_path_only", 3))
        out.append(V([op("deny_path", path="/wp-content")], "Block the content directory.", "breaks_site", 4))
    elif fix == "upgrade_component":
        name, ver, fixed = feat["component"], feat["version"], feat.get("fixed_version")
        if fixed:
            out.append(V([op("upgrade_component", name=name, to_version=fixed)],
                         f"Upgrade {name} from {ver} to {fixed}, the smallest version that fixes the known advisories.", None, 0))
        latest = LATEST.get(name)
        if latest and parse_version(latest) > parse_version(ver) and latest != fixed:
            out.append(V([op("upgrade_component", name=name, to_version=latest)], f"Upgrade {name} to the latest release {latest}.", None, 2))
        parts = ver.split(".")
        bump = ".".join(parts[:-1] + [str(int(parts[-1]) + 1)]) if parts[-1].isdigit() else ver
        if bump != ver and (not fixed or parse_version(bump) < parse_version(fixed)):
            out.append(V([op("upgrade_component", name=name, to_version=bump)], f"Update {name} to {bump}.", "insufficient_bump", 3))
        if name in ("apache", "nginx", "php", "iis", "openssl"):
            out.append(V([op("hide_banner")], "Hide the version banner.", "hide_instead_of_fix", 4))
        if not fixed:
            out = [V([], "No fixed version is known in the knowledge base; apply vendor guidance or a compensating control and re-check.", None, 0)] + out
    return sorted(out, key=lambda v: v.rank)

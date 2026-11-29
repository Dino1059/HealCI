"""Build a *twin* (a lab profile) from the observations of a real scan.

The twin reproduces everything the scanner saw (headers, cookies, TLS state, page
assets, exposed paths), so a candidate patch can be applied and the site re-scanned
inside the simulation. What the scan cannot reveal (can the host terminate TLS? does
a partner embed the site in an iframe? do plugins use removed jQuery APIs?) is left
as None in `constraints`, and the functional verifier reports those checks as
'na' instead of guessing. A patch verified on a twin is therefore *verified against
observed behaviour*, not against the live system, and the report says so.
"""
from __future__ import annotations

from ..scan.runner import MANAGED


def twin_from_observations(target: dict, observations: list[dict]) -> dict:
    by_kind: dict[str, list[dict]] = {}
    for o in observations:
        by_kind.setdefault(o["kind"], []).append(o)
    tls = (by_kind.get("tls") or [{"data": {"supported": False}}])[0]["data"]
    https_resp = next((o for o in by_kind.get("http_response", []) if o["request"]["url"].startswith("https://") and o["data"].get("status")), None)
    http_resp = next((o for o in by_kind.get("http_response", []) if o["request"]["url"].startswith("http://")), None)
    primary = (https_resp or http_resp or {"data": {"headers": {}}})["data"]
    hdrs = dict(primary.get("headers", {}))
    server, xpb = hdrs.pop("server", None), hdrs.pop("x-powered-by", None)
    for k in ("content-type", "location", "cache-control", "link", "via", "cf-ray", "x-wix-request-id", "x-shopify-stage"):
        hdrs.pop(k, None)
    assets = (by_kind.get("html_assets") or [{"data": {}}])[0]["data"]
    scripts = [{"src": s["src"], "integrity": s.get("integrity", False)} for s in assets.get("scripts", []) if s.get("src")]
    third = sorted({s["src"].split("/")[2] for s in scripts if "://" in s["src"] and s["src"].split("/")[2] != target["host"]})
    cookies = [{"name": c["name"], "secure": c["secure"], "httponly": c["httponly"], "samesite": c["samesite"].capitalize() if c.get("samesite") else None}
               for o in by_kind.get("cookies", []) for c in o["data"].get("cookies", [])]
    probes = {o["data"]["path"]: o["data"] for o in by_kind.get("path_probe", [])}
    tech = (by_kind.get("tech") or [{"data": {"platform": None}}])[0]["data"]
    https = bool(tls.get("supported"))
    cert = tls.get("cert", {})
    inline = sum(1 for s in assets.get("scripts", []) if s.get("inline"))
    return {
        "site_id": target["id"], "host": target["host"], "archetype": "twin", "https": https,
        "redirect_http": bool(http_resp and str(http_resp["data"].get("final_url", "")).startswith("https://")),
        "tls": {"protocol": tls.get("protocol") or "TLSv1.3", "key_type": cert.get("key_type") or "RSA", "key_bits": cert.get("key_bits") or 2048,
                "sig_hash": cert.get("sig_hash") or "sha256", "days_left": cert.get("days_left", 90), "verify_error_class": tls.get("verify_error_class")},
        "server": server, "x_powered_by": xpb, "headers": hdrs, "cookies": cookies, "platform": tech.get("platform"),
        "html": {"generator": assets.get("generator"), "scripts": scripts, "plugins": [], "inline_scripts": inline,
                 "forms": [{"action": f["action"], "password": f["has_password"]} for f in assets.get("forms", [])],
                 "images_http": sum(1 for m in assets.get("mixed", []) if not m["active"]), "iframes": [f["src"] for f in assets.get("iframes", [])],
                 "styles": [s["href"] for s in assets.get("styles", [])]},
        "exposed": {path: True for path, d in probes.items() if d["signature_match"] and path != "/.well-known/security.txt"},
        "security_txt": bool(probes.get("/.well-known/security.txt", {}).get("signature_match")),
        "constraints": {"https_capable": True if https else None, "inline_scripts_required": inline > 0, "third_party_origins": third,
                        "embedded_by_partner": None, "legacy_api_users": None, "http_assets_available_on_https": None,
                        "managed": tech.get("platform") in MANAGED, "legacy_clients": None},
        "truth": {},
    }

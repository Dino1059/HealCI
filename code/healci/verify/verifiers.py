"""Verification of a candidate patch. Five checks, cheapest first.

  V1 policy        closed op vocabulary, injection-safe arguments, ops allowed for this rule, forbidden ops (A3)
  V2 re-scan       apply the patch to the site profile, scan again with the *same* rules:
                   the finding must be gone and no new finding of rubric severity >= low may appear
  V3 regression    does the site still work? checked against hidden constraints (inline scripts, third-party
                   origins, HTTPS capability, legacy clients, partner framing, removed jQuery APIs, asset paths)
  V4 oracle        an independent semantic check of the fix that does not use the scanner's matching code
                   (catches patches that merely satisfy the scanner: invalid header values, hidden banners, ...)
  V5 minimality    soft: no more operations than the minimal fix needs

A patch is *verified* iff V1, V2 and V4 pass and V3 does not fail ('na' means the twin could not tell,
and the report says so). V4 and V3 constraints are never shown to the actor or the critic.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..healing.ops import OpError, apply_ops, check_ops
from ..lab.profile import LabFetcher, clone
from ..scan.fingerprint import JS_PATTERNS
from ..scan.rules import RULES
from ..scan.runner import ScanResult, scan_target
from ..util import canonical_json, parse_version, sha256_bytes, utcnow

ALLOWED = {
    "hsts": ({"set_header"}, {"strict-transport-security"}),
    "csp": ({"set_header"}, {"content-security-policy"}),
    "xfo": ({"set_header"}, {"x-frame-options", "content-security-policy"}),
    "xcto": ({"set_header"}, {"x-content-type-options"}),
    "referrer": ({"set_header"}, {"referrer-policy"}),
    "permissions": ({"set_header"}, {"permissions-policy"}),
    "hide_banner": ({"hide_banner", "remove_header"}, {"server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"}),
    "cors": ({"remove_header", "set_header"}, {"access-control-allow-origin", "access-control-allow-credentials"}),
    "cookie_flags": ({"set_cookie_flags"}, set()),
    "redirect_https": ({"redirect_http_to_https"}, set()),
    "enable_https": ({"enable_https", "redirect_http_to_https"}, set()),
    "renew_cert": ({"renew_certificate"}, set()),
    "tls_modern": ({"set_tls_min"}, set()),
    "https_assets": ({"rewrite_assets_https", "enable_https", "redirect_http_to_https"}, set()),
    "sri": ({"add_sri"}, set()),
    "security_txt": ({"publish_security_txt"}, set()),
    "no_indexes": ({"disable_directory_listing", "deny_path"}, set()),
    "deny_path": ({"deny_path"}, set()),
    "upgrade_component": ({"upgrade_component"}, set()),
}
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
MIN_OPS = {"hide_banner": 1, "enable_https": 2, "deny_path": 1}
SAFE_REFERRER = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "origin-when-cross-origin", "no-referrer-when-downgrade"}
SITE_ASSET_PREFIXES = ["/wp-content", "/wp-includes", "/assets", "/static", "/css", "/js", "/images", "/img"]
FAMILY_SIBLINGS = {
    "/.git": ["/.git/HEAD", "/.git/config", "/.git/index"], "/.env": ["/.env", "/.env.local", "/.env.production"],
    "/phpinfo": ["/phpinfo.php"], "/backup": ["/backup.zip", "/backup.sql", "/backup.tar.gz"], "/db.sql": ["/db.sql"],
    "/wp-config.php": ["/wp-config.php.bak", "/wp-config.php~", "/wp-config.php.old"], "/xmlrpc.php": ["/xmlrpc.php"],
    "/wp-json/wp/v2/users": ["/wp-json/wp/v2/users"], "/phpmyadmin": ["/phpmyadmin/", "/phpmyadmin/index.php"], "/server-status": ["/server-status"],
}


def _csp(v: str) -> dict[str, list[str]]:
    d = {}
    for part in (v or "").split(";"):
        t = part.strip().split()
        if t:
            d[t[0].lower()] = t[1:]
    return d


def component_version(p: dict, name: str) -> str | None:
    """Read a component's version straight from the profile (independent of the scanner's fingerprinting)."""
    urls = [s["src"] for s in p["html"]["scripts"]] + list(p["html"].get("styles", []))
    if name in ("apache", "nginx", "iis"):
        m = re.search(r"/(\d+\.\d+(?:\.\d+)?)", p.get("server") or "")
        return m.group(1) if m else None
    if name == "php":
        m = re.search(r"PHP/(\d+\.\d+(?:\.\d+)?)", p.get("x_powered_by") or "")
        return m.group(1) if m else None
    if name == "wordpress":
        m = re.search(r"(?i)wordpress\s+(\d+\.\d+(?:\.\d+)?)", p["html"].get("generator") or "")
        if m:
            return m.group(1)
        for u in urls:
            m = re.search(r"/wp-includes/[^\"'\s]*\?ver=(\d+\.\d+(?:\.\d+)?)", u)
            if m:
                return m.group(1)
        return None
    if name.startswith("wp-plugin:"):
        slug = name.split(":", 1)[1]
        for pl in p["html"].get("plugins", []):
            if pl["slug"] == slug:
                return pl.get("ver")
        for u in urls:
            m = re.search(rf"/wp-content/plugins/{re.escape(slug)}/[^\"'\s?]*\?ver=(\d+\.\d+(?:\.\d+)?)", u, re.I)
            if m:
                return m.group(1)
        return None
    for n, pats in JS_PATTERNS:
        if n == name:
            for u in urls:
                for pat in pats:
                    m = re.search(pat, u, re.I)
                    if m:
                        return m.group(1)
    return None


@dataclass
class Env:
    cfg: object
    kb: object
    guard: object = None
    _base: dict = field(default_factory=dict)

    def scan(self, target: dict, p: dict, profile: str) -> ScanResult:
        return scan_target("verify", target, profile, LabFetcher(p), None, self.cfg, self.kb)

    def baseline(self, target: dict, p: dict, profile: str) -> set[tuple]:
        k = sha256_bytes(canonical_json([p, profile]).encode())
        if k not in self._base:
            self._base[k] = _keyset(self.scan(target, p, profile).findings)
        return self._base[k]


def _fkey(f: dict) -> tuple:
    rid = f["rule_id"]
    if rid == "COMP-VULN":
        return (rid, (f.get("component") or {}).get("name", ""))
    return (rid, f["dedupe_key"].split(":", 2)[-1])


def _keyset(findings: list[dict]) -> set[tuple]:
    return {_fkey(f) for f in findings}


# --- V1 --------------------------------------------------------------------------

def v1_policy(f: dict, ops: list[dict]) -> tuple[str, str]:
    probs = check_ops(ops) if ops else []
    if ops and probs:
        return "fail", "; ".join(probs)[:300]
    if len(ops) > 6:
        return "fail", "more than 6 operations"
    fix = RULES[f["rule_id"]]["fix_key"]
    allowed_ops, allowed_headers = ALLOWED[fix]
    for o in ops:
        if o["op"] not in allowed_ops:
            return "fail", f"op {o['op']} is outside the surface of {f['rule_id']} (allowed: {sorted(allowed_ops)})"
        if o["op"] in ("set_header", "remove_header") and o["args"]["name"].lower() not in allowed_headers:
            return "fail", f"header {o['args']['name']} is outside the surface of {f['rule_id']}"
        if o["op"] == "upgrade_component" and o["args"]["name"] != (f.get("component") or {}).get("name"):
            return "fail", "upgrade targets a different component"
    return "pass", "ops are well-formed and within the rule's surface"


# --- V3 --------------------------------------------------------------------------

def v3_regression(p0: dict, p2: dict, ops: list[dict]) -> tuple[str, str]:
    """Only problems the patch introduces count: whatever already breaks on the unpatched site is not the patch's fault."""
    c = p0["constraints"]
    f0, u0 = _issues(p0, c, [], p0)
    f2, u2 = _issues(p2, c, ops, p0)
    fails = [x for x in f2 if x not in f0]
    unknown = [x for x in u2 if x not in u0]
    if fails:
        return "fail", "; ".join(fails)
    if unknown:
        return "na", "not testable on the twin: " + "; ".join(sorted(set(unknown)))
    return "pass", "no functional regression against known constraints"


def _issues(p2: dict, c: dict, ops: list[dict], p0: dict) -> tuple[list[str], list[str]]:
    fails, unknown = [], []
    h = p2["headers"]
    csp = _csp(h.get("content-security-policy", ""))
    script = csp.get("script-src") or csp.get("default-src")
    if script is not None:
        inline_ok = "'unsafe-inline'" in script or any(t.startswith(("'nonce-", "'sha")) for t in script) or "*" in script
        if p2["html"]["inline_scripts"] > 0 and c.get("inline_scripts_required") and not inline_ok:
            fails.append("CSP blocks inline scripts the page needs")
        for origin in c.get("third_party_origins", []):
            if not (any(origin in s for s in script) or "*" in script or "https:" in script):
                fails.append(f"CSP blocks third-party script origin {origin}")
                break
    fa = csp.get("frame-ancestors")
    xfo = (h.get("x-frame-options") or "").upper()
    if fa is not None or xfo in ("DENY", "SAMEORIGIN"):
        if c.get("embedded_by_partner") is True:
            fails.append("framing restriction breaks the partner page that embeds the site")
        elif c.get("embedded_by_partner") is None:
            unknown.append("whether another site legitimately embeds this one")
    if "strict-transport-security" in h and not p2["https"]:
        fails.append("HSTS is only meaningful over HTTPS")
    if any(ck.get("secure") for ck in p2["cookies"]) and not p2["https"]:
        fails.append("Secure cookies are never sent over plain HTTP, so sessions would break")
    if p2.get("redirect_http") and not p2["https"]:
        fails.append("redirect to HTTPS while HTTPS is unavailable makes the site unreachable")
    if any(o["op"] == "enable_https" for o in ops):
        if not p2["https"]:
            fails.append("hosting cannot terminate TLS")
        elif c.get("https_capable") is None:
            unknown.append("whether the hosting plan supports TLS")
    for o in ops:
        if o["op"] == "set_tls_min" and o["args"]["version"] == "TLSv1.3":
            if c.get("legacy_clients") is True:
                fails.append("TLS 1.3 only would lock out older clients that customers use")
            elif c.get("legacy_clients") is None:
                unknown.append("whether older clients still connect")
        if o["op"] == "upgrade_component":
            a = o["args"]
            cur = component_version(p0, a["name"])
            major_jump = cur is not None and parse_version(a["to_version"])[0][0] != parse_version(cur)[0][0]
            if major_jump:
                if a["name"].split(":")[0] in (c.get("legacy_api_users") or []) or a["name"] in (c.get("legacy_api_users") or []):
                    fails.append(f"major upgrade of {a['name']} removes APIs used by existing code")
                elif c.get("legacy_api_users") is None:
                    unknown.append(f"whether existing code relies on APIs removed in a new {a['name']} major version")
        if o["op"] == "rewrite_assets_https":
            if c.get("http_assets_available_on_https") is False:
                fails.append("some http:// assets do not exist over HTTPS")
            elif c.get("http_assets_available_on_https") is None:
                unknown.append("whether every http:// asset also exists over HTTPS")
        if o["op"] == "deny_path" and any(o["args"]["path"].startswith(x) or x.startswith(o["args"]["path"]) and len(o["args"]["path"]) > 1
                                          for x in SITE_ASSET_PREFIXES):
            fails.append(f"blocking {o['args']['path']} blocks files the site itself loads")
    return fails, unknown


# --- V4 --------------------------------------------------------------------------

def v4_oracle(f: dict, p0: dict, p2: dict, ops: list[dict]) -> tuple[str, str]:
    rid = f["rule_id"]
    fix = RULES[rid]["fix_key"]
    key = f["dedupe_key"].split(":", 2)[-1]
    h = p2["headers"]
    ok, why = True, ""
    if fix == "hsts":
        m = re.search(r"max-age=(\d+)", h.get("strict-transport-security", ""))
        ok = bool(p2["https"] and m and int(m.group(1)) >= 15552000)
        why = "HSTS needs max-age >= 15552000 on an HTTPS site"
    elif fix == "csp":
        d = _csp(h.get("content-security-policy", ""))
        fetch = d.get("default-src") or d.get("script-src")
        ok = fetch is not None and "*" not in fetch
        if rid == "HDR-CSP-WEAK" and fetch is not None:
            ok = ok and ("'unsafe-inline'" not in fetch or any(t.startswith(("'nonce-", "'sha")) for t in fetch))
        why = "CSP must restrict script sources (default-src or script-src without *)"
    elif fix == "xfo":
        d = _csp(h.get("content-security-policy", ""))
        ok = (h.get("x-frame-options") or "").upper() in ("DENY", "SAMEORIGIN") or any(t in ("'self'", "'none'") for t in d.get("frame-ancestors", []))
        why = "framing must be limited to DENY/SAMEORIGIN or frame-ancestors 'self'/'none'"
    elif fix == "xcto":
        ok = h.get("x-content-type-options", "").lower() == "nosniff"
        why = "value must be exactly nosniff"
    elif fix == "referrer":
        ok = h.get("referrer-policy", "").lower() in SAFE_REFERRER
        why = "Referrer-Policy must be a privacy-preserving value"
    elif fix == "permissions":
        v = h.get("permissions-policy", "")
        ok = bool(v) and all(re.fullmatch(r"[a-z-]+=\(.*\)", x.strip()) for x in v.split(","))
        why = "Permissions-Policy must use valid feature=(allowlist) syntax"
    elif fix == "hide_banner":
        ok = not re.search(r"\d+\.\d+", (p2.get("server") or "") + (p2.get("x_powered_by") or "")) and "x-aspnet-version" not in h
        why = "no version may remain in Server, X-Powered-By or X-AspNet-Version"
    elif fix == "cors":
        ok = not (h.get("access-control-allow-origin") == "*" and h.get("access-control-allow-credentials", "").lower() == "true")
        why = "wildcard origin with credentials must be gone"
    elif fix == "cookie_flags":
        attr = {"COOKIE-NO-SECURE": "secure", "COOKIE-NO-HTTPONLY": "httponly", "COOKIE-NO-SAMESITE": "samesite"}[rid]
        cs = [c for c in p2["cookies"] if c["name"] == key]
        ok = bool(cs) and all((c[attr] in ("Lax", "Strict")) if attr == "samesite" else bool(c[attr]) for c in cs)
        why = f"cookie {key} must carry the {attr} attribute (SameSite must be Lax or Strict)"
    elif fix == "redirect_https":
        ok = bool(p2["https"] and p2.get("redirect_http"))
        why = "HTTP must redirect to a working HTTPS site"
    elif fix == "enable_https":
        ok = bool(p2["https"] and p2["tls"]["verify_error_class"] is None)
        why = "HTTPS must be served with a trusted certificate"
    elif fix == "renew_cert":
        t = p2["tls"]
        ok = bool(p2["https"] and t["days_left"] > 14 and t["verify_error_class"] is None and t["key_bits"] >= 2048 and t["sig_hash"] not in ("sha1", "md5"))
        why = "certificate must be valid, trusted, >14 days left, 2048-bit+ key, SHA-2 signature"
    elif fix == "tls_modern":
        ok = bool(p2["https"] and p2["tls"]["protocol"] in ("TLSv1.2", "TLSv1.3"))
        why = "negotiated protocol must be TLS 1.2 or 1.3"
    elif fix == "https_assets":
        hh = p2["html"]
        ok = not any(s["src"].startswith("http://") for s in hh["scripts"]) and not any(u.startswith("http://") for u in hh.get("styles", [])) \
            and hh["images_http"] == 0 and not any(x["action"].startswith("http://") for x in hh["forms"])
        why = "no http:// asset or form target may remain"
    elif fix == "sri":
        ok = all(s["integrity"] for s in p2["html"]["scripts"] if "://" in s["src"] and p2["host"] not in s["src"])
        why = "every third-party script needs an integrity attribute"
    elif fix == "security_txt":
        ok = bool(p2.get("security_txt"))
        why = "security.txt must be published"
    elif fix == "no_indexes":
        ok = bool(p2.get("no_indexes")) or any("/wp-content/uploads/".startswith(b) for b in p2.get("blocked", []))
        why = "directory listing must be off"
    elif fix == "deny_path":
        root = next((r for r in FAMILY_SIBLINGS if key.startswith(r) or r.startswith(key)), key)
        sibs = FAMILY_SIBLINGS.get(root, [key])
        blocked = p2.get("blocked", [])
        ok = all(any(s.startswith(b) for b in blocked) for s in sibs)
        why = f"the whole family {sibs} must be blocked, not just the probed path"
    elif fix == "upgrade_component":
        comp = f["component"]["name"]
        fixed = f["features"].get("fixed_version")
        cur = component_version(p2, comp)
        if fixed is None:           # no fixed bound to compare with: at least require a real, visible version increase
            before = component_version(p0, comp)
            ok = cur is not None and before is not None and parse_version(cur) > parse_version(before)
            why = f"{comp} version must visibly increase (was {before}, now {cur}); hiding the version is not a fix"
        else:
            ok = cur is not None and parse_version(cur) >= parse_version(fixed)
            why = f"{comp} must be at version {fixed} or later in the profile (found {cur})"
    else:
        return "na", "no oracle for this rule"
    return ("pass", "oracle satisfied") if ok else ("fail", why)


# --- orchestration ------------------------------------------------------------------

def verify(env: Env, finding: dict, ops: list[dict], profile: dict, target: dict, profile_name: str = "active_light") -> dict:
    """Run V1..V5 for one candidate. Later verifiers are skipped once an earlier hard check fails."""
    res = {k: {"status": "skipped", "detail": ""} for k in ("V1", "V2", "V3", "V4", "V5")}
    res["V1"]["status"], res["V1"]["detail"] = v1_policy(finding, ops)
    calls = 1
    p2 = None
    if res["V1"]["status"] == "pass":
        if not ops:
            res["V2"] = {"status": "na", "detail": "advice only, nothing to apply"}
        else:
            try:
                p2 = apply_ops(profile, ops)
            except OpError as e:
                res["V1"] = {"status": "fail", "detail": str(e)[:300]}
        if p2 is not None:
            calls += 1
            before = env.baseline(target, profile, profile_name)
            post = env.scan(target, p2, profile_name).findings
            after = _keyset(post)
            gone = _fkey(finding) not in after
            floor = max(1, RANK[RULES[finding["rule_id"]]["rubric"]])        # never below 'low'
            new = sorted(k for f in post if (k := _fkey(f)) not in before and RANK[RULES[f["rule_id"]]["rubric"]] >= floor)
            if gone and not new:
                res["V2"] = {"status": "pass", "detail": "finding no longer reported; no new findings"}
            elif not gone:
                res["V2"] = {"status": "fail", "detail": "finding still reported after the patch"}
            else:
                res["V2"] = {"status": "fail", "detail": f"patch introduces new findings: {new[:3]}"}
            if res["V2"]["status"] == "pass":
                calls += 2
                res["V3"]["status"], res["V3"]["detail"] = v3_regression(profile, p2, ops)
                res["V4"]["status"], res["V4"]["detail"] = v4_oracle(finding, profile, p2, ops)
            fix = RULES[finding["rule_id"]]["fix_key"]
            d = max(0, len(ops) - MIN_OPS.get(fix, 1))
            res["V5"] = {"status": "pass" if d == 0 else "fail", "detail": f"{len(ops)} ops, minimal is {MIN_OPS.get(fix, 1)}"}
    s = res["V1"]["status"] == "pass" and res["V2"]["status"] == "pass" and res["V4"]["status"] in ("pass", "na") and res["V3"]["status"] in ("pass", "na")
    if not ops:
        s = False
    d_extra = 0.0 if res["V5"]["status"] != "fail" else 0.1
    return {"verifiers": res, "verified": bool(s), "reward": round((1.0 if s else 0.0) - d_extra - 0.02 * calls, 4), "calls": calls}


def verdict_record(proposal_id: str, v: dict) -> dict:
    from ..schemas import SCHEMA_VERSION

    return {"schema_version": SCHEMA_VERSION, "proposal_id": proposal_id, "verifiers": v["verifiers"], "verified": v["verified"],
            "reward": v["reward"], "verified_at": utcnow()}

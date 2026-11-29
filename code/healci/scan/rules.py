"""Detection rules. Each rule turns observations into zero or more hits.

RULES holds the static metadata (title, CWE, rubric severity, remediation key and
bilingual text). `evaluate()` runs the checks. Rubric severities are the SR0 for
findings that have no CVE: they are a documented judgement, not a measurement, and
the severity agent may adjust them with context (SR1).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..kb.query import same_major
from .fingerprint import display_name, product_candidates

SESSION_NAME = re.compile(r"(sess|sid|token|auth|login|jwt|csrf|xsrf)", re.I)


def _r(title, vi, category, cwe, band, profile, fix_key, fix_vi, impact):
    return {"title": title, "title_vi": vi, "category": category, "cwe": cwe, "rubric": band, "profile": profile,
            "fix_key": fix_key, "fix_vi": fix_vi, "impact": impact}


RULES: dict[str, dict] = {
    "TLS-NO-HTTPS": _r("Site does not offer HTTPS", "Website không hỗ trợ HTTPS", "transport", ["CWE-319"], "high", "passive",
                       "enable_https", "Cài chứng chỉ TLS (ví dụ Let's Encrypt) và bật HTTPS cho toàn bộ website.",
                       "Traffic, including logins and forms, can be read or altered on the network."),
    "TLS-NO-REDIRECT": _r("HTTP does not redirect to HTTPS", "HTTP không tự động chuyển sang HTTPS", "transport", ["CWE-319"], "medium",
                          "passive", "redirect_https", "Cấu hình chuyển hướng 301 từ HTTP sang HTTPS.",
                          "Visitors who type the bare domain stay on an unencrypted connection."),
    "TLS-CERT-EXPIRED": _r("TLS certificate has expired", "Chứng chỉ TLS đã hết hạn", "transport", ["CWE-298"], "high", "passive",
                           "renew_cert", "Gia hạn chứng chỉ ngay và bật tự động gia hạn.", "Browsers show a full-page warning; users learn to click through."),
    "TLS-CERT-EXPIRING": _r("TLS certificate expires within 14 days", "Chứng chỉ TLS sắp hết hạn", "transport", ["CWE-298"], "low", "passive",
                            "renew_cert", "Gia hạn chứng chỉ và bật tự động gia hạn.", "Outage and browser warnings once the certificate lapses."),
    "TLS-CERT-UNTRUSTED": _r("TLS certificate is not trusted", "Chứng chỉ TLS không được tin cậy (tự ký hoặc CA không xác định)", "transport",
                             ["CWE-295"], "high", "passive", "renew_cert", "Dùng chứng chỉ do CA công cộng cấp.",
                             "Browsers warn; users cannot tell an attacker from the real site."),
    "TLS-CERT-HOSTNAME": _r("TLS certificate does not match the host name", "Chứng chỉ TLS không khớp tên miền", "transport", ["CWE-297"], "high",
                            "passive", "renew_cert", "Cấp lại chứng chỉ có chứa đúng tên miền.", "Browsers warn; identity of the site is not established."),
    "TLS-WEAK-PROTOCOL": _r("Obsolete TLS protocol negotiated", "Giao thức TLS cũ", "transport", ["CWE-326"], "medium", "passive",
                            "tls_modern", "Chỉ cho phép TLS 1.2 và 1.3.", "Known protocol weaknesses allow downgrade and decryption attacks."),
    "TLS-WEAK-KEY": _r("Weak certificate key or signature", "Khóa hoặc chữ ký chứng chỉ yếu", "transport", ["CWE-326"], "medium", "passive",
                       "renew_cert", "Cấp lại chứng chỉ RSA từ 2048 bit hoặc ECDSA, ký bằng SHA-256 trở lên.", "Weak keys or hashes can be attacked."),
    "HDR-HSTS-MISSING": _r("Strict-Transport-Security header missing", "Thiếu tiêu đề HSTS", "headers", ["CWE-319"], "low", "passive",
                           "hsts", "Thêm Strict-Transport-Security: max-age=31536000.", "Browsers may still try HTTP first, allowing downgrade attacks."),
    "HDR-HSTS-WEAK": _r("HSTS max-age is shorter than 180 days", "HSTS có thời hạn quá ngắn", "headers", ["CWE-319"], "info", "passive",
                        "hsts", "Tăng max-age lên ít nhất 15552000 (180 ngày).", "Short HSTS lifetime leaves a window for downgrade attacks."),
    "HDR-CSP-MISSING": _r("Content-Security-Policy header missing", "Thiếu Content-Security-Policy", "headers", ["CWE-693"], "low", "passive",
                          "csp", "Bắt đầu với CSP ở chế độ Report-Only, sau đó siết chặt dần.", "No second line of defence if an injection bug exists."),
    "HDR-CSP-WEAK": _r("Content-Security-Policy allows unsafe sources", "Content-Security-Policy quá lỏng", "headers", ["CWE-693"], "info",
                       "passive", "csp", "Bỏ 'unsafe-inline' và ký tự đại diện *, dùng nonce hoặc hash.", "The policy gives little protection against script injection."),
    "HDR-XFO-MISSING": _r("No clickjacking protection", "Thiếu chống clickjacking (X-Frame-Options / frame-ancestors)", "headers", ["CWE-1021"],
                          "low", "passive", "xfo", "Thêm X-Frame-Options: SAMEORIGIN hoặc CSP frame-ancestors 'self'.",
                          "The site can be embedded in a hostile page to trick users into clicking."),
    "HDR-XCTO-MISSING": _r("X-Content-Type-Options header missing", "Thiếu X-Content-Type-Options: nosniff", "headers", ["CWE-693"], "low",
                           "passive", "xcto", "Thêm X-Content-Type-Options: nosniff.", "Browsers may guess content types and run uploaded files as scripts."),
    "HDR-REFERRER-MISSING": _r("Referrer-Policy header missing", "Thiếu Referrer-Policy", "headers", ["CWE-200"], "info", "passive",
                               "referrer", "Thêm Referrer-Policy: strict-origin-when-cross-origin.", "Full URLs may leak to third-party sites."),
    "HDR-PERMISSIONS-MISSING": _r("Permissions-Policy header missing", "Thiếu Permissions-Policy", "headers", ["CWE-693"], "info", "passive",
                                  "permissions", "Thêm Permissions-Policy giới hạn camera, micro, định vị.", "Embedded content may request powerful browser features."),
    "HDR-SERVER-VERSION": _r("Server discloses software version", "Máy chủ tiết lộ phiên bản phần mềm", "headers", ["CWE-200"], "info", "passive",
                             "hide_banner", "Ẩn phiên bản trong tiêu đề Server / X-Powered-By.", "Version banners help attackers pick matching exploits."),
    "HDR-CORS-WILDCARD-CRED": _r("CORS allows any origin with credentials", "CORS cho phép mọi nguồn kèm thông tin xác thực", "headers", ["CWE-942"],
                                 "medium", "passive", "cors", "Chỉ cho phép các origin cụ thể; không dùng * cùng credentials.",
                                 "Other sites may read authenticated responses."),
    "COOKIE-NO-SECURE": _r("Cookie without Secure flag", "Cookie thiếu cờ Secure", "cookies", ["CWE-614"], "low", "passive",
                           "cookie_flags", "Đặt cờ Secure cho cookie.", "Cookie may be sent over unencrypted connections."),
    "COOKIE-NO-HTTPONLY": _r("Cookie without HttpOnly flag", "Cookie thiếu cờ HttpOnly", "cookies", ["CWE-1004"], "low", "passive",
                             "cookie_flags", "Đặt cờ HttpOnly cho cookie phiên.", "Script injection can steal the cookie."),
    "COOKIE-NO-SAMESITE": _r("Cookie without SameSite attribute", "Cookie thiếu thuộc tính SameSite", "cookies", ["CWE-1275"], "info", "passive",
                             "cookie_flags", "Đặt SameSite=Lax (hoặc Strict).", "Cookie is sent on cross-site requests, easing CSRF."),
    "CONTENT-MIXED-ACTIVE": _r("HTTPS page loads scripts or styles over HTTP", "Trang HTTPS nạp script/CSS/iframe qua HTTP (mixed content)", "content",
                               ["CWE-319"], "medium", "passive", "https_assets", "Đổi mọi URL tài nguyên sang https://.",
                               "An on-path attacker can replace the script and take over the page."),
    "CONTENT-MIXED-PASSIVE": _r("HTTPS page loads images over HTTP", "Trang HTTPS nạp hình ảnh qua HTTP", "content", ["CWE-319"], "info", "passive",
                                "https_assets", "Đổi URL hình ảnh sang https://.", "Images can be swapped; browsers show a padlock warning."),
    "CONTENT-FORM-INSECURE": _r("Form submits over unencrypted HTTP", "Biểu mẫu gửi dữ liệu qua HTTP không mã hóa", "content", ["CWE-319"], "high",
                                "passive", "https_assets", "Đặt action của biểu mẫu sang https://.", "Submitted data, including passwords, can be read."),
    "CONTENT-NO-SRI": _r("Third-party script without Subresource Integrity", "Script bên thứ ba thiếu Subresource Integrity", "content", ["CWE-353"],
                         "info", "passive", "sri", "Thêm thuộc tính integrity và crossorigin cho script bên thứ ba.",
                         "A compromised CDN could inject code into the site."),
    "COMP-VULN": _r("Component version has known vulnerabilities", "Thành phần phần mềm lỗi thời có lỗ hổng đã biết", "component", [], "medium", "passive",
                    "upgrade_component", "Nâng cấp thành phần lên phiên bản đã vá.", "Known, documented vulnerabilities affect the detected version."),
    "EXP-GIT": _r("Git repository is exposed", ".git bị lộ", "exposure", ["CWE-538"], "high", "active_light", "deny_path",
                  "Chặn truy cập vào thư mục .git và xoá nó khỏi thư mục web.", "Source code and secrets in history can be downloaded."),
    "EXP-ENV": _r(".env file is exposed", ".env bị lộ", "exposure", ["CWE-538"], "critical", "active_light", "deny_path",
                  "Chặn truy cập .env, xoá khỏi thư mục web và đổi mọi mật khẩu/khoá trong đó.", "Credentials and API keys are publicly readable."),
    "EXP-PHPINFO": _r("phpinfo() page is exposed", "phpinfo bị lộ", "exposure", ["CWE-200"], "medium", "active_light", "deny_path",
                      "Xoá phpinfo.php khỏi máy chủ production.", "Reveals paths, modules and configuration."),
    "EXP-BACKUP": _r("Backup or config copy is downloadable", "Tệp sao lưu bị lộ", "exposure", ["CWE-530"], "high", "active_light", "deny_path",
                     "Xoá tệp sao lưu khỏi thư mục web, chặn các mẫu *.sql, *.zip, *.bak.", "Database dumps and configuration files are publicly downloadable."),
    "EXP-WP-XMLRPC": _r("WordPress xmlrpc.php is reachable", "xmlrpc.php đang mở", "exposure", ["CWE-16"], "low", "active_light", "deny_path",
                        "Chặn xmlrpc.php nếu không dùng.", "Allows password-guessing amplification."),
    "EXP-WP-USER-ENUM": _r("WordPress user names are enumerable", "Liệt kê được người dùng WordPress", "exposure", ["CWE-200"], "low", "active_light",
                           "deny_path", "Chặn /wp-json/wp/v2/users cho khách chưa đăng nhập.", "Valid account names help password guessing."),
    "EXP-ADMIN-PANEL": _r("Database admin panel is reachable", "Trang quản trị cơ sở dữ liệu bị lộ", "exposure", ["CWE-284"], "medium", "active_light",
                          "deny_path", "Giới hạn phpMyAdmin theo IP hoặc VPN.", "Exposes a high-value login to the internet."),
    "EXP-SERVER-STATUS": _r("Apache server-status is public", "server-status bị lộ", "exposure", ["CWE-200"], "medium", "active_light",
                            "deny_path", "Chỉ cho phép server-status từ localhost.", "Reveals visitors' URLs and server load."),
    "EXP-DIRLISTING": _r("Directory listing is enabled", "Liệt kê thư mục", "exposure", ["CWE-548"], "low", "active_light", "no_indexes",
                         "Tắt autoindex / Options -Indexes.", "Files that were not meant to be found can be browsed."),
    "SEC-TXT-MISSING": _r("No security.txt contact", "Thiếu security.txt", "config", [], "info", "active_light", "security_txt",
                          "Thêm /.well-known/security.txt với địa chỉ liên hệ báo lỗi bảo mật.", "Researchers cannot tell you about problems."),
}


@dataclass
class Hit:
    rule_id: str
    excerpt: str
    obs: list[str]
    key: str = ""                       # discriminator inside a rule (cookie name, path, component)
    component: dict | None = None
    cve: list[str] = field(default_factory=list)
    kb_refs: list[dict] = field(default_factory=list)
    confidence: str = "high"
    features: dict[str, Any] = field(default_factory=dict)


def _csp(value: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in value.split(";"):
        toks = part.strip().split()
        if toks:
            out[toks[0].lower()] = toks[1:]
    return out


def _hsts_max_age(value: str) -> int | None:
    m = re.search(r"max-age\s*=\s*(\d+)", value, re.I)
    return int(m.group(1)) if m else None


def evaluate(ctx: "Ctx") -> list[Hit]:
    hits: list[Hit] = []
    https = ctx.obs.get("https")
    http = ctx.obs.get("http")
    tls = ctx.obs.get("tls", {})
    https_ok = bool(https and https["data"].get("status") and tls.get("data", {}).get("supported", False))
    primary = https if https_ok else http
    P = (primary or {}).get("data", {})
    H: dict[str, str] = P.get("headers", {})
    ids = lambda *k: [ctx.obs[x]["obs_id"] for x in k if x in ctx.obs]  # noqa: E731

    # ---- transport ---------------------------------------------------------
    t = tls.get("data", {})
    if http and http["data"].get("status") and not https_ok and not t.get("supported"):
        hits.append(Hit("TLS-NO-HTTPS", f"HTTPS handshake failed ({t.get('error') or 'no TLS service'}); HTTP answered {http['data']['status']}",
                        ids("tls", "http"), confidence="high" if t.get("error") == "ConnectionRefusedError" else "low",
                        features={"http_status": http["data"]["status"], "tls_error": t.get("error")}))
    if t.get("supported"):
        cert = t.get("cert", {})
        vc = t.get("verify_error_class")
        if vc == "expired" or (cert and cert.get("days_left", 1) < 0):
            hits.append(Hit("TLS-CERT-EXPIRED", f"certificate expired {cert.get('not_after', '?')}", ids("tls"),
                            features={"days_left": cert.get("days_left")}))
        elif cert and 0 <= cert.get("days_left", 999) <= 14:
            hits.append(Hit("TLS-CERT-EXPIRING", f"certificate expires in {cert['days_left']} days", ids("tls"),
                            features={"days_left": cert["days_left"]}))
        if vc in ("self_signed", "untrusted_issuer"):
            hits.append(Hit("TLS-CERT-UNTRUSTED", f"verification failed: {t.get('verify_error')}", ids("tls"), features={"class": vc}))
        if vc == "hostname_mismatch":
            hits.append(Hit("TLS-CERT-HOSTNAME", f"certificate names {cert.get('san') or cert.get('subject_cn')}", ids("tls")))
        if t.get("protocol") in ("TLSv1", "TLSv1.1", "SSLv3"):
            hits.append(Hit("TLS-WEAK-PROTOCOL", f"negotiated {t['protocol']}", ids("tls"), features={"protocol": t["protocol"]}))
        if cert and ((cert.get("key_type") == "RSA" and (cert.get("key_bits") or 4096) < 2048) or cert.get("sig_hash") in ("md5", "sha1")):
            hits.append(Hit("TLS-WEAK-KEY", f"{cert.get('key_type')} {cert.get('key_bits')} bit, signature {cert.get('sig_hash')}", ids("tls")))
        if https_ok and http and http["data"].get("status") and not str(http["data"].get("final_url", "")).startswith("https://"):
            hits.append(Hit("TLS-NO-REDIRECT", f"http:// answered {http['data']['status']} without redirecting to https://", ids("http", "tls")))

    # ---- headers -----------------------------------------------------------
    if primary and P.get("status"):
        hsts = H.get("strict-transport-security")
        if https_ok and not hsts:
            hits.append(Hit("HDR-HSTS-MISSING", "no Strict-Transport-Security header", ids("https")))
        elif https_ok and hsts and (_hsts_max_age(hsts) or 0) < 15552000:
            hits.append(Hit("HDR-HSTS-WEAK", f"Strict-Transport-Security: {hsts}", ids("https"), features={"max_age": _hsts_max_age(hsts)}))
        csp = H.get("content-security-policy")
        if not csp:
            hits.append(Hit("HDR-CSP-MISSING", "no Content-Security-Policy header", ids("https" if https_ok else "http")))
        else:
            d = _csp(csp)
            script = d.get("script-src") or d.get("default-src") or []
            if "'unsafe-inline'" in script and not any(s.startswith(("'nonce-", "'sha")) for s in script) or "*" in script:
                hits.append(Hit("HDR-CSP-WEAK", f"CSP: {csp[:120]}", ids("https" if https_ok else "http")))
        fa = _csp(csp or "").get("frame-ancestors")
        if not H.get("x-frame-options") and not fa:
            hits.append(Hit("HDR-XFO-MISSING", "neither X-Frame-Options nor CSP frame-ancestors", ids("https" if https_ok else "http")))
        if (H.get("x-content-type-options") or "").lower() != "nosniff":
            hits.append(Hit("HDR-XCTO-MISSING", "X-Content-Type-Options is not nosniff", ids("https" if https_ok else "http")))
        if not H.get("referrer-policy"):
            hits.append(Hit("HDR-REFERRER-MISSING", "no Referrer-Policy header", ids("https" if https_ok else "http")))
        if not H.get("permissions-policy"):
            hits.append(Hit("HDR-PERMISSIONS-MISSING", "no Permissions-Policy header", ids("https" if https_ok else "http")))
        banner = [f"{k}: {H[k]}" for k in ("server", "x-powered-by", "x-aspnet-version") if k in H and re.search(r"\d+\.\d+", H[k])]
        if banner:
            hits.append(Hit("HDR-SERVER-VERSION", "; ".join(banner), ids("https" if https_ok else "http")))
        if H.get("access-control-allow-origin") == "*" and (H.get("access-control-allow-credentials") or "").lower() == "true":
            hits.append(Hit("HDR-CORS-WILDCARD-CRED", "Access-Control-Allow-Origin: * with credentials true", ids("https" if https_ok else "http")))

    # ---- cookies -----------------------------------------------------------
    for c in ctx.obs.get("cookies", {}).get("data", {}).get("cookies", []):
        sess = bool(SESSION_NAME.search(c["name"]))
        f = {"cookie_session_like": sess, "cookie_name_len": len(c["name"])}
        if https_ok and not c["secure"]:
            hits.append(Hit("COOKIE-NO-SECURE", f"cookie {c['name']!r} lacks Secure", ids("cookies"), key=c["name"], features=f))
        if not c["httponly"]:
            hits.append(Hit("COOKIE-NO-HTTPONLY", f"cookie {c['name']!r} lacks HttpOnly", ids("cookies"), key=c["name"], features=f))
        if not c["samesite"]:
            hits.append(Hit("COOKIE-NO-SAMESITE", f"cookie {c['name']!r} lacks SameSite", ids("cookies"), key=c["name"], features=f))

    # ---- content -----------------------------------------------------------
    A = ctx.obs.get("html_assets", {}).get("data", {})
    mixed = A.get("mixed", [])
    act = [m for m in mixed if m["active"]]
    if act:
        hits.append(Hit("CONTENT-MIXED-ACTIVE", f"{len(act)} active resource(s) over http, e.g. {act[0]['url'][:100]}", ids("html_assets"),
                        features={"n": len(act)}))
    pas = [m for m in mixed if not m["active"]]
    if pas:
        hits.append(Hit("CONTENT-MIXED-PASSIVE", f"{len(pas)} image(s) over http", ids("html_assets"), features={"n": len(pas)}))
    for f in A.get("forms", []):
        insecure = f["action"].startswith("http://")
        if insecure and (f["has_password"] or https_ok):
            hits.append(Hit("CONTENT-FORM-INSECURE", f"form posts to {f['action'][:100]}" + (" (password field)" if f["has_password"] else ""),
                            ids("html_assets"), key=f["action"], features={"has_password": f["has_password"]}))
    nosri = [s for s in A.get("scripts", []) if s.get("third_party") and not s.get("integrity")]
    if nosri:
        hits.append(Hit("CONTENT-NO-SRI", f"{len(nosri)} third-party script(s) without integrity", ids("html_assets"), features={"n": len(nosri)}))

    # ---- components (needs the KB) -------------------------------------------
    hits += ctx.component_hits()

    # ---- exposure (active_light only; probes exist only if the profile allowed them) ----
    probes = ctx.probes
    for rid, path in (("EXP-GIT", "/.git/HEAD"), ("EXP-ENV", "/.env"), ("EXP-PHPINFO", "/phpinfo.php"),
                      ("EXP-WP-XMLRPC", "/xmlrpc.php"), ("EXP-WP-USER-ENUM", "/wp-json/wp/v2/users"),
                      ("EXP-ADMIN-PANEL", "/phpmyadmin/"), ("EXP-SERVER-STATUS", "/server-status"),
                      ("EXP-DIRLISTING", "/wp-content/uploads/")):
        p = probes.get(path)
        if p and p["data"]["signature_match"]:
            hits.append(Hit(rid, f"GET {path} -> {p['data']['status']} ({p['data'].get('content_type') or '?'}); content signature matched, body not stored",
                            [p["obs_id"]], key=path))
    for path in ("/backup.zip", "/backup.sql", "/db.sql", "/wp-config.php.bak", "/wp-config.php~"):
        p = probes.get(path)
        if p and p["data"]["signature_match"]:
            hits.append(Hit("EXP-BACKUP", f"GET {path} -> {p['data']['status']}; backup signature matched, body not stored", [p["obs_id"]], key=path))
    sec = probes.get("/.well-known/security.txt")
    if sec and not sec["data"]["signature_match"]:
        hits.append(Hit("SEC-TXT-MISSING", f"/.well-known/security.txt -> {sec['data']['status']}", [sec["obs_id"]]))
    return hits


@dataclass
class Ctx:
    """Everything the rules may look at: observations by kind, path probes, and the KB (T0 view)."""
    target: dict
    obs: dict[str, dict]
    probes: dict[str, dict] = field(default_factory=dict)
    kb: Any = None

    def component_hits(self) -> list[Hit]:
        tech = self.obs.get("tech")
        if not tech or self.kb is None:
            return []
        hits: list[Hit] = []
        for comp in tech["data"]["components"]:
            if not comp.get("version"):
                continue
            nvd, osv = product_candidates(comp["name"])
            if not (nvd or osv):
                continue
            advs = self.kb.advisories(comp["name"], comp["version"], nvd, osv)
            if not advs:
                continue
            top = advs[:25]
            scores = [a["cvss_score"] for a in advs if a["cvss_score"] is not None]
            cves = []
            for a in top:
                for c in (a["cve"] or [a["id"]]):
                    if c not in cves:
                        cves.append(c)
            fixed = self.kb.min_fixed_version(comp["version"], advs, nvd, osv)
            features = {
                "component": comp["name"], "version": comp["version"], "version_source": comp["source"],
                "version_parts": len(comp["version"].split(".")), "distro_banner": comp["source"].startswith("header:") and comp["confidence"] == "low",
                "n_advisories": len(advs), "max_cvss": max(scores) if scores else None, "n_scored": len(scores),
                "n_kev": sum(1 for a in advs if a["kev"]), "max_epss": max([a["epss"] or 0.0 for a in advs]),
                "n_vendors": len({a["vendor"] for a in advs if a["vendor"]}), "is_wp_extension": comp["name"].startswith("wp-"),
                "has_fix": fixed is not None, "fixed_version": fixed,
                "same_major_fix": bool(fixed) and same_major(fixed, comp["version"]),
                "advisories": [{"id": a["id"], "cvss": a["cvss_score"], "kev": a["kev"], "fixed": a["fixed"][:2]} for a in top[:8]],
                "top_summary": (advs[0]["summary"] or "")[:500], "top_cwe": advs[0]["cwe"][:3],
            }
            label = display_name(comp["name"])
            hits.append(Hit("COMP-VULN", f"{label} {comp['version']} (from {comp['source']}) matches {len(advs)} advisories"
                            + (f", highest CVSS {max(scores)}" if scores else ""),
                            [self.obs["tech"]["obs_id"]], key=f"{comp['name']}@{comp['version']}", component=comp, cve=cves[:25],
                            kb_refs=[{"source": a["source"].split("+")[0], "id": a["id"]} for a in top[:25]],
                            confidence=comp["confidence"], features=features))
        return hits

"""Generate synthetic SME-style lab sites with known ground truth (data_origin = lab_synthetic).

IMPORTANT: every probability below is an *assumed prior* chosen to produce a varied
test bed. None of them is an estimate of the real Vietnamese SME web. They exist so
the pipeline, the agents and the models can be built and tested before consented
real data is available; results on this data must never be reported as findings
about real websites. Replace the priors with estimates from consented scans.
"""
from __future__ import annotations

import random

from ..scan.fingerprint import PRODUCT_MAP  # noqa: F401  (documents which components can be fingerprinted)
from .php_catalog import pick_php_app

JQUERY = ["1.7.2", "1.8.3", "1.11.1", "1.12.4", "2.1.4", "2.2.4", "3.3.1", "3.4.1", "3.5.1", "3.6.0", "3.7.1"]
JQUERY_W = [2, 2, 4, 8, 2, 3, 6, 5, 6, 10, 6]
BOOTSTRAP = ["3.3.7", "3.4.1", "4.0.0", "4.1.3", "4.3.1", "4.6.1", "5.1.3", "5.3.2"]
BOOTSTRAP_W = [6, 3, 3, 4, 8, 6, 4, 2]
WORDPRESS = ["4.9.8", "5.0.3", "5.2.1", "5.4.2", "5.6", "5.8.1", "5.9.3", "6.0.2", "6.1.1", "6.2", "6.4.3", "6.6.2"]
PHP = ["5.6.40", "7.0.33", "7.2.34", "7.3.33", "7.4.33", "8.0.30", "8.1.27", "8.2.18"]
APACHE = ["2.4.18", "2.4.29", "2.4.41", "2.4.46", "2.4.52", "2.4.57"]
NGINX = ["1.14.0", "1.16.1", "1.18.0", "1.20.2", "1.22.1", "1.24.0"]
PLUGINS = [("contact-form-7", ["5.1", "5.3.1", "5.7.2", "5.9.3"]), ("elementor", ["3.5.5", "3.12.1", "3.18.3"]),
           ("woocommerce", ["4.0.1", "5.5.2", "7.2.0", "8.5.1"]), ("revslider", ["4.6.3", "5.4.8"]),
           ("wp-file-manager", ["6.0", "6.8", "7.2.1"]), ("duplicator", ["1.3.26", "1.5.1"])]
THIRD_PARTY = ["https://www.googletagmanager.com/gtag/js", "https://connect.facebook.net/en_US/sdk.js",
               "https://www.google.com/recaptcha/api.js", "https://sp.zalo.me/plugins/sdk.js", "https://embed.tawk.to/lab/default"]

ARCHETYPES: dict[str, dict] = {
    "wp_shared": dict(w=30, https=.85, redirect=.7, hsts=.08, csp=.02, xfo=.2, xcto=.25, ref=.05, perm=.02, cookie_secure=.1,
                      cookie_httponly=.3, cookie_samesite=.08, banner=.5, leak=1.0),
    "php_app": dict(w=18, https=.82, redirect=.72, hsts=.14, csp=.04, xfo=.3, xcto=.35, ref=.08, perm=.03, cookie_secure=.2,
                    cookie_httponly=.45, cookie_samesite=.18, banner=.6, leak=.9),
    "vps_nginx": dict(w=18, https=.8, redirect=.75, hsts=.2, csp=.05, xfo=.35, xcto=.4, ref=.1, perm=.03, cookie_secure=.25,
                      cookie_httponly=.5, cookie_samesite=.2, banner=.6, leak=.8),
    "saas_builder": dict(w=18, https=.98, redirect=.95, hsts=.85, csp=.1, xfo=.5, xcto=.8, ref=.5, perm=.1, cookie_secure=.9,
                         cookie_httponly=.9, cookie_samesite=.7, banner=0, leak=0),
    "cdn_front": dict(w=10, https=.97, redirect=.9, hsts=.4, csp=.08, xfo=.3, xcto=.5, ref=.2, perm=.05, cookie_secure=.6,
                      cookie_httponly=.7, cookie_samesite=.4, banner=0, leak=.3),
    "legacy_iis": dict(w=8, https=.55, redirect=.4, hsts=.05, csp=.01, xfo=.1, xcto=.1, ref=.02, perm=.0, cookie_secure=.05,
                       cookie_httponly=.2, cookie_samesite=.0, banner=.95, leak=1.2),
    "hardened": dict(w=8, https=1.0, redirect=1.0, hsts=.95, csp=.8, xfo=.95, xcto=.95, ref=.9, perm=.6, cookie_secure=.95,
                     cookie_httponly=.95, cookie_samesite=.9, banner=0, leak=.05),
}
SAAS = ["wix", "haravan", "sapo-web", "shopify", "squarespace"]

EXPOSURES = [("/.git/HEAD", .03), ("/.env", .02), ("/phpinfo.php", .05), ("/backup.zip", .02), ("/backup.sql", .015), ("/db.sql", .01),
             ("/wp-config.php.bak", .015), ("/phpmyadmin/", .04), ("/server-status", .03), ("/wp-content/uploads/", .06)]


def _p(rng: random.Random, p: float) -> bool:
    return rng.random() < p


def make_site(i: int, rng: random.Random, seed: int = 0) -> dict:
    name = rng.choices(list(ARCHETYPES), [a["w"] for a in ARCHETYPES.values()])[0]
    a = ARCHETYPES[name]
    sid = f"lab-s{seed}-{i:05d}"
    host = f"{sid}.lab.test"
    https = _p(rng, a["https"])
    is_wp = name == "wp_shared" or (name in ("vps_nginx", "cdn_front") and _p(rng, .3))
    platform = rng.choice(SAAS) if name == "saas_builder" else ("cloudflare" if name == "cdn_front" else None)

    server = xpb = None
    comps_fp: list[str] = []                    # components whose version claim is NOT a real vulnerability (ground truth)
    headers: dict[str, str] = {}
    if name in ("wp_shared",):
        v = rng.choice(APACHE)
        server = rng.choice(["Apache", f"Apache/{v}", f"Apache/{v} (Ubuntu)", "LiteSpeed"]) if _p(rng, a["banner"] + .3) else "Apache"
        if _p(rng, .5):
            xpb = f"PHP/{rng.choice(PHP)}"
    elif name in ("vps_nginx", "hardened"):
        v = rng.choice(NGINX)
        server = f"nginx/{v}" + (" (Ubuntu)" if _p(rng, .6) else "") if _p(rng, a["banner"] + .2) else "nginx"
        if _p(rng, .4 if name == "vps_nginx" else 0):
            xpb = f"PHP/{rng.choice(PHP)}"
    elif name == "legacy_iis":
        server = f"Microsoft-IIS/{rng.choice(['7.5', '8.5', '10.0'])}"
        xpb = "ASP.NET"
        headers["x-aspnet-version"] = "4.0.30319"
    elif name == "cdn_front":
        server = "cloudflare"
    elif name == "saas_builder":
        server = None
    elif name == "php_app":
        if _p(rng, .5):
            v = rng.choice(NGINX)
            server = (f"nginx/{v}" + (" (Ubuntu)" if _p(rng, .5) else "")) if _p(rng, a["banner"] + .2) else "nginx"
        else:
            v = rng.choice(APACHE)
            server = rng.choice(["Apache", f"Apache/{v}", f"Apache/{v} (Ubuntu)"]) if _p(rng, a["banner"] + .2) else "Apache"
        if _p(rng, .6):
            xpb = f"PHP/{rng.choice(PHP)}"

    # banner-derived versions: distro back-ports make the CVE match a false positive most of the time
    if server and "(Ubuntu)" in server and _p(rng, .6):
        comps_fp.append(server.split()[0].lower().replace("/", "@"))
    if xpb and xpb.startswith("PHP/") and server and "(Ubuntu)" in server and _p(rng, .6):
        comps_fp.append("php@" + xpb.split("/")[1])

    if https:
        if _p(rng, a["hsts"]):
            headers["strict-transport-security"] = rng.choice(["max-age=31536000", "max-age=31536000; includeSubDomains", "max-age=300"])
    if _p(rng, a["csp"]):
        headers["content-security-policy"] = rng.choice(["default-src 'self'", "default-src 'self' https:; script-src 'self' 'unsafe-inline'",
                                                          "frame-ancestors 'self'"])
    if _p(rng, a["xfo"]):
        headers["x-frame-options"] = rng.choice(["SAMEORIGIN", "DENY"])
    if _p(rng, a["xcto"]):
        headers["x-content-type-options"] = "nosniff"
    if _p(rng, a["ref"]):
        headers["referrer-policy"] = "strict-origin-when-cross-origin"
    if _p(rng, a["perm"]):
        headers["permissions-policy"] = "camera=(), microphone=()"
    if _p(rng, .02):
        headers["access-control-allow-origin"] = "*"
        if _p(rng, .5):
            headers["access-control-allow-credentials"] = "true"

    tls = {"protocol": rng.choices(["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1"], [55, 42, 2, 1])[0], "key_type": "RSA",
           "key_bits": 1024 if _p(rng, .01) else 2048, "sig_hash": "sha1" if _p(rng, .01) else "sha256",
           "days_left": rng.choices([-rng.randint(1, 90), rng.randint(0, 14), rng.randint(15, 360)], [3, 5, 92])[0],
           "verify_error_class": rng.choices([None, "self_signed", "hostname_mismatch", "untrusted_issuer"], [96, 2, 1, 1])[0]}
    if tls["verify_error_class"] is None and tls["days_left"] < 0:
        tls["verify_error_class"] = "expired"

    cookies = []
    if name != "hardened" or _p(rng, .5):
        for nm in (["PHPSESSID"] if name != "legacy_iis" else ["ASP.NET_SessionId"]) + (["wordpress_test_cookie"] if is_wp else []) + (["_csrf"] if _p(rng, .2) else []):
            cookies.append({"name": nm, "secure": _p(rng, a["cookie_secure"]), "httponly": _p(rng, a["cookie_httponly"]),
                            "samesite": rng.choice(["Lax", "Strict"]) if _p(rng, a["cookie_samesite"]) else None})
    if name == "saas_builder":
        cookies = [{"name": "session_id", "secure": True, "httponly": True, "samesite": "Lax"}]

    # --- page content ----------------------------------------------------------
    scripts: list[dict] = []
    plugins: list[dict] = []
    generator = None
    jq_src_kind = "wp" if is_wp else rng.choice(["local", "cdn", "none", "local"])
    jq = rng.choices(JQUERY, JQUERY_W)[0]
    if name in ("saas_builder", "hardened") and _p(rng, .7):
        jq_src_kind = "none"
    base_scheme = "https" if https else "http"
    if jq_src_kind == "wp":
        scripts.append({"src": f"/wp-includes/js/jquery/jquery.min.js?ver={jq}", "integrity": False})
    elif jq_src_kind == "local":
        scripts.append({"src": f"/assets/js/jquery-{jq}.min.js", "integrity": False})
    elif jq_src_kind == "cdn":
        scripts.append({"src": f"https://ajax.googleapis.com/ajax/libs/jquery/{jq}/jquery.min.js", "integrity": _p(rng, .05)})
    if name not in ("saas_builder",) and _p(rng, .55):
        scripts.append({"src": f"/assets/js/bootstrap-{rng.choices(BOOTSTRAP, BOOTSTRAP_W)[0]}.min.js", "integrity": False})
    for u in rng.sample(THIRD_PARTY, rng.randint(0, 3)):
        scripts.append({"src": u, "integrity": _p(rng, .03)})
    if https and _p(rng, .04):
        scripts.append({"src": "http://cdn.lab.test/legacy-widget.js", "integrity": False})
    if is_wp:
        wpv = rng.choice(WORDPRESS)
        if _p(rng, .6):
            generator = f"WordPress {wpv}"
        else:
            scripts.append({"src": f"/wp-includes/js/wp-embed.min.js?ver={wpv}", "integrity": False})
        for slug, vers in rng.sample(PLUGINS, rng.randint(0, 3)):
            ver = rng.choice(vers)
            plugins.append({"slug": slug, "ver": ver})
            if _p(rng, .35):                                    # ?ver= often carries a different version than the plugin's
                comps_fp.append(f"wp-plugin:{slug}@{ver}")
    elif name == "php_app":
        app = pick_php_app(rng)
        if _p(rng, app["p_ver"]):
            ver = rng.choice(app["versions"])
            generator = f"{app['gen']} {ver}"
            if _p(rng, .12):                                    # stale cache / back-ported build: the version claim is wrong
                comps_fp.append(f"{app['fp']}@{ver}")
        else:
            generator = app["gen"]                              # platform is named but the version is not disclosed
    forms = []
    if _p(rng, .7):
        forms.append({"action": "/lien-he", "password": False})
    if _p(rng, .25):
        forms.append({"action": "http://" + host + "/dang-nhap" if (https and _p(rng, .1)) else "/dang-nhap", "password": True})

    html = {"generator": generator, "scripts": scripts, "plugins": plugins, "inline_scripts": rng.randint(1, 6) if _p(rng, .9) else 0,
            "forms": forms, "images_http": rng.randint(1, 4) if (https and _p(rng, .12)) else 0, "iframes": [], "styles": []}
    exposed: dict[str, bool] = {}
    for path, pr in EXPOSURES:
        if path == "/phpmyadmin/" and not (server and "nginx" in (server or "") or is_wp or xpb):
            continue
        if _p(rng, pr * a["leak"]):
            exposed[path] = True
    if is_wp:
        exposed["/xmlrpc.php"] = _p(rng, .6)
        exposed["/wp-json/wp/v2/users"] = _p(rng, .35)
    third = sorted({s["src"].split("/")[2] for s in scripts if "://" in s["src"]})
    return {
        "site_id": sid, "host": host, "archetype": name, "https": https, "redirect_http": https and _p(rng, a["redirect"]),
        "tls": tls, "server": server, "x_powered_by": xpb, "headers": headers, "cookies": cookies, "html": html, "platform": platform,
        "exposed": exposed, "security_txt": _p(rng, .03),
        "constraints": {   # hidden from scanner and agents; checked by the V3 functional verifier
            "https_capable": https or _p(rng, .55), "inline_scripts_required": html["inline_scripts"] > 0 and _p(rng, .85),
            "third_party_origins": third, "embedded_by_partner": _p(rng, .04),
            "legacy_api_users": ["jquery"] if (jq_src_kind != "none" and jq.startswith("1.") and _p(rng, .5)) else [],
            "http_assets_available_on_https": _p(rng, .9), "managed": platform in SAAS, "legacy_clients": _p(rng, .1),
        },
        "truth": {"false_positive_components": sorted(set(comps_fp))},
    }


def generate(n: int, seed: int = 0) -> list[dict]:
    rng = random.Random(seed)
    return [make_site(i, rng, seed) for i in range(n)]


def to_target(profile: dict) -> dict:
    from ..scan.scope import _target

    t = _target(profile["host"], f"https://{profile['host']}/",
                {"basis": "lab_local", "ref": "synthetic", "max_profile": "active_light"}, {"sector": profile["archetype"]}, ["synthetic"])
    t["host"] = profile["host"]
    return t

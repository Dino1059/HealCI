"""Technology fingerprinting from what a browser already sees (headers, HTML, asset URLs).

A fingerprint is a *claim about a version*, not proof. Each component carries the
source of the claim and a confidence, and the validator agent later decides whether
a vulnerability match built on it is worth reporting. Typical failure modes that
the confidence encodes: distribution back-ports (the banner shows the upstream
version but the package is patched), `?ver=` parameters that carry the WordPress
version rather than the plugin version, and stale cached HTML.
"""
from __future__ import annotations

import re

# name -> NVD (vendor, product) candidates and OSV (ecosystem, package) candidates.
# The mapping is deliberately explicit: guessing products from names produces
# cross-vendor false matches (see the validator features `n_vendors`).
PRODUCT_MAP: dict[str, dict] = {
    "jquery": {"display": "jQuery", "nvd": [("jquery", "jquery")], "osv": [("npm", "jquery")]},
    "jquery-ui": {"display": "jQuery UI", "nvd": [("jqueryui", "jquery_ui")], "osv": [("npm", "jquery-ui")]},
    "jquery-migrate": {"display": "jQuery Migrate", "nvd": [("jquery", "jquery-migrate")], "osv": [("npm", "jquery-migrate")]},
    "bootstrap": {"display": "Bootstrap", "nvd": [("getbootstrap", "bootstrap"), ("twitter", "bootstrap")], "osv": [("npm", "bootstrap")]},
    "angularjs": {"display": "AngularJS", "nvd": [("angularjs", "angularjs")], "osv": [("npm", "angular")]},
    "lodash": {"display": "Lodash", "nvd": [("lodash", "lodash")], "osv": [("npm", "lodash")]},
    "moment": {"display": "Moment.js", "nvd": [("momentjs", "moment")], "osv": [("npm", "moment")]},
    "swiper": {"display": "Swiper", "nvd": [("swiperjs", "swiper")], "osv": [("npm", "swiper")]},
    "popper": {"display": "Popper.js", "nvd": [], "osv": [("npm", "popper.js")]},
    "wordpress": {"display": "WordPress", "nvd": [("wordpress", "wordpress")], "osv": []},
    "joomla": {"display": "Joomla!", "nvd": [("joomla", "joomla\\!")], "osv": []},
    "drupal": {"display": "Drupal", "nvd": [("drupal", "drupal")], "osv": [("Packagist", "drupal/core")]},
    "mediawiki": {"display": "MediaWiki", "nvd": [("mediawiki", "mediawiki")], "osv": []},
    "magento": {"display": "Magento", "nvd": [("magento", "magento"), ("adobe", "magento")], "osv": []},
    "prestashop": {"display": "PrestaShop", "nvd": [("prestashop", "prestashop")], "osv": [("Packagist", "prestashop/prestashop")]},
    "moodle": {"display": "Moodle", "nvd": [("moodle", "moodle")], "osv": []},
    "typo3": {"display": "TYPO3", "nvd": [("typo3", "typo3")], "osv": [("Packagist", "typo3/cms-core")]},
    "opencart": {"display": "OpenCart", "nvd": [("opencart", "opencart")], "osv": []},
    "dolibarr": {"display": "Dolibarr", "nvd": [("dolibarr", "dolibarr_erp\\/crm"), ("dolibarr", "dolibarr")], "osv": []},
    "glpi": {"display": "GLPI", "nvd": [("glpi-project", "glpi")], "osv": [("Packagist", "glpi-project/glpi")]},
    "phpmyadmin": {"display": "phpMyAdmin", "nvd": [("phpmyadmin", "phpmyadmin")], "osv": []},
    "php": {"display": "PHP", "nvd": [("php", "php")], "osv": []},
    "apache": {"display": "Apache HTTP Server", "nvd": [("apache", "http_server")], "osv": []},
    "nginx": {"display": "nginx", "nvd": [("nginx", "nginx"), ("f5", "nginx")], "osv": []},
    "iis": {"display": "Microsoft IIS", "nvd": [("microsoft", "internet_information_services")], "osv": []},
    "openssl": {"display": "OpenSSL", "nvd": [("openssl", "openssl")], "osv": []},
}

# WordPress plugin slug -> NVD (vendor, product). Every entry was checked against the KB's CPE table; slugs without an entry fall back to a
# vendor-less product-name guess, which is less precise (the validator sees `n_vendors` for exactly that reason).
PLUGIN_ALIASES: dict[str, list[tuple[str, str]]] = {
    "contact-form-7": [("rocklobster", "contact_form_7")], "elementor": [("elementor", "elementor_page_builder")],
    "revslider": [("themepunch", "slider_revolution")], "woocommerce": [("woocommerce", "woocommerce")],
    "duplicator": [("snapcreek", "duplicator"), ("awesomemotive", "duplicator")], "wordpress-seo": [("yoast", "yoast_seo")],
    "wordfence": [("wordfence", "wordfence")], "wp-file-manager": [("filemanagerpro", "file_manager")],
}

_VER = r"(\d+\.\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)[.\d]*)?)"
JS_PATTERNS: list[tuple[str, list[str]]] = [
    ("jquery-ui", [r"jquery-ui[-.]" + _VER, r"jqueryui/" + _VER + r"/"]),
    ("jquery-migrate", [r"jquery-migrate[-.]" + _VER]),
    ("jquery", [r"jquery[-.]" + _VER + r"(?:\.min)?\.js", r"jquery/" + _VER + r"/jquery", r"/jquery(?:\.min)?\.js\?ver=" + _VER]),
    ("bootstrap", [r"bootstrap[-@/.]" + _VER, r"bootstrap/" + _VER + r"/"]),
    ("angularjs", [r"angular(?:js)?/" + _VER + r"/angular", r"angular[-.]" + _VER + r"(?:\.min)?\.js"]),
    ("lodash", [r"lodash(?:\.js)?[-@/.]" + _VER]),
    ("moment", [r"moment(?:\.js)?[-@/.]" + _VER]),
    ("swiper", [r"swiper[-@/.]" + _VER]),
    ("popper", [r"popper(?:\.js)?[-@/.]" + _VER]),
]

# Self-hosted PHP platforms that name themselves (and sometimes their version) in <meta name="generator">.
# WordPress is handled separately (its tag is very reliable). MediaWiki routinely prints a full version;
# the others leak it only on some installs, so a version match here is medium confidence and the validator
# weighs it (see models/features.py). A tag with no version yields the platform name with version None,
# which produces no COMP-VULN - the honest result of passive-only observation.
_CVER = r"(\d+(?:\.\d+){1,3})"
CMS_GEN: list[tuple[str, str, str]] = [
    ("mediawiki", r"mediawiki\s+v?" + _CVER, "high"),
    ("joomla", r"joomla!?\s+v?" + _CVER, "medium"),
    ("drupal", r"drupal\s+v?(\d+\.\d+(?:\.\d+)?)", "medium"),
    ("moodle", r"moodle\s+v?" + _CVER, "medium"),
    ("magento", r"magento\s+v?" + _CVER, "medium"),
    ("prestashop", r"prestashop\s+v?" + _CVER, "medium"),
    ("typo3", r"typo3(?:\s+cms)?\s+v?" + _CVER, "medium"),
    ("opencart", r"opencart\s+v?" + _CVER, "medium"),
    ("dolibarr", r"dolibarr\s+v?" + _CVER, "medium"),
    ("glpi", r"glpi\s+v?" + _CVER, "medium"),
    ("phpmyadmin", r"phpmyadmin\s+v?" + _CVER, "medium"),
]

_DISTRO = re.compile(r"\((ubuntu|debian|centos|red hat|rhel|fedora|almalinux|rocky|suse|amazon)", re.I)

# Platforms where the owner cannot edit server headers; fixes become advice (A2).
PLATFORM_HINTS = [
    ("wix", re.compile(r"x-wix-request-id|wixstatic\.com|static\.parastorage\.com", re.I)),
    ("shopify", re.compile(r"x-shopify-stage|cdn\.shopify\.com", re.I)),
    ("squarespace", re.compile(r"squarespace", re.I)),
    ("wordpress.com", re.compile(r"wordpress\.com|wp\.com/", re.I)),
    ("sapo-web", re.compile(r"bizweb\.dktcdn\.net|sapo\.vn", re.I)),
    ("haravan", re.compile(r"hstatic\.net|haravan", re.I)),
    ("cloudflare", re.compile(r"cf-ray|cloudflare", re.I)),
]


def _comp(name, version, source, confidence, ecosystem=None) -> dict:
    return {"name": name, "version": version, "source": source, "confidence": confidence, "ecosystem": ecosystem}


def fingerprint(headers: dict[str, str], parsed: dict, raw_urls: list[str] | None = None) -> dict:
    comps: list[dict] = []
    seen: set[tuple] = set()

    def add(c: dict) -> None:
        k = (c["name"], c["version"])
        if k not in seen:
            seen.add(k)
            comps.append(c)

    server = headers.get("server", "")
    m = re.match(r"(?i)\s*(apache|nginx|microsoft-iis|litespeed|openresty)/?(\d+\.\d+(?:\.\d+)?)?", server)
    if m:
        fam = {"microsoft-iis": "iis"}.get(m.group(1).lower(), m.group(1).lower())
        if m.group(2) and fam in PRODUCT_MAP:
            backport = bool(_DISTRO.search(server))
            add(_comp(fam, m.group(2), "header:server", "low" if backport else "medium"))
        elif fam in PRODUCT_MAP:
            add(_comp(fam, None, "header:server", "low"))
    for m in re.finditer(r"(?i)openssl/(\d+\.\d+\.\d+[a-z]?)", server):
        add(_comp("openssl", m.group(1), "header:server", "low"))
    xp = headers.get("x-powered-by", "")
    m = re.search(r"(?i)php/(\d+\.\d+(?:\.\d+)?)", xp)
    if m:
        add(_comp("php", m.group(1), "header:x-powered-by", "low" if _DISTRO.search(server) else "medium"))

    gen = parsed.get("generator") or ""
    m = re.search(r"(?i)wordpress\s+(\d+\.\d+(?:\.\d+)?)", gen)
    if m:
        add(_comp("wordpress", m.group(1), "meta:generator", "high"))
    gen_hit: set[str] = set()
    for name, pat, conf in CMS_GEN:
        mm = re.search(pat, gen, re.I)
        if mm:
            add(_comp(name, mm.group(1), "meta:generator", conf))
            gen_hit.add(name)
    if "drupal" not in gen_hit:
        m = re.search(r"(?i)drupal\s+(\d+)", gen)      # major-only tag: too coarse for a version-bounded CPE match
        if m:
            add(_comp("drupal", m.group(1), "meta:generator", "low"))
    if "joomla" not in gen_hit and re.search(r"(?i)joomla", gen):
        add(_comp("joomla", None, "meta:generator", "low"))

    urls = list(parsed.get("script_urls", [])) + list(parsed.get("style_urls", [])) + list(raw_urls or [])
    for u in urls:
        for name, pats in JS_PATTERNS:
            hit = None
            for p in pats:
                m = re.search(p, u, re.I)
                if m:
                    hit = m.group(1)
                    break
            if hit:
                eco = "npm" if PRODUCT_MAP.get(name, {}).get("osv") else None
                # version in the file name or CDN path is a direct claim; ?ver= is weaker
                conf = "medium" if "?ver=" in u else "high"
                add(_comp(name, hit, "asset:url", conf, eco))
                break
        m = re.search(r"/wp-includes/[^\"'\s]*\?ver=(\d+\.\d+(?:\.\d+)?)", u)
        if m:
            add(_comp("wordpress", m.group(1), "asset:ver-param", "medium"))
        m = re.search(r"/wp-content/plugins/([a-z0-9_-]+)/[^\"'\s?]*(?:\?ver=(\d+\.\d+(?:\.\d+)?))?", u, re.I)
        if m:
            add(_comp("wp-plugin:" + m.group(1).lower(), m.group(2), "asset:ver-param", "low"))
        m = re.search(r"/wp-content/themes/([a-z0-9_-]+)/[^\"'\s?]*(?:\?ver=(\d+\.\d+(?:\.\d+)?))?", u, re.I)
        if m:
            add(_comp("wp-theme:" + m.group(1).lower(), m.group(2), "asset:ver-param", "low"))

    blob = " ".join(f"{k}:{v}" for k, v in headers.items()) + " " + " ".join(urls)
    platform = next((n for n, rx in PLATFORM_HINTS if rx.search(blob)), None)
    return {"components": comps, "platform": platform}


def product_candidates(name: str) -> tuple[list[tuple[str | None, str]], list[tuple[str, str]]]:
    """NVD (vendor, product) and OSV (ecosystem, package) candidates for a fingerprint name."""
    if name in PRODUCT_MAP:
        return list(PRODUCT_MAP[name]["nvd"]), list(PRODUCT_MAP[name]["osv"])
    if name.startswith("wp-plugin:") and name.split(":", 1)[1] in PLUGIN_ALIASES:
        return list(PLUGIN_ALIASES[name.split(":", 1)[1]]), []
    if name.startswith("wp-plugin:") or name.startswith("wp-theme:"):
        slug = name.split(":", 1)[1].replace("-", "_")
        return [(None, slug), (None, slug.replace("_", "-"))], []
    return [], []


def display_name(name: str) -> str:
    if name in PRODUCT_MAP:
        return PRODUCT_MAP[name]["display"]
    if ":" in name:
        kind, slug = name.split(":", 1)
        return f"WordPress {'plugin' if kind == 'wp-plugin' else 'theme'} {slug}"
    return name

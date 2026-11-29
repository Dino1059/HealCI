"""The offline capture scanner (healci scan-zip) must drive the same rules as a live scan."""
from __future__ import annotations

import json
import pathlib
import zipfile

import pytest

from healci.config import load_config
from healci.scan.capture import load_capture
from healci.scan.runner import scan_target
from healci.scan.scope import ScopeGuard


@pytest.fixture(scope="module")
def cfg():
    return load_config()


def _make_bundle(path: pathlib.Path) -> pathlib.Path:
    manifest = {
        "url": "http://shop.demo.lab.test/",
        "authorization": {"basis": "lab_local", "ref": "t", "max_profile": "active_light"},
        "org": {},
        "default_headers": {"server": "Apache/2.4.29", "x-powered-by": "PHP/7.2.24",
                            "content-type": "text/html; charset=UTF-8"},
        "set_cookie": ["PHPSESSID=abc; path=/"],
        "tls": {"supported": False},
        "responses": {
            "/": {"status": 200, "body_file": "index.html"},
            "/.env": {"status": 200, "body": "APP_ENV=production\nDB_PASSWORD=x\n", "content_type": "text/plain"},
        },
    }
    html = ('<!DOCTYPE html><html><head><meta name="generator" content="PrestaShop 1.6.1.4">'
            '<title>s</title></head><body>'
            '<script src="https://code.jquery.com/jquery-1.12.4.min.js"></script>'
            '</body></html>')
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("manifest.json", json.dumps(manifest))
        z.writestr("index.html", html)
    return path


def test_capture_scan_matches_live_rules(cfg, tmp_path):
    bundle = _make_bundle(tmp_path / "b.zip")
    target, fetcher = load_capture(bundle)
    guard = ScopeGuard(cfg)
    # guard still applies: a lab_local .lab.test host is allowed for active_light
    assert guard.check(target, "active_light").allowed

    res = scan_target("r", target, "active_light", fetcher, guard, cfg, None)
    ids = {f["rule_id"] for f in res.findings}
    assert res.refused is None
    assert {"EXP-ENV", "HDR-CSP-MISSING", "COOKIE-NO-HTTPONLY", "HDR-SERVER-VERSION"} <= ids

    # the fingerprinter reads the same signals as a live response
    tech = next(o for o in res.observations if o["kind"] == "tech")
    comps = {c["name"] for c in tech["data"]["components"]}
    assert {"apache", "php", "prestashop", "jquery"} <= comps

    # passive profile must not run the exposure probes
    res_p = scan_target("r", target, "passive", fetcher, guard, cfg, None)
    assert "EXP-ENV" not in {f["rule_id"] for f in res_p.findings}


def test_capture_rejects_bundle_without_manifest(tmp_path):
    p = tmp_path / "bad.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("index.html", "<html></html>")
    with pytest.raises(SystemExit):
        load_capture(p)

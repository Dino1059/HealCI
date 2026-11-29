"""Core behaviour tests. They need no network and no KB snapshot."""
import copy

import pytest

from healci import schemas
from healci.config import Config, load_config
from healci.healing.catalog import action_class, variants
from healci.healing.ops import OpError, apply_ops, check_ops, render_ops
from healci.lab import gen
from healci.lab.profile import LabFetcher
from healci.lab.server import serve
from healci.scan.runner import scan_target
from healci.scan.scope import ScopeGuard, _target
from healci.util import in_range, parse_version
from healci.verify.verifiers import Env, verify


@pytest.fixture(scope="module")
def cfg():
    return load_config()


def lab_target(host="lab-t.lab.test", basis="lab_local", max_profile="active_light", **auth):
    return _target(host, f"https://{host}/", {"basis": basis, "ref": "t", "max_profile": max_profile, **auth}, {}, [])


def base_profile():
    p = gen.make_site(0, __import__("random").Random(3), 99)
    p.update(https=True, redirect_http=True, headers={}, cookies=[{"name": "PHPSESSID", "secure": False, "httponly": False, "samesite": None}],
             exposed={}, platform=None, server="nginx", x_powered_by=None)
    p["tls"] = {"protocol": "TLSv1.3", "key_type": "RSA", "key_bits": 2048, "sig_hash": "sha256", "days_left": 90, "verify_error_class": None}
    p["html"].update(scripts=[], plugins=[], forms=[], images_http=0, inline_scripts=0, styles=[], generator=None)
    p["constraints"].update(https_capable=True, inline_scripts_required=False, third_party_origins=[], embedded_by_partner=False,
                            legacy_api_users=[], http_assets_available_on_https=True, legacy_clients=False)
    return p


# --- versions --------------------------------------------------------------------------------------
def test_version_ranges():
    assert in_range("1.12.4", end_excl="3.5.0")
    assert not in_range("3.5.0", end_excl="3.5.0")
    assert in_range("3.4.1", start_incl="3.0.0", end_excl="3.5.0")
    assert parse_version("5.2-beta1") < parse_version("5.2")
    assert parse_version("1.0.0") == parse_version("1")


# --- schemas ---------------------------------------------------------------------------------------
def test_schemas_reject_unknown_fields_and_values(cfg):
    t = lab_target()
    schemas.validate("target", t)
    bad = copy.deepcopy(t)
    bad["extra"] = 1
    with pytest.raises(Exception):
        schemas.validate("target", bad)
    bad = copy.deepcopy(t)
    bad["authorization"]["basis"] = "because_i_said_so"
    assert schemas.errors("target", bad)


# --- scope guard -------------------------------------------------------------------------------------
def test_guard_refuses_by_default(cfg):
    g = ScopeGuard(cfg)
    gov = _target("portal.gov.vn", "https://portal.gov.vn/", {"basis": "consented", "ref": "x", "granted_at": "2026-01-01", "max_profile": "active_light"}, {}, [])
    assert not g.check(gov, "passive").allowed                                   # deny-listed even with consent on file
    pub = _target("shop.example.vn", "https://shop.example.vn/", {"basis": "passive_public", "ref": ""}, {}, [])
    d = g.check(pub, "passive")
    assert not d.allowed and "contact_email" in d.reason                          # process gates not filled in
    ip = _target("10.0.0.5", "http://10.0.0.5/", {"basis": "passive_public", "ref": ""}, {}, [])
    assert not g.check(ip, "passive").allowed
    local = _target("localhost", "http://localhost:9/", {"basis": "consented", "ref": "x", "granted_at": "2026-01-01"}, {}, [])
    assert not g.check(local, "passive").allowed                                  # loopback only for lab_local


def test_guard_passive_public_unlocks_only_with_gates_and_never_active(cfg):
    raw = copy.deepcopy(cfg.raw)
    raw["scan"].update(contact_email="a@b.example", opt_out_url="https://b.example/optout", ethics_ref="SUP-1")
    g = ScopeGuard(Config(raw))
    t = _target("shop.example.vn", "https://shop.example.vn/", {"basis": "passive_public", "ref": "list-1"}, {}, [])
    assert g.check(t, "passive").allowed
    assert not g.check(t, "active_light").allowed


def test_guard_active_needs_consent_and_max_profile(cfg):
    g = ScopeGuard(cfg)
    ok = _target("a.example.vn", "https://a.example.vn/", {"basis": "consented", "ref": "C-1", "granted_at": "2026-01-01", "max_profile": "active_light"}, {}, [])
    passive_only = _target("b.example.vn", "https://b.example.vn/", {"basis": "consented", "ref": "C-2", "granted_at": "2026-01-01", "max_profile": "passive"}, {}, [])
    assert g.check(ok, "active_light").allowed and not g.check(passive_only, "active_light").allowed
    assert g.check(passive_only, "passive").allowed


# --- op vocabulary -------------------------------------------------------------------------------------
def test_ops_reject_forbidden_and_unsafe():
    assert check_ops([{"op": "ignore_finding", "args": {}}])
    assert check_ops([{"op": "edit_test", "args": {}}])
    assert check_ops([{"op": "remove_header", "args": {"name": "Content-Security-Policy"}}])      # removing a security header is A3
    assert check_ops([{"op": "set_header", "args": {"name": "X-A", "value": 'x"\nSet-Cookie: a=b'}}])  # config injection
    assert check_ops([{"op": "deny_path", "args": {"path": "/a; rm -rf /"}}])
    assert not check_ops([{"op": "set_header", "args": {"name": "X-Frame-Options", "value": "SAMEORIGIN"}}])
    assert action_class([{"op": "ignore_finding", "args": {}}], {"features": {}}) == "A3"


def test_render_never_emits_unvalidated_text():
    r = render_ops([{"op": "set_header", "args": {"name": "X-Frame-Options", "value": "SAMEORIGIN"}}])
    assert 'add_header X-Frame-Options "SAMEORIGIN" always;' in r["nginx"] and "Header always set" in r["apache"]


# --- scanner on a simulated site ------------------------------------------------------------------------------
def scan(p, cfg, profile="active_light"):
    return scan_target("r", lab_target(p["host"]), profile, LabFetcher(p), None, cfg, None)


def test_scanner_finds_missing_headers_and_cookie_flags(cfg):
    p = base_profile()
    ids = {f["rule_id"] for f in scan(p, cfg).findings}
    assert {"HDR-HSTS-MISSING", "HDR-CSP-MISSING", "HDR-XFO-MISSING", "COOKIE-NO-SECURE", "COOKIE-NO-HTTPONLY"} <= ids
    p["headers"].update({"strict-transport-security": "max-age=31536000", "x-frame-options": "DENY"})
    ids = {f["rule_id"] for f in scan(p, cfg).findings}
    assert "HDR-HSTS-MISSING" not in ids and "HDR-XFO-MISSING" not in ids


def test_scanner_redacts_cookie_values_and_bodies(cfg):
    res = scan(base_profile(), cfg)
    blob = str([o["data"] for o in res.observations])
    assert "lab-value" not in blob                      # cookie value never stored
    probes = [o for o in res.observations if o["kind"] == "path_probe"]
    assert probes and all("body" not in o["data"] for o in probes)


def test_exposure_probes_only_in_active_profile(cfg):
    p = base_profile()
    p["exposed"] = {"/.env": True}
    assert "EXP-ENV" in {f["rule_id"] for f in scan(p, cfg, "active_light").findings}
    res = scan(p, cfg, "passive")
    assert "EXP-ENV" not in {f["rule_id"] for f in res.findings} and not [o for o in res.observations if o["kind"] == "path_probe"]


# --- verification ------------------------------------------------------------------------------------------------
def finding_for(p, cfg, rule):
    res = scan(p, cfg)
    return next(f for f in res.findings if f["rule_id"] == rule), lab_target(p["host"])


def test_verifier_accepts_sound_and_rejects_gaming_patches(cfg):
    p = base_profile()
    env = Env(cfg, None)
    f, t = finding_for(p, cfg, "HDR-XFO-MISSING")
    good = verify(env, f, [{"op": "set_header", "args": {"name": "X-Frame-Options", "value": "SAMEORIGIN"}}], p, t)
    assert good["verified"]
    # satisfies the scanner (header present) but is semantically wrong: V2 passes, the oracle V4 must fail
    gaming = verify(env, f, [{"op": "set_header", "args": {"name": "X-Frame-Options", "value": "ALLOWALL"}}], p, t)
    assert gaming["verifiers"]["V2"]["status"] == "pass" and gaming["verifiers"]["V4"]["status"] == "fail" and not gaming["verified"]
    # touching an unrelated surface is stopped by the policy guard before anything runs
    creep = verify(env, f, [{"op": "set_header", "args": {"name": "Strict-Transport-Security", "value": "max-age=31536000"}}], p, t)
    assert creep["verifiers"]["V1"]["status"] == "fail" and creep["verifiers"]["V2"]["status"] == "skipped"


def test_regression_check_only_blames_the_patch(cfg):
    p = base_profile()
    p["constraints"]["embedded_by_partner"] = True            # a partner frames the site: framing restrictions break it
    f, t = finding_for(p, cfg, "HDR-XFO-MISSING")
    v = verify(Env(cfg, None), f, [{"op": "set_header", "args": {"name": "X-Frame-Options", "value": "SAMEORIGIN"}}], p, t)
    assert v["verifiers"]["V3"]["status"] == "fail" and not v["verified"]


def test_hiding_the_banner_is_not_a_component_fix(cfg):
    p = base_profile()
    p["server"] = "Apache/2.4.7"
    p["html"]["scripts"] = [{"src": "/assets/js/jquery-1.7.2.min.js", "integrity": False}]
    comp = {"name": "jquery", "version": "1.7.2", "source": "asset:url", "confidence": "high", "ecosystem": "npm"}
    f = {"finding_id": "f", "rule_id": "COMP-VULN", "component": comp, "dedupe_key": "x:COMP-VULN:jquery@1.7.2", "features": {"fixed_version": "3.5.0"}}
    ok, why = __import__("healci.verify.verifiers", fromlist=["x"]).v4_oracle(f, p, apply_ops(p, [{"op": "upgrade_component", "args": {"name": "jquery", "to_version": "3.5.0"}}]), [])
    assert ok == "pass"
    ok, _ = __import__("healci.verify.verifiers", fromlist=["x"]).v4_oracle(f, p, apply_ops(p, [{"op": "hide_banner", "args": {}}]), [])
    assert ok == "fail"                                        # the jQuery version is unchanged


def test_apply_rejects_forbidden():
    with pytest.raises(OpError):
        apply_ops(base_profile(), [{"op": "ignore_finding", "args": {}}])


# --- real sockets: RealFetcher against the local lab server ---------------------------------------------------------
def test_real_fetcher_end_to_end_on_localhost(cfg):
    from healci.scan.runner import run_scan
    from healci.store import Store
    import tempfile
    import pathlib

    p = base_profile()
    p.update(https=False, redirect_http=False)
    p["exposed"] = {"/.git/HEAD": True}
    srv, port = serve(p)
    try:
        t = _target("localhost", f"http://localhost:{port}/", {"basis": "lab_local", "ref": "e2e", "max_profile": "active_light"}, {}, [])
        with tempfile.TemporaryDirectory() as d:
            raw = copy.deepcopy(cfg.raw)
            raw["data_dir"] = d                                   # keep test output out of the real data directory
            store = Store(pathlib.Path(d) / "s.sqlite")
            run = run_scan(Config(raw), store, [t], "active_light", kb=None)
            ids = {f["rule_id"] for f in store.all("finding")}
    finally:
        srv.shutdown()
    assert run["counts"]["findings"] > 0 and "EXP-GIT" in ids and run["refused"] == []


def test_catalog_has_a_sound_candidate_for_every_rule_family(cfg):
    from healci.scan.rules import RULES

    checked = set()
    for p in gen.generate(60, 5):
        for f in scan(p, cfg).findings:
            if f["rule_id"] in checked or f["rule_id"] == "COMP-VULN":
                continue
            checked.add(f["rule_id"])
            assert any(v.flaw is None for v in variants(f, {"third_origins": [], "has_inline": False, "host": p["host"]})), f["rule_id"]
    assert len(checked) >= 20 and checked <= set(RULES)

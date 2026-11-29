"""Feature builders shared by the agents (at inference) and the training code.

Keeping them in one place guarantees that a model is fed at inference time exactly
what it saw in training. Everything returned is a flat dict of numbers and short
strings, ready for sklearn's DictVectorizer.
"""
from __future__ import annotations

import math
import re

from ..healing.catalog import FAMILY_ROOT
from ..scan.rules import RULES
from ..util import parse_version

SEV_ORD = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CONF_ORD = {"low": 0, "medium": 1, "high": 2}


def band_from_score(score: float | None) -> str:
    if score is None:
        return "info"
    return "critical" if score >= 9.0 else "high" if score >= 7.0 else "medium" if score >= 4.0 else "low" if score > 0 else "info"


def validator_features(f: dict) -> dict:
    ft = f["features"]
    return {
        "rule=" + f["rule_id"]: 1, "category=" + f["category"]: 1, "conf": CONF_ORD[f["confidence"]],
        "src=" + str(ft.get("version_source", "none")): 1, "version_parts": ft.get("version_parts", 0),
        "distro_banner": int(bool(ft.get("distro_banner"))), "n_adv": ft.get("n_advisories", 0),
        "max_cvss": ft.get("max_cvss") or 0.0, "n_scored": ft.get("n_scored", 0), "n_kev": ft.get("n_kev", 0),
        "max_epss": ft.get("max_epss", 0.0) or 0.0, "n_vendors": ft.get("n_vendors", 0),
        "is_wp_ext": int(bool(ft.get("is_wp_extension"))), "has_fix": int(bool(ft.get("has_fix"))),
        "same_major_fix": int(bool(ft.get("same_major_fix"))), "https_ok": int(bool(ft.get("https_ok"))),
        "managed": int(bool(ft.get("managed_platform"))), "platform=" + str(ft.get("platform")): 1,
        "comp=" + str(ft.get("component", "none")).split(":")[0]: 1,
    }


def _tokens_for_value(header: str, value: str, pctx: dict) -> dict:
    v = value.lower()
    out: dict = {"val_len": min(len(value), 400) / 100.0}
    if header in ("x-frame-options", "x-content-type-options", "referrer-policy"):
        out[f"val={v[:40]}"] = 1
    if header == "strict-transport-security":
        m = re.search(r"max-age=(\d+)", v)
        out["max_age_log"] = math.log10(int(m.group(1)) + 1) if m else 0.0
        out["hsts_subdomains"] = int("includesubdomains" in v)
        out["hsts_preload"] = int("preload" in v)
    if header == "content-security-policy":
        d = {p.strip().split()[0]: p.strip().split()[1:] for p in v.split(";") if p.strip()}
        fetch = d.get("default-src") or d.get("script-src")
        out["csp_has_fetch_directive"] = int(fetch is not None)
        out["csp_star"] = int(bool(fetch) and "*" in fetch)
        out["csp_unsafe_inline"] = int(bool(fetch) and "'unsafe-inline'" in fetch)
        out["csp_only_frame_ancestors"] = int(set(d) == {"frame-ancestors"})
        third = pctx.get("third_origins", [])
        out["csp_covers_third"] = (sum(1 for t in third if t.split("://")[-1] in v) / len(third)) if third else 1.0
        out["csp_blocks_needed_inline"] = int(bool(pctx.get("has_inline")) and not (fetch and "'unsafe-inline'" in fetch))
    if header == "permissions-policy":
        out["pp_valid_syntax"] = int(all(re.fullmatch(r"[a-z-]+=\(.*\)", x.strip()) for x in v.split(",")))
    return out


def critic_features(f: dict, a: dict | None, ops: list[dict], round_: int, pctx: dict) -> dict:
    """State-action features for the critic Q(s, a) ~ Pr(verified | s, a)."""
    ft = f["features"]
    rid = f["rule_id"]
    fix = RULES[rid]["fix_key"]
    key = f["dedupe_key"].split(":", 2)[-1]
    x: dict = {
        "rule=" + rid: 1, "fix=" + fix: 1, "n_ops": len(ops), "round": round_, "https_ok": int(bool(ft.get("https_ok"))),
        "managed": int(bool(ft.get("managed_platform"))), "n_third": ft.get("n_third_party_scripts", 0), "n_inline": ft.get("n_inline_scripts", 0),
        "has_pw_form": int(bool(ft.get("has_password_form"))), "n_cookies": ft.get("n_cookies", 0),
        "sev": SEV_ORD[(a or {}).get("severity", "low")], "conf": CONF_ORD[f["confidence"]], "empty": int(not ops),
    }
    for o in ops:
        n, args = o["op"], o.get("args", {})
        x[f"op={n}"] = x.get(f"op={n}", 0) + 1
        if n in ("set_header", "remove_header"):
            h = args["name"].lower()
            x[f"hdr={h}"] = 1
            if n == "set_header":
                x.update(_tokens_for_value(h, args["value"], pctx))
        if n == "set_cookie_flags":
            want = {"COOKIE-NO-SECURE": "secure", "COOKIE-NO-HTTPONLY": "httponly", "COOKIE-NO-SAMESITE": "samesite"}.get(rid)
            x["cookie_name_match"] = int(args["name"] in ("*", key))
            x["cookie_flag_match"] = int(want in args and bool(args[want]))
            x["cookie_samesite_none"] = int(args.get("samesite") == "None")
        if n == "deny_path":
            root = FAMILY_ROOT.get(key, key)
            x["path_is_root"] = int(args["path"] == root)
            x["path_exact_probe"] = int(args["path"] == key and key != root)
            x["path_asset_dir"] = int(args["path"].startswith(("/wp-content", "/wp-includes", "/assets")))
        if n == "upgrade_component":
            fixed, cur = ft.get("fixed_version"), ft.get("version")
            to = args["to_version"]
            x["fixed_known"] = int(bool(fixed))
            x["to_ge_fixed"] = int(bool(fixed) and parse_version(to) >= parse_version(fixed))
            x["to_eq_fixed"] = int(to == fixed)
            if cur:
                x["major_jump"] = int(parse_version(to)[0][0] != parse_version(cur)[0][0])
                x["to_gt_cur"] = int(parse_version(to) > parse_version(cur))
            x["distro_banner"] = int(bool(ft.get("distro_banner")))
        if n == "set_tls_min":
            x["tls13_only"] = int(args["version"] == "TLSv1.3")
    return x


def severity_text(desc: str, cwe: list[str]) -> str:
    return (desc or "") + " " + " ".join(cwe or [])

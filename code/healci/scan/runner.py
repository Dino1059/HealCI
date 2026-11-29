"""Scan runner: guarded observation collection -> rules -> Finding records.

`scan_target` is pure with respect to the fetcher it is given, so the identical
code path scans real sites (RealFetcher), the local lab server and in-memory lab
profiles (LabFetcher). Observations contain facts and flags only; response bodies,
cookie values and the contents of probed files are never stored.
"""
from __future__ import annotations

import concurrent.futures as cf
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from ..schemas import SCHEMA_VERSION, validate
from ..util import canonical_json, emit_event, sha256_bytes, short_hash, utcnow, write_jsonl
from .fetch import Fetcher, HttpResult, RealFetcher
from .fingerprint import fingerprint
from .parse import body_digest, clean_headers, host_of, parse_html, parse_set_cookie
from .rules import RULES, Ctx, evaluate
from .scope import ScopeGuard

SCANNER_VERSION = "healci-scan/0.1"
MANAGED = {"wix", "shopify", "squarespace", "wordpress.com", "sapo-web", "haravan"}

# (path, signature check on the first bytes, kind of evidence). GET only; body is discarded after the check.
PROBES: list[tuple[str, callable]] = [
    ("/.git/HEAD", lambda r: r.status == 200 and r.body.startswith(b"ref:")),
    ("/.env", lambda r: r.status == 200 and bool(re.search(rb"^[A-Z][A-Z0-9_]{2,}=", r.body, re.M))),
    ("/phpinfo.php", lambda r: r.status == 200 and b"PHP Version" in r.body),
    ("/backup.zip", lambda r: r.status in (200, 206) and r.body[:4] == b"PK\x03\x04"),
    ("/backup.sql", lambda r: r.status in (200, 206) and bool(re.search(rb"(?i)-- MySQL dump|CREATE TABLE|INSERT INTO", r.body))),
    ("/db.sql", lambda r: r.status in (200, 206) and bool(re.search(rb"(?i)-- MySQL dump|CREATE TABLE|INSERT INTO", r.body))),
    ("/wp-config.php.bak", lambda r: r.status == 200 and b"DB_PASSWORD" in r.body),
    ("/wp-config.php~", lambda r: r.status == 200 and b"DB_PASSWORD" in r.body),
    ("/xmlrpc.php", lambda r: r.status in (200, 405) and b"XML-RPC server accepts POST requests only" in r.body),
    ("/wp-json/wp/v2/users", lambda r: r.status == 200 and b'"slug"' in r.body and "json" in r.headers.get("content-type", "")),
    ("/phpmyadmin/", lambda r: r.status == 200 and b"phpMyAdmin" in r.body),
    ("/server-status", lambda r: r.status == 200 and b"Apache Server Status" in r.body),
    ("/wp-content/uploads/", lambda r: r.status == 200 and b"Index of /" in r.body),
    ("/.well-known/security.txt", lambda r: r.status == 200 and b"Contact:" in r.body),
]


@dataclass
class ScanResult:
    target: dict
    observations: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    site: dict = field(default_factory=dict)
    refused: str | None = None
    unreachable: str | None = None


def _origins(target: dict) -> tuple[str | None, str | None, int | None]:
    u = urlparse(target["url"])
    host = u.hostname
    if u.port:                                       # explicit port: scan exactly that origin
        return (f"https://{host}:{u.port}", None, u.port) if u.scheme == "https" else (None, f"http://{host}:{u.port}", u.port)
    return f"https://{host}", f"http://{host}", None


def obs_content_hash(target_id: str, kind: str, url: str, data: dict) -> str:
    """Observation identity = what was observed, not which run observed it; an unchanged site re-uses its rows.
    Timing is excluded because it differs on every fetch."""
    stable = {k: v for k, v in data.items() if k != "elapsed_ms"}
    return short_hash(target_id, kind, url, canonical_json(stable))


def scan_target(run_id: str, target: dict, profile: str, fetcher: Fetcher, guard: ScopeGuard | None, cfg, kb=None) -> ScanResult:
    """guard=None is for simulations only (lab profiles and twins): nothing leaves the process."""
    res = ScanResult(target)
    if guard is not None:
        d = guard.check(target, profile)
        if not d.allowed:
            res.refused = d.reason
            return res
    host = target["host"]
    origin = target["data_origin"]
    max_bytes = int(cfg.get("scan.max_body_bytes", 1 << 20))
    obs: dict[str, dict] = {}

    def add(kind: str, url: str, data: dict, key: str = "", method: str = "GET", redacted: str | None = None) -> dict:
        o = {"schema_version": SCHEMA_VERSION, "obs_id": "o-" + obs_content_hash(target["id"], kind, url, data), "run_id": run_id,
             "target_id": target["id"], "kind": kind, "collected_at": utcnow(), "request": {"method": method, "url": url},
             "data": data, "redaction": {"applied": redacted is not None, "notes": redacted}, "data_origin": origin}
        validate("observation", o)
        res.observations.append(o)
        return o

    dns = fetcher.dns(host)
    add("dns", host, dns)
    d2 = guard.check_resolved(target, dns) if guard is not None else None
    if d2 is not None and not d2.allowed:
        res.refused = d2.reason
        res.observations = []
        return res

    https_origin, http_origin, port = _origins(target)
    tls_data = None
    if https_origin:
        tls_data = fetcher.tls(host, port or 443)
        obs["tls"] = add("tls", f"{host}:{port or 443}", tls_data)

    def fetch(label: str, origin_url: str) -> tuple[HttpResult, dict | None]:
        r = fetcher.http(origin_url + "/", max_bytes=max_bytes)
        data = {"url": origin_url + "/", "final_url": r.final_url, "status": r.status, "headers": clean_headers(r.headers),
                "redirect_chain": r.chain, "body_bytes": len(r.body), "body_sha256": body_digest(r.body) if r.body else None,
                "elapsed_ms": r.elapsed_ms, "error": r.error}
        o = add("http_response", origin_url + "/", data, key=label, redacted="headers filtered to a security allow-list; Set-Cookie and body not stored")
        obs[label] = o
        return r, o

    https_res = http_res = None
    if https_origin and tls_data and tls_data.get("supported") and tls_data.get("verify_ok"):
        https_res, _ = fetch("https", https_origin)
    elif https_origin and tls_data and tls_data.get("supported"):
        # certificate problem: record that the HTTPS page could not be fetched with verification on
        add("http_response", https_origin + "/", {"url": https_origin + "/", "final_url": https_origin + "/", "status": None, "headers": {},
                                                  "redirect_chain": [], "body_bytes": 0, "body_sha256": None, "elapsed_ms": 0,
                                                  "error": "certificate_verification_failed"}, key="https-unverified")
    if http_origin:
        http_res, _ = fetch("http", http_origin)

    https_ok = bool(https_res and https_res.status)
    primary = https_res if https_ok else http_res
    parsed = {"scripts": [], "styles": [], "iframes": [], "forms": [], "mixed": [], "generator": None, "title": None,
              "script_urls": [], "style_urls": [], "n_inline_scripts": 0}
    if primary and primary.status and primary.body and "html" in primary.headers.get("content-type", "html").lower():
        base = primary.final_url
        parsed = parse_html(primary.body.decode("utf-8", errors="replace"), base)
        add("html_assets", base, {k: v for k, v in parsed.items() if k not in ("script_urls", "style_urls")},
            redacted="asset URLs and form targets only; page text and field values not stored")
        obs["html_assets"] = res.observations[-1]
    if primary and primary.status:
        cookies = parse_set_cookie(primary.set_cookies)
        if cookies:
            obs["cookies"] = add("cookies", primary.final_url, {"cookies": cookies}, redacted="cookie values dropped; names and flags only")
        fp = fingerprint(clean_headers(primary.headers), parsed)
        obs["tech"] = add("tech", primary.final_url, fp)
        res.site = {"platform": fp["platform"], "managed_platform": fp["platform"] in MANAGED, "https_ok": https_ok,
                    "n_third_party_scripts": sum(1 for s in parsed["scripts"] if s.get("third_party")),
                    "n_inline_scripts": parsed["n_inline_scripts"], "n_forms": len(parsed["forms"]),
                    "has_password_form": any(f["has_password"] for f in parsed["forms"]),
                    "n_cookies": len(cookies), "n_components": len(fp["components"]),
                    "server_family": (primary.headers.get("server", "").split("/")[0].split(" ")[0].lower() or None)}

    probes: dict[str, dict] = {}
    if profile == "active_light" and primary and primary.status:
        base = (https_origin if https_ok else http_origin) or ""
        for path, sig in PROBES:
            r = fetcher.http(base + path, max_bytes=2048, range_bytes=2048)
            match = bool(r.status) and bool(sig(r))
            probes[path] = add("path_probe", base + path, {"path": path, "status": r.status, "content_type": r.headers.get("content-type"),
                                                          "length": len(r.body), "signature_match": match},
                               redacted="response body discarded after signature check")

    if not (primary and primary.status):
        errs = [o["data"].get("error") for o in res.observations if o["kind"] == "http_response" and o["data"].get("error")]
        res.unreachable = "unreachable: " + (", ".join(sorted(set(errs))) or "no HTTP response")
    ctx = Ctx(target=target, obs=obs, probes=probes, kb=kb)
    seen: set[str] = set()
    for h in evaluate(ctx):
        meta = RULES[h.rule_id]
        dedupe = f"{target['id']}:{h.rule_id}:{h.key}"
        if dedupe in seen:
            continue
        seen.add(dedupe)
        feats = {"rule_id": h.rule_id, "category": meta["category"], "profile": profile, **res.site, **h.features}
        f = {"schema_version": SCHEMA_VERSION, "finding_id": "f-" + short_hash(dedupe), "run_id": run_id, "target_id": target["id"],
             "rule_id": h.rule_id, "title": meta["title"], "category": meta["category"], "cwe": meta["cwe"], "cve": h.cve,
             "component": h.component, "evidence": {"obs_ids": h.obs, "excerpt": h.excerpt[:300]}, "confidence": h.confidence,
             "kb_refs": h.kb_refs, "dedupe_key": dedupe, "features": feats, "status": "open", "created_at": utcnow(),
             "data_origin": origin}
        validate("finding", f)
        res.findings.append(f)
    return res


def run_scan(cfg, store, targets: list[dict], profile: str, kb=None, fetcher: Fetcher | None = None,
             optout: Path | None = None, jsonl: bool = True) -> dict:
    guard = ScopeGuard(cfg, optout)
    fetcher = fetcher or RealFetcher(cfg)
    run_id = "run-" + utcnow().replace(":", "").replace("-", "").replace("+0000", "")[:15] + "-" + short_hash(canonical_json([t["id"] for t in targets]), n=4)
    config_hash = sha256_bytes(canonical_json(cfg.raw).encode())[:12]
    run = {"schema_version": SCHEMA_VERSION, "run_id": run_id, "started_at": utcnow(), "finished_at": None, "profile": profile,
           "kb_snapshot": kb.snapshot if kb else "none", "scanner_version": SCANNER_VERSION, "config_hash": config_hash,
           "target_ids": [t["id"] for t in targets], "status": "running", "counts": {"targets": 0, "observations": 0, "findings": 0},
           "refused": [], "data_origin": _run_origin(targets)}
    store.put("scan_run", run)
    emit_event(cfg.data_dir, "scan", "start", run_id=run_id, targets=len(targets), profile=profile)
    for t in targets:
        store.put("target", t)
    results: list[ScanResult] = []
    with cf.ThreadPoolExecutor(max_workers=max(1, int(cfg.get("scan.concurrency", 4)))) as ex:
        futs = {ex.submit(scan_target, run_id, t, profile, fetcher, guard, cfg, kb): t for t in targets}
        for fu in cf.as_completed(futs):
            results.append(fu.result())
    all_obs, all_find = [], []
    for r in results:
        if r.refused:
            run["refused"].append({"target": r.target["id"], "reason": r.refused})
            continue
        if r.unreachable:
            run["refused"].append({"target": r.target["id"], "reason": r.unreachable})
        for o in r.observations:
            store.put("observation", o)
        for f in r.findings:
            store.put("finding", f)
        all_obs += r.observations
        all_find += r.findings
    run.update(finished_at=utcnow(), status="done" if not run["refused"] else "partial",
               counts={"targets": len(targets) - sum(1 for x in run["refused"] if not x["reason"].startswith("unreachable")), "observations": len(all_obs), "findings": len(all_find)})
    store.put("scan_run", run)
    if jsonl:
        d = cfg.data_dir / "scans" / run_id
        write_jsonl(d / "observations.jsonl", all_obs)
        write_jsonl(d / "findings.jsonl", all_find)
        (d / "run.json").write_text(canonical_json(run))
    emit_event(cfg.data_dir, "scan", "done", run_id=run_id, findings=len(all_find), refused=len(run["refused"]))
    run["_results"] = results
    return run


def _run_origin(targets: list[dict]) -> str:
    origins = {t["data_origin"] for t in targets}
    return origins.pop() if len(origins) == 1 else ("passive_public" if "passive_public" in origins else sorted(origins)[0])

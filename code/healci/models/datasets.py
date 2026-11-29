"""Dataset builders (WP1, layers 3-4): versioned, split, validated, with a datacard.

Splits are never random:
  KB datasets (severity, exploit)   temporal: train < val_start <= val < t0_cutoff <= test
  lab datasets (validator, critic)  grouped by site, so no site appears on both sides of a split
Every record is validated against its JSON Schema before it is written.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import Counter
from pathlib import Path

from ..agents.orchestrator import build_pctx
from ..models.features import critic_features, validator_features
from ..schemas import SCHEMA_VERSION, validate
from ..util import canonical_json, read_jsonl, sha256_file, utcnow, write_jsonl

BANDS = ["low", "medium", "high", "critical"]


def band(score: float) -> str | None:
    if score <= 0:
        return None
    return "critical" if score >= 9.0 else "high" if score >= 7.0 else "medium" if score >= 4.0 else "low"


def site_split(group: str) -> str:
    h = int(hashlib.sha256(group.encode()).hexdigest(), 16) % 10
    return "train" if h < 7 else "val" if h == 7 else "test"


def _write_split(out: Path, name: str, kind: str, rows: list[dict]) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    counts = Counter()
    by_split: dict[str, list[dict]] = {"train": [], "val": [], "test": []}
    for r in rows:
        validate(kind, r)
        by_split[r["split"]].append(r)
        counts[r["split"]] += 1
    files = {}
    for sp, rs in by_split.items():
        p = out / f"{name}.{sp}.jsonl.gz"
        write_jsonl(p, rs, gz=True)
        files[sp] = {"file": p.name, "n": len(rs), "sha256": sha256_file(p)}
    return files


def build_severity(kb_path: Path, out: Path, t0_cutoff: str, val_start: str) -> dict:
    db = sqlite3.connect(kb_path)
    rows = []
    for cid, pub, desc, cwe, score, src in db.execute(
            "SELECT cve_id, published, description, cwe, cvss_score, cvss_source FROM cve WHERE cvss_score IS NOT NULL AND description != ''"):
        b = band(score)
        if not b:
            continue
        sp = "train" if pub < val_start else "val" if pub < t0_cutoff else "test"
        rows.append({"schema_version": SCHEMA_VERSION, "cve_id": cid, "published": pub, "text": desc, "cwe": json.loads(cwe), "label": b,
                     "label_source": src, "split": sp, "data_origin": "kb_public"})
    files = _write_split(out, "severity", "ds_severity", rows)
    dist = {sp: dict(Counter(r["label"] for r in rows if r["split"] == sp)) for sp in files}
    src = {sp: dict(Counter(r["label_source"] for r in rows if r["split"] == sp)) for sp in files}
    return {"name": "severity", "files": files, "label_distribution": dist, "label_source": src,
            "split_rule": f"temporal: train < {val_start} <= val < {t0_cutoff} <= test"}


def build_exploit(kb_path: Path, out: Path, t0_cutoff: str, val_start: str) -> dict:
    db = sqlite3.connect(kb_path)
    first_cpe = {}
    for cid, vendor, product in db.execute("SELECT cve_id, vendor, product FROM cpe GROUP BY cve_id"):
        first_cpe[cid] = (vendor, product)
    rows = []
    for cid, pub, desc, cwe, score, kev in db.execute("SELECT cve_id, published, description, cwe, cvss_score, kev FROM cve WHERE description != ''"):
        sp = "train" if pub < val_start else "val" if pub < t0_cutoff else "test"
        v, p = first_cpe.get(cid, (None, None))
        rows.append({"schema_version": SCHEMA_VERSION, "cve_id": cid, "published": pub, "text": desc, "cwe": json.loads(cwe), "cvss_score": score,
                     "vendor": v, "product": p, "label_kev": bool(kev), "split": sp, "data_origin": "kb_public"})
    files = _write_split(out, "exploit", "ds_exploit", rows)
    pos = {sp: sum(1 for r in rows if r["split"] == sp and r["label_kev"]) for sp in files}
    return {"name": "exploit", "files": files, "positives": pos, "split_rule": f"temporal as severity; label = listed in CISA KEV at snapshot time. "
            "Right-censored: recent CVEs have had less time to be added, so test positives are under-counted."}


def build_validator(store, truth: dict[str, dict[str, list[str]]], out: Path) -> dict:
    """Findings from lab runs, labelled by construction (component claim true or back-ported). Synthetic bootstrap labels."""
    rows = []
    for f in store.all("finding", "WHERE origin='lab_synthetic'"):
        site = f["target_id"]
        if f["rule_id"] == "COMP-VULN":
            comp = f["component"]
            key = f"{comp['name']}@{comp['version']}"
            label = key not in set(truth.get(f["run_id"], {}).get(site, []))
        else:
            label = True
        rows.append({"schema_version": SCHEMA_VERSION, "finding_id": f["finding_id"], "rule_id": f["rule_id"], "features": validator_features(f),
                     "label_true_positive": bool(label), "split": site_split(site), "group": site, "data_origin": "lab_synthetic"})
    files = _write_split(out, "validator", "ds_validator", rows)
    return {"name": "validator", "files": files, "positives": sum(r["label_true_positive"] for r in rows), "n": len(rows),
            "split_rule": "grouped by site (hash)", "caveat": "labels derive from the generator's ground truth: a bootstrap, not an audited set"}


def build_critic(store, out: Path) -> dict:
    """One row per verified candidate: features of (state, action) and whether the verifiers accepted it."""
    rows = []
    obs_cache: dict[tuple, list[dict]] = {}
    for v in store.all("verdict"):
        p = store.get("proposal", v["proposal_id"])
        if not p or p["ops"] == []:
            continue
        f = store.get("finding", p["finding_id"])
        if f is None or f["data_origin"] != "lab_synthetic":
            continue
        k = (f["run_id"], f["target_id"])
        if k not in obs_cache:
            obs_cache[k] = store.all("observation", "WHERE run_id=? AND target_id=?", k)
        t = store.get("target", f["target_id"])
        a = store.get("assessment", f["finding_id"])
        pctx = build_pctx(f, t, obs_cache[k])
        rows.append({"schema_version": SCHEMA_VERSION, "proposal_id": p["proposal_id"], "finding_id": f["finding_id"],
                     "features": critic_features(f, a, p["ops"], p["round"], pctx), "label_verified": bool(v["verified"]), "round": p["round"],
                     "split": site_split(f["target_id"]), "group": f["finding_id"], "data_origin": "lab_synthetic"})
    files = _write_split(out, "critic", "ds_critic", rows)
    return {"name": "critic", "files": files, "positives": sum(r["label_verified"] for r in rows), "n": len(rows),
            "split_rule": "grouped by site (hash)", "caveat": "candidates come from the sampling actor; shadow verification labels every candidate"}


def build_actor_sft(store, out: Path) -> dict:
    """Prompt/completion pairs from verified, sound proposals: input for LoRA supervised fine-tuning of the actor (M-A)."""
    from ..agents.roles import LLMActor

    rows = []
    helper = LLMActor("", "", 0.0)
    obs_cache: dict[tuple, list[dict]] = {}
    for v in store.all("verdict", "WHERE verified=1"):
        p = store.get("proposal", v["proposal_id"])
        f = store.get("finding", p["finding_id"])
        a = store.get("assessment", f["finding_id"])
        if not p["ops"] or not a:
            continue
        k = (f["run_id"], f["target_id"])
        if k not in obs_cache:
            obs_cache[k] = store.all("observation", "WHERE run_id=? AND target_id=?", k)
        pctx = build_pctx(f, store.get("target", f["target_id"]), obs_cache[k])
        rows.append({"schema_version": SCHEMA_VERSION, "finding_id": f["finding_id"], "prompt": helper.prompt(f, a, pctx, None),
                     "completion": canonical_json({"ops": p["ops"], "rationale": p["rationale"]}), "split": site_split(f["target_id"]),
                     "group": f["target_id"], "data_origin": "lab_synthetic"})
    files = _write_split(out, "actor_sft", "ds_actor_sft", rows)
    return {"name": "actor_sft", "files": files, "n": len(rows), "split_rule": "grouped by site (hash)",
            "caveat": "completions are catalog templates verified in simulation; fine-tuning on them teaches the template cascade, not new fixes"}


def write_datacard(out: Path, cards: list[dict], kb_manifest: dict | None) -> Path:
    L = [f"# HealCI datasets, schema {SCHEMA_VERSION}", "", f"Built {utcnow()}.", ""]
    if kb_manifest:
        L += [f"Knowledge-base snapshot: `{kb_manifest.get('snapshot')}`, T0 cutoff `{kb_manifest.get('t0_cutoff')}`.", ""]
    for c in cards:
        L += [f"## {c['name']}", "", f"- split rule: {c['split_rule']}"]
        for sp, f in c["files"].items():
            L.append(f"- `{f['file']}`: {f['n']} records, sha256 `{f['sha256'][:16]}...`")
        for k, v in c.items():
            if k not in ("name", "files", "split_rule"):
                L.append(f"- {k}: {v}")
        L.append("")
    p = out / "DATACARD.md"
    p.write_text("\n".join(L))
    (out / "datacard.json").write_text(json.dumps(cards, indent=1, default=str))
    return p


def load(out: Path, name: str, split: str) -> list[dict]:
    return list(read_jsonl(out / f"{name}.{split}.jsonl.gz"))

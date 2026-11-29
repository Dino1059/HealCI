"""Normalise raw KB downloads into one SQLite file per snapshot (WP1, layer 2).

  data/raw/<source>/<snapshot>/...   ->   data/kb/<snapshot>/kb.sqlite + manifest.json

The normalised store is a pure function of the raw files, so it can be rebuilt at
any time. Time travel is done at query time with `as_of` (kb/query.py): the T0
view keeps only records published before kb.t0_cutoff. Caveat, documented in the
thesis: NVD stores the *current* state of each record, so a T0 view reconstructs
publication dates but not the historical edit state of a record.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
import sqlite3
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from ..util import emit_event, utcnow

DDL = """
CREATE TABLE cve(cve_id TEXT PRIMARY KEY, published TEXT, last_modified TEXT, vuln_status TEXT, description TEXT,
  cwe TEXT, cvss_version TEXT, cvss_score REAL, cvss_vector TEXT, cvss_severity TEXT, cvss_source TEXT,
  v2_score REAL, kev INTEGER DEFAULT 0, kev_date_added TEXT, epss REAL, epss_percentile REAL, n_cpe INTEGER DEFAULT 0);
CREATE TABLE cpe(cve_id TEXT, vendor TEXT, product TEXT, start_incl TEXT, start_excl TEXT, end_incl TEXT, end_excl TEXT, exact TEXT);
CREATE TABLE osv(id TEXT PRIMARY KEY, aliases TEXT, ecosystem TEXT, published TEXT, modified TEXT, summary TEXT,
  severity TEXT, withdrawn TEXT, is_malware INTEGER);
CREATE TABLE osv_affected(osv_id TEXT, ecosystem TEXT, package TEXT, introduced TEXT, fixed TEXT, last_affected TEXT, versions TEXT);
CREATE TABLE cwe(id TEXT PRIMARY KEY, name TEXT, abstraction TEXT, status TEXT);
CREATE TABLE kev(cve_id TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT, date_added TEXT, due_date TEXT,
  ransomware TEXT, cwes TEXT);
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
"""
INDEXES = """
CREATE INDEX ix_cve_pub ON cve(published);
CREATE INDEX ix_cpe_prod ON cpe(product);
CREATE INDEX ix_cpe_vp ON cpe(vendor, product);
CREATE INDEX ix_cpe_cve ON cpe(cve_id);
CREATE INDEX ix_osv_aff ON osv_affected(ecosystem, package);
CREATE INDEX ix_osv_id ON osv_affected(osv_id);
"""

_V3_ORDER = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV40"]


def _pick_cvss(metrics: dict) -> dict | None:
    """Best v3.x/v4.0 metric: NVD's own score first, else the CNA's."""
    for key in _V3_ORDER:
        entries = metrics.get(key) or []
        if not entries:
            continue
        entries = sorted(entries, key=lambda m: 0 if m.get("source") == "nvd@nist.gov" else 1)
        m = entries[0]
        d = m["cvssData"]
        return {"version": d.get("version"), "score": d.get("baseScore"), "vector": d.get("vectorString"),
                "severity": (d.get("baseSeverity") or "").lower(),
                "source": "nvd" if m.get("source") == "nvd@nist.gov" else "cna"}
    return None


def _cwes(cve: dict) -> list[str]:
    seen: list[str] = []
    for w in sorted(cve.get("weaknesses") or [], key=lambda w: 0 if w.get("type") == "Primary" else 1):
        for d in w.get("description", []):
            v = d.get("value")
            if v and v not in seen:
                seen.append(v)
    return seen


def _cpes(cve: dict) -> list[tuple]:
    out, seen = [], set()
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = m["criteria"].split(":")
                if len(parts) < 6 or parts[2] != "a":      # applications only
                    continue
                vendor, product, ver = parts[3], parts[4], parts[5]
                exact = None if ver in ("*", "-") else ver
                row = (cve["id"], vendor, product, m.get("versionStartIncluding"), m.get("versionStartExcluding"),
                       m.get("versionEndIncluding"), m.get("versionEndExcluding"), exact)
                if row not in seen:
                    seen.add(row)
                    out.append(row)
    return out


def load_nvd(db: sqlite3.Connection, raw_dir: Path, log) -> int:
    n = 0
    for f in sorted(raw_dir.glob("*.json.gz")):
        with gzip.open(f, "rt", encoding="utf-8") as fh:
            page = json.load(fh)
        cves, cpes = [], []
        for item in page["vulnerabilities"]:
            c = item["cve"]
            if c.get("vulnStatus") == "Rejected":
                continue
            desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
            if desc.startswith("** REJECT **"):
                continue
            cv = _pick_cvss(c.get("metrics", {}))
            v2 = (c.get("metrics", {}).get("cvssMetricV2") or [{}])[0].get("cvssData", {}).get("baseScore")
            rows = _cpes(c)
            cpes.extend(rows)
            cves.append((c["id"], c["published"], c["lastModified"], c.get("vulnStatus"), desc, json.dumps(_cwes(c)),
                         cv and cv["version"], cv and cv["score"], cv and cv["vector"], cv and cv["severity"],
                         cv and cv["source"], v2, 0, None, None, None, len(rows)))
        db.executemany("INSERT OR REPLACE INTO cve VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", cves)
        db.executemany("INSERT INTO cpe VALUES(?,?,?,?,?,?,?,?)", cpes)
        n += len(cves)
    db.commit()
    log(f"nvd: {n} CVEs")
    return n


def load_kev(db: sqlite3.Connection, path: Path, log) -> int:
    d = json.loads(path.read_text())
    rows = [(v["cveID"], v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"), v.get("dateAdded"),
             v.get("dueDate"), v.get("knownRansomwareCampaignUse"), json.dumps(v.get("cwes") or [])) for v in d["vulnerabilities"]]
    db.executemany("INSERT OR REPLACE INTO kev VALUES(?,?,?,?,?,?,?,?)", rows)
    db.execute("UPDATE cve SET kev=1, kev_date_added=(SELECT date_added FROM kev WHERE kev.cve_id=cve.cve_id) "
               "WHERE cve_id IN (SELECT cve_id FROM kev)")
    db.execute("INSERT OR REPLACE INTO meta VALUES('kev_catalog_version', ?)", (json.dumps(d.get("catalogVersion")),))
    db.commit()
    log(f"kev: {len(rows)} entries (catalog {d.get('catalogVersion')})")
    return len(rows)


def load_epss(db: sqlite3.Connection, path: Path, log) -> int:
    with gzip.open(path, "rt", encoding="utf-8") as f:
        header = f.readline()
        m = re.search(r"score_date:([^,\s]+)", header)
        reader = csv.DictReader(f)
        rows = [(float(r["epss"]), float(r["percentile"]), r["cve"]) for r in reader]
    db.executemany("UPDATE cve SET epss=?, epss_percentile=? WHERE cve_id=?", rows)
    db.execute("INSERT OR REPLACE INTO meta VALUES('epss_score_date', ?)", (json.dumps(m.group(1) if m else None),))
    db.commit()
    log(f"epss: {len(rows)} scores (date {m.group(1) if m else '?'})")
    return len(rows)


def load_cwe(db: sqlite3.Connection, path: Path, log) -> int:
    with zipfile.ZipFile(path) as z:
        xml = next(n for n in z.namelist() if n.endswith(".xml"))
        root = ET.fromstring(z.read(xml))
    rows = []
    for el in root.iter():
        tag = el.tag.split("}")[-1]
        if tag in ("Weakness", "Category", "View") and el.get("ID"):
            rows.append((f"CWE-{el.get('ID')}", el.get("Name"), el.get("Abstraction"), el.get("Status")))
    db.executemany("INSERT OR REPLACE INTO cwe VALUES(?,?,?,?)", rows)
    db.commit()
    log(f"cwe: {len(rows)} entries")
    return len(rows)


def load_osv(db: sqlite3.Connection, path: Path, ecosystem: str, log) -> int:
    n = 0
    vulns, affs = [], []
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if not name.endswith(".json"):
                continue
            v = json.loads(z.read(name))
            sev = v.get("severity") or []
            vulns.append((v["id"], json.dumps(v.get("aliases") or []), ecosystem, v.get("published"), v.get("modified"),
                          (v.get("summary") or v.get("details") or "")[:2000], json.dumps(sev), v.get("withdrawn"),
                          int(v["id"].startswith("MAL-"))))
            for a in v.get("affected", []):
                pkg = a.get("package") or {}
                if not pkg.get("name"):
                    continue
                versions = json.dumps(a.get("versions") or [])
                ranges = [r for r in a.get("ranges", []) if r.get("type") in ("SEMVER", "ECOSYSTEM")]
                if not ranges:
                    affs.append((v["id"], ecosystem, pkg["name"], None, None, None, versions))
                for r in ranges:
                    intro = fixed = last = None
                    for ev in r.get("events", []):
                        intro = ev.get("introduced", intro)
                        if "fixed" in ev:
                            fixed = ev["fixed"]
                            affs.append((v["id"], ecosystem, pkg["name"], intro, fixed, None, versions))
                            intro = fixed = None
                        if "last_affected" in ev:
                            affs.append((v["id"], ecosystem, pkg["name"], intro, None, ev["last_affected"], versions))
                            intro = None
                    if intro is not None:
                        affs.append((v["id"], ecosystem, pkg["name"], intro, None, None, versions))
            n += 1
    db.executemany("INSERT OR REPLACE INTO osv VALUES(?,?,?,?,?,?,?,?,?)", vulns)
    db.executemany("INSERT INTO osv_affected VALUES(?,?,?,?,?,?,?)", affs)
    db.commit()
    log(f"osv[{ecosystem}]: {n} advisories, {len(affs)} affected ranges")
    return n


def build_kb(data_dir: Path, snap: str, t0_cutoff: str, ecosystems: list[str], log=print) -> Path:
    out_dir = data_dir / "kb" / snap
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "kb.sqlite"
    if path.exists():
        path.unlink()
    db = sqlite3.connect(path)
    db.executescript(DDL)
    raw = data_dir / "raw"
    counts = {}
    emit_event(data_dir, "kb-build", "start", snapshot=snap)
    nvd_dirs = sorted((raw / "nvd").glob(f"{snap}*")) if (raw / "nvd").exists() else []   # kb-YYYYMMDD and parallel parts kb-YYYYMMDD-b
    counts["cve"] = sum(load_nvd(db, d, log) for d in nvd_dirs)
    db.execute("DELETE FROM cpe WHERE rowid NOT IN (SELECT MIN(rowid) FROM cpe GROUP BY cve_id, vendor, product, start_incl, start_excl, end_incl, end_excl, exact)")
    counts["cve"] = db.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
    if (raw / "kev" / snap / "kev.json").exists():
        counts["kev"] = load_kev(db, raw / "kev" / snap / "kev.json", log)
    if (raw / "epss" / snap / "epss.csv.gz").exists():
        counts["epss"] = load_epss(db, raw / "epss" / snap / "epss.csv.gz", log)
    if (raw / "cwe" / snap / "cwec.xml.zip").exists():
        counts["cwe"] = load_cwe(db, raw / "cwe" / snap / "cwec.xml.zip", log)
    for eco in ecosystems:
        p = raw / f"osv-{eco}" / snap / "all.zip"
        if p.exists():
            counts[f"osv_{eco}"] = load_osv(db, p, eco, log)
    db.executescript(INDEXES)
    pre = db.execute("SELECT COUNT(*) FROM cve WHERE published < ?", (t0_cutoff,)).fetchone()[0]
    post = db.execute("SELECT COUNT(*) FROM cve WHERE published >= ?", (t0_cutoff,)).fetchone()[0]
    scored = db.execute("SELECT COUNT(*) FROM cve WHERE cvss_score IS NOT NULL").fetchone()[0]
    nvd_scored = db.execute("SELECT COUNT(*) FROM cve WHERE cvss_source='nvd'").fetchone()[0]
    meta = {"snapshot": snap, "built_at": utcnow(), "t0_cutoff": t0_cutoff, "counts": counts,
            "cve_before_t0": pre, "cve_after_t0": post, "cve_with_v3_or_v4": scored, "cve_scored_by_nvd": nvd_scored}
    for k, v in meta.items():
        db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, json.dumps(v)))
    db.commit()
    db.close()
    raw_manifests = {}
    for mf in raw.glob(f"*/{snap}*/manifest.json"):
        raw_manifests[mf.parent.parent.name + ("" if mf.parent.name == snap else ":" + mf.parent.name)] = json.loads(mf.read_text())["files"]
    (out_dir / "manifest.json").write_text(json.dumps({**meta, "raw": raw_manifests}, indent=1, sort_keys=True))
    emit_event(data_dir, "kb-build", "done", snapshot=snap, **{k: v for k, v in meta.items() if k != "snapshot"})
    log(f"built {path} ({path.stat().st_size / 1e6:.0f} MB)")
    return path

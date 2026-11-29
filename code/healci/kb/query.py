"""Read-only access to a KB snapshot with an `as_of` time-travel view.

`as_of` is an ISO date: only advisories published *before* it are visible. The
agents run with as_of = kb.t0_cutoff (the T0 view); evaluation code reads the
full snapshot (T1) to obtain post-cutoff CVEs and reference severities.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from ..util import in_range, major, parse_version


class KB:
    def __init__(self, path: Path, as_of: str | None = None):
        self.path = Path(path)
        self.as_of = as_of
        self.db = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.meta = {}
        for r in self.db.execute("SELECT key, value FROM meta"):
            try:
                self.meta[r["key"]] = json.loads(r["value"])
            except ValueError:
                self.meta[r["key"]] = r["value"]

    @property
    def snapshot(self) -> str:
        return self.meta.get("snapshot", self.path.parent.name)

    def _visible(self, published: str | None) -> bool:
        return not self.as_of or (published or "") < self.as_of

    # --- NVD (CPE) ---------------------------------------------------------
    def nvd_matches(self, products: list[tuple[str | None, str]], version: str) -> list[dict[str, Any]]:
        out: dict[str, dict] = {}
        for vendor, product in products:
            q = "SELECT c.*, p.vendor AS p_vendor, p.product AS p_product, p.start_incl, p.start_excl, p.end_incl, " \
                "p.end_excl, p.exact FROM cpe p JOIN cve c ON c.cve_id=p.cve_id WHERE p.product=?"
            args: list[Any] = [product]
            if vendor:
                q += " AND p.vendor=?"
                args.append(vendor)
            for r in self.db.execute(q, args):
                if not self._visible(r["published"]):
                    continue
                bounded = any(r[k] for k in ("start_incl", "start_excl", "end_incl", "end_excl"))
                if r["exact"]:
                    hit = parse_version(r["exact"]) == parse_version(version)
                elif bounded:
                    hit = in_range(version, start_incl=r["start_incl"], start_excl=r["start_excl"],
                                   end_incl=r["end_incl"], end_excl=r["end_excl"])
                else:
                    hit = False          # unbounded wildcard rows carry no version information
                if not hit:
                    continue
                cur = out.get(r["cve_id"])
                if cur is None:
                    out[r["cve_id"]] = {
                        "source": "nvd", "id": r["cve_id"], "cve": [r["cve_id"]], "published": r["published"],
                        "summary": r["description"], "cwe": json.loads(r["cwe"] or "[]"),
                        "cvss_score": r["cvss_score"], "cvss_severity": r["cvss_severity"], "cvss_source": r["cvss_source"],
                        "cvss_vector": r["cvss_vector"], "kev": bool(r["kev"]), "epss": r["epss"],
                        "vendor": r["p_vendor"], "product": r["p_product"],
                        "fixed": [r["end_excl"]] if r["end_excl"] else [],
                        "last_affected": r["end_incl"],
                    }
                elif r["end_excl"] and r["end_excl"] not in cur["fixed"]:
                    cur["fixed"].append(r["end_excl"])
        return list(out.values())

    # --- OSV ---------------------------------------------------------------
    def osv_matches(self, ecosystem: str, package: str, version: str) -> list[dict[str, Any]]:
        out: dict[str, dict] = {}
        rows = self.db.execute(
            "SELECT a.*, o.aliases, o.published, o.summary, o.severity, o.withdrawn, o.is_malware "
            "FROM osv_affected a JOIN osv o ON o.id=a.osv_id WHERE a.ecosystem=? AND a.package=?",
            (ecosystem, package)).fetchall()
        for r in rows:
            if r["withdrawn"] or r["is_malware"] or not self._visible(r["published"]):
                continue
            listed = json.loads(r["versions"] or "[]")
            if r["introduced"] is None and r["fixed"] is None and r["last_affected"] is None:
                hit = version in listed
            else:
                start = None if r["introduced"] in (None, "0") else r["introduced"]
                hit = in_range(version, start_incl=start, end_excl=r["fixed"], end_incl=r["last_affected"])
            if not hit:
                continue
            aliases = json.loads(r["aliases"] or "[]")
            cur = out.setdefault(r["osv_id"], {
                "source": "osv", "id": r["osv_id"], "cve": [a for a in aliases if a.startswith("CVE-")],
                "published": r["published"], "summary": r["summary"], "cwe": [], "cvss_score": None,
                "cvss_severity": None, "cvss_source": None, "cvss_vector": None, "kev": False, "epss": None,
                "vendor": None, "product": package, "fixed": [], "last_affected": r["last_affected"],
                "severity_raw": json.loads(r["severity"] or "[]")})
            if r["fixed"] and r["fixed"] not in cur["fixed"]:
                cur["fixed"].append(r["fixed"])
        return list(out.values())

    # --- enrichment --------------------------------------------------------
    def cve(self, cve_id: str) -> dict | None:
        r = self.db.execute("SELECT * FROM cve WHERE cve_id=?", (cve_id,)).fetchone()
        return dict(r) if r and self._visible(r["published"]) else None

    def enrich(self, adv: dict) -> dict:
        """Fill CVSS/KEV/EPSS on an OSV advisory from its CVE alias, when NVD has it."""
        if adv["cvss_score"] is None:
            for cid in adv["cve"]:
                c = self.cve(cid)
                if c and c["cvss_score"] is not None:
                    adv.update(cvss_score=c["cvss_score"], cvss_severity=c["cvss_severity"], cvss_source=c["cvss_source"],
                               cvss_vector=c["cvss_vector"], cwe=json.loads(c["cwe"] or "[]"))
                    break
        for cid in adv["cve"]:
            c = self.cve(cid)
            if c:
                adv["kev"] = adv["kev"] or bool(c["kev"])
                if c["epss"] is not None:
                    adv["epss"] = max(adv["epss"] or 0.0, c["epss"])
        return adv

    def advisories(self, name: str, version: str, nvd: list[tuple[str | None, str]], osv: list[tuple[str, str]]) -> list[dict]:
        """Union of NVD and OSV matches for one component, de-duplicated by CVE id."""
        found: list[dict] = []
        if nvd:
            found += self.nvd_matches(nvd, version)
        for eco, pkg in osv:
            found += [self.enrich(a) for a in self.osv_matches(eco, pkg, version)]
        merged: dict[str, dict] = {}
        for a in found:
            key = a["cve"][0] if a["cve"] else a["id"]
            cur = merged.get(key)
            if cur is None:
                merged[key] = a
            else:
                for f in a["fixed"]:
                    if f not in cur["fixed"]:
                        cur["fixed"].append(f)
                cur["source"] = "nvd+osv"
                if cur["cvss_score"] is None and a["cvss_score"] is not None:
                    cur.update(cvss_score=a["cvss_score"], cvss_severity=a["cvss_severity"], cvss_source=a["cvss_source"])
        return sorted(merged.values(), key=lambda a: -(a["cvss_score"] or 0))

    def min_fixed_version(self, version: str, advs: list[dict], nvd, osv) -> str | None:
        """Smallest version that is above every `fixed` bound of the advisories hitting `version`.

        Iterates because the first candidate may fall inside another advisory's range.
        """
        target = None
        cur = version
        for _ in range(4):
            fixed = [f for a in advs for f in a["fixed"] if parse_version(f) > parse_version(cur)]
            if not fixed:
                break
            target = max(fixed, key=parse_version)
            advs = self.advisories("", target, nvd, osv)
            cur = target
            if not advs:
                return target
        return target if target and not advs else None

    # --- misc ----------------------------------------------------------------
    def cwe_name(self, cwe: str) -> str | None:
        r = self.db.execute("SELECT name FROM cwe WHERE id=?", (cwe,)).fetchone()
        return r["name"] if r else None

    def products(self, name_like: str, limit: int = 20) -> list[tuple[str, str, int]]:
        rows = self.db.execute("SELECT vendor, product, COUNT(DISTINCT cve_id) n FROM cpe WHERE product LIKE ? "
                               "GROUP BY vendor, product ORDER BY n DESC LIMIT ?", (name_like, limit)).fetchall()
        return [(r["vendor"], r["product"], r["n"]) for r in rows]

    def stats(self) -> dict:
        q = lambda s, *a: self.db.execute(s, a).fetchone()[0]  # noqa: E731
        return {
            "snapshot": self.snapshot, "as_of": self.as_of,
            "cves": q("SELECT COUNT(*) FROM cve"), "cves_visible": q("SELECT COUNT(*) FROM cve WHERE published < ?", self.as_of or "9999"),
            "kev": q("SELECT COUNT(*) FROM kev"), "osv": q("SELECT COUNT(*) FROM osv WHERE is_malware=0"),
            "cwe": q("SELECT COUNT(*) FROM cwe"), "epss": q("SELECT COUNT(*) FROM cve WHERE epss IS NOT NULL"),
            "meta": {k: v for k, v in self.meta.items() if k in ("built_at", "t0_cutoff", "epss_score_date", "kev_catalog_version",
                                                                 "cve_before_t0", "cve_after_t0", "cve_scored_by_nvd")},
        }


def same_major(a: str, b: str) -> bool:
    return major(a) == major(b)

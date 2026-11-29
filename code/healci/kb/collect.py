"""Raw collectors for the knowledge base (WP1, layer 1).

Everything is written once into data/raw/<source>/<snapshot_id>/ together with a
manifest.json (URL, bytes, SHA-256, fetch time). Raw files are never edited;
normalisation happens in kb/build.py. The collectors are resumable: re-running
with the same snapshot id skips files that already exist.

Sources (all public, no credentials needed):
  kev   CISA Known Exploited Vulnerabilities catalogue (JSON)
  epss  FIRST/Empirical EPSS daily scores (CSV, gz)
  nvd   NVD CVE API 2.0, windows of <=119 days of publication date
  osv   OSV per-ecosystem bulk archives (all.zip)
  cwe   MITRE CWE catalogue (XML zip), used only for names
"""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import os
import time
import zipfile
from pathlib import Path
from typing import Callable

import httpx

from ..util import emit_event, utcnow

UA = "HealCI-KB-collector/0.1 (academic thesis project; public data only)"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip"
CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"


class Manifest:
    def __init__(self, path: Path):
        self.path = path
        self.d = json.loads(path.read_text()) if path.exists() else {"files": {}}

    def add(self, name: str, **entry) -> None:
        self.d["files"][name] = entry
        self.save()

    def has(self, name: str) -> bool:
        return name in self.d["files"]

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.d, indent=1, sort_keys=True))


def snapshot_id(today: dt.date | None = None) -> str:
    return "kb-" + (today or dt.datetime.now(dt.timezone.utc).date()).strftime("%Y%m%d")


def _download(client: httpx.Client, url: str, dest: Path, headers: dict | None = None) -> dict:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    h, n = hashlib.sha256(), 0
    with client.stream("GET", url, headers=headers, follow_redirects=True) as r:
        r.raise_for_status()
        final, status = str(r.url), r.status_code
        etag, lm = r.headers.get("etag"), r.headers.get("last-modified")
        with open(tmp, "wb") as f:
            for chunk in r.iter_bytes(1 << 20):
                f.write(chunk)
                h.update(chunk)
                n += len(chunk)
    tmp.rename(dest)
    return {"url": url, "final_url": final, "status": status, "bytes": n, "sha256": h.hexdigest(),
            "fetched_at": utcnow(), "etag": etag, "last_modified": lm}


def _client() -> httpx.Client:
    return httpx.Client(headers={"User-Agent": UA}, timeout=httpx.Timeout(60.0, connect=20.0))


def collect_simple(data_dir: Path, snap: str, source: str, url: str, filename: str) -> Path:
    raw = data_dir / "raw" / source / snap
    man = Manifest(raw / "manifest.json")
    dest = raw / filename
    if dest.exists() and man.has(filename):
        emit_event(data_dir, source, "skip", reason="already collected", file=filename)
        return dest
    emit_event(data_dir, source, "start", url=url)
    with _client() as c:
        entry = _download(c, url, dest)
    man.add(filename, **entry)
    emit_event(data_dir, source, "done", file=filename, bytes=entry["bytes"])
    return dest


def collect_kev(data_dir: Path, snap: str) -> Path:
    return collect_simple(data_dir, snap, "kev", KEV_URL, "kev.json")


def collect_epss(data_dir: Path, snap: str) -> Path:
    return collect_simple(data_dir, snap, "epss", EPSS_URL, "epss.csv.gz")


def collect_cwe(data_dir: Path, snap: str) -> Path:
    return collect_simple(data_dir, snap, "cwe", CWE_URL, "cwec.xml.zip")


def collect_osv(data_dir: Path, snap: str, ecosystems: list[str]) -> list[Path]:
    return [collect_simple(data_dir, snap, f"osv-{e}", OSV_URL.format(eco=e), "all.zip") for e in ecosystems]


# --- NVD ---------------------------------------------------------------------

def nvd_windows(since: dt.date, until: dt.datetime, days: int = 119):
    d = since
    while dt.datetime.combine(d, dt.time(), tzinfo=dt.timezone.utc) < until:
        end = d + dt.timedelta(days=days - 1)
        yield d, end
        d = end + dt.timedelta(days=1)


def _nvd_get(client: httpx.Client, params: dict, api_key: str | None, log: Callable[[str], None]) -> dict:
    headers = {"apiKey": api_key} if api_key else {}
    delay = 10.0
    for attempt in range(10):
        try:
            r = client.get(NVD_URL, params=params, headers=headers)
            if r.status_code == 200:
                return r.json()
            log(f"NVD HTTP {r.status_code}; retry in {delay:.0f}s (attempt {attempt + 1})")
        except (httpx.TransportError, ValueError) as e:
            log(f"NVD transport error {type(e).__name__}; retry in {delay:.0f}s (attempt {attempt + 1})")
        time.sleep(delay)
        delay = min(delay * 2, 120.0)
    raise RuntimeError(f"NVD request kept failing: {params}")


def collect_nvd(data_dir: Path, snap: str, since: str, api_key: str | None = None,
                log: Callable[[str], None] = print, max_pages: int | None = None) -> dict:
    """Page through NVD by publication date. Resumable page by page."""
    api_key = api_key or os.environ.get("NVD_API_KEY")
    pause = 0.7 if api_key else 6.5          # NVD public limit: 5 requests per 30 s without a key
    raw = data_dir / "raw" / "nvd" / snap
    man = Manifest(raw / "manifest.json")
    until = dt.datetime.now(dt.timezone.utc)
    since_d = dt.date.fromisoformat(since)
    pages = fetched = cves = 0
    emit_event(data_dir, "nvd", "start", since=since, rate_pause_s=pause, api_key=bool(api_key))
    with httpx.Client(headers={"User-Agent": UA}, timeout=httpx.Timeout(120.0, connect=20.0)) as c:
        for a, b in nvd_windows(since_d, until):
            idx, total = 0, None
            while total is None or idx < total:
                name = f"pub_{a:%Y%m%d}_{b:%Y%m%d}_i{idx:06d}.json.gz"
                path = raw / name
                if path.exists() and man.has(name):
                    with gzip.open(path, "rt", encoding="utf-8") as f:
                        page = json.load(f)
                else:
                    params = {"pubStartDate": f"{a:%Y-%m-%d}T00:00:00.000",
                              "pubEndDate": f"{b:%Y-%m-%d}T23:59:59.999",
                              "resultsPerPage": 2000, "startIndex": idx}
                    page = _nvd_get(c, params, api_key, log)
                    blob = gzip.compress(json.dumps(page, separators=(",", ":")).encode(), compresslevel=6)
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(blob)
                    man.add(name, url=NVD_URL, params=params, bytes=len(blob), sha256=hashlib.sha256(blob).hexdigest(),
                            fetched_at=utcnow(), total_results=page["totalResults"], page_size=len(page["vulnerabilities"]),
                            nvd_timestamp=page.get("timestamp"))
                    fetched += 1
                    time.sleep(pause)
                total = page["totalResults"]
                got = len(page["vulnerabilities"])
                cves += got
                pages += 1
                idx += got
                if got == 0:
                    break
                if fetched and fetched % 5 == 0:
                    emit_event(data_dir, "nvd", "progress", window=f"{a}..{b}", pages=pages, cves=cves)
                if max_pages and pages >= max_pages:
                    return {"pages": pages, "cves": cves, "partial": True}
            log(f"NVD window {a}..{b}: total={total}")
    emit_event(data_dir, "nvd", "done", pages=pages, cves=cves)
    return {"pages": pages, "cves": cves, "partial": False}


def count_zip(path: Path) -> int:
    with zipfile.ZipFile(path) as z:
        return len(z.namelist())

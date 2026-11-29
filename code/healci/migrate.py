"""One-off migration of an operational store to the content-keyed layout.

Old layout: finding and observation ids were derived from the run id, so scanning an unchanged
site again stored every record a second time. New layout: ids are derived from the content, each
record is stored once, and run_findings / run_observations say which run saw it.

The source store is opened read-only and never modified; the result is written to a new file.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

from .scan.runner import obs_content_hash
from .store import Store
from .util import canonical_json, short_hash

_ID = re.compile(r"\b[fpo]-[0-9a-f]{12}\b")


def migrate(src: Path, dst: Path, runs: list[str] | None = None) -> dict:
    if dst.exists():
        raise SystemExit(f"{dst} already exists; refusing to overwrite")
    old = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    old.row_factory = sqlite3.Row
    new = Store(dst)
    new.autocommit = False          # one transaction for the whole copy
    idmap: dict[str, str] = {}

    def remap(text: str) -> dict:
        return json.loads(_ID.sub(lambda m: idmap.get(m.group(0), m.group(0)), text))

    def rows(sql: str, *params):
        return old.execute(sql, params).fetchall()

    all_runs = [json.loads(r["json"]) for r in rows("SELECT json FROM runs ORDER BY started_at, rowid")]
    keep = [r for r in all_runs if runs is None or r["run_id"] in runs]
    missing = set(runs or []) - {r["run_id"] for r in keep}
    if missing:
        raise SystemExit(f"runs not in the source store: {sorted(missing)}")
    for run in keep:
        rid = run["run_id"]
        for tid in run["target_ids"]:
            t = rows("SELECT json FROM targets WHERE id=?", tid)
            if t:
                new.put("target", json.loads(t[0]["json"]))
        new.put("scan_run", run)
        for r in rows("SELECT json FROM observations WHERE run_id=? ORDER BY rowid", rid):
            o = json.loads(r["json"])
            idmap[o["obs_id"]] = "o-" + obs_content_hash(o["target_id"], o["kind"], o["request"]["url"], o["data"])
            new.put("observation", remap(r["json"]))
        fids = []
        for r in rows("SELECT json FROM findings WHERE run_id=? ORDER BY rowid", rid):
            f = json.loads(r["json"])
            idmap[f["finding_id"]] = "f-" + short_hash(f["dedupe_key"])
            fids.append(f["finding_id"])
            new.put("finding", remap(r["json"]))
        old.execute("CREATE TEMP TABLE IF NOT EXISTS _f(finding_id TEXT PRIMARY KEY)")
        old.execute("DELETE FROM _f")
        old.executemany("INSERT INTO _f VALUES(?)", [(x,) for x in fids])
        for r in rows("SELECT json FROM assessments WHERE finding_id IN (SELECT finding_id FROM _f) ORDER BY rowid"):
            new.put("assessment", remap(r["json"]))
        for r in rows("SELECT json FROM proposals WHERE finding_id IN (SELECT finding_id FROM _f) ORDER BY rowid"):
            p = json.loads(r["json"])
            idmap[p["proposal_id"]] = "p-" + short_hash(idmap[p["finding_id"]], p["round"], p["index"], canonical_json(p["ops"]), p["actor"]["name"])
        # verdicts drive the dataset order, so copy proposals first, then verdicts in their original order
        for r in rows("SELECT json FROM proposals WHERE finding_id IN (SELECT finding_id FROM _f) ORDER BY rowid"):
            new.put("proposal", remap(r["json"]))
        for r in rows("SELECT v.json FROM verdicts v JOIN proposals p ON p.proposal_id=v.proposal_id "
                      "WHERE p.finding_id IN (SELECT finding_id FROM _f) ORDER BY v.rowid"):
            new.put("verdict", remap(r["json"]))
        for r in rows("SELECT json FROM trajectories WHERE run_id=? ORDER BY rowid", rid):
            t = remap(r["json"])
            t["traj_id"] = "t-" + short_hash(rid, t["finding_id"], t["config"]["actor"])
            new.put("trajectory", t)
    if rows("SELECT name FROM sqlite_master WHERE name='labels'"):
        new.db.execute("CREATE TABLE IF NOT EXISTS labels(finding_id TEXT PRIMARY KEY, label TEXT, by TEXT, at TEXT)")
        for r in rows("SELECT * FROM labels"):
            if r["finding_id"] in idmap:
                new.db.execute("INSERT OR REPLACE INTO labels VALUES(?,?,?,?)", (idmap[r["finding_id"]], r["label"], r["by"], r["at"]))
    new.db.commit()
    new.autocommit = True
    tables = ["targets", "runs", "observations", "findings", "assessments", "proposals", "verdicts", "trajectories", "run_findings", "run_observations"]
    stats = {"runs": [r["run_id"] for r in keep],
             "rows": {t: {"old": old.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] if t not in ("run_findings", "run_observations") else None,
                          "new": new.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]} for t in tables}}
    new.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    new.close()
    old.close()
    return stats

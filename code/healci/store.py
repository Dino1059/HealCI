"""Operational store: one SQLite file holding validated JSON records.

Each table keeps the full record as JSON plus a few indexed columns for the
dashboard queries. Writes validate against the JSON Schema first, so the store
can only ever contain records that match the documented data format.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Iterable

from . import schemas
from .util import canonical_json

DDL = """
CREATE TABLE IF NOT EXISTS targets(id TEXT PRIMARY KEY, host TEXT, basis TEXT, origin TEXT, json TEXT);
CREATE TABLE IF NOT EXISTS runs(run_id TEXT PRIMARY KEY, started_at TEXT, profile TEXT, status TEXT, origin TEXT, json TEXT);
CREATE TABLE IF NOT EXISTS observations(obs_id TEXT PRIMARY KEY, run_id TEXT, target_id TEXT, kind TEXT, json TEXT);
CREATE TABLE IF NOT EXISTS findings(finding_id TEXT PRIMARY KEY, run_id TEXT, target_id TEXT, rule_id TEXT,
    category TEXT, status TEXT, origin TEXT, json TEXT);
CREATE TABLE IF NOT EXISTS assessments(finding_id TEXT PRIMARY KEY, severity TEXT, kev INTEGER, json TEXT);
CREATE TABLE IF NOT EXISTS proposals(proposal_id TEXT PRIMARY KEY, finding_id TEXT, round INTEGER, action_class TEXT, json TEXT);
CREATE TABLE IF NOT EXISTS verdicts(proposal_id TEXT PRIMARY KEY, verified INTEGER, json TEXT);
CREATE TABLE IF NOT EXISTS trajectories(traj_id TEXT PRIMARY KEY, finding_id TEXT, run_id TEXT, outcome TEXT, origin TEXT, json TEXT);
-- Records are stored once, keyed by content; these two tables say which run saw which record.
-- findings.run_id / observations.run_id hold the LAST run that saw the record.
CREATE TABLE IF NOT EXISTS run_findings(run_id TEXT, finding_id TEXT, status TEXT, PRIMARY KEY(run_id, finding_id));
CREATE TABLE IF NOT EXISTS run_observations(run_id TEXT, obs_id TEXT, PRIMARY KEY(run_id, obs_id));
CREATE INDEX IF NOT EXISTS ix_rf_finding ON run_findings(finding_id);
CREATE INDEX IF NOT EXISTS ix_find_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS ix_find_target ON findings(target_id);
CREATE INDEX IF NOT EXISTS ix_obs_run ON observations(run_id);
CREATE INDEX IF NOT EXISTS ix_prop_find ON proposals(finding_id);
CREATE INDEX IF NOT EXISTS ix_traj_run ON trajectories(run_id);
"""

# kind -> (table, key column, extra column extractors)
_TABLES = {
    "target": ("targets", "id", lambda r: {"host": r["host"], "basis": r["authorization"]["basis"], "origin": r["data_origin"]}),
    "scan_run": ("runs", "run_id", lambda r: {"started_at": r["started_at"], "profile": r["profile"], "status": r["status"], "origin": r["data_origin"]}),
    "observation": ("observations", "obs_id", lambda r: {"run_id": r["run_id"], "target_id": r["target_id"], "kind": r["kind"]}),
    "finding": ("findings", "finding_id", lambda r: {"run_id": r["run_id"], "target_id": r["target_id"], "rule_id": r["rule_id"],
                                                    "category": r["category"], "status": r["status"], "origin": r["data_origin"]}),
    "assessment": ("assessments", "finding_id", lambda r: {"severity": r["severity"], "kev": int(r["kev"])}),
    "proposal": ("proposals", "proposal_id", lambda r: {"finding_id": r["finding_id"], "round": r["round"], "action_class": r["action_class"]}),
    "verdict": ("verdicts", "proposal_id", lambda r: {"verified": int(r["verified"])}),
    "trajectory": ("trajectories", "traj_id", lambda r: {"finding_id": r["finding_id"], "run_id": r["run_id"], "outcome": r["outcome"],
                                                        "origin": r["data_origin"]}),
}


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(DDL)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.autocommit = True      # bulk copies (migration) switch this off and commit once

    def _commit(self) -> None:
        if self.autocommit:
            self.db.commit()

    def put(self, kind: str, record: dict) -> None:
        schemas.validate(kind, record)
        table, key, extra = _TABLES[kind]
        cols = {key: record[key], **extra(record), "json": canonical_json(record)}
        names = ", ".join(cols)
        marks = ", ".join("?" for _ in cols)
        with self._lock:
            self.db.execute(f"INSERT OR REPLACE INTO {table}({names}) VALUES({marks})", list(cols.values()))
            if kind == "finding":
                self.db.execute("INSERT OR REPLACE INTO run_findings(run_id, finding_id, status) VALUES(?,?,?)",
                                (record["run_id"], record["finding_id"], record["status"]))
            elif kind == "observation":
                self.db.execute("INSERT OR IGNORE INTO run_observations(run_id, obs_id) VALUES(?,?)", (record["run_id"], record["obs_id"]))
            self._commit()

    def put_many(self, kind: str, records: Iterable[dict]) -> int:
        n = 0
        for r in records:
            self.put(kind, r)
            n += 1
        return n

    def get(self, kind: str, key: str) -> dict | None:
        table, keycol, _ = _TABLES[kind]
        with self._lock:
            row = self.db.execute(f"SELECT json FROM {table} WHERE {keycol}=?", (key,)).fetchone()
        return json.loads(row["json"]) if row else None

    def all(self, kind: str, where: str = "", params: tuple = ()) -> list[dict]:
        table = _TABLES[kind][0]
        with self._lock:
            rows = self.db.execute(f"SELECT json FROM {table} {where}", params).fetchall()
        return [json.loads(r["json"]) for r in rows]

    def findings_of_run(self, run_id: str, target_id: str | None = None) -> list[dict]:
        """Findings seen by a run (current content), whether or not a later run saw them again."""
        w, p = "WHERE finding_id IN (SELECT finding_id FROM run_findings WHERE run_id=?)", [run_id]
        if target_id is not None:
            w, p = w + " AND target_id=?", p + [target_id]
        return self.all("finding", w, tuple(p))

    def observations_of_run(self, run_id: str, target_id: str) -> list[dict]:
        return self.all("observation", "WHERE obs_id IN (SELECT obs_id FROM run_observations WHERE run_id=?) AND target_id=?", (run_id, target_id))

    def rows(self, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self.db.execute(sql, params).fetchall()]

    def update_finding_status(self, finding_id: str, status: str) -> None:
        f = self.get("finding", finding_id)
        if f:
            f["status"] = status
            self.put("finding", f)

    def close(self) -> None:
        self.db.close()

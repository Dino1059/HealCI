"""Monitoring dashboard backend (Flask). Read-mostly JSON API over the operational store, the KB snapshot, the pipeline
event log and the model/dataset registries, plus one guarded action: scan registry targets.

The scan endpoint cannot bypass the scope guard: it only accepts target ids that exist in the registry, and the guard
decision is computed by the same ScopeGuard the CLI uses."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

from .. import pipeline
from ..config import PROJECT_ROOT
from ..models.zoo import model_inventory
from ..scan.scope import ScopeGuard, load_targets_csv, load_targets_yaml
from ..store import Store
from ..util import utcnow

SEV = ["critical", "high", "medium", "low", "info"]
STATIC = Path(__file__).parent / "static"


def create_app(cfg) -> Flask:
    app = Flask(__name__, static_folder=str(STATIC), static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024        # cap uploaded capture bundles at 32 MB
    store = Store(cfg.data_dir / "healci.sqlite")
    store.db.execute("CREATE TABLE IF NOT EXISTS labels(finding_id TEXT PRIMARY KEY, label TEXT, by TEXT, at TEXT)")
    jobs: dict[str, dict] = {}
    guard = ScopeGuard(cfg, PROJECT_ROOT / "config" / "optout.txt")
    kb_cache: dict = {}

    def kb_full():
        p = pipeline.latest_kb_path(cfg)
        if not p:
            return None
        if kb_cache.get("path") != p:
            from ..kb.query import KB

            kb_cache.update(path=p, kb=KB(p, None))
        return kb_cache["kb"]

    def registry() -> list[dict]:
        out, seen = [], set()
        for f in sorted((PROJECT_ROOT / "targets").glob("*.yaml")):
            for t in load_targets_yaml(f):
                if t["id"] not in seen:
                    seen.add(t["id"])
                    out.append(t)
        for f in sorted((PROJECT_ROOT / "targets").glob("*.csv")):
            if "template" in f.name:
                continue
            ok, _ = load_targets_csv(f)
            for t in ok:
                if t["id"] not in seen:
                    seen.add(t["id"])
                    out.append(t)
        return out

    def scope(args) -> tuple[str, list]:
        """WHERE clause shared by every chart: one filter row scopes the whole page."""
        w, p = ["f.status != 'rejected'"], []
        origin = args.get("origin", "all")
        if origin == "real":
            w.append("f.origin != 'lab_synthetic'")
        elif origin != "all":
            w.append("f.origin = ?")
            p.append(origin)
        if args.get("run"):
            w.append("f.finding_id IN (SELECT finding_id FROM run_findings WHERE run_id = ?)")
            p.append(args["run"])
        return " AND ".join(w), p

    # --- static --------------------------------------------------------------------
    @app.get("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.get("/api/health")
    def health():
        """Liveness only: touches neither the store nor the KB, so a container health check stays cheap."""
        return jsonify({"ok": True})

    # --- overview --------------------------------------------------------------------
    @app.get("/api/overview")
    def overview():
        w, p = scope(request.args)
        base = f"FROM findings f JOIN assessments a ON a.finding_id=f.finding_id WHERE {w}"
        sev = {r["severity"]: r["n"] for r in store.rows(f"SELECT a.severity, COUNT(*) n {base} GROUP BY a.severity", tuple(p))}
        status = {r["status"]: r["n"] for r in store.rows(f"SELECT f.status, COUNT(*) n {base} GROUP BY f.status", tuple(p))}
        rules = store.rows(f"SELECT f.rule_id, COUNT(*) n {base} GROUP BY f.rule_id ORDER BY n DESC LIMIT 12", tuple(p))
        cat = store.rows(f"SELECT f.category, COUNT(*) n {base} GROUP BY f.category ORDER BY n DESC", tuple(p))
        sev_status = store.rows(f"SELECT a.severity, f.status, COUNT(*) n {base} GROUP BY a.severity, f.status", tuple(p))
        n_targets = store.rows(f"SELECT COUNT(DISTINCT f.target_id) n {base}", tuple(p))[0]["n"]
        runs = store.rows("SELECT run_id, started_at, profile, status, origin, json_extract(json,'$.counts.findings') findings, "
                          "json_extract(json,'$.counts.targets') targets FROM runs ORDER BY started_at DESC LIMIT 50")
        kb = kb_full()
        years = []
        if kb:
            years = [dict(r) for r in kb.db.execute("SELECT substr(published,1,4) y, COUNT(*) n, SUM(kev) kev FROM cve GROUP BY y ORDER BY y")]
        origin_counts = store.rows("SELECT origin, COUNT(*) n FROM findings WHERE status != 'rejected' GROUP BY origin")
        return jsonify({"severity": {s: sev.get(s, 0) for s in SEV}, "status": status, "rules": rules, "categories": cat, "n_targets": n_targets,
                        "sev_status": sev_status, "runs": runs, "kb": kb.stats() if kb else None, "cve_years": years, "origins": origin_counts,
                        "now": utcnow()})

    # --- findings -------------------------------------------------------------------------
    @app.get("/api/findings")
    def findings():
        w, p = scope(request.args)
        extra = []
        for key, col in (("severity", "a.severity"), ("rule", "f.rule_id"), ("target", "f.target_id"), ("status", "f.status")):
            if request.args.get(key):
                extra.append(f"{col} = ?")
                p.append(request.args[key])
        if request.args.get("q"):
            extra.append("(f.rule_id LIKE ? OR json_extract(f.json,'$.title') LIKE ? OR json_extract(f.json,'$.evidence.excerpt') LIKE ?)")
            p += [f"%{request.args['q']}%"] * 3
        where = " AND ".join([w] + extra)
        rows = store.rows(
            "SELECT f.finding_id, f.rule_id, f.target_id, f.status, f.origin, f.run_id, json_extract(f.json,'$.title') title, "
            "json_extract(f.json,'$.confidence') confidence, json_extract(f.json,'$.evidence.excerpt') excerpt, a.severity, "
            "json_extract(a.json,'$.sr0.band') sr0, a.kev, "
            "(SELECT action_class FROM proposals p WHERE p.finding_id=f.finding_id ORDER BY round DESC, proposal_id LIMIT 1) action, "
            "(SELECT COUNT(*) FROM verdicts v JOIN proposals p ON p.proposal_id=v.proposal_id WHERE p.finding_id=f.finding_id AND v.verified=1) n_verified, "
            "(SELECT t.host FROM targets t WHERE t.id=f.target_id) host "
            f"FROM findings f JOIN assessments a ON a.finding_id=f.finding_id WHERE {where} "
            "ORDER BY CASE a.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.rule_id LIMIT ?",
            tuple(p) + (min(int(request.args.get("limit", 300)), 1000),))
        return jsonify(rows)

    @app.get("/api/finding/<fid>")
    def finding(fid):
        f = store.get("finding", fid)
        if not f:
            return jsonify({"error": "not found"}), 404
        props = store.all("proposal", "WHERE finding_id=? ORDER BY round, proposal_id", (fid,))
        for pr in props:
            pr["verdict"] = store.get("verdict", pr["proposal_id"])
        label = store.rows("SELECT label FROM labels WHERE finding_id=?", (fid,))
        traj = store.rows("SELECT json FROM trajectories WHERE finding_id=? ORDER BY rowid DESC LIMIT 1", (fid,))
        return jsonify({"finding": f, "assessment": store.get("assessment", fid), "proposals": props,
                        "trajectory": json.loads(traj[0]["json"]) if traj else None, "target": store.get("target", f["target_id"]),
                        "label": label[0]["label"] if label else None})

    @app.post("/api/finding/<fid>/label")
    def label(fid):
        v = (request.get_json(silent=True) or {}).get("label")
        if v not in ("true_positive", "false_positive"):
            return jsonify({"error": "label must be true_positive or false_positive"}), 400
        with store._lock:
            store.db.execute("INSERT OR REPLACE INTO labels VALUES(?,?,?,?)", (fid, v, "analyst", utcnow()))
            store.db.commit()
        return jsonify({"ok": True})

    # --- targets and scanning -----------------------------------------------------------------
    @app.get("/api/targets")
    def targets():
        profile = request.args.get("profile", "passive")
        last = {r["target_id"]: r for r in store.rows(
            "SELECT target_id, MAX(run_id) run_id, COUNT(*) n FROM findings WHERE status != 'rejected' AND origin != 'lab_synthetic' GROUP BY target_id")}
        out = []
        for t in registry():
            d = guard.check(t, profile)
            out.append({"id": t["id"], "host": t["host"], "url": t["url"], "org": t["org"], "basis": t["authorization"]["basis"],
                        "max_profile": t["authorization"]["max_profile"], "ref": t["authorization"]["ref"], "allowed": d.allowed, "reason": d.reason,
                        "findings": last.get(t["id"], {}).get("n", 0), "last_run": last.get(t["id"], {}).get("run_id")})
        n_syn = store.rows("SELECT COUNT(*) n FROM targets WHERE origin='lab_synthetic'")[0]["n"]
        gates = {k: bool(cfg.get(f"scan.{k}")) for k in ("contact_email", "opt_out_url", "ethics_ref")}
        return jsonify({"targets": out, "synthetic_sites": n_syn, "passive_public_unlocked": all(gates.values()), "gates": gates,
                        "denylist": cfg.get("scan.denylist_suffixes"), "rate_limit_s": cfg.get("scan.rate_limit_per_host_s")})

    @app.post("/api/scan")
    def scan():
        body = request.get_json(silent=True) or {}
        ids, profile = body.get("target_ids", []), body.get("profile", "passive")
        reg = {t["id"]: t for t in registry()}
        chosen = [reg[i] for i in ids if i in reg]
        if not chosen:
            return jsonify({"error": "no registry targets selected"}), 400
        refused = {t["id"]: guard.check(t, profile).reason for t in chosen if not guard.check(t, profile).allowed}
        allowed = [t for t in chosen if t["id"] not in refused]
        if not allowed:
            return jsonify({"error": "scope guard refused every selected target", "refused": refused}), 403
        jid = uuid.uuid4().hex[:8]
        jobs[jid] = {"id": jid, "status": "running", "started": utcnow(), "targets": [t["id"] for t in allowed], "refused": refused, "profile": profile}

        def work():
            try:
                run = pipeline.scan_and_heal(cfg, store, allowed, profile, "rules", True, optout=PROJECT_ROOT / "config" / "optout.txt")
                from ..agents.reporter import write_reports

                write_reports(store, cfg, run["run_id"])
                jobs[jid].update(status="done", run_id=run["run_id"], counts=run["counts"], finished=utcnow())
            except Exception as e:  # surfaced in the UI
                jobs[jid].update(status="failed", error=f"{type(e).__name__}: {e}", finished=utcnow())

        threading.Thread(target=work, daemon=True).start()
        return jsonify(jobs[jid]), 202

    @app.post("/api/scan-zip")
    def scan_zip():
        """Manual scan from an uploaded capture bundle (.zip). Same offline path as `healci scan-zip`;
        the scope guard still runs on the bundle's declared authorization."""
        import shutil
        import tempfile

        f = request.files.get("file")
        if f is None or not f.filename:
            return jsonify({"error": "no file uploaded (form field 'file')"}), 400
        profile = request.form.get("profile", "active_light")
        if profile not in ("passive", "active_light"):
            return jsonify({"error": "profile must be passive or active_light"}), 400
        tmpdir = Path(tempfile.mkdtemp(prefix="healci-upload-"))
        zip_path = tmpdir / "capture.zip"
        f.save(str(zip_path))
        jid = uuid.uuid4().hex[:8]
        jobs[jid] = {"id": jid, "status": "running", "started": utcnow(), "kind": "scan-zip",
                     "filename": f.filename, "profile": profile}

        def work():
            try:
                run = pipeline.scan_capture(cfg, store, zip_path, profile, "rules", True)
                from ..agents.reporter import write_reports

                write_reports(store, cfg, run["run_id"])
                jobs[jid].update(status="done", run_id=run["run_id"], counts=run["counts"],
                                 refused=run.get("refused", []), finished=utcnow())
            except SystemExit as e:                       # load_capture rejects a malformed bundle this way
                jobs[jid].update(status="failed", error=str(e), finished=utcnow())
            except Exception as e:                        # surfaced in the UI
                jobs[jid].update(status="failed", error=f"{type(e).__name__}: {e}", finished=utcnow())
            finally:
                shutil.rmtree(tmpdir, ignore_errors=True)

        threading.Thread(target=work, daemon=True).start()
        return jsonify(jobs[jid]), 202

    @app.get("/api/jobs")
    def list_jobs():
        return jsonify(sorted(jobs.values(), key=lambda j: j["started"], reverse=True)[:10])

    @app.get("/api/report")
    def report():
        from ..agents.reporter import build_report, to_markdown

        run, tid, lang = request.args["run"], request.args["target"], request.args.get("lang", "en")
        if lang not in ("en", "vi") or not store.get("scan_run", run):
            return jsonify({"error": "unknown run or language"}), 404
        return jsonify({"markdown": to_markdown(build_report(store, run, tid, lang))})

    # --- pipeline ------------------------------------------------------------------------------------
    @app.get("/api/pipeline")
    def pipe():
        sources = []
        for mf in sorted((cfg.data_dir / "raw").glob("*/*/manifest.json")):
            files = json.loads(mf.read_text())["files"]
            src, snap = mf.parent.parent.name, mf.parent.name
            nvd = src == "nvd"
            sources.append({"source": src, "snapshot": snap, "files": len(files), "bytes": sum(f["bytes"] for f in files.values()),
                            "fetched_at": max(f["fetched_at"] for f in files.values()),
                            "records": sum(f.get("page_size", 0) for f in files.values()) if nvd else None,
                            "last_window": max(files)[4:21] if nvd and files else None})
        kbm = {}
        for mf in sorted((cfg.data_dir / "kb").glob("*/manifest.json")):
            d = json.loads(mf.read_text())
            kbm = {k: v for k, v in d.items() if k != "raw"}
        events = []
        ev = cfg.data_dir / "pipeline_events.jsonl"
        if ev.exists():
            events = [json.loads(line) for line in ev.read_text().splitlines()[-40:]][::-1]
        dcards = []
        for dc in sorted((cfg.data_dir / "datasets").glob("*/datacard.json")):
            dcards.append({"version": dc.parent.name, "datasets": json.loads(dc.read_text())})
        counts = {t: store.rows(f"SELECT COUNT(*) n FROM {t}")[0]["n"] for t in
                  ("targets", "runs", "observations", "findings", "assessments", "proposals", "verdicts", "trajectories")}
        labels = store.rows("SELECT label, COUNT(*) n FROM labels GROUP BY label")
        return jsonify({"sources": sources, "kb_build": kbm, "events": events, "datasets": dcards, "models": model_inventory(cfg.data_dir),
                        "store_counts": counts, "analyst_labels": labels})

    # --- agents -----------------------------------------------------------------------------------------
    @app.get("/api/agents")
    def agents():
        w, p = scope(request.args)
        q = f"FROM trajectories t JOIN findings f ON f.finding_id=t.finding_id WHERE {w}"
        tp = p
        if request.args.get("run"):        # a finding keeps one trajectory per run; count only this run's
            q, tp = q + " AND t.run_id = ?", p + [request.args["run"]]
        outcomes = store.rows(f"SELECT t.outcome, COUNT(*) n {q} GROUP BY t.outcome", tuple(tp))
        rounds = store.rows(f"SELECT json_array_length(json_extract(t.json,'$.rounds')) r, COUNT(*) n {q} AND t.outcome='verified_fix' GROUP BY r ORDER BY r", tuple(tp))
        cost = store.rows(f"SELECT AVG(json_extract(t.json,'$.n_verifier_calls')) calls, AVG(json_extract(t.json,'$.n_attempts')) attempts, "
                          f"AVG(json_extract(t.json,'$.wall_s')) wall {q}", tuple(tp))[0]
        by_rule = store.rows(f"SELECT f.rule_id, COUNT(*) n, SUM(t.outcome='verified_fix') ok {q} GROUP BY f.rule_id ORDER BY n DESC LIMIT 14", tuple(tp))
        fails = store.rows("SELECT substr(json_extract(v.json,'$.verifiers.V1.status'),1,4) v1, json_extract(v.json,'$.verifiers.V2.status') v2, "
                           "json_extract(v.json,'$.verifiers.V3.status') v3, json_extract(v.json,'$.verifiers.V4.status') v4, COUNT(*) n "
                           "FROM verdicts v WHERE v.verified=0 GROUP BY v1, v2, v3, v4")
        first_fail: dict[str, int] = {}
        for r in fails:
            k = "V1 policy" if r["v1"] == "fail" else "V2 re-scan" if r["v2"] == "fail" else "V3 regression" if r["v3"] == "fail" else \
                "V4 oracle" if r["v4"] == "fail" else "other"
            first_fail[k] = first_fail.get(k, 0) + r["n"]
        calib = store.rows("SELECT CAST(json_extract(p.json,'$.critic.score')*10 AS INTEGER) b, COUNT(*) n, AVG(v.verified) rate "
                           "FROM proposals p JOIN verdicts v ON v.proposal_id=p.proposal_id "
                           "WHERE json_extract(p.json,'$.critic.model')='learned' GROUP BY b ORDER BY b")
        classes = store.rows(f"SELECT json_extract(p.json,'$.action_class') ac, COUNT(*) n FROM proposals p JOIN findings f ON f.finding_id=p.finding_id WHERE {w} GROUP BY ac", tuple(p))
        exp = cfg.outputs_dir / "experiments" / "latest.json"
        return jsonify({"outcomes": outcomes, "rounds_to_fix": rounds, "cost": cost, "by_rule": by_rule, "first_fail": first_fail,
                        "critic_calibration": calib, "action_classes": classes,
                        "experiments": json.loads(exp.read_text()) if exp.exists() else None})

    return app

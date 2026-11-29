"""End-to-end pipeline functions used by the CLI, the dashboard and the experiments."""
from __future__ import annotations

import os
import time
from pathlib import Path

from .agents.orchestrator import Budget, Orchestrator, Result, persist
from .agents.roles import CriticAgent, LLMActor, OpenAIActor, RulesActor, SamplerActor, SeverityAgent, ValidatorAgent
from .config import PROJECT_ROOT
from .kb.query import KB
from .lab import gen
from .lab.profile import LabFetcher
from .models.zoo import load_model, load_model_version
from .scan.runner import run_scan, scan_target
from .schemas import SCHEMA_VERSION
from .util import canonical_json, emit_event, short_hash, utcnow, write_jsonl
from .verify.verifiers import Env


def latest_kb_path(cfg) -> Path | None:
    snaps = sorted((cfg.data_dir / "kb").glob("kb-*/kb.sqlite"))
    return snaps[-1] if snaps else None


def open_kb(cfg, as_of: str | None = "t0") -> KB | None:
    p = latest_kb_path(cfg)
    if not p:
        return None
    return KB(p, cfg.get("kb.t0_cutoff") if as_of == "t0" else as_of)


def make_actor(cfg, kind: str, seed: int = 0, p_flaw: float = 0.5):
    """Build the actor pi(a|s). The non-LLM actors (rules, sampler) need no server; the LLM actors
    read agents.llm.* from config. 'openai' is the general path for ANY custom LLM served behind an
    OpenAI-compatible endpoint -- see config/experiments/*.yaml and docs/ACTOR_TRAINING.md."""
    if kind == "rules":
        return RulesActor()
    if kind == "sampler":
        return SamplerActor(seed, p_flaw)
    c = cfg.get("agents.llm") or {}
    if kind == "ollama":
        # HEALCI_OLLAMA_URL lets a container point at the `ollama` service (or the host's Ollama) without editing the YAML.
        return LLMActor(os.environ.get("HEALCI_OLLAMA_URL") or c["ollama_url"], c["model"], c["temperature"], c["timeout_s"])
    if kind == "openai":
        # HEALCI_LLM_BASE_URL overrides the YAML base_url (handy for containers or a quick swap).
        base = os.environ.get("HEALCI_LLM_BASE_URL") or c.get("openai_base_url", "http://localhost:8000/v1")
        return OpenAIActor(base, c["model"], c.get("temperature", 0.7), c.get("timeout_s", 120),
                           c.get("api_key_env", "HEALCI_LLM_API_KEY"))
    raise ValueError(kind)


def _role_model(cfg, name: str, use_models: bool):
    """Choose the checkpoint for a role model from config. agents.models.<name> may be:
       'latest' (default) -> newest version that passed its baseline gate;
       a version string    -> that exact checkpoint under data/models/<name>/<version>/ (gate skipped);
       'off'               -> no model, so the agent falls back to its documented heuristic.
    Passing use_models=False (e.g. --no-models) forces every role to its heuristic."""
    if not use_models:
        return None
    sel = str(cfg.get(f"agents.models.{name}", "latest")).strip().lower()
    if sel in ("off", "none", "no", "false", "heuristic"):
        return None
    if sel in ("", "latest", "auto"):
        return load_model(cfg.data_dir, name)
    return load_model_version(cfg.data_dir, name, cfg.get(f"agents.models.{name}"))


def make_orchestrator(cfg, kb, actor, budget: Budget, use_models: bool = True) -> Orchestrator:
    validator = ValidatorAgent(_role_model(cfg, "validator", use_models))
    severity = SeverityAgent(_role_model(cfg, "severity", use_models), cfg.get("severity.epss_threshold", 0.1))
    critic = CriticAgent(_role_model(cfg, "critic", use_models))
    return Orchestrator(Env(cfg, kb), validator, severity, actor, critic, budget)


def run_lab(cfg, store, n: int, seed: int, actor_kind: str = "sampler", p_flaw: float = 0.5, budget: Budget | None = None, use_models: bool = True,
            tag: str = "lab", write_jsonl_out: bool = True, progress=None) -> dict:
    """Generate n synthetic SME sites, scan them with the real rules, and run the multi-agent loop on every finding."""
    kb = open_kb(cfg, "t0")
    profiles = gen.generate(n, seed)
    run_id = f"run-{tag}-s{seed}-n{n}"
    orch = make_orchestrator(cfg, kb, make_actor(cfg, actor_kind, seed, p_flaw), budget or Budget(), use_models)
    targets = [gen.to_target(p) for p in profiles]
    truth_dir = cfg.data_dir / "lab_truth"
    truth_dir.mkdir(parents=True, exist_ok=True)       # ground truth is kept outside the store, away from agents and dashboard
    (truth_dir / f"{run_id}.json").write_text(canonical_json({t["id"]: p["truth"]["false_positive_components"] for p, t in zip(profiles, targets)}))
    for t in targets:
        store.put("target", t)
    run = {"schema_version": SCHEMA_VERSION, "run_id": run_id, "started_at": utcnow(), "finished_at": None, "profile": "active_light",
           "kb_snapshot": kb.snapshot if kb else "none", "scanner_version": "healci-scan/0.1", "config_hash": short_hash(canonical_json(cfg.raw)),
           "target_ids": [t["id"] for t in targets], "status": "running", "counts": {"targets": len(targets), "observations": 0, "findings": 0},
           "refused": [], "data_origin": "lab_synthetic"}
    store.put("scan_run", run)
    emit_event(cfg.data_dir, "lab-run", "start", run_id=run_id, sites=n, actor=orch.actor.name)
    n_obs = n_find = 0
    outcomes: dict[str, int] = {}
    results: list[Result] = []
    t0 = time.time()
    for i, (p, t) in enumerate(zip(profiles, targets)):
        sr = scan_target(run_id, t, "active_light", LabFetcher(p), None, cfg, kb)
        for o in sr.observations:
            store.put("observation", o)
        for f in sr.findings:
            store.put("finding", f)
        n_obs += len(sr.observations)
        n_find += len(sr.findings)
        for f in sr.findings:
            res = orch.process(f, t, sr.observations, p)
            persist(store, res)
            results.append(res)
            if res.trajectory:
                outcomes[res.trajectory["outcome"]] = outcomes.get(res.trajectory["outcome"], 0) + 1
            else:
                outcomes["rejected"] = outcomes.get("rejected", 0) + 1
        if progress and (i + 1) % 25 == 0:
            progress(i + 1, n)
    run.update(finished_at=utcnow(), status="done", counts={"targets": n, "observations": n_obs, "findings": n_find})
    store.put("scan_run", run)
    if write_jsonl_out:
        d = cfg.data_dir / "trajectories"
        write_jsonl(d / f"{run_id}.jsonl", [r.trajectory for r in results if r.trajectory])
    emit_event(cfg.data_dir, "lab-run", "done", run_id=run_id, findings=n_find, outcomes=outcomes, seconds=round(time.time() - t0, 1))
    return {"run_id": run_id, "sites": n, "findings": n_find, "outcomes": outcomes, "seconds": round(time.time() - t0, 1), "results": results,
            "profiles": profiles}


def scan_and_heal(cfg, store, targets: list[dict], profile: str, actor_kind: str = "rules", heal: bool = True, budget: Budget | None = None,
                  optout: Path | None = None) -> dict:
    """Scan real (guard-approved) targets over the network, then run the agents on what was found."""
    kb = open_kb(cfg, "t0")
    run = run_scan(cfg, store, targets, profile, kb=kb, optout=optout or (PROJECT_ROOT / "config" / "optout.txt"))
    results = run.pop("_results")
    if heal and kb is not None:
        orch = make_orchestrator(cfg, kb, make_actor(cfg, actor_kind), budget or Budget())
        for sr in results:
            if sr.refused:
                continue
            for f in sr.findings:
                persist(store, orch.process(f, sr.target, sr.observations, None))
    return run


def scan_capture(cfg, store, zip_path, profile: str = "active_light", actor_kind: str = "rules", heal: bool = True,
                 budget: Budget | None = None) -> dict:
    """Manual, offline scan of a capture bundle (.zip): the same scanner, rules and agents as a live
    scan, but every HTTP response comes from the bundle. The scope guard still runs on the bundle's
    declared authorization; nothing leaves the machine."""
    from .scan.capture import load_capture

    kb = open_kb(cfg, "t0")
    target, fetcher = load_capture(Path(zip_path))
    run = run_scan(cfg, store, [target], profile, kb=kb, fetcher=fetcher)
    results = run.pop("_results")
    if heal and kb is not None:
        orch = make_orchestrator(cfg, kb, make_actor(cfg, actor_kind), budget or Budget())
        for sr in results:
            if sr.refused:
                continue
            for f in sr.findings:
                persist(store, orch.process(f, sr.target, sr.observations, None))
    return run

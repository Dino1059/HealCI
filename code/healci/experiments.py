"""Experiment E3-lite: compare agent designs on held-out synthetic sites (WP3).

Every design sees the *same* sites and findings (fixed seed, never used for training) and the same actor
(the sampling actor with a fixed flaw rate, a stand-in for an error-prone model), so differences come from the
design, not the data:

  single-shot      one candidate, one round, no critic          (a single agent)
  best-of-n+retry  4 candidates, 3 rounds, first candidate      (multi-agent loop, uninformative critic)
  critic-guided    4 candidates, 3 rounds, learned critic       (full actor-critic loop)
  critic, 1 round  4 candidates, 1 round, learned critic        (critic used for selection only)
  oracle ceiling   verify every candidate, accept if any passes (upper bound for this actor)

Budget is reported next to success (candidates and verifier calls per finding) because a design that wins by
spending more is not a better design. Intervals are 95% Wilson; findings from the same site are correlated, so
treat them as optimistic (a site-level bootstrap is the proper analysis in the thesis).
"""
from __future__ import annotations

import json
import math
from pathlib import Path

from . import pipeline
from .agents.orchestrator import Budget
from .util import utcnow


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def run_experiments(cfg, store, n: int = 150, seed: int = 900, p_flaw: float = 0.5) -> dict:
    from .store import Store

    scratch = Store(cfg.data_dir / "experiments" / "scratch.sqlite")      # keeps the main store free of experiment runs
    designs = [
        ("single-shot (1 candidate, no critic)", dict(actor="sampler", budget=Budget(max_rounds=1, n_candidates=1, use_critic=False), models=False)),
        ("multi-agent loop, no critic (4 cand., 3 rounds)", dict(actor="sampler", budget=Budget(max_rounds=3, n_candidates=4, use_critic=False), models=False)),
        ("critic-selected, 1 round (4 cand.)", dict(actor="sampler", budget=Budget(max_rounds=1, n_candidates=4, use_critic=True, tau=0.0), models=True)),
        ("actor-critic loop (4 cand., 3 rounds)", dict(actor="sampler", budget=Budget(max_rounds=3, n_candidates=4, use_critic=True), models=True)),
        ("template actor (no sampling noise)", dict(actor="rules", budget=Budget(max_rounds=3, n_candidates=4, use_critic=False), models=False)),
    ]
    out = []
    for name, d in designs:
        scratch.db.executescript("DELETE FROM findings; DELETE FROM observations; DELETE FROM proposals; DELETE FROM verdicts; "
                                 "DELETE FROM trajectories; DELETE FROM assessments; DELETE FROM runs; DELETE FROM targets;")
        r = pipeline.run_lab(cfg, scratch, n, seed, d["actor"], p_flaw, d["budget"], use_models=d["models"], tag="exp", write_jsonl_out=False)
        ts = [x.trajectory for x in r["results"] if x.trajectory and x.assessment]
        ok = sum(1 for t in ts if t["outcome"] == "verified_fix")
        lo, hi = wilson(ok, len(ts))
        out.append({"name": name, "n": len(ts), "ok": ok, "rate": ok / max(1, len(ts)), "lo": lo, "hi": hi,
                    "calls": sum(t["n_verifier_calls"] for t in ts) / max(1, len(ts)), "cands": sum(t["n_attempts"] for t in ts) / max(1, len(ts))})
        print(f"{name:52s} {100 * out[-1]['rate']:5.1f}%  [{100 * lo:.1f}, {100 * hi:.1f}]  calls/finding {out[-1]['calls']:.2f}")
    res = {"generated_at": utcnow(), "n_sites": n, "seed": seed, "p_flaw": p_flaw, "designs": out,
           "notes": "Synthetic sites and a sampling actor with a fixed flaw rate; models trained on other seeds. Not evidence about real sites or LLMs."}
    d = cfg.outputs_dir / "experiments"       # the comparison result is an output, not an input
    d.mkdir(parents=True, exist_ok=True)
    (d / "latest.json").write_text(json.dumps(res, indent=1))
    return res

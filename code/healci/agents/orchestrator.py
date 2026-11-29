"""Orchestrator: a deterministic state machine (no LLM) that coordinates the agents.

    finding -> VALIDATE -> ASSESS -> [PROPOSE -> POLICY -> CRITIQUE-SCORE -> VERIFY top-1] x rounds -> OUTCOME

Actor-critic formulation (see docs/ARCHITECTURE.md):
  state  s_t = (finding, assessment, site context, critique history)
  action a_t = a patch (list of ops) sampled by the actor
  critic Q(s,a) ~ Pr(verified | s,a) ranks the n sampled candidates; only the top-1 reaches the
         expensive verifiers; a failed verdict is turned into a critique and the actor retries.
Budgets (rounds, candidates per round, verifier calls) are explicit and logged in the trajectory.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

from ..healing.catalog import variants  # noqa: F401  (re-exported for callers building pctx)
from ..healing.twin import twin_from_observations
from ..models.features import SEV_ORD
from ..schemas import SCHEMA_VERSION
from ..util import canonical_json, short_hash
from ..verify.verifiers import Env, v1_policy, verdict_record, verify
from .roles import CriticAgent, SeverityAgent, ValidatorAgent, make_proposal

MANAGED_CATEGORIES = {"headers", "transport", "cookies", "exposure", "config"}


@dataclass
class Budget:
    max_rounds: int = 3
    n_candidates: int = 4
    tau: float = 0.5               # critic threshold: below it a candidate is not worth a verifier call (except the last round)
    use_critic: bool = True
    shadow_verify: bool = False    # also verify non-selected candidates, to obtain labels for training the critic


@dataclass
class Result:
    finding: dict
    validation: dict
    assessment: dict | None = None
    proposals: list[dict] = field(default_factory=list)
    verdicts: list[dict] = field(default_factory=list)
    trajectory: dict | None = None


def build_pctx(f: dict, target: dict, observations: list[dict]) -> dict:
    third: set[str] = set()
    for o in observations:
        if o["kind"] == "html_assets" and o["target_id"] == f["target_id"]:
            for s in o["data"].get("scripts", []):
                if s.get("third_party") and s.get("src"):
                    u = urlparse(s["src"])
                    third.add(f"{u.scheme}://{u.hostname}")
    return {"third_origins": sorted(third), "has_inline": f["features"].get("n_inline_scripts", 0) > 0, "host": target["host"]}


class Orchestrator:
    def __init__(self, env: Env, validator: ValidatorAgent, severity: SeverityAgent, actor, critic: CriticAgent, budget: Budget | None = None):
        self.env, self.validator, self.severity, self.actor, self.critic = env, validator, severity, actor, critic
        self.budget = budget or Budget()

    def process(self, f: dict, target: dict, observations: list[dict], profile: dict | None = None) -> Result:
        t0 = time.time()
        b = self.budget
        val = self.validator.validate(f)
        res = Result(f, val)
        if not val["accept"]:
            f["status"] = "rejected"
            return res
        a = self.severity.assess(f)
        res.assessment = a
        f["status"] = "validated"
        pctx = build_pctx(f, target, observations)
        ft = f["features"]
        traj = {"schema_version": SCHEMA_VERSION, "traj_id": "t-" + short_hash(f["run_id"], f["finding_id"], self.actor.name), "finding_id": f["finding_id"],
                "run_id": f["run_id"], "rounds": [], "outcome": "unresolved", "n_attempts": 0, "n_verifier_calls": 0, "wall_s": 0.0,
                "config": {"actor": self.actor.name, "rounds": b.max_rounds, "n": b.n_candidates, "tau": b.tau, "critic": b.use_critic},
                "data_origin": f["data_origin"]}
        res.trajectory = traj

        # Managed platforms (website builders, hosted SaaS): the owner cannot edit server settings, so the fix is advice.
        if ft.get("managed_platform") and f["category"] in MANAGED_CATEGORIES:
            p = make_proposal(f, [], "Your site runs on a managed platform (" + str(ft.get("platform")) + "). Open a support request or enable the "
                              "matching setting in the platform's admin panel; server files cannot be edited directly.", 1, 0,
                              {"kind": "rules", "name": "managed-platform-advice", "temperature": None})
            res.proposals.append(p)
            traj["rounds"].append({"round": 1, "proposal_ids": [p["proposal_id"]], "critic_scores": [], "selected": p["proposal_id"], "verdict": None,
                                   "critique": None})
            traj["outcome"], traj["wall_s"] = "advice_only", round(time.time() - t0, 4)
            return res

        sim = profile if profile is not None else twin_from_observations(target, [o for o in observations if o["target_id"] == f["target_id"]])
        profile_name = ft.get("profile", "passive")
        cheap = SEV_ORD[a["severity"]] == 0          # informational findings get one template fix, no search
        rounds = 1 if cheap else b.max_rounds
        n = 1 if cheap else b.n_candidates
        tried: set[str] = set()
        critique = None
        verified = False
        all_v1_failed = True
        for r in range(1, rounds + 1):
            cands = self.actor.propose(f, a, pctx, n, r, tried, critique)
            traj["n_attempts"] += len(cands)
            alive = []
            for p in cands:
                res.proposals.append(p)
                st, detail = v1_policy(f, p["ops"]) if p["ops"] else ("pass", "advice only")
                if st == "fail":
                    tried.add(canonical_json(p["ops"]))          # known-bad: never propose again
                    vd = {"verifiers": {"V1": {"status": "fail", "detail": detail}, **{k: {"status": "skipped", "detail": ""} for k in ("V2", "V3", "V4", "V5")}},
                          "verified": False, "reward": -0.02, "calls": 1}
                    res.verdicts.append(verdict_record(p["proposal_id"], vd))
                else:
                    alive.append(p)
                    all_v1_failed = False
            rec = {"round": r, "proposal_ids": [p["proposal_id"] for p in cands], "critic_scores": [], "selected": None, "verdict": None, "critique": None}
            if not alive:
                critique = "every candidate was rejected by the policy guard: " + (detail if cands else "the actor proposed nothing")
                rec["critique"] = critique
                traj["rounds"].append(rec)
                continue
            scores = self.critic.score_many(f, a, alive, r, pctx) if b.use_critic and len(alive) > 0 else [0.5] * len(alive)
            for p, s in zip(alive, scores):
                p["critic"] = {"score": round(s, 4), "critique": None, "model": "learned" if self.critic.model is not None else "none"}
            rec["critic_scores"] = [round(s, 4) for s in scores]
            order = sorted(range(len(alive)), key=lambda i: -scores[i]) if b.use_critic else list(range(len(alive)))
            best = alive[order[0]]
            if b.shadow_verify:
                for p in alive:
                    if p is not best:
                        vd = verify(self.env, f, p["ops"], sim, target, profile_name)
                        res.verdicts.append(verdict_record(p["proposal_id"], vd))
            if b.use_critic and scores[order[0]] < b.tau and r < rounds:
                critique = f"best candidate scored {scores[order[0]]:.2f} < tau={b.tau}; propose something different"
                rec["critique"] = critique
                traj["rounds"].append(rec)
                continue
            tried.add(canonical_json(best["ops"]))              # only a candidate that was actually verified (and failed) is excluded later
            vd = verify(self.env, f, best["ops"], sim, target, profile_name)
            traj["n_verifier_calls"] += vd["calls"]
            res.verdicts.append(verdict_record(best["proposal_id"], vd))
            rec.update(selected=best["proposal_id"], verdict=vd["verified"])
            if vd["verified"]:
                verified = True
                traj["rounds"].append(rec)
                break
            critique = self.critic.critique(vd)
            rec["critique"] = critique
            traj["rounds"].append(rec)
            if best["kind"] == "advice":
                break
        traj["outcome"] = ("verified_fix" if verified else "escalated" if all_v1_failed else
                           "advice_only" if res.proposals and res.proposals[-1]["kind"] == "advice" else "unresolved")
        traj["wall_s"] = round(time.time() - t0, 4)
        if getattr(self.actor, "tokens", 0):
            traj["config"]["tokens"] = self.actor.tokens
        f["status"] = "mitigated" if verified else "validated"
        return res


def persist(store, res: Result) -> None:
    store.put("finding", res.finding)
    if res.assessment:
        store.put("assessment", res.assessment)
    for p in res.proposals:
        store.put("proposal", p)
    for v in res.verdicts:
        store.put("verdict", v)
    if res.trajectory:
        store.put("trajectory", res.trajectory)

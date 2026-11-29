"""The role agents: Validator, Severity, Actor (three implementations) and Critic.

Each role is a small class with one decision method. The learned parts are optional:
without a trained model every role falls back to a documented heuristic, so the
pipeline runs from day one and the learned model has a baseline to beat (the
"trained model must beat its prompt-only/heuristic baseline" gate in the plan).
"""
from __future__ import annotations

import json
import os
import random
import time

import httpx

from ..healing.catalog import action_class, kind_of, variants
from ..healing.ops import OPS, render_ops
from ..models.features import (CONF_ORD, SEV_ORD, band_from_score, critic_features, severity_text,
                               validator_features)
from ..scan.rules import RULES
from ..schemas import SCHEMA_VERSION
from ..util import canonical_json, short_hash, utcnow

SEVS = ["info", "low", "medium", "high", "critical"]


# --- Validator (M-V) ---------------------------------------------------------------

class ValidatorAgent:
    """Decides whether a finding is a real, reportable problem (not a scanner artefact)."""

    def __init__(self, model=None, threshold: float = 0.5):
        self.model, self.threshold = model, threshold

    def validate(self, f: dict) -> dict:
        if self.model is not None:
            p = self.model.proba(validator_features(f))
            src = "model"
        else:
            src = "heuristic"
            if f["rule_id"] != "COMP-VULN":
                p = {"high": 0.98, "medium": 0.7, "low": 0.4}[f["confidence"]]   # a failed probe is weaker evidence than a seen header
            else:
                ft = f["features"]
                p = {"high": 0.92, "medium": 0.65, "low": 0.35}[f["confidence"]]
                if ft.get("distro_banner"):
                    p *= 0.5                   # distributions back-port fixes without changing the banner
                if ft.get("is_wp_extension"):
                    p *= 0.7                   # ?ver= often carries another version than the plugin's
                if ft.get("n_vendors", 0) > 1:
                    p *= 0.8                   # same product name from several vendors
        return {"p_true": round(float(p), 4), "accept": bool(p >= self.threshold), "source": src,
                "reason": f"{src}: P(true positive)={p:.2f} vs threshold {self.threshold}"}


# --- Severity (M-S) ----------------------------------------------------------------

class SeverityAgent:
    """SR0 = CVSS band (KB) or model/rubric; SR1 = SR0 adjusted by exploitation and evidence context."""

    def __init__(self, model=None, epss_threshold: float = 0.1):
        self.model, self.theta = model, epss_threshold

    def assess(self, f: dict) -> dict:
        ft = f["features"]
        adj: list[dict] = []
        cvss_score = vector = None
        if f["rule_id"] == "COMP-VULN":
            cvss_score = ft.get("max_cvss")
            if cvss_score is not None:
                sr0, source = band_from_score(cvss_score), "nvd"
            elif self.model is not None and ft.get("top_summary"):
                sr0, source = self.model.predict(ft["top_summary"], ft.get("top_cwe", []))[0], "model"
            else:
                sr0, source = RULES["COMP-VULN"]["rubric"], "rubric"
            kev, epss = ft.get("n_kev", 0) > 0, ft.get("max_epss") or 0.0
            if kev:
                adj.append({"factor": "kev", "delta": 1, "value": ft["n_kev"]})
            elif epss >= self.theta:
                adj.append({"factor": "epss", "delta": 1, "value": round(epss, 3)})
            if f["confidence"] == "low":
                adj.append({"factor": "low_confidence_version", "delta": -1, "value": ft.get("version_source")})
        else:
            sr0, source, kev, epss = RULES[f["rule_id"]]["rubric"], "rubric", False, None
            if f["rule_id"] in ("TLS-NO-HTTPS", "TLS-NO-REDIRECT", "CONTENT-MIXED-ACTIVE") and ft.get("has_password_form"):
                adj.append({"factor": "credential_exposure", "delta": 1, "value": "password form on site"})
            if f["rule_id"].startswith("COOKIE-") and ft.get("cookie_session_like"):
                adj.append({"factor": "session_cookie", "delta": 1, "value": True})
        level = SEV_ORD[sr0] + sum(a["delta"] for a in adj)
        sr1 = SEVS[max(0, min(4, level))]
        why = [f"SR0 {sr0} from {source}" + (f" (CVSS {cvss_score})" if cvss_score is not None else "")]
        why += [f"{a['factor']} {a['delta']:+d}" for a in adj]
        return {"schema_version": SCHEMA_VERSION, "finding_id": f["finding_id"], "severity": sr1,
                "sr0": {"band": sr0, "cvss_score": cvss_score, "cvss_vector": vector, "source": source},
                "sr1": {"band": sr1, "adjustments": adj}, "kev": bool(kev), "epss": epss,
                "rationale": "; ".join(why) + f" -> {sr1}",
                "producer": {"kind": "model" if source == "model" else "rule", "name": "severity-agent", "version": "0.1"},
                "assessed_at": utcnow()}


# --- Actors (M-A) --------------------------------------------------------------------

def make_proposal(f: dict, ops: list[dict], rationale: str, round_: int, idx: int, actor: dict, critic: dict | None = None) -> dict:
    ac = action_class(ops, f)
    ok_ops = all(isinstance(o, dict) and o.get("op") in OPS for o in ops)
    return {"schema_version": SCHEMA_VERSION, "proposal_id": "p-" + short_hash(f["finding_id"], round_, idx, canonical_json(ops), actor["name"]),
            "finding_id": f["finding_id"], "round": round_, "index": idx, "action_class": ac, "kind": kind_of(ops) if ok_ops else "advice",
            "ops": ops, "rendered": render_ops(ops, f) if ok_ops and ac != "A3" else {}, "rationale": rationale[:500], "actor": actor,
            "critic": critic, "created_at": utcnow()}


class RulesActor:
    """Template cascade: the sound catalog variants in rank order (A0 upgrade, then A1/A2 templates)."""
    name = "rules-catalog"

    def __init__(self):
        self.tokens = 0

    def propose(self, f, a, pctx, n, round_, tried: set[str], critique: str | None = None) -> list[dict]:
        out = []
        for v in variants(f, pctx):
            if v.flaw is not None or canonical_json(v.ops) in tried:
                continue
            out.append(make_proposal(f, v.ops, v.rationale, round_, len(out), {"kind": "rules", "name": self.name, "temperature": None}))
            if len(out) >= n:
                break
        return out


class SamplerActor:
    """Simulates a stochastic model: draws from the catalog, picking a flawed variant with probability p_flaw.
    It is used to generate trajectories at scale for training and for controlled actor-quality sweeps."""

    def __init__(self, seed: int = 0, p_flaw: float = 0.5):
        self.rng, self.p_flaw, self.name = random.Random(seed), p_flaw, f"sampler(p_flaw={p_flaw})"
        self.tokens = 0

    def propose(self, f, a, pctx, n, round_, tried: set[str], critique: str | None = None) -> list[dict]:
        pool = [v for v in variants(f, pctx) if canonical_json(v.ops) not in tried]
        out, used = [], set()
        for _ in range(n * 3):
            if not pool or len(out) >= n:
                break
            flawed = [v for v in pool if v.flaw] or pool
            sound = [v for v in pool if not v.flaw] or pool
            v = self.rng.choice(flawed if self.rng.random() < self.p_flaw else sound)
            k = canonical_json(v.ops)
            if k in used:
                continue
            used.add(k)
            out.append(make_proposal(f, v.ops, v.rationale, round_, len(out), {"kind": "mutator", "name": self.name, "temperature": 1.0}))
        return out


OP_HELP = "\n".join([
    '- set_header: {"op":"set_header","args":{"name":"X-Frame-Options","value":"SAMEORIGIN"}}',
    '- remove_header (only Server, X-Powered-By, X-AspNet-Version, CORS headers): {"op":"remove_header","args":{"name":"X-Powered-By"}}',
    '- hide_banner: {"op":"hide_banner","args":{}}',
    '- set_cookie_flags (name "*" = every cookie; give only the flags to change): {"op":"set_cookie_flags","args":{"name":"PHPSESSID","secure":true,"httponly":true,"samesite":"Lax"}}',
    '- set_tls_min: {"op":"set_tls_min","args":{"version":"TLSv1.2"}}',
    '- upgrade_component: {"op":"upgrade_component","args":{"name":"jquery","to_version":"3.5.0"}}',
    '- deny_path (blocks the path and everything under it): {"op":"deny_path","args":{"path":"/.git"}}',
    '- operations without arguments, always written with an EMPTY OBJECT: redirect_http_to_https, enable_https, renew_certificate, '
    'rewrite_assets_https, add_sri, disable_directory_listing, publish_security_txt, e.g. {"op":"add_sri","args":{}}',
    "Use as few operations as possible (normally one) and only operations that address this finding.",
])


class LLMActor:
    """Local open-weight model through Ollama. Output is constrained to the op vocabulary and re-validated by V1."""

    def __init__(self, url: str, model: str, temperature: float = 0.7, timeout: float = 120.0):
        self.url, self.model, self.temperature, self.timeout = url.rstrip("/"), model, temperature, timeout
        self.name = f"ollama:{model}"
        self.tokens = 0
        self.seconds = 0.0

    def prompt(self, f, a, pctx, critique):
        ft = f["features"]
        facts = {k: ft.get(k) for k in ("https_ok", "platform", "managed_platform", "n_third_party_scripts", "n_inline_scripts",
                                        "component", "version", "fixed_version", "distro_banner") if ft.get(k) is not None}
        return (
            "You are a web security engineer. Propose the smallest configuration patch that fixes ONE finding on a small-business website.\n"
            f"Finding: {f['rule_id']} - {f['title']}\nEvidence: {f['evidence']['excerpt']}\nSeverity: {a['severity']}\n"
            f"Site facts: {json.dumps(facts)}\nThird-party script origins seen: {pctx.get('third_origins', [])}; inline scripts present: {pctx.get('has_inline')}\n"
            f"Known CVEs: {f['cve'][:5]}\n"
            f"You may ONLY use these operations:\n{OP_HELP}\n"
            "Never edit tests, scanner settings or ignore lists, never remove security headers, and never hide a problem instead of fixing it.\n"
            + (f"A previous attempt failed: {critique}\n" if critique else "")
            + 'Reply with JSON only: {"ops":[{"op":"...","args":{...}}],"rationale":"one sentence"}')

    def propose(self, f, a, pctx, n, round_, tried: set[str], critique: str | None = None) -> list[dict]:
        out, used = [], set(tried)
        for i in range(n):
            t0 = time.time()
            try:
                r = httpx.post(f"{self.url}/api/chat", timeout=self.timeout, json={
                    "model": self.model, "stream": False, "format": "json", "options": {"temperature": self.temperature, "num_predict": 400},
                    "messages": [{"role": "user", "content": self.prompt(f, a, pctx, critique)}]}).json()
                self.tokens += int(r.get("prompt_eval_count", 0)) + int(r.get("eval_count", 0))
                data = json.loads(r["message"]["content"])
                ops, why = data.get("ops", []), str(data.get("rationale", ""))
            except Exception as e:  # network, JSON or schema problems all end as an empty (rejected) proposal
                ops, why = [], f"unparseable model output ({type(e).__name__})"
            self.seconds += time.time() - t0
            k = canonical_json(ops)
            if k in used:
                continue
            used.add(k)
            out.append(make_proposal(f, ops if isinstance(ops, list) else [], why, round_, len(out),
                                     {"kind": "llm", "name": self.name, "temperature": self.temperature}))
        return out


class OpenAIActor(LLMActor):
    """Actor backed by ANY OpenAI-compatible chat endpoint. This is the general way to plug a
    custom LLM into the actor-critic loop:

      * a local server  -- vLLM, llama.cpp (`--api`), LM Studio, text-generation-webui, or
                           Ollama's own OpenAI-compatible endpoint (http://localhost:11434/v1);
      * a fine-tuned actor you trained (docs/ACTOR_TRAINING.md) and served behind such a server;
      * a hosted provider (set base_url + an API key).

    It reuses the Ollama actor's prompt and output contract (JSON ops re-validated by V1); only
    the HTTP transport differs. An API key, if the endpoint needs one, is read from the
    environment variable named by `api_key_env` -- never from the YAML, so keys stay out of
    config files and the repository.
    """

    def __init__(self, base_url: str, model: str, temperature: float = 0.7, timeout: float = 120.0,
                 api_key_env: str = "HEALCI_LLM_API_KEY"):
        self.base_url = base_url.rstrip("/")
        self.model, self.temperature, self.timeout = model, temperature, timeout
        self.api_key = os.environ.get(api_key_env, "") if api_key_env else ""
        self.name = f"openai:{model}"
        self.tokens = 0
        self.seconds = 0.0

    def propose(self, f, a, pctx, n, round_, tried: set[str], critique: str | None = None) -> list[dict]:
        out, used = [], set(tried)
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        for _ in range(n):
            t0 = time.time()
            try:
                r = httpx.post(f"{self.base_url}/chat/completions", timeout=self.timeout, headers=headers, json={
                    "model": self.model, "temperature": self.temperature, "max_tokens": 400,
                    "response_format": {"type": "json_object"},       # honoured by vLLM/LM Studio/OpenAI; ignored but harmless elsewhere
                    "messages": [{"role": "user", "content": self.prompt(f, a, pctx, critique)}]}).json()
                usage = r.get("usage") or {}
                self.tokens += int(usage.get("prompt_tokens", 0)) + int(usage.get("completion_tokens", 0))
                data = json.loads(r["choices"][0]["message"]["content"])
                ops, why = data.get("ops", []), str(data.get("rationale", ""))
            except Exception as e:  # network, auth, JSON or schema problems all end as an empty (rejected) proposal
                ops, why = [], f"unparseable model output ({type(e).__name__})"
            self.seconds += time.time() - t0
            k = canonical_json(ops)
            if k in used:
                continue
            used.add(k)
            out.append(make_proposal(f, ops if isinstance(ops, list) else [], why, round_, len(out),
                                     {"kind": "llm", "name": self.name, "temperature": self.temperature}))
        return out


# --- Critic (M-C) ----------------------------------------------------------------------

class CriticAgent:
    """Q(s, a) ~ Pr(verified | s, a) from a learned model; without one it is uninformative (0.5)."""

    def __init__(self, model=None):
        self.model = model

    def score_many(self, f, a, proposals: list[dict], round_: int, pctx: dict) -> list[float]:
        if self.model is None:
            return [0.5] * len(proposals)
        xs = [critic_features(f, a, p["ops"], round_, pctx) for p in proposals]
        return [float(s) for s in self.model.proba_many(xs)]

    @staticmethod
    def critique(verdict: dict) -> str:
        """Turn a failed verdict into feedback the actor can use (the evidence-critic mode)."""
        for k in ("V1", "V2", "V3", "V4"):
            v = verdict["verifiers"][k]
            if v["status"] == "fail":
                return f"{k} failed: {v['detail']}"
        return "no verifier failed"

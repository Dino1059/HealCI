# Architecture

HealCI is a browser-free, framework-agnostic multi-agent stage that scans a website, validates what it finds against a vulnerability
knowledge base, rates severity, proposes a fix and **verifies the fix on a simulated copy of the site** before reporting.

## Data pipeline (WP1)

```mermaid
flowchart LR
  subgraph L1[Layer 1: raw, immutable]
    NVD[NVD CVE API 2.0] --> R[(data/raw + manifest + sha256)]
    OSV[OSV npm, Packagist] --> R
    KEV[CISA KEV] --> R
    EPSS[EPSS scores] --> R
    CWE[MITRE CWE] --> R
  end
  R --> B[kb-build: normalise] --> KB[(kb.sqlite per snapshot)]
  KB -->|as_of T0| AG[agents]
  KB -->|full T1| EV[evaluation]
  subgraph Targets
    REG[registry + authorization] --> G{scope guard}
  end
  G -->|allowed| SC[scanner: passive / active_light]
  SC --> OBS[(observations, redacted)] --> RU[rules + fingerprint + KB match] --> F[(findings)]
  F --> AG --> V[(assessments, proposals, verdicts, trajectories)]
  LAB[lab generator: synthetic SME sites] --> SC
  V --> DS[build-datasets: temporal / site-grouped splits + datacard] --> TR[train] --> M[(models)] --> AG
  V --> DASH[dashboard] 
  KB --> DASH
```

## Multi-agent loop (WP2)

```mermaid
flowchart TB
  F[finding] --> VAL[Validator M-V: real finding?]
  VAL -- rejected --> X[status rejected]
  VAL --> SEV[Severity M-S: SR0 then SR1]
  SEV --> MP{managed platform?}
  MP -- yes --> ADV[advice only]
  MP -- no --> ACT
  subgraph LOOP[up to R rounds]
    ACT[Actor M-A: n candidate patches] --> POL[Policy guard V1: closed ops, no A3]
    POL --> CRI[Critic M-C: score Q s,a for each]
    CRI --> TOP[top-1 only, if score >= tau]
    TOP --> VER[Verifiers V2 re-scan, V3 regression, V4 oracle]
    VER -- failed --> FB[failure turned into critique] --> ACT
  end
  VER -- verified --> REP[Reporter: en + vi]
  LOOP -- budget exhausted --> ESC[unresolved / escalated to a human]
```

* **Orchestrator** is a deterministic state machine with explicit budgets (rounds, candidates, verifier calls); it contains no LLM.
* **Scanner** is not an LLM. Findings come from deterministic rules and KB lookups, so a report cannot invent a vulnerability.
* **Actor** is a cascade: template catalog (A0/A1) first, then a sampling actor (training/simulation) or a local LLM through Ollama
  (`--actor ollama`, e.g. `qwen2.5:14b-instruct`). The LLM's output is constrained to the op vocabulary and re-validated by V1.
* **Critic** estimates Pr(verified | state, patch) with gradient-boosted trees on op/value/site features, Platt-scaled.

### Actor-critic formulation (and what is not claimed)

state `s = (finding, assessment, site context, critique history)`; action `a = patch (ops)`; actor `pi(a|s)`; critic
`Q(s,a) ~ Pr(verified | s,a)`; reward `R = 1[V1 and V2 and V4, V3 not failed] - 0.1 * extra ops - 0.02 * verifier calls`.
Inference: sample `n`, rank by `Q`, verify only the top-1, turn a failed verdict into a critique, retry up to `R` rounds.
Learning: the critic is trained offline on shadow-verified candidates; the actor can be improved offline from verified trajectories
(`ds_actor_sft`: rejection-sampling fine-tuning, or DPO on verified/failed pairs). This is **critic-guided best-of-n with offline policy
improvement, not online reinforcement learning**; the actor LoRA fine-tune is prepared (dataset, prompt format) but not run.

### Verifiers

| | check | guards against |
|---|---|---|
| V1 | policy: closed vocabulary, injection-safe arguments, ops allowed for the rule, A3 forbidden | scope creep, prompt-injected or malformed output |
| V2 | apply patch to the site profile and re-scan with the same rules; finding gone, no new finding at least as serious | patches that do nothing |
| V3 | functional regression against hidden constraints (inline scripts, third-party origins, TLS capability, partner framing, legacy clients, removed APIs, asset paths); counts only problems the patch introduces | patches that break the site |
| V4 | independent semantic oracle (e.g. header value is valid, the whole `.git` family is blocked, the component version really increased) | patches that satisfy the scanner without fixing (invalid values, hidden banners, partial paths) |
| V5 | minimality (soft) | needless extra changes |

On real sites the "profile" is a **twin** reconstructed from observations (`healing/twin.py`). Constraints the scan cannot reveal stay
`None`, V3 reports `na` for them, and the report says the fix needs a test on staging.

## Models (WP2)

| model | task | data | split | baseline it must beat |
|---|---|---|---|---|
| `severity` (M-S) | CVSS band from description + CWE, CVSS hidden | NVD CVEs with a v3.x/v4.0 score | temporal; test = published after T0 | most-frequent-band-per-CWE |
| `exploit` | is the CVE in CISA KEV | NVD + KEV | temporal | CVSS score alone |
| `validator` (M-V) | is a finding a real problem | lab runs (**synthetic** labels) | by site | hand-written heuristic |
| `critic` (M-C) | Pr(verified) for a candidate patch | lab runs, shadow-verified (**synthetic**) | by site | random pick among candidates |
| `actor` (M-A) | patch from context | `ds_actor_sft` prepared; LoRA not run | by site | template cascade |

An agent uses a trained model only if one exists; each model is compared with its baseline on held-out data and the result is stored in
`metrics.json` and shown on the dashboard ("Agents & models").

## Scale

The scanner is stateless and I/O-bound: targets are processed by a thread pool with a per-host rate limiter. Verification runs
in-process on profiles (about a thousand candidate checks per second on a laptop), so the loop does not need browsers or containers.
LLM calls are the only expensive step and are bounded by the budget (`agents.n_candidates`, `agents.max_rounds`, critic threshold).

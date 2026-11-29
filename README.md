# HealCI — student codebase

A multi-agent, knowledge-grounded system that **scans a website, validates each finding against a
vulnerability knowledge base, rates severity, proposes a fix, and verifies the fix on a simulated
copy of the site** before reporting — in English and Vietnamese. Pure Python, no browser.

```
registry + consent --> scope guard --> scanner --> observations --> rules + KB match --> findings
                                                                                         |
   knowledge base (NVD, OSV, KEV, EPSS, CWE) ---------------------------------------->  agents:
                                                                                         validator -> severity -> actor <-> critic -> verifiers -> reporter
                                                                                         |
                                            datasets (temporal / by-site splits) -> train -> models --> dashboard
```

This is the **clean student package**: the method, the trained checkpoints, the knowledge base and
example results, laid out so you can run the whole platform on day one and then make it your own.
The research claim the experiments test: **the actor–critic loop fixes more findings than a single
shot or an uncritiqued retry loop, without spending more verifier budget.**

---

## Layout

| folder | what |
|---|---|
| [`code/`](code/) | the Python package `healci/` — the whole method (scanner, agents, models, dashboard) |
| [`data/`](data/) | **inputs**: KB snapshot, frozen datasets, and the **trained checkpoints** (`data/models/`) — see [`data/README.md`](data/README.md) |
| [`outputs/`](outputs/) | **outputs**: owner reports + the experiment comparison (examples shipped) — see [`outputs/README.md`](outputs/README.md) |
| [`experiments/`](experiments/) | ready-to-run `.sh` scripts for every stage (setup → KB → data → train → experiments) |
| [`visualisation/`](visualisation/) | the live dashboard, static charts, and the architecture diagrams |
| [`config/`](config/) | `default.yaml` + [`config/experiments/`](config/experiments/) example actor–critic / custom-LLM configs |
| [`docs/`](docs/) | reference docs (architecture, data format, experiments, actor training, ethics, deployment) |
| `schemas/` | JSON Schemas every record must validate against |
| `tests/` | pytest suite (no network needed) |
| `targets/` | scan registries (lab + a consent template; **no real sites ship**) |
| `samples/` | an offline capture bundle for a manual scan demo |
| `presentations/` | two onboarding decks (Part 1: Data, Part 2: Experiments) |

New here? Read this file, then [`STUDENT_GUIDE.md`](STUDENT_GUIDE.md).

---

## 1. Set up (once)

```bash
cd clean_codebase
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'   # add ,track for W&B; ,viz for charts
.venv/bin/healci --help
```

Then either activate the venv (`source .venv/bin/activate`, so `healci` is on your PATH) or prefix
commands with `.venv/bin/`. The one-time setup is also scripted: `./experiments/00_setup.sh`.

---

## 2. Run the whole platform from the shipped checkpoints — no training, no network

The package ships trained models in `data/models/` and a knowledge base in `data/kb/`, so the
platform runs **independently and offline** right away. Confirm what will load:

```bash
healci models          # lists the checkpoints (severity, exploit, validator, critic) and the actor
```

Then use them:

```bash
# A) Monitoring dashboard over the shipped data + results:
healci serve                         # http://127.0.0.1:8765

# B) Full scan + heal on an offline capture bundle (uses the trained models; nothing leaves the machine):
healci scan-zip samples/php-shop-demo.capture.zip
#   -> reports in outputs/reports/<run>/  (English + Vietnamese)

# C) The headline experiment (agent-design comparison on held-out synthetic sites):
healci experiments --n 40            # quick; drop --n for the full 150-site run
#   -> outputs/experiments/latest.json

# D) Charts of the results, for slides/thesis:
pip install -e '.[viz]' && python visualisation/plot_results.py
```

None of these download anything or retrain. That is the point: **once the checkpoints exist, the
platform is self-contained.** (Scanning the *real* internet is separate and gated — see §5.)

---

## 3. Configure the actor–critic models (custom LLMs)

The actor–critic loop has two learnable parts you can swap:

* the **actor** `π(a|s)` — who proposes a patch. Choose it per run with `--actor`:

  | `--actor` | what | needs |
  |---|---|---|
  | `rules` | deterministic template cascade | nothing (fast baseline) |
  | `sampler` | stochastic draw from the catalog (controlled flaw rate) | nothing (used for training data) |
  | `ollama` | a local Ollama model | Ollama running + a pulled model |
  | `openai` | **any OpenAI-compatible endpoint** — vLLM, llama.cpp, LM Studio, text-generation-webui, Ollama `/v1`, or a hosted provider | a server URL (+ key if remote) |

* the **critic** `Q(s,a) ≈ Pr(verified)` and the other role models (`validator`, `severity`) — the
  trained checkpoints. Pin a version or disable one with `agents.models.<name>` in config.

**Define a setup once in a YAML and pass it with `--config`.** Ready-made examples are in
[`config/experiments/`](config/experiments/):

```bash
# a local LLM actor behind any OpenAI-compatible server (vLLM/llama.cpp/LM Studio/…):
export HEALCI_LLM_API_KEY=...        # only if the endpoint needs a key; omit for local servers
healci --config config/experiments/actor_openai_vllm.yaml lab-run --n 100 --seed 7 --actor openai

# a local Ollama actor on a batch of synthetic sites:
healci --config config/experiments/actor_ollama_qwen.yaml lab-run --n 50 --seed 901 --actor ollama

# pin / disable trained checkpoints (e.g. measure how much the learned critic buys):
healci --config config/experiments/models_pinned.yaml experiments --seed 900
```

API keys are **never** written in config — they are read from the environment variable named by
`api_key_env`. To train your **own actor** (LoRA on the exported SFT set) and serve it behind an
OpenAI-compatible endpoint, follow [`docs/ACTOR_TRAINING.md`](docs/ACTOR_TRAINING.md) and
`experiments/60_actor_sft.sh`, then point `config/experiments/actor_finetuned.yaml` at it.

> "Different *type* of model" for the critic/validator (e.g. a different estimator) is a one-file
> change in [`code/healci/models/zoo.py`](code/healci/models/zoo.py) (`DictClassifier`); retrain with
> `healci train` and it is saved as a new timestamped checkpoint the config can pin.

---

## 4. Reproduce or retrain everything

The scripts in [`experiments/`](experiments/) take a clean checkout to the thesis results, with
optional Weights & Biases logging. Fastest first run (tiny, a few minutes):

```bash
QUICK=1 ./experiments/run_all.sh
```

The full pipeline (slow: downloads the KB, runs hundreds of sites):

```bash
export NVD_API_KEY=...            # optional, ~8x faster NVD download
./experiments/run_all.sh          # 00 setup → 10 KB → 20 lab data → 30 datasets → 40 train → 50 experiments
```

Training writes new checkpoints to `data/models/<name>/<timestamp>/` and moves `LATEST`, so after
`40_train_models.sh` the platform in §2 runs on **your** models. See
[`experiments/README.md`](experiments/README.md) and [`STUDENT_GUIDE.md`](STUDENT_GUIDE.md) §5–6.

---

## 5. Scanning real websites (read first)

Nothing is scanned unless it is in a registry with a recorded basis. The scope guard refuses
government/military/education domains and private addresses outright, and refuses consent-less
targets until `scan.contact_email`, `scan.opt_out_url` and `scan.ethics_ref` are filled in. **This
package ships no real sites.** Read [`docs/ETHICS_AND_SCOPE.md`](docs/ETHICS_AND_SCOPE.md) before
pointing the scanner at anything on the internet.

---

## 6. Honest status (keep this visible)

* KB, scanner, guard, agents, verifiers, dataset builders, trainers and dashboard run end to end and
  are tested (`.venv/bin/python -m pytest -q`).
* **Validator / critic / actor datasets are synthetic** — labels come from the simulator, whose
  probabilities are assumed priors. They prove the mechanism, not real-world transfer. Retrain on
  audited labels before claiming anything about real sites.
* **Severity and KEV (exploit) models use real public data** with a temporal split.
* The actor fine-tune is **prepared, not run**; the LLM actors (`ollama`/`openai`) work as prompted
  baselines.
* "Verified" means it passed in **simulation**; every report says the fix needs a staging test.
* Vietnamese reports translate structure, not free-text evidence — have a Vietnamese speaker review
  before anything goes to a site owner.

## DATA

- Download data at https://drive.google.com/file/d/1c_jiGJdXLuXhfmkvupzb42-AsLMwJDwb/view?usp=sharing (access shared to gmail already).

---

## Docker (optional)

```bash
docker compose up -d --build        # dashboard on http://127.0.0.1:8765 (loopback only)
docker compose run --rm cli models  # any healci command against the same data volume
```

The container keeps all state in a named volume and writes outputs there too (its root filesystem
is read-only). Details and the security notes are in [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).
*(Docker was not re-tested while assembling this package — report any build issue.)*

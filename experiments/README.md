# HealCI experiments — ready-to-run scripts

Ready-to-run `.sh` scripts that take the project from a clean checkout to the thesis results, with
optional **Weights & Biases** logging. Run them from anywhere; each finds the repo root itself.
Start here, then see [`../STUDENT_GUIDE.md`](../STUDENT_GUIDE.md) (code) and
[`../data/README.md`](../data/README.md) (data).

## TL;DR

```bash
# fast smoke test of every stage (tiny KB + tiny runs, a few minutes):
QUICK=1 ./experiments/run_all.sh

# the real thing (slow: full KB download + hundreds of sites):
export NVD_API_KEY=...        # optional, ~8x faster NVD download
./experiments/run_all.sh
```

## The stages

Run in order (or all at once with `run_all.sh`). Each prints what it does and what to run next.

| script | stage | makes |
|---|---|---|
| `00_setup.sh` | venv + install HealCI (+ wandb) | `.venv/` |
| `10_knowledge_base.sh` | download + normalise the KB | `data/raw/`, `data/kb/` |
| `20_generate_lab_data.sh` | synthetic sites + agent loop | rows in `data/healci.sqlite`, `data/lab_truth/` |
| `30_build_datasets.sh` | freeze versioned datasets + datacard | `data/datasets/<version>/` |
| `40_train_models.sh` | train the 4 role models (→ W&B) | `data/models/*/` |
| `50_run_experiments.sh` | compare agent designs (→ W&B) | `outputs/experiments/latest.json` |
| `60_actor_sft.sh` | *(optional)* export SFT + LoRA recipe | `data/datasets/<version>/sft_jsonl/` |
| `sweep_experiments.sh` | run the comparison over many seeds (→ W&B) | one W&B run per seed |
| `run_all.sh` | 00 → 50 end to end | everything above |
| `lib.sh` | shared helpers (sourced, not run) | — |

## Options (environment variables)

Set any of these in front of a script: `VAR=value ./experiments/40_train_models.sh`.

| variable | default | meaning |
|---|---|---|
| `QUICK` | `0` | tiny, fast settings for a smoke test of every stage |
| `WANDB` | `1` | `1` = log to W&B (`--wandb`); `0` = no tracking (`--no-wandb`) |
| `WANDB_PROJECT` | `healci` | W&B project |
| `WANDB_ENTITY` | *(your default)* | W&B team / username |
| `WANDB_MODE` | `online` | `online` \| `offline` (no account) \| `disabled` |
| `DS_VERSION` | `v1` | dataset version folder under `data/datasets/` |
| `NVD_API_KEY` | *(unset)* | speeds up the NVD download ~8x (stage 10) |
| `RESET_STORE` | `0` (but `1` in `run_all`) | archive the old store first, for a clean dataset (stage 20) |
| `SEED`, `N` | `900`, `150` | held-out seed and site count (stage 50) |
| `SEEDS` | `900 901 902 903 904` | seeds for the sweep |
| `MODELS` | all four | which models to train (stage 40) |
| `DATA_DIR` | repo `data/` | advanced: run against a different data directory |

## Weights & Biases in 30 seconds

Tracking is optional and off unless you ask for it. Easiest first run, no account, no network:

```bash
WANDB_MODE=offline ./experiments/40_train_models.sh     # writes ./wandb/offline-run-*
.venv/bin/wandb sync wandb/offline-run-*                # upload later, once logged in
```

For online runs: `.venv/bin/wandb login` once (key from <https://wandb.ai/authorize>), then
`WANDB_PROJECT=your-project ./experiments/50_run_experiments.sh`. Turn tracking off entirely with
`WANDB=0`. What gets logged is described in [`../STUDENT_GUIDE.md`](../STUDENT_GUIDE.md) §7.

## Notes

* **Reproducibility.** `run_all.sh` sets `RESET_STORE=1` so the dataset is built from exactly the
  runs it just generated. Lab runs and experiments are seeded, so numbers reproduce.
* **Honesty.** The validator/critic/actor data is **synthetic** — it proves the mechanism, not
  real-world transfer. The KB-based severity/KEV models use real public data with a temporal split.
* **Ethics.** None of these scripts touch the real internet except `10_knowledge_base.sh`
  (downloads public advisories). To scan real websites you use `healci scan` with a consented
  registry — read [`../docs/ETHICS_AND_SCOPE.md`](../docs/ETHICS_AND_SCOPE.md) first.

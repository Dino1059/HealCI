# Training the actor (M-A): prepared, not run

**Status.** The dataset, prompt format, export and evaluation harness exist. The fine-tune itself has **not been run**: `mlx_lm`
is not installed in this environment and the verified-trajectory set is synthetic (see below). Everything here is a recipe to run,
not a result.

## What it learns, and what it does not

`ds_actor_sft` contains `(prompt, completion)` pairs where the completion is a patch that passed V1-V4 in simulation. Those completions
are catalog templates, so supervised fine-tuning teaches a small model **the template cascade and the op vocabulary** (valid JSON, the
right arguments, no extra operations). It cannot teach fixes the catalog does not contain. The gains worth measuring are therefore
format validity, V1 pass rate and single-shot verified rate of a small model against its prompt-only baseline, and cost: a 7B model
on a laptop instead of a 14B one.

## Recipe

```bash
healci lab-run --n 600 --seed 21 --actor sampler --shadow --no-models --tag sft     # candidates + verdicts
healci build-datasets --version v1
healci export-sft --version v1                                                       # data/datasets/v1/sft_jsonl/{train,valid,test}.jsonl

pip install mlx-lm
MODEL=<an instruction-tuned code model you have licence for, MLX format>
python -m mlx_lm.lora --model "$MODEL" --train --data data/datasets/v1/sft_jsonl \
    --iters 600 --batch-size 2 --num-layers 8 --learning-rate 1e-5 --adapter-path data/models/actor/lora-v1
```

Then serve the adapter (or fuse it) behind an OpenAI/Ollama-compatible endpoint, set `agents.llm.model`, and compare with the
prompt-only model using `healci experiments` plus the single-shot check in `docs/EXPERIMENTS.md` on **held-out seeds** (the splits are by site).

## Gate

Adopt the fine-tuned actor only if, on held-out sites, its V1 pass rate and single-shot verified rate are higher than the prompt-only
baseline's at equal or lower cost. Otherwise keep the baseline and say so.

## Next step toward the actor-critic claim

Rejection-sampling fine-tuning: sample n candidates per training finding with the current actor, keep those the critic scores high **and**
the verifiers accept, fine-tune on them, repeat. DPO uses (verified, failed) pairs from the same findings (both are in the store). Both are
offline policy improvement guided by a critic; neither is online reinforcement learning.

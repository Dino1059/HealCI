#!/usr/bin/env bash
# Stage 5 - the headline experiment: compare agent designs on held-out synthetic sites.
#
# Every design sees the SAME unseen sites (fixed seed, never used for training) and the SAME
# error-prone actor, so differences come from the design, not the data:
#   single-shot | multi-agent loop (no critic) | critic-selected (1 round) |
#   actor-critic loop | template-actor ceiling
# Success is the verified-fix rate (95% Wilson interval); budget (verifier calls, candidates
# per finding) is reported next to it, because a design that wins by spending more is not better.
# Result -> outputs/experiments/latest.json; with W&B on, a comparison table + per-design metrics.
#
#   ./experiments/50_run_experiments.sh                    # seed 900, 150 sites (the paper run)
#   SEED=901 N=150 ./experiments/50_run_experiments.sh     # a different held-out set
#   QUICK=1 ./experiments/50_run_experiments.sh            # tiny + fast
. "$(dirname "$0")/lib.sh"

SEED="${SEED:-900}"
if [ "$QUICK" = "1" ]; then N="${N:-40}"; else N="${N:-150}"; fi

banner "Agent-design experiment: $N sites, seed $SEED"
run healci experiments --n "$N" --seed "$SEED" \
    "${WANDB_FLAG[@]}" --wandb-run "experiments-s${SEED}-n${N}"

echo; echo "Result: outputs/experiments/latest.json"
echo "Try more: sweep seeds with ./experiments/sweep_experiments.sh"

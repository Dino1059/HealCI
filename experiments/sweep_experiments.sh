#!/usr/bin/env bash
# Run MORE experiments: repeat the agent-design comparison over several held-out seeds so you
# can see how stable the verified-fix rates are. Each seed is its own W&B run, grouped under
# "experiments", so they line up side by side in the W&B UI (and in a parallel-coordinates or
# bar view). This is the simplest template for "add a new experiment" -- copy and change the loop.
#
#   ./experiments/sweep_experiments.sh                 # seeds 900..904
#   SEEDS="900 901 902" N=150 ./experiments/sweep_experiments.sh
#   QUICK=1 ./experiments/sweep_experiments.sh
. "$(dirname "$0")/lib.sh"

SEEDS="${SEEDS:-900 901 902 903 904}"
if [ "$QUICK" = "1" ]; then N="${N:-40}"; SEEDS="${SEEDS:-900 901}"; else N="${N:-150}"; fi

for seed in $SEEDS; do
  banner "experiment seed $seed (n=$N)"
  run healci experiments --n "$N" --seed "$seed" \
      "${WANDB_FLAG[@]}" --wandb-run "experiments-s${seed}-n${N}"
done

echo; echo "Compare the runs in W&B (group 'experiments'), or read each outputs/experiments/latest.json."

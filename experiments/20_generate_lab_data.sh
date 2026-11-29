#!/usr/bin/env bash
# Stage 2 - generate the synthetic lab data the role models learn from.
#
# Each lab-run makes synthetic SME sites (seeded, ground truth known by construction),
# scans them, and runs the actor-critic loop. --shadow verifies EVERY candidate so the
# critic gets labels; --no-models is the bootstrap pass (no trained models yet, so the
# agents use the heuristic validator). Several seeds give site-grouped train/val/test
# splits later. Records go into data/healci.sqlite and data/lab_truth/.
#
#   ./experiments/20_generate_lab_data.sh
#   QUICK=1 ./experiments/20_generate_lab_data.sh          # tiny + fast
#   RESET_STORE=1 ./experiments/20_generate_lab_data.sh    # clean rebuild (archive old store first)
#
# RESET_STORE=1 is the honest choice for a reproducible dataset: build-datasets reads the
# WHOLE store, so a fresh store gives exactly these runs and nothing left over from before.
. "$(dirname "$0")/lib.sh"

if [ "${RESET_STORE:-0}" = "1" ]; then
  banner "Archive the existing store and lab truth (RESET_STORE=1)"
  stamp="$(date +%Y%m%dT%H%M%S)"
  bak="data/_archive_$stamp"; mkdir -p "$bak"
  for p in data/healci.sqlite data/lab_truth data/trajectories; do
    [ -e "$p" ] && run mv "$p" "$bak/" || true
  done
  echo "Previous data moved to $bak/"
fi

# train runs (seed 1/2/3), then a held-out eval run (seed 100). QUICK shrinks everything.
if [ "$QUICK" = "1" ]; then
  TRAIN="1:60 2:40 3:40"; EVAL="100:40"
else
  TRAIN="1:250 2:150 3:150"; EVAL="100:150"
fi

banner "Training runs (shadow verify, bootstrap / no trained models)"
for sn in $TRAIN; do
  seed="${sn%%:*}"; n="${sn##*:}"
  run healci lab-run --n "$n" --seed "$seed" --actor sampler --p-flaw 0.5 \
      --shadow --no-models --tag "train$seed" "${WANDB_FLAG[@]}" --wandb-run "lab-train-s${seed}-n${n}"
done

banner "Held-out evaluation run (same settings, unseen seed)"
seed="${EVAL%%:*}"; n="${EVAL##*:}"
run healci lab-run --n "$n" --seed "$seed" --actor sampler --p-flaw 0.5 \
    --shadow --no-models --tag "eval" "${WANDB_FLAG[@]}" --wandb-run "lab-eval-s${seed}-n${n}"

echo; echo "Lab data generated. Next: ./experiments/30_build_datasets.sh"

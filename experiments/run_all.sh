#!/usr/bin/env bash
# Reproduce the whole pipeline end to end, in order. Run from the repo root or anywhere:
#
#   ./experiments/run_all.sh                 # full reproduction (slow: KB download + many sites)
#   QUICK=1 ./experiments/run_all.sh         # fast smoke test of every stage (tiny KB + tiny runs)
#   WANDB_MODE=offline ./experiments/run_all.sh   # log locally, no W&B account needed
#   WANDB=0 ./experiments/run_all.sh         # no tracking at all
#
# Stages: setup -> knowledge base -> lab data -> datasets -> train -> experiments.
# The actor fine-tune (stage 6) is optional and not included here.
. "$(dirname "$0")/lib.sh"

export RESET_STORE="${RESET_STORE:-1}"   # clean rebuild by default, for a reproducible dataset

banner "HealCI full reproduction (QUICK=${QUICK}, WANDB=${WANDB:-1}, DS_VERSION=${DS_VERSION})"
run bash "$EXP_DIR/00_setup.sh"
run bash "$EXP_DIR/10_knowledge_base.sh"
run bash "$EXP_DIR/20_generate_lab_data.sh"
run bash "$EXP_DIR/30_build_datasets.sh"
run bash "$EXP_DIR/40_train_models.sh"
run bash "$EXP_DIR/50_run_experiments.sh"

banner "Done"
echo "Models:      data/models/*/LATEST"
echo "Datasets:    data/datasets/$DS_VERSION/ (see DATACARD.md)"
echo "Experiments: outputs/experiments/latest.json"
[ "${WANDB:-1}" != "0" ] && echo "W&B:         project '${WANDB_PROJECT}' (mode ${WANDB_MODE:-online})"

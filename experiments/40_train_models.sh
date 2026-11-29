#!/usr/bin/env bash
# Stage 4 - train the four role models and log metrics to Weights & Biases.
#
#   severity  (M-S)  CVSS band from text+CWE, CVSS hidden   -> headline: quadratic kappa
#   exploit   (KEV)  will it be listed in CISA KEV?         -> headline: AUROC
#   validator (M-V)  is a component finding a true positive?-> headline: COMP-VULN AUROC
#   critic    (M-C)  will this patch pass the verifiers?    -> headline: AUROC
#
# Each model is saved to data/models/<name>/<timestamp>/ with metrics.json and a card, and
# is compared against a documented baseline (a model is only adopted if it beats its baseline).
# With W&B on, every metric is logged and the headline number is set as the run summary.
#
#   ./experiments/40_train_models.sh                       # all four, logged to W&B
#   MODELS=severity,exploit ./experiments/40_train_models.sh
#   WANDB_MODE=offline ./experiments/40_train_models.sh    # no account needed
#   WANDB=0 ./experiments/40_train_models.sh               # no tracking at all
. "$(dirname "$0")/lib.sh"

MODELS="${MODELS:-severity,exploit,validator,critic}"

banner "Train [$MODELS] on data/datasets/$DS_VERSION"
run healci train --version "$DS_VERSION" --models "$MODELS" \
    "${WANDB_FLAG[@]}" --wandb-run "train-${DS_VERSION}"

echo; echo "Models under data/models/*/; LATEST points at the active one."
echo "Next: ./experiments/50_run_experiments.sh"

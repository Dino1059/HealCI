#!/usr/bin/env bash
# Stage 3 - freeze the data into versioned, split, schema-validated datasets.
#
# build-datasets reads the KB (for the severity + exploit datasets, temporal split) and the
# whole operational store + lab_truth (for the validator, critic and actor_sft datasets,
# grouped by site). It writes data/datasets/<version>/*.jsonl.gz plus DATACARD.md and
# datacard.json (record counts, sha256, label distributions, caveats). Read the datacard.
#
#   ./experiments/30_build_datasets.sh                 # -> data/datasets/v1 (DS_VERSION)
#   DS_VERSION=v3 ./experiments/30_build_datasets.sh   # a new frozen version
. "$(dirname "$0")/lib.sh"

banner "Build datasets -> data/datasets/$DS_VERSION"
run healci build-datasets --version "$DS_VERSION"

echo; echo "Read the datacard:  cat data/datasets/$DS_VERSION/DATACARD.md"
echo "Next: ./experiments/40_train_models.sh"

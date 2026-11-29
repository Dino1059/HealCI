#!/usr/bin/env bash
# Stage 0 - one-time setup: Python virtual environment, HealCI, and (optionally) W&B.
# Safe to re-run. After this, every other stage script works.
#
#   ./experiments/00_setup.sh            # install healci + dev + wandb
#   WANDB=0 ./experiments/00_setup.sh    # skip wandb
. "$(dirname "$0")/lib.sh"

banner "Create the virtual environment (.venv) and install HealCI"
if [ ! -d "$ROOT/.venv" ]; then
  run python3 -m venv "$ROOT/.venv"
fi
PIP="$ROOT/.venv/bin/pip"
run "$PIP" install --upgrade pip

# .[dev] = pytest; .[track] = wandb. Drop ,track if you do not want W&B at all.
if [ "${WANDB:-1}" = "0" ]; then
  run "$PIP" install -e "$ROOT[dev]"
else
  run "$PIP" install -e "$ROOT[dev,track]"
fi

banner "Check the install"
run "$ROOT/.venv/bin/healci" --help >/dev/null && echo "healci CLI OK"
run "$ROOT/.venv/bin/python" -m pytest -q "$ROOT/tests" || echo "(tests reported above)"

if [ "${WANDB:-1}" != "0" ]; then
  banner "Weights & Biases"
  cat <<'EOF'
To record runs to your W&B account, log in once:

    .venv/bin/wandb login            # paste the key from https://wandb.ai/authorize

Prefer not to make an account yet? Run any stage with no login and no network:

    WANDB_MODE=offline ./experiments/40_train_models.sh
    .venv/bin/wandb sync wandb/offline-run-*   # upload later, once you have a login

The W&B project defaults to "healci"; change it with WANDB_PROJECT=... (and
WANDB_ENTITY=... for a team). See experiments/README.md.
EOF
fi
echo; echo "Setup done. Next: ./experiments/10_knowledge_base.sh"

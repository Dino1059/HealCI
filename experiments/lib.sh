#!/usr/bin/env bash
# Shared helpers for the HealCI experiment scripts. Source this at the top of every
# stage script:  . "$(dirname "$0")/lib.sh"
#
# It finds the repo, picks the healci command, and turns a few environment variables
# into the right command-line flags so every stage behaves the same way.
#
# Environment variables you can set (all optional):
#   WANDB=1|0          log this stage to Weights & Biases (default 1 -> --wandb).
#   WANDB_PROJECT=...  W&B project            (default: healci)
#   WANDB_ENTITY=...   W&B team/username      (default: your W&B default)
#   WANDB_MODE=...     online|offline|disabled(default: online; "offline" needs no account)
#   DS_VERSION=v1      dataset version folder under data/datasets/   (default: v1)
#   QUICK=1            tiny/fast settings for a smoke test           (default: 0)
#   DATA_DIR=...       override the data directory (advanced; default: repo data/)
set -euo pipefail

# --- locate the repo (experiments/ lives at the repo root) -----------------------------
EXP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$EXP_DIR/.." && pwd)"
cd "$ROOT"

# --- pick the healci command -----------------------------------------------------------
if [ -x "$ROOT/.venv/bin/healci" ]; then
  HEALCI=("$ROOT/.venv/bin/healci")
elif command -v healci >/dev/null 2>&1; then
  HEALCI=(healci)
else
  HEALCI=(python3 -m healci.cli)
fi

# optional alternate data dir, wired through a throwaway config file
CONFIG_ARGS=()
if [ -n "${DATA_DIR:-}" ]; then
  mkdir -p "$DATA_DIR"
  _cfg="$(mktemp -t healci-cfg.XXXX.yaml)"
  printf 'data_dir: %s\n' "$DATA_DIR" > "$_cfg"
  CONFIG_ARGS=(--config "$_cfg")
fi

# ${arr[@]+"${arr[@]}"} keeps an empty array safe under `set -u` on macOS bash 3.2
healci() { "${HEALCI[@]}" ${CONFIG_ARGS[@]+"${CONFIG_ARGS[@]}"} "$@"; }

# --- Weights & Biases flags ------------------------------------------------------------
export WANDB_PROJECT="${WANDB_PROJECT:-healci}"
[ -n "${WANDB_ENTITY:-}" ] && export WANDB_ENTITY
[ -n "${WANDB_MODE:-}" ]   && export WANDB_MODE
WANDB_FLAG=()
case "${WANDB:-1}" in
  0|no|off|false) WANDB_FLAG=(--no-wandb) ;;
  *)              WANDB_FLAG=(--wandb) ;;
esac

# --- dataset version + quick-mode ------------------------------------------------------
DS_VERSION="${DS_VERSION:-v1}"
QUICK="${QUICK:-0}"

# --- pretty logging --------------------------------------------------------------------
banner() { printf '\n\033[1;34m== %s\033[0m\n' "$*"; }
run()    { printf '\033[2m$ %s\033[0m\n' "$*"; "$@"; }

#!/usr/bin/env bash
# Stage 6 (optional) - prepare the actor fine-tune (M-A). See docs/ACTOR_TRAINING.md.
#
# This exports the actor SFT dataset as prompt/completion JSONL. The LoRA fine-tune itself
# needs mlx-lm (Apple Silicon) or another LoRA trainer and a code model you are licensed to
# use, so it is NOT run here -- the script prints the exact command to run yourself.
#
#   ./experiments/60_actor_sft.sh
. "$(dirname "$0")/lib.sh"

banner "Export the actor SFT dataset -> data/datasets/$DS_VERSION/sft_jsonl/{train,valid,test}.jsonl"
run healci export-sft --version "$DS_VERSION"

banner "Next (run yourself): LoRA fine-tune"
cat <<EOF
The fine-tune needs a trainer and a licensed model; it is not run automatically.
On Apple Silicon with mlx-lm:

    .venv/bin/pip install mlx-lm
    MODEL=<an instruction-tuned code model you may use, MLX format>
    .venv/bin/python -m mlx_lm.lora --model "\$MODEL" --train \\
        --data data/datasets/$DS_VERSION/sft_jsonl \\
        --iters 600 --batch-size 2 --num-layers 8 --learning-rate 1e-5 \\
        --adapter-path data/models/actor/lora-$DS_VERSION

Then serve the adapter behind an Ollama/OpenAI-compatible endpoint, set agents.llm.model,
and compare prompt-only vs fine-tuned with ./experiments/50_run_experiments.sh on held-out
seeds. Adopt the fine-tune only if it beats the prompt-only baseline at equal or lower cost.
EOF

# Example experiment configs

Each file here is a small YAML override merged on top of [`../default.yaml`](../default.yaml).
Use one with `--config`:

```bash
healci --config config/experiments/actor_openai_vllm.yaml lab-run --n 100 --seed 7 --actor openai
```

They are the intended way to **define different actor–critic setups** without editing code:
swap the LLM behind the actor, point at any OpenAI-compatible server, or pin / disable the
trained role-model checkpoints.

| file | what it configures |
|---|---|
| `actor_rules.yaml` | the template-cascade actor — no LLM, no server (a fast, deterministic baseline) |
| `actor_ollama_qwen.yaml` | a local Ollama model as the actor (`--actor ollama`) |
| `actor_openai_vllm.yaml` | **any OpenAI-compatible server** as the actor (`--actor openai`): vLLM, llama.cpp, LM Studio, text-generation-webui, Ollama `/v1`, or a hosted provider |
| `actor_finetuned.yaml` | a fine-tuned actor you trained (docs/ACTOR_TRAINING.md) served behind such an endpoint |
| `models_pinned.yaml` | pin specific trained checkpoints, or turn a role model `off` to use its heuristic |

The actor is chosen by `--actor`; `backend:` in a config is only the default when a command
omits `--actor`. API keys are **never** written in these files — they are read from the
environment variable named by `api_key_env` (default `HEALCI_LLM_API_KEY`).

Copy any of these to make your own, bump the seed, and log the run (`--wandb`). See
[`../../STUDENT_GUIDE.md`](../../STUDENT_GUIDE.md) §6 ("Run more experiments").

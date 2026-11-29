# outputs/

Everything the pipeline **produces** for a human to read. Kept apart from `data/` (the inputs)
so you can delete and regenerate outputs without ever touching the KB, datasets or checkpoints.
The location is `outputs_dir` in `config/default.yaml`.

```
outputs/
  reports/<run>/<target>.{en,vi}.md   owner-facing security reports (English + Vietnamese) + <target>.json counts
  experiments/latest.json             the agent-design comparison (verified-fix rate, Wilson interval, verifier cost)
```

What writes here:

| command | writes |
|---|---|
| `healci scan ...`, `healci scan-zip ...` | `reports/<run>/` |
| `healci experiments` | `experiments/latest.json` |
| `python visualisation/plot_results.py` | PNGs in `visualisation/` (read from here) |

The files shipped in this folder are **examples** from earlier runs, so you can see the format and
open the dashboard before running anything. Re-running the commands above overwrites them.

> Reports describe only what a visitor's browser can observe, and a fix marked "verified" passed in
> **simulation** — it still needs a staging test. The experiment result is on **synthetic** sites.
> See `../docs/EXPERIMENTS.md` and `../docs/ETHICS_AND_SCOPE.md`.

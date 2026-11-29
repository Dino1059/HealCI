# Visualisation

Two ways to see the results, plus the architecture diagrams.

## 1. Live dashboard (interactive)

A read-mostly Flask dashboard over the operational store, the KB, the trained models and the
experiment result. It runs straight from the shipped `data/` + `outputs/`:

```bash
healci serve                 # http://127.0.0.1:8765
```

Tabs: scan runs & findings, agent/model inventory (with each model's metrics vs baseline),
the actor–critic outcome breakdown, and the agent-design comparison. The code is
[`../code/healci/dashboard/`](../code/healci/dashboard/) (`app.py` + `static/`).

## 2. Static charts (no server)

For slides and the thesis — PNGs generated from the same files the dashboard reads:

```bash
pip install -e '.[viz]'                 # one-time: installs matplotlib
python visualisation/plot_results.py    # writes the PNGs below
```

| file | from | shows |
|---|---|---|
| `agent_designs.png` | `outputs/experiments/latest.json` | verified-fix rate per design (95% Wilson) + verifier cost |
| `model_metrics.png` | `data/models/*/metrics.json` | each role model's headline metric vs its baseline |

Both carry the honesty caveat (synthetic vs real data) on the figure itself. Re-run
`healci experiments` / `healci train` and re-run the script to refresh them.

## 3. Architecture diagrams

`figures/` holds the method diagrams used in the thesis (SVG + PDF):

* `model_roles.*` — the five role agents and the data/verifier flow.
* `model_actor.*` — the actor–critic loop (sample n → critic ranks → verify top-1 → critique → retry).

The Mermaid source for the pipeline and loop diagrams is inline in
[`../docs/ARCHITECTURE.md`](../docs/ARCHITECTURE.md).

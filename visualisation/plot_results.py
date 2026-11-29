#!/usr/bin/env python3
"""Static charts of the HealCI results — no server needed.

Reads what the pipeline already wrote:
  * outputs/experiments/latest.json        the agent-design comparison
  * data/models/<name>/LATEST + metrics.json   the trained role models

and writes PNGs next to this script:
  * agent_designs.png   verified-fix rate per design (95% Wilson), with verifier cost
  * model_metrics.png   each role model's headline metric vs its baseline

Usage:
    pip install -e '.[viz]'            # installs matplotlib
    python visualisation/plot_results.py
    python visualisation/plot_results.py --show      # also open a window

This is the offline companion to the live dashboard (`healci serve`). See visualisation/README.md.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = Path(__file__).resolve().parent

# Okabe-Ito colourblind-safe palette.
BLUE, ORANGE, GREEN, GREY = "#0072B2", "#E69F00", "#009E73", "#999999"


def _need_matplotlib():
    try:
        import matplotlib  # noqa: F401
    except ImportError:
        sys.exit("matplotlib is not installed. Run:  pip install -e '.[viz]'   (or: pip install matplotlib)")


def plot_agent_designs(out: Path):
    import matplotlib.pyplot as plt

    f = ROOT / "outputs" / "experiments" / "latest.json"
    if not f.exists():
        print(f"skip agent_designs: {f} not found (run `healci experiments` first)")
        return
    res = json.loads(f.read_text())
    designs = res.get("designs", [])
    if not designs:
        print("skip agent_designs: no designs in latest.json")
        return
    # short labels so the x-axis stays readable
    names = [d["name"].split(" (")[0].replace(", no critic", "\n(no critic)") for d in designs]
    rate = [100 * d["rate"] for d in designs]
    lo = [100 * (d["rate"] - d["lo"]) for d in designs]
    hi = [100 * (d["hi"] - d["rate"]) for d in designs]
    calls = [d["calls"] for d in designs]

    fig, ax1 = plt.subplots(figsize=(10, 5.5))
    x = range(len(designs))
    bars = ax1.bar(x, rate, yerr=[lo, hi], capsize=4, color=BLUE, width=0.6, label="verified-fix rate")
    ax1.set_ylabel("Verified-fix rate (%)  [95% Wilson]", color=BLUE)
    ax1.tick_params(axis="y", labelcolor=BLUE)
    ax1.set_ylim(0, 100)
    ax1.set_xticks(list(x))
    ax1.set_xticklabels(names, rotation=20, ha="right", fontsize=8)
    for b, r in zip(bars, rate):
        ax1.text(b.get_x() + b.get_width() / 2, r + 2, f"{r:.0f}%", ha="center", fontsize=8, color=BLUE)

    ax2 = ax1.twinx()                       # cost on a second axis — a win that costs more is not a win
    ax2.plot(list(x), calls, "o-", color=ORANGE, label="verifier stages / finding")
    ax2.set_ylabel("Verifier stages per finding", color=ORANGE)
    ax2.tick_params(axis="y", labelcolor=ORANGE)
    ax2.set_ylim(0, max(calls) * 1.4 if calls else 1)

    plt.title(f"Agent designs on {res.get('n_sites','?')} held-out synthetic sites (seed {res.get('seed','?')})")
    fig.text(0.5, 0.005, "Synthetic sites + sampling actor — proves the mechanism, not real-world transfer.",
             ha="center", fontsize=7, color=GREY)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    p = out / "agent_designs.png"
    fig.savefig(p, dpi=150)
    print("wrote", p)


def plot_model_metrics(out: Path):
    import matplotlib.pyplot as plt

    # (role, metrics.json key for the model, key for the baseline, pretty metric name)
    specs = [
        ("severity", ("test", "qwk"), ("baseline_cwe", "qwk"), "QWK"),
        ("exploit", ("test", "auroc"), ("baseline_cvss_only", "auroc"), "AUROC"),
        ("validator", ("comp_vuln", "model", "auroc"), ("comp_vuln", "heuristic", "auroc"), "AUROC (COMP-VULN)"),
        ("critic", ("selection", "top1_verified_rate"), ("selection", "random_pick_verified_rate"), "top-1 verified"),
    ]

    def dig(d, path):
        for k in path:
            if not isinstance(d, dict) or k not in d:
                return None
            d = d[k]
        return d if isinstance(d, (int, float)) else None

    labels, model_v, base_v = [], [], []
    for name, mkey, bkey, metric in specs:
        latest = ROOT / "data" / "models" / name / "LATEST"
        if not latest.exists():
            continue
        mp = ROOT / "data" / "models" / name / latest.read_text().strip() / "metrics.json"
        if not mp.exists():
            continue
        m = json.loads(mp.read_text())
        mv, bv = dig(m, mkey), dig(m, bkey)
        if mv is None:
            continue
        labels.append(f"{name}\n({metric})")
        model_v.append(mv)
        base_v.append(bv if bv is not None else 0.0)

    if not labels:
        print("skip model_metrics: no trained models with metrics found")
        return
    import numpy as np

    x = np.arange(len(labels))
    w = 0.38
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar(x - w / 2, model_v, w, color=GREEN, label="trained model")
    ax.bar(x + w / 2, base_v, w, color=GREY, label="baseline")
    for i, (mv, bv) in enumerate(zip(model_v, base_v)):
        ax.text(i - w / 2, mv + 0.01, f"{mv:.2f}", ha="center", fontsize=8)
        ax.text(i + w / 2, bv + 0.01, f"{bv:.2f}", ha="center", fontsize=8, color="#555")
    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=8)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Metric (higher is better)")
    ax.set_title("Role models vs their baselines (held-out test)")
    ax.legend()
    fig.text(0.5, 0.005, "severity/exploit: real public data (temporal split). validator/critic: SYNTHETIC lab data.",
             ha="center", fontsize=7, color=GREY)
    fig.tight_layout(rect=(0, 0.03, 1, 1))
    p = out / "model_metrics.png"
    fig.savefig(p, dpi=150)
    print("wrote", p)


def main() -> int:
    ap = argparse.ArgumentParser(description="Static charts of the HealCI results.")
    ap.add_argument("--show", action="store_true", help="also open the charts in a window")
    args = ap.parse_args()
    _need_matplotlib()
    plot_agent_designs(HERE)
    plot_model_metrics(HERE)
    if args.show:
        import matplotlib.pyplot as plt
        plt.show()
    return 0


if __name__ == "__main__":
    sys.exit(main())

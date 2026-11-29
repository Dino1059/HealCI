"""Sub-commands added as modules are built (kept separate so cli.py stays small)."""
from __future__ import annotations

import json
from pathlib import Path

from .config import PROJECT_ROOT


def _latest_snapshot(cfg) -> str:
    snaps = sorted(p.name for p in (cfg.data_dir / "raw" / "kev").glob("kb-*"))
    if not snaps:
        raise SystemExit("no KB snapshot collected yet: run `healci kb-collect` first")
    return snaps[-1]


def _store(cfg):
    from .store import Store

    return Store(cfg.data_dir / "healci.sqlite")


def _scratch_store(cfg):
    from .store import Store

    return Store(cfg.data_dir / "scratch" / "healci.sqlite")


def cmd_migrate_store(args, cfg) -> int:
    from .migrate import migrate

    src = Path(args.src) if args.src else cfg.data_dir / "healci.sqlite"
    stats = migrate(src, Path(args.dst), [r for r in (args.runs or "").split(",") if r] or None)
    print(json.dumps(stats, indent=1))
    return 0


def cmd_kb_build(args, cfg) -> int:
    from .kb.build import build_kb

    snap = args.snapshot or _latest_snapshot(cfg)
    build_kb(cfg.data_dir, snap, cfg.get("kb.t0_cutoff"), cfg.get("kb.osv_ecosystems"))
    return 0


def cmd_schemas(args, cfg) -> int:
    from .schemas import export_schemas

    for p in export_schemas(PROJECT_ROOT / "schemas"):
        print(p.relative_to(PROJECT_ROOT))
    return 0


def _wandb_flag(args) -> bool | None:
    """--wandb -> True, --no-wandb -> False, neither given -> None (fall back to env/config)."""
    return getattr(args, "wandb", None)


def cmd_lab_run(args, cfg) -> int:
    from . import pipeline
    from . import tracking
    from .agents.orchestrator import Budget

    # --scratch: evaluation / demo runs go to a throwaway store, so they never reach build-datasets
    store = _scratch_store(cfg) if args.scratch else _store(cfg)
    b = Budget(max_rounds=args.rounds, n_candidates=args.cands, tau=args.tau, use_critic=not args.no_critic, shadow_verify=args.shadow)
    run_cfg = {"job": "lab-run", "n": args.n, "seed": args.seed, "actor": args.actor, "p_flaw": args.p_flaw,
               "rounds": args.rounds, "cands": args.cands, "tau": args.tau, "use_critic": not args.no_critic,
               "use_models": not args.no_models, "shadow": args.shadow, "tag": args.tag}
    tr = tracking.start(cfg, "lab-run", config=run_cfg, name=getattr(args, "wandb_run", None) or f"lab-{args.tag}-s{args.seed}-n{args.n}",
                        enabled=_wandb_flag(args), tags=["lab-run", args.tag])
    r = pipeline.run_lab(cfg, store, args.n, args.seed, args.actor, args.p_flaw, b, use_models=not args.no_models, tag=args.tag,
                         progress=lambda i, n: print(f"  {i}/{n} sites", flush=True))
    summary = {k: v for k, v in r.items() if k not in ("results", "profiles")}
    print(json.dumps(summary, indent=1))
    tr.summary(summary)
    tr.finish()
    return 0


def cmd_datasets(args, cfg) -> int:
    from .kb.query import KB
    from .models import datasets as D
    from . import pipeline

    out = cfg.data_dir / "datasets" / args.version
    out.mkdir(parents=True, exist_ok=True)
    kbp = pipeline.latest_kb_path(cfg)
    t0 = args.t0 or cfg.get("kb.t0_cutoff")
    val_start = args.val_start or "2024-07-01"
    cards = []
    if kbp:
        cards.append(D.build_severity(kbp, out, t0, val_start))
        cards.append(D.build_exploit(kbp, out, t0, val_start))
    store = _store(cfg)
    truth: dict = {}
    for p in (cfg.data_dir / "lab_truth").glob("*.json"):
        truth[p.stem] = json.loads(p.read_text())
    if store.rows("SELECT COUNT(*) n FROM findings")[0]["n"]:
        cards.append(D.build_validator(store, truth, out))
        cards.append(D.build_critic(store, out))
        cards.append(D.build_actor_sft(store, out))
    D.write_datacard(out, cards, KB(kbp).meta if kbp else None)
    for c in cards:
        print(c["name"], {k: v["n"] for k, v in c["files"].items()})
    return 0


def cmd_train(args, cfg) -> int:
    from .models import train as T
    from . import tracking

    ds = cfg.data_dir / "datasets" / args.version
    names = args.models.split(",")
    tr = tracking.start(cfg, "train", config={"job": "train", "version": args.version, "models": names},
                        name=getattr(args, "wandb_run", None) or f"train-{args.version}", enabled=_wandb_flag(args),
                        tags=["train", args.version])
    # one headline metric per model, so a sweep over versions/seeds is comparable at a glance
    headline = {"severity": "test/qwk", "exploit": "test/auroc",
                "validator": "comp_vuln/model/auroc", "critic": "test/auroc"}
    for name in names:
        fn = {"severity": T.train_severity, "exploit": T.train_exploit, "validator": T.train_validator, "critic": T.train_critic}[name]
        res = fn(cfg, ds)
        print(f"== {name}")
        print(json.dumps({k: v for k, v in res.items() if k not in ("confusion",)}, indent=1, default=float)[:1800])
        tr.log({name: res})
        flat = tracking.flatten(res, name)
        key = f"{name}/{headline[name]}"
        if key in flat:
            tr.summary({f"headline/{name}": flat[key]})
    tr.finish()
    return 0


def cmd_scan(args, cfg) -> int:
    from . import pipeline
    from .agents.reporter import write_reports
    from .scan.scope import load_targets_csv, load_targets_yaml

    targets, bad = [], []
    for f in args.targets:
        p = Path(f)
        if p.suffix in (".yaml", ".yml"):
            targets += load_targets_yaml(p)
        else:
            ok, b = load_targets_csv(p)
            targets += ok
            bad += b
    if args.only:
        targets = [t for t in targets if args.only in t["host"]]
    for b in bad:
        print("registry:", b)
    if not targets:
        print("no targets selected")
        return 1
    store = _store(cfg)
    run = pipeline.scan_and_heal(cfg, store, targets, args.profile, args.actor, heal=not args.no_heal)
    print(json.dumps({k: v for k, v in run.items()}, indent=1, default=str)[:1500])
    paths = write_reports(store, cfg, run["run_id"])
    print(f"{len(paths)} report files in {cfg.outputs_dir / 'reports' / run['run_id']}")
    return 0


def cmd_scan_zip(args, cfg) -> int:
    from . import pipeline
    from .agents.reporter import write_reports

    store = _store(cfg)
    run = pipeline.scan_capture(cfg, store, args.zip, args.profile, args.actor, heal=not args.no_heal)
    print(json.dumps({k: v for k, v in run.items()}, indent=1, default=str)[:1500])
    paths = write_reports(store, cfg, run["run_id"])
    print(f"{len(paths)} report files in {cfg.outputs_dir / 'reports' / run['run_id']}")
    return 0


def cmd_export_sft(args, cfg) -> int:
    """Write ds_actor_sft as plain JSONL in the prompt/completion format used by MLX-LM and most LoRA trainers."""
    from .models import datasets as D
    from .util import write_jsonl

    ds = cfg.data_dir / "datasets" / args.version
    out = ds / "sft_jsonl"
    for split, name in (("train", "train"), ("val", "valid"), ("test", "test")):
        rows = [{"prompt": r["prompt"], "completion": r["completion"]} for r in D.load(ds, "actor_sft", split)]
        print(name, write_jsonl(out / f"{name}.jsonl", rows))
    print("wrote", out)
    return 0


def cmd_serve(args, cfg) -> int:
    from .dashboard.app import create_app

    app = create_app(cfg)
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
    return 0


def cmd_experiments(args, cfg) -> int:
    from .experiments import run_experiments
    from . import tracking

    tr = tracking.start(cfg, "experiments", config={"job": "experiments", "n": args.n, "seed": args.seed},
                        name=getattr(args, "wandb_run", None) or f"experiments-s{args.seed}-n{args.n}",
                        enabled=_wandb_flag(args), tags=["experiments"])
    res = run_experiments(cfg, _store(cfg), n=args.n, seed=args.seed)
    designs = res.get("designs", [])
    # a bar-chart-friendly table and one logged step per design (x = design index)
    tr.table("agent_designs", ["design", "n", "verified", "rate", "wilson_lo", "wilson_hi", "verifier_calls", "candidates"],
             [[d["name"], d["n"], d["ok"], d["rate"], d["lo"], d["hi"], d["calls"], d["cands"]] for d in designs])
    for i, d in enumerate(designs):
        tr.log({"design_index": i, "design": d["name"], "verified_rate": d["rate"],
                "wilson_lo": d["lo"], "wilson_hi": d["hi"], "verifier_calls": d["calls"], "candidates": d["cands"]}, step=i)
    if designs:
        best = max(designs, key=lambda d: d["rate"])
        tr.summary({"best/design": best["name"], "best/verified_rate": best["rate"]})
    tr.finish()
    return 0


def cmd_models(args, cfg) -> int:
    """Show the trained checkpoints HealCI will load, and the configured LLM actor. Handy to confirm
    the platform can run from local checkpoints alone, and to see which versions you can pin in
    config via agents.models.<name>. Nothing is trained or downloaded."""
    from .models.zoo import available_versions, load_model, model_inventory

    roles = {"severity", "exploit", "validator", "critic"}
    print(f"Checkpoints under {cfg.data_dir / 'models'} :")
    inv = model_inventory(cfg.data_dir)
    if not inv:
        print("  (none found — run `healci train`, or copy a data/models/ folder)")
    for m in inv:
        sel = cfg.get(f"agents.models.{m['name']}", "latest")
        active = m["name"] in roles and load_model(cfg.data_dir, m["name"]) is not None
        gate = "" if m["name"] not in roles else ("  [active]" if active else "  [below baseline -> heuristic]")
        print(f"  {m['name']:10s} LATEST={m['version']}  config={sel}{gate}")
        vers = available_versions(cfg.data_dir, m["name"])
        if len(vers) > 1:
            print(f"             available versions: {', '.join(vers)}")
    c = cfg.get("agents.llm") or {}
    print("\nLLM actor (agents.llm):")
    print(f"  model             = {c.get('model')}")
    print(f"  ollama_url        = {c.get('ollama_url')}")
    print(f"  openai_base_url   = {c.get('openai_base_url')}")
    print(f"  api_key_env       = {c.get('api_key_env')}  (key read from this environment variable, never YAML)")
    print("\nPick the actor with `--actor rules|sampler|ollama|openai`, or a config in config/experiments/.")
    print("Pin a trained model with agents.models.<name>: latest | <version> | off.")
    return 0


def _add_wandb_args(p) -> None:
    """Shared W&B flags. Default is None so env (HEALCI_WANDB) / config decide; --no-wandb forces off."""
    g = p.add_mutually_exclusive_group()
    g.add_argument("--wandb", dest="wandb", action="store_true", default=None, help="log this run to Weights & Biases")
    g.add_argument("--no-wandb", dest="wandb", action="store_false", help="never log to W&B (overrides HEALCI_WANDB/config)")
    p.add_argument("--wandb-run", help="W&B run name (default is auto from the arguments)")


def register(sub) -> None:
    b = sub.add_parser("kb-build", help="normalise raw KB files into data/kb/<snapshot>/kb.sqlite")
    b.add_argument("--snapshot")
    b.set_defaults(fn=cmd_kb_build)

    s = sub.add_parser("schemas-export", help="write JSON Schema files to schemas/")
    s.set_defaults(fn=cmd_schemas)

    r = sub.add_parser("lab-run", help="generate synthetic SME sites, scan them and run the multi-agent loop (data_origin=lab_synthetic)")
    r.add_argument("--n", type=int, default=100)
    r.add_argument("--seed", type=int, default=1)
    r.add_argument("--actor", choices=["rules", "sampler", "ollama", "openai"], default="sampler")
    r.add_argument("--p-flaw", type=float, default=0.5, help="sampler: probability of drawing a flawed variant")
    r.add_argument("--rounds", type=int, default=3)
    r.add_argument("--cands", type=int, default=4)
    r.add_argument("--tau", type=float, default=0.5)
    r.add_argument("--no-critic", action="store_true")
    r.add_argument("--no-models", action="store_true", help="ignore trained models (heuristic validator, uninformative critic)")
    r.add_argument("--shadow", action="store_true", help="verify every candidate (labels for critic training)")
    r.add_argument("--tag", default="lab")
    r.add_argument("--scratch", action="store_true", help="write to data/scratch/healci.sqlite instead of the main store (evaluation and demo runs)")
    _add_wandb_args(r)
    r.set_defaults(fn=cmd_lab_run)

    m = sub.add_parser("migrate-store", help="copy a store into the content-keyed layout (records stored once, runs linked to them)")
    m.add_argument("--src", help="old store (default: <data_dir>/healci.sqlite); opened read-only")
    m.add_argument("--dst", required=True, help="new store file to create")
    m.add_argument("--runs", help="comma-separated run ids to keep (default: all)")
    m.set_defaults(fn=cmd_migrate_store)

    d = sub.add_parser("build-datasets", help="build versioned, split, schema-validated datasets with a datacard")
    d.add_argument("--version", default="v1")
    d.add_argument("--t0")
    d.add_argument("--val-start")
    d.set_defaults(fn=cmd_datasets)

    t = sub.add_parser("train", help="train role models and evaluate them against baselines")
    t.add_argument("--version", default="v1")
    t.add_argument("--models", default="severity,exploit,validator,critic")
    _add_wandb_args(t)
    t.set_defaults(fn=cmd_train)

    sc = sub.add_parser("scan", help="scan registry targets (guarded) and run the agents; writes en/vi reports")
    sc.add_argument("targets", nargs="+", help="YAML (lab) or CSV (SME registry) files")
    sc.add_argument("--profile", choices=["passive", "active_light"], default="passive")
    sc.add_argument("--only", help="only hosts containing this text")
    sc.add_argument("--actor", choices=["rules", "ollama", "openai"], default="rules")
    sc.add_argument("--no-heal", action="store_true")
    sc.set_defaults(fn=cmd_scan)

    sz = sub.add_parser("scan-zip", help="manual offline scan of a capture bundle (.zip) with the trained models; writes en/vi reports")
    sz.add_argument("zip", help="path to a capture bundle (.zip) — see docs/MANUAL_SCAN.md")
    sz.add_argument("--profile", choices=["passive", "active_light"], default="active_light")
    sz.add_argument("--actor", choices=["rules", "ollama", "openai"], default="rules")
    sz.add_argument("--no-heal", action="store_true")
    sz.set_defaults(fn=cmd_scan_zip)

    es = sub.add_parser("export-sft", help="export the actor SFT dataset as prompt/completion JSONL for LoRA fine-tuning")
    es.add_argument("--version", default="v1")
    es.set_defaults(fn=cmd_export_sft)

    sv = sub.add_parser("serve", help="run the monitoring dashboard")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8765)
    sv.set_defaults(fn=cmd_serve)

    ex = sub.add_parser("experiments", help="run the evaluation experiments on held-out synthetic sites")
    ex.add_argument("--n", type=int, default=150)
    ex.add_argument("--seed", type=int, default=900)
    _add_wandb_args(ex)
    ex.set_defaults(fn=cmd_experiments)

    mm = sub.add_parser("models", help="list trained checkpoints and the configured actor (nothing is trained or downloaded)")
    mm.set_defaults(fn=cmd_models)

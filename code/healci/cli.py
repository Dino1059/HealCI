"""Command line entry point. Sub-commands are registered by the modules that own them."""
from __future__ import annotations

import argparse
import sys

from .config import load_config


def cmd_kb_collect(args, cfg) -> int:
    from .kb import collect as C

    data = cfg.data_dir
    snap = args.snapshot or C.snapshot_id()
    srcs = [s.strip() for s in args.sources.split(",")]
    print(f"snapshot {snap} -> {data}/raw/*/{snap}")
    if "kev" in srcs:
        C.collect_kev(data, snap)
    if "epss" in srcs:
        C.collect_epss(data, snap)
    if "cwe" in srcs:
        C.collect_cwe(data, snap)
    if "osv" in srcs:
        C.collect_osv(data, snap, cfg.get("kb.osv_ecosystems"))
    if "nvd" in srcs:
        r = C.collect_nvd(data, snap, cfg.get("kb.nvd_since"), max_pages=args.max_pages)
        print("nvd:", r)
    return 0


COMMANDS = {}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="healci")
    p.add_argument("--config", help="YAML overriding config/default.yaml")
    sub = p.add_subparsers(dest="cmd", required=True)

    kb = sub.add_parser("kb-collect", help="download raw knowledge-base sources")
    kb.add_argument("--snapshot", help="snapshot id (default kb-YYYYMMDD of today)")
    kb.add_argument("--sources", default="kev,epss,cwe,osv,nvd")
    kb.add_argument("--max-pages", type=int, default=None, help="stop NVD after N pages (testing)")
    kb.set_defaults(fn=cmd_kb_collect)

    from . import cli_ext  # noqa: F401  (registers further sub-commands)
    cli_ext.register(sub)

    args = p.parse_args(argv)
    return args.fn(args, load_config(args.config))


if __name__ == "__main__":
    sys.exit(main())

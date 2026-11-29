"""Configuration loading. Plain YAML, merged over the packaged defaults."""
from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG = PROJECT_ROOT / "config" / "default.yaml"


def _merge(a: dict, b: dict) -> dict:
    out = copy.deepcopy(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


class Config:
    def __init__(self, raw: dict):
        self.raw = raw

    def get(self, dotted: str, default: Any = None) -> Any:
        cur: Any = self.raw
        for part in dotted.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return default
            cur = cur[part]
        return cur

    @property
    def data_dir(self) -> Path:
        d = Path(self.raw.get("data_dir", "data"))
        return d if d.is_absolute() else PROJECT_ROOT / d

    @property
    def outputs_dir(self) -> Path:
        """Where human-facing results go (reports, the experiment comparison). Separate from
        data_dir so inputs (KB, datasets, checkpoints) and outputs (reports, plots) never mix."""
        d = Path(self.raw.get("outputs_dir", "outputs"))
        return d if d.is_absolute() else PROJECT_ROOT / d


def load_config(path: str | os.PathLike | None = None) -> Config:
    raw = yaml.safe_load(DEFAULT_CONFIG.read_text()) or {}
    override = path or os.environ.get("HEALCI_CONFIG")
    if override:
        raw = _merge(raw, yaml.safe_load(Path(override).read_text()) or {})
    return Config(raw)

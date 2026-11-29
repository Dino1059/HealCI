"""Optional experiment tracking with Weights & Biases (W&B).

Nothing here is a hard dependency. If ``wandb`` is not installed, or tracking is
switched off, every call is a safe no-op and the run proceeds exactly as before.
This is what lets the existing tests and the offline workflow keep working while a
student who wants dashboards just installs ``wandb`` and flips one switch.

Turn tracking on in any of these ways (checked in this order):

1. a ``--wandb`` flag on the ``train`` / ``experiments`` / ``lab-run`` commands,
2. the environment variable ``HEALCI_WANDB=1`` (``--no-wandb`` always wins over it),
3. ``wandb.enabled: true`` in ``config/default.yaml`` (or your ``--config`` file).

Where the run is sent is read from the environment first, then the config:

* ``WANDB_PROJECT``  / ``wandb.project``   (default ``healci``)
* ``WANDB_ENTITY``   / ``wandb.entity``    (your W&B team or username; blank = default)
* ``WANDB_MODE``     / ``wandb.mode``      (``online`` | ``offline`` | ``disabled``)

``WANDB_MODE=offline`` records everything to ``./wandb`` with no account and no
network, which is the easiest way to try it. ``wandb login`` once for online runs.
"""
from __future__ import annotations

import os
from typing import Any, Iterable

Number = (int, float, bool)


def _truthy(v: str | None) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on") if v is not None else False


def flatten(d: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten a nested metrics dict to ``{"a/b/c": scalar}`` for W&B.

    Only scalars survive (numbers and short strings); lists and nested dicts are
    walked, everything else is dropped. Keys are joined with ``/`` so W&B groups them.
    """
    out: dict[str, Any] = {}
    if isinstance(d, dict):
        for k, v in d.items():
            out.update(flatten(v, f"{prefix}/{k}" if prefix else str(k)))
    elif isinstance(d, (list, tuple)):
        for i, v in enumerate(d):
            out.update(flatten(v, f"{prefix}/{i}"))
    elif isinstance(d, Number):
        out[prefix] = d
    elif isinstance(d, str) and len(d) <= 128:
        out[prefix] = d
    return out


class Tracker:
    """A thin, crash-proof handle around a W&B run (or nothing at all)."""

    def __init__(self, run=None, wandb_mod=None):
        self._run = run
        self._wandb = wandb_mod

    @property
    def enabled(self) -> bool:
        return self._run is not None

    def log(self, data: dict, step: int | None = None) -> None:
        if not self.enabled:
            return
        try:
            self._run.log(flatten(data), step=step)
        except Exception as e:  # tracking must never break a run
            print(f"[wandb] log failed (ignored): {e}")

    def summary(self, data: dict) -> None:
        """Set run-level summary values (the headline numbers on the run page)."""
        if not self.enabled:
            return
        try:
            for k, v in flatten(data).items():
                self._run.summary[k] = v
        except Exception as e:
            print(f"[wandb] summary failed (ignored): {e}")

    def table(self, name: str, columns: list[str], rows: Iterable[list]) -> None:
        if not self.enabled:
            return
        try:
            t = self._wandb.Table(columns=columns, data=[list(r) for r in rows])
            self._run.log({name: t})
        except Exception as e:
            print(f"[wandb] table failed (ignored): {e}")

    def finish(self) -> None:
        if not self.enabled:
            return
        try:
            self._run.finish()
        except Exception as e:
            print(f"[wandb] finish failed (ignored): {e}")

    # support `with start(...) as tracker:`
    def __enter__(self) -> "Tracker":
        return self

    def __exit__(self, *exc) -> None:
        self.finish()


def _decide_enabled(cfg, flag: bool | None) -> bool:
    if flag is not None:
        return flag  # explicit --wandb / --no-wandb wins
    if "HEALCI_WANDB" in os.environ:
        return _truthy(os.environ.get("HEALCI_WANDB"))
    return bool(cfg.get("wandb.enabled", False)) if cfg is not None else False


def start(cfg, job: str, config: dict | None = None, name: str | None = None,
          enabled: bool | None = None, tags: list[str] | None = None) -> Tracker:
    """Open a W&B run for ``job`` (``train`` / ``experiments`` / ``lab-run``).

    Returns a disabled :class:`Tracker` -- never raises -- when tracking is off or
    ``wandb`` is missing, so callers can log unconditionally.
    """
    if not _decide_enabled(cfg, enabled):
        return Tracker()
    try:
        import wandb
    except Exception:
        print("[wandb] tracking requested but the 'wandb' package is not installed; "
              "run `pip install wandb` (or `pip install -e '.[track]'`). Continuing without it.")
        return Tracker()

    def _cfgget(key, default):
        return cfg.get(key, default) if cfg is not None else default

    project = os.environ.get("WANDB_PROJECT") or _cfgget("wandb.project", "healci")
    entity = os.environ.get("WANDB_ENTITY") or _cfgget("wandb.entity", "") or None
    mode = os.environ.get("WANDB_MODE") or _cfgget("wandb.mode", "online")
    try:
        run = wandb.init(project=project, entity=entity, mode=mode, name=name,
                         job_type=job, group=job, tags=tags, config=config or {}, reinit=True)
        print(f"[wandb] run '{run.name}' -> {getattr(run, 'url', None) or f'{project} ({mode})'}")
        return Tracker(run, wandb)
    except Exception as e:
        print(f"[wandb] could not start a run ({e}); continuing without tracking.")
        return Tracker()

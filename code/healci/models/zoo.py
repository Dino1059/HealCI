"""Model persistence and thin wrappers. Models live in data/models/<name>/<version>/."""
from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression

from ..util import utcnow


class DictClassifier:
    """DictVectorizer + gradient-boosted trees + Platt scaling fitted on a held-out split."""

    def __init__(self, seed: int = 0):
        self.vec = DictVectorizer(sparse=False)
        self.est = HistGradientBoostingClassifier(max_depth=6, learning_rate=0.08, max_iter=250, l2_regularization=1.0,
                                                  random_state=seed, early_stopping=False)
        self.platt: LogisticRegression | None = None

    def fit(self, X: list[dict], y: list[int]) -> "DictClassifier":
        self.est.fit(self.vec.fit_transform(X), np.asarray(y))
        return self

    def calibrate(self, X: list[dict], y: list[int]) -> "DictClassifier":
        if len(set(y)) < 2:
            return self
        z = self._logit(self.est.predict_proba(self.vec.transform(X))[:, 1])
        self.platt = LogisticRegression(C=100.0).fit(z.reshape(-1, 1), np.asarray(y))
        return self

    @staticmethod
    def _logit(p: np.ndarray) -> np.ndarray:
        p = np.clip(p, 1e-4, 1 - 1e-4)
        return np.log(p / (1 - p))

    def proba_many(self, X: list[dict]) -> np.ndarray:
        if not X:
            return np.zeros(0)
        p = self.est.predict_proba(self.vec.transform(X))
        p = p[:, 1] if p.shape[1] > 1 else np.zeros(len(X))
        if self.platt is not None:
            p = self.platt.predict_proba(self._logit(p).reshape(-1, 1))[:, 1]
        return p

    def proba(self, x: dict) -> float:
        return float(self.proba_many([x])[0])


def save_model(data_dir: Path, name: str, model, metrics: dict, card: str) -> Path:
    version = utcnow().replace(":", "").replace("-", "").replace("+0000", "")[:15]
    d = data_dir / "models" / name / version
    d.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, d / "model.joblib", compress=3)
    (d / "metrics.json").write_text(json.dumps(metrics, indent=1, sort_keys=True, default=float))
    (d / "card.md").write_text(card)
    (data_dir / "models" / name / "LATEST").write_text(version)
    return d


GATES = {"severity": "beats_baselines", "exploit": "beats_cvss_baseline", "validator": "beats_heuristic_on_comp_vuln",
         "critic": "beats_random_selection"}


def load_model(data_dir: Path, name: str, gated: bool = True):
    """Latest model, or None. With gated=True a model that did not beat its baseline on held-out data is NOT returned:
    the agents then fall back to the documented heuristic instead of trusting a worse model."""
    p = data_dir / "models" / name / "LATEST"
    if not p.exists():
        return None
    d = data_dir / "models" / name / p.read_text().strip()
    if gated and name in GATES:
        mp = d / "metrics.json"
        if not mp.exists() or not json.loads(mp.read_text()).get(GATES[name], False):
            return None
    return joblib.load(d / "model.joblib")


def load_model_version(data_dir: Path, name: str, version: str):
    """A specific checkpoint under data/models/<name>/<version>/, or None if it is missing.
    The baseline gate is skipped on purpose: pinning a version in config is an explicit choice
    to use that exact model (e.g. to reproduce a result or compare two trained critics)."""
    p = data_dir / "models" / name / str(version).strip() / "model.joblib"
    return joblib.load(p) if p.exists() else None


def available_versions(data_dir: Path, name: str) -> list[str]:
    """Every trained checkpoint of a role model, oldest first (the folder names are timestamps)."""
    d = data_dir / "models" / name
    return sorted(c.name for c in d.glob("*/") if (c / "model.joblib").exists()) if d.exists() else []


def model_inventory(data_dir: Path) -> list[dict]:
    out = []
    for p in sorted((data_dir / "models").glob("*/LATEST")):
        name, ver = p.parent.name, p.read_text().strip()
        mp = p.parent / ver / "metrics.json"
        out.append({"name": name, "version": ver, "metrics": json.loads(mp.read_text()) if mp.exists() else {}})
    return out

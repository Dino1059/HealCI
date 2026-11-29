"""Training and evaluation of the role models (WP2). Every model is compared with a documented baseline and saved
with metrics and a model card. A model is only used by the agents if it beats that baseline on held-out data."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.feature_extraction import DictVectorizer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score

from ..util import utcnow
from . import datasets as D
from .severity_model import BANDS, CweBaseline, SeverityModel, metrics as sev_metrics
from .zoo import DictClassifier, save_model


def ece(y: np.ndarray, p: np.ndarray, bins: int = 10) -> float:
    edges = np.linspace(0, 1, bins + 1)
    tot = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (p >= lo) & (p < hi if hi < 1 else p <= hi)
        if m.any():
            tot += m.mean() * abs(y[m].mean() - p[m].mean())
    return float(tot)


def _cls_metrics(y, p) -> dict:
    y, p = np.asarray(y), np.asarray(p)
    out = {"n": int(len(y)), "positives": int(y.sum()), "ece": ece(y, p)}
    if 0 < y.sum() < len(y):
        out.update(auroc=float(roc_auc_score(y, p)), average_precision=float(average_precision_score(y, p)))
    return out


# --- severity ---------------------------------------------------------------------------

def train_severity(cfg, ds: Path) -> dict:
    tr, va, te = (D.load(ds, "severity", s) for s in ("train", "val", "test"))
    cols = lambda rs: ([r["text"] for r in rs], [r["cwe"] for r in rs], [r["label"] for r in rs])  # noqa: E731
    (Xt, Ct, yt), (Xv, Cv, yv), (Xe, Ce, ye) = cols(tr), cols(va), cols(te)
    best, best_a = None, None
    for a in (1e-6, 5e-6, 2e-5):
        m = SeverityModel(a).fit(Xt, Ct, yt)
        pv = m.predict_many(Xv, Cv)[0]
        k = sev_metrics(yv, pv)["qwk"]
        if best is None or k > best[0]:
            best, best_a = (k, m), a
    model = best[1]
    pe = model.predict_many(Xe, Ce)[0]
    maj = Counter(yt).most_common(1)[0][0]
    cw = CweBaseline().fit(Ct, yt)
    res = {"alpha": best_a, "val_qwk": best[0], "test": sev_metrics(ye, pe),
           "baseline_majority": sev_metrics(ye, [maj] * len(ye)), "baseline_cwe": sev_metrics(ye, cw.predict(Ce)),
           "test_by_label_source": {}}
    for src in ("nvd", "cna"):
        idx = [i for i, r in enumerate(te) if r["label_source"] == src]
        if len(idx) > 20:
            res["test_by_label_source"][src] = sev_metrics([ye[i] for i in idx], [pe[i] for i in idx])
    res["beats_baselines"] = bool(res["test"]["qwk"] > res["baseline_cwe"]["qwk"] > res["baseline_majority"]["qwk"])
    res["train_n"], res["test_n"] = len(tr), len(te)
    card = (f"# severity (M-S)\nTF-IDF (1-2 grams) + logistic regression (SGD) on description + CWE. CVSS fields are hidden.\n"
            f"Trained {utcnow()} on {len(tr)} CVEs; validated on {len(va)}; tested on {len(te)} CVEs published after the T0 cutoff.\n"
            f"Test QWK {res['test']['qwk']:.3f}, macro-F1 {res['test']['macro_f1']:.3f}, accuracy {res['test']['accuracy']:.3f}; "
            f"CWE-only baseline QWK {res['baseline_cwe']['qwk']:.3f}.\nLabels are CVSS bands (a measure of severity, not of risk).\n")
    save_model(cfg.data_dir, "severity", model, res, card)
    return res


# --- exploitation priority (KEV) ----------------------------------------------------------

class ExploitModel:
    def __init__(self):
        self.tf = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=150_000, sublinear_tf=True, strip_accents="unicode")
        self.dv = DictVectorizer()
        self.clf = LogisticRegression(C=2.0, class_weight="balanced", max_iter=300, solver="liblinear")

    @staticmethod
    def _dicts(rs):
        return [{"cvss_bin": str(int(r["cvss_score"])) if r["cvss_score"] is not None else "none", **{f"cwe={c}": 1 for c in r["cwe"]},
                 "vendor=" + str(r["vendor"]): 1, "product=" + str(r["product"]): 1} for r in rs]

    def _X(self, rs, fit=False):
        t = self.tf.fit_transform([r["text"] for r in rs]) if fit else self.tf.transform([r["text"] for r in rs])
        d = self.dv.fit_transform(self._dicts(rs)) if fit else self.dv.transform(self._dicts(rs))
        return hstack([t, d]).tocsr()

    def fit(self, rs):
        self.clf.fit(self._X(rs, True), [int(r["label_kev"]) for r in rs])
        return self

    def proba(self, rs):
        return self.clf.predict_proba(self._X(rs))[:, 1]


def train_exploit(cfg, ds: Path, kb_path: Path | None = None) -> dict:
    tr, te = D.load(ds, "exploit", "train"), D.load(ds, "exploit", "test")
    m = ExploitModel().fit(tr)
    p = m.proba(te)
    y = np.array([int(r["label_kev"]) for r in te])
    cvss = np.array([r["cvss_score"] or 0.0 for r in te])
    res = {"test": _cls_metrics(y, p), "baseline_cvss_only": _cls_metrics(y, cvss / 10.0), "train_n": len(tr), "test_n": len(te),
           "train_positives": sum(r["label_kev"] for r in tr)}
    res["beats_cvss_baseline"] = bool(res["test"].get("auroc", 0) > res["baseline_cvss_only"].get("auroc", 1))
    card = (f"# exploit (KEV likelihood)\nTF-IDF + CWE/vendor/product + CVSS bin, class-balanced logistic regression. Label: listed in CISA KEV.\n"
            f"Test = CVEs published after the T0 cutoff; label is right-censored. AUROC {res['test'].get('auroc', float('nan')):.3f}, "
            f"AP {res['test'].get('average_precision', float('nan')):.4f} (positives {res['test']['positives']}), CVSS-only AUROC "
            f"{res['baseline_cvss_only'].get('auroc', float('nan')):.3f}. EPSS is not used as a feature: it encodes later observations.\n")
    save_model(cfg.data_dir, "exploit", m, res, card)
    return res


# --- validator ------------------------------------------------------------------------------

def _heuristic_validator(x: dict) -> float:
    if not any(k == "rule=COMP-VULN" for k in x):
        return 0.98
    p = {2: 0.92, 1: 0.65, 0: 0.35}[int(x["conf"])]
    p *= 0.5 if x.get("distro_banner") else 1.0
    p *= 0.7 if x.get("is_wp_ext") else 1.0
    p *= 0.8 if x.get("n_vendors", 0) > 1 else 1.0
    return p


def train_validator(cfg, ds: Path) -> dict:
    tr, va, te = (D.load(ds, "validator", s) for s in ("train", "val", "test"))
    m = DictClassifier().fit([r["features"] for r in tr], [int(r["label_true_positive"]) for r in tr])
    m.calibrate([r["features"] for r in va], [int(r["label_true_positive"]) for r in va])
    sub = [r for r in te if r["rule_id"] == "COMP-VULN"]
    out = {}
    for name, rs in (("all", te), ("comp_vuln", sub)):
        y = np.array([int(r["label_true_positive"]) for r in rs])
        p = m.proba_many([r["features"] for r in rs])
        h = np.array([_heuristic_validator(r["features"]) for r in rs])
        out[name] = {"model": {**_cls_metrics(y, p), "accuracy": float(((p >= .5) == y).mean())},
                     "heuristic": {**_cls_metrics(y, h), "accuracy": float(((h >= .5) == y).mean())}}
    out["beats_heuristic_on_comp_vuln"] = bool(out["comp_vuln"]["model"].get("auroc", 0) > out["comp_vuln"]["heuristic"].get("auroc", 1))
    out["train_n"], out["test_n"] = len(tr), len(te)
    card = (f"# validator (M-V)\nGradient-boosted trees + Platt scaling on finding features (version source, distro banner, advisory counts...).\n"
            f"LABELS ARE SYNTHETIC: derived from the lab generator's ground truth. Treat as a pipeline bootstrap; retrain on audited labels from consented scans.\n"
            f"COMP-VULN test AUROC model {out['comp_vuln']['model'].get('auroc', float('nan')):.3f} vs heuristic {out['comp_vuln']['heuristic'].get('auroc', float('nan')):.3f}.\n")
    save_model(cfg.data_dir, "validator", m, out, card)
    return out


# --- critic ---------------------------------------------------------------------------------

def train_critic(cfg, ds: Path) -> dict:
    tr, va, te = (D.load(ds, "critic", s) for s in ("train", "val", "test"))
    m = DictClassifier().fit([r["features"] for r in tr], [int(r["label_verified"]) for r in tr])
    m.calibrate([r["features"] for r in va], [int(r["label_verified"]) for r in va])
    y = np.array([int(r["label_verified"]) for r in te])
    p = m.proba_many([r["features"] for r in te])
    # candidate-set selection: among the candidates for one (finding, round), is the critic's top-1 a verified one?
    sets: dict[tuple, list[int]] = {}
    for i, r in enumerate(te):
        sets.setdefault((r["finding_id"], r["round"]), []).append(i)
    mixed = [ix for ix in sets.values() if 0 < y[ix].sum() < len(ix)]
    top1 = np.mean([y[ix][int(np.argmax(p[ix]))] for ix in mixed]) if mixed else float("nan")
    rand = np.mean([y[ix].mean() for ix in mixed]) if mixed else float("nan")
    res = {"test": _cls_metrics(y, p), "selection": {"mixed_candidate_sets": len(mixed), "top1_verified_rate": float(top1),
                                                    "random_pick_verified_rate": float(rand)},
           "base_rate": float(y.mean()), "train_n": len(tr), "test_n": len(te)}
    res["beats_random_selection"] = bool(top1 > rand)
    card = (f"# critic (M-C)\nQ(s,a) ~ Pr(verified | finding context, patch). Gradient-boosted trees on op/value/context features, Platt-scaled.\n"
            f"Trained on shadow-verified candidates from the sampling actor (synthetic). Test AUROC {res['test'].get('auroc', float('nan')):.3f}, "
            f"ECE {res['test']['ece']:.3f}; in {len(mixed)} candidate sets with a mix of good and bad patches the critic's top-1 is verified "
            f"{top1:.3f} of the time versus {rand:.3f} for a random pick.\nThe critic never sees V3 constraints or V4 oracle internals.\n")
    save_model(cfg.data_dir, "critic", m, res, card)
    return res

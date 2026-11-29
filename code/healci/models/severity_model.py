"""Severity model (M-S): predict the CVSS qualitative band from the advisory text and CWE.

The model never sees CVSS fields. Its job is the case where an advisory has no
score yet (NVD enrichment backlog) or a finding has no CVE at all. It is trained on
CVEs published before the validation date and tested on CVEs published after the T0
cutoff, so the test set is genuinely later than anything the model saw.
"""
from __future__ import annotations

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import accuracy_score, cohen_kappa_score, confusion_matrix, f1_score

BANDS = ["low", "medium", "high", "critical"]


def _doc(text: str, cwe: list[str]) -> str:
    return (text or "") + " " + " ".join(c.replace("-", "_").lower() for c in (cwe or []))


class SeverityModel:
    def __init__(self, alpha: float = 5e-6):
        self.vec = TfidfVectorizer(ngram_range=(1, 2), min_df=3, max_features=300_000, sublinear_tf=True, strip_accents="unicode")
        self.clf = SGDClassifier(loss="log_loss", alpha=alpha, max_iter=40, tol=1e-4, random_state=0)

    def fit(self, texts, cwes, labels):
        X = self.vec.fit_transform([_doc(t, c) for t, c in zip(texts, cwes)])
        self.clf.fit(X, labels)
        return self

    def predict_many(self, texts, cwes):
        X = self.vec.transform([_doc(t, c) for t, c in zip(texts, cwes)])
        P = self.clf.predict_proba(X)
        cls = list(self.clf.classes_)
        return [cls[i] for i in P.argmax(1)], P

    def predict(self, text: str, cwe: list[str]):
        labels, P = self.predict_many([text], [cwe])
        return labels[0], dict(zip(self.clf.classes_, map(float, P[0])))


def metrics(y_true, y_pred) -> dict:
    idx = {b: i for i, b in enumerate(BANDS)}
    yt, yp = np.array([idx[y] for y in y_true]), np.array([idx[y] for y in y_pred])
    return {"n": int(len(yt)), "accuracy": float(accuracy_score(yt, yp)), "macro_f1": float(f1_score(yt, yp, average="macro")),
            "qwk": float(cohen_kappa_score(yt, yp, weights="quadratic")), "mae_bands": float(np.abs(yt - yp).mean()),
            "within_one_band": float((np.abs(yt - yp) <= 1).mean()),
            "confusion": confusion_matrix(yt, yp, labels=range(4)).tolist()}


class CweBaseline:
    """Most frequent band per CWE, backing off to the global majority: the non-text baseline."""

    def fit(self, cwes, labels):
        from collections import Counter, defaultdict

        by = defaultdict(Counter)
        for cs, y in zip(cwes, labels):
            for c in cs or ["none"]:
                by[c][y] += 1
        self.map = {c: cnt.most_common(1)[0][0] for c, cnt in by.items()}
        self.major = Counter(labels).most_common(1)[0][0]
        return self

    def predict(self, cwes):
        return [next((self.map[c] for c in (cs or []) if c in self.map), self.major) for cs in cwes]

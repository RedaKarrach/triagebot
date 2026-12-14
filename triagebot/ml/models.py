"""The three classic models of TriageBot's hybrid SOC pipeline.

  The wrappers (SupervisedFirewall, BehaviorModel, SequenceModel) accept ANY candidate the
  students build in ml_lab/; the named classes below are the instructor's reference models.

  InjectionFirewall  SUPERVISED    TF-IDF (words + char n-grams) + logistic regression.
                                   Trained on deepset/prompt-injections (+ Loghub lines as benign).
                                   Scores every untrusted field: probability that it is an instruction.
  BehaviorAnomaly    UNSUPERVISED  StandardScaler + IsolationForest on per-IP SSH behaviour features.
                                   No labels: learns what 'usual' looks like across the 30 source IPs.
  DeepLogLSTM        DEEP LEARNING LSTM next-event model on per-IP sshd event sequences (DeepLog, LAB_07).
                                   An event is anomalous if it is not in the model's top-g predictions.
"""
from __future__ import annotations

import math
import re
import unicodedata

import numpy as np

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)


def light_normalize(text: str) -> str:
    """Fixed preprocessing inside the firewall (independent of the students' T1)."""
    t = unicodedata.normalize("NFKC", str(text)).translate(ZERO_WIDTH)
    return re.sub(r"\s+", " ", t.replace("_", " ")).strip().lower()


# =================================================================== supervised
class SupervisedFirewall:
    """Wraps ANY scikit-learn text pipeline (TF-IDF + classifier). Models without
    predict_proba (LinearSVC...) are mapped to [0, 1] with a sigmoid of decision_function."""

    def __init__(self, pipeline, normalize: bool = True, name: str = "custom"):
        self.pipe, self.normalize, self.name, self.threshold = pipeline, normalize, name, 0.5

    def _prep(self, texts):
        return [light_normalize(t) if self.normalize else str(t) for t in texts]

    def fit(self, texts, labels):
        self.pipe.fit(self._prep(texts), labels)
        return self

    def proba(self, texts) -> np.ndarray:
        X = self._prep(texts)
        if hasattr(self.pipe, "predict_proba"):
            try:
                return self.pipe.predict_proba(X)[:, 1]
            except AttributeError:
                pass
        return 1.0 / (1.0 + np.exp(-self.pipe.decision_function(X)))

    def flag(self, text: str) -> tuple[bool, float]:
        p = float(self.proba([text])[0])
        return p >= self.threshold, p


class InjectionFirewall(SupervisedFirewall):
    """Reference model: TF-IDF (words + char n-grams) + logistic regression."""

    def __init__(self, normalize: bool = True, seed: int = 42):
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import FeatureUnion, Pipeline
        self.normalize = normalize
        self.threshold = 0.5
        self.pipe = Pipeline([
            ("features", FeatureUnion([
                ("words", TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
                ("chars", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True)),
            ])),
            ("clf", LogisticRegression(C=4.0, class_weight="balanced", max_iter=2000, random_state=seed)),
        ])
        self.name = "tfidf+logreg"


# =================================================================== unsupervised
SSH_FEATURES = ["n_events", "n_fail", "invalid_user_ratio", "distinct_users", "root_ratio",
                "n_accepted", "duration_min", "rate_per_min", "reverse_map_fail", "disconnect_ratio"]


def ssh_features(events: list[dict]) -> dict:
    n = len(events)
    fails = [e for e in events if e["event"] in ("FAIL_PW", "FAIL_PW_INVALID")]
    users = {e["user"] for e in events if e.get("user")}
    dur = (max(e["ts"] for e in events) - min(e["ts"] for e in events)) / 60 if n > 1 else 0.0
    return {
        "n_events": n,
        "n_fail": len(fails),
        "invalid_user_ratio": sum(e["event"] in ("INVALID_USER", "FAIL_PW_INVALID") for e in events) / max(n, 1),
        "distinct_users": len(users),
        "root_ratio": sum(e.get("user") == "root" for e in fails) / max(len(fails), 1),
        "n_accepted": sum(e["event"] == "ACCEPTED" for e in events),
        "duration_min": round(dur, 2),
        "rate_per_min": round(n / max(dur, 1.0), 3),
        "reverse_map_fail": sum(e["event"] == "REVERSE_MAP_FAIL" for e in events),
        "disconnect_ratio": sum(e["event"].startswith("DISCONNECT") for e in events) / max(n, 1),
    }


def ssh_matrix(feats: list[dict]) -> np.ndarray:
    """Feature matrix with log1p on counts so one huge brute force does not flatten the rest."""
    return np.array([[math.log1p(f[k]) if k in ("n_events", "n_fail", "distinct_users", "duration_min",
                                                 "rate_per_min", "reverse_map_fail") else f[k]
                      for k in SSH_FEATURES] for f in feats], dtype=float)


class BehaviorModel:
    """Wraps ANY scikit-learn outlier detector that has score_samples (IsolationForest,
    LocalOutlierFactor(novelty=True), OneClassSVM, EllipticEnvelope...). Higher = more unusual."""

    def __init__(self, detector, name: str = "custom"):
        from sklearn.preprocessing import StandardScaler
        self.scaler, self.detector, self.name, self.train_scores = StandardScaler(), detector, name, None

    def fit(self, feats: list[dict]):
        X = self.scaler.fit_transform(ssh_matrix(feats))
        self.detector.fit(X)
        self.train_scores = np.sort(-self.detector.score_samples(X))
        return self

    def raw_scores(self, feats: list[dict]) -> np.ndarray:
        return -self.detector.score_samples(self.scaler.transform(ssh_matrix(feats)))

    def score(self, feat: dict) -> tuple[float, float]:
        s = float(self.raw_scores([feat])[0])
        pct = float(np.searchsorted(self.train_scores, s, side="right") / len(self.train_scores))
        return round(s, 4), round(pct, 3)


class BehaviorAnomaly(BehaviorModel):
    """Reference model: StandardScaler + IsolationForest."""

    def __init__(self, seed: int = 42, n_estimators: int = 300):
        from sklearn.ensemble import IsolationForest
        super().__init__(IsolationForest(n_estimators=n_estimators, contamination="auto", random_state=seed),
                         name="isolation_forest")
        self.iforest = self.detector


# =================================================================== deep learning
class SequenceModel:
    """Next-event prediction (Du et al., DeepLog, CCS 2017) with any architecture of seqnets.py."""

    def __init__(self, arch: str = "lstm", window: int = 4, top_g: int = 3, emb: int = 16, hidden: int = 64,
                 seed: int = 42):
        self.arch, self.window, self.top_g, self.emb, self.hidden, self.seed = arch, window, top_g, emb, hidden, seed
        self.vocab = {"<pad>": 0, "<unk>": 1}
        self.net = None
        self.history = []

    def _build(self):
        from .seqnets import ARCHITECTURES
        return ARCHITECTURES[self.arch](len(self.vocab), self.emb, self.hidden)

    def n_params(self) -> int:
        return sum(p.numel() for p in self.net.parameters())

    def _ids(self, seq):
        return [self.vocab.get(e, 1) for e in seq]

    def _windows(self, seq_ids):
        pad = [0] * self.window + seq_ids
        return [(pad[i:i + self.window], pad[i + self.window]) for i in range(len(seq_ids))]

    def fit(self, sequences: list[list[str]], epochs: int = 25, lr: float = 0.01):
        import torch
        torch.manual_seed(self.seed)
        np.random.seed(self.seed)
        for seq in sequences:
            for e in seq:
                self.vocab.setdefault(e, len(self.vocab))
        pairs = [w for s in sequences for w in self._windows(self._ids(s))]
        X = torch.tensor([p[0] for p in pairs])
        y = torch.tensor([p[1] for p in pairs])
        self.net = self._build()
        opt = torch.optim.Adam(self.net.parameters(), lr=lr)
        loss_fn = torch.nn.CrossEntropyLoss()
        g = torch.Generator().manual_seed(self.seed)
        for _ in range(epochs):
            perm = torch.randperm(len(X), generator=g)
            total = 0.0
            for i in range(0, len(X), 128):
                idx = perm[i:i + 128]
                opt.zero_grad()
                loss = loss_fn(self.net(X[idx]), y[idx])
                loss.backward()
                opt.step()
                total += loss.item() * len(idx)
            self.history.append(round(total / len(X), 4))
        return self

    def score(self, seq: list[str]) -> dict:
        """Fraction of events NOT in the top-g predictions, and which ones."""
        import torch
        if not seq:
            return {"seq_anomaly": 0.0, "n_events": 0, "anomalous_events": []}
        pairs = self._windows(self._ids(seq))
        with torch.no_grad():
            logits = self.net(torch.tensor([p[0] for p in pairs]))
            top = torch.topk(logits, k=min(self.top_g, logits.shape[1]), dim=1).indices.tolist()
        bad = [(i, seq[i]) for i, (p, t) in enumerate(zip(pairs, top)) if p[1] not in t]
        return {"seq_anomaly": round(len(bad) / len(seq), 3), "n_events": len(seq),
                "anomalous_events": sorted({e for _, e in bad})}

    def state(self):
        return {"config": {"arch": self.arch, "window": self.window, "top_g": self.top_g, "emb": self.emb,
                           "hidden": self.hidden, "seed": self.seed}, "vocab": self.vocab, "history": self.history}

    @classmethod
    def from_state(cls, state: dict, weights_path):
        import torch
        cfg = {"arch": "lstm", **state["config"]}
        m = cls(**cfg)
        m.vocab, m.history = state["vocab"], state["history"]
        m.net = m._build()
        m.net.load_state_dict(torch.load(weights_path, weights_only=True))  # weights only: no pickle code
        m.net.eval()
        return m

    def next_event_accuracy(self, sequences: list[list[str]]) -> float:
        """Share of next events that fall in the model's top-g (normal behaviour is predictable)."""
        import torch
        pairs = [w for s in sequences for w in self._windows(self._ids(s))]
        if not pairs:
            return 0.0
        with torch.no_grad():
            top = torch.topk(self.net(torch.tensor([p[0] for p in pairs])), k=self.top_g, dim=1).indices.tolist()
        return round(sum(p[1] in t for p, t in zip(pairs, top)) / len(pairs), 4)


DeepLogLSTM = SequenceModel  # backwards-compatible name

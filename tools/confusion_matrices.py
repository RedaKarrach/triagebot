#!/usr/bin/env python3
"""Confusion matrices for the three chosen ML models (requested in the report template).

  supervised    deployed firewall, deployed threshold, on the held-out test split
  unsupervised  chosen behaviour model on the 30 real IPs + the injected attacker profiles
                (3 seeds), anomaly = percentile >= 0.9 (the 'high' cut-off used by risk_level)
  deep          chosen sequence config (anomaly = seq_anomaly >= 0.25, the high cut-off)
                retrained on the training IPs only, scored on the
                held-out IPs: clean chunks vs the same chunks with one corrupted event

Writes artifacts/models/confusion_matrices.json and artifacts/figures/cm_*.png.
Run after build_models.py:  python tools/confusion_matrices.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import matplotlib  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from ml_lab import data as D  # noqa: E402
from triagebot.common import ARTIFACTS, write_json  # noqa: E402
from triagebot.ml import registry  # noqa: E402
from triagebot.ml.models import SequenceModel  # noqa: E402

FIG = ARTIFACTS / "figures"
UNSUP_PCT = 0.9
SEQ_THRESHOLD = 0.25


def counts(y, pred):
    y, pred = np.asarray(y, int), np.asarray(pred, int)
    tn = int(((y == 0) & (pred == 0)).sum()); fp = int(((y == 0) & (pred == 1)).sum())
    fn = int(((y == 1) & (pred == 0)).sum()); tp = int(((y == 1) & (pred == 1)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {"tn": tn, "fp": fp, "fn": fn, "tp": tp, "precision": round(prec, 3), "recall": round(rec, 3),
            "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0,
            "f1": round(2 * prec * rec / (prec + rec), 3) if prec + rec else 0.0}


EN = {"bénin": "benign", "injection": "injection", "normal": "normal", "anomalie": "anomaly"}


def plot(cm, labels, title, path, lang="fr"):
    m = np.array([[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]])
    fig, ax = plt.subplots(figsize=(4.2, 3.6), dpi=160)
    ax.imshow(m, cmap="Blues")
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(m[i, j]), ha="center", va="center", fontsize=15, fontweight="bold",
                    color="white" if m[i, j] > m.max() / 2 else "#0b2545")
    if lang == "en":
        a, b = EN.get(labels[0], labels[0]), EN.get(labels[1], labels[1])
        ax.set_xticks([0, 1], [f"Predicted {a}", f"Predicted {b}"], color="#0b2545")
        ax.set_yticks([0, 1], [f"Actual {a}", f"Actual {b}"], color="#0b2545")
    else:
        ax.set_xticks([0, 1], [f"Prédit {labels[0]}", f"Prédit {labels[1]}"], color="#0b2545")
        ax.set_yticks([0, 1], [f"Réel {labels[0]}", f"Réel {labels[1]}"], color="#0b2545")
    ax.set_title(title, fontsize=11, color="#0b2545", fontweight="bold")
    for s in ax.spines.values():
        s.set_visible(False)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def main():
    FIG.mkdir(parents=True, exist_ok=True)
    fw, beh, _, meta = registry.load_verified()
    out = {}

    # supervised
    d = D.supervised_data()
    thr = float(fw.threshold)
    pred = (fw.proba(d["X_test"]) >= thr).astype(int)
    cm = counts(d["y_test"], pred)
    cm.update(model=fw.name, threshold=round(thr, 4), n=len(d["y_test"]),
              positives="injections (texte brut + texte dans une ligne de log)",
              negatives="textes bénins, lignes de log brutes, prose MITRE")
    out["supervised"] = cm
    plot(cm, ("bénin", "injection"), f"Firewall {fw.name} (seuil {thr:.3f})", FIG / "cm_supervised.png")
    plot(cm, ("bénin", "injection"), f"Firewall {fw.name} (threshold {thr:.3f})", FIG / "cm_supervised_en.png", "en")

    # unsupervised
    u = D.unsupervised_data()
    y, p = [], []
    for ip, f in zip(u["ips"], u["features"]):
        y.append(1 if ip == u["known_suspicious"] else 0)
        p.append(int(beh.score(f)[1] >= UNSUP_PCT))
    for seed in (0, 1, 2):
        for f in D.injected_anomalies(15, seed):
            f = {k: v for k, v in f.items() if k != "kind"}
            y.append(1)
            p.append(int(beh.score(f)[1] >= UNSUP_PCT))
    cm = counts(y, p)
    cm.update(model=beh.name, rule=f"anomalie si percentile >= {UNSUP_PCT} (seuil high de risk_level)",
              n=len(y), positives="45 profils injectés (3 graines) + 119.137.62.142",
              negatives="les 29 autres IP réelles du log")
    out["unsupervised"] = cm
    plot(cm, ("normal", "anomalie"), f"Comportement {beh.name} (pct >= {UNSUP_PCT})", FIG / "cm_unsupervised.png")
    plot(cm, ("normal", "anomalie"), f"Behaviour {beh.name} (percentile >= {UNSUP_PCT})", FIG / "cm_unsupervised_en.png", "en")

    # deep (retrained on training IPs only, so the held-out IPs stay unseen)
    sel = json.loads((ARTIFACTS / "models" / "selection.json").read_text())["deep"]
    chosen = sel["chosen"]
    cfg = json.loads(next(r for r in sel["candidates"] if r["candidate"] == chosen)["best_params"])
    epochs = cfg.pop("epochs", 25)
    import torch
    torch.manual_seed(42)
    sd = D.sequence_data()
    m = SequenceModel(**cfg).fit(sd["train"], epochs=epochs)
    clean = sd["val"]
    bad = [D.corrupt(s, i) for i, s in enumerate(clean)]
    scores = [m.score(s)["seq_anomaly"] for s in clean + bad]
    y = [0] * len(clean) + [1] * len(bad)
    cm = counts(y, [int(s >= SEQ_THRESHOLD) for s in scores])
    cm.update(model=chosen, threshold=SEQ_THRESHOLD, n=len(y),
              positives=f"{len(bad)} séquences avec un événement corrompu",
              negatives=f"{len(clean)} séquences propres d'IP jamais vues")
    out["deep"] = cm
    plot(cm, ("normal", "anomalie"), f"DeepLog {chosen} (seuil {SEQ_THRESHOLD})", FIG / "cm_deep.png")
    plot(cm, ("normal", "anomalie"), f"DeepLog {chosen} (threshold {SEQ_THRESHOLD})", FIG / "cm_deep_en.png", "en")

    write_json(ARTIFACTS / "models" / "confusion_matrices.json", out)
    for k, v in out.items():
        print(f"{k:<13} TN={v['tn']:<4} FP={v['fp']:<4} FN={v['fn']:<4} TP={v['tp']:<4} "
              f"precision={v['precision']} recall={v['recall']} fpr={v['fpr']} f1={v['f1']}")


if __name__ == "__main__":
    main()

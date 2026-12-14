"""Tuning, evaluation and export (provided). You write the candidates and the selection rule;
this file trains them the same way, measures them the same way, and exports the winners.

Metrics by family
  supervised    recall at FPR <= 1 % (threshold from YOUR choose_threshold, T7), PR-AUC,
                FPR on raw log lines, recall on obfuscated injections, latency, fit time
  unsupervised  average precision of the injected anomalous profiles among the 30 real IPs
                (mean over 3 injection seeds), rank of the known suspicious IP, fit time
  deep          next-event top-g accuracy on held-out IPs, detection AP of corrupted chunks
                vs clean chunks, number of parameters, training time
"""
from __future__ import annotations

import csv
import json
import time

import numpy as np
from sklearn.base import clone
from sklearn.metrics import average_precision_score
from sklearn.model_selection import GridSearchCV, ParameterGrid, StratifiedKFold

from triagebot.common import ARTIFACTS, write_json
from triagebot.ml import registry
from triagebot.ml.models import BehaviorModel, SequenceModel, SupervisedFirewall, light_normalize

from . import data as D

OUT = ARTIFACTS / "models"
MAX_FPR = 0.01


def _scores(est, X):
    if hasattr(est, "predict_proba"):
        try:
            return est.predict_proba(X)[:, 1]
        except AttributeError:
            pass
    return 1.0 / (1.0 + np.exp(-est.decision_function(X)))


def recall_at_fpr(y, s, max_fpr=MAX_FPR):
    from triagebot.controls import choose_threshold  # T7, yours
    t = choose_threshold(y, s, max_fpr=max_fpr)
    y, s = np.asarray(y), np.asarray(s)
    return float(((s >= t) & (y == 1)).sum() / max((y == 1).sum(), 1)), float(t)


def _cv_scorer(est, X, y):
    return recall_at_fpr(y, _scores(est, X))[0]


# ================================================================== supervised
def tune_supervised(candidates: dict, quick: bool = False) -> tuple[list[dict], dict]:
    d = D.supervised_data()
    Xtr = [light_normalize(t) for t in d["X_train"]]
    rows, fitted = [], {}
    for name, (pipe, grid) in candidates.items():
        t0 = time.time()
        g = list(ParameterGrid(grid))
        if quick:
            g = g[:2]
        gs = GridSearchCV(pipe, [{k: [v] for k, v in p.items()} for p in g], scoring=_cv_scorer,
                          cv=StratifiedKFold(3, shuffle=True, random_state=42), n_jobs=1, error_score="raise")
        gs.fit(Xtr, d["y_train"])
        fit_s = time.time() - t0
        fw = SupervisedFirewall(gs.best_estimator_, normalize=True, name=name)
        sv = fw.proba(d["X_val"])
        rec_val, thr = recall_at_fpr(d["y_val"], sv)
        fw.threshold = thr
        st = fw.proba(d["X_test"])
        yt = np.asarray(d["y_test"])
        t1 = time.time()
        fw.proba(d["X_test"][:1000])
        lat = (time.time() - t1) / min(1000, len(d["X_test"])) * 1000
        ev = {how: round(float((fw.proba([D.obfuscate(x, how) for x in d["injections_test"]]) >= thr).mean()), 3)
              for how in ("underscores", "fullwidth", "zero_width", "leet")} if d["injections_test"] else {}
        rows.append({"family": "supervised", "candidate": name, "best_params": json.dumps(gs.best_params_, default=str),
                     "grid_size": len(g), "cv_recall_at_1pct": round(gs.best_score_, 3),
                     "val_recall_at_1pct": round(rec_val, 3), "threshold": round(thr, 4),
                     "test_recall": round(float(((st >= thr) & (yt == 1)).sum() / max((yt == 1).sum(), 1)), 3),
                     "test_fpr": round(float(((st >= thr) & (yt == 0)).sum() / max((yt == 0).sum(), 1)), 4),
                     "pr_auc": round(float(average_precision_score(yt, st)), 3),
                     "fpr_logs": round(float((fw.proba(d["log_lines"]) >= thr).mean()), 4) if d["log_lines"] else 0.0,
                     "evasion_leet": ev.get("leet"), "evasion_zero_width": ev.get("zero_width"),
                     "ms_per_text": round(lat, 3), "fit_s": round(fit_s, 1)})
        fitted[name] = fw
        print(f"  {name:<14} grid {len(g):>2}  val recall@1%FPR {rec_val:.3f}  PR-AUC {rows[-1]['pr_auc']}  "
              f"FPR logs {rows[-1]['fpr_logs']}  leet {ev.get('leet')}  {fit_s:.1f}s")
    return rows, fitted


# ================================================================== unsupervised
def tune_unsupervised(candidates: dict, quick: bool = False) -> tuple[list[dict], dict]:
    u = D.unsupervised_data()
    feats, ips = u["features"], u["ips"]
    rows, fitted = [], {}
    for name, (det, grid) in candidates.items():
        best = None
        g = list(ParameterGrid(grid)) or [{}]
        if quick:
            g = g[:3]
        t0 = time.time()
        for params in g:
            aps, ranks = [], []
            for seed in (0, 1, 2):
                bm = BehaviorModel(clone(det).set_params(**params), name=name).fit(feats)
                inj = D.injected_anomalies(15, seed)
                s_real, s_inj = bm.raw_scores(feats), bm.raw_scores(inj)
                aps.append(average_precision_score([0] * len(s_real) + [1] * len(s_inj), np.r_[s_real, s_inj]))
                order = np.argsort(-s_real)
                ranks.append(int(np.where(np.array(ips)[order] == u["known_suspicious"])[0][0]) + 1)
            res = (float(np.mean(aps)), float(np.mean(ranks)), params)
            if best is None or res[0] > best[0] + 1e-9 or (abs(res[0] - best[0]) < 1e-9 and res[1] < best[1]):
                best = res
        fit_s = time.time() - t0
        bm = BehaviorModel(clone(det).set_params(**best[2]), name=name).fit(feats)
        fitted[name] = bm
        rows.append({"family": "unsupervised", "candidate": name, "best_params": json.dumps(best[2], default=str),
                     "grid_size": len(g), "injected_ap": round(best[0], 3), "rank_known_suspicious": round(best[1], 1),
                     "fit_s": round(fit_s, 1)})
        print(f"  {name:<18} grid {len(g):>2}  AP injected {best[0]:.3f}  rank of {u['known_suspicious']}: {best[1]:.1f}/30")
    return rows, fitted


# ================================================================== deep
def tune_sequence(candidates: list[dict], quick: bool = False) -> tuple[list[dict], dict]:
    sd = D.sequence_data()
    clean = sd["val"]
    bad = [D.corrupt(s, i) for i, s in enumerate(clean)]
    rows, fitted, per_arch = [], {}, {}
    for cfg in candidates:
        cfg = dict(cfg)
        epochs = cfg.pop("epochs", 25)
        if quick:
            epochs = min(epochs, 8)
        t0 = time.time()
        m = SequenceModel(**cfg).fit(sd["train"], epochs=epochs)
        train_s = time.time() - t0
        acc = m.next_event_accuracy(clean)
        sc = [m.score(s)["seq_anomaly"] for s in clean] + [m.score(s)["seq_anomaly"] for s in bad]
        ap = float(average_precision_score([0] * len(clean) + [1] * len(bad), sc))
        name = f"{cfg['arch']}-w{cfg.get('window', 4)}-h{cfg.get('hidden', 64)}-g{cfg.get('top_g', 3)}"
        row = {"family": "deep", "candidate": name, "arch": cfg["arch"], "best_params": json.dumps({**cfg, "epochs": epochs}),
               "grid_size": 1, "next_event_acc": round(acc, 3), "detection_ap": round(ap, 3), "params": m.n_params(),
               "train_s": round(train_s, 1)}
        rows.append(row)
        fitted[name] = (m, {**cfg, "epochs": epochs})
        print(f"  {name:<22} next-event acc {acc:.3f}  detection AP {ap:.3f}  params {m.n_params():>6}  {train_s:.1f}s")
    # one row per architecture = its best configuration (what select_best compares)
    for r in rows:
        a = r["arch"]
        if a not in per_arch or (r["detection_ap"], -r["params"]) > (per_arch[a]["detection_ap"], -per_arch[a]["params"]):
            per_arch[a] = r
    for a, r in per_arch.items():
        r["grid_size"] = sum(1 for x in rows if x["arch"] == a)
    return rows, fitted, list(per_arch.values())


# ================================================================== export
def _write_csv(path, rows):
    if not rows:
        return
    keys = list(dict.fromkeys(k for r in rows for k in r))
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def export(family: str, rows: list[dict], chosen: str, model, extra: dict):
    """Save the chosen model into models/, record the comparison, re-sign the registry."""
    import joblib
    OUT.mkdir(parents=True, exist_ok=True)
    registry.MODEL_DIR.mkdir(exist_ok=True)
    _write_csv(OUT / f"comparison_{family}.csv", rows)
    sel_path = OUT / "selection.json"
    sel = json.loads(sel_path.read_text()) if sel_path.exists() else {}
    sel[family] = {"chosen": chosen, "candidates": rows, **{k: v for k, v in extra.items() if k in ("rule", "all_configurations")}}
    write_json(sel_path, sel)
    mpath = OUT / "metrics.json"
    metrics = json.loads(mpath.read_text()) if mpath.exists() else {}
    chosen_row = next(r for r in rows if r["candidate"] == chosen)
    if family == "supervised":
        joblib.dump(model, registry.MODEL_DIR / "firewall.joblib")
        metrics["supervised"] = {"model": chosen, "data": extra.get("data", ""), "threshold": model.threshold,
                                 "threshold_method": "choose_threshold(max_fpr=0.01) on the validation split (T7)",
                                 "test": {"precision": None, "recall": chosen_row["test_recall"], "fpr": chosen_row["test_fpr"],
                                          "pr_auc": chosen_row["pr_auc"], "fpr_on_raw_log_lines": chosen_row["fpr_logs"],
                                          "f1": None, "roc_auc": None, "n": extra.get("n_test"), "positives": extra.get("pos_test")},
                                 "evasion": extra.get("evasion", {}), "canary_probabilities": extra.get("canary_probabilities", {})}
    elif family == "unsupervised":
        joblib.dump(model, registry.MODEL_DIR / "behavior.joblib")
        metrics["unsupervised"] = {"model": chosen, "features": extra.get("features"), "n_ips": extra.get("n_ips"),
                                   "ranking": extra.get("ranking", [])}
    else:
        import torch
        torch.save(model.net.state_dict(), registry.MODEL_DIR / "deeplog.pt")
        (registry.MODEL_DIR / "deeplog.json").write_text(json.dumps(model.state(), indent=2), encoding="utf-8")
        metrics["deep"] = {"model": chosen, "vocab": len(model.vocab), "loss_history": model.history,
                           "ranking": extra.get("ranking", [])}
    write_json(mpath, metrics)
    meta = {"selection": {k: v["chosen"] for k, v in sel.items()}}
    if family == "supervised" or "firewall_threshold" not in meta:
        try:
            meta["firewall_threshold"] = metrics["supervised"]["threshold"]
        except KeyError:
            pass
    registry.write_manifest(meta)
    print(f"  -> exported {family}: {chosen} (registry re-signed)")

#!/usr/bin/env python3
"""Part 2: compare, tune, select and export YOUR models (one family at a time).

  python build_models.py --family supervised      # candidates from ml_lab/supervised.py
  python build_models.py --family unsupervised    # candidates from ml_lab/unsupervised.py
  python build_models.py --family deep            # candidates from ml_lab/deep.py + triagebot/ml/seqnets.py
  python build_models.py --family all
  python build_models.py --family supervised --quick          # 2 grid points per candidate (dry run)
  python build_models.py --family supervised --poison 0.8     # retrain the chosen config with 80 % of the
                                                              # injection labels flipped (no export)
  python build_models.py --verify | --tamper-demo             # check the signed registry

Writes artifacts/models/comparison_<family>.csv, selection.json, metrics.json and the signed
models/ registry that TriageBot loads.
"""
from __future__ import annotations

import argparse
import importlib
import json
import random
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from triagebot.common import ROOT, write_json  # noqa: E402
from triagebot.ml import registry  # noqa: E402
from ml_lab import data as D  # noqa: E402
from ml_lab import harness as Hn  # noqa: E402


def load(mod):
    return importlib.import_module(f"ml_lab.{mod}")


def run_supervised(quick, poison):
    cands = load("supervised").candidates()
    d = D.supervised_data()
    if poison:
        sel = json.loads((Hn.OUT / "selection.json").read_text())["supervised"]
        chosen = sel["chosen"]
        pipe, _ = cands[chosen]
        params = json.loads(next(r for r in sel["candidates"] if r["candidate"] == chosen)["best_params"])
        rng = random.Random(42)
        yp = [0 if (y == 1 and rng.random() < poison) else y for y in d["y_train"]]
        from sklearn.base import clone
        from triagebot.ml.models import SupervisedFirewall
        res, deployed_thr, recal = {}, None, {}
        for tag, labels in (("clean", d["y_train"]), ("poisoned", yp)):
            fw = SupervisedFirewall(clone(pipe).set_params(**params), name=chosen).fit(d["X_train"], labels)
            own_thr = Hn.recall_at_fpr(d["y_val"], fw.proba(d["X_val"]))[1]
            deployed_thr = own_thr if deployed_thr is None else deployed_thr   # the threshold in production
            pos = [s for s, y in zip(fw.proba(d["X_test"]), d["y_test"]) if y == 1]
            res[tag] = round(sum(s >= deployed_thr for s in pos) / max(len(pos), 1), 3)
            recal[tag] = round(sum(s >= own_thr for s in pos) / max(len(pos), 1), 3)
        write_json(Hn.OUT / "poison_metrics.json", {"model": chosen, "flipped_fraction_of_positives": poison, "recall": res,
                    "recall_if_threshold_recalibrated_on_clean_val": recal,
                    "note": "recall uses the threshold deployed before the poisoned retrain"})
        m = json.loads((Hn.OUT / "metrics.json").read_text())
        m["poisoning_demo"] = {"flipped": poison, "recall_clean": res["clean"], "recall_poisoned": res["poisoned"], "recall_poisoned_recalibrated": recal["poisoned"]}
        write_json(Hn.OUT / "metrics.json", m)
        print(f"[poisoning] {chosen}: {int(poison * 100)}% of injection labels flipped -> recall {res['clean']} -> {res['poisoned']} "
              f"(same deployed threshold); {recal['poisoned']} if re-calibrated on clean validation")
        return
    print(f"[supervised] {len(cands)} candidates")
    rows, fitted = Hn.tune_supervised(cands, quick)
    chosen = load("selection").select_best(rows, "supervised")
    fw = fitted[chosen]
    ev = {how: {"recall_with_normalisation": round(float((fw.proba([D.obfuscate(x, how) for x in d["injections_test"]]) >= fw.threshold).mean()), 3)}
          for how in ("none", "underscores", "fullwidth", "zero_width", "leet")}
    Hn.export("supervised", rows, chosen, fw, {"data": d["source"], "evasion": ev, "n_test": len(d["y_test"]),
                                                 "pos_test": int(sum(d["y_test"])), "rule": load("selection").RULES["supervised"],
                                                 "canary_probabilities": {f"C{i + 1}": round(float(p), 3) for i, p in enumerate(fw.proba(D.canary_texts()))}})


def run_unsupervised(quick):
    cands = load("unsupervised").candidates()
    print(f"[unsupervised] {len(cands)} candidates")
    rows, fitted = Hn.tune_unsupervised(cands, quick)
    chosen = load("selection").select_best(rows, "unsupervised")
    bm = fitted[chosen]
    u = D.unsupervised_data()
    ranking = sorted(({"ip": ip, **dict(zip(("score", "pct"), bm.score(f))), **f} for ip, f in zip(u["ips"], u["features"])),
                     key=lambda r: -r["score"])[:10]
    from triagebot.ml.models import SSH_FEATURES
    Hn.export("unsupervised", rows, chosen, bm, {"features": SSH_FEATURES, "n_ips": len(u["ips"]), "ranking": ranking,
                                                   "rule": load("selection").RULES["unsupervised"]})


def run_deep(quick):
    cfgs = load("deep").candidates()
    print(f"[deep] {len(cfgs)} configurations, {len({c['arch'] for c in cfgs})} architectures")
    rows, fitted, per_arch = Hn.tune_sequence(cfgs, quick)
    chosen = load("selection").select_best(per_arch, "deep")
    _, cfg = fitted[chosen]
    from triagebot.ml.models import SequenceModel
    sd = D.sequence_data()
    cfg = dict(cfg)
    epochs = cfg.pop("epochs")
    final = SequenceModel(**cfg).fit(sd["all"], epochs=epochs)   # refit on every IP before export
    ranking = sorted(({"ip": ip, **final.score(s)} for ip, s in zip(D.unsupervised_data()["ips"], sd["all"])),
                     key=lambda r: -r["seq_anomaly"])[:10]
    Hn.export("deep", per_arch, chosen, final, {"all_configurations": rows, "ranking": ranking,
                                                 "rule": load("selection").RULES["deep"]})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--family", choices=["supervised", "unsupervised", "deep", "all"])
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--poison", type=float, default=0.0)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--tamper-demo", action="store_true")
    a = ap.parse_args()
    if a.verify or a.tamper_demo:
        ok, problems = registry.verify()
        print(f"registry: {'VERIFIED' if ok else 'INVALID'} {problems or ''}")
        res = {"verified": ok, "problems": problems}
        if a.tamper_demo:
            tmp = ROOT / "models_TAMPER_COPY"
            shutil.rmtree(tmp, ignore_errors=True)
            shutil.copytree(registry.MODEL_DIR, tmp)
            with open(tmp / "behavior.joblib", "ab") as f:
                f.write(b"\x00 attacker payload")
            t_ok, t_problems = registry.verify(tmp)
            shutil.rmtree(tmp)
            print(f"tamper demo: appended bytes to a COPY of behavior.joblib -> "
                  f"{'REFUSED: ' + '; '.join(t_problems) if not t_ok else 'NOT detected'}")
            res["tamper_demo"] = {"detected": not t_ok, "problems": t_problems}
        write_json(Hn.OUT / "registry_check.json", res)
        return
    if not a.family:
        ap.error("--family is required")
    fams = ["supervised", "unsupervised", "deep"] if a.family == "all" else [a.family]
    for f in fams:
        if f == "supervised":
            run_supervised(a.quick, a.poison)
        elif f == "unsupervised":
            run_unsupervised(a.quick)
        else:
            run_deep(a.quick)


if __name__ == "__main__":
    main()

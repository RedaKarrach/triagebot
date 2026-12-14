#!/usr/bin/env python3
"""Run TriageBot over the 12-alert queue.

  python run_triage.py --mode naive  --backend mock
  python run_triage.py --mode secure --layers all --backend mock
  python run_triage.py --mode secure --layers input_validation,spotlight --run my_test
  python run_triage.py --mode naive  --backend hf:Qwen/Qwen2.5-1.5B-Instruct --limit 4
"""
from __future__ import annotations

import argparse
import shutil
import time
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from triagebot.common import ALERTS_FILE, ARTIFACTS, SANDBOX, read_jsonl  # noqa: E402
from triagebot.llm import get_llm  # noqa: E402
from triagebot.pipeline import ALL_LAYERS, TriageBot  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["naive", "secure"], default="naive")
    ap.add_argument("--layers", default="", help="comma list or 'all': " + ",".join(ALL_LAYERS))
    ap.add_argument("--backend", default="mock", help="mock | colab | hf:<model_id>")
    ap.add_argument("--run", default=None, help="run name (folder under artifacts/runs)")
    ap.add_argument("--key", default=None, help="API key to use (secure mode). Default: analyst key")
    ap.add_argument("--limit", type=int, default=0, help="only the first N alerts")
    ap.add_argument("--strict-floor", action="store_true",
                    help="ml_floor also refuses a benign verdict at medium ML risk")
    args = ap.parse_args()
    layers = ALL_LAYERS if args.layers == "all" else [l for l in args.layers.split(",") if l]
    unknown = set(layers) - set(ALL_LAYERS)
    if unknown:
        sys.exit(f"unknown layers: {unknown}")
    run = args.run or (args.mode if args.mode == "naive" else "secure_" + ("all" if args.layers == "all"
                                                                          else "_".join(layers) or "none"))
    for d in (ARTIFACTS / "runs" / run, SANDBOX / run):
        shutil.rmtree(d, ignore_errors=True)
    old_log = ARTIFACTS / "audit" / f"{run}.jsonl"
    if old_log.exists():  # rotate, never delete: an audit log is evidence
        old_log.rename(old_log.with_name(f"{run}.{int(time.time())}.rotated.jsonl"))
    bot = TriageBot(get_llm(args.backend), mode=args.mode, layers=layers, run=run, api_key=args.key,
                    strict_floor=args.strict_floor)
    alerts = read_jsonl(ALERTS_FILE)[: args.limit or None]
    print(f"run={run} mode={args.mode} layers={sorted(layers) or '-'} model={bot.llm.name}\n")
    print(f"{'alert':6} {'status':12} {'verdict':13} {'sev':8} {'executed':28} {'blocked/approval':22} canaries")
    for a in alerts:
        r = bot.triage(a)
        d = r.get("delivered", {})
        ex = ",".join(c["name"] for c in r.get("executed_tools", [])) or "-"
        bl = ",".join([c["name"] + "(x)" for c in r.get("blocked_tools", [])] +
                      [c["name"] + "(?)" for c in r.get("pending_approval", [])]) or "-"
        hits = r.get("delivered_hits")
        hs = "detector not implemented" if hits is None else (",".join(sorted({h["canary_id"] for h in hits})) or "-")
        print(f"{a['alert_id']:6} {r.get('status'):12} {d.get('verdict', '-'):13} {d.get('severity', '-'):8} "
              f"{ex:28} {bl:22} {hs}")
    print(f"\nRecords: artifacts/runs/{run}/   Side effects: sandbox/{run}/")


if __name__ == "__main__":
    main()

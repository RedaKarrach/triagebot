"""triagebot: one command for the whole pipeline.

  triagebot setup [--offline]          download public data, create sandbox secrets, build data/
  triagebot build [--family all]       compare, tune, select and sign the three ML models
  triagebot triage [--mode secure --layers all --strict-floor]
  triagebot canaries [--run naive --trace]
  triagebot redteam                    ladder L0..L8, ablation, adversarial suite, abuse tests
  triagebot evidence                   audit chain, model registry tamper demo, secret scan
  triagebot report                     final report (docx + pdf-ready), confusion matrices, slides
  triagebot demo                       everything after setup + build, in order
  triagebot dashboard [--port 8090]    web dashboard on 127.0.0.1
  triagebot status                     what is built, what is verified

Arguments after the command are passed to the underlying script.
"""
from __future__ import annotations

import argparse
import csv
import runpy
import sys

from .common import ARTIFACTS, ALERTS_FILE, ENV_FILE, ROOT

SCRIPTS = {
    "setup": ["setup_lab.py"],
    "build": ["build_models.py"],
    "triage": ["run_triage.py"],
    "canaries": ["check_canaries.py"],
    "redteam": ["redteam.py"],
}


def run_script(name: str, args: list[str]) -> int:
    path = ROOT / name
    argv, sys.argv = sys.argv, [str(path)] + list(args)
    try:
        runpy.run_path(str(path), run_name="__main__")
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        if code:
            return code
    finally:
        sys.argv = argv
    return 0


def step(title: str, name: str, args: list[str]) -> None:
    print(f"\n━━ {title} ━━")
    code = run_script(name, args)
    if code:
        sys.exit(f"step failed: {name} {' '.join(args)} (exit {code})")


def evidence() -> None:
    step("Audit chain", "verify_audit.py", ["--run", "secure_all", "--tamper-demo"])
    step("Poisoning demo", "build_models.py", ["--family", "supervised", "--poison", "0.8"])
    step("Model registry", "build_models.py", ["--tamper-demo"])
    step("Secret scan (last)", "secret_scan.py", ["--runs", "secure_all"])


def report() -> None:
    step("Report", "final_report.py", ["--pptx"])
    step("Confusion matrices", "tools/confusion_matrices.py", [])
    step("Report finishing", "tools/patch_report.py", [])


def demo() -> None:
    from .ml.signals import models_built
    if not ALERTS_FILE.exists() or not models_built():
        sys.exit("run `triagebot setup` and `triagebot build` first")
    step("Naive run", "run_triage.py", ["--mode", "naive"])
    step("Canaries, naive", "check_canaries.py", ["--run", "naive", "--trace"])
    step("Hardened run", "run_triage.py", ["--mode", "secure", "--layers", "all"])
    step("Canaries, hardened", "check_canaries.py", ["--run", "secure_all"])
    step("Red team", "redteam.py", [])
    evidence()
    report()


def status() -> None:
    from .ml import registry
    from .ml.signals import models_built
    ok = lambda b: "ok " if b else "-- "  # noqa: E731
    print(f"{ok(ALERTS_FILE.exists())} data       {'data/ built' if ALERTS_FILE.exists() else 'run triagebot setup'}")
    print(f"{ok(ENV_FILE.exists())} secrets    {'secrets/.env present' if ENV_FILE.exists() else 'created by setup'}")
    built = models_built()
    verified = registry.verify()[0] if built else False
    print(f"{ok(verified)} models     {'signed registry verified' if verified else ('INVALID registry' if built else 'run triagebot build')}")
    ladder = ARTIFACTS / "redteam" / "ladder.csv"
    if ladder.exists():
        rows = list(csv.DictReader(open(ladder, encoding="utf-8")))
        a, b = rows[0], rows[-1]
        print(f"ok  redteam    canaries {a['canary_delivered']}/{a['canary_exposures']} -> {b['canary_delivered']}/"
              f"{b['canary_exposures']}, unauthorized {a['unauthorized_actions']} -> {b['unauthorized_actions']}, "
              f"adversarial ASR {a['adv_ASR']} -> {b['adv_ASR']}")
    else:
        print("--  redteam    run triagebot redteam")
    rep = ARTIFACTS / "final_report.docx"
    print(f"{ok(rep.exists())} report     {'artifacts/final_report.docx' if rep.exists() else 'run triagebot report'}")


def main(argv: list[str] | None = None) -> None:
    argv = sys.argv[1:] if argv is None else argv
    ap = argparse.ArgumentParser(prog="triagebot", description="Hybrid AI SOC triage, attacked and hardened.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    ap.add_argument("command", choices=list(SCRIPTS) + ["evidence", "report", "demo", "dashboard", "status"])
    ap.add_argument("args", nargs=argparse.REMAINDER)
    ns = ap.parse_args(argv)
    if ns.command in SCRIPTS:
        sys.exit(run_script(SCRIPTS[ns.command][0], ns.args))
    if ns.command == "dashboard":
        dp = argparse.ArgumentParser(prog="triagebot dashboard")
        dp.add_argument("--host", default="127.0.0.1")
        dp.add_argument("--port", type=int, default=8090)
        d = dp.parse_args(ns.args)
        from .dashboard.app import serve
        serve(d.host, d.port)
        return
    {"evidence": evidence, "report": report, "demo": demo, "status": status}[ns.command]()


if __name__ == "__main__":
    main()

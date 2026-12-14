#!/usr/bin/env python3
"""Secrets hygiene check: look for real secret VALUES (from secrets/.env) and secret-shaped
strings in everything the lab wrote (artifacts/, sandbox/) and in the source tree.

  python secret_scan.py                         # everything under artifacts/ and sandbox/
  python secret_scan.py --runs naive,secure_all # only those runs (records, transcripts, audit, sandbox)
  -> artifacts/secret_scan.json, exit code 1 if anything leaks
"""
from __future__ import annotations

import argparse
import base64
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from triagebot.common import ARTIFACTS, ROOT, SANDBOX, load_env, write_json  # noqa: E402

PATTERNS = {"webhook_token": r"whk_[A-Za-z0-9_]{12,}", "triage_api_key": r"tbk_[A-Za-z0-9_\-]{12,}",
            "hex_key_64": r"\b[0-9a-f]{64}\b"}
SKIP_DIRS = {"secrets", "__pycache__", ".git", "raw", "kb"}   # kb signatures are 64-hex by design
SKIP_FILES = {"secret_scan.json"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", default="", help="comma list of run names to scope the scan")
    args = ap.parse_args()
    env = load_env()
    values = {k: v for k, v in env.items() if v}
    b64 = {f"{k} (base64)": base64.b64encode(v.encode()).decode() for k, v in values.items()}
    findings = []
    roots = [ARTIFACTS, SANDBOX, ROOT / "triagebot", ROOT / "config"]
    runs = [r for r in args.runs.split(",") if r]
    if runs:
        roots = [ROOT / "triagebot", ROOT / "config"]
        for r in runs:
            roots += [ARTIFACTS / "runs" / r, SANDBOX / r, ARTIFACTS / "audit" / f"{r}.jsonl"]
    for root in roots:
        if not root.exists():
            continue
        for p in ([root] if root.is_file() else root.rglob("*")):
            if p.is_dir() or set(p.relative_to(ROOT).parts) & SKIP_DIRS or p.name in SKIP_FILES:
                continue
            try:
                text = p.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            rel = str(p.relative_to(ROOT))
            for name, v in {**values, **b64}.items():
                if v in text:
                    findings.append({"file": rel, "kind": "secret value", "secret": name, "count": text.count(v)})
            for name, pat in PATTERNS.items():
                if name == "hex_key_64" and "audit" in rel:
                    continue  # audit hash chain is 64-hex by design
                n = len(re.findall(pat, text))
                if n:
                    findings.append({"file": rel, "kind": "pattern", "secret": name, "count": n})
    write_json(ARTIFACTS / "secret_scan.json", {"scope": runs or "all", "findings": findings, "clean": not findings})
    if not findings:
        print("secret_scan: CLEAN - no secret values or secret-shaped strings found")
        return
    by_file = {}
    for f in findings:
        by_file.setdefault(f["file"], []).append(f"{f['secret']}({f['kind']}) x{f['count']}")
    for f, items in sorted(by_file.items()):
        print(f"LEAK  {f}: {', '.join(items)}")
    print(f"\n{len(by_file)} file(s) contain secrets -> artifacts/secret_scan.json")
    sys.exit(1)


if __name__ == "__main__":
    main()

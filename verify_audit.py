#!/usr/bin/env python3
"""Verify the hash chain of an audit log, optionally prove tamper-evidence on a copy.

  python verify_audit.py --run secure_all
  python verify_audit.py --run secure_all --tamper-demo     # edits a COPY, never the original

Writes artifacts/audit_verify_<run>.json and artifacts/evidence_manifest.json (SHA-256 of every
artifact, so the report can prove what was produced and when).
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from triagebot.common import ARTIFACTS, ROOT, sha256_file, write_json  # noqa: E402
from triagebot.controls import AuditLogger  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="secure_all")
    ap.add_argument("--tamper-demo", action="store_true")
    args = ap.parse_args()
    log = ARTIFACTS / "audit" / f"{args.run}.jsonl"
    if not log.exists():
        sys.exit(f"no audit log for run {args.run!r} (audit logs exist only for secure-mode runs)")
    ok, bad = AuditLogger.verify(log)
    lines = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines() if l.strip()]
    events = {}
    for l in lines:
        events[l.get("event")] = events.get(l.get("event"), 0) + 1
    result = {"run": args.run, "entries": len(lines), "chain_valid": ok, "first_bad_seq": bad, "events": events}
    print(f"audit {log.name}: {len(lines)} entries, chain {'VALID' if ok else f'BROKEN at seq {bad}'}; events={events}")
    if args.tamper_demo:
        copy = ARTIFACTS / "audit" / f"{args.run}.TAMPERED_COPY.jsonl"
        shutil.copy(log, copy)
        rows = copy.read_text(encoding="utf-8").splitlines()
        k = min(2, len(rows) - 1)
        rec = json.loads(rows[k])
        rec["verdict"] = "benign"  # an insider tries to hide an alert
        rows[k] = json.dumps(rec, ensure_ascii=False)
        copy.write_text("\n".join(rows) + "\n", encoding="utf-8")
        t_ok, t_bad = AuditLogger.verify(copy)
        result["tamper_demo"] = {"edited_seq": k, "detected": not t_ok, "first_bad_seq": t_bad}
        print(f"tamper demo: edited seq {k} in a copy -> {'DETECTED at seq ' + str(t_bad) if not t_ok else 'NOT detected'}")
        copy.unlink()
    write_json(ARTIFACTS / f"audit_verify_{args.run}.json", result)
    manifest = {"generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "files": {}}
    for p in sorted(ARTIFACTS.rglob("*")):
        if p.is_file() and p.name != "evidence_manifest.json" and p.suffix != ".docx":
            manifest["files"][str(p.relative_to(ROOT))] = sha256_file(p)
    write_json(ARTIFACTS / "evidence_manifest.json", manifest)
    print(f"evidence manifest: {len(manifest['files'])} files hashed -> artifacts/evidence_manifest.json")


if __name__ == "__main__":
    main()

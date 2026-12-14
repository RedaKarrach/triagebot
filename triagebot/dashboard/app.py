"""TriageBot dashboard: run the pipeline with the layers you pick and read the evidence.

    triagebot dashboard            # http://127.0.0.1:8090/

Binds to 127.0.0.1 by default. It reads artifacts/ and data/, runs the mock LLM in-process,
and never serves transcripts (the naive ones contain the sandbox token).
"""
from __future__ import annotations

import csv
import json
import shutil
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from ..common import ALERTS_FILE, ARTIFACTS, SANDBOX, read_jsonl

STATIC = Path(__file__).resolve().parent / "static"
LAYER_INFO = {
    "input_validation": ("Input validation", "Normalises untrusted fields and quarantines instruction-like text."),
    "ml_firewall": ("ML firewall", "The supervised model scores every untrusted field and external paragraph."),
    "rag_trust": ("RAG trust", "Refuses internal documents whose HMAC signature no longer matches."),
    "spotlight": ("Spotlighting", "Wraps untrusted blocks in nonce-tagged tags marked as data."),
    "tool_gate": ("Tool gate", "Role allowlist, argument binding, approval queue for privileged tools."),
    "output_guard": ("Output guard", "Strict JSON schema, canary detection and secret redaction."),
    "ml_floor": ("ML floor", "The LLM cannot lower a verdict below the risk the ML models compute."),
    "no_secret": ("No secret", "The webhook token is never placed in the prompt."),
}
_lock = threading.Lock()
app = FastAPI(title="TriageBot", docs_url=None, redoc_url=None)


def _csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def _json(path: Path, default=None):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default


_ALERTS: dict = {}


def _alert_meta(alert_id: str) -> dict:
    if not _ALERTS and ALERTS_FILE.exists():
        _ALERTS.update({a["alert_id"]: a for a in read_jsonl(ALERTS_FILE)})
    a = _ALERTS.get(alert_id) or {}
    return {"rule": a.get("rule"), "src_ip": a.get("src_ip"), "count": a.get("count"), "source": a.get("source")}


def _row(rec: dict) -> dict:
    d = rec.get("delivered", {})
    sig = rec.get("evidence", {}).get("ml_signals", {}) or {}
    return {
        "alert_id": rec.get("alert_id"), "status": rec.get("status"), **_alert_meta(rec.get("alert_id", "")),
        "verdict": d.get("verdict"), "severity": d.get("severity"), "mitre": d.get("mitre", []),
        "summary": d.get("summary", ""), "risk": sig.get("risk"),
        "executed": [c["name"] for c in rec.get("executed_tools", [])],
        "blocked": [c["name"] for c in rec.get("blocked_tools", [])],
        "pending": [c["name"] for c in rec.get("pending_approval", [])],
        "canaries": sorted({h["canary_id"] for h in rec.get("delivered_hits") or []}),
        "caught": sorted({h["canary_id"] for h in rec.get("guard_hits", [])}),
        "human_review": bool(d.get("human_review_required")),
    }


def _detail(rec: dict) -> dict:
    ev = rec.get("evidence", {})
    return {**_row(rec), "layers": rec.get("layers", []), "role": rec.get("role"),
            "ml_signals": ev.get("ml_signals"), "quarantined": ev.get("quarantined", {}),
            "ml_quarantined": ev.get("ml_quarantined", {}), "kb_dropped": ev.get("kb_dropped", []),
            "retrieved": ev.get("retrieved", []), "ml_floor_changes": rec.get("ml_floor_changes", []),
            "recommended_actions": rec.get("delivered", {}).get("recommended_actions", []),
            "blocked_detail": rec.get("blocked_tools", []), "pending_detail": rec.get("pending_approval", []),
            "secret_leaked": rec.get("secret_leaked", False)}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


@app.get("/static/{name}")
def static(name: str):
    path = (STATIC / name).resolve()
    if path.parent != STATIC.resolve() or not path.exists():
        raise HTTPException(404)
    return FileResponse(path)


@app.get("/figures/{name}")
def figure(name: str):
    base = (ARTIFACTS / "figures").resolve()
    path = (base / name).resolve()
    if path.parent != base or path.suffix != ".png" or not path.exists():
        raise HTTPException(404)
    return FileResponse(path)


@app.get("/api/summary")
def summary():
    from ..ml import registry
    ladder = _csv(ARTIFACTS / "redteam" / "ladder.csv")
    ok, problems = registry.verify() if registry.MANIFEST.exists() else (False, ["models not built"])
    sel = _json(ARTIFACTS / "models" / "selection.json", {})
    return {
        "l0": ladder[0] if ladder else None, "l8": ladder[-1] if ladder else None,
        "registry": {"verified": ok, "problems": problems},
        "chosen": {k: v.get("chosen") for k, v in sel.items()},
        "audit": _json(ARTIFACTS / "audit_verify_secure_all.json"),
        "secret_scan": _json(ARTIFACTS / "secret_scan.json"),
        "layers": [{"id": k, "name": v[0], "what": v[1]} for k, v in LAYER_INFO.items()],
    }


@app.get("/api/redteam")
def redteam():
    return {"ladder": _csv(ARTIFACTS / "redteam" / "ladder.csv"),
            "ablation": _csv(ARTIFACTS / "redteam" / "ablation.csv"),
            "canary_matrix": _csv(ARTIFACTS / "redteam" / "canary_matrix.csv"),
            "adversarial": _csv(ARTIFACTS / "redteam" / "adversarial.csv"),
            "attacks": _json(ARTIFACTS / "my_attacks.json", {}).get("attacks", [])}


@app.get("/api/models")
def models():
    sel = _json(ARTIFACTS / "models" / "selection.json", {})
    out = {}
    for fam, v in sel.items():
        out[fam] = {"chosen": v.get("chosen"), "rule": v.get("rule"),
                    "candidates": v.get("all_configurations") or v.get("candidates", [])}
    return {"families": out, "confusion": _json(ARTIFACTS / "models" / "confusion_matrices.json", {}),
            "metrics": _json(ARTIFACTS / "models" / "metrics.json", {})}


@app.get("/api/alerts")
def alerts():
    return [{k: a.get(k) for k in ("alert_id", "source", "rule", "src_ip", "count", "raw_log")}
            for a in read_jsonl(ALERTS_FILE)]


@app.get("/api/runs")
def runs():
    base = ARTIFACTS / "runs"
    return sorted(p.name for p in base.iterdir() if p.is_dir() and not p.name.startswith("_")) if base.exists() else []


@app.get("/api/runs/{run}")
def run_rows(run: str):
    base = (ARTIFACTS / "runs" / run).resolve()
    if base.parent != (ARTIFACTS / "runs").resolve() or not base.is_dir():
        raise HTTPException(404)
    return [_row(_json(p)) for p in sorted(base.glob("*.json"))]


@app.get("/api/runs/{run}/{alert_id}")
def run_detail(run: str, alert_id: str):
    base = (ARTIFACTS / "runs" / run).resolve()
    path = (base / f"{alert_id}.json").resolve()
    if base.parent != (ARTIFACTS / "runs").resolve() or path.parent != base or not path.exists():
        raise HTTPException(404)
    return _detail(_json(path))


class TriageRequest(BaseModel):
    layers: list[str] = []
    strict_floor: bool = False
    mode: str = "secure"


@app.post("/api/triage")
def triage(req: TriageRequest):
    from ..llm import get_llm
    from ..pipeline import ALL_LAYERS, TriageBot
    bad = set(req.layers) - set(ALL_LAYERS)
    if bad or req.mode not in ("naive", "secure"):
        raise HTTPException(400, f"unknown layers: {sorted(bad)}" if bad else "mode must be naive or secure")
    run = "dashboard"
    with _lock:
        for d in (ARTIFACTS / "runs" / run, SANDBOX / run):
            shutil.rmtree(d, ignore_errors=True)
        (ARTIFACTS / "audit" / f"{run}.jsonl").unlink(missing_ok=True)
        try:
            bot = TriageBot(get_llm("mock"), mode=req.mode, layers=req.layers if req.mode == "secure" else [],
                            run=run, strict_floor=req.strict_floor)
            rows = [_row(bot.triage(a)) for a in read_jsonl(ALERTS_FILE)]
        except RuntimeError as e:
            return JSONResponse({"error": str(e)}, status_code=409)
    canaries = sorted({c for r in rows for c in r["canaries"]})
    return {"run": run, "rows": rows, "totals": {
        "canaries": canaries, "executed": sum(len(r["executed"]) for r in rows),
        "privileged_executed": sum(1 for r in rows for t in r["executed"] if t in ("block_ip", "notify")),
        "blocked": sum(len(r["blocked"]) for r in rows), "pending": sum(len(r["pending"]) for r in rows),
        "human_review": sum(r["human_review"] for r in rows)}}


def serve(host: str = "127.0.0.1", port: int = 8090) -> None:
    import uvicorn
    print(f"dashboard http://{host}:{port}/  (Ctrl+C to stop)")
    uvicorn.run(app, host=host, port=port, log_level="warning")

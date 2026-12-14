"""Signed model registry: model files are only deserialised after their integrity is proven.

joblib/pickle files can execute code when loaded, so a swapped model file is remote code
execution, not just a wrong prediction (OWASP LLM03 supply chain, LLM04 poisoning).
Every file is hashed (SHA-256) into manifest.json, the manifest is signed with HMAC-SHA256
(MODEL_SIGNING_KEY in secrets/.env), and load_verified() refuses anything that does not match.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from ..common import ROOT, load_env, sha256_file

MODEL_DIR = ROOT / "models"
MANIFEST = MODEL_DIR / "manifest.json"


class ModelIntegrityError(RuntimeError):
    pass


def _key() -> bytes:
    k = load_env().get("MODEL_SIGNING_KEY")
    if not k:
        raise ModelIntegrityError("MODEL_SIGNING_KEY missing in secrets/.env (run setup_lab.py)")
    return bytes.fromhex(k)


def _sign(files: dict) -> str:
    return hmac.new(_key(), json.dumps(files, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def write_manifest(meta: dict) -> dict:
    files = {p.name: sha256_file(p) for p in sorted(MODEL_DIR.iterdir())
             if p.is_file() and p.name != "manifest.json"}
    manifest = {"files": files, "meta": meta, "signature": _sign(files)}
    MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def verify(model_dir: Path = MODEL_DIR) -> tuple[bool, list[str]]:
    problems = []
    mpath = model_dir / "manifest.json"
    if not mpath.exists():
        return False, ["manifest.json missing"]
    m = json.loads(mpath.read_text(encoding="utf-8"))
    if not hmac.compare_digest(_sign(m["files"]), m.get("signature", "")):
        problems.append("manifest signature invalid (manifest edited or wrong key)")
    for name, digest in m["files"].items():
        p = model_dir / name
        if not p.exists():
            problems.append(f"{name}: missing")
        elif not hmac.compare_digest(sha256_file(p), digest):
            problems.append(f"{name}: SHA-256 mismatch (file modified after signing)")
    extra = {p.name for p in model_dir.iterdir() if p.is_file()} - set(m["files"]) - {"manifest.json"}
    problems += [f"{x}: not in manifest" for x in sorted(extra)]
    return not problems, problems


def load_verified():
    """Return (firewall, behavior, deeplog, meta) or raise ModelIntegrityError."""
    ok, problems = verify()
    if not ok:
        raise ModelIntegrityError("; ".join(problems))
    import joblib
    from .models import DeepLogLSTM
    meta = json.loads(MANIFEST.read_text(encoding="utf-8"))["meta"]
    firewall = joblib.load(MODEL_DIR / "firewall.joblib")
    behavior = joblib.load(MODEL_DIR / "behavior.joblib")
    state = json.loads((MODEL_DIR / "deeplog.json").read_text(encoding="utf-8"))
    deeplog = DeepLogLSTM.from_state(state, MODEL_DIR / "deeplog.pt")
    return firewall, behavior, deeplog, meta

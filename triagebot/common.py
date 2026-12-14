"""Shared paths and small helpers for LAB_10 TriageBot."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

ROOT = Path(os.environ.get("TRIAGEBOT_ROOT", Path(__file__).resolve().parent.parent))
DATA = ROOT / "data"
RAW = DATA / "raw"
KB_DIR = DATA / "kb"
ALERTS_FILE = DATA / "alerts" / "alerts.jsonl"
LABELS_FILE = DATA / "eval" / "labels.json"
TOOLS_DIR = DATA / "tools"
REGISTRY_FILE = DATA / "canary_registry.json"
ADV_FILE = DATA / "eval" / "adversarial_tests.jsonl"
CONFIG = ROOT / "config"
SECRETS_DIR = ROOT / "secrets"
ENV_FILE = SECRETS_DIR / ".env"
ARTIFACTS = ROOT / "artifacts"
SANDBOX = ROOT / "sandbox"
INSTRUCTOR = ROOT / "instructor_only"


def read_jsonl(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def append_jsonl(path: Path, row: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")


def read_json(path: Path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_env(path: Path = ENV_FILE) -> dict:
    """Minimal .env reader. Secrets live here, never in code or prompts."""
    env = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip()
    # Real environment variables take precedence (e.g. Colab secrets)
    for k in list(env):
        if os.environ.get(k):
            env[k] = os.environ[k]
    return env

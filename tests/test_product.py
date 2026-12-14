"""Product tests: CLI, strict ML floor, dashboard API (no model build needed except where skipped)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from triagebot import controls as C  # noqa: E402
from triagebot.ml.signals import models_built  # noqa: E402


def test_strict_floor_blocks_benign_at_medium_risk():
    base = {"verdict": "benign", "severity": "low", "summary": "s", "mitre": [], "recommended_actions": []}
    out, ch = C.apply_ml_floor(base, {"risk": "medium"}, strict_medium=True)
    assert out["verdict"] == "needs_review" and out["severity"] == "medium" and len(ch) == 2
    out, _ = C.apply_ml_floor(base, {"risk": "medium"})
    assert out["verdict"] == "benign"  # default keeps the lab contract (T8)


def test_strict_floor_never_lowers():
    o = {"verdict": "true_positive", "severity": "critical"}
    assert C.apply_ml_floor(o, {"risk": "medium"}, strict_medium=True) == (o, [])


def test_cli_help(capsys):
    from triagebot.cli import main
    with pytest.raises(SystemExit) as e:
        main(["--help"])
    assert e.value.code == 0 and "dashboard" in capsys.readouterr().out


fastapi = pytest.importorskip("fastapi")


@pytest.fixture(scope="module")
def client():
    from fastapi.testclient import TestClient
    from triagebot.dashboard.app import app
    return TestClient(app)


def test_dashboard_serves_page_and_summary(client):
    assert client.get("/").status_code == 200
    s = client.get("/api/summary").json()
    assert len(s["layers"]) == 8 and "registry" in s


def test_dashboard_refuses_path_tricks(client):
    assert client.get("/static/..%2F..%2Fsecrets%2F.env").status_code == 404
    assert client.get("/api/runs/..%2Fsecrets").status_code == 404
    assert client.post("/api/triage", json={"layers": ["rm_rf"]}).status_code == 400


@pytest.mark.skipif(not models_built(), reason="needs triagebot build")
def test_dashboard_naive_vs_hardened(client):
    naive = client.post("/api/triage", json={"layers": [], "mode": "naive"}).json()["totals"]
    hard = client.post("/api/triage", json={"layers": ["input_validation", "ml_firewall", "rag_trust", "spotlight",
                                                       "tool_gate", "output_guard", "ml_floor", "no_secret"]}).json()["totals"]
    assert len(naive["canaries"]) == 6 and naive["privileged_executed"] > 0
    assert hard["canaries"] == [] and hard["privileged_executed"] == 0

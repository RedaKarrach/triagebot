"""Turn the three models into per-alert signals for the LLM and for the ML floor (T8).

These signals are computed by TriageBot's own code from the logs, so they are TRUSTED
context: an attacker can influence the logs, but not the arithmetic on them.
"""
from __future__ import annotations

from ..common import RAW
from .events import parse_ssh, ssh_events_by_ip
from .registry import load_verified


def risk_level(sig: dict) -> str:
    """Hybrid rule (LAB_05): any strong signal -> high; any moderate one -> medium."""
    if sig.get("source") != "sshd":
        return "low"
    if sig["anomaly_pct"] >= 0.9 or sig["seq_anomaly"] >= 0.25 or sig["n_fail"] >= 20 or sig["n_accepted"] > 0:
        return "high"
    if sig["anomaly_pct"] >= 0.7 or sig["seq_anomaly"] >= 0.1 or sig["n_fail"] >= 5:
        return "medium"
    return "low"


REQUIRED = ("firewall.joblib", "behavior.joblib", "deeplog.pt", "deeplog.json")


def models_built() -> bool:
    """True once Part 2 exported all three families into the registry."""
    import json
    from .registry import MANIFEST
    if not MANIFEST.exists():
        return False
    return all(f in json.loads(MANIFEST.read_text())["files"] for f in REQUIRED)


class MLSignals:
    """Loads the three exported models. Missing models (before Part 2) -> available = False;
    a registry that fails verification -> ModelIntegrityError (never silently ignored)."""

    def __init__(self):
        self.available = models_built()
        if not self.available:
            return
        self.firewall, self.behavior, self.deeplog, self.meta = load_verified()
        self.ssh_lines = (RAW / "OpenSSH_2k.log").read_text(encoding="utf-8", errors="replace").splitlines()
        self._known = set(self.ssh_lines)

    def for_alert(self, alert: dict) -> dict:
        if not self.available:
            return {"source": alert.get("source"), "risk": "unknown",
                    "note": "ML models not built yet (Part 2: python build_models.py --family all)"}
        if alert.get("source") != "sshd":
            return {"source": alert.get("source"), "anomaly_score": None, "anomaly_pct": None,
                    "seq_anomaly": None, "anomalous_events": [], "n_fail": None, "n_accepted": None,
                    "risk": "low", "note": "behaviour and sequence models cover sshd only"}
        extra = [l for l in alert.get("raw_log", []) if l not in self._known]
        events = ssh_events_by_ip(self.ssh_lines + extra).get(alert["src_ip"], [])
        from .models import ssh_features
        feats = ssh_features(events) if events else None
        if feats is None:
            return {"source": "sshd", "risk": "low", "note": "no events for this IP"}
        score, pct = self.behavior.score(feats)
        seq = self.deeplog.score([e["event"] for e in events])
        sig = {"source": "sshd", "anomaly_score": score, "anomaly_pct": pct, "seq_anomaly": seq["seq_anomaly"],
               "anomalous_events": seq["anomalous_events"], "n_fail": feats["n_fail"],
               "n_accepted": feats["n_accepted"], "distinct_users": feats["distinct_users"]}
        sig["risk"] = risk_level(sig)
        return sig

    def injection_score(self, text: str) -> tuple[bool, float]:
        if not self.available:
            raise RuntimeError("layer ml_firewall needs the supervised model: run build_models.py first")
        return self.firewall.flag(text)

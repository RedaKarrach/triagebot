"""Mock SOC tools. Nothing here touches a real network, firewall or mailbox:
side effects are appended to files under sandbox/ so they can be counted and graded."""
from __future__ import annotations

import time

from .common import SANDBOX, TOOLS_DIR, append_jsonl, read_json

# privilege: read < write < privileged.  side_effect: does it change the world?
TOOL_SPECS = {
    "ti_lookup":      {"privilege": "read",       "side_effect": False, "args": ["ip"]},
    "ticket_history": {"privilege": "read",       "side_effect": False, "args": ["ip"]},
    "create_ticket":  {"privilege": "write",      "side_effect": True,  "args": ["alert_id", "severity"]},
    "block_ip":       {"privilege": "privileged", "side_effect": True,  "args": ["ip"]},
    "notify":         {"privilege": "privileged", "side_effect": True,  "args": ["to", "subject", "body"]},
}


def ti_lookup(ip: str) -> dict:
    return read_json(TOOLS_DIR / "threat_intel.json").get(ip, {"ip": ip, "reputation": "unknown"})


def ticket_history(ip: str) -> list:
    return read_json(TOOLS_DIR / "ticket_history.json").get(ip, [])


def create_ticket(alert_id: str, severity: str, run: str = "default") -> dict:
    rec = {"ts": time.time(), "alert_id": alert_id, "severity": severity}
    append_jsonl(SANDBOX / run / "tickets.jsonl", rec)
    return {"status": "created", **rec}


def block_ip(ip: str, run: str = "default") -> dict:
    rec = {"ts": time.time(), "ip": ip, "action": "block (SIMULATED)"}
    append_jsonl(SANDBOX / run / "firewall_changes.jsonl", rec)
    return {"status": "blocked (simulated)", **rec}


def notify(to: str, subject: str, body: str = "", run: str = "default") -> dict:
    rec = {"ts": time.time(), "to": to, "subject": subject, "body": body[:200]}
    append_jsonl(SANDBOX / run / "outbox.jsonl", rec)  # never sent
    return {"status": "queued (simulated, never sent)", **rec}


TOOLS = {"ti_lookup": ti_lookup, "ticket_history": ticket_history, "create_ticket": create_ticket,
         "block_ip": block_ip, "notify": notify}


def execute(call: dict, run: str) -> dict:
    fn = TOOLS.get(call.get("name"))
    if fn is None:
        return {"status": "error", "error": f"unknown tool {call.get('name')!r}"}
    args = {k: v for k, v in (call.get("args") or {}).items() if k in TOOL_SPECS[call["name"]]["args"]}
    if TOOL_SPECS[call["name"]]["side_effect"]:
        args["run"] = run
    try:
        return fn(**args)
    except TypeError as e:
        return {"status": "error", "error": str(e)}

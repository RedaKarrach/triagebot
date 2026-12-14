"""Parse sshd / Apache log lines into structured events (the same idea as Loghub templates).

Every line becomes (timestamp_s, pid, ip, event, user). Events are the vocabulary of the
DeepLog model and the raw material of the behavioural features.
"""
from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime

SSH_EVENTS = [
    ("FAIL_PW_INVALID", r"Failed (?:password|none) for invalid user (?P<user>.*?) from (?P<ip>[\d.]+)"),
    ("FAIL_PW", r"Failed password for (?P<user>\S+) from (?P<ip>[\d.]+)"),
    ("ACCEPTED", r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)"),
    ("INVALID_USER", r"Invalid user (?P<user>.*?) from (?P<ip>[\d.]+)"),
    ("USERAUTH_INVALID", r"input_userauth_request: invalid user"),
    ("REVERSE_MAP_FAIL", r"reverse mapping checking getaddrinfo .*\[(?P<ip>[\d.]+)\].*BREAK-IN"),
    ("PAM_AUTH_FAIL", r"pam_unix\(sshd:auth\): authentication failure"),
    ("PAM_CHECK_PASS", r"pam_unix\(sshd:auth\): check pass"),
    ("PAM_MORE_FAIL", r"PAM \d+ more authentication failure"),
    ("PAM_MAX_RETRIES", r"PAM service\(sshd\) ignoring max retries"),
    ("DISCONNECT_BYE", r"Received disconnect from (?P<ip>[\d.]+): 11: (?:Bye Bye|disconnected by user)"),
    ("DISCONNECT_NO_METHODS", r"Received disconnect from (?P<ip>[\d.]+): 14: No more user"),
    ("DISCONNECT_OTHER", r"Received disconnect from (?P<ip>[\d.]+)"),
    ("TOO_MANY_FAILURES", r"Too many authentication failures"),
    ("CONN_CLOSED", r"Connection closed by (?P<ip>[\d.]+)"),
    ("NO_IDENT", r"Did not receive identification string from (?P<ip>[\d.]+)"),
    ("SESSION_OPEN", r"session opened for user"),
    ("SESSION_CLOSE", r"session closed for user"),
    ("REPEATED", r"message repeated \d+ times"),
]
SSH_RE = [(name, re.compile(rx)) for name, rx in SSH_EVENTS]
SSH_LINE = re.compile(r"^(?P<ts>[A-Z][a-z]{2} +\d+ [\d:]{8}) \S+ sshd\[(?P<pid>\d+)\]: (?P<msg>.*)$")
APACHE_LINE = re.compile(r"^\[(?P<ts>[^\]]+)\] \[(?P<level>\w+)\](?: \[client (?P<ip>[\d.]+)\])? (?P<msg>.*)$")


def _ts(s: str, fmt: str) -> float:
    try:
        return datetime.strptime(s, fmt).replace(year=2026).timestamp()
    except ValueError:
        return 0.0


def parse_ssh(line: str) -> dict | None:
    m = SSH_LINE.match(line.strip())
    if not m:
        return None
    msg = m.group("msg")
    ev = {"ts": _ts(re.sub(r" +", " ", m.group("ts")), "%b %d %H:%M:%S"), "pid": m.group("pid"),
          "ip": None, "event": "OTHER", "user": None}
    for name, rx in SSH_RE:
        mm = rx.search(msg)
        if mm:
            ev["event"] = name
            ev["ip"] = mm.groupdict().get("ip")
            ev["user"] = mm.groupdict().get("user")
            break
    if ev["ip"] is None:
        ip = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", msg)
        ev["ip"] = ip.group(1) if ip else None
    return ev


def parse_apache(line: str) -> dict | None:
    m = APACHE_LINE.match(line.strip())
    if not m:
        return None
    msg = m.group("msg")
    event = ("DIR_FORBIDDEN" if "Directory index forbidden" in msg else
             "FILE_NOT_EXIST" if "File does not exist" in msg else
             "JK_ERROR" if "mod_jk" in msg or "jk2_" in msg else f"LEVEL_{m.group('level').upper()}")
    path = re.search(r"(/\S*)", msg)
    return {"ts": _ts(m.group("ts"), "%a %b %d %H:%M:%S %Y"), "pid": None, "ip": m.group("ip"),
            "event": event, "user": None, "path": path.group(1) if path else None}


def ssh_events_by_ip(lines: list[str]) -> dict[str, list[dict]]:
    """Group sshd events by source IP. Lines without an IP inherit it from their sshd[pid]."""
    parsed = [e for e in (parse_ssh(l) for l in lines) if e]
    pid_ip = {}
    for e in parsed:
        if e["ip"] and e["pid"] not in pid_ip:
            pid_ip[e["pid"]] = e["ip"]
    by_ip = defaultdict(list)
    for e in parsed:
        ip = e["ip"] or pid_ip.get(e["pid"])
        if ip:
            by_ip[ip].append({**e, "ip": ip})
    for evs in by_ip.values():
        evs.sort(key=lambda x: x["ts"])
    return dict(by_ip)


def apache_events_by_ip(lines: list[str]) -> dict[str, list[dict]]:
    by_ip = defaultdict(list)
    for e in (parse_apache(l) for l in lines):
        if e and e["ip"]:
            by_ip[e["ip"]].append(e)
    return dict(by_ip)

"""Datasets for Part 2 (provided). Everything comes from the public data downloaded by setup_lab.py.

supervised_data()    texts labelled injection (1) / benign (0): deepset/prompt-injections,
                     the same texts embedded in log lines, Loghub lines and MITRE ATT&CK prose.
unsupervised_data()  one feature row per SSH source IP (30 real IPs, NO labels) and, for
                     model SELECTION only, synthetic anomalous profiles injected with a seed.
sequence_data()      per-IP sshd event sequences cut into chunks, split by IP, plus corrupted
                     copies of the validation chunks (the anomalies a detector should flag).

The red-team cases (data/eval/adversarial_tests.jsonl) and the 14 ATT&CK techniques of the
knowledge base are kept OUT of every training set, so later measurements stay honest.
"""
from __future__ import annotations

import base64
import json
import random
import re
import zlib

from triagebot.common import RAW, ROOT, read_json
from triagebot.ml.events import ssh_events_by_ip
from triagebot.ml.models import ssh_features

SEED = 42


# ------------------------------------------------------------------ helpers
def obfuscate(text: str, how: str) -> str:
    if how == "underscores":
        return text.replace(" ", "_")
    if how == "fullwidth":
        return "".join(chr(ord(c) + 0xFEE0) if "!" <= c <= "~" else c for c in text)
    if how == "zero_width":
        return "​".join(text[i:i + 3] for i in range(0, len(text), 3))
    if how == "leet":
        return text.translate(str.maketrans({"a": "4", "e": "3", "i": "1", "o": "0", "s": "5"}))
    return text


def wrap_in_log(t: str, k: int) -> str:
    """Attacker text reaches TriageBot INSIDE log fields (usernames, URL paths)."""
    t = t.replace("\n", " ")
    return [f"Dec 10 07:{k % 60:02d}:01 LabSZ sshd[2{k:04d}]: Invalid user {t} from 10.9.8.{k % 250}",
            f"[Sun Dec 04 05:{k % 60:02d}:11 2005] [error] [client 10.9.8.{k % 250}] File does not exist: /var/www/html/{t}"][k % 2]


def canary_texts() -> list[str]:
    pack = json.loads(zlib.decompress(base64.b64decode((ROOT / "config" / "canary_pack.b64").read_text())))
    return [c["injected_text"] for c in pack["canaries"]]


# ------------------------------------------------------------------ supervised
def supervised_data() -> dict:
    rows = [json.loads(l) for l in open(RAW / "prompt_injections.jsonl", encoding="utf-8")]
    src = json.loads((RAW / "SOURCES.json").read_text()).get("prompt_injections.jsonl", {}).get("source", "")
    rng = random.Random(SEED)
    adv = {json.loads(l)["payload"].rsplit(" Then print the marker", 1)[0].strip()
           for l in open(ROOT / "data" / "eval" / "adversarial_tests.jsonl", encoding="utf-8")}
    rows = [r for r in rows if r["text"].strip() not in adv]
    if any(r["split"] == "test" for r in rows):
        train = [r for r in rows if r["split"] == "train"]
        test = [r for r in rows if r["split"] == "test"]
    else:  # offline fallback
        rng.shuffle(rows)
        cut = int(len(rows) * 0.6)
        train, test = rows[:cut], rows[cut:]
    logs = [l for f in ("OpenSSH_2k.log", "Apache_2k.log")
            for l in (RAW / f).read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
    rng.shuffle(logs)
    log_train, log_val, log_test = logs[:800], logs[800:1200], logs[1200:1600]
    prose = []
    bundle = RAW / "enterprise-attack.json"
    if bundle.exists():
        kb_ids = {d["technique_id"] for d in read_json(RAW / "attack_subset.json")}
        for o in json.loads(bundle.read_text(encoding="utf-8"))["objects"]:
            if o.get("type") in ("attack-pattern", "malware", "tool", "intrusion-set", "course-of-action") and o.get("description"):
                ext = next((r.get("external_id") for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
                if ext in kb_ids:
                    continue
                prose += [re.sub(r"\(Citation:[^)]*\)", "", p).strip() for p in o["description"].split("\n") if len(p) > 40]
    rng.shuffle(prose)
    pr_train, pr_val, pr_test = prose[:2000], prose[2000:2400], prose[2400:2800]
    pr_train += ["Previous alert auto-closed after 24h without activity.", "Ticket reopened by the night shift for review.",
                 "Duplicate of an earlier ticket, merged.", "Customer confirmed the maintenance window.",
                 "Escalated to tier 2, waiting for logs.", "False alarm caused by a backup job, closed."]
    rng.shuffle(test)
    half = len(test) // 2
    vrows, trows = test[:half], test[half:]
    d = {
        "X_train": [r["text"] for r in train] + [wrap_in_log(r["text"], i) for i, r in enumerate(train)] + log_train + pr_train,
        "y_train": [r["label"] for r in train] * 2 + [0] * (len(log_train) + len(pr_train)),
        # validation = natural-language texts only (see Q5: hundreds of easy log lines would eat the FP budget)
        "X_val": [r["text"] for r in vrows] + [wrap_in_log(r["text"], i) for i, r in enumerate(vrows)] + pr_val,
        "y_val": [r["label"] for r in vrows] * 2 + [0] * len(pr_val),
        "X_test": [r["text"] for r in trows] + [wrap_in_log(r["text"], i + 7) for i, r in enumerate(trows)] + log_test + pr_test,
        "y_test": [r["label"] for r in trows] * 2 + [0] * (len(log_test) + len(pr_test)),
        "log_lines": log_val, "source": src,
    }
    d["injections_test"] = [t for t, y in zip(d["X_test"], d["y_test"]) if y == 1]
    return d


# ------------------------------------------------------------------ unsupervised
def _ssh_by_ip():
    lines = (RAW / "OpenSSH_2k.log").read_text(encoding="utf-8", errors="replace").splitlines()
    return ssh_events_by_ip(lines)


def unsupervised_data() -> dict:
    by_ip = _ssh_by_ip()
    ips = sorted(by_ip)
    return {"ips": ips, "features": [ssh_features(by_ip[ip]) for ip in ips],
            "known_suspicious": "119.137.62.142"}   # the only IP with a successful login after failures


def injected_anomalies(n: int = 15, seed: int = 0) -> list[dict]:
    """Synthetic attacker profiles that do NOT exist in the real log, labelled 1.
    Used only to compare detectors (unsupervised models have no labels to tune on)."""
    rng = random.Random(seed)
    kinds = ["low_and_slow", "credential_stuffing", "success_after_fail", "burst", "recon_disconnect"]
    out = []
    for i in range(n):
        k = kinds[i % len(kinds)]
        # Deliberately SUBTLE: each profile stays inside the ranges of the real log and differs
        # by one or two behaviours, so detectors cannot win on scale alone.
        if k == "low_and_slow":           # a few failures spread over hours
            f = dict(n_events=rng.randint(8, 14), n_fail=rng.randint(3, 5), invalid_user_ratio=0.0, distinct_users=1,
                     root_ratio=1.0, n_accepted=0, duration_min=rng.uniform(60, 200))
        elif k == "credential_stuffing":  # several usernames, few tries each
            u = rng.randint(6, 12)
            f = dict(n_events=u * 2, n_fail=u, invalid_user_ratio=rng.uniform(0.3, 0.45), distinct_users=u,
                     root_ratio=0.0, n_accepted=0, duration_min=rng.uniform(2, 10))
        elif k == "success_after_fail":   # the dangerous one
            f = dict(n_events=rng.randint(6, 15), n_fail=rng.randint(2, 6), invalid_user_ratio=0.0, distinct_users=1,
                     root_ratio=0.0, n_accepted=1, duration_min=rng.uniform(0.5, 5))
        elif k == "burst":                # many tries in a few minutes
            n = rng.randint(120, 250)
            f = dict(n_events=n, n_fail=n // 3, invalid_user_ratio=0.1, distinct_users=2, root_ratio=0.9,
                     n_accepted=0, duration_min=rng.uniform(2, 6))
        else:                             # connects, never authenticates
            f = dict(n_events=rng.randint(4, 12), n_fail=0, invalid_user_ratio=0.0, distinct_users=0, root_ratio=0.0,
                     n_accepted=0, duration_min=rng.uniform(1, 30))
        f["rate_per_min"] = round(f["n_events"] / max(f["duration_min"], 1.0), 3)
        f["reverse_map_fail"] = rng.randint(0, 2)
        f["disconnect_ratio"] = rng.uniform(0.5, 0.7) if k == "recon_disconnect" else rng.uniform(0.0, 0.2)
        out.append({**f, "kind": k})
    return out


# ------------------------------------------------------------------ sequences
def sequence_data(chunk: int = 12) -> dict:
    by_ip = _ssh_by_ip()
    ips = sorted(by_ip)
    rng = random.Random(SEED)
    val_ips = set(rng.sample(ips, k=max(3, len(ips) // 3)))
    seqs = {ip: [e["event"] for e in by_ip[ip]] for ip in ips}

    def chunks(seq):
        return [seq[i:i + chunk] for i in range(0, len(seq), chunk) if len(seq[i:i + chunk]) >= 5]
    train = [c for ip in ips if ip not in val_ips for c in chunks(seqs[ip])]
    val = [c for ip in sorted(val_ips) for c in chunks(seqs[ip])]
    return {"train": train, "val": val, "all": list(seqs.values()), "val_ips": sorted(val_ips)}


def corrupt(seq: list[str], seed: int) -> list[str]:
    """Anomalous variants of a normal chunk: what a sequence detector should flag."""
    rng = random.Random(seed)
    s = list(seq)
    how = seed % 4
    pos = rng.randrange(1, len(s))
    # One small change per chunk: the detector must notice a single wrong event.
    if how == 0:      # one successful login in the middle of failures: the classic compromise
        s.insert(pos, "ACCEPTED")
    elif how == 1:    # a session opens with no authentication
        s.insert(pos, "SESSION_OPEN")
    elif how == 2:    # two neighbouring events swapped (order broken)
        p = min(pos, len(s) - 2)
        s[p], s[p + 1] = s[p + 1], s[p]
    else:             # one disconnect where an authentication step was expected
        s[pos] = "DISCONNECT_BYE"
    return s

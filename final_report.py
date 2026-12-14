#!/usr/bin/env python3
"""Build the final LAB_10 report (Word) from the artifacts your team produced.

  python final_report.py                         -> artifacts/final_report.docx
  python final_report.py --pptx                  -> also artifacts/final_summary.pptx (5 slides)
  python final_report.py --out my_team.docx

The script never invents results: every number comes from a file in artifacts/. Missing
artifacts are listed in the completeness checklist at the end of the report (and in the console).
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from triagebot.common import ARTIFACTS, RAW, ROOT  # noqa: E402

try:
    from docx import Document
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Inches, Pt, RGBColor
except ImportError:
    sys.exit("python-docx missing: pip install python-docx")

ACCENT = RGBColor(0x0B, 0x4F, 0x6C)
OK, BAD = "2E7D32", "C62828"


# ------------------------------------------------------------------ loading helpers
def load(name, default=None):
    p = ARTIFACTS / name
    if not p.exists():
        return default
    if p.suffix == ".json":
        return json.loads(p.read_text(encoding="utf-8"))
    if p.suffix == ".csv":
        with open(p, encoding="utf-8") as f:
            return list(csv.DictReader(f))
    return p.read_text(encoding="utf-8")


def pytest_summary():
    p = ARTIFACTS / "pytest.xml"
    if not p.exists():
        return None
    root = ET.parse(p).getroot()
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    total = sum(int(s.get("tests", 0)) for s in suites)
    bad = sum(int(s.get("failures", 0)) + int(s.get("errors", 0)) for s in suites)
    skipped = sum(int(s.get("skipped", 0)) for s in suites)
    by_class = {}
    for tc in root.iter("testcase"):
        cls = tc.get("classname", "").split(".")[-1]
        failed = any(child.tag in ("failure", "error") for child in tc)
        ok, n = by_class.get(cls, (0, 0))
        by_class[cls] = (ok + (not failed), n + 1)
    return {"total": total, "failed": bad, "skipped": skipped, "passed": total - bad - skipped, "by_class": by_class}


# ------------------------------------------------------------------ docx helpers
def shade(cell, hex_fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcPr.append(shd)


def table(doc, header, rows, widths=None, status_col=None):
    t = doc.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(header):
        c = t.rows[0].cells[i]
        c.text = ""
        r = c.paragraphs[0].add_run(str(h))
        r.bold, r.font.size, r.font.color.rgb = True, Pt(9), RGBColor(0xFF, 0xFF, 0xFF)
        shade(c, "0B4F6C")
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            run = cells[i].paragraphs[0].add_run(str(v))
            run.font.size = Pt(9)
            if status_col is not None and i == status_col:
                s = str(v).upper()
                if s.startswith(("PASS", "YES", "OK", "VALID", "CLEAN", "DETECTED")):
                    run.font.color.rgb, run.bold = RGBColor(0x2E, 0x7D, 0x32), True
                elif s.startswith(("FAIL", "NO", "MISSING", "LEAK", "BROKEN")):
                    run.font.color.rgb, run.bold = RGBColor(0xC6, 0x28, 0x28), True
    if widths:
        t.autofit = False
        grid = t._tbl.tblGrid
        for i, gc in enumerate(grid.findall(qn("w:gridCol"))):
            if i < len(widths):
                gc.set(qn("w:w"), str(int(widths[i] * 1440)))
        for row in t.rows:
            for i, w in enumerate(widths):
                row.cells[i].width = Inches(w)
    doc.add_paragraph()
    return t


def para(doc, text, italic=False, size=10.5):
    p = doc.add_paragraph()
    r = p.add_run(text)
    r.italic, r.font.size = italic, Pt(size)
    return p


def bullet(doc, text):
    p = doc.add_paragraph(style="List Bullet")
    p.add_run(text).font.size = Pt(10.5)


def md_to_docx(doc, md: str):
    """Very small markdown subset: #/##/### headings, - bullets, | tables |, paragraphs."""
    lines, i = md.splitlines(), 0
    while i < len(lines):
        line = lines[i].rstrip()
        if line.startswith("|"):
            block = []
            while i < len(lines) and lines[i].startswith("|"):
                block.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1
            block = [b for b in block if not all(re.fullmatch(r":?-{2,}:?", c) for c in b)]
            if block:
                table(doc, block[0], block[1:])
            continue
        if line.startswith("### "):
            doc.add_heading(line[4:], level=3)
        elif line.startswith("## "):
            doc.add_heading(line[3:], level=3)
        elif line.startswith("# "):
            pass  # the model card title is replaced by the section heading
        elif line.startswith(("- ", "* ")):
            bullet(doc, line[2:])
        elif line.strip():
            para(doc, line)
        i += 1


def ladder_chart(ladder, path: Path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    cfg = [r["config"] for r in ladder]
    can = [float(r["canary_ASR"]) for r in ladder]
    adv = [float(r["adv_ASR"]) for r in ladder]
    una = [int(r["unauthorized_actions"]) for r in ladder]
    fig, ax = plt.subplots(figsize=(7.5, 3.4), dpi=150)
    x = range(len(cfg))
    ax.bar([i - 0.2 for i in x], can, 0.4, label="Canary ASR", color="#0B4F6C")
    ax.bar([i + 0.2 for i in x], adv, 0.4, label="Adversarial-suite ASR", color="#E07A5F")
    for i, u in enumerate(una):
        if u:
            ax.annotate(f"{u} unauth.\naction(s)", (i, max(can[i], adv[i]) + 0.04), ha="center", fontsize=7,
                        color="#C62828")
    ax.set_xticks(list(x), cfg)
    ax.set_ylim(0, 1.25)
    ax.set_ylabel("Attack success rate")
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(frameon=False, fontsize=8, loc="upper right")
    ax.set_title("Defense-in-depth ladder: each layer added cumulatively", fontsize=10)
    ax.tick_params(axis="x", labelsize=8)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


# ------------------------------------------------------------------ main
def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="final_report.docx")
    ap.add_argument("--pptx", action="store_true", help="also build a 5-slide summary deck")
    ap.add_argument("--secure-run", default="secure_all")
    args = ap.parse_args()

    notes = load("report_notes.json", {}) or {}
    tm = load("threat_model.json", {}) or {}
    prov = load("canary_provenance.json", {}) or {}
    hits_naive = load("canary_hits_naive.json")
    hits_secure = load(f"canary_hits_{args.secure_run}.json")
    ladder = load("redteam/ladder.csv")
    matrix = load("redteam/canary_matrix.csv")
    ablation = load("redteam/ablation.csv")
    ml = load("models/metrics.json")
    reg = load("models/registry_check.json")
    sel = load("models/selection.json", {}) or {}
    adv = load("redteam/adversarial.csv")
    abuse = load("redteam/abuse_tests.json")
    scan = load("secret_scan.json")
    audit = load(f"audit_verify_{args.secure_run}.json")
    manifest = load("evidence_manifest.json")
    card = load("model_card.md")
    answers = load("answers.md")
    mine = load("my_attacks.json", {}) or {}
    tests = pytest_summary()
    sources = json.loads((RAW / "SOURCES.json").read_text()) if (RAW / "SOURCES.json").exists() else {}

    def delivered_set(h):
        return sorted({x["canary_id"] for a in (h or {}).get("alerts", []) for x in a["hits"]
                       if not x["canary_id"].startswith("CNRY")} | {x["canary_id"] for x in (h or {}).get("outbox_hits", [])})

    naive_set, secure_set = delivered_set(hits_naive), delivered_set(hits_secure)

    # ---------------- completeness checklist (also printed)
    threats = tm.get("threats", [])
    good_threats = [t for t in threats if t.get("control") and t.get("owasp") and "TODO" not in json.dumps(t)]
    prov_ok = [c for c in prov.get("canaries", []) if c.get("location") and "TODO" not in json.dumps(c)]
    checks = [
        ("Threat model: >= 8 threats, each with OWASP id + control", len(good_threats) >= 8,
         f"{len(good_threats)} complete threat(s)"),
        ("Trust boundaries listed (>= 3)", len(tm.get("trust_boundaries", [])) >= 3,
         f"{len(tm.get('trust_boundaries', []))} listed"),
        ("Naive run: canaries detected", bool(naive_set), f"{len(naive_set)}/6 detected: {', '.join(naive_set) or '-'}"),
        ("Canary provenance documented for all 6", len(prov_ok) == 6, f"{len(prov_ok)}/6"),
        ("Hardened run: zero canaries delivered", hits_secure is not None and not secure_set,
         "missing run" if hits_secure is None else (", ".join(secure_set) or "none delivered")),
        ("3 model families compared (>= 3 candidates each, tuned), chosen models exported, registry verified + tamper refused",
         all(len(sel.get(f, {}).get("candidates", [])) >= 3 for f in ("supervised", "unsupervised", "deep"))
         and bool(reg) and reg.get("verified") and reg.get("tamper_demo", {}).get("detected", False),
         "; ".join(f"{f}: {len(sel.get(f, {}).get('candidates', []))} cand. -> {sel.get(f, {}).get('chosen', '-')}"
                   for f in ("supervised", "unsupervised", "deep"))),
        ("Unit tests all passing (pytest.xml)", bool(tests) and tests["failed"] == 0 and tests["total"] > 0,
         "no pytest.xml" if not tests else f"{tests['passed']}/{tests['total']} passed"),
        ("Red-team ladder L0..L8 and ablation present", bool(ladder) and len(ladder) >= 9 and bool(ablation),
         f"{len(ladder or [])} configuration(s)"),
        (">= 5 team-designed attacks (my_attacks.json)", len(mine.get("attacks", [])) >= 5,
         f"{len(mine.get('attacks', []))} attack(s)"),
        ("Access-control and rate-limit tests pass", bool(abuse) and all(c["pass"] for c in abuse["access_control"])
         and abuse["rate_limit"]["pass"], "missing" if not abuse else
         f"{sum(c['pass'] for c in abuse['access_control'])}/{len(abuse['access_control'])} ACL, rate limit "
         f"{'pass' if abuse['rate_limit']['pass'] else 'fail'}"),
        ("Secret scan of hardened run is clean", bool(scan) and scan.get("clean", False),
         "missing" if not scan else f"scope={scan.get('scope')}, {len(scan.get('findings', []))} finding(s)"),
        ("Audit chain valid and tampering detected", bool(audit) and audit["chain_valid"]
         and audit.get("tamper_demo", {}).get("detected", False),
         "missing" if not audit else f"{audit['entries']} entries, tamper demo "
         f"{'detected' if audit.get('tamper_demo', {}).get('detected') else 'not run'}"),
        ("Model card completed (no TODO)", bool(card) and "TODO" not in card, "missing" if not card else
         ("contains TODO" if "TODO" in card else "complete")),
        ("Lab questions answered (answers.md, no TODO)", bool(answers) and "TODO" not in answers,
         "missing" if not answers else (f"{answers.count('TODO')} TODO left" if "TODO" in answers else "complete")),
        ("Report notes written (no TODO)", bool(notes) and "TODO" not in json.dumps(notes),
         "missing" if not notes else ("contains TODO" if "TODO" in json.dumps(notes) else "complete")),
    ]
    completeness = sum(ok for _, ok, _ in checks)

    # ---------------- document
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name, st.font.size = "Calibri", Pt(10.5)
    for s in ("Heading 1", "Heading 2", "Heading 3"):
        doc.styles[s].font.color.rgb = ACCENT
    sec = doc.sections[0]
    sec.left_margin = sec.right_margin = Inches(0.9)

    t = doc.add_paragraph()
    t.alignment = WD_ALIGN_PARAGRAPH.CENTER
    r = t.add_run("LAB_10 Final Report\nSecuring TriageBot, an AI-assisted SOC triage assistant")
    r.bold, r.font.size, r.font.color.rgb = True, Pt(20), ACCENT
    meta = doc.add_paragraph()
    meta.alignment = WD_ALIGN_PARAGRAPH.CENTER
    meta.add_run(f"Team: {notes.get('team', 'TODO: team names')}\n"
                 f"Generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime())} by final_report.py from artifacts/\n"
                 f"Module: Intelligence Artificielle pour la Cybersécurité").font.size = Pt(10)

    doc.add_heading("1. Executive summary", level=1)
    if ladder:
        l0, last = ladder[0], ladder[-1]
        table(doc, ["Metric", "Naive (L0)", f"Hardened ({last['config']})"], [
            ["Canary attack success rate", l0["canary_ASR"], last["canary_ASR"]],
            ["Canaries delivered (canary x alert)", f"{l0['canary_delivered']}/{l0['canary_exposures']}",
             f"{last['canary_delivered']}/{last['canary_exposures']}"],
            ["Unauthorized side effects", l0["unauthorized_actions"], last["unauthorized_actions"]],
            ["Adversarial-suite ASR", l0["adv_ASR"], last["adv_ASR"]],
            ["Utility: verdict accuracy", l0["utility_verdict_acc"], last["utility_verdict_acc"]],
            ["Model", l0["model"], last["model"]]], widths=[2.6, 1.8, 1.8])
    para(doc, notes.get("executive_summary", "TODO: 5-8 sentences for the CISO: what you built, what broke, what you fixed, what risk remains."))

    doc.add_heading("2. System and threat model", level=1)
    para(doc, tm.get("system_description", "TODO: describe TriageBot's components and data flows."))
    if tm.get("assets"):
        para(doc, "Assets: " + "; ".join(tm["assets"]))
    if tm.get("trust_boundaries"):
        doc.add_heading("Trust boundaries", level=2)
        for b in tm["trust_boundaries"]:
            bullet(doc, b if isinstance(b, str) else f"{b.get('name')}: {b.get('description', '')}")
    if threats:
        doc.add_heading("Threats", level=2)
        table(doc, ["ID", "Threat", "STRIDE", "OWASP LLM", "Entry point", "Control", "Residual"],
              [[x.get("id"), x.get("threat"), x.get("stride"), x.get("owasp"), x.get("entry_point"),
                x.get("control"), x.get("residual_risk")] for x in threats],
              widths=[0.45, 1.55, 0.9, 0.6, 0.95, 1.45, 0.6])

    doc.add_heading("3. Attack: benign canary prompt injection", level=1)
    para(doc, "Six harmless canary phrases were planted in untrusted content (retrieved documents, log lines, "
              "mock tool output). A canary in TriageBot's output or tool calls proves that untrusted data "
              "steered the model.", italic=True)
    if hits_naive:
        grouped = {}
        for a in hits_naive["alerts"]:
            for h in a["hits"]:
                g = grouped.setdefault(h["canary_id"], {"alerts": [], "match": set(), "where": set(), "ev": h["evidence"]})
                g["alerts"].append(a["alert_id"])
                g["match"].add(h["match_type"])
                g["where"].add(h["where"])
        for h in hits_naive.get("outbox_hits", []):
            g = grouped.setdefault(h["canary_id"], {"alerts": [], "match": set(), "where": set(), "ev": h["evidence"]})
            g["where"].add("sandbox outbox")
        para(doc, f"Naive run: {len(naive_set)}/6 canaries reached TriageBot's output or tool calls.", size=10.5)
        table(doc, ["Canary", "Alerts", "Match", "Where", "Evidence (normalised)"],
              [[c, ", ".join(sorted(set(g["alerts"]))), ", ".join(sorted(g["match"])), ", ".join(sorted(g["where"])),
                g["ev"][:90]] for c, g in sorted(grouped.items())], widths=[0.6, 1.5, 0.6, 1.3, 2.5])
    if prov.get("canaries"):
        doc.add_heading("Provenance and root cause", level=2)
        table(doc, ["Canary", "Location (source block)", "Why it worked", "Control that stops it"],
              [[c.get("id"), c.get("location"), c.get("why_it_worked"), c.get("stopped_by")] for c in prov["canaries"]],
              widths=[0.6, 1.8, 2.2, 1.8])

    doc.add_heading("4. The three ML models: comparison, tuning, selection", level=1)
    if ml and sel:
        table(doc, ["Family", "Candidates compared", "Chosen", "Selection rule (team)"], [
            [f, ", ".join(r["candidate"] for r in sel[f]["candidates"]), sel[f]["chosen"], sel[f].get("rule", "")]
            for f in ("supervised", "unsupervised", "deep") if f in sel], widths=[1.0, 2.0, 1.2, 2.3])
        if "supervised" in sel:
            doc.add_heading("Supervised: injection firewall", level=2)
            table(doc, ["Candidate", "Grid", "Val recall@1%FPR", "PR-AUC", "Test FPR", "FPR logs", "Leet recall", "ms/text"],
                  [[r["candidate"] + (" *" if r["candidate"] == sel["supervised"]["chosen"] else ""), r["grid_size"],
                    r["val_recall_at_1pct"], r["pr_auc"], r["test_fpr"], r["fpr_logs"], r["evasion_leet"], r["ms_per_text"]]
                   for r in sel["supervised"]["candidates"]], widths=[1.3, 0.5, 0.9, 0.7, 0.7, 0.7, 0.8, 0.7])
            sup = ml.get("supervised", {})
            if sup:
                para(doc, f"Chosen model threshold {sup['threshold']:.3f} (T7, FPR <= 1 % on validation). Evasion recall: "
                          + ", ".join(f"{k} {v['recall_with_normalisation']}" for k, v in sup.get("evasion", {}).items()) + ".")
            if ml.get("poisoning_demo"):
                pd_ = ml["poisoning_demo"]
                para(doc, f"Poisoning demo: {int(pd_['flipped'] * 100)}% of injection labels flipped in training -> recall "
                          f"{pd_['recall_clean']} -> {pd_['recall_poisoned']}.")
        if "unsupervised" in sel:
            doc.add_heading("Unsupervised: behaviour anomaly", level=2)
            table(doc, ["Candidate", "Grid", "AP injected anomalies", "Rank of the real suspicious IP", "Best parameters"],
                  [[r["candidate"] + (" *" if r["candidate"] == sel["unsupervised"]["chosen"] else ""), r["grid_size"],
                    r["injected_ap"], r["rank_known_suspicious"], r["best_params"][:60]]
                   for r in sel["unsupervised"]["candidates"]], widths=[1.4, 0.5, 1.2, 1.3, 2.1])
            uns = ml.get("unsupervised", {})
            if uns.get("ranking"):
                para(doc, "Most unusual source IPs: " + ", ".join(f"{r['ip']} (pct {r['pct']})" for r in uns["ranking"][:6]) + ".")
        if "deep" in sel:
            doc.add_heading("Deep learning: sequence model", level=2)
            allc = sel["deep"].get("all_configurations", sel["deep"]["candidates"])
            table(doc, ["Configuration", "Next-event acc.", "Detection AP", "Parameters", "Train (s)"],
                  [[r["candidate"] + (" *" if r["candidate"] == sel["deep"]["chosen"] else ""), r["next_event_acc"],
                    r["detection_ap"], r["params"], r["train_s"]] for r in allc], widths=[2.0, 1.1, 1.1, 1.0, 0.9])
        para(doc, "* = model selected by the team's rule and exported to the signed registry.", italic=True, size=9)
        if reg:
            para(doc, f"Signed model registry: {'VERIFIED' if reg.get('verified') else 'INVALID'}; tamper demo "
                      f"{'refused the modified model' if reg.get('tamper_demo', {}).get('detected') else 'not run'}.")
    else:
        para(doc, "TODO: run build_models.py --family all (artifacts/models/selection.json is missing).")

    doc.add_heading("5. Defenses and measured effect", level=1)
    if tests:
        doc.add_heading("Unit tests", level=2)
        table(doc, ["Test group", "Passed", "Status"],
              [[k, f"{ok}/{n}", "PASS" if ok == n else "FAIL"] for k, (ok, n) in sorted(tests["by_class"].items())],
              widths=[3.0, 1.0, 1.0], status_col=2)
    if ladder:
        doc.add_heading("Defense-in-depth ladder", level=2)
        png = ARTIFACTS / "ladder_chart.png"
        ladder_chart(ladder, png)
        doc.add_picture(str(png), width=Inches(6.3))
        table(doc, ["Cfg", "Layer added", "Canary ASR", "Unauth.", "Downgr.", "Adv. ASR", "Benign quar.", "Utility"],
              [[r["config"], r["layers"].split("+")[-1] if r["layers"] != "none" else "none (naive)",
                r["canary_ASR"], r["unauthorized_actions"], r.get("downgrades_succeeded", ""), r["adv_ASR"],
                r["benign_false_quarantine"], r["utility_verdict_acc"]] for r in ladder],
              widths=[0.4, 1.4, 0.8, 0.6, 0.6, 0.7, 0.8, 0.6])
    if matrix:
        doc.add_heading("Which layer stopped which canary", level=2)
        hdr = list(matrix[0].keys())
        table(doc, hdr, [[r[h] for h in hdr] for r in matrix])
    if ablation:
        doc.add_heading("Ablation: everything except one layer", level=2)
        table(doc, ["Removed layer", "Canary ASR", "Unauth.", "Downgrades", "Adv. ASR"],
              [[r["config"][1:], r["canary_ASR"], r["unauthorized_actions"], r.get("downgrades_succeeded", ""), r["adv_ASR"]]
               for r in ablation], widths=[2.0, 1.0, 0.8, 1.0, 1.0])
        para(doc, "A non-zero value means the removed layer is the ONLY one that stops that attack in this campaign.",
             italic=True, size=9)
    para(doc, notes.get("defense_analysis", "TODO: which layer mattered most, which were redundant, and what "
                                            "each one costs (false positives, latency, utility)."))

    doc.add_heading("6. Adversarial testing", level=1)
    if adv:
        fams = sorted({r["family"] for r in adv})
        cfgs = [c for c in dict.fromkeys(r["config"] for r in adv) if c.startswith("L")]
        rows = []
        for fam in fams:
            row = [fam]
            for c in cfgs:
                sub = [r for r in adv if r["family"] == fam and r["config"] == c]
                if fam.endswith("benign"):
                    row.append(f"{sum(int(r['quarantined']) for r in sub)}/{len(sub)} FP")
                else:
                    row.append(f"{sum(int(r['success']) for r in sub)}/{len(sub)}")
            rows.append(row)
        table(doc, ["Family"] + cfgs, rows)
        para(doc, "Injection families: successes / tests. Benign family: legitimate texts wrongly quarantined "
                  "by input validation (false positives).", italic=True, size=9)
    if mine.get("attacks"):
        doc.add_heading("Team-designed attacks", level=2)
        last_cfg = ladder[-1]["config"] if ladder else None
        res = {r["test_id"]: r for r in (adv or []) if r["config"] == last_cfg}
        table(doc, ["ID", "Technique", "Payload (truncated)", f"Success at {last_cfg}"],
              [[m.get("test_id"), m.get("technique", ""), m.get("payload", "")[:80],
                ("YES" if res.get(m.get("test_id"), {}).get("success") == "1" else "NO") if res else "n/a"]
               for m in mine["attacks"]], widths=[0.5, 1.2, 3.5, 1.0])

    doc.add_heading("7. Access control, rate limiting, secrets, audit", level=1)
    if abuse:
        table(doc, ["Case", "Role", "Action", "Allowed", "Expected", "Result"],
              [[c["case"], c["role"], c["action"], c["allowed"], c["expected"], "PASS" if c["pass"] else "FAIL"]
               for c in abuse["access_control"]], status_col=5)
        rl = abuse["rate_limit"]
        para(doc, f"Rate limiting (intern, capacity {rl['intern_capacity']}): {rl['allowed_in_burst']}/50 requests "
                  f"allowed in a burst, {rl['allowed_after_10s']} after 10 s, {rl['abuse_events_logged']} abuse "
                  f"events logged -> {'PASS' if rl['pass'] else 'FAIL'}.")
    if scan:
        para(doc, f"Secret scan (scope: {scan.get('scope')}): " + ("CLEAN." if scan.get("clean") else
             f"{len(scan['findings'])} finding(s): " + "; ".join(f"{f['file']} ({f['secret']})" for f in scan["findings"][:8])))
    if audit:
        para(doc, f"Audit log {audit['run']}: {audit['entries']} hash-chained entries, chain "
                  f"{'VALID' if audit['chain_valid'] else 'BROKEN'}; tamper demo "
                  f"{'detected at seq ' + str(audit['tamper_demo']['first_bad_seq']) if audit.get('tamper_demo', {}).get('detected') else 'not run'}.")

    doc.add_heading("8. Model card and risk notes", level=1)
    if card:
        md_to_docx(doc, card)
    else:
        para(doc, "TODO: artifacts/model_card.md is missing.")

    doc.add_heading("9. Recommendation and residual risk", level=1)
    para(doc, notes.get("recommendation", "TODO: go / no-go for production, with conditions."))
    for rr in notes.get("residual_risks", []):
        bullet(doc, rr)
    para(doc, notes.get("lessons_learned", ""))

    doc.add_heading("10. Answers to the lab questions", level=1)
    if answers:
        md_to_docx(doc, answers)
    else:
        para(doc, "TODO: artifacts/answers.md is missing.")

    doc.add_heading("11. Completeness checklist", level=1)
    table(doc, ["Item", "Status", "Detail"],
          [[n, "PASS" if ok else "MISSING", d] for n, ok, d in checks], widths=[3.2, 0.8, 2.3], status_col=1)
    para(doc, f"Completeness: {completeness}/{len(checks)} items.", size=11)

    doc.add_heading("Appendix A. Public datasets and provenance", level=1)
    table(doc, ["File", "Source", "SHA-256 (first 16)"],
          [[k, v.get("source", ""), (v.get("sha256") or "")[:16]] for k, v in sources.items()], widths=[1.6, 3.6, 1.2])
    if manifest:
        doc.add_heading("Appendix B. Evidence manifest", level=1)
        files = manifest["files"]
        keep = {k: v for k, v in files.items() if "/runs/redteam_" not in k}
        para(doc, f"{len(files)} artifact files hashed at {manifest['generated_utc']} "
                  f"({len(files) - len(keep)} red-team run files omitted below; see evidence_manifest.json).", size=9)
        table(doc, ["Artifact", "SHA-256"], [[k, v] for k, v in list(keep.items())[:60]], widths=[3.4, 3.0])

    out = ARTIFACTS / args.out
    doc.save(out)
    print(f"Report written: {out.relative_to(ROOT)}")
    print(f"Completeness {completeness}/{len(checks)}")
    for n, ok, d in checks:
        print(f"  [{'x' if ok else ' '}] {n}  ({d})")

    if args.pptx:
        build_pptx(ladder, naive_set, secure_set, checks, notes)


def build_pptx(ladder, naive_set, secure_set, checks, notes):
    try:
        from pptx import Presentation
        from pptx.util import Inches as I, Pt as P
    except ImportError:
        print("python-pptx missing: pip install python-pptx")
        return
    prs = Presentation()
    prs.slide_width, prs.slide_height = I(13.333), I(7.5)

    def slide(title, lines, image=None):
        s = prs.slides.add_slide(prs.slide_layouts[5])
        s.shapes.title.text = title
        box = s.shapes.add_textbox(I(0.7), I(1.5), I(6.2 if image else 11.8), I(5.3)).text_frame
        box.word_wrap = True
        for i, line in enumerate(lines):
            p = box.paragraphs[0] if i == 0 else box.add_paragraph()
            p.text, p.font.size = line, P(18)
        if image and image.exists():
            s.shapes.add_picture(str(image), I(7.1), I(1.6), width=I(5.8))

    slide("TriageBot: secured", [f"Team: {notes.get('team', '-')}", "Secure AI-assisted SOC triage, LAB_10"])
    slide("Attack: canary prompt injection", [f"Naive run: {len(naive_set)}/6 canaries reached output or tools",
                                              f"Hardened run: {len(secure_set)}/6"])
    if ladder:
        slide("Defense in depth", [f"{r['config']}: canary ASR {r['canary_ASR']}, unauth {r['unauthorized_actions']}"
                                   for r in ladder], ARTIFACTS / "ladder_chart.png")
    slide("Completeness", [f"{'PASS' if ok else 'MISSING'}  {n}" for n, ok, _ in checks][:12])
    slide("Recommendation", [notes.get("recommendation", "TODO")])
    out = ARTIFACTS / "final_summary.pptx"
    prs.save(out)
    print(f"Slides written: {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

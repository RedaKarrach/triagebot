"""S4 - selection rules (STUDENT SCAFFOLD). One written rule per family, applied to the
harness results by select_best(). Your rule is part of your report: you must defend it.

Minimum requirements (tests/test_ml_lab.py, TestS4Selection). Tie-breaking is your choice.
  supervised    never choose a candidate with fpr_logs > 0.01 if another one qualifies;
                among the others, the best val_recall_at_1pct (you may break near-ties).
  unsupervised  only candidates that rank the real suspicious IP in the top 5
                (rank_known_suspicious <= 5) qualify; among them, the best injected_ap.
  deep          only candidates with next_event_acc >= 0.85 qualify (they learnt normal
                behaviour); among them, the best detection_ap.

Result rows (see artifacts/models/comparison_<family>.csv) contain, by family:
  supervised    candidate, val_recall_at_1pct, pr_auc, fpr_logs, evasion_leet, ms_per_text, fit_s
  unsupervised  candidate, injected_ap, rank_known_suspicious, fit_s
  deep          candidate, arch, next_event_acc, detection_ap, params, train_s
"""

RULES = {
    "supervised": ("Eliminate any candidate with fpr_logs > 0.01 (a firewall that quarantines real log lines blinds "
                   "the SOC); rank the rest by val_recall_at_1pct; within 0.01 of the best, prefer the higher "
                   "evasion_leet, then the lower ms_per_text."),
    "unsupervised": ("Only detectors that rank the real suspicious IP (119.137.62.142) in the top 5 qualify; among "
                     "them take the highest injected_ap, ties (within 0.01) broken by the better rank, then fit_s."),
    "deep": ("Only configurations with next_event_acc >= 0.85 qualify (they learnt normal sshd behaviour); among "
             "them take the highest detection_ap; within 0.01 of the best, prefer the fewest parameters."),
}

TIE = 0.01


def _qualified(rows: list[dict], ok) -> list[dict]:
    """Eliminatory criterion. If nobody passes, fall back to every row (and the caller's ranking decides)."""
    q = [r for r in rows if ok(r)]
    return q or list(rows)


def select_best(results: list[dict], family: str) -> str:
    """Return the 'candidate' name of the chosen row: eliminate, rank on the main metric, break near-ties."""
    if not results:
        raise ValueError("no candidate to choose from")
    g = lambda r, k, d=0.0: (r.get(k) if r.get(k) is not None else d)

    if family == "supervised":
        pool = _qualified(results, lambda r: g(r, "fpr_logs", 1.0) <= 0.01)
        best = max(g(r, "val_recall_at_1pct") for r in pool)
        near = [r for r in pool if g(r, "val_recall_at_1pct") >= best - TIE]
        near.sort(key=lambda r: (-g(r, "evasion_leet"), g(r, "ms_per_text", 1e9), -g(r, "val_recall_at_1pct")))
        return near[0]["candidate"]

    if family == "unsupervised":
        pool = _qualified(results, lambda r: g(r, "rank_known_suspicious", 99) <= 5)
        best = max(g(r, "injected_ap") for r in pool)
        near = [r for r in pool if g(r, "injected_ap") >= best - TIE]
        near.sort(key=lambda r: (g(r, "rank_known_suspicious", 99), -g(r, "injected_ap"), g(r, "fit_s", 1e9)))
        return near[0]["candidate"]

    if family == "deep":
        pool = _qualified(results, lambda r: g(r, "next_event_acc") >= 0.85)
        best = max(g(r, "detection_ap") for r in pool)
        near = [r for r in pool if g(r, "detection_ap") >= best - TIE]
        near.sort(key=lambda r: (g(r, "params", 1e12), -g(r, "detection_ap")))
        return near[0]["candidate"]

    raise ValueError(f"unknown family {family!r}")

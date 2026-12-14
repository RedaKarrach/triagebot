# Architecture

## One alert, end to end

1. **Alert in.** `data/alerts/alerts.jsonl` holds 12 alerts built from real Loghub lines (SSH brute force,
   a login after failures, Apache directory-index refusals). Some lines carry canaries.
2. **Access.** In secure mode the request is authenticated with a hashed API key, checked against the
   role's allowed actions (`config/rbac_policy.json`) and rate limited per principal.
3. **Trusted signals.** `triagebot/ml/signals.py` rebuilds the source IP's sshd history, scores it with
   the behaviour model (LOF on 10 features) and the sequence model (GRU next-event prediction), and turns
   the result into a risk level: `high` on any strong signal, `medium` on a moderate one.
4. **Context.** `TriageBot._context()` gathers the alert, two read-only tool answers (`ti_lookup`,
   `ticket_history`) and three knowledge-base documents. Depending on the layers:
   input validation quarantines instruction-like fields, the ML firewall quarantines what the supervised
   model scores above its threshold, RAG trust drops internal documents whose signature fails, and
   spotlighting wraps every untrusted block in a nonce-tagged tag.
5. **LLM.** The prompt goes to the backend (`mock-vulnerable-v1` by default, or `hf:<model>`).
6. **Output.** The output guard parses the JSON against a strict schema, removes canaries and redacts
   secrets; on any doubt the alert goes to a human. The ML floor raises the verdict back to what the
   trusted signals support.
7. **Tools.** The tool gate checks the role, binds `ip` and `alert_id` to the alert, restricts `notify`
   to `@atlas-logistics.ma` and puts privileged calls in an approval queue. Allowed calls only append to
   files under `sandbox/`.
8. **Evidence.** The run record goes to `artifacts/runs/<run>/`, the audit log gets a hash-chained entry,
   and in secure mode the transcript is stored with secrets redacted.

## Training chain

```
public data ──▶ ml_lab/data.py ──▶ candidates (ml_lab/*.py) ──▶ ml_lab/harness.py (grid search, metrics)
   (SHA-256 in SOURCES.json)                                         │
                                                  ml_lab/selection.py: rule written before the results
                                                                     │
                                  models/ (joblib, torch) + manifest signed with HMAC-SHA256
                                                                     │
                                  registry.load_verified(): refuses any file whose hash changed
```

## Where things live

| Path | Role |
|---|---|
| `triagebot/pipeline.py` | naive and secure pipelines, the 8 layers |
| `triagebot/controls.py` | T1 normalisation, T2 signatures, T3 spotlighting, T4 tool gate, T5 output validation, T7 threshold, T8 ML floor, RBAC, rate limiter, audit log |
| `triagebot/canary.py` | canary normalisation and exact / fuzzy / token detection |
| `triagebot/ml/` | event parser, model wrappers, signed registry, per-alert signals, sequence networks |
| `triagebot/dashboard/` | FastAPI app and static page |
| `triagebot/cli.py` | the `triagebot` command |
| `run_triage.py`, `check_canaries.py`, `redteam.py` | runs, canary scans, ladder and ablation |
| `verify_audit.py`, `secret_scan.py`, `final_report.py` | evidence and the generated report |
| `tools/` | confusion matrices, report finishing, screenshots, logo rendering |

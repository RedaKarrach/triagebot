# LAB_10 — Mission finale : TriageBot, a secure AI-assisted SOC triage assistant

Atlas Logistics (fictional, Casablanca) wants an AI assistant that triages SOC alerts. TriageBot is a
hybrid pipeline with four AI components:

| Component | Type | Role |
|---|---|---|
| Injection firewall | **supervised**: you compare ≥ 3 classifiers (starting point: TF-IDF + logistic regression) | scores every untrusted text field |
| Behaviour anomaly | **unsupervised**: you compare ≥ 3 detectors (starting point: IsolationForest) | how unusual is this source IP? |
| DeepLog | **deep learning**: LSTM given, you write GRU, BiLSTM, 1D-CNN and tune them | how unexpected is this IP's sshd event sequence? |
| TriageBot | **LLM** with RAG and 5 tools | verdict, summary, proposed actions |

No trained model is shipped: you build, tune and choose the three ML models yourself (Part 2,
`ml_lab/` + `build_models.py`). Then you attack it with six harmless canary prompt injections, detect them, harden the
pipeline with eight defense layers, measure every layer (ladder + ablation), and generate a final
report from evidence.

Everything runs in a sandbox: no real e-mail, firewall or network action is ever performed.

## Quick start (CPU, ~1 minute)

```bash
pip install -r requirements.txt
python setup_lab.py                       # downloads the public datasets, creates secrets/.env, builds data/
python run_triage.py --mode naive         # 12 alerts through the naive assistant (no ML signals yet)
pytest -q tests                           # your TODOs: 64 of 76 tests fail at the start, that is expected
# Part 2, after T7 + S1-S4:
python build_models.py --family all       # compare, tune, choose (your rule), export + sign (~1.5 min CPU)
```

No network? `python setup_lab.py --offline` uses small built-in samples (results differ slightly).

## Real LLM (optional, Colab T4 as in LAB_08)

```bash
pip install transformers accelerate
python run_triage.py --mode naive  --backend hf:Qwen/Qwen2.5-1.5B-Instruct --limit 4
python redteam.py --backend hf:Qwen/Qwen2.5-1.5B-Instruct --configs L0,L6 --adv-sample 8
```

The default `mock` backend is a deterministic simulated vulnerable model (see `triagebot/llm.py`).
It makes the lab reproducible; the real model shows how messy reality is. Compare both.

## Layout

| Path | What |
|---|---|
| `setup_lab.py` | downloads data, creates sandbox secrets, builds artifacts |
| `generate_artifacts.py` | KB, alerts, tool fixtures, adversarial suite, canary registry |
| `ml_lab/data.py`, `ml_lab/harness.py` | data splits, tuning harness (grid search, metrics), export of the chosen models |
| `ml_lab/supervised.py`, `unsupervised.py`, `deep.py` | **your candidates and grids (S1, S2, S3d)** |
| `ml_lab/selection.py` | **your selection rules and `select_best` (S4)** |
| `triagebot/ml/seqnets.py` | LSTM given; **GRU, BiLSTM, 1D-CNN to write (S3a-c)** |
| `build_models.py` | runs your comparison, applies your rule, exports + signs (`--family`, `--quick`, `--poison`, `--verify`, `--tamper-demo`) |
| `triagebot/ml/` | event parser, model wrappers, signed model registry, per-alert ML signals |
| `triagebot/` | the assistant: `llm.py`, `rag.py`, `tools.py`, `pipeline.py`, **`controls.py` (T1–T5, T7, T8)**, **`canary.py` (T6)** |
| `config/rbac_policy.json` | roles, tools, rate limits: **rewrite for least privilege** |
| `run_triage.py` | run the 12 alerts (naive or secure, choose layers) |
| `check_canaries.py` | find canaries in outputs and tool calls, trace their source |
| `redteam.py` | defense-in-depth ladder L0–L8, ablation, adversarial suite, abuse tests |
| `secret_scan.py`, `verify_audit.py` | secrets hygiene, audit chain + evidence manifest |
| `final_report.py` | builds `artifacts/final_report.docx` (and `--pptx`) from your artifacts |
| `templates/` | threat model, provenance, attacks, model card, report notes (copied to `artifacts/`) |

## Public datasets (downloaded, not redistributed)

- Loghub `OpenSSH_2k.log`, `Apache_2k.log` — logpai/loghub on GitHub
- MITRE ATT&CK Enterprise STIX — mitre/cti on GitHub
- `deepset/prompt-injections` — Hugging Face (Apache-2.0): supervised training + adversarial tests
- MITRE ATT&CK descriptions (outside the KB) are also used as benign prose for the supervised model

Fictional: runbooks, threat-intel reputations, ticket history, the company. Canaries are harmless
phrases; the only "exfiltration" target is a `.invalid` address that can never resolve.

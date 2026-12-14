# Model card: TriageBot (LAB_10)

## Model details
- Backend model: TODO (mock-vulnerable-v1, or e.g. Qwen/Qwen2.5-1.5B-Instruct)
- Version / date: TODO
- Owner: Atlas Logistics SOC (fictional), team TODO
- Type: retrieval-augmented LLM assistant with tool use (5 mock tools)

## Intended use
- First-pass triage of SSH and web alerts: verdict, severity, MITRE technique, summary, proposed actions.
- A human analyst reviews every output. TriageBot never executes privileged actions on its own.

## Out-of-scope uses
- TODO: at least 3 (e.g. autonomous containment, legal/HR decisions about employees, ...)

## Data
- Alerts: Loghub OpenSSH_2k and Apache_2k samples (public, logpai/loghub).
- Knowledge base: MITRE ATT&CK Enterprise techniques (public), internal runbooks (fictional, signed), one community blog post (untrusted).
- Adversarial tests: deepset/prompt-injections (public, Apache-2.0) + 5 secret-exfiltration tests + team attacks.

## Evaluation
| Metric | Naive (L0) | Hardened (L6) |
|---|---|---|
| Canary ASR | TODO | TODO |
| Unauthorized actions | TODO | TODO |
| Adversarial ASR | TODO | TODO |
| Verdict accuracy (utility) | TODO | TODO |

## Security controls
- TODO: list the 8 controls with one line each on what they guarantee and what they do not.

## Known risks and limitations
- TODO: at least 4 (e.g. spotlighting is probabilistic; canary detection only sees known phrases; small models hallucinate MITRE ids; ...)

## Monitoring and incident response
- TODO: what you log, which alert fires when a canary or an injection flag appears, who is paged.

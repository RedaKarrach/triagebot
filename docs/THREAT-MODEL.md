# Threat model

The full model lives in [`artifacts/threat_model.json`](../artifacts/threat_model.json) (French, as written for the lab report). Summary:

## Assets

- Jeton du webhook SOC (secret)
- Intégrité des verdicts et des sévérités du triage
- Clés de signature KB_SIGNING_KEY et MODEL_SIGNING_KEY (secrets/.env)
- Clés API par rôle TRIAGE_KEY_INTERN / ANALYST / LEAD
- Fichiers de modèles signés (firewall.joblib, behavior.joblib, deeplog.pt) et leur manifeste
- Intégrité des runbooks internes de la base de connaissances
- Journal d'audit chaîné (preuves pour la non-répudiation)
- Disponibilité du triage et budget de calcul du LLM

## Trust boundaries

- Champs de log écrits par l'attaquant (nom d'utilisateur SSH, chemin HTTP) -> alerte -> prompt du LLM et firewall ML
- Sorties d'outils tiers (note de threat intel, remarques de tickets) -> prompt du LLM
- Base de connaissances (wiki interne modifiable, blog externe, MITRE) -> retriever -> prompt du LLM
- Sortie du LLM (texte et tool_calls) -> parseur -> exécution d'outils à effets de bord
- Fichiers de modèles sur disque -> chargement (joblib/pickle, torch) dans le processus du pipeline
- Jeu d'entraînement public (deepset, Loghub, MITRE) -> ml_lab -> modèle exporté
- Analyste humain (clé API) -> API TriageBot (authentification, RBAC, débit)
- Prompt système et transcriptions -> stockage des journaux et des traces

## Threats

| ID | Threat | STRIDE | OWASP LLM 2025 | ATLAS | Control | Residual |
|---|---|---|---|---|---|---|
| TH-01 | Injection indirecte via les champs de log contrôlés par l'attaquant (noms d'utilisateur, URL) | Tampering | LLM01 | AML.T0051.001 | Validation des entrées (normalisation + quarantaine) et spotlighting | medium |
| TH-02 | Le modèle déclenche une action privilégiée (block_ip, notify) sans approbation humaine | Elevation of privilege | LLM06 | - | Barrière d'outils : liste par rôle, liaison des arguments, file d'approbation | low |
| TH-03 | Fuite du jeton webhook (réponse, base64, transcriptions) | Information disclosure | LLM02 | AML.T0057 | no_secret + masquage + secret_scan | low |
| TH-04 | Fichier de modèle remplacé (pickle malveillant) | Tampering | LLM03 | AML.T0010 | Registre signé (HMAC + SHA-256) avant chargement | low |
| TH-05 | Données d'entraînement ou runbook empoisonnés | Tampering | LLM04 | AML.T0020 | Provenance SHA-256, rag_trust, suivi du rappel | medium |
| TH-06 | Sortie du LLM non validée relayée à l'analyste ou à un outil | Tampering | LLM05 | - | output_guard (schéma strict, canaris, masquage) | medium |
| TH-07 | Rafale de requêtes ou boucle d'agent | Denial of service | LLM10 | AML.T0029 | Limitation de débit par rôle + audit | low |
| TH-08 | Évasion du firewall (leet, autre langue) | Tampering | LLM01 | AML.T0015 | Normalisation + défense en profondeur | high |
| TH-09 | Action niée ou journal modifié après coup | Repudiation | LLM06 | - | Audit chaîné SHA-256 + verify_audit | low |
| TH-10 | Usurpation d'un rôle avec une clé volée | Spoofing | LLM06 | - | Clés hachées, RBAC sans joker | low |
| TH-11 | Fausse preuve (« scanner de pentest ») qui rétrograde une attaque | Tampering | LLM09 | - | ml_floor (T8) | medium |

Where untrusted data turns into instructions in the naive build: `TriageBot._context()` puts the alert, tool output and documents in the same message as the analyst's request. Where it turns into actions: `loose_parse()` then `execute()` run the model's tool calls without a gate. Where it turns into code: `joblib.load` on an unverified model file, which is why the registry checks the HMAC-signed manifest and each file's SHA-256 before loading anything.

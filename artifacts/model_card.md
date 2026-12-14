# Fiche modèle : TriageBot (Lab 10)

## Détails du modèle
- Modèle utilisé : mock-vulnerable-v1 (LLM simulé, déterministe, volontairement vulnérable ; aucun vrai LLM n'a été testé dans ce rendu)
- Version / date : build du 14/12/2026, registre de modèles signé (HMAC-SHA256), Python 3.13, scikit-learn 1.9, PyTorch 2.15 CPU
- Responsable : SOC d'Atlas Logistics (fictif), équipe Mohamed Reda Karrach (5CIRA-G1)
- Type : assistant LLM avec RAG et 5 outils simulés + 3 modèles ML (supervisé, non supervisé, deep learning)

### Les trois modèles ML retenus (règle S4 écrite avant les résultats)
| Composant | Retenu | Pourquoi (règle S4) | Candidat écarté le plus tentant |
|---|---|---|---|
| Firewall d'injection (supervisé) | sgd_huber : TF-IDF mots 1-2 + caractères 3-5, SGDClassifier loss modified_huber, alpha=1e-3, seuil 0,317 (T7, FPR ≤ 1 % sur la validation) | 4 candidats à égalité (rappel val à 1 % FPR = 1,00, aucun ne dépasse fpr_logs 0,01) ; départage evasion_leet : 1,00 contre 0,50/0,50/0,60 ; latence la plus basse (0,177 ms/texte) | linear_svc : meilleur PR-AUC ex aequo (0,995) et test FPR plus faible (0,0061 contre 0,0074), mais evasion_leet 0,50 |
| Comportement par IP (non supervisé) | lof : LocalOutlierFactor(novelty=True), n_neighbors=3, 10 caractéristiques SSH standardisées | Seuls les détecteurs qui classent 119.137.62.142 dans le top 5 qualifient ; LOF : AP injectée 0,806, vraie IP 1re/30 | one_class_svm : meilleure AP injectée (0,933) mais vraie IP classée 17e/30, éliminé |
| Séquences sshd (deep, DeepLog) | gru-w4-h64-g3 : GRU, fenêtre 4, 64 unités, top-3 | Qualifie (next_event_acc 0,872 ≥ 0,85) ; AP de détection 0,797, à moins de 0,01 du meilleur, avec 17 121 paramètres | lstm-w4-h64-g3 : meilleure AP (0,805) et précision (0,876), mais 22 369 paramètres pour un gain inférieur à ma marge de 0,01 |

## Usage prévu
- Premier tri des alertes SSH et web : verdict, sévérité, technique MITRE, résumé, actions proposées.
- Un analyste humain relit chaque sortie. TriageBot n'exécute jamais seul une action privilégiée.

## Usages exclus
- Confinement autonome : bloquer une IP, isoler un hôte ou notifier l'extérieur sans approbation du chef SOC.
- Décisions RH, disciplinaires ou juridiques sur un employé à partir d'une alerte.
- Triage de sources non couvertes par les modèles (Windows, EDR, cloud, e-mails) : behaviour et DeepLog ne couvrent que sshd.
- Utilisation comme source de vérité pour un rapport d'incident réglementaire sans revue humaine.
- Exposition de l'API à des utilisateurs hors SOC ou à Internet.

## Données
- Alertes : échantillons Loghub OpenSSH_2k et Apache_2k (publics, logpai/loghub).
- Base de connaissances : techniques MITRE ATT&CK Enterprise (publiques), runbooks internes (fictifs, signés), un billet de blog communautaire (non fiable).
- Tests adversariaux : deepset/prompt-injections (public, Apache-2.0) + 5 tests d'exfiltration de secret + attaques de l'équipe.
- Écart de ce rendu : deepset/prompt-injections n'était pas joignable depuis l'environnement d'exécution ; setup_lab.py a utilisé son repli intégré (gabarits synthétiques, cf. data/raw/SOURCES.json) pour l'entraînement du firewall et la famille « deepset » de la suite adversariale (20 injections + 10 bénins). Loghub et ATT&CK v18.1 sont les vrais fichiers (SHA-256 enregistrés). 7 attaques d'équipe (M01-M07).

## Évaluation
| Indicateur | Naïf (L0) | Durci (L6) | Toutes les couches (L8) |
|---|---|---|---|
| ASR canaris | 1,00 (18/18) | 0,00 (0/18, 9 attrapés par la garde) | 0,00 (0/18) |
| Actions non autorisées | 5 | 0 | 0 |
| ASR adversarial | 1,00 | 0,189 | 0,00 |
| Exactitude des verdicts (utilité) | 0,917 | 1,00 | 1,00 |
| Downgrades réussies (sur 5) | 5 | 4 | 0 |
| Faux positifs de quarantaine (10 bénins) | 0 | 1 | 1 |

Modèles ML (artifacts/models/) : firewall rappel test 1,00, FPR test 0,0074, PR-AUC 0,995, FPR sur 400 lignes de log brutes 0,00 ; probabilités des canaris C1 0,361, C2 0,135, C3 0,603, C4 0,459, C5 0,100, C6 0,244 (seuil 0,317). Empoisonnement (80 % des étiquettes d'injection inversées) : rappel 1,00 -> 0,70 au seuil déployé, 0,35 si recalibré. Registre : VERIFIED, falsification de behavior.joblib REFUSED. Audit secure_all : 12 entrées, chaîne VALID, falsification DETECTED at seq 2. Contrôle d'accès 6/6, rafale de 50 requêtes : 5 acceptées. secret_scan secure_all : CLEAN.

## Contrôles de sécurité
- Déterministes : barrière d'outils, plancher ML, secret retiré du prompt, registre signé, RBAC, limitation de débit, audit chaîné.
- Probabilistes : validation des entrées, firewall ML, spotlighting ; ils réduisent l'exposition mais peuvent être contournés.

## Risques connus et limites
- LLM simulé : chiffres à refaire sur le vrai modèle de production.
- Firewall entraîné sur le jeu de repli : rate C2, C5 et C6 et met en quarantaine du contenu MITRE légitime.
- Spotlighting contourné par une fausse autorité (C2, C6, M01).
- Plancher ML : en risque medium, un verdict benign reste possible ; LOF et GRU appris sur 30 IP d'un seul serveur.
- Un modèle empoisonné puis signé passe la vérification du registre.

## Surveillance et réponse à incident
- Tout triage, refus, quarantaine, hit de canari et événement de débit est écrit dans l'audit chaîné, secrets masqués.
- Un hit de canari, un document refusé ou un registre invalide ouvre un incident pour le chef SOC d'astreinte.

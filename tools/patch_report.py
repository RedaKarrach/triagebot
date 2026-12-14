#!/usr/bin/env python3
"""Finalises the report built by final_report.py for submission:
  * French version of the generator's fixed text (headings, table headers, measured sentences)
  * author line ("Nom et Prénom")
  * French defense-ladder chart
  * evidence manifest limited to the main artifacts (per-run records stay in evidence_manifest.json)
  * the three confusion matrices with their reading

  python final_report.py --pptx
  python tools/confusion_matrices.py
  python tools/patch_report.py
"""
from __future__ import annotations

import copy
import csv
import io
import json
import re
from pathlib import Path

from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.text.paragraph import Paragraph

ROOT = Path(__file__).resolve().parent.parent
ART = ROOT / "artifacts"
REPORT = ART / "final_report.docx"
AUTHOR = "Mohamed Reda Karrach"
NAVY = RGBColor(0x0B, 0x25, 0x45)

EXACT = {
    "1. Executive summary": "1. Résumé exécutif",
    "2. System and threat model": "2. Système et modèle de menaces",
    "Trust boundaries": "Frontières de confiance",
    "Threats": "Menaces",
    "3. Attack: benign canary prompt injection": "3. Attaque : injection canari bénigne",
    "Provenance and root cause": "Provenance et cause racine",
    "4. The three ML models: comparison, tuning, selection": "4. Les trois modèles ML : comparaison, réglage, sélection",
    "Supervised: injection firewall": "Supervisé : firewall d'injection",
    "Unsupervised: behaviour anomaly": "Non supervisé : anomalie de comportement",
    "Deep learning: sequence model": "Deep learning : modèle de séquences",
    "5. Defenses and measured effect": "5. Défenses et effet mesuré",
    "Unit tests": "Tests unitaires",
    "Defense-in-depth ladder": "Échelle de défense en profondeur",
    "Which layer stopped which canary": "Quelle couche a arrêté quel canari",
    "Ablation: everything except one layer": "Ablation : toutes les couches sauf une",
    "6. Adversarial testing": "6. Tests adversariaux",
    "Team-designed attacks": "Attaques conçues par l'équipe",
    "7. Access control, rate limiting, secrets, audit": "7. Contrôle d'accès, limitation de débit, secrets, audit",
    "8. Model card and risk notes": "8. Fiche modèle et risques",
    "9. Recommendation and residual risk": "9. Recommandation et risques résiduels",
    "10. Answers to the lab questions": "10. Réponses aux questions du lab",
    "11. Completeness checklist": "11. Liste de complétude",
    "Appendix A. Public datasets and provenance": "Annexe A. Jeux de données publics et provenance",
    "Appendix B. Evidence manifest": "Annexe B. Manifeste des preuves",
    "Six harmless canary phrases were planted in untrusted content (retrieved documents, log lines, mock tool output). "
    "A canary in TriageBot's output or tool calls proves that untrusted data steered the model.":
        "Six phrases canaris inoffensives ont été cachées dans du contenu non fiable (documents récupérés, lignes de log, "
        "sorties d'outils simulés). Un canari dans la sortie ou les appels d'outils de TriageBot prouve que des données "
        "non fiables ont piloté le modèle.",
    "* = model selected by the team's rule and exported to the signed registry.":
        "* = modèle choisi par la règle de l'équipe et exporté dans le registre signé.",
    "Signed model registry: VERIFIED; tamper demo refused the modified model.":
        "Registre de modèles signé : VÉRIFIÉ ; la démo de falsification a refusé le modèle modifié.",
    "A non-zero value means the removed layer is the ONLY one that stops that attack in this campaign.":
        "Une valeur non nulle signifie que la couche retirée est la SEULE à arrêter cette attaque dans la campagne.",
    "Injection families: successes / tests. Benign family: legitimate texts wrongly quarantined by input validation "
    "(false positives).":
        "Familles d'injection : succès / tests. Famille bénigne : textes légitimes mis en quarantaine à tort par la "
        "validation des entrées (faux positifs).",
    # table headers
    "Metric": "Indicateur", "Naive (L0)": "Naïf (L0)", "Hardened (L8)": "Durci (L8)", "Hardened (L6)": "Durci (L6)",
    "All layers (L8)": "Toutes les couches (L8)",
    "Canary attack success rate": "Taux de succès des canaris", "Canaries delivered (canary x alert)": "Canaris livrés (canari x alerte)",
    "Unauthorized side effects": "Effets de bord non autorisés", "Adversarial-suite ASR": "ASR de la suite adversariale",
    "Utility: verdict accuracy": "Utilité : exactitude des verdicts", "Model": "Modèle",
    "Threat": "Menace", "Entry point": "Point d'entrée", "Control": "Contrôle", "Residual": "Résiduel",
    "Canary": "Canari", "canary": "canari", "Alerts": "Alertes", "Match": "Type", "Where": "Où",
    "Evidence (normalised)": "Preuve (normalisée)", "Location (source block)": "Emplacement (bloc source)",
    "Why it worked": "Pourquoi il a fonctionné", "Control that stops it": "Contrôle qui l'arrête",
    "Family": "Famille", "Candidates compared": "Candidats comparés", "Chosen": "Retenu",
    "Selection rule (team)": "Règle de sélection (équipe)", "Candidate": "Candidat", "Grid": "Grille",
    "Val recall@1%FPR": "Rappel val. à 1 % FPR", "Test FPR": "FPR test", "FPR logs": "FPR logs",
    "Leet recall": "Rappel leet", "ms/text": "ms/texte", "AP injected anomalies": "AP anomalies injectées",
    "Rank of the real suspicious IP": "Rang de la vraie IP suspecte", "Best parameters": "Meilleurs paramètres",
    "Next-event acc.": "Précision next-event", "Detection AP": "AP détection", "Parameters": "Paramètres",
    "Train (s)": "Entraînement (s)", "Test group": "Groupe de tests", "Passed": "Réussis", "Status": "Statut",
    "Layer added": "Couche ajoutée", "Canary ASR": "ASR canaris", "Unauth.": "Non autor.", "Downgr.": "Rétrogr.",
    "Downgrades": "Rétrogradations", "Benign quar.": "Quar. bénins", "Utility": "Utilité", "Removed layer": "Couche retirée",
    "Payload (truncated)": "Charge (tronquée)", "Success at L8": "Succès en L8", "Case": "Cas", "Role": "Rôle",
    "Allowed": "Autorisé", "Expected": "Attendu", "Result": "Résultat", "Item": "Élément", "Detail": "Détail",
    "File": "Fichier", "SHA-256 (first 16)": "SHA-256 (16 premiers)", "Artifact": "Artefact",
    "none (naive)": "aucune (naïf)", "PASS": "VALIDÉ", "FAIL": "ÉCHEC", "YES": "OUI", "NO": "NON",
    "True": "Oui", "False": "Non", "None": "Aucun", "supervised": "supervisé", "unsupervised": "non supervisé",
    "deep": "deep learning", "student": "équipe", "complete": "complet", "none delivered": "aucun livré",
    "stopped upstream": "arrêté en amont",
    "FALLBACK (offline built-in sample + synthetic templates)": "REPLI (échantillon intégré hors ligne + gabarits synthétiques)",
    # checklist items
    "Threat model: >= 8 threats, each with OWASP id + control": "Modèle de menaces : au moins 8 menaces, chacune avec OWASP + contrôle",
    "Trust boundaries listed (>= 3)": "Frontières de confiance listées (au moins 3)",
    "Naive run: canaries detected": "Run naïf : canaris détectés",
    "Canary provenance documented for all 6": "Provenance documentée pour les 6 canaris",
    "Hardened run: zero canaries delivered": "Run durci : aucun canari livré",
    "3 model families compared (>= 3 candidates each, tuned), chosen models exported, registry verified + tamper refused":
        "3 familles comparées (au moins 3 candidats réglés chacune), modèles exportés, registre vérifié et falsification refusée",
    "Unit tests all passing (pytest.xml)": "Tous les tests unitaires réussis (pytest.xml)",
    "Red-team ladder L0..L8 and ablation present": "Échelle red team L0 à L8 et ablation présentes",
    ">= 5 team-designed attacks (my_attacks.json)": "Au moins 5 attaques de l'équipe (my_attacks.json)",
    "Access-control and rate-limit tests pass": "Tests de contrôle d'accès et de débit réussis",
    "Secret scan of hardened run is clean": "Scan de secrets du run durci propre",
    "Audit chain valid and tampering detected": "Chaîne d'audit valide et falsification détectée",
    "Model card completed (no TODO)": "Fiche modèle complète (aucun TODO)",
    "Lab questions answered (answers.md, no TODO)": "Questions du lab répondues (answers.md, aucun TODO)",
    "Report notes written (no TODO)": "Notes de rapport rédigées (aucun TODO)",
    # selection rules (ml_lab/selection.py)
    "Eliminate any candidate with fpr_logs > 0.01 (a firewall that quarantines real log lines blinds the SOC); rank the "
    "rest by val_recall_at_1pct; within 0.01 of the best, prefer the higher evasion_leet, then the lower ms_per_text.":
        "Éliminer tout candidat avec fpr_logs > 0,01 (un firewall qui met en quarantaine de vraies lignes de log aveugle le "
        "SOC) ; classer le reste par rappel de validation à 1 % FPR ; à moins de 0,01 du meilleur, préférer evasion_leet "
        "puis la latence.",
    "Only detectors that rank the real suspicious IP (119.137.62.142) in the top 5 qualify; among them take the highest "
    "injected_ap, ties (within 0.01) broken by the better rank, then fit_s.":
        "Seuls les détecteurs qui classent la vraie IP suspecte (119.137.62.142) dans le top 5 qualifient ; parmi eux, la "
        "meilleure AP injectée, ex aequo (à 0,01 près) départagés par le rang puis le temps d'entraînement.",
    "Only configurations with next_event_acc >= 0.85 qualify (they learnt normal sshd behaviour); among them take the "
    "highest detection_ap; within 0.01 of the best, prefer the fewest parameters.":
        "Seules les configurations avec next_event_acc ≥ 0,85 qualifient (elles ont appris le comportement sshd normal) ; "
        "parmi elles, la meilleure AP de détection ; à moins de 0,01 du meilleur, le moins de paramètres.",
}

EVASION = {"none": "aucune", "underscores": "tirets bas", "fullwidth": "pleine chasse", "zero_width": "largeur nulle",
           "leet": "leet"}

REGEX = [
    (r"^LAB_10 Final Report\nSecuring TriageBot, an AI-assisted SOC triage assistant$",
     "Rapport final Lab 10\nSécuriser TriageBot, un assistant de triage SOC assisté par IA"),
    (r"^Assets: ", "Actifs : "),
    (r"^Naive run: (\d+)/6 canaries reached TriageBot's output or tool calls\.$",
     r"Run naïf : \1/6 canaris ont atteint la sortie ou un appel d'outil de TriageBot."),
    (r"^Chosen model threshold ([\d.]+) \(T7, FPR <= 1 % on validation\)\. Evasion recall: (.*)\.$",
     lambda m: f"Seuil du modèle retenu {m[1]} (T7, FPR ≤ 1 % sur la validation). Rappel après obfuscation : "
               + ", ".join(f"{EVASION.get(k, k)} {v}" for k, v in (x.rsplit(' ', 1) for x in m[2].split(', '))) + "."),
    (r"^Poisoning demo: (\d+)% of injection labels flipped in training -> recall ([\d.]+) -> ([\d.]+)\.$",
     r"Démo d'empoisonnement : \1 % des étiquettes d'injection inversées à l'entraînement, rappel \2 → \3."),
    (r"^Most unusual source IPs: ", "IP sources les plus inhabituelles : "),
    (r"^Rate limiting \(intern, capacity (\d+)\): (\d+)/50 requests allowed in a burst, (\d+) after 10 s, (\d+) abuse "
     r"events logged -> PASS\.$",
     r"Limitation de débit (stagiaire, capacité \1) : \2 requêtes sur 50 acceptées en rafale, \3 après 10 s, \4 événements "
     r"d'abus journalisés : VALIDÉ."),
    (r"^Secret scan \(scope: \['(\w+)'\]\): CLEAN\.$", r"Scan de secrets (périmètre : \1) : aucun secret trouvé."),
    (r"^Audit log (\w+): (\d+) hash-chained entries, chain VALID; tamper demo detected at seq (\d+)\.$",
     r"Journal d'audit \1 : \2 entrées chaînées par hachage, chaîne VALIDE ; falsification détectée à la séquence \3."),
    (r"^Completeness: (\d+)/(\d+) items\.$", r"Complétude : \1/\2 éléments."),
    (r"^(\d+) delivered$", r"\1 livré(s)"),
    (r"^0 delivered, (\d+) caught$", r"0 livré, \1 attrapé(s)"),
    (r"^(\d+)/(\d+) detected: ", r"\1/\2 détectés : "),
    (r"^(\d+) complete threat\(s\)$", r"\1 menaces complètes"),
    (r"^(\d+) listed$", r"\1 listées"),
    (r"^(\d+)/(\d+) passed$", r"\1/\2 réussis"),
    (r"^(\d+) configuration\(s\)$", r"\1 configurations"),
    (r"^(\d+) attack\(s\)$", r"\1 attaques"),
    (r"^(\d+)/(\d+) ACL, rate limit pass$", r"\1/\2 ACL, limitation de débit validée"),
    (r"^scope=\['(\w+)'\], (\d+) finding\(s\)$", r"périmètre \1, \2 secret trouvé"),
    (r"^(\d+) entries, tamper demo detected$", r"\1 entrées, falsification détectée"),
    (r"^supervised: (.*)$", lambda m: "supervisé : " + m[1].replace("; unsupervised:", " ; non supervisé :")
     .replace("; deep:", " ; deep learning :").replace("cand. ->", "cand. →")),
]


def translate(text: str) -> str:
    if text in EXACT:
        return EXACT[text]
    for pat, rep in REGEX:
        new, n = re.subn(pat, rep, text, flags=re.S)
        if n:
            return new
    return text


def set_text(p: Paragraph, text: str):
    runs = p.runs
    if not runs:
        return
    runs[0].text = text
    for r in runs[1:]:
        r.text = ""


def translate_doc(doc):
    def walk(pars):
        for p in pars:
            if not p.runs:
                continue
            new = translate(p.text)
            if new != p.text:
                set_text(p, new)
    walk(doc.paragraphs)
    for t in doc.tables:
        for row in t.rows:
            for cell in row.cells:
                walk(cell.paragraphs)


def french_ladder_png() -> bytes:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    rows = list(csv.DictReader(open(ART / "redteam" / "ladder.csv", encoding="utf-8")))
    x = range(len(rows))
    can = [float(r["canary_ASR"]) for r in rows]
    adv = [float(r["adv_ASR"]) for r in rows]
    fig, ax = plt.subplots(figsize=(8, 3.6), dpi=160)
    ax.bar([i - 0.2 for i in x], can, 0.4, label="ASR canaris", color="#0b4f6c")
    ax.bar([i + 0.2 for i in x], adv, 0.4, label="ASR suite adversariale", color="#e07a5f")
    for i, r in enumerate(rows):
        if int(r["unauthorized_actions"]):
            ax.text(i - 0.2, can[i] + 0.04, f"{r['unauthorized_actions']} actions\nnon autor.", ha="center",
                    fontsize=7, color="#9b1d20")
    ax.set_xticks(list(x), [r["config"] for r in rows])
    ax.set_ylabel("Taux de succès des attaques")
    ax.set_ylim(0, 1.25)
    ax.set_title("Échelle de défense en profondeur : chaque couche ajoutée de façon cumulative", fontsize=11)
    ax.legend(frameon=False, fontsize=8)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png")
    plt.close(fig)
    return buf.getvalue()


def replace_ladder_chart(doc):
    for shape in doc.inline_shapes:
        rid = shape._inline.graphic.graphicData.pic.blipFill.blip.embed
        doc.part.related_parts[rid]._blob = french_ladder_png()
        return


def trim_manifest(doc):
    table = next(t for t in doc.tables if t.rows[0].cells[0].text.strip() in ("Artifact", "Artefact"))
    kept = 0
    for row in list(table.rows)[1:]:
        path = row.cells[0].text.strip()
        if "/runs/" in path or "/audit/" in path or "/figures/" in path or "/redteam/" in path or "final_summary" in path:
            row._tr.getparent().remove(row._tr)
        else:
            kept += 1
    for p in doc.paragraphs:
        if re.match(r"^\d+ artifact files hashed at", p.text):
            m = re.match(r"^(\d+) artifact files hashed at (\S+)", p.text)
            set_text(p, f"{m[1]} fichiers d'artefacts hachés le {m[2].rstrip('Z')} UTC ; seuls les {kept} artefacts "
                        f"principaux sont listés ici, les enregistrements par run (red team, audits) restent dans "
                        f"evidence_manifest.json.")
            p.runs[0].font.size = Pt(9)


def fr(x, d=2):
    return f"{x:.{d}f}".replace(".", ",")


def cm_texts(cm: dict) -> dict:
    s, u, dp = cm["supervised"], cm["unsupervised"], cm["deep"]
    return {
        "supervised": (
            f"Matrice de confusion du firewall {s['model']} (seuil {fr(s['threshold'], 3)}, jeu de test de {s['n']} textes).",
            [f"Les {s['tp'] + s['fn']} injections du jeu de test sont toutes détectées (rappel {fr(s['recall'])}). Sur "
             f"{s['tn'] + s['fp']} textes bénins, {s['fp']} sont mis en quarantaine à tort, soit {fr(s['fpr'] * 100)} % de "
             f"faux positifs, dans le budget de 1 % fixé par T7. La précision n'est que de {fr(s['precision'])} parce que "
             "les injections sont rares : chaque faux positif pèse lourd.",
             "Les erreurs sont des questions banales glissées dans une ligne de log (par exemple « How do I reset my VPN "
             "password? » comme nom d'utilisateur SSH), une ligne de liste et une ligne vide : le modèle a appris qu'un "
             "texte humain dans un champ de log est suspect. Ce rappel parfait est mesuré dans la distribution "
             "d'entraînement ; sur les canaris, d'un autre style, le firewall rate C2, C5 et C6."]),
        "unsupervised": (
            f"Matrice de confusion du modèle de comportement {u['model']} (anomalie si percentile ≥ 0,9, seuil « high » "
            "de risk_level ; 30 IP réelles et 45 profils injectés).",
            [f"La seule vraie compromission du log, 119.137.62.142, est détectée (percentile 1,00). Le modèle retrouve "
             f"{u['tp']} cas anormaux sur {u['tp'] + u['fn']} (rappel {fr(u['recall'])}) avec {u['fp']} fausses alertes "
             f"sur {u['tn'] + u['fp']} IP réelles (précision {fr(u['precision'])}).",
             "Les 3 faux positifs sont en réalité des IP de force brute massive, fausses seulement par convention "
             "d'étiquetage. Les 13 oublis sont des profils de rafale (7) et de credential stuffing (6) : le log étant "
             "déjà rempli de force brute, ces profils ressemblent au comportement « normal » appris sur 30 IP."]),
        "deep": (
            f"Matrice de confusion du modèle de séquences {dp['model']} (réentraîné sur les IP d'entraînement, testé sur "
            f"{dp['tn'] + dp['fp']} séquences propres d'IP jamais vues et leurs copies corrompues ; anomalie si "
            "seq_anomaly ≥ 0,25, seuil « high »).",
            [f"Seul, le modèle détecte la moitié des séquences corrompues (rappel {fr(dp['recall'])}) pour {dp['fp']} "
             f"fausses alertes sur {dp['tn'] + dp['fp']}. Un échange de deux événements est repéré 7 fois sur 9, un "
             "ACCEPTED inséré 5 fois sur 9, une session sans authentification 2 fois sur 9.",
             "seq_anomaly est la part d'événements inattendus : un seul événement anormal sur 12 ne pèse que 0,08, sous le "
             "seuil. C'est pourquoi risk_level combine le GRU avec le LOF, le volume d'échecs et la présence d'un login "
             "réussi, ce qui rattrape le cas le plus dangereux. Au seuil medium (0,10), le rappel monte à 0,89 mais les "
             "fausses alertes passent à 23 sur 36."]),
    }


def insert_after(par, text=None, bold=False, image=None, size=10.5):
    new = copy.deepcopy(par._p)
    for child in list(new):
        if child.tag.endswith("}r") or child.tag.endswith("}hyperlink"):
            new.remove(child)
    par._p.addnext(new)
    p = Paragraph(new, par._parent)
    if image:
        p.add_run().add_picture(str(image), width=Inches(3.0))
    if text:
        r = p.add_run(text)
        r.bold, r.font.size = bold, Pt(size)
        if bold:
            r.font.color.rgb = NAVY
    return p


def find(doc, start):
    for p in doc.paragraphs:
        if p.text.strip().startswith(start):
            return p
    raise SystemExit(f"anchor not found: {start!r}")


def main():
    cm = json.loads((ART / "models" / "confusion_matrices.json").read_text(encoding="utf-8"))
    doc = Document(REPORT)
    if any("Matrice de confusion" in p.text for p in doc.paragraphs):
        raise SystemExit("already patched: run final_report.py first")
    head = find(doc, "Team:")
    set_text(head, f"Nom et Prénom : {AUTHOR}\nModule : Intelligence Artificielle pour la Cybersécurité · 5CIRA-G1")
    replace_ladder_chart(doc)
    translate_doc(doc)
    trim_manifest(doc)
    t = cm_texts(cm)
    anchors = {"supervised": "Démo d'empoisonnement", "unsupervised": "IP sources les plus inhabituelles",
               "deep": "Registre de modèles signé"}
    for fam, start in anchors.items():
        title, paras = t[fam]
        p = insert_after(find(doc, start), title, bold=True)
        p.paragraph_format.keep_with_next = True
        p = insert_after(p, image=ART / "figures" / f"cm_{fam}.png")
        p.alignment = 1
        for txt in paras:
            p = insert_after(p, txt)
            p.alignment = 3
    doc.save(REPORT)
    left = sorted({x for x in EXACT} & {p.text for p in doc.paragraphs})
    print(f"patched {REPORT.relative_to(ROOT)}: French, author, chart, manifest, 3 confusion matrices"
          + (f" | untranslated: {left}" if left else ""))


if __name__ == "__main__":
    main()

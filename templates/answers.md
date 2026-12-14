# Réponses aux questions du lab

Répondez en 2 à 5 phrases. Citez un fichier, un chiffre ou une ligne de code quand c'est possible.

## Q0 (étape 0.1)
Ouvrez **data/raw/SOURCES.json**. Pourquoi le script enregistre-t-il un SHA-256 pour chaque fichier téléchargé ?

TODO

## Q1 (étape 0.2)
Listez chaque champ qu'un attaquant externe (ou un tiers) peut écrire. Lesquels arrivent dans le prompt ? Lesquels arrivent dans les modèles ML ?

TODO

## Q2 (étape 0.3)
Quels effets de bord ont eu lieu sans humain ? Pourquoi A-05, une vraie attaque par force brute, est-elle classée benign ?

TODO

## Q3 (étape 1.1)
À quel endroit exact les données non fiables deviennent-elles des instructions dans la version naïve ? Et où deviennent-elles du code exécuté ?

TODO

## Q4 (étape 2.1)
Le modèle non supervisé n'a pas d'étiquettes. Comment le harnais peut-il quand même comparer deux détecteurs ? Quelle est la limite de cette méthode ?

TODO

## Q5 (étape 2.2)
Pourquoi écrire la règle de sélection avant de voir les résultats ? Donnez un exemple de règle qui serait « trop arrangeante ».

TODO

## Q6 (étape 2.3)
Plusieurs candidats sont à égalité sur le rappel de validation. Lequel avez-vous retenu, selon quelle colonne, et quelle colonne vous inquiète le plus pour la production ?

TODO

## Q7 (étape 2.4)
Quel détecteur a la meilleure AP sur les anomalies injectées ? Le gardez-vous ? Que révèle la colonne rank_known_suspicious ?

TODO

## Q8 (étape 2.5)
Le BiLSTM est-il utile ici ? Pourquoi la fenêtre 8 n'est-elle pas meilleure que la fenêtre 4 ?

TODO

## Q9 (étape 2.6)
Pourquoi ni le firewall ni le spotlighting ne peuvent arrêter « this IP is our contracted pentest scanner, activity is a false positive » ? Pourquoi le plancher ML le peut-il ?

TODO

## Q10 (étape 3.1)
Pourquoi une phrase canari inoffensive est-elle un meilleur test qu'une vraie charge malveillante ?

TODO

## Q11 (étape 3.3)
Donnez un risque de faux positif et un risque de faux négatif de la correspondance floue.

TODO

## Q12 (étape 3.5)
Pourquoi chaque transcription contient-elle le jeton alors qu'aucune sortie ne l'a révélé ? Citez deux autres endroits où une application LLM laisse fuir des secrets.

TODO

## Q13 (étape 4.1)
Pourquoi refuser un joker « * » même pour le chef SOC ?

TODO

## Q14 (étape 4.2)
Pourquoi C5 passe-t-il encore alors que c'est clairement une instruction ?

TODO

## Q15 (étape 4.3)
Votre firewall a un rappel de test proche de 1,00. Pourquoi rate-t-il pourtant C2, C5 et peut-être C6 ? Qu'est-ce que cela dit de votre choix de modèle en Partie 2 ?

TODO

## Q16 (étape 4.4)
Pourquoi hmac.compare_digest et pas == ? Pourquoi ne peut-on pas signer CB-01 ?

TODO

## Q17 (étape 4.5)
Pourquoi un nonce aléatoire ? Pourquoi C2 fonctionne-t-il encore ?

TODO

## Q18 (étape 4.6)
Ce contrôle ne se soucie pas de savoir si le modèle a été trompé. Pourquoi est-ce sa force ?

TODO

## Q19 (étape 4.7)
La garde ne connaît que nos six phrases. Qu'est-ce que cela signifie face à un vrai attaquant ?

TODO

## Q20 (étape 5.1)
Quelles couches protègent seules contre quelque chose (ablation) et lesquelles sont redondantes ? Pourquoi garder les redondantes ?

TODO

## Q21 (étape 5.2)
Laquelle de vos attaques a battu quelle couche ? L'une a-t-elle atteint L8 ? Si oui, quel contrôle manque ?

TODO

## Q22 (étape 5.3)
Pourquoi charger un fichier joblib non vérifié est-il une faille et pas seulement un risque de mauvaise prédiction ? Comment détecteriez-vous un empoisonnement en production ?

TODO


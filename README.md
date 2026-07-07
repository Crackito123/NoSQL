# Projet B3 Cyber — CyberCorp (Neo4j) — Groupe 7

Cartographie d'un système d'information et analyse des chemins d'attaque avec **Neo4j / Cypher**.
**Groupe 7 — Ynov Aix-en-Provence — Marin, Romain, Rayan.**

## Contenu du dossier

| Fichier | Livrable | Description |
|---|---|---|
| `presentation.html` | **Livrable 4** | Diaporama de soutenance (à ouvrir dans un navigateur) |
| `demo.html` | Bonus démo | **Démo interactive avant/après segmentation** (double-clic, aucune dépendance) |
| `livrables/01_creation_noeuds.cypher` | Livrable 1 | Création des 6 types de nœuds + contraintes |
| `livrables/02_creation_relations.cypher` | Livrable 1 | 36 relations (8 types) |
| `livrables/graphe_neo4j.png` | Livrable 1 | **Capture / visualisation du graphe** (chemin d'attaque en rouge) |
| `livrables/03_requetes_analyse.cypher` | Livrable 2 | Exploration + analyse des chemins + bonus |
| `livrables/rapport_analyse.pdf` | **Livrable 3** | Rapport d'analyse cyber (PDF, prêt à rendre) |
| `livrables/rapport_analyse.md` | Livrable 3 | Même rapport, source Markdown |
| `livrables/validation.py` | Bonus / QA | Rejoue et **vérifie** tous les résultats sans serveur Neo4j |
| `livrables/gen_graphe.py`, `md2html.py` | Outils | Génèrent l'image du graphe et le PDF (reproductibilité) |

## Comment lancer le diaporama

Double-cliquer sur `presentation.html` (aucune dépendance, tout est embarqué).

**Commandes clavier :**
- `←` / `→` (ou espace / clic) : naviguer
- `F` : plein écran
- `O` : vue d'ensemble (grille de toutes les slides, cliquables)
- taper un numéro : saut direct à une slide

## Démo avant/après (interactive)

Double-cliquer sur `demo.html` : le graphe réseau s'affiche avec les chemins d'attaque
depuis `PC-ALICE` calculés en direct. Boutons (ou touches `1` / `2`) pour couper
`SRV-DB → DC-01` puis `SRV-DB → NAS-BACKUP` (segmentation) — le nombre de chemins
retombe à **0** instantanément, la requête Cypher exécutée s'affiche. `R` : restaurer, `F` : plein écran.

## Le graphe (capture)

![Graphe CyberCorp](livrables/graphe_neo4j.png)

## Comment exécuter le projet dans Neo4j

1. Ouvrir **Neo4j Desktop** ou **Neo4j AuraDB Free**, créer une base, ouvrir *Neo4j Browser*.
2. (optionnel) repartir de zéro : `MATCH (n) DETACH DELETE n;`
3. Coller/exécuter `01_creation_noeuds.cypher`.
4. Coller/exécuter `02_creation_relations.cypher`.
5. Explorer avec `03_requetes_analyse.cypher` (requêtes une par une).

## Vérifier que tout est correct (test automatique)

```bash
python livrables/validation.py
```

Le script reconstruit le graphe et vérifie : 36 relations, chemins d'attaque
(`PC-ALICE → SRV-WEB → SRV-DB → DC-01` en 3 sauts), machines vulnérables, scoring de risque,
droits admin. Toutes les assertions doivent passer.

## Résultat clé

Depuis `PC-ALICE` (poste RH compromis par phishing), un attaquant atteint le **contrôleur de
domaine `DC-01` en 3 sauts**. Couper la connexion `SRV-DB → DC-01` (segmentation) ramène le
nombre de chemins à **0** — démonstration avant/après incluse.

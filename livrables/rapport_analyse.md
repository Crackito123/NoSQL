# Rapport d'analyse cyber — CyberCorp

**Projet B3 Cyber / Infra — Cartographie d'un SI et analyse des chemins d'attaque avec Neo4j**
**Groupe 7 — Ynov Aix-en-Provence — Marin, Romain, Rayan**

---

## 1. Présentation du système d'information modélisé

L'entreprise fictive **CyberCorp** dispose d'un système d'information interne que nous avons
modélisé sous forme de **graphe de propriétés Neo4j**. Le choix d'une base orientée graphe
est pertinent : dans une infrastructure, ce qui compte pour la sécurité ce sont les
**relations** (qui accède à quoi, quelle machine parle à quelle machine), et le graphe
représente ces relations comme des objets de première classe — ce qu'un modèle relationnel
classique exprime mal (jointures multiples et coûteuses).

### Modèle de données (6 types de nœuds, 8 types de relations)

| Type de nœud | Nombre | Propriétés principales |
|---|---:|---|
| `:User` | 5 | `name`, `role` |
| `:Machine` | 6 | `name`, `type`, `criticality`, `last_patch`, `internet_exposed` |
| `:Service` | 6 | `name`, `port` |
| `:Vulnerability` | 5 | `cve`, `name`, `score`, `patched`, `description` |
| `:Group` | 4 | `name` |
| `:Resource` | 5 | `name`, `sensitivity` |

| Relation | Sémantique |
|---|---|
| `(:User)-[:USES]->(:Machine)` | poste de travail principal |
| `(:User)-[:MEMBER_OF]->(:Group)` | appartenance à un groupe |
| `(:User)-[:ADMIN_OF]->(:Machine)` | droits d'administration directs |
| `(:Group)-[:HAS_ACCESS_TO]->(:Machine)` | accès accordé au groupe |
| `(:Machine)-[:CONNECTED_TO]->(:Machine)` | connexion réseau (orientée) |
| `(:Machine)-[:EXPOSES]->(:Service)` | service exposé sur un port |
| `(:Machine)-[:HAS_VULNERABILITY]->(:Vulnerability)` | machine vulnérable |
| `(:Machine)-[:HOSTS]->(:Resource)` | ressource hébergée |

**Total : 36 relations** (minimum requis : 20). Le graphe respecte donc toutes les contraintes
techniques du sujet (≥ 6 types de nœuds, ≥ 6 types de relations, ≥ 20 relations).

---

## 2. Schéma / capture du graphe

Visualisation complète du graphe (31 nœuds, 36 relations), colorée par label comme dans
Neo4j Browser. Le **chemin d'attaque** `CONNECTED_TO` (PC-ALICE → SRV-WEB → SRV-DB →
DC-01 / NAS-BACKUP) est mis en évidence en **rouge**.

![Graphe CyberCorp](graphe_neo4j.png)

> Cette image (`graphe_neo4j.png`) reproduit le rendu attendu de `MATCH (n) RETURN n;`.
> Pour obtenir la capture directement depuis Neo4j Browser : exécuter les scripts `01` et `02`,
> lancer `MATCH (n) RETURN n;`, puis capturer le canvas.

---

## 3. Hypothèse d'attaque

Une alerte indique que le poste **PC-ALICE** (employée RH) a été **compromis suite à un
phishing**. Nous nous plaçons du point de vue défensif : *depuis ce point d'entrée à faible
criticité, jusqu'où un attaquant peut-il se déplacer latéralement, et quelles ressources
critiques peut-il atteindre ?*

Point de départ : `PC-ALICE` (criticité **low**).
Cibles : `SRV-DB`, `DC-01`, `NAS-BACKUP`, et les ressources de sensibilité **critical**.

---

## 4. Chemins d'attaque identifiés

Requête (`03_requetes_analyse.cypher`, B2) — chemins vers les machines critiques :

```cypher
MATCH path = (:Machine {name:"PC-ALICE"})-[:CONNECTED_TO*1..5]->(t:Machine)
WHERE t.criticality = "critical"
RETURN [n IN nodes(path) | n.name] AS chemin, t.name AS cible, length(path) AS sauts;
```

**Résultat (validé) :**

| Chemin | Cible | Sauts |
|---|---|---:|
| PC-ALICE → SRV-WEB → SRV-DB → **DC-01** | DC-01 (contrôleur de domaine) | 3 |
| PC-ALICE → SRV-WEB → SRV-DB → **NAS-BACKUP** | NAS-BACKUP (sauvegardes) | 3 |

Le **nœud de passage obligé** est **SRV-DB** : les deux chemins critiques transitent par lui.
C'est le point de contrôle prioritaire à défendre. Le chemin d'attaque complet le plus
dangereux est :

1. **PC-ALICE** compromis par phishing (point d'entrée).
2. Pivot vers **SRV-WEB** — exploitation de **Log4Shell (CVE-2021-44228, score 10)**.
3. Pivot vers **SRV-DB** — qui héberge la **Base clients**, les **Secrets applicatifs** et les **Données RH**.
4. Pivot vers **DC-01** — exploitation de **Zerologon (CVE-2020-1472, score 10)** → prise de contrôle du domaine Active Directory.
5. Pivot vers **NAS-BACKUP** — les sauvegardes sont accessibles, l'entreprise perd sa capacité de restauration.

---

## 5. Machines vulnérables

Requête (B3) — vulnérabilités atteignables depuis PC-ALICE, triées par score :

| Machine | CVE | Vulnérabilité | Score |
|---|---|---|---:|
| SRV-WEB | CVE-2021-44228 | Log4Shell | 10 |
| DC-01 | CVE-2020-1472 | Zerologon | 10 |
| SRV-WEB | CVE-2022-22965 | Spring4Shell | 9.8 |
| NAS-BACKUP | CVE-2023-0001 | SMB Misconfiguration | 7.5 |

*(PC-BOB / BlueKeep n'apparaît pas : PC-BOB n'est pas atteignable depuis PC-ALICE via
`CONNECTED_TO` — il ne fait qu'émettre vers SRV-WEB.)*

**Scoring de risque par machine** (bonus, requête C1) :

| Machine | Score de risque | Criticité | Accessible depuis PC-ALICE |
|---|---:|---|:---:|
| DC-01 | 15.0 | critical | ✔ |
| SRV-WEB | 13.0 | medium | ✔ |
| NAS-BACKUP | 12.5 | critical | ✔ |
| PC-BOB | 10.8 | medium | ✘ |
| SRV-DB | 4.0 | high | ✔ |

> Remarque d'analyse : le scoring par CVE **sous-évalue SRV-DB** (aucune CVE ne lui est
> attribuée), alors qu'il est le **pivot obligatoire** vers les deux machines critiques et
> qu'il héberge trois ressources sensibles. C'est un enseignement clé : le risque d'une
> machine ne se réduit pas à ses vulnérabilités propres, sa **position dans le graphe** compte
> autant. Le graphe rend ce risque « positionnel » visible.

---

## 6. Services exposés

| Machine | Service | Port |
|---|---|---:|
| SRV-WEB | HTTP | 80 |
| SRV-WEB | HTTPS | 443 |
| SRV-DB | MongoDB | 27017 |
| DC-01 | SMB | 445 |
| PC-BOB | RDP | 3389 |

Points d'attention :
- **SRV-WEB (HTTP/HTTPS)** est exposé à Internet et porte Log4Shell → point d'entrée réseau idéal.
- **SRV-DB (MongoDB 27017)** : une base exposée sans authentification forte = fuite directe de données.
- **DC-01 (SMB 445)** : SMB sur un contrôleur de domaine, combiné à Zerologon, est explosif.
- **PC-BOB (RDP 3389)** : RDP + BlueKeep = compromission possible d'un second poste.

---

## 7. Utilisateurs et groupes à risque

Requêtes B6 et B7 :

- **charlie** (`ADMIN_OF` sur SRV-WEB, SRV-DB, DC-01, NAS-BACKUP) : un **seul compte** administre
  toutes les machines critiques. Sa compromission = compromission totale du SI. C'est un
  **point de défaillance unique** (single point of failure).
- **groupe DEV** : `HAS_ACCESS_TO` **SRV-DB** (base de données de production, criticité high).
  Un développeur n'a pas besoin d'un accès direct à la prod → droit trop permissif.
- **groupe ADMINS** : accès à DC-01 **et** NAS-BACKUP — cumul dangereux (production + sauvegarde
  sous le même groupe, aucune séparation des tâches).
- **eve** (stagiaire) : membre du groupe **RH** et partage le poste **PC-ALICE** — un compte à
  faibles privilèges mais avec accès au point d'entrée compromis.

---

## 8. Recommandations de sécurité

| # | Recommandation | Justifie par |
|---|---|---|
| R1 | **Segmenter le réseau** : supprimer/filtrer la connexion directe `SRV-DB → DC-01` | casse le chemin unique vers le domaine (voir simulation §avant/après) |
| R2 | **Isoler les postes utilisateurs des serveurs** (VLAN dédié) | `PC-ALICE → SRV-WEB` est le premier pivot |
| R3 | **Corriger Log4Shell sur SRV-WEB** (CVE-2021-44228) | vuln score 10 sur la machine d'entrée exposée à Internet |
| R4 | **Corriger Zerologon sur DC-01** (CVE-2020-1472) | vuln score 10 sur le contrôleur de domaine |
| R5 | **Revoir les droits du groupe DEV** (retirer l'accès à SRV-DB prod) | moindre privilège |
| R6 | **Séparer les rôles d'administration** (ne pas donner à un seul compte tous les serveurs) | charlie = point de défaillance unique |
| R7 | **Séparer production et sauvegarde** (groupe/compte dédié pour NAS-BACKUP, réseau isolé) | protéger la capacité de restauration |
| R8 | **Fermer/filtrer les services inutiles** (MongoDB, SMB, RDP non nécessaires en exposition) | réduire la surface d'attaque |
| R9 | **Renforcer l'authentification des comptes admin** (MFA, comptes à usage unique / PAW) | limiter l'impact d'un vol de credentials |
| R10 | **Superviser les connexions anormales** entre segments (SIEM, détection de latéralisation) | détecter un pivot en cours |

### Simulation avant / après (bonus)

En supprimant la relation `SRV-DB → DC-01` (recommandation R1), la requête de recherche de
chemin `PC-ALICE → DC-01` ne renvoie **plus aucun résultat** (0 chemin). Une seule action de
segmentation réseau **neutralise le chemin vers le contrôleur de domaine** — c'est la
démonstration concrète de la valeur de l'analyse par graphe. *(Scripts `03_...cypher`, section D.)*

---

## 9. Conclusion

La modélisation en graphe a permis de transformer un inventaire statique (machines, comptes,
vulnérabilités) en une **carte des chemins d'attaque exploitable**. Trois enseignements :

1. Depuis un simple poste RH compromis, un attaquant atteint le contrôleur de domaine en
   **3 sauts** et toutes les ressources critiques de l'entreprise.
2. Le risque n'est pas seulement porté par les vulnérabilités, mais par la **position des
   machines dans le graphe** (SRV-DB, pivot sans CVE, est pourtant central).
3. Une **action de segmentation ciblée** (couper `SRV-DB → DC-01`) suffit à casser le chemin
   principal — le graphe permet de **prioriser** les défenses au lieu de tout corriger à
   l'aveugle.

Neo4j et Cypher constituent donc un outil puissant d'aide à la décision défensive :
cartographier, questionner, simuler, prioriser.

---

*Livrables associés : `01_creation_noeuds.cypher`, `02_creation_relations.cypher`,
`03_requetes_analyse.cypher`, `validation.py` (validation automatique de tous les résultats
ci-dessus), `presentation.html` (support de soutenance).*

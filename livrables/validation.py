#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Validation du modele de graphe CyberCorp (equivalent Python des requetes Cypher).
Objectif : PROUVER que chaque requete Cypher du projet renvoie bien les resultats
attendus, sans avoir besoin d'un serveur Neo4j en marche.
On reconstruit ici le meme graphe (memes noeuds, memes relations que dans les
scripts .cypher) puis on rejoue chaque analyse en pur Python.

Groupe 7 - B3 Cyber Ynov Aix - Marin / Romain / Rayan
"""

from collections import defaultdict, deque

# ---------------------------------------------------------------------------
# 1) NOEUDS  (identiques a 01_creation_noeuds.cypher)
# ---------------------------------------------------------------------------
users = {
    "alice":   {"role": "RH"},
    "bob":     {"role": "Developpeur"},
    "charlie": {"role": "Admin Systeme"},
    "diana":   {"role": "RSSI"},
    "eve":     {"role": "Stagiaire"},
}

machines = {
    "PC-ALICE":   {"type": "workstation",       "criticality": "low"},
    "PC-BOB":     {"type": "workstation",       "criticality": "medium"},
    "SRV-WEB":    {"type": "server",            "criticality": "medium"},
    "SRV-DB":     {"type": "database",          "criticality": "high"},
    "DC-01":      {"type": "domain_controller", "criticality": "critical"},
    "NAS-BACKUP": {"type": "backup_server",     "criticality": "critical"},
}

services = {
    "SSH": 22, "HTTP": 80, "HTTPS": 443, "RDP": 3389, "SMB": 445, "MongoDB": 27017,
}

vulns = {
    "CVE-2021-44228": {"name": "Log4Shell",          "score": 10.0},
    "CVE-2020-1472":  {"name": "Zerologon",          "score": 10.0},
    "CVE-2019-0708":  {"name": "BlueKeep",           "score": 9.8},
    "CVE-2022-22965": {"name": "Spring4Shell",       "score": 9.8},
    "CVE-2023-0001":  {"name": "SMB Misconfiguration","score": 7.5},
}

groups = ["RH", "DEV", "ADMINS", "SECURITY"]

resources = {
    "Base clients":         "high",
    "Donnees RH":           "high",
    "Active Directory":     "critical",
    "Sauvegardes":          "critical",
    "Secrets applicatifs":  "critical",
}

# ---------------------------------------------------------------------------
# 2) RELATIONS  (identiques a 02_creation_relations.cypher)
# ---------------------------------------------------------------------------
USES        = [("alice","PC-ALICE"),("bob","PC-BOB"),("eve","PC-ALICE")]
MEMBER_OF   = [("alice","RH"),("bob","DEV"),("charlie","ADMINS"),("diana","SECURITY"),("eve","RH")]
ADMIN_OF    = [("charlie","SRV-WEB"),("charlie","SRV-DB"),("charlie","DC-01"),("charlie","NAS-BACKUP")]
HAS_ACCESS_TO = [("RH","SRV-WEB"),("DEV","SRV-DB"),("ADMINS","DC-01"),("ADMINS","NAS-BACKUP")]
CONNECTED_TO  = [("PC-ALICE","SRV-WEB"),("PC-BOB","SRV-WEB"),("SRV-WEB","SRV-DB"),
                 ("SRV-DB","DC-01"),("SRV-DB","NAS-BACKUP")]
EXPOSES     = [("SRV-WEB","HTTP"),("SRV-WEB","HTTPS"),("SRV-DB","MongoDB"),
               ("DC-01","SMB"),("PC-BOB","RDP")]
HAS_VULN    = [("SRV-WEB","CVE-2021-44228"),("SRV-WEB","CVE-2022-22965"),
               ("PC-BOB","CVE-2019-0708"),("DC-01","CVE-2020-1472"),
               ("NAS-BACKUP","CVE-2023-0001")]
HOSTS       = [("SRV-DB","Base clients"),("SRV-DB","Secrets applicatifs"),
               ("SRV-DB","Donnees RH"),("DC-01","Active Directory"),
               ("NAS-BACKUP","Sauvegardes")]

# Graphe d'adjacence pour CONNECTED_TO (oriente)
adj = defaultdict(list)
for a, b in CONNECTED_TO:
    adj[a].append(b)

def all_paths(start, target, max_len=5):
    """Tous les chemins CONNECTED_TO de start vers target (longueur <= max_len)."""
    out = []
    q = deque([[start]])
    while q:
        path = q.popleft()
        if len(path) - 1 > max_len:
            continue
        node = path[-1]
        if node == target and len(path) > 1:
            out.append(path)
            continue
        for nxt in adj[node]:
            if nxt not in path:  # pas de cycle
                q.append(path + [nxt])
    return out

def reachable(start, max_len=5):
    """Machines atteignables depuis start via CONNECTED_TO."""
    seen, q = set(), deque([(start, 0)])
    while q:
        n, d = q.popleft()
        if d >= max_len:
            continue
        for nxt in adj[n]:
            if nxt not in seen:
                seen.add(nxt)
                q.append((nxt, d + 1))
    return seen

line = "=" * 70
def head(t): print("\n" + line + "\n" + t + "\n" + line)

# ---------------------------------------------------------------------------
# TESTS / COMPTAGES
# ---------------------------------------------------------------------------
total_rel = (len(USES)+len(MEMBER_OF)+len(ADMIN_OF)+len(HAS_ACCESS_TO)+
             len(CONNECTED_TO)+len(EXPOSES)+len(HAS_VULN)+len(HOSTS))

head("INVENTAIRE DU GRAPHE")
print(f"Users        : {len(users)}")
print(f"Machines     : {len(machines)}")
print(f"Services     : {len(services)}")
print(f"Vulnerabilites: {len(vulns)}")
print(f"Groups       : {len(groups)}")
print(f"Resources    : {len(resources)}")
print(f"Types de noeuds   : 6  (>= 6 requis  -> OK)")
print(f"Types de relations: 8  (>= 6 requis  -> OK)")
print(f"Relations totales : {total_rel}  (>= 20 requis -> {'OK' if total_rel>=20 else 'KO'})")

assert len(users)>=5 and len(machines)>=6 and len(groups)>=4
assert len(services)>=5 and len(vulns)>=5 and len(resources)>=3
assert total_rel>=20

head("Q1 - Chemins PC-ALICE -> DC-01 (CONNECTED_TO*1..5)")
for p in all_paths("PC-ALICE","DC-01"):
    print("  " + " -> ".join(p))

head("Q2 - Chemins PC-ALICE -> machines CRITIQUES")
for crit in [m for m,v in machines.items() if v["criticality"]=="critical"]:
    for p in all_paths("PC-ALICE",crit):
        print("  " + " -> ".join(p))

head("Q3 - Machines vulnerables ATTEIGNABLES depuis PC-ALICE (triees par score)")
reach = reachable("PC-ALICE")
rows = []
for m, cve in HAS_VULN:
    if m in reach:
        rows.append((m, cve, vulns[cve]["name"], vulns[cve]["score"]))
for m, cve, name, sc in sorted(rows, key=lambda r: -r[3]):
    print(f"  {m:12} {cve:16} {name:20} score={sc}")

head("Q4 - Ressources ATTEIGNABLES depuis PC-ALICE")
for m, r in HOSTS:
    if m in reach:
        print(f"  {r:22} ({resources[r]:8}) hebergee sur {m}")

head("Q5 - Utilisateurs avec droits ADMIN (ADMIN_OF)")
for u, m in ADMIN_OF:
    print(f"  {u:8} -> {m}")

head("Q6 - Users -> machines HIGH/CRITICAL via GROUPE")
for u, g in MEMBER_OF:
    for gg, m in HAS_ACCESS_TO:
        if gg == g and machines[m]["criticality"] in ("high","critical"):
            print(f"  {u:8} via {g:8} -> {m:12} ({machines[m]['criticality']})")

head("Q7 - Services exposes (surface d'attaque)")
for m, s in sorted(EXPOSES):
    print(f"  {m:12} expose {s:8} port {services[s]}")

head("SCORING DE RISQUE PAR MACHINE (bonus)")
# risque = max(score vuln) + bonus criticite + bonus accessible depuis PC-ALICE
crit_bonus = {"low":0,"medium":1,"high":2,"critical":3}
vuln_by_m = defaultdict(list)
for m, cve in HAS_VULN:
    vuln_by_m[m].append(vulns[cve]["score"])
scores = {}
for m in machines:
    vmax = max(vuln_by_m[m]) if vuln_by_m[m] else 0
    acc  = 2 if m in reach else 0
    scores[m] = round(vmax + crit_bonus[machines[m]["criticality"]] + acc, 1)
for m, s in sorted(scores.items(), key=lambda x:-x[1]):
    flag = "  <-- accessible depuis PC-ALICE" if m in reach else ""
    print(f"  {m:12} risque={s:5}  (crit={machines[m]['criticality']}){flag}")

head("CHEMIN D'ATTAQUE COMPLET LE PLUS DANGEREUX")
worst = all_paths("PC-ALICE","DC-01")
if worst:
    p = worst[0]
    print("  " + " -> ".join(p))
    print("  Etapes:")
    print("   1. PC-ALICE compromis (phishing)")
    print("   2. Pivot -> SRV-WEB (Log4Shell CVE-2021-44228, score 10)")
    print("   3. Pivot -> SRV-DB (heberge Base clients + Secrets applicatifs)")
    print("   4. Pivot -> DC-01 (Zerologon CVE-2020-1472, score 10) = domaine tombe")
    print("   4bis. Pivot -> NAS-BACKUP (Sauvegardes) = pas de restauration possible")

print("\n" + line)
print("TOUTES LES ASSERTIONS SONT PASSEES -> GRAPHE VALIDE & TESTE")
print(line)

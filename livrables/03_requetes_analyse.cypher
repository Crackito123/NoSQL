// =====================================================================
//  PROJET B3 CYBER - CyberCorp - Groupe 7 (Marin / Romain / Rayan)
//  LIVRABLE 2 - Requetes Cypher d'exploration et d'analyse
//  A executer APRES 01 et 02.
//  Chaque requete est commentee avec le resultat attendu (valide via
//  validation.py). Executez-les une par une dans Neo4j Browser.
// =====================================================================


// #####################################################################
//  A. REQUETES D'EXPLORATION
// #####################################################################

// --- A1. Afficher tout le graphe -------------------------------------
MATCH (n) RETURN n;

// --- A2. Inventaire (verifie les minimums du sujet) ------------------
MATCH (n)
RETURN labels(n)[0] AS type, count(*) AS total
ORDER BY type;
// Attendu : Group 4, Machine 6, Resource 5, Service 6, User 5, Vulnerability 5

// --- A3. Compter les relations ---------------------------------------
MATCH ()-[r]->()
RETURN type(r) AS relation, count(*) AS total
ORDER BY total DESC;
// Attendu : 36 relations au total, 8 types

// --- A4. Utilisateurs et leurs machines ------------------------------
MATCH (u:User)-[:USES]->(m:Machine)
RETURN u.name AS utilisateur, m.name AS machine
ORDER BY utilisateur;

// --- A5. Machines critiques ------------------------------------------
MATCH (m:Machine)
WHERE m.criticality = "critical"
RETURN m.name AS machine, m.type AS type;
// Attendu : DC-01, NAS-BACKUP

// --- A6. Services exposes (surface d'attaque) ------------------------
MATCH (m:Machine)-[:EXPOSES]->(s:Service)
RETURN m.name AS machine, s.name AS service, s.port AS port
ORDER BY m.name;


// #####################################################################
//  B. REQUETES D'ANALYSE (chemins d'attaque)   -- >= 5 requetes
//  Hypothese : PC-ALICE est compromis (phishing).
// #####################################################################

// --- B1. Chemin(s) PC-ALICE -> DC-01 (controleur de domaine) ---------
MATCH path = (:Machine {name:"PC-ALICE"})-[:CONNECTED_TO*1..5]->(:Machine {name:"DC-01"})
RETURN [n IN nodes(path) | n.name] AS chemin, length(path) AS sauts;
// Resultat : ["PC-ALICE","SRV-WEB","SRV-DB","DC-01"], 3 sauts

// --- B2. Tous les chemins vers des machines CRITIQUES ----------------
MATCH path = (:Machine {name:"PC-ALICE"})-[:CONNECTED_TO*1..5]->(t:Machine)
WHERE t.criticality = "critical"
RETURN [n IN nodes(path) | n.name] AS chemin, t.name AS cible, length(path) AS sauts
ORDER BY sauts;
// Resultat : PC-ALICE->SRV-WEB->SRV-DB->DC-01  et  ...->NAS-BACKUP

// --- B3. Machines vulnerables ATTEIGNABLES depuis PC-ALICE ------------
MATCH (:Machine {name:"PC-ALICE"})-[:CONNECTED_TO*1..5]->(m:Machine)-[:HAS_VULNERABILITY]->(v:Vulnerability)
RETURN DISTINCT m.name AS machine, v.cve AS cve, v.name AS vulnerabilite, v.score AS score
ORDER BY score DESC;
// Resultat : SRV-WEB/Log4Shell(10), DC-01/Zerologon(10), SRV-WEB/Spring4Shell(9.8), NAS-BACKUP/SMB(7.5)

// --- B4. Ressources sensibles ATTEIGNABLES depuis PC-ALICE -----------
MATCH (:Machine {name:"PC-ALICE"})-[:CONNECTED_TO*1..5]->(m:Machine)-[:HOSTS]->(r:Resource)
RETURN r.name AS ressource, r.sensitivity AS sensibilite, m.name AS machine
ORDER BY sensibilite;
// Resultat : Base clients, Donnees RH, Secrets applicatifs (SRV-DB),
//            Active Directory (DC-01), Sauvegardes (NAS-BACKUP)

// --- B5. Chemin le plus COURT PC-ALICE -> chaque machine critique ----
MATCH (src:Machine {name:"PC-ALICE"}), (t:Machine)
WHERE t.criticality = "critical"
MATCH path = shortestPath((src)-[:CONNECTED_TO*1..6]->(t))
RETURN t.name AS cible, [n IN nodes(path) | n.name] AS chemin_le_plus_court, length(path) AS sauts;

// --- B6. Utilisateurs avec droits ADMIN ------------------------------
MATCH (u:User)-[:ADMIN_OF]->(m:Machine)
RETURN u.name AS utilisateur, collect(m.name) AS machines_administrees;
// Resultat : charlie -> [SRV-WEB, SRV-DB, DC-01, NAS-BACKUP]

// --- B7. Users pouvant atteindre une machine HIGH/CRITICAL via groupe -
MATCH (u:User)-[:MEMBER_OF]->(g:Group)-[:HAS_ACCESS_TO]->(m:Machine)
WHERE m.criticality IN ["high","critical"]
RETURN u.name AS utilisateur, g.name AS groupe, m.name AS machine, m.criticality AS criticite
ORDER BY criticite;
// Resultat : bob/DEV/SRV-DB, charlie/ADMINS/DC-01, charlie/ADMINS/NAS-BACKUP


// #####################################################################
//  C. REQUETES BONUS
// #####################################################################

// --- C1. Scoring de risque par machine -------------------------------
//  risque = (score max de vuln) + bonus criticite + bonus accessibilite
MATCH (m:Machine)
OPTIONAL MATCH (m)-[:HAS_VULNERABILITY]->(v:Vulnerability)
WITH m, coalesce(max(v.score),0) AS vmax,
     CASE m.criticality WHEN "critical" THEN 3 WHEN "high" THEN 2
                        WHEN "medium" THEN 1 ELSE 0 END AS critb
OPTIONAL MATCH (:Machine {name:"PC-ALICE"})-[:CONNECTED_TO*1..5]->(m)
WITH m, vmax, critb, CASE WHEN count(*) > 0 THEN 2 ELSE 0 END AS accb
RETURN m.name AS machine, round((vmax + critb + accb)*10)/10 AS score_risque,
       m.criticality AS criticite
ORDER BY score_risque DESC;
// Resultat : DC-01 15, SRV-WEB 13, NAS-BACKUP 12.5, PC-BOB 10.8, SRV-DB 4, PC-ALICE 0

// --- C2. Classification des vulnerabilites par criticite -------------
MATCH (v:Vulnerability)
RETURN
  CASE WHEN v.score >= 9.0 THEN "CRITIQUE"
       WHEN v.score >= 7.0 THEN "ELEVEE"
       ELSE "MOYENNE" END AS niveau,
  collect(v.name) AS vulnerabilites, count(*) AS total
ORDER BY niveau;

// --- C3. Machines non patchees exposees a Internet -------------------
MATCH (m:Machine)-[:HAS_VULNERABILITY]->(v:Vulnerability)
WHERE v.patched = false
RETURN m.name AS machine, m.internet_exposed AS exposee_internet,
       collect(v.cve) AS cve_non_corrigees
ORDER BY exposee_internet DESC;

// --- C4. Chemin d'attaque COMPLET enrichi (reseau + vuln + ressource)-
//  Montre : je pivote de machine en machine, chaque machine porte une
//  vuln, et j'atteins une ressource sensible.
MATCH path = (:Machine {name:"PC-ALICE"})-[:CONNECTED_TO*1..5]->(m:Machine)-[:HOSTS]->(r:Resource)
WHERE r.sensitivity = "critical"
RETURN [n IN nodes(path) | n.name] AS chemin_reseau, r.name AS ressource_atteinte
ORDER BY size(chemin_reseau);


// #####################################################################
//  D. SIMULATION "APRES SECURISATION" (bonus avant/apres)
//  On supprime la connexion directe SRV-DB -> DC-01 (segmentation) et
//  on verifie qu'il n'existe plus de chemin PC-ALICE -> DC-01.
//  ATTENTION : requete DESTRUCTIVE sur le graphe. A ne lancer qu'en
//  demonstration ; relancer 02_creation_relations.cypher pour restaurer.
// #####################################################################

// D1. (demo) couper le lien SRV-DB -> DC-01
// MATCH (:Machine {name:"SRV-DB"})-[c:CONNECTED_TO]->(:Machine {name:"DC-01"}) DELETE c;

// D2. verifier qu'il n'y a plus de chemin vers le DC
// MATCH path = (:Machine {name:"PC-ALICE"})-[:CONNECTED_TO*1..6]->(:Machine {name:"DC-01"})
// RETURN count(path) AS chemins_restants;   // Attendu apres D1 : 0

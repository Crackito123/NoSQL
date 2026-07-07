// =====================================================================
//  PROJET B3 CYBER - CyberCorp - Groupe 7 (Marin / Romain / Rayan)
//  LIVRABLE 1 - Script de creation des NOEUDS
//  Neo4j / Cypher
// =====================================================================
//  A executer en PREMIER, dans Neo4j Browser (ou cypher-shell).
//  Astuce : pour repartir de zero -> MATCH (n) DETACH DELETE n;
// =====================================================================

// ---------------------------------------------------------------------
// Contraintes d'unicite (evite les doublons + accelere les MATCH)
// ---------------------------------------------------------------------
CREATE CONSTRAINT user_name    IF NOT EXISTS FOR (u:User)          REQUIRE u.name IS UNIQUE;
CREATE CONSTRAINT machine_name IF NOT EXISTS FOR (m:Machine)       REQUIRE m.name IS UNIQUE;
CREATE CONSTRAINT service_name IF NOT EXISTS FOR (s:Service)       REQUIRE s.name IS UNIQUE;
CREATE CONSTRAINT vuln_cve     IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.cve  IS UNIQUE;
CREATE CONSTRAINT group_name   IF NOT EXISTS FOR (g:Group)         REQUIRE g.name IS UNIQUE;
CREATE CONSTRAINT resource_name IF NOT EXISTS FOR (r:Resource)     REQUIRE r.name IS UNIQUE;

// ---------------------------------------------------------------------
// (:User) - 5 utilisateurs
// ---------------------------------------------------------------------
CREATE (:User {name: "alice",   role: "RH"});
CREATE (:User {name: "bob",     role: "Developpeur"});
CREATE (:User {name: "charlie", role: "Admin Systeme"});
CREATE (:User {name: "diana",   role: "RSSI"});
CREATE (:User {name: "eve",     role: "Stagiaire"});

// ---------------------------------------------------------------------
// (:Machine) - 6 machines  (avec criticite + date de dernier patch = bonus)
// ---------------------------------------------------------------------
CREATE (:Machine {name: "PC-ALICE",   type: "workstation",       criticality: "low",      last_patch: "2024-01-10", internet_exposed: false});
CREATE (:Machine {name: "PC-BOB",     type: "workstation",       criticality: "medium",   last_patch: "2023-11-02", internet_exposed: false});
CREATE (:Machine {name: "SRV-WEB",    type: "server",            criticality: "medium",   last_patch: "2021-10-01", internet_exposed: true});
CREATE (:Machine {name: "SRV-DB",     type: "database",          criticality: "high",     last_patch: "2023-06-15", internet_exposed: false});
CREATE (:Machine {name: "DC-01",      type: "domain_controller", criticality: "critical", last_patch: "2020-08-01", internet_exposed: false});
CREATE (:Machine {name: "NAS-BACKUP", type: "backup_server",     criticality: "critical", last_patch: "2022-03-20", internet_exposed: false});

// ---------------------------------------------------------------------
// (:Service) - 6 services (name + port)
// ---------------------------------------------------------------------
CREATE (:Service {name: "SSH",     port: 22});
CREATE (:Service {name: "HTTP",    port: 80});
CREATE (:Service {name: "HTTPS",   port: 443});
CREATE (:Service {name: "RDP",     port: 3389});
CREATE (:Service {name: "SMB",     port: 445});
CREATE (:Service {name: "MongoDB", port: 27017});

// ---------------------------------------------------------------------
// (:Vulnerability) - 5 CVE (cve + name + score + description + patched = bonus)
// ---------------------------------------------------------------------
CREATE (:Vulnerability {cve: "CVE-2021-44228", name: "Log4Shell",           score: 10.0, patched: false, description: "Execution de code a distance via Log4j"});
CREATE (:Vulnerability {cve: "CVE-2020-1472",  name: "Zerologon",           score: 10.0, patched: false, description: "Elevation de privileges sur controleur de domaine"});
CREATE (:Vulnerability {cve: "CVE-2019-0708",  name: "BlueKeep",            score: 9.8,  patched: false, description: "Execution de code a distance via RDP"});
CREATE (:Vulnerability {cve: "CVE-2022-22965", name: "Spring4Shell",        score: 9.8,  patched: false, description: "Execution de code a distance sur application Spring"});
CREATE (:Vulnerability {cve: "CVE-2023-0001",  name: "SMB Misconfiguration",score: 7.5,  patched: false, description: "Mauvaise configuration du partage SMB"});

// ---------------------------------------------------------------------
// (:Group) - 4 groupes
// ---------------------------------------------------------------------
CREATE (:Group {name: "RH"});
CREATE (:Group {name: "DEV"});
CREATE (:Group {name: "ADMINS"});
CREATE (:Group {name: "SECURITY"});

// ---------------------------------------------------------------------
// (:Resource) - 5 ressources sensibles (name + sensitivity)
// ---------------------------------------------------------------------
CREATE (:Resource {name: "Base clients",        sensitivity: "high"});
CREATE (:Resource {name: "Donnees RH",          sensitivity: "high"});
CREATE (:Resource {name: "Active Directory",    sensitivity: "critical"});
CREATE (:Resource {name: "Sauvegardes",         sensitivity: "critical"});
CREATE (:Resource {name: "Secrets applicatifs", sensitivity: "critical"});

// =====================================================================
//  Fin du script de creation des noeuds.
//  Verification rapide :
//    MATCH (n) RETURN labels(n)[0] AS type, count(*) AS total ORDER BY type;
// =====================================================================

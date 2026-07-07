// =====================================================================
//  PROJET B3 CYBER - CyberCorp - Groupe 7 (Marin / Romain / Rayan)
//  LIVRABLE 1 - Script de creation des RELATIONS
//  A executer APRES 01_creation_noeuds.cypher
//  Total : 36 relations (minimum requis = 20  ->  largement OK)
//  8 types de relations utilises (minimum requis = 6)
// =====================================================================

// ---------------------------------------------------------------------
// (:User)-[:USES]->(:Machine)   -- poste de travail principal
// ---------------------------------------------------------------------
MATCH (u:User {name:"alice"}), (m:Machine {name:"PC-ALICE"}) CREATE (u)-[:USES]->(m);
MATCH (u:User {name:"bob"}),   (m:Machine {name:"PC-BOB"})   CREATE (u)-[:USES]->(m);
// Risque : la stagiaire partage le poste RH d'alice
MATCH (u:User {name:"eve"}),   (m:Machine {name:"PC-ALICE"}) CREATE (u)-[:USES]->(m);

// ---------------------------------------------------------------------
// (:User)-[:MEMBER_OF]->(:Group)
// ---------------------------------------------------------------------
MATCH (u:User {name:"alice"}),   (g:Group {name:"RH"})       CREATE (u)-[:MEMBER_OF]->(g);
MATCH (u:User {name:"bob"}),     (g:Group {name:"DEV"})      CREATE (u)-[:MEMBER_OF]->(g);
MATCH (u:User {name:"charlie"}), (g:Group {name:"ADMINS"})   CREATE (u)-[:MEMBER_OF]->(g);
MATCH (u:User {name:"diana"}),   (g:Group {name:"SECURITY"}) CREATE (u)-[:MEMBER_OF]->(g);
MATCH (u:User {name:"eve"}),     (g:Group {name:"RH"})       CREATE (u)-[:MEMBER_OF]->(g);

// ---------------------------------------------------------------------
// (:User)-[:ADMIN_OF]->(:Machine)   -- droits d'administration directs
// charlie (admin systeme) administre les serveurs critiques
// ---------------------------------------------------------------------
MATCH (u:User {name:"charlie"}), (m:Machine {name:"SRV-WEB"})    CREATE (u)-[:ADMIN_OF]->(m);
MATCH (u:User {name:"charlie"}), (m:Machine {name:"SRV-DB"})     CREATE (u)-[:ADMIN_OF]->(m);
MATCH (u:User {name:"charlie"}), (m:Machine {name:"DC-01"})      CREATE (u)-[:ADMIN_OF]->(m);
MATCH (u:User {name:"charlie"}), (m:Machine {name:"NAS-BACKUP"}) CREATE (u)-[:ADMIN_OF]->(m);

// ---------------------------------------------------------------------
// (:Group)-[:HAS_ACCESS_TO]->(:Machine)
// ---------------------------------------------------------------------
MATCH (g:Group {name:"RH"}),     (m:Machine {name:"SRV-WEB"})    CREATE (g)-[:HAS_ACCESS_TO]->(m);
MATCH (g:Group {name:"DEV"}),    (m:Machine {name:"SRV-DB"})     CREATE (g)-[:HAS_ACCESS_TO]->(m);
MATCH (g:Group {name:"ADMINS"}), (m:Machine {name:"DC-01"})      CREATE (g)-[:HAS_ACCESS_TO]->(m);
MATCH (g:Group {name:"ADMINS"}), (m:Machine {name:"NAS-BACKUP"}) CREATE (g)-[:HAS_ACCESS_TO]->(m);

// ---------------------------------------------------------------------
// (:Machine)-[:CONNECTED_TO]->(:Machine)   -- topologie reseau (orientee)
// C'est le coeur des chemins d'attaque.
// ---------------------------------------------------------------------
MATCH (a:Machine {name:"PC-ALICE"}), (b:Machine {name:"SRV-WEB"})    CREATE (a)-[:CONNECTED_TO]->(b);
MATCH (a:Machine {name:"PC-BOB"}),   (b:Machine {name:"SRV-WEB"})    CREATE (a)-[:CONNECTED_TO]->(b);
MATCH (a:Machine {name:"SRV-WEB"}),  (b:Machine {name:"SRV-DB"})     CREATE (a)-[:CONNECTED_TO]->(b);
MATCH (a:Machine {name:"SRV-DB"}),   (b:Machine {name:"DC-01"})      CREATE (a)-[:CONNECTED_TO]->(b);
MATCH (a:Machine {name:"SRV-DB"}),   (b:Machine {name:"NAS-BACKUP"}) CREATE (a)-[:CONNECTED_TO]->(b);

// ---------------------------------------------------------------------
// (:Machine)-[:EXPOSES]->(:Service)
// ---------------------------------------------------------------------
MATCH (m:Machine {name:"SRV-WEB"}), (s:Service {name:"HTTP"})    CREATE (m)-[:EXPOSES]->(s);
MATCH (m:Machine {name:"SRV-WEB"}), (s:Service {name:"HTTPS"})   CREATE (m)-[:EXPOSES]->(s);
MATCH (m:Machine {name:"SRV-DB"}),  (s:Service {name:"MongoDB"}) CREATE (m)-[:EXPOSES]->(s);
MATCH (m:Machine {name:"DC-01"}),   (s:Service {name:"SMB"})     CREATE (m)-[:EXPOSES]->(s);
MATCH (m:Machine {name:"PC-BOB"}),  (s:Service {name:"RDP"})     CREATE (m)-[:EXPOSES]->(s);

// ---------------------------------------------------------------------
// (:Machine)-[:HAS_VULNERABILITY]->(:Vulnerability)
// ---------------------------------------------------------------------
MATCH (m:Machine {name:"SRV-WEB"}),    (v:Vulnerability {cve:"CVE-2021-44228"}) CREATE (m)-[:HAS_VULNERABILITY]->(v);
MATCH (m:Machine {name:"SRV-WEB"}),    (v:Vulnerability {cve:"CVE-2022-22965"}) CREATE (m)-[:HAS_VULNERABILITY]->(v);
MATCH (m:Machine {name:"PC-BOB"}),     (v:Vulnerability {cve:"CVE-2019-0708"})  CREATE (m)-[:HAS_VULNERABILITY]->(v);
MATCH (m:Machine {name:"DC-01"}),      (v:Vulnerability {cve:"CVE-2020-1472"})  CREATE (m)-[:HAS_VULNERABILITY]->(v);
MATCH (m:Machine {name:"NAS-BACKUP"}), (v:Vulnerability {cve:"CVE-2023-0001"})  CREATE (m)-[:HAS_VULNERABILITY]->(v);

// ---------------------------------------------------------------------
// (:Machine)-[:HOSTS]->(:Resource)
// ---------------------------------------------------------------------
MATCH (m:Machine {name:"SRV-DB"}),     (r:Resource {name:"Base clients"})        CREATE (m)-[:HOSTS]->(r);
MATCH (m:Machine {name:"SRV-DB"}),     (r:Resource {name:"Secrets applicatifs"}) CREATE (m)-[:HOSTS]->(r);
MATCH (m:Machine {name:"SRV-DB"}),     (r:Resource {name:"Donnees RH"})          CREATE (m)-[:HOSTS]->(r);
MATCH (m:Machine {name:"DC-01"}),      (r:Resource {name:"Active Directory"})    CREATE (m)-[:HOSTS]->(r);
MATCH (m:Machine {name:"NAS-BACKUP"}), (r:Resource {name:"Sauvegardes"})         CREATE (m)-[:HOSTS]->(r);

// =====================================================================
//  Verification du nombre de relations :
//    MATCH ()-[r]->() RETURN type(r) AS relation, count(*) AS total ORDER BY total DESC;
//    MATCH ()-[r]->() RETURN count(r) AS relations_totales;   // -> 36
// =====================================================================

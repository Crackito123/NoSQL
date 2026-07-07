#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Genere une visualisation du graphe CyberCorp au format SVG, dans un style
proche de Neo4j Browser (noeuds colores par label, relations orientees etiquetees).
Layout : force-directed (Fruchterman-Reingold) deterministe (seed fixe).
Sortie : graphe_neo4j.svg   (+ page HTML pour capture PNG via navigateur)
Groupe 7 - Marin / Romain / Rayan
"""
import math, random, html

random.seed(7)

# ---- Noeuds : (id, label_type, texte) ----
NODES = {
 # Users
 "alice":("User","alice"),"bob":("User","bob"),"charlie":("User","charlie"),
 "diana":("User","diana"),"eve":("User","eve"),
 # Groups
 "RH":("Group","RH"),"DEV":("Group","DEV"),"ADMINS":("Group","ADMINS"),"SECURITY":("Group","SECURITY"),
 # Machines
 "PC-ALICE":("Machine","PC-ALICE"),"PC-BOB":("Machine","PC-BOB"),"SRV-WEB":("Machine","SRV-WEB"),
 "SRV-DB":("Machine","SRV-DB"),"DC-01":("Machine","DC-01"),"NAS-BACKUP":("Machine","NAS-BACKUP"),
 # Services
 "SSH":("Service","SSH"),"HTTP":("Service","HTTP"),"HTTPS":("Service","HTTPS"),
 "RDP":("Service","RDP"),"SMB":("Service","SMB"),"MongoDB":("Service","MongoDB"),
 # Vulnerabilities
 "V1":("Vulnerability","Log4Shell"),"V2":("Vulnerability","Zerologon"),"V3":("Vulnerability","BlueKeep"),
 "V4":("Vulnerability","Spring4Shell"),"V5":("Vulnerability","SMB-Misconf"),
 # Resources
 "R1":("Resource","Base clients"),"R2":("Resource","Donnees RH"),"R3":("Resource","Active Directory"),
 "R4":("Resource","Sauvegardes"),"R5":("Resource","Secrets applicatifs"),
}

# ---- Relations : (src, dst, type) ----
EDGES = [
 ("alice","PC-ALICE","USES"),("bob","PC-BOB","USES"),("eve","PC-ALICE","USES"),
 ("alice","RH","MEMBER_OF"),("bob","DEV","MEMBER_OF"),("charlie","ADMINS","MEMBER_OF"),
 ("diana","SECURITY","MEMBER_OF"),("eve","RH","MEMBER_OF"),
 ("charlie","SRV-WEB","ADMIN_OF"),("charlie","SRV-DB","ADMIN_OF"),
 ("charlie","DC-01","ADMIN_OF"),("charlie","NAS-BACKUP","ADMIN_OF"),
 ("RH","SRV-WEB","HAS_ACCESS_TO"),("DEV","SRV-DB","HAS_ACCESS_TO"),
 ("ADMINS","DC-01","HAS_ACCESS_TO"),("ADMINS","NAS-BACKUP","HAS_ACCESS_TO"),
 ("PC-ALICE","SRV-WEB","CONNECTED_TO"),("PC-BOB","SRV-WEB","CONNECTED_TO"),
 ("SRV-WEB","SRV-DB","CONNECTED_TO"),("SRV-DB","DC-01","CONNECTED_TO"),("SRV-DB","NAS-BACKUP","CONNECTED_TO"),
 ("SRV-WEB","HTTP","EXPOSES"),("SRV-WEB","HTTPS","EXPOSES"),("SRV-DB","MongoDB","EXPOSES"),
 ("DC-01","SMB","EXPOSES"),("PC-BOB","RDP","EXPOSES"),
 ("SRV-WEB","V1","HAS_VULNERABILITY"),("SRV-WEB","V4","HAS_VULNERABILITY"),
 ("PC-BOB","V3","HAS_VULNERABILITY"),("DC-01","V2","HAS_VULNERABILITY"),("NAS-BACKUP","V5","HAS_VULNERABILITY"),
 ("SRV-DB","R1","HOSTS"),("SRV-DB","R5","HOSTS"),("SRV-DB","R2","HOSTS"),
 ("DC-01","R3","HOSTS"),("NAS-BACKUP","R4","HOSTS"),
]

COLORS = {  # style Neo4j Browser
 "User":("#FFC454","#D7A62C"),"Machine":("#57C7E3","#2E9BB8"),"Service":("#8DCC93","#5DA463"),
 "Vulnerability":("#F79767","#C96A3E"),"Group":("#C990C0","#9E639A"),"Resource":("#F16667","#C64244"),
}
RADIUS = {"Machine":42,"Resource":40,"Vulnerability":36,"User":32,"Group":34,"Service":28}

W,H = 1680,1040
ids = list(NODES.keys())
# positions initiales : anneau + jitter (deterministe)
pos = {}
for k,nid in enumerate(ids):
    a = 2*math.pi*k/len(ids)
    pos[nid] = [W/2 + 380*math.cos(a) + random.uniform(-30,30),
                H/2 + 300*math.sin(a) + random.uniform(-30,30)]

# semis d'ancrage pour un rendu "flux gauche->droite" lisible
ANCHOR = {
 # colonne machines (flux gauche -> droite)
 "PC-ALICE":(330,560),"PC-BOB":(330,300),"SRV-WEB":(660,620),"SRV-DB":(1000,650),
 "DC-01":(1360,430),"NAS-BACKUP":(1380,820),
 # utilisateurs / groupes a gauche
 "alice":(120,560),"eve":(120,700),"bob":(120,300),"charlie":(1040,340),"diana":(120,860),
 "RH":(360,760),"DEV":(1200,600),"ADMINS":(1560,560),"SECURITY":(300,900),
 # services / vulns autour de leur machine (evite le haut du titre)
 "HTTP":(560,430),"HTTPS":(760,440),"V1":(620,300),"V4":(760,820),
 "RDP":(300,150),"V3":(120,160),"MongoDB":(1080,430),"SMB":(1360,210),
 "V2":(1580,290),"R3":(1620,460),
 # ressources a droite / bas
 "R1":(1200,880),"R2":(1420,980),"R5":(1000,910),"R4":(1600,900),"V5":(1620,730),
}
for nid,(x,y) in ANCHOR.items():
    pos[nid]=[x,y]

adj = [(a,b) for a,b,_ in EDGES]
# Fruchterman-Reingold
area = W*H; krep = math.sqrt(area/len(ids))*0.62
for it in range(320):
    disp = {n:[0,0] for n in ids}
    for i in range(len(ids)):
        for j in range(i+1,len(ids)):
            a,b=ids[i],ids[j]
            dx=pos[a][0]-pos[b][0]; dy=pos[a][1]-pos[b][1]
            d=math.hypot(dx,dy) or 0.01
            f=krep*krep/d
            ux,uy=dx/d,dy/d
            disp[a][0]+=ux*f; disp[a][1]+=uy*f
            disp[b][0]-=ux*f; disp[b][1]-=uy*f
    for a,b in adj:
        dx=pos[a][0]-pos[b][0]; dy=pos[a][1]-pos[b][1]
        d=math.hypot(dx,dy) or 0.01
        f=d*d/krep
        ux,uy=dx/d,dy/d
        disp[a][0]-=ux*f; disp[a][1]-=uy*f
        disp[b][0]+=ux*f; disp[b][1]+=uy*f
    t = 12*(1-it/320)+1
    for n in ids:
        if n in ANCHOR:   # garde les ancres proches de leur place
            disp[n][0]*=0.12; disp[n][1]*=0.12
        dx,dy=disp[n]; d=math.hypot(dx,dy) or 0.01
        pos[n][0]+=dx/d*min(d,t); pos[n][1]+=dy/d*min(d,t)
        pos[n][0]=min(W-70,max(70,pos[n][0])); pos[n][1]=min(H-70,max(132,pos[n][1]))

def esc(s): return html.escape(str(s))

svg=[]
svg.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="Segoe UI, Arial, sans-serif">')
svg.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')
svg.append('<defs><marker id="arr" markerWidth="10" markerHeight="10" refX="9" refY="3" orient="auto" markerUnits="strokeWidth"><path d="M0,0 L9,3 L0,6 z" fill="#9fb0c8"/></marker></defs>')
svg.append(f'<text x="{W/2}" y="46" text-anchor="middle" font-size="30" font-weight="700" fill="#0f1e33">Graphe CyberCorp — cartographie du SI (Neo4j)</text>')
svg.append(f'<text x="{W/2}" y="74" text-anchor="middle" font-size="16" fill="#5b6b86">31 noeuds · 36 relations · Groupe 7 (Marin · Romain · Rayan)</text>')

# edges
for a,b,t in EDGES:
    x1,y1=pos[a]; x2,y2=pos[b]
    dx,dy=x2-x1,y2-y1; d=math.hypot(dx,dy) or 1
    ux,uy=dx/d,dy/d
    ra=RADIUS[NODES[a][0]]; rb=RADIUS[NODES[b][0]]
    sx,sy=x1+ux*ra, y1+uy*ra
    ex,ey=x2-ux*(rb+6), y2-uy*(rb+6)
    hot = t=="CONNECTED_TO"
    col = "#e11d48" if hot else "#c3cee0"
    wdt = 3.2 if hot else 1.4
    svg.append(f'<line x1="{sx:.1f}" y1="{sy:.1f}" x2="{ex:.1f}" y2="{ey:.1f}" stroke="{col}" stroke-width="{wdt}" marker-end="url(#arr)" opacity="{0.95 if hot else 0.7}"/>')
    mx,my=(sx+ex)/2,(sy+ey)/2
    svg.append(f'<text x="{mx:.1f}" y="{my-4:.1f}" text-anchor="middle" font-size="10.5" fill="{("#be123c" if hot else "#7b8aa5")}" font-family="Consolas, monospace">{esc(t)}</text>')

# nodes
for nid,(typ,txt) in NODES.items():
    x,y=pos[nid]; r=RADIUS[typ]; fill,stroke=COLORS[typ]
    svg.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="{fill}" stroke="{stroke}" stroke-width="2.5"/>')
    label=esc(txt)
    fs = 13 if len(txt)<=9 else 11
    svg.append(f'<text x="{x:.1f}" y="{y+4:.1f}" text-anchor="middle" font-size="{fs}" font-weight="600" fill="#173">{label}</text>'.replace('fill="#173"','fill="#123049"'))

# legend
lx,ly=40,H-190
svg.append(f'<rect x="{lx-14}" y="{ly-26}" width="240" height="196" rx="12" fill="#ffffff" stroke="#dfe7f3"/>')
svg.append(f'<text x="{lx}" y="{ly-2}" font-size="14" font-weight="700" fill="#0f1e33">Legende (labels)</text>')
for k,(typ,cnt) in enumerate([("User",5),("Machine",6),("Service",6),("Vulnerability",5),("Group",4),("Resource",5)]):
    yy=ly+24+k*26; fill,stroke=COLORS[typ]
    svg.append(f'<circle cx="{lx+10}" cy="{yy-4}" r="9" fill="{fill}" stroke="{stroke}" stroke-width="2"/>')
    svg.append(f'<text x="{lx+30}" y="{yy}" font-size="13" fill="#33445f">:{typ}  ({cnt})</text>')
# CONNECTED_TO highlight legend
svg.append(f'<line x1="{lx+140}" y1="{ly+30}" x2="{lx+195}" y2="{ly+30}" stroke="#e11d48" stroke-width="3.2" marker-end="url(#arr)"/>')
svg.append(f'<text x="{lx+140}" y="{ly+52}" font-size="11" fill="#be123c" font-family="Consolas, monospace">CONNECTED_TO</text>')
svg.append('</svg>')
svg="".join(svg)

open("graphe_neo4j.svg","w",encoding="utf-8").write(svg)
open("graphe_neo4j.html","w",encoding="utf-8").write(
 '<!doctype html><meta charset="utf-8"><body style="margin:0">'+svg+'</body>')
print("OK graphe_neo4j.svg + graphe_neo4j.html")

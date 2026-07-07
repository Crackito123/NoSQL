#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Convertit rapport_analyse.md -> rapport_analyse.html (pret a imprimer en PDF).
Sous-ensemble GFM suffisant pour notre rapport : titres, gras/italique, code inline,
blocs de code, tableaux, listes, citations, hr, images, liens."""
import re, html, sys

SRC = sys.argv[1] if len(sys.argv)>1 else "rapport_analyse.md"
OUT = sys.argv[2] if len(sys.argv)>2 else "rapport_analyse.html"

def inline(t):
    t = html.escape(t)
    t = re.sub(r'!\[([^\]]*)\]\(([^)]+)\)', r'<img alt="\1" src="\2">', t)
    t = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', r'<a href="\2">\1</a>', t)
    t = re.sub(r'`([^`]+)`', r'<code>\1</code>', t)
    t = re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', t)
    t = re.sub(r'(?<!\*)\*([^*]+)\*(?!\*)', r'<em>\1</em>', t)
    return t

lines = open(SRC, encoding="utf-8").read().split("\n")
out, i, n = [], 0, len(lines)
in_code = False; code_buf = []

def close_list(stack):
    while stack:
        out.append("</%s>" % stack.pop())

list_stack = []
while i < n:
    ln = lines[i]
    # code fence
    if ln.strip().startswith("```"):
        if not in_code:
            close_list(list_stack)
            in_code = True; code_buf = []
        else:
            in_code = False
            out.append("<pre><code>"+html.escape("\n".join(code_buf))+"</code></pre>")
        i += 1; continue
    if in_code:
        code_buf.append(ln); i += 1; continue
    # table
    if ln.strip().startswith("|") and i+1 < n and re.match(r'^\s*\|?[\s:\-|]+\|?\s*$', lines[i+1]) and '-' in lines[i+1]:
        close_list(list_stack)
        header = [c.strip() for c in ln.strip().strip("|").split("|")]
        i += 2
        rows = []
        while i < n and lines[i].strip().startswith("|"):
            rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")]); i += 1
        out.append("<table><thead><tr>"+"".join("<th>"+inline(c)+"</th>" for c in header)+"</tr></thead><tbody>")
        for r in rows:
            out.append("<tr>"+"".join("<td>"+inline(c)+"</td>" for c in r)+"</tr>")
        out.append("</tbody></table>")
        continue
    # heading
    m = re.match(r'^(#{1,6})\s+(.*)$', ln)
    if m:
        close_list(list_stack)
        lvl = len(m.group(1)); out.append("<h%d>%s</h%d>" % (lvl, inline(m.group(2)), lvl)); i += 1; continue
    # hr
    if re.match(r'^\s*---+\s*$', ln):
        close_list(list_stack); out.append("<hr>"); i += 1; continue
    # blockquote
    if ln.strip().startswith(">"):
        close_list(list_stack)
        buf = []
        while i < n and lines[i].strip().startswith(">"):
            buf.append(lines[i].strip()[1:].strip()); i += 1
        out.append("<blockquote>"+inline(" ".join(buf))+"</blockquote>"); continue
    # list item
    m = re.match(r'^(\s*)([-*]|\d+\.)\s+(.*)$', ln)
    if m:
        tag = "ol" if re.match(r'\d+\.', m.group(2)) else "ul"
        if not list_stack or list_stack[-1] != tag:
            close_list(list_stack); out.append("<%s>" % tag); list_stack.append(tag)
        out.append("<li>"+inline(m.group(3))+"</li>"); i += 1; continue
    # blank
    if ln.strip() == "":
        close_list(list_stack); i += 1; continue
    # paragraph
    close_list(list_stack)
    out.append("<p>"+inline(ln)+"</p>"); i += 1

close_list(list_stack)
body = "\n".join(out)

CSS = """
@page { size: A4; margin: 16mm 15mm; }
*{box-sizing:border-box}
body{font-family:'Segoe UI',Arial,sans-serif;color:#1a2740;line-height:1.5;font-size:11.2pt;max-width:900px;margin:0 auto;padding:10px}
h1{font-size:23pt;color:#0f1e33;border-bottom:3px solid #2563eb;padding-bottom:6px;margin:.2em 0 .5em}
h2{font-size:16pt;color:#1d4ed8;margin-top:1.4em;border-bottom:1px solid #dfe7f3;padding-bottom:4px}
h3{font-size:12.5pt;color:#0f1e33;margin-top:1em}
p{margin:.5em 0}
strong{color:#0b1729}
code{font-family:Consolas,'Cascadia Code',monospace;background:#eef3fb;border:1px solid #dfe7f3;border-radius:4px;padding:1px 5px;font-size:.9em;color:#1e3a8a}
pre{background:#0f1c30;color:#e8eef7;border-radius:8px;padding:12px 14px;overflow:auto;font-size:9.5pt;line-height:1.45}
pre code{background:none;border:none;color:inherit;padding:0}
table{border-collapse:collapse;width:100%;margin:.7em 0;font-size:10pt;page-break-inside:avoid}
th,td{border:1px solid #d7e0ee;padding:6px 9px;text-align:left;vertical-align:top}
th{background:#2563eb;color:#fff;font-weight:600}
tr:nth-child(even) td{background:#f5f8fd}
blockquote{border-left:4px solid #7c3aed;background:#f7f5ff;margin:.7em 0;padding:8px 14px;color:#3a2a5a;border-radius:0 8px 8px 0}
hr{border:none;border-top:1px solid #e2e8f0;margin:1.4em 0}
img{max-width:100%;height:auto;border:1px solid #dfe7f3;border-radius:8px;display:block;margin:.6em auto;page-break-inside:avoid}
a{color:#2563eb}
h1,h2,h3{page-break-after:avoid}
"""
htmlpage = "<!doctype html><html lang=fr><head><meta charset=utf-8><title>Rapport CyberCorp — Groupe 7</title><style>"+CSS+"</style></head><body>"+body+"</body></html>"
open(OUT,"w",encoding="utf-8").write(htmlpage)
print("OK", OUT)

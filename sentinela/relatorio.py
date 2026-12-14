"""Painel HTML estático (abre no navegador, sem servidor)."""

from __future__ import annotations

import html
import json
from pathlib import Path

from .config import pasta_dados
from .db import Banco, agora

COR = {"ok": "#1a7f4b", "info": "#5b6b7a", "aviso": "#b7791f", "alto": "#c0392b", "critico": "#8e1b1b",
       "suspeito": "#b7791f", "malicioso": "#c0392b"}

CSS = """
*{box-sizing:border-box}body{font:14px/1.5 system-ui,Segoe UI,sans-serif;margin:0;background:#f4f6f8;color:#1d2731}
header{background:#14202b;color:#fff;padding:20px 32px}header h1{margin:0;font-size:22px}
header p{margin:4px 0 0;color:#a9b8c6}main{padding:24px 32px;max-width:1200px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px;margin-bottom:24px}
.card{background:#fff;border-radius:10px;padding:16px;box-shadow:0 1px 3px #0001}
.card .n{font-size:30px;font-weight:600}.card .l{color:#5b6b7a}
section{background:#fff;border-radius:10px;padding:16px 20px;margin-bottom:20px;box-shadow:0 1px 3px #0001}
h2{font-size:16px;margin:0 0 12px}table{width:100%;border-collapse:collapse}
td,th{text-align:left;padding:6px 8px;border-bottom:1px solid #e6eaee;vertical-align:top}
th{color:#5b6b7a;font-weight:500}.tag{display:inline-block;padding:1px 8px;border-radius:10px;color:#fff;font-size:12px}
.mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all}.vazio{color:#5b6b7a}
ul{margin:0;padding-left:18px}
"""


def _e(x) -> str:
    return html.escape(str(x if x is not None else ""))


def _tag(s: str) -> str:
    return f'<span class="tag" style="background:{COR.get(s, "#5b6b7a")}">{_e(s)}</span>'


def gerar(banco: Banco, scanner=None) -> Path:
    p = banco.ultima_postura() or {}
    deteccoes = banco.listar("deteccoes", 100)
    eventos = banco.listar("eventos", 150)
    quarentena = [q for q in banco.listar("quarentena", 100) if q["restaurado"] == 0]
    alertas_24h = banco.con.execute(
        "SELECT COUNT(*) FROM eventos WHERE severidade IN ('alto','critico') AND ts >= datetime('now','localtime','-1 day')"
    ).fetchone()[0]

    nota = p.get("pontuacao", "—")
    cor_nota = "#1a7f4b" if isinstance(nota, int) and nota >= 80 else ("#b7791f" if isinstance(nota, int) and nota >= 60 else "#c0392b")

    partes = [f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="300"><title>Sentinela · {_e(p.get('maquina', ''))}</title>
<style>{CSS}</style></head><body>
<header><h1>Sentinela · {_e(p.get('maquina', 'este PC'))}</h1>
<p>{_e(p.get('sistema', ''))} · painel gerado em {_e(agora())} · postura coletada em {_e(p.get('_ts', 'nunca'))}</p></header><main>
<div class="cards">
<div class="card"><div class="n" style="color:{cor_nota}">{_e(nota)}</div><div class="l">nota de postura (0–100)</div></div>
<div class="card"><div class="n">{alertas_24h}</div><div class="l">alertas altos nas últimas 24h</div></div>
<div class="card"><div class="n">{len(deteccoes)}</div><div class="l">detecções registradas</div></div>
<div class="card"><div class="n">{len(quarentena)}</div><div class="l">arquivos em quarentena</div></div>
</div>"""]

    # Postura
    linhas = "".join(
        f"<tr><td>{_e(c['nome'])}</td><td>{_tag(c['status'])}</td><td>{_e(c['detalhe'])}</td></tr>"
        for c in p.get("checagens", [])
    ) or '<tr><td class="vazio" colspan="3">Rode "python -m sentinela postura" para a primeira coleta.</td></tr>'
    partes.append(f"<section><h2>Postura de segurança</h2><table><tr><th>Item</th><th>Status</th><th>Detalhe</th></tr>{linhas}</table></section>")

    # Detecções
    linhas = "".join(
        f"<tr><td>{_e(d['ts'])}</td><td>{_tag(d['veredito'])} {d['pontuacao']}</td>"
        f"<td class='mono'>{_e(d['caminho'])}</td><td><ul>{''.join(f'<li>{_e(m)}</li>' for m in json.loads(d['motivos']))}</ul></td>"
        f"<td>{_e(d['acao'])}</td></tr>"
        for d in deteccoes
    ) or '<tr><td class="vazio" colspan="5">Nenhuma detecção.</td></tr>'
    partes.append(f"<section><h2>Detecções</h2><table><tr><th>Quando</th><th>Veredito</th><th>Arquivo</th><th>Motivos</th><th>Ação</th></tr>{linhas}</table></section>")

    # Quarentena
    linhas = "".join(
        f"<tr><td>{q['id']}</td><td>{_e(q['ts'])}</td><td class='mono'>{_e(q['caminho_original'])}</td><td class='mono'>{_e(q['sha256'])}</td></tr>"
        for q in quarentena
    ) or '<tr><td class="vazio" colspan="4">Vazia.</td></tr>'
    partes.append(f"<section><h2>Quarentena</h2><p class='vazio'>Restaurar: <code>python -m sentinela quarentena restaurar ID</code></p>"
                  f"<table><tr><th>ID</th><th>Quando</th><th>Origem</th><th>SHA-256</th></tr>{linhas}</table></section>")

    # Itens acompanhados
    blocos = []
    for chave, titulo in [("inicializacao", "Programas na inicialização"), ("tarefas", "Tarefas agendadas (fora da Microsoft)"),
                          ("administradores", "Administradores locais"), ("portas_abertas", "Portas abertas para a rede")]:
        itens = p.get(chave) or []
        novos = set((p.get("novidades") or {}).get(chave, []))
        lis = "".join(f"<li class='mono'>{'🆕 ' if i in novos else ''}{_e(i)}</li>" for i in itens) or "<li class='vazio'>nenhum</li>"
        blocos.append(f"<h2>{titulo} ({len(itens)})</h2><ul>{lis}</ul><br>")
    partes.append(f"<section>{''.join(blocos)}</section>")

    # Eventos
    linhas = "".join(
        f"<tr><td>{_e(e['ts'])}</td><td>{_tag(e['severidade'])}</td><td>{_e(e['tipo'])}</td><td>{_e(e['titulo'])}</td></tr>"
        for e in eventos
    )
    partes.append(f"<section><h2>Linha do tempo</h2><table><tr><th>Quando</th><th>Severidade</th><th>Tipo</th><th>Evento</th></tr>{linhas}</table></section>")

    if scanner is not None:
        motores = "".join(f"<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>" for k, v in scanner.resumo_motores().items())
        partes.append(f"<section><h2>Motores de detecção</h2><table>{motores}</table></section>")

    partes.append("</main></body></html>")
    destino = pasta_dados() / "painel.html"
    destino.write_text("".join(partes), encoding="utf-8")
    return destino

"""Kit de teste: cria arquivos INOFENSIVOS que imitam ameaças e confere a reação do monitor."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from datetime import datetime, timedelta
from pathlib import Path

from .db import Banco

# Os textos vão em partes para que este código não seja detectado pelas próprias regras.
CASOS = [
    ("marcador_teste.txt", "quarentena", "SENTINELA-ARQUIVO-" + "DE-TESTE-INOFENSIVO-7f3a9c",
     "regra YARA de teste (nota 100)"),
    ("fatura.pdf.exe", "alertado", "apenas texto, não é programa", "extensão dupla"),
    ("foto_ferias.jpg", "alertado", "M" + "Z este arquivo finge ser executável", "executável disfarçado de imagem"),
    ("LEIA_PARA_RECUPERAR.txt", "alertado",
     "Your files have " + "been encrypted. Pay in bit" + "coin to decrypt. Use Tor Browser: abc.oni" + "on",
     "texto de nota de resgate"),
    ("relatorio_limpo.txt", "nada", "Relatório comum, nada de suspeito aqui.", "controle: não deve ser detectado"),
]


def _monitor_vivo(banco: Banco) -> bool:
    return time.time() - float(banco.get_estado("monitor_vivo", 0)) < 90


def executar(pasta: Path | None = None, espera: int = 90, manter: bool = False) -> bool:
    banco = Banco()
    if not _monitor_vivo(banco):
        print("O monitor não está rodando. Tentando iniciar a tarefa 'Sentinela Monitor'...")
        subprocess.run(["powershell", "-NoProfile", "-Command",
                        "Start-ScheduledTask -TaskName 'Sentinela Monitor' -ErrorAction SilentlyContinue"],
                       capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        for _ in range(20):
            time.sleep(3)
            if _monitor_vivo(banco):
                break
        else:
            print("Não consegui iniciar o monitor. Reinstale o Sentinela ou rode 'Sentinela.exe monitorar' "
                  "em outra janela e teste de novo.")
            return False

    pasta = pasta or Path.home() / "Downloads"
    teste = pasta / f"sentinela-teste-{datetime.now():%Y%m%d-%H%M%S}"
    teste.mkdir(parents=True)
    inicio = (datetime.now() - timedelta(seconds=2)).isoformat(timespec="seconds")
    print(f"Monitor ativo. Criando {len(CASOS)} arquivos inofensivos em {teste}")
    for nome, _, texto, _ in CASOS:
        (teste / nome).write_text(texto, encoding="utf-8")

    esperados = sum(1 for c in CASOS if c[1] != "nada")
    achados: dict[str, tuple] = {}
    limite = time.time() + espera
    print("Aguardando o monitor", end="", flush=True)
    while time.time() < limite:
        time.sleep(3)
        print(".", end="", flush=True)
        for row in banco.con.execute(
            "SELECT caminho, acao, veredito, pontuacao FROM deteccoes WHERE ts >= ? AND caminho LIKE ?",
            (inicio, str(teste) + "%"),
        ):
            achados[Path(row[0]).name] = tuple(row)
        if len(achados) >= esperados:
            break
    print("\n\nResultado:")

    ok = 0
    for nome, esperado, _, explica in CASOS:
        r = achados.get(nome)
        obtido = f"{r[1]} ({r[2]} {r[3]})" if r else "nada"
        passou = (r is None) if esperado == "nada" else (r is not None and r[1] == esperado)
        ok += passou
        print(f"  [{'OK  ' if passou else 'ERRO'}] {nome:<26} esperado: {esperado:<10} obtido: {obtido}   ({explica})")
    print(f"\n{ok} de {len(CASOS)} casos corretos.")

    if not manter:
        shutil.rmtree(teste, ignore_errors=True)
        for id_q, arq in banco.con.execute(
            "SELECT id, arquivo_quarentena FROM quarentena WHERE restaurado=0 AND caminho_original LIKE ?",
            (str(teste) + "%",),
        ).fetchall():
            if os.path.exists(arq):
                os.remove(arq)
            banco.con.execute("UPDATE quarentena SET restaurado=2 WHERE id=?", (id_q,))
        banco.con.commit()
        print("Arquivos de teste apagados (as detecções continuam no histórico do painel).")
    return ok == len(CASOS)

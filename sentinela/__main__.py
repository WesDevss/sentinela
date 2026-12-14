"""Linha de comando: python -m sentinela <comando>."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import subprocess

from . import __version__, atualizador, instalador, postura, quarentena, relatorio, teste
from .config import EMPACOTADO, Config, pasta_dados
from .db import Banco
from .monitor import Monitor
from .scanner import Scanner


def _pausar() -> None:
    try:
        input("\nPressione Enter para fechar...")
    except EOFError:
        pass


def _instalacao_guiada() -> int:
    """Dois cliques no Sentinela-Setup.exe."""
    print(f"Sentinela {__version__} - companheiro de segurança para Windows\n")
    print("Ele trabalha ao lado do antivírus deste PC: vigia Downloads, Área de Trabalho e Temp,")
    print("confere a segurança do Windows e avisa sobre mudanças suspeitas.\n")
    destino = instalador.destino_padrao()
    resp = input(f"Instalar em {destino}? [S/n] ").strip().lower()
    if resp not in ("", "s", "sim", "y"):
        print("Instalação cancelada.")
        return 1
    print("\nOpcional: Auth-Key gratuita do abuse.ch (https://auth.abuse.ch/) para baixar hashes")
    chave = input("de malware recente. Cole aqui ou só aperte Enter para pular: ").strip()
    destino = instalador.instalar(destino, chave_abuse=chave or None)
    resp = input("\nRodar o teste agora (cria 5 arquivos inofensivos em Downloads)? [S/n] ").strip().lower()
    if resp in ("", "s", "sim", "y"):
        subprocess.run([str(destino / "Sentinela.exe"), "testar"], cwd=destino)
    return 0


def main(argv=None) -> int:
    if sys.stdout is not None and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if argv is None:
        argv = sys.argv[1:]
    if EMPACOTADO and not argv:
        # Dois cliques: no instalador, instala; já instalado, abre o painel.
        if instalador.esta_instalado_aqui():
            argv = ["painel"]
        else:
            try:
                return _instalacao_guiada()
            except Exception as e:
                print(f"\nERRO: {e}")
                return 1
            finally:
                _pausar()

    ap = argparse.ArgumentParser(prog="sentinela", description="Companheiro de segurança para Windows")
    ap.add_argument("--versao", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("escanear", help="escaneia um arquivo ou pasta")
    s.add_argument("alvo")
    s.add_argument("--so-alertar", action="store_true", help="não move nada para a quarentena")

    sub.add_parser("monitorar", help="vigia pastas e postura continuamente")
    sub.add_parser("postura", help="coleta a postura de segurança do Windows")
    sub.add_parser("painel", help="gera e abre o painel HTML")
    sub.add_parser("atualizar", help="baixa hashes do MalwareBazaar e regras do YARA-Forge")
    d = sub.add_parser("deteccoes", help="lista as últimas detecções")
    d.add_argument("-n", type=int, default=20)
    sub.add_parser("motores", help="mostra quais motores de detecção estão ativos")

    t = sub.add_parser("testar", help="cria arquivos inofensivos e confere a reação do monitor")
    t.add_argument("--pasta", help="pasta monitorada onde criar os arquivos (padrão: Downloads)")
    t.add_argument("--espera", type=int, default=90)
    t.add_argument("--manter", action="store_true", help="não apaga os arquivos de teste")

    sub.add_parser("escanear-downloads", help="varredura da pasta Downloads (só alerta)")

    i = sub.add_parser("instalar", help="instala a partir do Sentinela-Setup.exe")
    i.add_argument("--destino")
    i.add_argument("--sem-tarefa", action="store_true", help="sem tarefa, atalhos e registro (teste)")
    i.add_argument("--sem-atualizar", action="store_true")
    i.add_argument("--chave-abuse")

    u = sub.add_parser("desinstalar", help="remove o Sentinela")
    u.add_argument("--sim", action="store_true", help="não pergunta e apaga também os dados")
    u.add_argument("--manter-dados", action="store_true")

    q = sub.add_parser("quarentena", help="gerencia a quarentena")
    q.add_argument("acao", choices=["listar", "restaurar", "apagar"])
    q.add_argument("id", nargs="?", type=int)

    a = ap.parse_args(argv)

    if a.cmd == "instalar":
        instalador.instalar(Path(a.destino) if a.destino else None, a.sem_tarefa, a.sem_atualizar, a.chave_abuse)
        return 0
    if a.cmd == "desinstalar":
        apagar = True if a.sim else (False if a.manter_dados else None)
        instalador.desinstalar(apagar)
        if not a.sim:
            _pausar()
        return 0

    cfg = Config.carregar()
    banco = Banco()

    if a.cmd == "testar":
        ok = teste.executar(Path(a.pasta) if a.pasta else None, a.espera, a.manter)
        relatorio.gerar(banco)
        if os.name == "nt" and not a.pasta:
            os.startfile(pasta_dados() / "painel.html")
            _pausar()
        return 0 if ok else 1

    pausar_no_fim = a.cmd == "escanear-downloads"  # aberto pelo atalho do Menu Iniciar
    if a.cmd == "escanear-downloads":
        a.cmd, a.alvo, a.so_alertar = "escanear", str(Path.home() / "Downloads"), True

    if a.cmd == "escanear":
        if a.so_alertar:
            cfg.acao_malicioso = "alertar"
        scanner = Scanner(cfg, banco)
        alvo = Path(a.alvo).expanduser().resolve()
        if not alvo.exists():
            print(f"não existe: {alvo}")
            return 2

        def progresso(i, arq, r):
            if r.erro:
                return
            v = r.veredito(cfg)
            if v != "limpo":
                print(f"[{v.upper()} {r.pontuacao}] {arq}")
                for m in r.motivos:
                    print(f"     - {m}")
            elif i % 200 == 0:
                print(f"  ... {i} arquivos")

        achados = scanner.varrer(alvo, progresso)
        print(f"\nConcluído: {len(achados)} achado(s).")
        relatorio.gerar(banco, scanner)
        if pausar_no_fim:
            _pausar()
        return 1 if achados else 0

    if a.cmd == "monitorar":
        scanner = Scanner(cfg, banco)
        Monitor(cfg, banco, scanner).rodar()
        return 0

    if a.cmd == "postura":
        d = postura.executar(banco)
        print(f"Nota de postura: {d['pontuacao']}/100\n")
        for c in d["checagens"]:
            print(f"  [{c['status']:>5}] {c['nome']}: {c['detalhe']}")
        for k, v in d.get("novidades", {}).items():
            print(f"\nNovo em {k}:")
            for item in v:
                print(f"  + {item}")
        relatorio.gerar(banco)
        return 0

    if a.cmd == "painel":
        destino = relatorio.gerar(banco, Scanner(cfg, banco))
        print(destino)
        if os.name == "nt":
            os.startfile(destino)
        return 0

    if a.cmd == "atualizar":
        falhou = False
        for nome, funcao, unidade in [("MalwareBazaar", atualizador.atualizar_hashes, "hashes novos"),
                                      ("YARA-Forge", atualizador.atualizar_yara, "arquivo(s) de regras")]:
            try:
                print(f"{nome}: {funcao(banco)} {unidade}")
            except atualizador.SemChave as e:
                print(f"{nome}: pulado ({e})")
            except Exception as e:
                falhou = True
                print(f"{nome}: falhou ({e})")
                banco.evento("assinaturas", "aviso", f"Falha ao atualizar {nome}", str(e))
        print(json.dumps(Scanner(cfg, banco).resumo_motores(), indent=2, ensure_ascii=False))
        return 1 if falhou else 0

    if a.cmd == "deteccoes":
        linhas = banco.listar("deteccoes", a.n)
        if not linhas:
            print("Nenhuma detecção registrada.")
        for d in reversed(linhas):
            print(f"{d['ts']}  [{d['veredito'].upper()} {d['pontuacao']}] {d['acao']:<16} {d['caminho']}")
            for m in json.loads(d["motivos"]):
                print(f"{'':22}- {m}")
        return 0

    if a.cmd == "motores":
        print(json.dumps(Scanner(cfg, banco).resumo_motores(), indent=2, ensure_ascii=False))
        return 0

    if a.cmd == "quarentena":
        if a.acao == "listar":
            for row in banco.listar("quarentena"):
                if row["restaurado"] == 0:
                    print(f"{row['id']:>4}  {row['ts']}  {row['caminho_original']}")
            return 0
        if a.id is None:
            ap.error("informe o ID")
        if a.acao == "restaurar":
            print(f"restaurado em {quarentena.restaurar(banco, a.id)}")
        else:
            quarentena.apagar(banco, a.id)
            print("apagado")
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

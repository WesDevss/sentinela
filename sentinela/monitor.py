"""Monitor contínuo: vigia pastas de risco e refaz a checagem de postura de tempos em tempos.

Usa varredura periódica (polling), sem driver de kernel. Por isso ele detecta e
reage alguns segundos depois do arquivo aparecer; não bloqueia antes de abrir.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from . import atualizador, postura, relatorio
from .config import Config
from .db import Banco
from .scanner import Scanner, notificar

PROFUNDIDADE_MAX = 3


def _listar(pasta: Path, profundidade: int = 0):
    try:
        with os.scandir(pasta) as it:
            for e in it:
                try:
                    if e.is_file(follow_symlinks=False):
                        st = e.stat()
                        yield Path(e.path), (st.st_mtime_ns, st.st_size)
                    elif e.is_dir(follow_symlinks=False) and profundidade < PROFUNDIDADE_MAX:
                        yield from _listar(Path(e.path), profundidade + 1)
                except OSError:
                    continue
    except OSError:
        return


class Monitor:
    def __init__(self, cfg: Config, banco: Banco, scanner: Scanner):
        self.cfg = cfg
        self.banco = banco
        self.scanner = scanner
        self.vistos: dict[Path, tuple[int, int]] = {}
        self.pendentes: dict[Path, tuple[int, int]] = {}

    def _foto(self) -> dict[Path, tuple[int, int]]:
        atual = {}
        for p in self.cfg.pastas_monitoradas:
            atual.update(_listar(Path(p)))
        return atual

    def ciclo(self) -> None:
        atual = self._foto()
        # Arquivo novo ou alterado entra em "pendentes"; só é analisado quando
        # o tamanho/data ficam estáveis entre dois ciclos (download terminou).
        for caminho, assinatura in atual.items():
            if self.vistos.get(caminho) == assinatura:
                continue
            if self.pendentes.get(caminho) == assinatura:
                del self.pendentes[caminho]
                self.vistos[caminho] = assinatura
                if not self.scanner.deve_ignorar(caminho) and caminho.exists():
                    self.scanner.tratar(caminho, origem="monitor")
            else:
                self.pendentes[caminho] = assinatura
        for caminho in list(self.vistos):
            if caminho not in atual:
                del self.vistos[caminho]
        for caminho in list(self.pendentes):
            if caminho not in atual:
                del self.pendentes[caminho]

    def rodar(self) -> None:
        self.banco.evento("monitor", "info", "Monitor iniciado",
                          {"pastas": self.cfg.pastas_monitoradas, "motores": self.scanner.resumo_motores()})
        if sys.stdout is not None:  # pythonw (tarefa em segundo plano) não tem console
            print("Monitorando:\n  " + "\n  ".join(self.cfg.pastas_monitoradas))
            print("Ctrl+C para parar.")
        self.vistos = self._foto()  # o que já existia não é reanalisado a cada início
        proxima_postura = 0.0
        proximo_relatorio = 0.0
        proxima_atualizacao = time.time() + 120  # deixa o PC terminar o logon antes
        try:
            while True:
                agora = time.time()
                self.banco.set_estado("monitor_vivo", agora)  # o teste e o painel leem isto
                if agora >= proxima_atualizacao:
                    self._atualizar_assinaturas()
                    proxima_atualizacao = agora + 24 * 3600
                if agora >= proxima_postura:
                    self._postura()
                    self.banco.set_estado("monitor_vivo", time.time())
                    proxima_postura = agora + self.cfg.intervalo_postura_min * 60
                self.ciclo()
                if agora >= proximo_relatorio:
                    relatorio.gerar(self.banco, self.scanner)
                    proximo_relatorio = agora + 300
                time.sleep(self.cfg.intervalo_monitor_seg)
        except KeyboardInterrupt:
            self.banco.evento("monitor", "info", "Monitor parado pelo usuário")

    def _atualizar_assinaturas(self) -> None:
        """Uma vez por dia. Sem internet, só registra o aviso e segue com o que tem."""
        ultima = self.banco.get_estado("ultima_atualizacao", 0)
        if time.time() - ultima < 20 * 3600:
            return
        for nome, funcao in [("MalwareBazaar", atualizador.atualizar_hashes),
                             ("YARA-Forge", atualizador.atualizar_yara)]:
            try:
                funcao(self.banco)
            except atualizador.SemChave:
                pass
            except Exception as e:
                self.banco.evento("assinaturas", "aviso", f"Falha ao atualizar {nome}", str(e))
        self.banco.set_estado("ultima_atualizacao", time.time())
        self.scanner.recarregar()

    def _postura(self) -> None:
        try:
            d = postura.executar(self.banco)
        except Exception as e:  # PowerShell indisponível, timeout etc.
            self.banco.evento("postura", "aviso", "Falha ao coletar a postura", str(e))
            return
        if d.get("novidades"):
            resumo = "; ".join(f"{len(v)} em {k}" for k, v in d["novidades"].items())
            notificar("Sentinela: mudança no sistema", resumo)

"""Scanner: hashes conhecidos + YARA + ClamAV (opcional) + heurísticas."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import heuristicas, quarentena
from .config import RAIZ_PROJETO, Config, pasta_dados
from .db import Banco

try:
    import yara  # opcional: pip install yara-python
except ImportError:  # pragma: no cover
    yara = None

LIMITE_CONTEUDO_CURTO = 2 * 1024 * 1024  # lido inteiro para heurísticas de script


@dataclass
class Resultado:
    caminho: Path
    sha256: str | None = None
    sinais: list[tuple[int, str]] = field(default_factory=list)
    erro: str | None = None

    @property
    def pontuacao(self) -> int:
        return min(100, sum(p for p, _ in self.sinais))

    @property
    def motivos(self) -> list[str]:
        return [m for _, m in sorted(self.sinais, key=lambda s: -s[0])]

    def veredito(self, cfg: Config) -> str:
        if self.pontuacao >= cfg.pontuacao_malicioso:
            return "malicioso"
        if self.pontuacao >= cfg.pontuacao_suspeito:
            return "suspeito"
        return "limpo"


def _pastas_regras() -> list[Path]:
    return [RAIZ_PROJETO / "regras", pasta_dados() / "regras"]


def _caminho_clamav() -> str | None:
    for nome in ("clamdscan", "clamscan"):
        achado = shutil.which(nome)
        if achado:
            return achado
    for base in (r"C:\Program Files\ClamAV", r"C:\Program Files (x86)\ClamAV"):
        for nome in ("clamdscan.exe", "clamscan.exe"):
            p = Path(base) / nome
            if p.exists():
                return str(p)
    return None


class Scanner:
    def __init__(self, cfg: Config, banco: Banco):
        self.cfg = cfg
        self.banco = banco
        self.hashes_ruins: dict[str, str] = {}
        self.regras_yara = []
        self.clamav = _caminho_clamav() if cfg.usar_clamav else None
        self.recarregar()

    # ---------- carga de assinaturas ----------
    def recarregar(self) -> None:
        self.hashes_ruins = {}
        for pasta in _pastas_regras() + [pasta_dados() / "hashes"]:
            if not pasta.exists():
                continue
            for arq in pasta.glob("*.txt"):
                origem = arq.name
                for linha in arq.read_text(encoding="utf-8", errors="ignore").splitlines():
                    h = linha.strip().split()[0].lower() if linha.strip() else ""
                    if len(h) == 64 and not h.startswith("#"):
                        self.hashes_ruins[h] = origem

        self.regras_yara = []
        if yara is not None:
            for pasta in _pastas_regras():
                if not pasta.exists():
                    continue
                for arq in list(pasta.rglob("*.yar")) + list(pasta.rglob("*.yara")):
                    try:
                        self.regras_yara.append(yara.compile(filepath=str(arq)))
                    except yara.Error as e:
                        self.banco.evento("assinaturas", "aviso", f"Regra YARA ignorada: {arq.name}", str(e))

    def resumo_motores(self) -> dict:
        return {
            "hashes_conhecidos": len(self.hashes_ruins),
            "arquivos_yara": len(self.regras_yara) if yara else "yara-python não instalado",
            "clamav": self.clamav or "não encontrado",
            "pefile": "ok" if heuristicas.pefile else "não instalado",
        }

    # ---------- varredura ----------
    def deve_ignorar(self, caminho: Path) -> bool:
        if caminho.suffix.lower() in self.cfg.extensoes_ignoradas:
            return True
        # A própria quarentena, o banco e os arquivos de regras (que contêm os
        # mesmos textos que procuram e seriam detectados por eles mesmos).
        if any(p in caminho.parents for p in [pasta_dados(), *_pastas_regras()]):
            return True
        try:
            return caminho.stat().st_size > self.cfg.tamanho_max_mb * 1024 * 1024
        except OSError:
            return True

    def analisar(self, caminho: Path) -> Resultado:
        r = Resultado(caminho)
        try:
            h = hashlib.sha256()
            curto = bytearray()
            with open(caminho, "rb") as f:
                while bloco := f.read(1024 * 1024):
                    h.update(bloco)
                    if len(curto) < LIMITE_CONTEUDO_CURTO:
                        curto += bloco[: LIMITE_CONTEUDO_CURTO - len(curto)]
            r.sha256 = h.hexdigest()
        except OSError as e:
            r.erro = f"não foi possível ler: {e}"
            return r

        conteudo = bytes(curto)

        if r.sha256 in self.hashes_ruins:
            r.sinais.append((100, f"hash de malware conhecido ({self.hashes_ruins[r.sha256]})"))

        for regras in self.regras_yara:
            try:
                for m in regras.match(str(caminho), timeout=30):
                    pontos = int(m.meta.get("pontuacao", m.meta.get("score", 60)))
                    desc = m.meta.get("description") or m.meta.get("descricao") or ""
                    r.sinais.append((min(pontos, 100), f"YARA {m.rule}" + (f": {desc}" if desc else "")))
            except Exception as e:  # yara.Error, timeout
                r.sinais.append((0, f"YARA falhou: {e}"))

        if self.clamav:
            nome = self._clamav(caminho)
            if nome:
                r.sinais.append((100, f"ClamAV: {nome}"))

        r.sinais.extend(heuristicas.analisar(caminho, conteudo[:4096], conteudo))
        return r

    def _clamav(self, caminho: Path) -> str | None:
        try:
            p = subprocess.run(
                [self.clamav, "--no-summary", "--infected", str(caminho)],
                capture_output=True, text=True, timeout=180,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        if p.returncode == 1:
            for linha in p.stdout.splitlines():
                if linha.endswith(" FOUND"):
                    return linha.rsplit(":", 1)[-1].replace(" FOUND", "").strip()
            return "detectado"
        return None

    def tratar(self, caminho: Path, origem: str = "manual", avisar: bool = True) -> Resultado:
        """Analisa e aplica a ação configurada. Retorna o resultado."""
        r = self.analisar(caminho)
        if r.erro:
            return r
        veredito = r.veredito(self.cfg)
        if veredito == "limpo":
            return r

        acao = "alertado"
        if veredito == "malicioso" and self.cfg.acao_malicioso == "quarentena":
            try:
                id_q = quarentena.isolar(self.banco, caminho, r.sha256, r.motivos)
                acao = "quarentena"
            except OSError as e:
                acao = "falha_quarentena"
                self.banco.evento("quarentena", "alto", f"Não consegui isolar {caminho}", str(e))

        self.banco.deteccao(str(caminho), r.sha256, veredito, r.pontuacao, r.motivos, acao)
        sev = "critico" if veredito == "malicioso" else "aviso"
        self.banco.evento(
            "deteccao", sev,
            f"{veredito.upper()} ({r.pontuacao}) em {caminho.name} [{origem}] → {acao}",
            {"caminho": str(caminho), "motivos": r.motivos, "sha256": r.sha256},
        )
        if avisar:
            notificar(f"Sentinela: arquivo {veredito}", f"{caminho.name}\n{acao}")
        return r

    def varrer(self, alvo: Path, ao_progredir=None) -> list[Resultado]:
        achados = []
        arquivos = [alvo] if alvo.is_file() else (
            Path(raiz) / n for raiz, _, nomes in os.walk(alvo) for n in nomes
        )
        for i, arq in enumerate(arquivos, 1):
            if self.deve_ignorar(arq):
                continue
            r = self.tratar(arq, avisar=False)
            if ao_progredir:
                ao_progredir(i, arq, r)
            if not r.erro and r.veredito(self.cfg) != "limpo":
                achados.append(r)
        if achados:
            notificar("Sentinela: varredura concluída", f"{len(achados)} arquivo(s) suspeito(s) em {alvo}")
        return achados


def notificar(titulo: str, texto: str) -> None:
    """Notificação do Windows (balão na bandeja), sem dependências externas."""
    if os.name != "nt" or os.environ.get("SENTINELA_SEM_NOTIFICACAO"):
        return
    titulo = titulo.replace("'", "''")
    texto = texto.replace("'", "''")
    script = (
        "Add-Type -AssemblyName System.Windows.Forms;"
        "$n=New-Object System.Windows.Forms.NotifyIcon;"
        "$n.Icon=[System.Drawing.SystemIcons]::Warning;$n.Visible=$true;"
        f"$n.ShowBalloonTip(10000,'{titulo}','{texto}',[System.Windows.Forms.ToolTipIcon]::Warning);"
        "Start-Sleep 10;$n.Dispose()"
    )
    try:
        subprocess.Popen(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", script],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError:
        pass

"""Configuração. Fica em <dados>/config.json e é criada na primeira execução."""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

EMPACOTADO = getattr(sys, "frozen", False)  # rodando como .exe (PyInstaller)

# Onde estão as regras que acompanham o programa: dentro do .exe quando
# empacotado, na raiz do projeto quando roda pelo Python.
RAIZ_PROJETO = Path(sys._MEIPASS) if EMPACOTADO else Path(__file__).resolve().parent.parent
# Onde o programa está instalado: a pasta do .exe, ou a raiz do projeto.
PASTA_PROGRAMA = Path(sys.executable).resolve().parent if EMPACOTADO else RAIZ_PROJETO


def pasta_dados() -> Path:
    """Pasta de dados: SENTINELA_HOME ou ./dados ao lado do programa."""
    p = Path(os.environ.get("SENTINELA_HOME", PASTA_PROGRAMA / "dados"))
    p.mkdir(parents=True, exist_ok=True)
    return p


def _pastas_padrao() -> list[str]:
    home = Path.home()
    candidatas = [
        home / "Downloads",
        home / "Desktop",
        Path(os.environ.get("TEMP", home / "AppData" / "Local" / "Temp")),
        home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
    ]
    return [str(p) for p in candidatas if p.exists()]


@dataclass
class Config:
    pastas_monitoradas: list[str] = field(default_factory=_pastas_padrao)
    intervalo_monitor_seg: int = 5
    intervalo_postura_min: int = 60
    tamanho_max_mb: int = 100
    # "alertar" só registra; "quarentena" move o arquivo quando o veredito é malicioso.
    acao_malicioso: str = "quarentena"
    pontuacao_suspeito: int = 40
    pontuacao_malicioso: int = 80
    usar_clamav: bool = True
    # Chave gratuita de https://auth.abuse.ch/ para baixar hashes do MalwareBazaar.
    abusech_auth_key: str = ""
    extensoes_ignoradas: list[str] = field(
        default_factory=lambda: [".crdownload", ".part", ".tmp", ".partial", ".log"]
    )

    @classmethod
    def carregar(cls) -> "Config":
        caminho = pasta_dados() / "config.json"
        if caminho.exists():
            dados = json.loads(caminho.read_text(encoding="utf-8"))
            conhecidos = {k: v for k, v in dados.items() if k in cls.__dataclass_fields__}
            cfg = cls(**conhecidos)
        else:
            cfg = cls()
        cfg.salvar()
        return cfg

    def salvar(self) -> None:
        caminho = pasta_dados() / "config.json"
        caminho.write_text(json.dumps(asdict(self), indent=2, ensure_ascii=False), encoding="utf-8")

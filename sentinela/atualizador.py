"""Atualização de assinaturas.

- Hashes recentes do MalwareBazaar (abuse.ch). Desde 2025 exige uma Auth-Key
  gratuita (https://auth.abuse.ch/), lida de "abusech_auth_key" no config.json
  ou da variável ABUSECH_AUTH_KEY. Sem chave, este passo é pulado.
- Pacote "core" de regras YARA do YARA-Forge (regras públicas da comunidade,
  já testadas contra falso positivo).
"""

from __future__ import annotations

import io
import os
import re
import shutil
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from .config import pasta_dados
from .db import Banco

URL_RECENTES = "https://mb-api.abuse.ch/v2/files/exports/{chave}/recent.csv"
HEX64 = re.compile(r"\b[0-9a-fA-F]{64}\b")


class SemChave(Exception):
    """MalwareBazaar sem Auth-Key configurada: não é erro, só é pulado."""


def chave_abusech() -> str | None:
    from .config import Config
    return (os.environ.get("ABUSECH_AUTH_KEY") or Config.carregar().abusech_auth_key or "").strip() or None
URL_YARAFORGE = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
AGENTE = {"User-Agent": "sentinela/0.1"}


def _baixar(url: str, cabecalhos: dict | None = None, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={**AGENTE, **(cabecalhos or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def atualizar_hashes(banco: Banco) -> int:
    chave = chave_abusech()
    if not chave:
        raise SemChave("sem Auth-Key; crie uma grátis em https://auth.abuse.ch/ e coloque em "
                       "\"abusech_auth_key\" no dados\\config.json")
    try:
        corpo = _baixar(URL_RECENTES.format(chave=urllib.parse.quote(chave, safe="")), {"Auth-Key": chave})
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise RuntimeError("Auth-Key recusada pelo abuse.ch; confira a chave em https://auth.abuse.ch/") from None
        raise RuntimeError(f"abuse.ch respondeu HTTP {e.code}") from None
    if corpo[:2] == b"PK":  # algumas exportações vêm zipadas
        with zipfile.ZipFile(io.BytesIO(corpo)) as z:
            corpo = z.read(z.namelist()[0])
    # CSV: a coluna sha256 é o único campo com 64 caracteres hexadecimais.
    hashes = set()
    for linha in corpo.decode("utf-8", "ignore").splitlines():
        if linha.startswith("#"):
            continue
        achado = HEX64.search(linha)
        if achado:
            hashes.add(achado.group(0).lower())
    if not hashes:
        raise RuntimeError("a resposta não trouxe hashes (confira a Auth-Key)")

    # A exportação "recent" cobre só as últimas 48h: soma com o que já havia.
    pasta = pasta_dados() / "hashes"
    pasta.mkdir(exist_ok=True)
    arq = pasta / "malwarebazaar.txt"
    antigos = set(arq.read_text(encoding="utf-8").split()) if arq.exists() else set()
    todos = antigos | hashes
    arq.write_text("\n".join(sorted(todos)), encoding="utf-8")
    novos = len(todos) - len(antigos)
    banco.evento("assinaturas", "info", f"MalwareBazaar: {novos} hashes novos, {len(todos)} no total")
    return novos


def atualizar_yara(banco: Banco) -> int:
    corpo = _baixar(URL_YARAFORGE, timeout=300)
    destino = pasta_dados() / "regras" / "yara-forge"
    temporario = destino.with_name("yara-forge.novo")
    shutil.rmtree(temporario, ignore_errors=True)
    temporario.mkdir(parents=True)
    n = 0
    with zipfile.ZipFile(io.BytesIO(corpo)) as z:
        for nome in z.namelist():
            if nome.lower().endswith((".yar", ".yara")):
                (temporario / os.path.basename(nome)).write_bytes(z.read(nome))
                n += 1
    if n == 0:
        shutil.rmtree(temporario, ignore_errors=True)
        raise RuntimeError("o pacote do YARA-Forge não trouxe arquivos .yar")
    shutil.rmtree(destino, ignore_errors=True)
    temporario.rename(destino)
    banco.evento("assinaturas", "info", f"Regras YARA-Forge atualizadas ({n} arquivo(s))")
    return n

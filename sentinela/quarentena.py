"""Quarentena: o arquivo é codificado (XOR) para não ser executável e o original é apagado."""

from __future__ import annotations

import uuid
from pathlib import Path

from .config import pasta_dados
from .db import Banco

CHAVE = bytes([0x5A, 0xC3, 0x91, 0x17, 0xE4, 0x2B, 0x7D, 0x88])


def _xor(dados: bytes) -> bytes:
    if not dados:
        return dados
    n = len(dados)
    k = (CHAVE * (n // len(CHAVE) + 1))[:n]
    return (int.from_bytes(dados, "little") ^ int.from_bytes(k, "little")).to_bytes(n, "little")


def pasta_quarentena() -> Path:
    p = pasta_dados() / "quarentena"
    p.mkdir(exist_ok=True)
    return p


def isolar(banco: Banco, caminho: Path, sha256: str | None, motivos: list[str]) -> int:
    dados = caminho.read_bytes()
    destino = pasta_quarentena() / f"{uuid.uuid4().hex}.sqt"
    destino.write_bytes(_xor(dados))
    try:
        caminho.unlink()
    except OSError:
        destino.unlink(missing_ok=True)
        raise
    return banco.registrar_quarentena(str(caminho), str(destino), sha256, motivos)


def restaurar(banco: Banco, id_q: int) -> Path:
    row = banco.con.execute("SELECT * FROM quarentena WHERE id=?", (id_q,)).fetchone()
    if not row:
        raise ValueError(f"item {id_q} não existe na quarentena")
    if row["restaurado"]:
        raise ValueError(f"item {id_q} já foi restaurado")
    origem = Path(row["arquivo_quarentena"])
    destino = Path(row["caminho_original"])
    if destino.exists():
        destino = destino.with_name(destino.stem + ".restaurado" + destino.suffix)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_bytes(_xor(origem.read_bytes()))
    origem.unlink()
    banco.con.execute("UPDATE quarentena SET restaurado=1 WHERE id=?", (id_q,))
    banco.con.commit()
    banco.evento("quarentena", "aviso", f"Arquivo restaurado da quarentena: {destino}")
    return destino


def apagar(banco: Banco, id_q: int) -> None:
    row = banco.con.execute("SELECT * FROM quarentena WHERE id=?", (id_q,)).fetchone()
    if not row:
        raise ValueError(f"item {id_q} não existe na quarentena")
    Path(row["arquivo_quarentena"]).unlink(missing_ok=True)
    banco.con.execute("UPDATE quarentena SET restaurado=2 WHERE id=?", (id_q,))
    banco.con.commit()

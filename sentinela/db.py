"""Registro em SQLite: eventos, detecções, quarentena e fotos da postura."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path

from .config import pasta_dados

ESQUEMA = """
CREATE TABLE IF NOT EXISTS eventos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    tipo TEXT NOT NULL,
    severidade TEXT NOT NULL,      -- info | aviso | alto | critico
    titulo TEXT NOT NULL,
    detalhe TEXT
);
CREATE TABLE IF NOT EXISTS deteccoes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    caminho TEXT NOT NULL,
    sha256 TEXT,
    veredito TEXT NOT NULL,        -- suspeito | malicioso
    pontuacao INTEGER NOT NULL,
    motivos TEXT NOT NULL,         -- JSON
    acao TEXT NOT NULL             -- alertado | quarentena | falha_quarentena
);
CREATE TABLE IF NOT EXISTS quarentena (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    caminho_original TEXT NOT NULL,
    arquivo_quarentena TEXT NOT NULL,
    sha256 TEXT,
    motivos TEXT,
    restaurado INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS postura (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    dados TEXT NOT NULL            -- JSON
);
CREATE TABLE IF NOT EXISTS estado (
    chave TEXT PRIMARY KEY,
    valor TEXT NOT NULL
);
"""


def agora() -> str:
    return datetime.now().isoformat(timespec="seconds")


class Banco:
    def __init__(self, caminho: Path | None = None):
        self.caminho = caminho or pasta_dados() / "sentinela.db"
        self.con = sqlite3.connect(self.caminho, check_same_thread=False)
        self.con.row_factory = sqlite3.Row
        self.con.executescript(ESQUEMA)

    def evento(self, tipo: str, severidade: str, titulo: str, detalhe: str | dict | None = None) -> None:
        if isinstance(detalhe, (dict, list)):
            detalhe = json.dumps(detalhe, ensure_ascii=False)
        self.con.execute(
            "INSERT INTO eventos (ts, tipo, severidade, titulo, detalhe) VALUES (?,?,?,?,?)",
            (agora(), tipo, severidade, titulo, detalhe),
        )
        self.con.commit()

    def deteccao(self, caminho: str, sha256: str | None, veredito: str, pontuacao: int,
                 motivos: list[str], acao: str) -> None:
        self.con.execute(
            "INSERT INTO deteccoes (ts, caminho, sha256, veredito, pontuacao, motivos, acao) "
            "VALUES (?,?,?,?,?,?,?)",
            (agora(), caminho, sha256, veredito, pontuacao, json.dumps(motivos, ensure_ascii=False), acao),
        )
        self.con.commit()

    def registrar_quarentena(self, original: str, destino: str, sha256: str | None, motivos: list[str]) -> int:
        cur = self.con.execute(
            "INSERT INTO quarentena (ts, caminho_original, arquivo_quarentena, sha256, motivos) "
            "VALUES (?,?,?,?,?)",
            (agora(), original, destino, sha256, json.dumps(motivos, ensure_ascii=False)),
        )
        self.con.commit()
        return cur.lastrowid

    def salvar_postura(self, dados: dict) -> None:
        self.con.execute("INSERT INTO postura (ts, dados) VALUES (?,?)",
                         (agora(), json.dumps(dados, ensure_ascii=False)))
        self.con.commit()

    def ultima_postura(self) -> dict | None:
        row = self.con.execute("SELECT ts, dados FROM postura ORDER BY id DESC LIMIT 1").fetchone()
        if not row:
            return None
        d = json.loads(row["dados"])
        d["_ts"] = row["ts"]
        return d

    def get_estado(self, chave: str, padrao=None):
        row = self.con.execute("SELECT valor FROM estado WHERE chave=?", (chave,)).fetchone()
        return json.loads(row["valor"]) if row else padrao

    def set_estado(self, chave: str, valor) -> None:
        self.con.execute("INSERT OR REPLACE INTO estado (chave, valor) VALUES (?,?)",
                         (chave, json.dumps(valor, ensure_ascii=False)))
        self.con.commit()

    def listar(self, tabela: str, limite: int = 200) -> list[sqlite3.Row]:
        assert tabela in {"eventos", "deteccoes", "quarentena", "postura"}
        return self.con.execute(f"SELECT * FROM {tabela} ORDER BY id DESC LIMIT ?", (limite,)).fetchall()

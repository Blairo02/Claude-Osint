"""Histórico local de buscas (SQLite, fica só no aparelho)."""
from __future__ import annotations

import sqlite3
from datetime import datetime

from . import paths
from .config import cfg


def _conn() -> sqlite3.Connection:
    paths.ensure_dirs()
    con = sqlite3.connect(str(paths.HISTORY_DB), timeout=5)
    con.execute("""CREATE TABLE IF NOT EXISTS buscas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        quando TEXT NOT NULL,
        ferramenta TEXT NOT NULL,
        alvo TEXT NOT NULL,
        resumo TEXT,
        relatorio TEXT)""")
    return con


def add(tool: str, target: str, summary: str = "", report: str = "") -> int | None:
    if not cfg.get("historico", True):
        return None
    try:
        with _conn() as con:
            cur = con.execute("INSERT INTO buscas (quando, ferramenta, alvo, resumo, relatorio) VALUES (?,?,?,?,?)",
                              (datetime.now().strftime("%Y-%m-%d %H:%M"), tool, target[:300], summary[:500], report))
            return cur.lastrowid
    except sqlite3.Error:
        return None


def set_report(row_id: int | None, report: str) -> None:
    if not row_id:
        return
    try:
        with _conn() as con:
            con.execute("UPDATE buscas SET relatorio=? WHERE id=?", (report, row_id))
    except sqlite3.Error:
        pass


def recent(limit: int = 30) -> list[tuple]:
    try:
        with _conn() as con:
            return con.execute("SELECT id, quando, ferramenta, alvo, resumo, relatorio FROM buscas "
                               "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    except sqlite3.Error:
        return []


def clear() -> None:
    try:
        with _conn() as con:
            con.execute("DELETE FROM buscas")
    except sqlite3.Error:
        pass

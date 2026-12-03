"""Caminhos usados pela ferramenta."""
from __future__ import annotations

import os
from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent.parent          # .../osintkit
INSTALL_DIR = PKG_DIR.parent                              # raiz do repositório
PKG_DATA = PKG_DIR / "data"                               # dados que vêm no repositório

HOME = Path.home()
DATA_DIR = Path(os.environ.get("OSINT_HOME") or (HOME / ".claude-osint"))
BASES_DIR = DATA_DIR / "bases"          # bases baixadas (sites, listas, etc.)
CACHE_DIR = DATA_DIR / "cache"          # cache de consultas e listas temporárias
CONFIG_FILE = DATA_DIR / "config.json"
HISTORY_DB = DATA_DIR / "historico.db"


def ensure_dirs() -> None:
    for d in (DATA_DIR, BASES_DIR, CACHE_DIR):
        d.mkdir(parents=True, exist_ok=True)


def reports_dir() -> Path:
    """Pasta dos relatórios. No Termux fica em Download/ para abrir pelo celular."""
    env = os.environ.get("OSINT_RELATORIOS")
    candidates = []
    if env:
        candidates.append(Path(env))
    shared = HOME / "storage" / "shared"
    if shared.is_dir():
        candidates.append(shared / "Download" / "OSINT-Relatorios")
    candidates.append(HOME / "OSINT-Relatorios")
    candidates.append(DATA_DIR / "relatorios")
    for p in candidates:
        try:
            p.mkdir(parents=True, exist_ok=True)
            if os.access(p, os.W_OK):
                return p
        except OSError:
            continue
    return Path.cwd()

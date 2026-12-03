"""Cache em arquivo para listas baixadas (feeds de phishing, nós Tor etc.)."""
from __future__ import annotations

import os
import time
from pathlib import Path

from . import net, paths


def cached_download(name: str, url: str, max_age_hours: float, *, folder: Path | None = None,
                    min_size: int = 10, timeout: float = 30, headers: dict | None = None) -> Path | None:
    """Baixa `url` para o cache se o arquivo não existir ou estiver velho.
    Em caso de falha devolve a cópia antiga (se houver)."""
    paths.ensure_dirs()
    dest = (folder or paths.CACHE_DIR) / name
    fresh = dest.exists() and (time.time() - dest.stat().st_mtime) < max_age_hours * 3600
    if fresh:
        return dest
    try:
        r = net.get(url, timeout=timeout, headers=headers, stream=True)
        if r.status_code == 200:
            data = net.read_limited(r, 60_000_000)
            if len(data) >= min_size:
                tmp = dest.with_suffix(dest.suffix + ".part")
                tmp.write_bytes(data)
                os.replace(tmp, dest)
                return dest
        else:
            r.close()
    except net.NetError:
        pass
    return dest if dest.exists() else None


def read_lines(path: Path | None) -> list[str]:
    if not path:
        return []
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
    except OSError:
        return []

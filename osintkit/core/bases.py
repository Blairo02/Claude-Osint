"""Bases externas baixadas e atualizadas pela ferramenta."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from . import net, paths

WMN_URL = "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
SHERLOCK_URL = ("https://raw.githubusercontent.com/sherlock-project/sherlock/master/"
                "sherlock_project/resources/data.json")
PSL_URL = "https://raw.githubusercontent.com/publicsuffix/list/main/public_suffix_list.dat"
DISPOSABLE_URL = ("https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/"
                  "main/disposable_email_blocklist.conf")


def _valid_wmn(data: bytes) -> bool:
    j = json.loads(data)
    return isinstance(j, dict) and isinstance(j.get("sites"), list) and len(j["sites"]) > 100


def _valid_sherlock(data: bytes) -> bool:
    j = json.loads(data)
    return isinstance(j, dict) and sum(1 for v in j.values() if isinstance(v, dict) and "url" in v) > 100


def _valid_psl(data: bytes) -> bool:
    return b"// ===BEGIN ICANN DOMAINS===" in data and data.count(b"\n") > 1000


def _valid_lines(data: bytes) -> bool:
    return data.count(b"\n") > 100


# (id, nome, url, arquivo, validação)
BASES = [
    ("wmn", "Sites do WhatsMyName (CC BY-SA 4.0)", WMN_URL, "wmn-data.json", _valid_wmn),
    ("sherlock", "Sites do Sherlock (MIT)", SHERLOCK_URL, "sherlock-data.json", _valid_sherlock),
    ("psl", "Public Suffix List (MPL 2.0)", PSL_URL, "public_suffix_list.dat", _valid_psl),
    ("disposable", "Domínios de e-mail descartável (CC0)", DISPOSABLE_URL, "disposable.txt", _valid_lines),
]


def path(base_id: str) -> Path:
    for bid, _n, _u, fname, _v in BASES:
        if bid == base_id:
            return paths.BASES_DIR / fname
    raise KeyError(base_id)


def age_days(base_id: str) -> float | None:
    p = path(base_id)
    if not p.exists():
        return None
    return (time.time() - p.stat().st_mtime) / 86400


def download(base_id: str) -> tuple[bool, str]:
    paths.ensure_dirs()
    for bid, name, url, fname, validate in BASES:
        if bid != base_id:
            continue
        try:
            r = net.get(url, timeout=40, stream=True)
            if r.status_code != 200:
                r.close()
                return False, f"HTTP {r.status_code}"
            data = net.read_limited(r, 30_000_000)
            if not validate(data):
                return False, "arquivo baixado parece inválido"
        except net.NetError as e:
            return False, str(e)
        except ValueError:
            return False, "arquivo baixado parece inválido"
        dest = paths.BASES_DIR / fname
        tmp = dest.with_suffix(dest.suffix + ".part")
        tmp.write_bytes(data)
        os.replace(tmp, dest)
        return True, f"{len(data) // 1024} KB"
    return False, "base desconhecida"


def ensure(base_id: str, max_age_days: float = 30) -> Path | None:
    """Garante que a base exista (baixa se faltar ou estiver muito velha)."""
    p = path(base_id)
    a = age_days(base_id)
    if a is None or a > max_age_days:
        download(base_id)
    return p if p.exists() else None


def update_all(on_item=None) -> list[tuple[str, bool, str]]:
    out = []
    for bid, name, _u, _f, _v in BASES:
        ok, msg = download(bid)
        out.append((name, ok, msg))
        if on_item:
            on_item(name, ok, msg)
    if any(bid == "psl" for bid, *_ in BASES):
        from . import psl
        psl.reload()
    return out

"""Public Suffix List: descobre o 'domínio registrável' (ex.: loja.exemplo.com.br -> exemplo.com.br)."""
from __future__ import annotations

import threading

from . import paths

_lock = threading.Lock()
_rules: set | None = None
_wild: set | None = None
_exc: set | None = None


def _load() -> None:
    global _rules, _wild, _exc
    with _lock:
        if _rules is not None:
            return
        rules, wild, exc = set(), set(), set()
        files = [paths.BASES_DIR / "public_suffix_list.dat", paths.PKG_DATA / "psl_min.txt"]
        for f in files:
            try:
                with open(f, encoding="utf-8") as fh:
                    for line in fh:
                        line = line.strip().split(" ")[0]
                        if not line or line.startswith("//"):
                            continue
                        line = _idna(line)
                        if line.startswith("!"):
                            exc.add(line[1:])
                        elif line.startswith("*."):
                            wild.add(line[2:])
                        else:
                            rules.add(line)
            except OSError:
                continue
            if len(rules) > 1000:  # lista completa carregada, não precisa da mínima
                break
        _rules, _wild, _exc = rules, wild, exc


def _idna(s: str) -> str:
    s = s.lower()
    try:
        prefix = "!" if s.startswith("!") else ("*." if s.startswith("*.") else "")
        core = s[len(prefix):]
        return prefix + core.encode("idna").decode("ascii")
    except UnicodeError:
        return s


def reload() -> None:
    global _rules
    with _lock:
        _rules = None
    _load()


def public_suffix(host: str) -> str:
    _load()
    labels = host.lower().strip(".").split(".")
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        if cand in _exc:
            return ".".join(labels[i + 1:])
        if cand in _rules:
            return cand
        parent = ".".join(labels[i + 1:])
        if parent and parent in _wild:
            return cand
    return labels[-1]


def registered_domain(host: str) -> str:
    host = host.lower().strip(".")
    suffix = public_suffix(host)
    if host == suffix:
        return host
    rest = host[: -len(suffix) - 1] if suffix else host
    label = rest.split(".")[-1]
    return f"{label}.{suffix}" if suffix else label


def split(host: str) -> tuple[str, str, str]:
    """(subdomínio, nome, sufixo) — ex.: ('loja', 'exemplo', 'com.br')."""
    host = host.lower().strip(".")
    suffix = public_suffix(host)
    reg = registered_domain(host)
    name = reg[: -len(suffix) - 1] if suffix and reg != suffix else reg
    sub = host[: -len(reg) - 1] if host != reg else ""
    return sub, name, suffix

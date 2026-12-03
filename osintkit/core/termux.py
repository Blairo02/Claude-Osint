"""Integração com o Termux (abrir links e arquivos no Android)."""
from __future__ import annotations

import os
import shutil
import subprocess


def is_termux() -> bool:
    return "com.termux" in os.environ.get("PREFIX", "") or os.path.isdir("/data/data/com.termux/files")


def _run(cmd: list[str]) -> bool:
    try:
        subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
        return True
    except OSError:
        return False


def open_url(url: str) -> bool:
    for tool in ("termux-open-url", "xdg-open", "open"):
        if shutil.which(tool):
            return _run([tool, url])
    return False


def open_file(path: str) -> bool:
    if shutil.which("termux-open"):
        return _run(["termux-open", path])
    if shutil.which("xdg-open"):
        return _run(["xdg-open", path])
    return False


def can_open() -> bool:
    return any(shutil.which(t) for t in ("termux-open-url", "termux-open", "xdg-open"))

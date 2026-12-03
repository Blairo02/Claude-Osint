"""Funções utilitárias: validação, datas, hashes, execução em paralelo."""
from __future__ import annotations

import html
import ipaddress
import re
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .net import NetError

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9_-]{1,63}(?<!-)\.)+[a-z][a-z0-9-]{0,62}$", re.I)
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                      r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
EMAIL_FIND_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}")


# ---------------------------------------------------------------- validação / normalização

def is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s.strip().strip("[]"))
        return True
    except ValueError:
        return False


def to_idna(host: str) -> str:
    host = host.strip().strip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def from_idna(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        return host


def normalize_domain(s: str, strip_www: bool = True) -> str | None:
    """Aceita domínio, URL ou e-mail e devolve só o domínio (em punycode)."""
    s = (s or "").strip()
    if not s:
        return None
    if "@" in s and "://" not in s:
        s = s.rsplit("@", 1)[1]
    if "://" not in s:
        s = "http://" + s
    try:
        host = urlsplit(s).hostname or ""
    except ValueError:
        return None
    host = to_idna(host)
    if strip_www and host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]
    return host if DOMAIN_RE.match(host) else None


def normalize_url(s: str) -> str:
    s = (s or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", s):
        s = "http://" + s
    return s


def is_email(s: str) -> bool:
    return bool(EMAIL_RE.match((s or "").strip()))


def find_emails(text: str) -> list[str]:
    out = []
    bad_ext = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".css", ".js")
    for m in EMAIL_FIND_RE.findall(text or ""):
        low = m.lower().strip(".")
        if low.endswith(bad_ext) or "example." in low or "sentry" in low or "wixpress" in low:
            continue
        if low not in out:
            out.append(low)
    return out


def clean_text(s: str, limit: int = 200) -> str:
    s = html.unescape(re.sub(r"\s+", " ", s or "")).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def slug(s: str, limit: int = 40) -> str:
    s = unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode()
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_.")
    return (s or "alvo")[:limit]


# ---------------------------------------------------------------- datas

def parse_date(value) -> datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        try:
            v = float(value)
            if v > 1e12:
                v /= 1000.0
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip()
    s2 = s.replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s2)
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    fmts = ["%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%d/%m/%Y", "%Y%m%d", "%Y:%m:%d %H:%M:%S",
            "%d-%b-%Y", "%Y.%m.%d", "%d.%m.%Y", "%Y/%m/%d", "%a %b %d %H:%M:%S %Y", "%Y%m%d%H%M%S",
            "%d-%m-%Y", "%Y-%m-%d %H:%M:%S %Z", "%Y-%m-%dT%H:%M:%S.%f"]
    core = re.split(r"[ T]?(?:[+-]\d{2}:?\d{2}|UTC|GMT)$", s)[0].strip()
    for f in fmts:
        for cand in (s, core):
            try:
                d = datetime.strptime(cand, f)
                return d.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def fmt_date(value, with_time: bool = False) -> str | None:
    d = parse_date(value)
    if not d:
        return str(value) if value else None
    return d.strftime("%d/%m/%Y %H:%M" if with_time else "%d/%m/%Y")


def age(value) -> str | None:
    """'há 3 anos e 2 meses' a partir de uma data."""
    d = parse_date(value)
    if not d:
        return None
    days = (datetime.now(timezone.utc) - d).days
    return human_days(days)


def age_days(value) -> int | None:
    d = parse_date(value)
    if not d:
        return None
    return (datetime.now(timezone.utc) - d).days


def human_days(days: int) -> str:
    if days < 0:
        days = -days
        return "daqui a " + _span(days)
    if days == 0:
        return "hoje"
    return "há " + _span(days)


def _span(days: int) -> str:
    if days < 31:
        return f"{days} dia{'s' if days != 1 else ''}"
    if days < 365:
        m = days // 30
        return f"{m} {'meses' if m != 1 else 'mês'}"
    y, rest = divmod(days, 365)
    m = rest // 30
    s = f"{y} ano{'s' if y != 1 else ''}"
    if m:
        s += f" e {m} {'meses' if m != 1 else 'mês'}"
    return s


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def fmt_bytes(n: int | float | None) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def fmt_int(n) -> str:
    try:
        return f"{int(n):,}".replace(",", ".")
    except (TypeError, ValueError):
        return str(n)


# ---------------------------------------------------------------- algoritmos

def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def mmh3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32 bits (com sinal), igual ao `mmh3.hash` usado pelo Shodan."""
    c1, c2 = 0xCC9E2D51, 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded = length & ~3
    for i in range(0, rounded, 4):
        k1 = int.from_bytes(data[i:i + 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    k1 = 0
    tail = data[rounded:]
    t = length & 3
    if t == 3:
        k1 ^= tail[2] << 16
    if t >= 2:
        k1 ^= tail[1] << 8
    if t >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 & 0x80000000 else h1


# ---------------------------------------------------------------- paralelismo

def parallel(tasks: dict, max_workers: int = 8, on_done=None) -> dict:
    """Executa {nome: função} em paralelo. Retorna {nome: (resultado, erro)}."""
    out = {}
    if not tasks:
        return out
    with ThreadPoolExecutor(max_workers=min(max_workers, len(tasks))) as ex:
        futs = {ex.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                out[name] = (fut.result(), None)
            except NetError as e:
                out[name] = (None, str(e))
            except Exception as e:  # noqa: BLE001 - nunca derrubar a ferramenta por um serviço
                out[name] = (None, f"falha inesperada: {e.__class__.__name__}: {str(e)[:120]}")
            if on_done:
                try:
                    on_done(name)
                except Exception:  # noqa: BLE001
                    pass
    return out


class Timer:
    def __enter__(self):
        self.t0 = time.monotonic()
        return self

    def __exit__(self, *a):
        self.elapsed = time.monotonic() - self.t0

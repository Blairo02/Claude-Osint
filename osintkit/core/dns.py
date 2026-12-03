"""Consultas DNS via DNS-over-HTTPS (Google e Cloudflare), com cache e fallback para o DNS do sistema."""
from __future__ import annotations

import ipaddress
import itertools
import re
import socket
import threading
from typing import NamedTuple

from . import net

TYPE_CODES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
              "SRV": 33, "CAA": 257}
CODE_TYPES = {v: k for k, v in TYPE_CODES.items()}
STATUS = {0: "ok", 1: "erro de formato", 2: "falha no servidor (SERVFAIL)", 3: "não existe (NXDOMAIN)",
          4: "não implementado", 5: "recusado"}

PROVIDERS = [
    ("Google", "https://dns.google/resolve", {}),
    ("Cloudflare", "https://cloudflare-dns.com/dns-query", {"Accept": "application/dns-json"}),
]
_rr = itertools.count()


class Answer(NamedTuple):
    type: str
    data: str
    ttl: int


class Result(NamedTuple):
    status: int            # 0 ok, 3 nxdomain, -1 erro de consulta
    answers: list
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == 0

    @property
    def nxdomain(self) -> bool:
        return self.status == 3

    def values(self, rtype: str) -> list[str]:
        return [a.data for a in self.answers if a.type == rtype]


_cache: dict = {}
_lock = threading.Lock()
_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _clean(rtype: str, data: str) -> str:
    data = (data or "").strip()
    if rtype == "TXT":
        parts = _QUOTED.findall(data)
        if parts:
            data = "".join(parts)
        return data.replace('\\"', '"').replace("\\\\", "\\")
    if rtype in ("NS", "CNAME", "PTR"):
        return data.rstrip(".").lower()
    if rtype == "MX":
        bits = data.split()
        if len(bits) == 2:
            return f"{bits[0]} {bits[1].rstrip('.').lower()}"
    if rtype == "SOA":
        return " ".join(b.rstrip(".") for b in data.split())
    return data


def query(name: str, rtype: str = "A", timeout: float = 8) -> Result:
    name = name.strip().rstrip(".").lower()
    key = (name, rtype)
    with _lock:
        if key in _cache:
            return _cache[key]
    errors = []
    start = next(_rr) % len(PROVIDERS)
    order = PROVIDERS[start:] + PROVIDERS[:start]
    for prov_name, url, headers in order:
        try:
            r = net.get(url, params={"name": name, "type": rtype}, headers=headers, timeout=timeout)
            if r.status_code != 200:
                errors.append(f"{prov_name}: HTTP {r.status_code}")
                continue
            j = r.json()
        except net.NetError as e:
            errors.append(f"{prov_name}: {e}")
            continue
        except ValueError:
            errors.append(f"{prov_name}: resposta inválida")
            continue
        status = int(j.get("Status", 2))
        answers = []
        for a in j.get("Answer", []) or []:
            t = CODE_TYPES.get(a.get("type"), str(a.get("type")))
            answers.append(Answer(t, _clean(t, str(a.get("data", ""))), int(a.get("TTL", 0) or 0)))
        res = Result(status, answers)
        with _lock:
            _cache[key] = res
        return res
    # sem DoH (rede bloqueando?): usa o resolvedor do sistema para A/AAAA
    if rtype in ("A", "AAAA"):
        fam = socket.AF_INET if rtype == "A" else socket.AF_INET6
        try:
            infos = socket.getaddrinfo(name, None, fam)
            ips = sorted({i[4][0] for i in infos})
            res = Result(0, [Answer(rtype, ip, 0) for ip in ips])
        except socket.gaierror as e:
            nx = e.errno in (getattr(socket, "EAI_NONAME", -2), getattr(socket, "EAI_NODATA", -5))
            res = Result(3 if nx else -1, [], None if nx else str(e))
        with _lock:
            _cache[key] = res
        return res
    return Result(-1, [], "; ".join(errors) or "falha na consulta DNS")


def records(name: str, rtype: str) -> list[str]:
    return query(name, rtype).values(rtype)


def resolve_ips(name: str) -> list[str]:
    ips = records(name, "A") + records(name, "AAAA")
    seen, out = set(), []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def ptr(ip: str) -> list[str]:
    try:
        rp = ipaddress.ip_address(ip).reverse_pointer
    except ValueError:
        return []
    return records(rp, "PTR")


def mx_hosts(domain: str) -> list[tuple[int, str]]:
    out = []
    for v in records(domain, "MX"):
        bits = v.split()
        if len(bits) == 2 and bits[0].isdigit():
            out.append((int(bits[0]), bits[1]))
    return sorted(out)

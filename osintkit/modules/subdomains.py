"""Enumeração passiva de subdomínios em várias fontes públicas (sem tocar no alvo)."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from ..core import dns, net
from ..core.util import parallel

_VALID = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$")


def _clean(names, domain: str) -> set:
    out = set()
    suffix = "." + domain
    for n in names:
        if not n:
            continue
        for part in str(n).replace(",", "\n").split():
            h = part.strip().lower().rstrip(".")
            if h.startswith("*."):
                h = h[2:]
            if "://" in h:
                h = urlsplit(h).hostname or ""
            h = h.split(":")[0]
            if (h == domain or h.endswith(suffix)) and _VALID.match(h):
                out.add(h)
    return out


def src_crtsh(domain: str) -> set:
    st, data = net.fetch_json("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=45)
    return _clean((row.get("name_value") for row in data or []), domain) | \
        _clean((row.get("common_name") for row in data or []), domain)


def src_certspotter(domain: str) -> set:
    st, data = net.fetch_json("https://api.certspotter.com/v1/issuances",
                              params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
                              timeout=30)
    return _clean((n for row in data or [] for n in row.get("dns_names", [])), domain)


def src_hackertarget(domain: str) -> set:
    txt = net.get_text(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=30)
    if "API count exceeded" in txt or txt.lower().startswith("error"):
        raise net.NetError("limite diário gratuito atingido")
    return _clean((ln.split(",")[0] for ln in txt.splitlines()), domain)


def src_otx(domain: str) -> set:
    st, data = net.fetch_json(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                              timeout=30)
    return _clean((r.get("hostname") for r in (data or {}).get("passive_dns", [])), domain)


def src_anubis(domain: str) -> set:
    st, data = net.fetch_json(f"https://jldc.me/anubis/subdomains/{domain}", timeout=30)
    return _clean(data or [], domain)


def src_urlscan(domain: str) -> set:
    st, data = net.fetch_json("https://urlscan.io/api/v1/search/", params={"q": f"domain:{domain}", "size": 200},
                              timeout=30)
    names = []
    for r in (data or {}).get("results", []):
        names.append((r.get("page") or {}).get("domain"))
        names.append((r.get("task") or {}).get("domain"))
    return _clean(names, domain)


def src_wayback(domain: str) -> set:
    txt = net.get_text("https://web.archive.org/cdx/search/cdx",
                       params={"url": f"*.{domain}", "output": "txt", "fl": "original", "collapse": "urlkey",
                               "limit": "15000"}, timeout=45)
    return _clean((urlsplit(ln.strip()).hostname for ln in txt.splitlines() if ln.strip()), domain)


SOURCES = {
    "crt.sh": src_crtsh,
    "CertSpotter": src_certspotter,
    "HackerTarget": src_hackertarget,
    "AlienVault OTX": src_otx,
    "Anubis": src_anubis,
    "urlscan.io": src_urlscan,
    "Wayback Machine": src_wayback,
}


def enumerate_subdomains(domain: str) -> dict:
    tasks = {name: (lambda f=fn: f(domain)) for name, fn in SOURCES.items()}
    res = parallel(tasks, max_workers=len(tasks))
    allsubs: set = set()
    per_source = {}
    for name in SOURCES:
        data, err = res.get(name, (None, "não executado"))
        if err:
            per_source[name] = {"erro": err}
        else:
            per_source[name] = {"quantidade": len(data)}
            allsubs |= data
    allsubs.discard(domain)
    return {"subdominios": sorted(allsubs), "fontes": per_source}


def resolve_many(hosts: list[str], workers: int = 24) -> dict:
    """{host: {'ips': [...], 'cname': '...'}} só para os que resolvem."""
    out = {}

    def one(h):
        r = dns.query(h, "A")
        if not r.ok:
            return h, None
        ips = r.values("A")
        cn = r.values("CNAME")
        if not ips:
            r6 = dns.query(h, "AAAA")
            ips = r6.values("AAAA")
        if not ips and not cn:
            return h, None
        return h, {"ips": ips, "cname": cn[-1] if cn else None}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for h, v in ex.map(one, hosts):
            if v:
                out[h] = v
    return out

"""WHOIS moderno (RDAP) para domínios e IPs, com fallback para WHOIS tradicional (porta 43)."""
from __future__ import annotations

import json
import re
import socket
import time

from . import net, paths
from .util import parse_date

BOOTSTRAP = {
    "dns": "https://data.iana.org/rdap/dns.json",
    "ipv4": "https://data.iana.org/rdap/ipv4.json",
    "ipv6": "https://data.iana.org/rdap/ipv6.json",
    "asn": "https://data.iana.org/rdap/asn.json",
}
RDAP_HEADERS = {"Accept": "application/rdap+json, application/json"}
EVENTS_PT = {
    "registration": "criado em",
    "expiration": "expira em",
    "last changed": "alterado em",
    "last update of rdap database": "base atualizada",
    "transfer": "transferido em",
    "reregistration": "re-registrado em",
}
_PRIVATE_HINTS = ("redact", "privacy", "protected", "withheld", "not disclosed", "gdpr", "proxy")


def _bootstrap(kind: str) -> dict | None:
    paths.ensure_dirs()
    f = paths.BASES_DIR / f"rdap-{kind}.json"
    if f.exists() and time.time() - f.stat().st_mtime < 7 * 86400:
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
    try:
        data = net.get_json(BOOTSTRAP[kind], timeout=20)
        f.write_text(json.dumps(data), encoding="utf-8")
        return data
    except net.NetError:
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None


def _server_for_tld(tld: str) -> str | None:
    boot = _bootstrap("dns")
    if not boot:
        return None
    for entry in boot.get("services", []):
        tlds, urls = entry[0], entry[1]
        if tld.lower() in tlds:
            urls = sorted(urls, key=lambda u: not u.startswith("https"))
            return urls[0].rstrip("/") + "/"
    return None


def _get(url: str):
    status, data = net.fetch_json(url, ok=(200, 404), headers=RDAP_HEADERS, timeout=20)
    return data if status == 200 else None


def domain_raw(domain: str) -> dict | None:
    """Consulta RDAP do registro (e do registrador, quando houver link)."""
    tld = domain.rsplit(".", 1)[-1]
    base = _server_for_tld(tld)
    raw = None
    if base:
        raw = _get(f"{base}domain/{domain}")
    if raw is None:
        raw = _get(f"https://rdap.org/domain/{domain}")
    if raw is None:
        return None
    # alguns registros (.com/.net) só têm os dados do titular no RDAP do registrador
    for link in raw.get("links", []) or []:
        href = link.get("href", "")
        if link.get("rel") == "related" and href and "/domain/" in href and href.rstrip("/") != \
                (link.get("value") or "").rstrip("/"):
            try:
                rel = _get(href)
            except net.NetError:
                rel = None
            if rel:
                raw["_registrar_rdap"] = rel
            break
    return raw


def ip_raw(ip: str) -> dict | None:
    raw = None
    try:
        raw = _get(f"https://rdap.org/ip/{ip}")
    except net.NetError:
        raw = None
    if raw:
        return raw
    kind = "ipv6" if ":" in ip else "ipv4"
    boot = _bootstrap(kind)
    if not boot:
        return None
    import ipaddress
    addr = ipaddress.ip_address(ip)
    for entry in boot.get("services", []):
        for prefix in entry[0]:
            try:
                if addr in ipaddress.ip_network(prefix, strict=False):
                    base = sorted(entry[1], key=lambda u: not u.startswith("https"))[0].rstrip("/") + "/"
                    return _get(f"{base}ip/{ip}")
            except ValueError:
                continue
    return None


# ---------------------------------------------------------------- interpretação

def parse_vcard(vcard) -> dict:
    out = {}
    try:
        props = vcard[1]
    except (TypeError, IndexError):
        return out
    for p in props:
        if not isinstance(p, list) or len(p) < 4:
            continue
        name, params, _typ, value = p[0], p[1] or {}, p[2], p[3]
        if name == "fn" and value:
            out["nome"] = str(value).strip()
        elif name == "org" and value:
            out["organizacao"] = value if isinstance(value, str) else " ".join(map(str, value))
        elif name == "email" and value:
            out.setdefault("emails", []).append(str(value))
        elif name == "tel" and value:
            out.setdefault("telefones", []).append(str(value).replace("tel:", ""))
        elif name == "adr":
            label = params.get("label") if isinstance(params, dict) else None
            if label:
                out["endereco"] = str(label).replace("\n", ", ")
            elif isinstance(value, list):
                flat = [x if isinstance(x, str) else " ".join(map(str, x)) for x in value]
                txt = ", ".join(x for x in flat if x)
                if txt:
                    out["endereco"] = txt
            cc = params.get("cc") if isinstance(params, dict) else None
            if cc:
                out["pais"] = cc
        elif name == "kind" and value:
            out["tipo"] = value
    return out


def _walk_entities(entities, acc: list, depth: int = 0) -> None:
    for ent in entities or []:
        if not isinstance(ent, dict):
            continue
        acc.append(ent)
        if depth < 3:
            _walk_entities(ent.get("entities"), acc, depth + 1)


def _entities_by_role(raw: dict) -> dict:
    found: list = []
    _walk_entities(raw.get("entities"), found)
    roles: dict = {}
    for ent in found:
        card = parse_vcard(ent.get("vcardArray"))
        for pid in ent.get("publicIds", []) or []:
            if pid.get("identifier"):
                card.setdefault("ids", []).append(f"{pid.get('type', 'id')}: {pid['identifier']}")
        if ent.get("handle"):
            card["handle"] = ent["handle"]
        for role in ent.get("roles", []) or []:
            roles.setdefault(role, []).append(card)
    return roles


def is_private(value: str | None) -> bool:
    return bool(value) and any(h in value.lower() for h in _PRIVATE_HINTS)


def summarize_domain(raw: dict) -> dict:
    out = {"fonte": "RDAP"}
    events = {}
    for src in (raw, raw.get("_registrar_rdap") or {}):
        for ev in src.get("events", []) or []:
            act = (ev.get("eventAction") or "").lower()
            if act and ev.get("eventDate") and act not in events:
                events[act] = ev["eventDate"]
    out["criado"] = events.get("registration")
    out["expira"] = events.get("expiration")
    out["alterado"] = events.get("last changed")
    out["status"] = raw.get("status") or []
    out["nameservers"] = sorted({(ns.get("ldhName") or "").lower().rstrip(".")
                                 for ns in raw.get("nameservers", []) or [] if ns.get("ldhName")})
    sd = raw.get("secureDNS") or {}
    out["dnssec"] = bool(sd.get("delegationSigned")) if sd else None
    roles = _entities_by_role(raw)
    rel = raw.get("_registrar_rdap")
    if rel:
        for role, cards in _entities_by_role(rel).items():
            roles.setdefault(role, []).extend(cards)
    reg = (roles.get("registrar") or [{}])[0]
    out["registrador"] = reg.get("nome") or reg.get("organizacao")
    abuse = roles.get("abuse") or []
    out["abuso_email"] = next((e for c in abuse for e in c.get("emails", [])), None)
    titular = (roles.get("registrant") or [{}])[0]
    out["titular"] = {k: v for k, v in titular.items() if v}
    contatos = {}
    for role in ("administrative", "technical", "billing"):
        if roles.get(role):
            contatos[role] = roles[role][0]
    out["contatos"] = contatos
    return out


def summarize_ip(raw: dict) -> dict:
    out = {"fonte": "RDAP"}
    out["nome_rede"] = raw.get("name")
    out["handle"] = raw.get("handle")
    out["tipo"] = raw.get("type")
    out["pais"] = raw.get("country")
    if raw.get("startAddress") and raw.get("endAddress"):
        out["faixa"] = f"{raw['startAddress']} - {raw['endAddress']}"
    cidrs = []
    for c in raw.get("cidr0_cidrs", []) or []:
        pfx = c.get("v4prefix") or c.get("v6prefix")
        if pfx:
            cidrs.append(f"{pfx}/{c.get('length')}")
    out["cidr"] = cidrs
    roles = _entities_by_role(raw)
    owner = (roles.get("registrant") or roles.get("administrative") or [{}])[0]
    out["dono"] = owner.get("organizacao") or owner.get("nome")
    out["dono_endereco"] = owner.get("endereco")
    abuse = roles.get("abuse") or []
    out["abuso_email"] = next((e for c in abuse for e in c.get("emails", [])), None)
    for ev in raw.get("events", []) or []:
        act = (ev.get("eventAction") or "").lower()
        if act == "registration":
            out["registrado"] = ev.get("eventDate")
        elif act == "last changed":
            out["alterado"] = ev.get("eventDate")
    return out


# ---------------------------------------------------------------- WHOIS tradicional (porta 43)

def _whois_query(server: str, query: str, timeout: float = 12) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as s:
        s.sendall((query + "\r\n").encode("utf-8"))
        chunks, total = [], 0
        while True:
            data = s.recv(8192)
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if total > 400_000:
                break
    raw = b"".join(chunks)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def whois43(domain: str) -> str | None:
    tld = domain.rsplit(".", 1)[-1]
    try:
        iana = _whois_query("whois.iana.org", tld)
    except OSError:
        return None
    m = re.search(r"^\s*(?:refer|whois):\s*(\S+)", iana, re.M | re.I)
    if not m:
        return None
    server = m.group(1)
    try:
        text = _whois_query(server, domain)
    except OSError:
        return None
    m2 = re.search(r"Registrar WHOIS Server:\s*(\S+)", text, re.I)
    if m2 and m2.group(1).lower() not in (server.lower(), ""):
        try:
            text += "\n\n" + _whois_query(m2.group(1), domain)
        except OSError:
            pass
    return text


_WHOIS_FIELDS = {
    "criado": [r"Creation Date", r"Created(?: On)?", r"Registered(?: on)?", r"Registration Time", r"created",
               r"Domain Registration Date"],
    "expira": [r"Registry Expiry Date", r"Registrar Registration Expiration Date", r"Expir\w* Date", r"expires",
               r"paid-till", r"Expiry"],
    "alterado": [r"Updated Date", r"Last Updated", r"changed", r"last-update", r"Last Modified"],
    "registrador": [r"Registrar", r"registrar", r"Sponsoring Registrar"],
    "titular_org": [r"Registrant Organi[sz]ation", r"Registrant", r"owner", r"org"],
    "titular_pais": [r"Registrant Country", r"country"],
    "documento": [r"ownerid"],
}


def parse_whois_text(text: str) -> dict:
    out = {"fonte": "WHOIS"}
    for key, labels in _WHOIS_FIELDS.items():
        for label in labels:
            m = re.search(rf"^\s*{label}\s*:\s*(.+)$", text, re.M | re.I)
            if m and m.group(1).strip():
                out[key] = m.group(1).strip()
                break
    ns = re.findall(r"^\s*(?:Name Server|nserver|Nameservers?)\s*:\s*(\S+)", text, re.M | re.I)
    out["nameservers"] = sorted({n.lower().rstrip(".") for n in ns})
    out["status"] = sorted(set(m.split()[0] for m in re.findall(r"^\s*(?:Domain )?Status\s*:\s*(.+)$",
                                                                   text, re.M | re.I)))
    for k in ("criado", "expira", "alterado"):
        if out.get(k):
            d = parse_date(out[k].split(" #")[0].strip())
            if d:
                out[k] = d.isoformat()
    return out

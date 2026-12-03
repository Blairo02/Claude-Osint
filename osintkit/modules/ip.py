"""Investigação de endereço IP: localização, provedor, dono da faixa, portas expostas, reputação."""
from __future__ import annotations

import ipaddress

from rich.text import Text

from ..core import cache, dns, net, rdap, report, ui
from ..core.config import cfg
from ..core.util import fmt_date, is_ip, normalize_domain, parallel

TOOL = "ip"
FIELDS = ("status,message,continent,country,countryCode,regionName,city,district,zip,lat,lon,timezone,"
          "isp,org,as,asname,reverse,mobile,proxy,hosting,query")

CDN_HINTS = {
    "cloudflare": "Cloudflare", "akamai": "Akamai", "fastly": "Fastly", "cloudfront": "Amazon CloudFront",
    "incapsula": "Imperva", "imperva": "Imperva", "sucuri": "Sucuri", "stackpath": "StackPath",
    "edgecast": "Edgio", "edgio": "Edgio", "limelight": "Edgio", "cdn77": "CDN77", "bunny": "BunnyCDN",
    "gcore": "G-Core", "azure front door": "Azure Front Door", "ddos-guard": "DDoS-Guard",
}

DNSBL_ZONES = ["zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org", "psbl.surriel.com",
               "dnsbl.dronebl.org", "all.s5h.net"]


def cdn_name(*texts) -> str | None:
    blob = " ".join(t for t in texts if t).lower()
    for k, v in CDN_HINTS.items():
        if k in blob:
            return v
    return None


def ipapi(ip: str = "") -> dict:
    st, j = net.fetch_json(f"http://ip-api.com/json/{ip}", params={"fields": FIELDS, "lang": "pt-BR"})
    if not j or j.get("status") != "success":
        raise net.NetError((j or {}).get("message") or "sem resultado")
    return j


def ipapi_batch(ips: list[str]) -> dict:
    out = {}
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        data = net.post_json("http://ip-api.com/batch", params={"fields": FIELDS, "lang": "pt-BR"},
                             json=[{"query": x} for x in chunk])
        for j in data or []:
            if j.get("status") == "success":
                out[j.get("query")] = j
    return out


def ipwhois(ip: str) -> dict:
    st, j = net.fetch_json(f"https://ipwho.is/{ip}", params={"lang": "pt-BR"})
    if not j or not j.get("success"):
        raise net.NetError((j or {}).get("message") or "sem resultado")
    return j


def internetdb(ip: str) -> dict | None:
    st, j = net.fetch_json(f"https://internetdb.shodan.io/{ip}", ok=(200, 404))
    return j if st == 200 else None


def greynoise(ip: str) -> dict | None:
    st, j = net.fetch_json(f"https://api.greynoise.io/v3/community/{ip}", ok=(200, 404))
    return j


def tor_exit(ip: str) -> bool | None:
    p = cache.cached_download("tor-exit.txt", "https://check.torproject.org/torbulkexitlist", 6)
    lines = cache.read_lines(p)
    if not lines:
        return None
    return ip in set(lines)


def dnsbl(ip: str) -> dict:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    if addr.version != 4:
        return {}
    rev = ".".join(reversed(ip.split(".")))
    res = {}

    def one(zone):
        r = dns.query(f"{rev}.{zone}", "A")
        if r.nxdomain:
            return "limpo"
        vals = r.values("A")
        if r.ok and vals:
            if any(v.startswith("127.255.255.") for v in vals) or "127.0.0.1" in vals:
                return "não verificável (bloqueia DNS público)"
            return "LISTADO (" + ", ".join(vals) + ")"
        return "sem resposta"
    out = parallel({z: (lambda z=z: one(z)) for z in DNSBL_ZONES}, max_workers=6)
    for z, (v, e) in out.items():
        res[z] = v or e
    return res


def abuseipdb(ip: str) -> dict | None:
    key = cfg.api_key("abuseipdb")
    if not key:
        return None
    st, j = net.fetch_json("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 365},
                           headers={"Key": key, "Accept": "application/json"})
    return (j or {}).get("data")


def virustotal(kind: str, value: str) -> dict | None:
    """kind: ip_addresses | domains | urls | files"""
    key = cfg.api_key("virustotal")
    if not key:
        return None
    st, j = net.fetch_json(f"https://www.virustotal.com/api/v3/{kind}/{value}", ok=(200, 404),
                           headers={"x-apikey": key})
    if st == 404 or not j:
        return {"encontrado": False}
    a = (j.get("data") or {}).get("attributes") or {}
    stats = a.get("last_analysis_stats") or {}
    gui = {"ip_addresses": "ip-address", "domains": "domain", "urls": "url", "files": "file"}[kind]
    return {"encontrado": True, "malicioso": stats.get("malicious", 0), "suspeito": stats.get("suspicious", 0),
            "inofensivo": stats.get("harmless", 0), "nao_detectado": stats.get("undetected", 0),
            "reputacao": a.get("reputation"), "tags": a.get("tags") or [],
            "link": f"https://www.virustotal.com/gui/{gui}/{value}"}


def my_ip() -> str | None:
    for url in ("https://api.ipify.org?format=json", "https://api64.ipify.org?format=json"):
        try:
            return net.get_json(url, timeout=10).get("ip")
        except (net.NetError, AttributeError):
            continue
    try:
        return ipapi("").get("query")
    except net.NetError:
        return None


def coletar(alvo: str) -> dict:
    alvo = (alvo or "").strip()
    data: dict = {"alvo": alvo}
    if not alvo or alvo.lower() in ("meu", "eu", "me", "meu ip", "myip"):
        with ui.spinner("Descobrindo seu IP público..."):
            ip = my_ip()
        if not ip:
            raise RuntimeError("não consegui descobrir seu IP público (sem internet?)")
        data["alvo"] = "meu IP"
        data["meu_ip"] = True
    elif is_ip(alvo):
        ip = alvo.strip("[]")
    else:
        dom = normalize_domain(alvo, strip_www=False)
        if not dom:
            raise RuntimeError("digite um IP (ex.: 8.8.8.8) ou domínio válido")
        ips = dns.resolve_ips(dom)
        if not ips:
            raise RuntimeError(f"o domínio {dom} não resolve para nenhum IP")
        ip = ips[0]
        data["dominio"] = dom
        data["todos_ips"] = ips
    data["ip"] = ip
    addr = ipaddress.ip_address(ip)
    data["versao"] = addr.version
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast:
        data["privado"] = True
        data["_resumo"] = f"{ip}: IP privado/reservado"
        return data
    tasks = {
        "geo": lambda: ipapi(ip),
        "geo2": lambda: ipwhois(ip),
        "rdap": lambda: rdap.summarize_ip(rdap.ip_raw(ip) or {}),
        "ptr": lambda: dns.ptr(ip),
        "shodan": lambda: internetdb(ip),
        "greynoise": lambda: greynoise(ip),
        "tor": lambda: tor_exit(ip),
        "dnsbl": lambda: dnsbl(ip),
        "abuseipdb": lambda: abuseipdb(ip),
        "virustotal": lambda: virustotal("ip_addresses", ip),
    }
    with ui.spinner(f"Consultando {len(tasks)} fontes sobre {ip}..."):
        res = parallel(tasks, max_workers=10)
    erros = {}
    for k, (v, e) in res.items():
        data[k] = v
        if e:
            erros[k] = e
    data["erros"] = erros
    g = data.get("geo") or {}
    g2 = data.get("geo2") or {}
    conn = g2.get("connection") or {}
    data["cdn"] = cdn_name(g.get("isp"), g.get("org"), g.get("as"), conn.get("org"), conn.get("isp"),
                           (data.get("rdap") or {}).get("dono"))
    local = ", ".join(x for x in (g.get("city") or g2.get("city"), g.get("regionName") or g2.get("region"),
                                  g.get("country") or g2.get("country")) if x)
    data["_resumo"] = f"{ip} — {local or 'local desconhecido'} — {g.get('isp') or conn.get('isp') or ''}"
    return data


def exibir(d: dict, c=ui.console) -> None:
    ui.section(c, f"IP: {d.get('ip')}")
    if d.get("dominio"):
        ui.kv(c, [("Domínio", d["dominio"]), ("IPs do domínio", d.get("todos_ips"))])
    if d.get("privado"):
        ui.warn(c, "IP privado/reservado: usado só dentro de redes locais, não identifica ninguém na internet.")
        return
    g = d.get("geo") or {}
    g2 = d.get("geo2") or {}
    conn = g2.get("connection") or {}
    lat = g.get("lat") if g.get("lat") is not None else g2.get("latitude")
    lon = g.get("lon") if g.get("lon") is not None else g2.get("longitude")
    ui.kv(c, [
        ("Versão", f"IPv{d.get('versao')}"),
        ("País", g.get("country") or g2.get("country")),
        ("Estado/Região", g.get("regionName") or g2.get("region")),
        ("Cidade", g.get("city") or g2.get("city")),
        ("CEP aprox.", g.get("zip") or g2.get("postal")),
        ("Coordenadas", f"{lat}, {lon} (aproximadas, nível cidade)" if lat is not None else None),
        ("Fuso horário", g.get("timezone") or (g2.get("timezone") or {}).get("id")),
        ("Provedor (ISP)", g.get("isp") or conn.get("isp")),
        ("Organização", g.get("org") or conn.get("org")),
        ("ASN", g.get("as") or (f"AS{conn.get('asn')}" if conn.get("asn") else None)),
        ("DNS reverso", d.get("ptr") or g.get("reverse")),
        ("CDN/proteção", d.get("cdn")),
    ])
    flags = []
    if g.get("mobile"):
        flags.append(("rede móvel (celular 4G/5G)", "info"))
    if g.get("proxy"):
        flags.append(("proxy / VPN / Tor", "aviso"))
    if g.get("hosting"):
        flags.append(("datacenter / hospedagem (servidor, VPN ou nuvem)", "aviso"))
    if d.get("tor"):
        flags.append(("nó de saída da rede Tor", "erro"))
    if flags:
        c.print(Text("Indicadores:", style="chave"))
        for t, s in flags:
            ui.bullet(c, t, mark_style=s)
    if lat is not None:
        ui.link_line(c, "Mapa", f"https://www.google.com/maps?q={lat},{lon}")
    r = d.get("rdap") or {}
    if any(r.get(k) for k in ("nome_rede", "dono", "faixa")):
        ui.section(c, "Dono da faixa de IP (RDAP/WHOIS)")
        ui.kv(c, [("Dono", r.get("dono")), ("Rede", r.get("nome_rede")), ("Faixa", r.get("faixa")),
                  ("CIDR", r.get("cidr")), ("Tipo", r.get("tipo")), ("País", r.get("pais")),
                  ("Endereço", r.get("dono_endereco")), ("E-mail de abuso", r.get("abuso_email")),
                  ("Registrado em", fmt_date(r.get("registrado"))), ("Alterado em", fmt_date(r.get("alterado")))])
    s = d.get("shodan")
    ui.section(c, "Exposição na internet (Shodan InternetDB)")
    if s:
        ui.kv(c, [("Portas abertas", s.get("ports")), ("Hostnames", s.get("hostnames")), ("Tags", s.get("tags")),
                  ("Softwares (CPE)", s.get("cpes")[:8] if s.get("cpes") else None)])
        if s.get("vulns"):
            ui.warn(c, f"{len(s['vulns'])} vulnerabilidades conhecidas (CVE) associadas: "
                       + ", ".join(s["vulns"][:12]) + (" ..." if len(s["vulns"]) > 12 else ""))
        ui.link_line(c, "Detalhes", f"https://www.shodan.io/host/{d['ip']}")
    else:
        ui.dim(c, "Sem registros de portas abertas no Shodan.")
    ui.section(c, "Reputação")
    gn = d.get("greynoise")
    rows = []
    if gn:
        cls = gn.get("classification")
        if gn.get("riot"):
            rows.append(("GreyNoise", f"serviço conhecido/legítimo ({gn.get('name')})"))
        elif gn.get("noise"):
            rows.append(("GreyNoise", f"varrendo a internet — classificação: {cls}"))
        else:
            rows.append(("GreyNoise", "não visto fazendo varreduras"))
    ab = d.get("abuseipdb")
    if ab:
        rows.append(("AbuseIPDB", f"{ab.get('abuseConfidenceScore')}% de confiança de abuso, "
                                  f"{ab.get('totalReports')} denúncias ({ab.get('usageType') or 'uso ?'})"))
    vt = d.get("virustotal")
    if vt and vt.get("encontrado"):
        rows.append(("VirusTotal", f"{vt['malicioso']} motores marcam como malicioso, {vt['suspeito']} suspeito"))
    bl = d.get("dnsbl") or {}
    listed = [z for z, v in bl.items() if str(v).startswith("LISTADO")]
    if bl:
        rows.append(("Listas de spam (DNSBL)", f"listado em {len(listed)} de {len(bl)}: {', '.join(listed)}"
                     if listed else f"limpo nas {len(bl)} listas verificadas"))
    rows.append(("Tor", "sim, é saída Tor" if d.get("tor") else ("não" if d.get("tor") is False else None)))
    ui.kv(c, rows)
    if not cfg.api_key("abuseipdb") or not cfg.api_key("virustotal"):
        ui.dim(c, "Dica: cadastre chaves grátis do AbuseIPDB/VirusTotal em Configurações para mais reputação.")
    if d.get("erros"):
        ui.dim(c, "Fontes indisponíveis: " + "; ".join(f"{k}: {v}" for k, v in d["erros"].items()))


def interativo() -> None:
    c = ui.console
    ui.section(c, "Investigar IP")
    alvo = ui.ask("IP ou domínio (Enter = meu IP)", allow_empty=True)
    try:
        d = coletar(alvo)
    except RuntimeError as e:
        ui.err(c, str(e))
        return
    exibir(d, c)
    report.finish(TOOL, d.get("ip") or alvo, d, exibir)

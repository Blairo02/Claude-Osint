"""Investigação de domínio/site: WHOIS/RDAP, DNS, e-mail, site, TLS, subdomínios, IP de origem."""
from __future__ import annotations

from rich.text import Text

from ..core import dns, net, psl, rdap, report, ui
from ..core.util import age, age_days, fmt_date, from_idna, normalize_domain, parallel
from . import ip as ipmod
from . import mailsec, subdomains, webscan

TOOL = "dominio"


def _whois(reg: str) -> dict:
    raw = rdap.domain_raw(reg)
    if raw:
        return rdap.summarize_domain(raw)
    txt = rdap.whois43(reg)
    if txt:
        return rdap.parse_whois_text(txt)
    raise net.NetError("WHOIS/RDAP indisponível para este domínio")


def _dns(host: str, reg: str) -> dict:
    jobs = {t: (lambda t=t: dns.query(host, t)) for t in ("A", "AAAA", "MX", "TXT", "CAA")}
    jobs["NS"] = lambda: dns.query(reg, "NS")
    jobs["SOA"] = lambda: dns.query(reg, "SOA")
    jobs["www"] = lambda: dns.query(f"www.{host}", "A")
    res = parallel(jobs, max_workers=8)
    out = {}
    for t, (r, e) in res.items():
        if r is None:
            out[t] = {"erro": e}
            continue
        if t == "www":
            out["www"] = {"cname": r.values("CNAME"), "ips": r.values("A")}
        else:
            out[t] = r.values(t)
            if t == "A":
                out["CNAME"] = r.values("CNAME")
                out["_status"] = r.status
    return out


def _site(host: str) -> dict:
    last = None
    for scheme in ("https", "http"):
        try:
            res = webscan.analyze(f"{scheme}://{host}/")
            res.pop("_html", None)
            return res
        except net.NetError as e:
            last = e
    raise last or net.NetError("site não respondeu")


def _urlscan_history(host: str) -> list:
    st, j = net.fetch_json("https://urlscan.io/api/v1/search/", params={"q": f"domain:{host}", "size": 5},
                           timeout=20)
    out = []
    for r in (j or {}).get("results", [])[:5]:
        page, task = r.get("page") or {}, r.get("task") or {}
        out.append({"data": task.get("time"), "url": page.get("url") or task.get("url"), "ip": page.get("ip"),
                    "pais": page.get("country"), "servidor": page.get("server"),
                    "resultado": r.get("result") and f"https://urlscan.io/result/{r.get('_id')}/",
                    "print": f"https://urlscan.io/screenshots/{r.get('_id')}.png"})
    return out


def coletar(alvo: str, completo: bool = False, resolver_subs: bool = True) -> dict:
    host = normalize_domain(alvo)
    if not host:
        raise RuntimeError("domínio inválido. Exemplo: exemplo.com.br")
    reg = psl.registered_domain(host)
    data: dict = {"dominio": host, "dominio_unicode": from_idna(host), "registravel": reg,
                  "completo": completo}
    tasks = {
        "whois": lambda: _whois(reg),
        "dns": lambda: _dns(host, reg),
        "email": lambda: mailsec.analyze(host),
        "site": lambda: _site(host),
        "tls": lambda: webscan.tls_info(host),
        "virustotal": lambda: ipmod.virustotal("domains", host),
    }
    if completo:
        tasks["subs"] = lambda: subdomains.enumerate_subdomains(reg)
        tasks["urlscan"] = lambda: _urlscan_history(host)

        def wb():
            from . import wayback
            return wayback.resumo(host)
        tasks["wayback"] = wb
    msg = "Consultando WHOIS, DNS, e-mail, site e certificado..." if not completo else \
        "Análise completa (inclui subdomínios em 7 fontes; pode levar ~1 min)..."
    with ui.spinner(msg):
        res = parallel(tasks, max_workers=len(tasks))
    erros = {}
    for k, (v, e) in res.items():
        data[k] = v
        if e:
            erros[k] = e
    data["erros"] = erros
    ips = list((data.get("dns") or {}).get("A") or [])
    subs_resolved = {}
    if completo and data.get("subs") and resolver_subs:
        subs = data["subs"]["subdominios"][:400]
        with ui.spinner(f"Resolvendo {len(subs)} subdomínios..."):
            subs_resolved = subdomains.resolve_many(subs)
        data["subs"]["resolvidos"] = subs_resolved
        data["subs"]["limitado"] = len(data["subs"]["subdominios"]) > 400
    all_ips = sorted(set(ips) | {i for v in subs_resolved.values() for i in v["ips"] if ":" not in i})
    geo = {}
    if all_ips:
        try:
            with ui.spinner("Identificando hospedagem dos IPs..."):
                geo = ipmod.ipapi_batch(all_ips[:300])
        except net.NetError as e:
            erros["ip-api"] = str(e)
    data["ips_info"] = {i: {k: geo[i].get(k) for k in ("country", "city", "isp", "org", "as", "hosting")}
                        for i in all_ips if i in geo}
    # IP de origem: domínio atrás de CDN e subdomínios apontando para fora da CDN
    main_cdn = None
    for i in ips:
        g = geo.get(i) or {}
        main_cdn = main_cdn or ipmod.cdn_name(g.get("isp"), g.get("org"), g.get("as"))
    site = data.get("site") or {}
    if not main_cdn:
        techs = {t["nome"] for t in site.get("tecnologias", [])}
        main_cdn = next((t for t in ("Cloudflare", "Sucuri", "Imperva/Incapsula", "Akamai", "Fastly",
                                     "Amazon CloudFront") if t in techs), None)
    data["cdn"] = main_cdn
    if main_cdn and subs_resolved:
        cand = {}
        for h, v in subs_resolved.items():
            for i in v["ips"]:
                g = geo.get(i) or {}
                if g and not ipmod.cdn_name(g.get("isp"), g.get("org"), g.get("as")):
                    cand.setdefault(i, {"hosts": [], "isp": g.get("isp"), "pais": g.get("country")})
                    cand[i]["hosts"].append(h)
        data["origem_candidatos"] = cand
    w = data.get("whois") or {}
    data["idade_dias"] = age_days(w.get("criado"))
    data["_resumo"] = f"{host}: {len(ips)} IPs, criado {fmt_date(w.get('criado')) or '?'}"
    return data


def _pivot_links(host: str) -> list[tuple[str, str]]:
    return [
        ("VirusTotal", f"https://www.virustotal.com/gui/domain/{host}"),
        ("urlscan.io", f"https://urlscan.io/search/#domain:{host}"),
        ("Certificados (crt.sh)", f"https://crt.sh/?q=%25.{host}"),
        ("DNS histórico (SecurityTrails)", f"https://securitytrails.com/domain/{host}/history/a"),
        ("DNSDumpster", "https://dnsdumpster.com/"),
        ("Shodan", f"https://www.shodan.io/search?query=hostname%3A{host}"),
        ("BuiltWith", f"https://builtwith.com/{host}"),
        ("Wayback Machine", f"https://web.archive.org/web/*/{host}*"),
        ("Google (site:)", f"https://www.google.com/search?q=site%3A{host}"),
    ]


def exibir(d: dict, c=ui.console) -> None:
    host = d["dominio"]
    ui.section(c, f"Domínio: {d.get('dominio_unicode') or host}")
    w = d.get("whois") or {}
    dn = d.get("dns") or {}
    em = d.get("email") or {}
    site = d.get("site") or {}
    ipinfo = d.get("ips_info") or {}
    first_ip = (dn.get("A") or [None])[0]
    gi = ipinfo.get(first_ip) or {}
    ui.kv(c, [
        ("Punycode", host if d.get("dominio_unicode") != host else None),
        ("Domínio registrável", d["registravel"] if d["registravel"] != host else None),
        ("Registrado", f"{fmt_date(w.get('criado'))} ({age(w.get('criado'))})" if w.get("criado") else None),
        ("Expira", f"{fmt_date(w.get('expira'))} ({age(w.get('expira'))})" if w.get("expira") else None),
        ("Registrador", w.get("registrador")),
        ("IPs", dn.get("A")),
        ("Hospedagem", " / ".join(x for x in (gi.get("isp"), gi.get("org"), gi.get("country")) if x) or None),
        ("CDN/proteção", d.get("cdn")),
        ("DNS gerenciado por", ", ".join(mailsec.provider(dn.get("NS") or [], mailsec.NS_PROVIDERS)) or None),
        ("E-mail hospedado em", ", ".join(em.get("provedor_email") or []) or None),
        ("Título do site", site.get("titulo")),
    ])
    if d.get("idade_dias") is not None and d["idade_dias"] < 90:
        ui.warn(c, f"Domínio muito novo ({d['idade_dias']} dias). Domínios recém-criados são comuns em golpes.")
    if w.get("expira"):
        since = age_days(w["expira"])  # negativo = data no futuro
        if since is not None and -30 < since <= 0:
            ui.warn(c, "O registro do domínio expira em menos de 30 dias.")
        elif since is not None and since > 0:
            ui.warn(c, "O registro do domínio está vencido.")

    ui.section(c, "WHOIS / RDAP")
    tit = w.get("titular") or {}
    ui.kv(c, [
        ("Fonte", w.get("fonte")),
        ("Titular", tit.get("nome") or tit.get("organizacao") or w.get("titular_org")),
        ("Organização", tit.get("organizacao") if tit.get("nome") else None),
        ("Documento", tit.get("ids") or w.get("documento")),
        ("País do titular", tit.get("pais") or w.get("titular_pais")),
        ("E-mail do titular", tit.get("emails")),
        ("Alterado em", fmt_date(w.get("alterado"))),
        ("Status", w.get("status")),
        ("Nameservers", w.get("nameservers")),
        ("DNSSEC", w.get("dnssec")),
        ("E-mail de abuso", w.get("abuso_email")),
    ])
    role_pt = {"administrative": "admin", "technical": "técnico", "billing": "cobrança"}
    for role, card in (w.get("contatos") or {}).items():
        nome = card.get("nome") or card.get("organizacao")
        if nome and not rdap.is_private(nome):
            ui.kv(c, [(f"Contato ({role_pt.get(role, role)})",
                       f"{nome} {', '.join(card.get('emails') or [])}".strip())])
    if any(rdap.is_private(str(v)) for v in (tit.get("nome"), tit.get("organizacao"))):
        ui.dim(c, "Dados do titular ocultos por serviço de privacidade (comum em .com).")

    ui.section(c, "DNS")
    ui.kv(c, [("A (IPv4)", dn.get("A")), ("AAAA (IPv6)", dn.get("AAAA")), ("CNAME", dn.get("CNAME")),
              ("www", ((dn.get("www") or {}).get("cname") or []) + ((dn.get("www") or {}).get("ips") or [])),
              ("NS", dn.get("NS")), ("MX", dn.get("MX")), ("CAA", dn.get("CAA")), ("SOA", dn.get("SOA"))])
    txt = dn.get("TXT") or []
    if txt:
        c.print(Text("TXT:", style="chave"))
        for t in txt[:20]:
            ui.bullet(c, t if len(t) < 300 else t[:300] + "…")

    ui.section(c, "Segurança de e-mail")
    if em:
        spf, dm = em.get("spf") or {}, em.get("dmarc") or {}
        ui.kv(c, [("SPF", spf.get("texto")), ("DMARC", dm.get("texto")),
                  ("DKIM (seletores)", em.get("dkim_seletores") or "nenhum seletor comum encontrado"),
                  ("Relatórios DMARC", dm.get("relatorios")), ("MTA-STS", em.get("mta_sts")),
                  ("Serviços verificados", em.get("verificacoes_txt"))])
        risk = em.get("risco_spoofing", "")
        (ui.warn if risk.startswith("ALTO") else ui.info)(c, f"Risco de e-mail falso (spoofing): {risk}")

    if site:
        ui.section(c, "Site")
        ui.kv(c, [("URL final", site.get("url_final")), ("HTTP", site.get("status")),
                  ("Descrição", site.get("descricao")), ("Servidor", site.get("servidor")),
                  ("X-Powered-By", site.get("powered_by")), ("Gerador", site.get("gerador"))])
        if len(site.get("cadeia") or []) > 1:
            c.print(Text("Redirecionamentos:", style="chave"))
            for hop in site["cadeia"]:
                ui.bullet(c, f"{hop['status']} {hop['url']}", mark="→")
        techs = site.get("tecnologias") or []
        if techs:
            c.print(Text("Tecnologias:", style="chave"))
            for t in techs:
                ui.bullet(c, f"{t['nome']}{' ' + t['versao'] if t.get('versao') else ''}  ({t['categoria']})")
        sec = site.get("seguranca") or {}
        if sec:
            c.print(Text(f"Cabeçalhos de segurança: {sec.get('nota')}/{sec.get('max')}", style="chave"))
            for name, ok in (sec.get("presentes") or {}).items():
                c.print(Text.assemble(("  ✓ " if ok else "  ✗ ", "ok" if ok else "erro"), (name, "")))
            for leak in sec.get("versoes_expostas") or []:
                ui.warn(c, f"Versão de software exposta: {leak}")
        ui.kv(c, [("E-mails na página", site.get("emails")), ("Telefones", site.get("telefones"))])
        soc = site.get("redes_sociais") or {}
        if soc:
            c.print(Text("Redes sociais encontradas:", style="chave"))
            for k, v in soc.items():
                ui.bullet(c, f"{k}: {', '.join(v)}")
        tr = site.get("rastreadores") or []
        if tr:
            c.print(Text("IDs de rastreamento (pivô: outros sites do mesmo dono):", style="chave"))
            for t in tr:
                ui.bullet(c, f"{t['tipo']}: {t['id']}")
                ui.url_line(c, f"https://builtwith.com/relationships/tag/{t['id']}", 4)
        rb = site.get("robots")
        if rb and (rb.get("bloqueados") or rb.get("sitemaps")):
            c.print(Text(f"robots.txt ({rb.get('total_bloqueados')} caminhos escondidos):", style="chave"))
            for p in rb.get("bloqueados", [])[:15]:
                ui.bullet(c, p)
            ui.kv(c, [("Sitemaps", rb.get("sitemaps"))])
        if site.get("security_txt"):
            ui.kv(c, [("security.txt", site["security_txt"])])
        fav = site.get("favicon")
        if fav:
            ui.kv(c, [("Hash do favicon", fav["hash"])])
            ui.dim(c, "  Busque o mesmo ícone em outros servidores (pode revelar o IP real):")
            ui.url_line(c, fav["shodan"], 4)
            ui.url_line(c, fav["fofa"], 4)

    tls = d.get("tls") or {}
    if tls:
        ui.section(c, "Certificado TLS (HTTPS)")
        if tls.get("erro"):
            ui.warn(c, tls["erro"])
        ui.kv(c, [("Emitido para", tls.get("comum")), ("Organização", tls.get("organizacao")),
                  ("Emissor", tls.get("emissor")), ("Emitido em", fmt_date(tls.get("emitido"))),
                  ("Expira em", f"{fmt_date(tls.get('expira'))} ({tls.get('dias_restantes')} dias)"
                   if tls.get("expira") else None),
                  ("Protocolo", tls.get("protocolo")),
                  ("Outros nomes (cert.)", (tls.get("sans") or [])[:25])])

    subs = d.get("subs")
    if subs:
        ui.section(c, "Subdomínios (fontes passivas)")
        fontes = subs.get("fontes") or {}
        ui.kv(c, [(k, (f"{v['quantidade']} encontrados" if "quantidade" in v else f"falhou: {v['erro']}"))
                  for k, v in fontes.items()])
        lst = subs.get("subdominios") or []
        res = subs.get("resolvidos") or {}
        c.print(Text(f"Total: {len(lst)} subdomínios únicos, {len(res)} ativos (resolvem DNS)", style="ok"))
        width_limit = 80 if c.width >= 100 else 40
        shown = 0
        for h in lst:
            if h in res:
                c.print(Text.assemble(("● ", "ok"), (h, ""), ("  " + ", ".join(res[h]["ips"][:3]), "dim")),
                        overflow="fold")
                shown += 1
                if shown >= width_limit:
                    break
        inactive = [h for h in lst if h not in res]
        if inactive:
            ui.dim(c, f"+ {len(inactive)} inativos (não resolvem mais, mas existiram)")
        if d.get("origem_candidatos"):
            ui.section(c, f"Possível IP real (o site usa {d.get('cdn')})")
            ui.dim(c, "Subdomínios que apontam para fora da CDN podem revelar o servidor de origem:")
            for i, v in list(d["origem_candidatos"].items())[:15]:
                ui.bullet(c, f"{i} — {v.get('isp') or '?'} ({v.get('pais') or '?'}) ← {', '.join(v['hosts'][:4])}")

    if d.get("wayback"):
        wb = d["wayback"]
        ui.section(c, "Histórico (Wayback Machine)")
        ui.kv(c, [("Primeira captura", fmt_date(wb.get("primeira"))), ("Última captura", fmt_date(wb.get("ultima"))),
                  ("Anos com capturas", wb.get("anos"))])
    if d.get("urlscan"):
        ui.section(c, "Análises anteriores (urlscan.io)")
        for s in d["urlscan"]:
            ui.bullet(c, f"{fmt_date(s.get('data'), True)} — {s.get('url')} ({s.get('ip')}, {s.get('pais')})")
            if s.get("print"):
                ui.url_line(c, s["print"], 4)
    vt = d.get("virustotal")
    if vt and vt.get("encontrado"):
        ui.section(c, "VirusTotal")
        ui.kv(c, [("Malicioso", vt["malicioso"]), ("Suspeito", vt["suspeito"]), ("Reputação", vt.get("reputacao"))])
    ui.section(c, "Links para aprofundar")
    for label, url in _pivot_links(host):
        ui.link_line(c, label, url)
    if d.get("erros"):
        ui.dim(c, "\nFontes indisponíveis: " + "; ".join(f"{k}: {v}" for k, v in d["erros"].items()))


def interativo() -> None:
    c = ui.console
    ui.section(c, "Investigar domínio / site")
    alvo = ui.ask("Domínio ou URL (ex.: exemplo.com.br)")
    modo = ui.ask_choice("Tipo de análise", [
        ("1", "Rápida — WHOIS, DNS, e-mail, site e certificado"),
        ("2", "Completa — + subdomínios, IP real, histórico"),
        ("3", "Domínios falsos parecidos (typosquatting)")], "1")
    if modo == "3":
        from . import typosquat
        typosquat.interativo(alvo)
        return
    try:
        d = coletar(alvo, completo=(modo == "2"))
    except RuntimeError as e:
        ui.err(c, str(e))
        return
    exibir(d, c)
    report.finish(TOOL, d["dominio"], d, exibir)

"""Investigação de e-mail: domínio, provedor, descartável, Gravatar, GitHub, vazamentos."""
from __future__ import annotations

import hashlib
from urllib.parse import quote

from rich.text import Text

from ..core import bases, cache, dns, net, report, ui
from ..core.util import fmt_date, is_email, parallel
from . import leaks, mailsec, profiles

TOOL = "email"

FREE_PROVIDERS = {
    "gmail.com": "Google (Gmail)", "googlemail.com": "Google (Gmail)", "hotmail.com": "Microsoft (Hotmail)",
    "hotmail.com.br": "Microsoft (Hotmail)", "outlook.com": "Microsoft (Outlook)", "outlook.com.br":
    "Microsoft (Outlook)", "live.com": "Microsoft (Live)", "msn.com": "Microsoft (MSN)", "yahoo.com": "Yahoo",
    "yahoo.com.br": "Yahoo", "ymail.com": "Yahoo", "icloud.com": "Apple (iCloud)", "me.com": "Apple (iCloud)",
    "mac.com": "Apple (iCloud)", "uol.com.br": "UOL", "bol.com.br": "BOL", "terra.com.br": "Terra",
    "ig.com.br": "iG", "globo.com": "Globo", "r7.com": "R7", "protonmail.com": "Proton Mail", "proton.me":
    "Proton Mail", "pm.me": "Proton Mail", "tutanota.com": "Tuta", "tuta.io": "Tuta", "gmx.com": "GMX",
    "gmx.net": "GMX", "zoho.com": "Zoho", "aol.com": "AOL", "yandex.com": "Yandex", "yandex.ru": "Yandex",
    "mail.ru": "Mail.ru", "zipmail.com.br": "Zipmail", "oi.com.br": "Oi",
}
DISPOSABLE_BUILTIN = {"mailinator.com", "10minutemail.com", "guerrillamail.com", "temp-mail.org", "yopmail.com",
                      "tempmail.com", "trashmail.com", "sharklasers.com", "getnada.com", "dispostable.com",
                      "maildrop.cc", "throwawaymail.com", "fakeinbox.com", "emailondeck.com", "tempr.email",
                      "mohmal.com", "mintemail.com", "spamgourmet.com", "temp-mail.io", "minuteinbox.com"}


def is_disposable(domain: str) -> bool:
    if domain in DISPOSABLE_BUILTIN:
        return True
    p = bases.ensure("disposable", max_age_days=60)
    return domain in set(cache.read_lines(p))


def gravatar(email: str) -> dict | None:
    e = email.strip().lower().encode("utf-8")
    sha, md5 = hashlib.sha256(e).hexdigest(), hashlib.md5(e).hexdigest()  # noqa: S324 - exigência do Gravatar
    try:
        st, j = net.fetch_json(f"https://api.gravatar.com/v3/profiles/{sha}", ok=(200, 404))
        if st == 200 and j:
            contas = [f"{a.get('service_label')}: {a.get('url')}" for a in j.get("verified_accounts") or []
                      if not a.get("is_hidden")]
            return {"perfil": j.get("profile_url"), "nome": j.get("display_name"), "local": j.get("location"),
                    "sobre": j.get("description"), "cargo": j.get("job_title"), "empresa": j.get("company"),
                    "foto": j.get("avatar_url"), "contas": contas, "pronomes": j.get("pronouns")}
    except net.NetError:
        pass
    try:
        st, j = net.fetch_json(f"https://en.gravatar.com/{md5}.json", ok=(200, 404), ua="browser")
        if st == 200 and j and j.get("entry"):
            x = j["entry"][0]
            contas = [f"{a.get('shortname') or a.get('domain')}: {a.get('url')}" for a in x.get("accounts", [])]
            return {"perfil": x.get("profileUrl"), "nome": x.get("displayName"), "local": x.get("currentLocation"),
                    "sobre": x.get("aboutMe"), "foto": x.get("thumbnailUrl"), "contas": contas,
                    "usuario": x.get("preferredUsername")}
    except net.NetError:
        pass
    try:
        r = net.get(f"https://gravatar.com/avatar/{md5}", params={"d": "404", "s": "200"}, timeout=10)
        if r.status_code == 200:
            return {"foto": f"https://gravatar.com/avatar/{md5}?s=400", "perfil": None}
    except net.NetError:
        pass
    return None


def github_by_email(email: str) -> dict:
    out = {"usuarios": [], "commits": []}
    h = profiles._gh_headers()
    try:
        st, j = net.fetch_json("https://api.github.com/search/users", params={"q": f"{email} in:email"},
                               ok=(200,), headers=h)
        out["usuarios"] = [u.get("login") for u in (j or {}).get("items", [])][:10]
    except net.NetError:
        pass
    try:
        st, j = net.fetch_json("https://api.github.com/search/commits",
                               params={"q": f"author-email:{email}", "per_page": 20, "sort": "author-date"},
                               ok=(200,), headers=h)
        seen = set()
        for it in (j or {}).get("items", []):
            login = (it.get("author") or {}).get("login")
            ca = (it.get("commit") or {}).get("author") or {}
            repo = (it.get("repository") or {}).get("full_name")
            key = (login, ca.get("name"), repo)
            if key in seen:
                continue
            seen.add(key)
            out["commits"].append({"login": login, "nome": ca.get("name"), "repo": repo, "data": ca.get("date")})
    except net.NetError:
        pass
    return out


def coletar(email: str) -> dict:
    email = email.strip().lower()
    if not is_email(email):
        raise RuntimeError("e-mail inválido")
    local, domain = email.rsplit("@", 1)
    tag = None
    base_local = local
    if "+" in local:
        base_local, tag = local.split("+", 1)
    canonical = None
    if domain in ("gmail.com", "googlemail.com"):
        canonical = base_local.replace(".", "") + "@gmail.com"
    tasks = {
        "mx": lambda: dns.mx_hosts(domain),
        "seguranca": lambda: mailsec.analyze(domain, check_dkim=False),
        "descartavel": lambda: is_disposable(domain),
        "gravatar": lambda: gravatar(email),
        "vazamentos": lambda: leaks.coletar_email(email),
        "github": lambda: github_by_email(email),
        "dominio_existe": lambda: dns.query(domain, "A").status != 3 or bool(dns.records(domain, "MX")),
    }
    with ui.spinner("Consultando provedor, vazamentos, Gravatar e GitHub..."):
        res = parallel(tasks, max_workers=8)
    d = {"email": email, "usuario": local, "dominio": domain, "tag": tag, "canonico": canonical}
    erros = {}
    for k, (v, e) in res.items():
        d[k] = v
        if e:
            erros[k] = e
    d["erros"] = erros
    d["provedor_gratuito"] = FREE_PROVIDERS.get(domain)
    d["provedor_mx"] = mailsec.provider([h for _p, h in d.get("mx") or []], mailsec.MX_PROVIDERS)
    nvaz = len(((d.get("vazamentos") or {}).get("xposedornot") or {}).get("vazamentos", []))
    d["_resumo"] = f"{nvaz} vazamentos; gravatar: {'sim' if d.get('gravatar') else 'não'}"
    return d


def exibir(d: dict, c=ui.console) -> None:
    ui.section(c, f"E-mail: {d['email']}")
    tipo = "gratuito (" + d["provedor_gratuito"] + ")" if d.get("provedor_gratuito") else \
        ("DESCARTÁVEL/temporário" if d.get("descartavel") else "domínio próprio/corporativo")
    ui.kv(c, [
        ("Usuário", d["usuario"]), ("Domínio", d["dominio"]), ("Tipo", tipo),
        ("Alias (+tag)", d.get("tag")),
        ("Forma canônica", d.get("canonico") if d.get("canonico") and d["canonico"] != d["email"] else None),
        ("Servidores MX", [f"{p} {h}" for p, h in d.get("mx") or []] or None),
        ("E-mail hospedado em", d.get("provedor_mx")),
    ])
    if d.get("dominio_existe") is False:
        ui.err(c, "O domínio do e-mail não existe — endereço inválido ou digitado errado.")
    elif not d.get("mx"):
        ui.warn(c, "O domínio não tem servidor de e-mail (MX): este endereço provavelmente não recebe mensagens.")
    if d.get("descartavel"):
        ui.warn(c, "Domínio de e-mail descartável: muito usado para cadastros falsos.")
    seg = d.get("seguranca") or {}
    if seg and not d.get("provedor_gratuito"):
        ui.kv(c, [("SPF", (seg.get("spf") or {}).get("texto")), ("DMARC", (seg.get("dmarc") or {}).get("texto")),
                  ("Risco de spoofing", seg.get("risco_spoofing"))])
    g = d.get("gravatar")
    ui.section(c, "Gravatar (foto/perfil público ligado ao e-mail)")
    if g:
        ui.kv(c, [("Nome", g.get("nome")), ("Usuário", g.get("usuario")), ("Local", g.get("local")),
                  ("Sobre", g.get("sobre")), ("Cargo", g.get("cargo")), ("Empresa", g.get("empresa")),
                  ("Perfil", g.get("perfil")), ("Foto", g.get("foto")), ("Contas ligadas", g.get("contas"))])
    else:
        ui.dim(c, "Nenhum perfil Gravatar.")
    gh = d.get("github") or {}
    ui.section(c, "GitHub")
    if gh.get("usuarios") or gh.get("commits"):
        ui.kv(c, [("Contas com o e-mail", gh.get("usuarios"))])
        for cm in gh.get("commits", [])[:10]:
            ui.bullet(c, f"commit de '{cm.get('nome')}' (conta: {cm.get('login') or 'não vinculada'}) "
                         f"em {cm.get('repo')} — {fmt_date(cm.get('data'))}")
    else:
        ui.dim(c, "Nenhuma conta ou commit público encontrado.")
    vz = d.get("vazamentos")
    if vz:
        leaks.exibir_email(vz, c)
    ui.section(c, "Próximos passos")
    ui.info(c, f"Procure o usuário '{d['usuario'].split('+')[0]}' no módulo Username (muitas pessoas usam o mesmo nome).")
    for label, url in [
        ("Google", f"https://www.google.com/search?q=%22{quote(d['email'])}%22"),
        ("Bing", f"https://www.bing.com/search?q=%22{quote(d['email'])}%22"),
        ("Intelligence X", f"https://intelx.io/?s={quote(d['email'])}"),
        ("Epieos", "https://epieos.com/"),
    ]:
        ui.link_line(c, label, url)
    if d.get("erros"):
        ui.dim(c, "\nFontes indisponíveis: " + "; ".join(f"{k}: {v}" for k, v in d["erros"].items()))


def interativo() -> None:
    c = ui.console
    ui.section(c, "Investigar e-mail")
    email = ui.ask("E-mail")
    try:
        d = coletar(email)
    except RuntimeError as e:
        ui.err(c, str(e))
        return
    exibir(d, c)
    report.finish(TOOL, d["email"], d, exibir)

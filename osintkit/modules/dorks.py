"""Gerador de dorks (buscas avançadas) para Google, Bing, DuckDuckGo e Yandex + busca em código público."""
from __future__ import annotations

import base64
import re
from urllib.parse import quote, quote_plus

from rich.text import Text

from ..core import net, report, termux, ui
from ..core.util import clean_text, is_email, normalize_domain

TOOL = "dorks"

ENGINES = {
    "Google": "https://www.google.com/search?q={q}",
    "Bing": "https://www.bing.com/search?q={q}",
    "DuckDuckGo": "https://duckduckgo.com/?q={q}",
    "Yandex": "https://yandex.com/search/?text={q}",
}

FT_DOCS = "(filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx OR filetype:ppt OR " \
          "filetype:pptx OR filetype:csv OR filetype:odt)"
FT_BACKUP = "(filetype:sql OR filetype:bak OR filetype:old OR filetype:backup OR filetype:zip OR filetype:tar OR " \
            "filetype:gz OR filetype:db OR filetype:sqlite OR filetype:dump)"
FT_CONF = "(filetype:env OR filetype:log OR filetype:conf OR filetype:cfg OR filetype:ini OR filetype:yml OR " \
          "filetype:yaml OR filetype:json OR filetype:xml OR filetype:properties)"
SOCIAL = "(site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:x.com OR site:twitter.com OR " \
         "site:tiktok.com OR site:youtube.com OR site:threads.net)"
PASTES = "(site:pastebin.com OR site:paste.ee OR site:ghostbin.site OR site:rentry.co OR site:justpaste.it OR " \
         "site:controlc.com OR site:github.com OR site:gist.github.com OR site:trello.com)"

TEMPLATES = {
    "dominio": [
        ("Documentos expostos (PDF, Word, Excel...)", "site:{d} " + FT_DOCS),
        ("Backups e bancos de dados", "site:{d} " + FT_BACKUP),
        ("Configuração, logs e dados", "site:{d} " + FT_CONF),
        ("Listagem de pastas abertas", 'site:{d} intitle:"index of"'),
        ("Páginas de login e painéis", "site:{d} (inurl:login OR inurl:admin OR inurl:painel OR inurl:wp-admin OR "
                                       "inurl:signin OR inurl:dashboard OR intitle:login)"),
        ("Subdomínios (exceto www)", "site:*.{d} -site:www.{d}"),
        ("Erros e mensagens de debug", 'site:{d} ("sql syntax" OR "warning: mysql" OR "fatal error" OR '
                                       '"stack trace" OR "traceback" OR "uncaught exception")'),
        ("Documentos confidenciais", 'site:{d} ("confidencial" OR "uso interno" OR "internal use only" OR '
                                     '"confidential" OR "não divulgar")'),
        ("E-mails do domínio em outros sites", '"@{d}" -site:{d}'),
        ("Menções ao domínio em outros sites", '"{d}" -site:{d}'),
        ("Vazamentos em pastes e código", '"{d}" ' + PASTES),
        ("Arquivos em nuvens públicas", '"{d}" (site:s3.amazonaws.com OR site:blob.core.windows.net OR '
                                        'site:storage.googleapis.com OR site:drive.google.com OR '
                                        'site:docs.google.com OR site:dropbox.com OR site:onedrive.live.com)'),
        ("Endpoints com parâmetros", "site:{d} (inurl:id= OR inurl:page= OR inurl:search= OR inurl:q= OR "
                                     "inurl:url= OR inurl:redirect= OR inurl:file=)"),
        ("WordPress (plugins, uploads)", "site:{d} (inurl:wp-content OR inurl:wp-includes OR inurl:wp-json)"),
        ("Documentação de API", "site:{d} (inurl:swagger OR inurl:api-docs OR inurl:openapi OR inurl:graphql OR "
                                "intitle:swagger)"),
        ("Currículos e vagas (funcionários)", '"{d}" (currículo OR curriculo OR "trabalha na" OR "works at") '
                                              "site:linkedin.com"),
    ],
    "pessoa": [
        ("Nome exato", '"{n}"'),
        ("Redes sociais", '"{n}" ' + SOCIAL),
        ("Currículo, LinkedIn e Lattes", '"{n}" (site:linkedin.com OR site:lattes.cnpq.br OR currículo OR '
                                         '"curriculum vitae")'),
        ("Documentos com o nome", '"{n}" ' + FT_DOCS),
        ("Processos e diários oficiais", '"{n}" (site:jusbrasil.com.br OR site:escavador.com OR site:in.gov.br OR '
                                         '"diário oficial")'),
        ("Notícias", '"{n}" (site:g1.globo.com OR site:uol.com.br OR site:folha.uol.com.br OR '
                     'site:estadao.com.br OR site:r7.com OR site:terra.com.br)'),
        ("Telefone ou e-mail junto ao nome", '"{n}" ("telefone" OR "celular" OR "whatsapp" OR "e-mail" OR "email")'),
        ("Pastes e vazamentos", '"{n}" ' + PASTES),
    ],
    "usuario": [
        ("Usuário exato", '"{u}"'),
        ("Perfis em redes sociais", "inurl:{u} " + SOCIAL),
        ("Código, fóruns e pastes", '"{u}" (site:github.com OR site:gitlab.com OR site:reddit.com OR '
                                    'site:pastebin.com OR site:stackoverflow.com OR site:medium.com)'),
        ("Contato associado", '"{u}" ("email" OR "e-mail" OR "contato" OR "contact" OR "whatsapp")'),
        ("Contas de jogos", '"{u}" (site:steamcommunity.com OR site:twitch.tv OR site:roblox.com OR '
                            'site:chess.com OR site:lichess.org OR site:op.gg)'),
    ],
    "email": [
        ("E-mail exato", '"{e}"'),
        ("Pastes e vazamentos", '"{e}" ' + PASTES),
        ("Documentos e planilhas", '"{e}" ' + FT_DOCS),
        ("Redes sociais", '"{e}" ' + SOCIAL),
        ("Usuário do e-mail em outros lugares", '"{local}" -"{e}"'),
    ],
    "arquivo": [
        ("Arquivos com o termo", '"{t}" ' + FT_DOCS),
        ("Planilhas com o termo", '"{t}" (filetype:xls OR filetype:xlsx OR filetype:csv OR filetype:ods)'),
        ("Pastas abertas com o termo", 'intitle:"index of" "{t}"'),
        ("Câmeras/painéis expostos", 'intitle:"{t}" (inurl:view OR inurl:admin OR inurl:login)'),
    ],
}

ESPECIALIZADOS = {
    "dominio": [
        ("Shodan (servidores e portas)", "https://www.shodan.io/search?query=hostname%3A{d}"),
        ("Censys", "https://search.censys.io/search?resource=hosts&q={d}"),
        ("FOFA", "https://en.fofa.info/result?qbase64={fofa}"),
        ("crt.sh (certificados)", "https://crt.sh/?q=%25.{d}"),
        ("DNSDumpster", "https://dnsdumpster.com/"),
        ("SecurityTrails", "https://securitytrails.com/domain/{d}/dns"),
        ("urlscan.io", "https://urlscan.io/search/#domain%3A{d}"),
        ("PublicWWW (código-fonte de sites)", "https://publicwww.com/websites/%22{d}%22/"),
        ("grep.app (código no GitHub)", "https://grep.app/search?q={d}"),
        ("GitHub (código, requer login)", "https://github.com/search?q=%22{d}%22&type=code"),
        ("Wayback Machine (todas as URLs)", "https://web.archive.org/web/*/{d}*"),
    ],
    "pessoa": [
        ("Escavador", "https://www.escavador.com/busca?q={nq}"),
        ("JusBrasil", "https://www.jusbrasil.com.br/busca?q={nq}"),
        ("Lattes (CNPq)", "https://buscatextual.cnpq.br/buscatextual/busca.do"),
        ("Portal da Transparência (servidores)", "https://portaldatransparencia.gov.br/busca?termo={nq}"),
        ("Google Imagens", "https://www.google.com/search?tbm=isch&q={nq}"),
    ],
    "usuario": [
        ("grep.app (código)", "https://grep.app/search?q={u}"),
        ("Instagram", "https://www.instagram.com/{u}/"),
        ("TikTok", "https://www.tiktok.com/@{u}"),
        ("X/Twitter", "https://x.com/{u}"),
    ],
    "email": [
        ("grep.app (código)", "https://grep.app/search?q={eq}"),
        ("Have I Been Pwned", "https://haveibeenpwned.com/account/{eq}"),
        ("Epieos (contas Google/Skype)", "https://epieos.com/?q={eq}"),
    ],
    "arquivo": [],
}


def gerar(tipo: str, alvo: str) -> dict:
    alvo = (alvo or "").strip()
    if not alvo:
        raise RuntimeError("digite um alvo")
    vals = {}
    if tipo == "dominio":
        d = normalize_domain(alvo)
        if not d:
            raise RuntimeError("domínio inválido")
        vals = {"d": d, "fofa": base64.b64encode(f'domain="{d}"'.encode()).decode()}
        alvo = d
    elif tipo == "pessoa":
        n = re.sub(r"\s+", " ", alvo).replace('"', "")
        vals = {"n": n, "nq": quote_plus(n)}
        alvo = n
    elif tipo == "usuario":
        u = alvo.lstrip("@").strip().replace('"', "")
        vals = {"u": u}
        alvo = u
    elif tipo == "email":
        if not is_email(alvo):
            raise RuntimeError("e-mail inválido")
        e = alvo.lower()
        vals = {"e": e, "local": e.split("@")[0], "eq": quote(e, safe="")}
        alvo = e
    else:
        t = alvo.replace('"', "")
        vals = {"t": t}
        alvo = t
    dorks = []
    for title, tpl in TEMPLATES[tipo]:
        q = tpl.format(**vals)
        dorks.append({"titulo": title, "consulta": q,
                      "links": {name: url.format(q=quote_plus(q)) for name, url in ENGINES.items()}})
    esp = [(label, url.format(**vals)) for label, url in ESPECIALIZADOS.get(tipo, [])]
    return {"tipo": tipo, "alvo": alvo, "dorks": dorks, "especializados": esp,
            "_resumo": f"{len(dorks)} buscas geradas"}


def codigo_publico(termo: str, limite: int = 20) -> dict:
    """Busca o termo em código público do GitHub via grep.app (sem login)."""
    st, j = net.fetch_json("https://grep.app/api/search", params={"q": termo}, timeout=(8, 25))
    hits = ((j or {}).get("hits") or {})
    out = []
    for h in (hits.get("hits") or [])[:limite]:
        repo = ((h.get("repo") or {}).get("raw")) or h.get("repo")
        path = ((h.get("path") or {}).get("raw")) or h.get("path")
        snippet = ((h.get("content") or {}).get("snippet")) or ""
        text = clean_text(re.sub(r"<[^>]+>", " ", snippet), 160)
        if isinstance(repo, str):
            out.append({"repo": repo, "arquivo": path if isinstance(path, str) else None, "trecho": text,
                        "link": f"https://github.com/{repo}"})
    total = hits.get("total")
    return {"total": total if isinstance(total, int) else len(out), "resultados": out,
            "link": f"https://grep.app/search?q={quote_plus(termo)}"}


def exibir(d: dict, c=ui.console) -> None:
    nomes = {"dominio": "domínio", "pessoa": "pessoa", "usuario": "usuário", "email": "e-mail", "arquivo": "termo"}
    ui.section(c, f"Dorks para {nomes.get(d['tipo'], d['tipo'])}: {d['alvo']}")
    for i, dk in enumerate(d["dorks"], 1):
        c.print(Text.assemble((f"{i:>2}. ", "chave"), (dk["titulo"], "destaque")))
        c.print(Text("    " + dk["consulta"], style="dim"), overflow="fold")
        if d.get("todos_motores") or not d.get("abrir_por_numero"):
            ui.url_line(c, dk["links"]["Google"], indent=4)
        if d.get("todos_motores"):
            for name in ("Bing", "DuckDuckGo", "Yandex"):
                c.print(Text.assemble((f"    {name}: ", "dim"), (dk["links"][name], "link")), overflow="fold")
    if d.get("especializados"):
        ui.section(c, "Buscadores especializados")
        for label, url in d["especializados"]:
            ui.link_line(c, label, url)
    cp = d.get("codigo")
    if cp:
        ui.section(c, f"Código público no GitHub (grep.app): {cp['total']} resultado(s)")
        for r in cp["resultados"]:
            c.print(Text.assemble(("• ", "info"), (r["repo"], "destaque"), ("  " + (r.get("arquivo") or ""), "dim")),
                    overflow="fold")
            if r.get("trecho"):
                c.print(Text("    " + r["trecho"], style="dim"), overflow="fold")
        ui.link_line(c, "Ver todos", cp["link"])
    elif d.get("erro_codigo"):
        ui.warn(c, f"Busca em código público indisponível: {d['erro_codigo']}")
    ui.dim(c, "Dica: use só em alvos autorizados. Os buscadores podem pedir captcha se você abrir muitas buscas.")


def interativo() -> None:
    c = ui.console
    ui.section(c, "Dorks (buscas avançadas)")
    tipos = {"1": "dominio", "2": "pessoa", "3": "usuario", "4": "email", "5": "arquivo"}
    op = ui.ask_choice("Alvo", [("1", "Domínio/empresa"), ("2", "Nome de pessoa"), ("3", "Nome de usuário"),
                                ("4", "E-mail"), ("5", "Arquivos sobre um assunto")], "1")
    tipo = tipos[op]
    alvo = ui.ask({"dominio": "Domínio", "pessoa": "Nome completo", "usuario": "Usuário", "email": "E-mail",
                   "arquivo": "Termo"}[tipo])
    try:
        d = gerar(tipo, alvo)
    except RuntimeError as e:
        ui.err(c, str(e))
        return
    if tipo in ("dominio", "email", "usuario"):
        with ui.spinner("Procurando o termo em código público (grep.app)..."):
            try:
                d["codigo"] = codigo_publico(d["alvo"])
            except net.NetError as e:
                d["erro_codigo"] = str(e)
    d["abrir_por_numero"] = termux.can_open()
    exibir(d, c)
    if d["abrir_por_numero"]:
        while True:
            try:
                n = ui.ask("Número da busca para abrir no navegador (Enter para sair)", allow_empty=True)
            except KeyboardInterrupt:
                break
            if not n:
                break
            if n.isdigit() and 1 <= int(n) <= len(d["dorks"]):
                termux.open_url(d["dorks"][int(n) - 1]["links"]["Google"])
            else:
                ui.warn(c, "número inválido")
    d["todos_motores"] = True
    report.finish(TOOL, d["alvo"], d, exibir)

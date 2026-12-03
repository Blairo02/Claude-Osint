"""Wayback Machine (archive.org): histórico de um site, arquivos esquecidos, versões antigas de páginas."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from urllib.parse import parse_qsl, quote, urlsplit

from rich.text import Text

from ..core import net, report, ui
from ..core.util import fmt_bytes, fmt_date, fmt_int, normalize_domain, normalize_url, parallel

TOOL = "wayback"
CDX = "https://web.archive.org/cdx/search/cdx"

CATEGORIAS = [
    ("Configuração e segredos", {"env", "config", "conf", "cfg", "ini", "properties", "yml", "yaml", "pem", "key",
                                 "crt", "p12", "pfx", "htpasswd", "htaccess", "log", "swp", "ds_store", "npmrc",
                                 "pgpass", "kdbx", "ovpn", "ppk", "jks", "keystore", "secret", "secrets", "toml"}),
    ("Backups e bancos de dados", {"sql", "db", "sqlite", "sqlite3", "mdb", "accdb", "bak", "backup", "old", "orig",
                                   "dump", "zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "war", "jar"}),
    ("Documentos", {"pdf", "doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "odt", "ods", "odp", "csv", "rtf",
                    "txt", "epub", "pages", "numbers", "key"}),
    ("Código-fonte (source maps)", {"map"}),
    ("Dados (JSON/XML)", {"json", "xml", "wsdl", "graphql"}),
    ("Scripts do servidor", {"php", "asp", "aspx", "jsp", "cgi", "pl", "py", "sh", "cfm", "do", "action", "ashx",
                             "asmx", "rb"}),
]
SENSITIVE = re.compile(
    r"(?:/\.git/|/\.svn/|/\.env|wp-config|phpinfo|/server-status|/admin|/painel|/backup|/dump|/debug|/swagger|"
    r"/api-docs|/graphql|/actuator|/console|id_rsa|credentials|passwd|/\.aws/|/\.ssh/|/config\.|/install|/setup|"
    r"/phpmyadmin|/adminer|/cpanel|/webmail|/wp-admin|/wp-json|/xmlrpc\.php|/\.well-known/)", re.I)
INTERESTING_EXT = sorted({e for _n, s in CATEGORIAS if _n not in ("Scripts do servidor", "Dados (JSON/XML)")
                          for e in s} | {"json", "xml", "wsdl"})


def _ts(ts: str | None) -> str | None:
    """'20020120142510' -> '2002-01-20T14:25:10+00:00'."""
    ts = re.sub(r"\D", "", str(ts or ""))
    if len(ts) < 8:
        return None
    ts = (ts + "000000")[:14]
    return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}T{ts[8:10]}:{ts[10:12]}:{ts[12:14]}+00:00"


def snapshot_url(ts: str, url: str, raw: bool = False) -> str:
    return f"https://web.archive.org/web/{ts}{'id_' if raw else ''}/{url}"


def _cdx_rows(params: dict, timeout=(10, 120), limit_lines: int = 60000) -> list[list[str]]:
    """Consulta a API CDX em texto (mais leve que JSON) e devolve as linhas já separadas."""
    r = net.get(CDX, params=params, timeout=timeout, stream=True)
    if r.status_code != 200:
        r.close()
        raise net.NetError(net._http_error(r.status_code), r.status_code)
    rows = []
    try:
        for line in r.iter_lines(decode_unicode=True):
            if not line:
                continue
            rows.append(line.split(" "))
            if len(rows) >= limit_lines:
                break
    except Exception as e:  # noqa: BLE001 - conexão cortada no meio: fica com o que chegou
        if not rows:
            raise net.NetError(net.friendly(e))
    finally:
        r.close()
    return rows


def resumo(host: str) -> dict | None:
    """Primeira/última captura e anos com capturas (usado também no módulo Domínio)."""
    try:
        _st, j = net.fetch_json("https://web.archive.org/__wb/sparkline",
                                params={"output": "json", "url": host, "collection": "web"}, timeout=(8, 30))
        years = (j or {}).get("years") or {}
        por_ano = {}
        for y, v in years.items():
            n = sum(v) if isinstance(v, list) else int(v or 0)
            if n:
                por_ano[str(y)] = n
        if j and (j.get("first_ts") or por_ano):
            return {"primeira": _ts(j.get("first_ts")), "ultima": _ts(j.get("last_ts")), "anos": len(por_ano),
                    "por_ano": dict(sorted(por_ano.items())), "capturas": sum(por_ano.values())}
    except (net.NetError, AttributeError, TypeError, ValueError):
        pass
    first = _cdx_rows({"url": host, "fl": "timestamp", "limit": "1"}, timeout=(8, 40))
    if not first:
        return None
    last = _cdx_rows({"url": host, "fl": "timestamp", "limit": "-1", "fastLatest": "true"}, timeout=(8, 40))
    return {"primeira": _ts(first[0][0]), "ultima": _ts((last or first)[-1][0]), "anos": None, "por_ano": {},
            "capturas": None}


def _ext(path: str) -> str:
    name = path.rstrip("/").rsplit("/", 1)[-1].lower()
    return name.rsplit(".", 1)[-1] if "." in name else ""


def arquivos(domain: str, limite: int = 15000) -> dict:
    """Arquivos e caminhos interessantes já capturados no domínio e subdomínios."""
    ext_re = "|".join(re.escape(e) for e in INTERESTING_EXT)
    base = {"url": domain, "matchType": "domain", "fl": "original,timestamp,mimetype,statuscode,length",
            "collapse": "urlkey"}
    tasks = {
        "ext": lambda: _cdx_rows({**base, "filter": rf"original:(?i).*\.({ext_re})(\?.*)?$", "limit": str(limite)}),
        "params": lambda: _cdx_rows({**base, "filter": r"original:.*\?.*=.*", "limit": "8000"}),
        "sens": lambda: _cdx_rows({**base, "filter": r"original:(?i).*/(\.git|\.env|\.svn|wp-config|phpinfo|"
                                                      r"server-status|swagger|api-docs|actuator|graphql|admin|"
                                                      r"backup|phpmyadmin|adminer|debug|console).*",
                                   "limit": "5000"}),
        "geral": lambda: _cdx_rows({**base, "limit": "20000"}),
    }
    res = parallel(tasks, max_workers=4)
    erros = {k: e for k, (_v, e) in res.items() if e}
    if all(e for _v, e in res.values()):
        raise net.NetError(next(iter(erros.values())))
    seen = set()
    cats: dict[str, list] = defaultdict(list)
    sensiveis = []
    hosts = Counter()
    endpoints: dict[str, set] = defaultdict(set)
    total = 0
    for key in ("ext", "sens", "params", "geral"):
        for row in res[key][0] or []:
            url = row[0]
            try:
                p = urlsplit(url)
                h = (p.hostname or "").lower()
            except ValueError:
                continue
            if h:
                hosts[h] += 1
            if url in seen:
                continue
            seen.add(url)
            total += 1
            path = p.path or "/"
            if p.query and "=" in p.query:
                names = sorted({k for k, _v in parse_qsl(p.query, keep_blank_values=True)})
                if names:
                    endpoints[f"{h}{path}"].update(names)
            if len(row) < 5:
                continue
            ts, mime, status, length = row[1], row[2], row[3], row[4]
            item = {"url": url, "ts": ts, "tipo": mime, "status": status,
                    "tamanho": int(length) if length.isdigit() else None,
                    "link": snapshot_url(ts, url, raw=True)}
            ext = _ext(path)
            placed = False
            for name, exts in CATEGORIAS:
                if ext in exts:
                    if status in ("200", "-") or status.startswith("2"):
                        cats[name].append(item)
                    placed = True
                    break
            if not placed and SENSITIVE.search(path) and (status == "200" or status.startswith("2")):
                sensiveis.append(item)
    out_cats = {}
    for name, _exts in CATEGORIAS:
        items = cats.get(name) or []
        items.sort(key=lambda x: x["ts"], reverse=True)
        if items:
            out_cats[name] = items
    eps = sorted(((k, sorted(v)) for k, v in endpoints.items()), key=lambda x: (-len(x[1]), x[0]))
    return {"categorias": out_cats, "sensiveis": sorted(sensiveis, key=lambda x: x["url"])[:300],
            "subdominios": sorted(hosts), "endpoints": eps[:400], "urls_unicas": total, "erros": erros}


def versoes(url: str) -> dict:
    """Todas as versões diferentes de uma página (agrupadas pelo conteúdo)."""
    rows = _cdx_rows({"url": url, "fl": "timestamp,statuscode,digest,length,mimetype", "collapse": "digest",
                      "limit": "5000"}, timeout=(10, 90))
    vers = []
    for r in rows:
        if len(r) < 5:
            continue
        vers.append({"ts": r[0], "data": _ts(r[0]), "status": r[1], "tamanho": int(r[3]) if r[3].isdigit() else None,
                     "tipo": r[4], "link": snapshot_url(r[0], url)})
    return {"url": url, "versoes": vers, "total": len(vers)}


def disponivel(url: str) -> dict | None:
    _st, j = net.fetch_json("https://archive.org/wayback/available", params={"url": url}, timeout=(8, 25))
    snap = ((j or {}).get("archived_snapshots") or {}).get("closest")
    return snap if snap and snap.get("available") else None


def salvar_agora(url: str) -> dict:
    """Pede ao archive.org para arquivar a página agora (prova de que algo estava publicado)."""
    r = net.get("https://web.archive.org/save/" + url, timeout=(10, 120), ua="browser")
    loc = r.headers.get("Content-Location") or ""
    if not loc and "/web/" in (r.url or ""):
        loc = r.url
    if r.status_code == 429:
        raise net.NetError("o archive.org limitou os pedidos; tente daqui a alguns minutos", 429)
    if loc:
        if loc.startswith("/"):
            loc = "https://web.archive.org" + loc
        return {"ok": True, "link": loc}
    if r.status_code in (200, 302):
        return {"ok": True, "link": f"https://web.archive.org/web/*/{url}", "pendente": True}
    raise net.NetError(net._http_error(r.status_code), r.status_code)


def outros_arquivos(url: str) -> list[tuple[str, str]]:
    return [("archive.today", f"https://archive.ph/newest/{url}"),
            ("Ghostarchive", f"https://ghostarchive.org/search?term={quote(url, safe='')}"),
            ("Wayback (calendário)", f"https://web.archive.org/web/*/{url}"),
            ("Wayback (todas as URLs)", f"https://web.archive.org/web/*/{url}*")]


# ---------------------------------------------------------------- exibição

def _spark(por_ano: dict) -> Text:
    if not por_ano:
        return Text("")
    blocks = "▁▂▃▄▅▆▇█"
    ys = sorted(por_ano)
    full = [str(y) for y in range(int(ys[0]), int(ys[-1]) + 1)]
    mx = max(por_ano.values()) or 1
    bars = "".join(blocks[min(7, int(por_ano.get(y, 0) / mx * 7.999))] if por_ano.get(y) else " " for y in full)
    return Text.assemble((full[0] + " ", "dim"), (bars, "cyan"), (" " + full[-1], "dim"))


def exibir_site(d: dict, c=ui.console) -> None:
    ui.section(c, f"Wayback Machine: {d['dominio']}")
    r = d.get("resumo") or {}
    if not r:
        ui.warn(c, "Nenhuma captura encontrada para este domínio.")
    else:
        ui.kv(c, [("Primeira captura", fmt_date(r.get("primeira"))), ("Última captura", fmt_date(r.get("ultima"))),
                  ("Capturas", fmt_int(r["capturas"]) if r.get("capturas") else None),
                  ("Anos com capturas", r.get("anos"))])
        if r.get("por_ano"):
            c.print(_spark(r["por_ano"]))
    a = d.get("arquivos")
    if d.get("erro_arquivos"):
        ui.warn(c, f"Busca de arquivos falhou: {d['erro_arquivos']}")
    if a:
        ui.kv(c, [("URLs analisadas", fmt_int(a["urls_unicas"])),
                  ("Subdomínios vistos", len(a["subdominios"]))])
        for name, items in a["categorias"].items():
            ui.section(c, f"{name} ({len(items)})")
            for it in items[: d.get("max_itens", 25)]:
                c.print(Text.assemble((fmt_date(_ts(it["ts"])) or "", "dim"), ("  ", ""),
                                      (fmt_bytes(it["tamanho"]) + "  " if it.get("tamanho") else "", "dim"),
                                      (it["url"], "")), overflow="fold")
                ui.url_line(c, it["link"], indent=4)
            if len(items) > d.get("max_itens", 25):
                ui.dim(c, f"  ... e mais {len(items) - d.get('max_itens', 25)} (todos no relatório JSON)")
        if a["sensiveis"]:
            ui.section(c, f"Caminhos sensíveis ({len(a['sensiveis'])})")
            for it in a["sensiveis"][:30]:
                c.print(Text(it["url"]), overflow="fold")
                ui.url_line(c, it["link"], indent=4)
        if a["endpoints"]:
            ui.section(c, f"Endpoints com parâmetros ({len(a['endpoints'])})")
            for ep, names in a["endpoints"][:30]:
                c.print(Text.assemble((ep, ""), ("  ?" + "&".join(names[:8]), "dim")), overflow="fold")
        if a["subdominios"]:
            ui.section(c, "Subdomínios vistos no arquivo")
            c.print(Text(", ".join(a["subdominios"][:150])), overflow="fold")
        if not any([a["categorias"], a["sensiveis"], a["endpoints"]]):
            ui.info(c, "Nenhum arquivo interessante encontrado nas capturas.")
    ui.section(c, "Abrir no navegador")
    for label, url in outros_arquivos(d["dominio"]):
        ui.link_line(c, label, url)
    ui.dim(c, "Links com 'id_' abrem o arquivo original exatamente como foi capturado.")


def exibir_versoes(d: dict, c=ui.console) -> None:
    ui.section(c, "Versões antigas da página")
    ui.kv(c, [("URL", d["url"]), ("Versões diferentes", d["total"])])
    vers = d["versoes"]
    if not vers:
        ui.warn(c, "A página nunca foi arquivada.")
    else:
        ui.kv(c, [("Primeira", fmt_date(vers[0]["data"], True)), ("Última", fmt_date(vers[-1]["data"], True))])
        n = len(vers)
        idx = sorted({round(i * (n - 1) / 24) for i in range(25)}) if n > 25 else range(n)
        if n > 25:
            ui.dim(c, f"Mostrando 25 de {n} versões (espalhadas no tempo; todas no relatório JSON).")
        for i in idx:
            v = vers[i]
            c.print(Text.assemble((fmt_date(v["data"], True) or "", "chave"), (f"  HTTP {v['status']}", "dim"),
                                  (f"  {fmt_bytes(v['tamanho'])}" if v.get("tamanho") else "", "dim")))
            ui.url_line(c, v["link"], indent=4)
    ui.section(c, "Outros arquivos da web")
    for label, url in outros_arquivos(d["url"]):
        ui.link_line(c, label, url)


def coletar_site(alvo: str, com_arquivos: bool = True) -> dict:
    dom = normalize_domain(alvo, strip_www=True)
    if not dom:
        raise RuntimeError("domínio inválido")
    d = {"dominio": dom}
    tasks = {"resumo": lambda: resumo(dom)}
    if com_arquivos:
        tasks["arquivos"] = lambda: arquivos(dom)
    res = parallel(tasks, max_workers=2)
    d["resumo"] = res["resumo"][0]
    if com_arquivos:
        d["arquivos"], err = res["arquivos"]
        if err:
            d["erro_arquivos"] = err
    a = d.get("arquivos") or {}
    n = sum(len(v) for v in (a.get("categorias") or {}).values()) + len(a.get("sensiveis") or [])
    d["_resumo"] = f"{n} arquivos/caminhos interessantes" if a else "resumo do histórico"
    return d


def interativo() -> None:
    c = ui.console
    ui.section(c, "Wayback Machine (arquivo da internet)")
    op = ui.ask_choice("Escolha", [("1", "Histórico e arquivos esquecidos de um site (domínio)"),
                                   ("2", "Versões antigas de uma página (link)"),
                                   ("3", "Arquivar uma página agora (guardar prova)")], "1")
    if op == "1":
        alvo = ui.ask("Domínio (ex.: exemplo.com.br)")
        try:
            with ui.spinner("Consultando o arquivo (sites grandes podem levar 1-2 min)..."):
                d = coletar_site(alvo)
        except (RuntimeError, net.NetError) as e:
            ui.err(c, str(e))
            return
        exibir_site(d, c)
        report.finish(TOOL, d["dominio"], d, exibir_site)
    elif op == "2":
        url = normalize_url(ui.ask("Link da página"))
        try:
            with ui.spinner("Buscando versões..."):
                d = versoes(url)
        except net.NetError as e:
            ui.err(c, str(e))
            return
        exibir_versoes(d, c)
        report.finish(TOOL, url, d, exibir_versoes)
    else:
        url = normalize_url(ui.ask("Link da página para arquivar"))
        ui.dim(c, "A página será salva publicamente no archive.org.")
        if not ui.confirm("Confirmar?", default=True):
            return
        try:
            with ui.spinner("Arquivando (pode levar até 1 min)..."):
                r = salvar_agora(url)
        except net.NetError as e:
            ui.err(c, str(e))
            return
        if r.get("pendente"):
            ui.ok(c, "Pedido enviado. A captura aparece em alguns minutos em:")
        else:
            ui.ok(c, "Página arquivada:")
        ui.url_line(c, r["link"])

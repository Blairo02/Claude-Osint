"""Analisador de links (golpes/phishing): redirecionamentos, marca imitada, idade do domínio, listas de phishing."""
from __future__ import annotations

import base64
import json
import re
import unicodedata
from urllib.parse import unquote, urlsplit

from rich.text import Text

from ..core import cache, net, paths, psl, rdap, report, ui
from ..core.config import cfg
from ..core.util import age_days, fmt_date, from_idna, is_ip, levenshtein, normalize_url, parallel
from . import ip as ipmod
from . import webscan

TOOL = "link"

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly", "ow.ly", "buff.ly",
              "encurtador.com.br", "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "v.gd", "qrco.de", "bit.do",
              "lnkd.in", "trib.al", "shorte.st", "adf.ly", "x.gd", "u.to", "cli.re", "l1nk.dev", "abre.ai",
              "encr.pw", "migre.me", "1url.com.br", "tny.im", "short.gy", "dub.sh", "bitly.com", "surl.li",
              "clck.ru", "urlz.fr", "shor.by", "chilp.it", "zpr.io", "linktr.ee", "beacons.ai", "msha.ke"}
SUSPICIOUS_TLDS = {"zip", "mov", "top", "xyz", "icu", "cyou", "buzz", "click", "link", "live", "online", "site",
                   "website", "space", "fun", "shop", "store", "rest", "monster", "quest", "sbs", "cfd", "bond",
                   "lol", "mom", "beauty", "hair", "skin", "makeup", "gq", "tk", "ml", "cf", "ga", "work",
                   "support", "help", "cam", "today", "digital", "vip", "win", "bid", "loan", "kim", "country",
                   "stream", "download", "racing", "review", "party", "trade", "date", "men", "accountant",
                   "science", "faith", "cricket", "lat", "autos", "boats", "homes", "yachts", "pics", "best",
                   "cc", "pw", "su", "ws", "info", "tokyo", "uno", "ink", "life", "world", "pro", "biz"}
# plataformas onde qualquer pessoa publica páginas (muito usadas para hospedar páginas falsas)
FREE_HOSTING = {"vercel.app", "netlify.app", "pages.dev", "workers.dev", "github.io", "web.app", "firebaseapp.com",
                "glitch.me", "repl.co", "replit.app", "replit.dev", "000webhostapp.com", "weebly.com", "wixsite.com",
                "blogspot.com", "sites.google.com", "forms.gle", "ngrok.io", "ngrok-free.app", "ngrok.app",
                "trycloudflare.com", "azurewebsites.net", "herokuapp.com", "onrender.com", "fly.dev", "surge.sh",
                "square.site", "carrd.co", "webflow.io", "framer.website", "framer.app", "godaddysites.com",
                "wordpress.com", "r2.dev", "ipfs.io", "dweb.link", "s3.amazonaws.com", "storage.googleapis.com",
                "firebasestorage.googleapis.com", "blob.core.windows.net", "translate.goog", "mystrikingly.com",
                "jimdosite.com", "webcindario.com", "duckdns.org", "no-ip.org", "ddns.net", "codesandbox.io",
                "csb.app", "gitbook.io", "notion.site", "typedream.app", "wixstudio.io", "myshopify.com",
                "appspot.com", "cloudfront.net", "amplifyapp.com", "web.core.windows.net", "googleusercontent.com",
                "docs.google.com", "drive.google.com", "1drv.ms", "sharepoint.com", "canva.site", "deno.dev",
                "pythonanywhere.com", "infinityfreeapp.com", "rf.gd", "epizy.com", "hostinger.site", "start.page"}
# domínios de grandes empresas que hospedam conteúdo de usuários: não são "oficiais" nem "imitação"
PLATFORM_DOMAINS = {"amazonaws.com", "googleapis.com", "appspot.com", "blogspot.com", "firebaseapp.com",
                    "googleusercontent.com", "windows.net", "azurewebsites.net", "cloudfront.net", "sharepoint.com",
                    "web.app", "github.io", "githubusercontent.com", "translate.goog", "sites.google.com",
                    "dropboxusercontent.com", "microsoftcrmportals.com", "forms.office.com", "forms.gle",
                    "page.link", "app.link", "docs.google.com", "drive.google.com"}
KEYWORDS = ["login", "signin", "entrar", "verify", "verificar", "verificacao", "atualizar", "atualizacao",
            "confirmar", "confirmacao", "conta", "senha", "password", "seguranca", "security", "secure", "banco",
            "bank", "pix", "boleto", "fatura", "token", "desbloqueio", "desbloquear", "premio", "premiado",
            "resgate", "resgatar", "brinde", "gratis", "cadastro", "recadastramento", "suporte", "regularizar",
            "pendencia", "pendente", "multa", "restituicao", "indenizacao", "bloqueio", "bloqueado", "cancelamento",
            "reembolso", "cartao", "credito", "emprestimo", "saque", "fgts", "auxilio", "beneficio", "wallet",
            "airdrop", "giveaway", "recovery", "unlock", "update", "account", "billing", "payment", "taxa",
            "rastreio", "encomenda", "entrega", "receita", "irpf", "cnh", "pontos", "livelo"]
# troca de caracteres usada para disfarçar nomes (0→o, 1→l, rn→m...)
HOMO = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s",
                      "!": "i", "|": "l"})
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s",
    "ԁ": "d", "ɡ": "g", "ո": "n", "ν": "v", "τ": "t", "ο": "o", "α": "a", "ı": "i", "ӏ": "l", "ԛ": "q",
    "ԝ": "w", "ᴠ": "v", "ʏ": "y", "ɑ": "a", "ɩ": "i", "κ": "k", "ϲ": "c", "ԍ": "g", "һ": "h", "ꞵ": "b",
    "ß": "b", "ł": "l", "ø": "o", "đ": "d", "ħ": "h", "ŧ": "t", "ɢ": "g", "ʜ": "h", "ɴ": "n", "ʀ": "r",
})

_brands = None


def brands() -> dict:
    global _brands
    if _brands is None:
        try:
            with open(paths.PKG_DATA / "brands.json", encoding="utf-8") as f:
                _brands = {k: v for k, v in json.load(f).items() if not k.startswith("_")}
        except (OSError, ValueError):
            _brands = {}
    return _brands


def _in(host: str, domains) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def is_official(host: str, brand: dict) -> bool:
    return _in(host.lower(), [d for d in brand.get("dominios", []) if "." in d])


def official_owner(host: str) -> str | None:
    if is_platform(host):
        return None
    for name, b in brands().items():
        if is_official(host, b):
            return name
    return None


def is_platform(host: str) -> bool:
    return _in(host, PLATFORM_DOMAINS) or _in(host, FREE_HOSTING)


def _fold(s: str) -> str:
    """Remove acentos e troca letras de outros alfabetos que parecem latinas (ex.: 'а' cirílico → 'a')."""
    s = s.lower().translate(CONFUSABLES)
    s = unicodedata.normalize("NFKD", s)
    return "".join(ch for ch in s if not unicodedata.combining(ch))


def _word_hit(w: str, text: str, tokens: list[str]) -> bool:
    if "-" in w or len(w) >= 6:
        return w in text
    if len(w) == 5:
        return any(t == w or t.startswith(w) or t.endswith(w) for t in tokens)
    return w in tokens


def brand_mentions(text: str) -> list[str]:
    """Marcas citadas num texto (domínio, caminho ou título). Também pega 'amaz0n', 'paypa1' etc."""
    low = _fold(unquote(text))
    low = low + " " + low.translate(HOMO)
    tokens = [t for t in re.split(r"[^a-z0-9]+", low) if t]
    out = []
    for name, b in brands().items():
        if any(_word_hit(w.lower(), low, tokens) for w in b.get("palavras", [])) or \
                any(w.lower() in tokens for w in b.get("palavras_exatas", [])):
            out.append(name)
    return out


def lookalike(host: str) -> tuple[str, str, str] | None:
    """Detecta domínio parecido com o oficial de uma marca.
    Retorna (marca, domínio oficial, tipo) — tipo: idn | parecido | mesmo_nome | contem."""
    if is_platform(host):
        return None
    _sub, name, _suf = psl.split(host)
    if not name:
        return None
    uname = from_idna(name) if "xn--" in name else name
    folded = _fold(uname)
    norm = folded.translate(HOMO).replace("rn", "m").replace("vv", "w")
    li = norm.replace("l", "i")
    tokens = {t for t in re.split(r"[-_.]+", folded) + re.split(r"[-_.]+", norm) if t}
    best = None
    for bname, b in brands().items():
        if is_official(host, b):
            return None
        for d in b.get("dominios", []):
            if "." not in d:
                continue
            _s, oname, _f = psl.split(d)
            if not oname or len(oname) < 4:
                continue
            if uname != name and folded == oname:
                return bname, d, "idn"            # letras de outro alfabeto imitando a marca
            if name == oname:
                best = best or (bname, d, "mesmo_nome")   # mesmo nome, outra extensão (ex.: nubank.top)
                continue
            if norm == oname or li == oname.replace("l", "i"):
                return bname, d, "parecido"       # g00gle, paypa1, rnicrosoft, ltau
            if len(oname) >= 5:
                dist = levenshtein(norm, oname)
                if dist <= (1 if len(oname) < 9 else 2) and abs(len(norm) - len(oname)) <= 2:
                    return bname, d, "parecido"   # nubamk, bradesko
            if oname in tokens:
                best = best or (bname, d, "contem")       # nubank-seguro, itau-atualizacao, amaz0n-premio
            elif len(oname) >= 5 and not b.get("comum") and \
                    any(t != oname and (t.startswith(oname) or t.endswith(oname)) for t in tokens):
                best = best or (bname, d, "contem")       # nubankseguro, itaupersonnalite-app
    return best


def _feed(name: str, url: str, hours: float) -> list[str]:
    p = cache.cached_download(name, url, hours, timeout=40)
    return cache.read_lines(p)


def _norm_url(u: str) -> str:
    u = u.strip()
    try:
        p = urlsplit(u)
        return f"{p.scheme.lower()}://{(p.netloc or '').lower()}{p.path or '/'}{'?' + p.query if p.query else ''}"
    except ValueError:
        return u


def feeds_check(url: str, host: str) -> dict:
    """Consulta listas públicas de phishing/malware (baixadas e guardadas em cache).
    Retorna {lista: {"url": bool, "host": nº de links do mesmo site}} ou None se a lista estiver indisponível."""
    out: dict = {}
    target = _norm_url(url)
    for label, fname, furl, hours in [
        ("OpenPhish", "openphish.txt", "https://openphish.com/feed.txt", 6),
        ("URLhaus (malware)", "urlhaus-online.txt", "https://urlhaus.abuse.ch/downloads/text_online/", 3),
    ]:
        entries = _feed(fname, furl, hours)
        if not entries:
            out[label] = None
            continue
        url_hit, host_hits = False, 0
        for e in entries:
            if host not in e.lower():
                continue
            if _norm_url(e) == target:
                url_hit = True
            try:
                if (urlsplit(e).hostname or "").lower() == host:
                    host_hits += 1
            except ValueError:
                continue
        out[label] = {"url": url_hit, "host": host_hits}
    entries = _feed("phishing-army.txt", "https://phishing.army/download/phishing_army_blocklist.txt", 12)
    out["Phishing Army"] = {"url": False, "host": int(host in set(entries)), "dominio": True} if entries else None
    return out


def vt_url(url: str) -> dict | None:
    if not cfg.api_key("virustotal"):
        return None
    vid = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
    return ipmod.virustotal("urls", vid)


def urlscan_submit(url: str) -> dict | None:
    key = cfg.api_key("urlscan")
    if not key:
        return None
    j = net.post_json("https://urlscan.io/api/v1/scan/", json={"url": url, "visibility": "unlisted"},
                      headers={"API-Key": key, "Content-Type": "application/json"})
    uid = (j or {}).get("uuid")
    if not uid:
        return None
    return {"resultado": f"https://urlscan.io/result/{uid}/", "print": f"https://urlscan.io/screenshots/{uid}.png"}


def _domain_age(host: str) -> dict | None:
    if is_ip(host) or is_platform(host):
        return None
    reg = psl.registered_domain(host)
    raw = rdap.domain_raw(reg)
    if not raw:
        return None
    w = rdap.summarize_domain(raw)
    return {"dominio": reg, "criado": w.get("criado"), "registrador": w.get("registrador"),
            "dias": age_days(w.get("criado"))}


def static_indicators(url: str) -> list[tuple[int, str]]:
    """Sinais de golpe que dá para ver só olhando o endereço (sem acessar)."""
    ind = []
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return [(30, "endereço malformado")]
    if parts.username or "@" in parts.netloc:
        ind.append((25, "usa '@' no endereço para disfarçar o destino real"))
    if is_ip(host):
        ind.append((25, "usa número IP em vez de nome de site"))
    if "xn--" in host:
        ind.append((20, f"domínio com caracteres especiais (IDN): {from_idna(host)} — pode imitar letras normais"))
    if port and port not in (80, 443):
        ind.append((10, f"porta incomum ({port})"))
    if host and not is_ip(host):
        reg = psl.registered_domain(host)
        sub = host[: -len(reg)].rstrip(".") if host.endswith(reg) else ""
        if sub.count(".") >= 2 and not is_platform(host):
            ind.append((10, f"muitos subdomínios ({sub})"))
        if host.count("-") >= 3:
            ind.append((8, "muitos hífens no domínio"))
    if len(url) > 140:
        ind.append((5, "link muito longo"))
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        ind.append((10, f"extensão .{tld} muito usada em golpes"))
    if _in(host, FREE_HOSTING):
        ind.append((15, "hospedado em plataforma gratuita (comum em páginas falsas)"))
    if _in(host, SHORTENERS):
        ind.append((5, "encurtador de link (esconde o destino)"))
    path = unquote(parts.path + "?" + parts.query).lower()
    kws = sorted({k for k in KEYWORDS if k in (host + path)})
    if kws:
        ind.append((min(15, 4 * len(kws)), f"palavras típicas de golpe: {', '.join(kws[:6])}"))
    if re.search(r"(?:https?%3a|https?:)//", path[1:]):
        ind.append((8, "contém outro link dentro do endereço (redirecionador)"))
    if re.search(r"\.(?:apk|exe|scr|msi|bat|cmd|vbs|jar|zip|rar|7z|iso|img|lnk|hta)$", parts.path.lower()):
        ind.append((25, "link baixa um arquivo executável/compactado"))
    return ind


def _js_scheme(alvo: str) -> dict:
    scheme = alvo.split(":", 1)[0].lower()
    d = {"url": alvo[:300], "host": "", "host_unicode": "", "url_final": alvo[:300], "host_final": "",
         "indicadores": [(100, f"link do tipo '{scheme}:' esconde código/conteúdo dentro do próprio link")],
         "positivos": [], "pontuacao": 100, "nivel": "alto", "erros": {}, "listado": []}
    d["_resumo"] = f"risco alto (100/100) — link {scheme}:"
    return d


def coletar(alvo: str) -> dict:
    alvo = (alvo or "").strip()
    if re.match(r"^(?:data|javascript|vbscript):", alvo, re.I):
        return _js_scheme(alvo)
    url = normalize_url(alvo)
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        host = ""
    if not host:
        raise RuntimeError("link inválido")
    d: dict = {"url": url, "host": host, "host_unicode": from_idna(host)}
    with ui.spinner("Seguindo o link com segurança (sem executar scripts)..."):
        try:
            page = webscan.analyze(url, deep=False)
            html = page.pop("_html", "")
            d["pagina"] = page
        except net.NetError as e:
            html = ""
            d["pagina"] = None
            d["erro_pagina"] = str(e)
    final = (d.get("pagina") or {}).get("url_final") or url
    try:
        fhost = (urlsplit(final).hostname or host).lower()
    except ValueError:
        fhost = host
    d["url_final"], d["host_final"] = final, fhost
    # redirecionamentos escondidos no HTML (meta refresh / JavaScript)
    m = re.search(r'http-equiv=["\']?refresh["\']?[^>]*content=["\'][^"\']*url=\'?([^"\'>\s]+)', html, re.I) or \
        re.search(r'(?:window|document|top|self)\.location(?:\.href)?\s*=\s*["\'](https?://[^"\']+)["\']', html) or \
        re.search(r'location\.(?:replace|assign)\(\s*["\'](https?://[^"\']+)["\']', html)
    if m:
        d["redir_escondido"] = m.group(1)[:300]
    tasks = {
        "idade": lambda: _domain_age(fhost),
        "tls": lambda: webscan.tls_info(fhost) if final.startswith("https") else None,
        "listas": lambda: feeds_check(final, fhost),
        "virustotal": lambda: vt_url(final),
        "urlscan": lambda: urlscan_submit(final),
    }
    if fhost != host:
        tasks["listas_original"] = lambda: feeds_check(url, host)
    with ui.spinner("Checando idade do domínio, certificado e listas de phishing..."):
        res = parallel(tasks, max_workers=6)
    erros = {}
    for k, (v, e) in res.items():
        d[k] = v
        if e:
            erros[k] = e
    d["erros"] = erros
    score_page(d, html)
    return d


def score_page(d: dict, html: str = "") -> None:
    """Calcula a pontuação de risco (0-100) a partir de tudo que foi coletado."""
    url, final, fhost = d["url"], d["url_final"], d["host_final"]
    ind = static_indicators(url)
    if final != url:
        seen = {t for _w, t in ind}
        ind += [(w, t + " (destino final)") for w, t in static_indicators(final) if t not in seen]
    pag = d.get("pagina") or {}
    regs = set()
    for h in pag.get("cadeia") or []:
        try:
            hn = urlsplit(h["url"]).hostname
        except ValueError:
            hn = None
        if hn:
            regs.add(psl.registered_domain(hn))
    if len(regs) >= 3:
        ind.append((10, f"passa por {len(regs)} domínios diferentes até o destino"))
    if d.get("redir_escondido"):
        ind.append((10, f"a página redireciona via script/meta para {d['redir_escondido'][:80]}"))
    owner = official_owner(fhost)
    platform = is_platform(fhost)
    look = lookalike(fhost)
    if look and not owner:
        bname, odom, kind = look
        ind.append({
            "idn": (50, f"usa letras de outro alfabeto para imitar {bname} (oficial: {odom})"),
            "parecido": (40, f"domínio imita {bname} trocando letras (oficial: {odom})"),
            "contem": (35, f"usa o nome {bname} num domínio que não é da marca (oficial: {odom})"),
            "mesmo_nome": (30, f"mesmo nome de {bname} com outra extensão (oficial: {odom})"),
        }[kind])
    # marca citada no endereço (em plataformas de hospedagem só o subdomínio/caminho conta)
    try:
        fpath = urlsplit(final).path
    except ValueError:
        fpath = ""
    where = fhost
    if platform:
        for dom in sorted(PLATFORM_DOMAINS | FREE_HOSTING, key=len, reverse=True):
            if fhost == dom or fhost.endswith("." + dom):
                where = fhost[: -len(dom)]
                break
    title = pag.get("titulo") or ""
    forms = pag.get("formularios") or {}
    card = bool(html) and bool(re.search(r"n[uú]mero\s*do\s*cart[aã]o|\bcvv\b|c[oó]digo\s*de\s*seguran[cç]a|"
                                         r"senha\s*(?:do\s*)?cart[aã]o|validade\s*do\s*cart[aã]o", html, re.I))
    asks_secret = bool(forms.get("campos_senha")) or card
    counted = {look[0]} if look else set()
    for b in brand_mentions(where):
        if b in counted or is_official(fhost, brands()[b]):
            continue
        counted.add(b)
        ind.append((35, f"usa o nome {b} em site de hospedagem gratuita") if platform else
                   (25, f"cita {b} no domínio, mas o site não é da marca"))
    for b in brand_mentions(fpath):
        if b in counted or is_official(fhost, brands()[b]):
            continue
        counted.add(b)
        ind.append((12, f"cita {b} no caminho do link, fora do site oficial"))
    if asks_secret:
        for b in brand_mentions(title):
            if b in counted or is_official(fhost, brands()[b]):
                continue
            counted.add(b)
            ind.append((25, f"página com título de {b} pedindo dados, fora do site oficial"))
    if forms.get("campos_senha"):
        if not owner:
            ind.append((15 if counted else 8, "página pede senha"))
        if final.startswith("http://"):
            ind.append((20, "pede senha sem HTTPS (conexão sem criptografia)"))
    if card and not owner:
        ind.append((15, "pede dados de cartão de crédito"))
    if forms.get("acoes_externas") and not owner:
        ind.append((15, "formulário envia dados para outro site: " + forms["acoes_externas"][0][:80]))
    if html and re.search(r"eval\(\s*(?:atob|unescape|decodeURIComponent)\(|document\.write\(\s*unescape\(|"
                          r"String\.fromCharCode\((?:\s*\d+\s*,){20,}", html):
        ind.append((12, "código JavaScript ofuscado"))
    idade = d.get("idade") or {}
    dias = idade.get("dias")
    if dias is not None:
        if dias < 30:
            ind.append((30, f"domínio criado há apenas {dias} dias"))
        elif dias < 180:
            ind.append((12, f"domínio recente ({dias} dias)"))
    tls = d.get("tls") or {}
    if tls.get("idade_dias") is not None and tls["idade_dias"] < 7 and not owner and not platform:
        ind.append((5, f"certificado HTTPS emitido há {tls['idade_dias']} dias"))
    if tls.get("valido") is False:
        ind.append((20, "certificado HTTPS inválido"))
    listed = []
    for key in ("listas", "listas_original"):
        for name, r in (d.get(key) or {}).items():
            if not r:
                continue
            if r.get("url"):
                listed.append(name)
                ind.append((100, f"este link CONSTA na lista {name}"))
            elif r.get("dominio") and r.get("host") and not owner:
                listed.append(name)
                ind.append((80, f"o domínio CONSTA na lista de phishing {name}"))
            elif r.get("host") and not owner and not platform:
                ind.append((25, f"o mesmo site tem {r['host']} outro(s) link(s) na lista {name}"))
    vt = d.get("virustotal") or {}
    if vt.get("malicioso", 0) >= 2:
        ind.append((60, f"VirusTotal: {vt['malicioso']} antivírus marcam como malicioso"))
    elif vt.get("malicioso", 0) == 1 or vt.get("suspeito", 0) >= 2:
        ind.append((20, "VirusTotal: detecções suspeitas"))
    score = sum(w for w, _ in ind)
    positives = []
    if owner and not listed:
        score = max(0, score - 60)
        positives.append(f"domínio oficial de {owner}")
    if dias is not None and dias > 5 * 365 and not listed and not platform:
        score = max(0, score - 10)
        positives.append(f"domínio existe há mais de {dias // 365} anos")
    score = min(100, score)
    d["indicadores"] = sorted(ind, key=lambda x: -x[0])
    d["positivos"] = positives
    d["listado"] = sorted(set(listed))
    d["pontuacao"] = score
    d["nivel"] = "alto" if score >= 60 else ("médio" if score >= 30 else "baixo")
    d["_resumo"] = f"risco {d['nivel']} ({score}/100) — {fhost}"


def exibir(d: dict, c=ui.console) -> None:
    ui.section(c, "Análise de link")
    ui.kv(c, [("Link", d["url"]),
              ("Domínio", d["host_unicode"] if d.get("host_unicode") != d.get("host") else d.get("host")),
              ("Destino final", d["url_final"] if d["url_final"] != d["url"] else None)])
    c.print(Text.assemble(("Risco: ", "chave"), ui.risk_badge(d["nivel"]), ("  ", ""), ui.score_bar(d["pontuacao"])))
    verdict = {"alto": "NÃO ABRA / não digite dados. Forte indício de golpe.",
               "médio": "Cuidado: há sinais suspeitos. Confirme pelo site ou app oficial.",
               "baixo": "Nenhum sinal forte de golpe encontrado (isso não garante segurança)."}[d["nivel"]]
    c.print(Text(verdict, style={"alto": "erro", "médio": "aviso", "baixo": "ok"}[d["nivel"]]))
    if d.get("indicadores"):
        c.print(Text("\nSinais encontrados:", style="chave"))
        for w, t in d["indicadores"]:
            ui.bullet(c, f"{t}  (+{w})", mark="!", mark_style="erro" if w >= 30 else "aviso")
    for p in d.get("positivos", []):
        ui.bullet(c, p, mark="✓", mark_style="ok")
    pag = d.get("pagina") or {}
    chain = pag.get("cadeia") or []
    if len(chain) > 1:
        ui.section(c, "Caminho do link (redirecionamentos)")
        for i, h in enumerate(chain, 1):
            c.print(Text.assemble((f"{i}. ", "dim"), (f"{h['status']} ", "chave"), (h["url"], "link")), overflow="fold")
    if d.get("redir_escondido"):
        ui.kv(c, [("Redireciona (script)", d["redir_escondido"])])
    if d.get("erro_pagina"):
        ui.warn(c, f"Não foi possível abrir a página: {d['erro_pagina']}")
    if pag:
        ui.section(c, "Página de destino")
        forms = pag.get("formularios") or {}
        ui.kv(c, [("HTTP", pag.get("status")), ("Título", pag.get("titulo")), ("Servidor", pag.get("servidor")),
                  ("Formulários", forms.get("formularios")), ("Campos de senha", forms.get("campos_senha")),
                  ("Envia dados para", forms.get("acoes_externas")),
                  ("Tecnologias", [t["nome"] for t in pag.get("tecnologias", [])][:10])])
    if d.get("host_final"):
        idade = d.get("idade") or {}
        tls = d.get("tls") or {}
        ui.section(c, "Domínio e certificado")
        ui.kv(c, [("Domínio registrado", idade.get("dominio")),
                  ("Criado em", f"{fmt_date(idade.get('criado'))} ({idade.get('dias')} dias)" if idade.get("criado")
                   else ("plataforma de hospedagem" if is_platform(d["host_final"]) else "desconhecido")),
                  ("Registrador", idade.get("registrador")),
                  ("Certificado (emissor)", tls.get("emissor")),
                  ("Certificado (idade)", f"{tls['idade_dias']} dias" if tls.get("idade_dias") is not None else None),
                  ("Erro no certificado", tls.get("erro"))])
    listas = d.get("listas")
    if listas:
        ui.section(c, "Listas de phishing/malware")
        for k, v in listas.items():
            if v is None:
                c.print(Text.assemble(("  ? ", "dim"), (k, ""), (": indisponível", "dim")))
            elif v.get("url") or (v.get("dominio") and v.get("host")):
                c.print(Text.assemble(("  ✗ ", "erro"), (k, ""), (": CONSTA", "erro")))
            elif v.get("host"):
                c.print(Text.assemble(("  ! ", "aviso"), (k, ""),
                                      (f": link não listado, mas o site tem {v['host']} outro(s)", "aviso")))
            else:
                c.print(Text.assemble(("  ✓ ", "ok"), (k, ""), (": não consta", "dim")))
    vt = d.get("virustotal")
    if vt and vt.get("encontrado"):
        ui.kv(c, [("VirusTotal", f"{vt['malicioso']} malicioso / {vt['suspeito']} suspeito"),
                  ("Detalhes", vt.get("link"))])
    us = d.get("urlscan")
    if us:
        ui.section(c, "urlscan.io (sandbox)")
        ui.link_line(c, "Resultado", us["resultado"])
        ui.link_line(c, "Print da página (aguarde ~30 s)", us["print"])
    if d.get("host_final"):
        ui.section(c, "Verificar também em")
        for label, url in [("VirusTotal", "https://www.virustotal.com/gui/home/url"),
                           ("urlscan.io", f"https://urlscan.io/search/#{d['host_final']}"),
                           ("Google Safe Browsing",
                            f"https://transparencyreport.google.com/safe-browsing/search?url={d['host_final']}")]:
            ui.link_line(c, label, url)
        ui.dim(c, "Aviso: a análise acessa o link a partir da sua conexão (sem executar scripts).")


def interativo() -> None:
    c = ui.console
    ui.section(c, "Analisar link suspeito")
    ui.dim(c, "Cole o link recebido por SMS, WhatsApp ou e-mail. Ele não será aberto no navegador.")
    alvo = ui.ask("Link")
    try:
        d = coletar(alvo)
    except RuntimeError as e:
        ui.err(c, str(e))
        return
    exibir(d, c)
    report.finish(TOOL, d["url"][:120], d, exibir)

"""Análise de site: cabeçalhos, tecnologias, certificado TLS, rastreadores, redes sociais, robots.txt, favicon."""
from __future__ import annotations

import base64
import codecs
import json
import re
import socket
import ssl
from datetime import datetime, timezone
from html import unescape
from urllib.parse import urljoin, urlsplit

from ..core import net, paths
from ..core.util import clean_text, find_emails, mmh3_32

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS (força HTTPS)",
    "content-security-policy": "CSP (bloqueia scripts maliciosos)",
    "x-frame-options": "X-Frame-Options (anti-clickjacking)",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}

SOCIAL_PATTERNS = [
    ("Instagram", r"instagram\.com/(?!p/|reel/|explore/|accounts/|about/|developer/|legal/)([A-Za-z0-9_.]{2,30})"),
    ("Facebook", r"facebook\.com/(?!sharer|share|dialog|plugins|tr\?|tr/|login|policies|help|events/|groups/)"
                 r"([A-Za-z0-9_.-]{3,80})"),
    ("X/Twitter", r"(?:twitter|x)\.com/(?!intent|share|home|search|i/|hashtag)([A-Za-z0-9_]{2,15})"),
    ("LinkedIn", r"linkedin\.com/((?:in|company|school)/[A-Za-z0-9_%.-]{2,100})"),
    ("YouTube", r"youtube\.com/((?:@|c/|channel/|user/)[A-Za-z0-9_.-]{2,80})"),
    ("TikTok", r"tiktok\.com/(@[A-Za-z0-9_.]{2,30})"),
    ("Telegram", r"(?:t\.me|telegram\.me)/(?!share)([A-Za-z0-9_+]{3,40})"),
    ("WhatsApp", r"(?:wa\.me/|api\.whatsapp\.com/send/?\?phone=|whatsapp\.com/send\?phone=)(\+?\d{8,15})"),
    ("GitHub", r"github\.com/([A-Za-z0-9-]{1,39})(?:[/\"'?#]|$)"),
    ("Pinterest", r"pinterest\.(?:com|com\.br)/([A-Za-z0-9_]{3,30})"),
    ("Threads", r"threads\.(?:net|com)/(@[A-Za-z0-9_.]{2,30})"),
    ("Discord", r"(?:discord\.gg|discord\.com/invite)/([A-Za-z0-9-]{2,40})"),
    ("Twitch", r"twitch\.tv/([A-Za-z0-9_]{3,25})"),
    ("Kwai", r"kwai\.com/(@[A-Za-z0-9_.]{2,40})"),
    ("Spotify", r"open\.spotify\.com/((?:artist|user|show)/[A-Za-z0-9]{5,40})"),
]
SOCIAL_SKIP = {"share", "sharer", "home", "intent", "watch", "embed", "plugins", "login", "signup",
               "privacy", "about", "help", "legal", "terms", "policy", "settings", "explore", "orgs",
               "sponsors", "features", "pricing", "topics", "collections", "marketplace", "apps", "login.php"}

TRACKER_PATTERNS = [
    ("Google Analytics (UA)", r"\b(UA-\d{4,10}-\d{1,4})\b"),
    ("Google Analytics 4", r"\b(G-[A-Z0-9]{8,12})\b"),
    ("Google Tag Manager", r"\b(GTM-[A-Z0-9]{4,9})\b"),
    ("Google Ads", r"\b(AW-\d{8,12})\b"),
    ("Google AdSense", r"\b(ca-pub-\d{10,20}|pub-\d{14,20})\b"),
    ("Meta Pixel", r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]"),
    ("TikTok Pixel", r"ttq\.load\(\s*['\"]([A-Z0-9]{15,25})['\"]"),
    ("Hotjar", r"hjid\s*[:=]\s*(\d{5,10})"),
    ("Microsoft Clarity", r"clarity\.ms/tag/([a-z0-9]{8,12})"),
    ("Yandex Metrica", r"ym\(\s*(\d{6,10})\s*,\s*['\"]init"),
]

_tech_db = None


def _tech() -> dict:
    global _tech_db
    if _tech_db is None:
        try:
            with open(paths.PKG_DATA / "tech.json", encoding="utf-8") as f:
                _tech_db = {k: v for k, v in json.load(f).items() if not k.startswith("_")}
        except (OSError, ValueError):
            _tech_db = {}
    return _tech_db


def fetch(url: str, max_bytes: int = 1_500_000, max_hops: int = 12, timeout: float = 15) -> dict:
    """Baixa a página seguindo redirecionamentos manualmente (registra cada salto)."""
    chain = []
    current = url
    r = None
    for _ in range(max_hops):
        r = net.get(current, ua="browser", allow_redirects=False, stream=True, timeout=timeout, kind="scan")
        loc = r.headers.get("Location")
        chain.append({"url": current, "status": r.status_code, "location": loc})
        if r.is_redirect and loc:
            r.close()
            current = urljoin(current, loc)
            continue
        break
    body = net.read_limited(r, max_bytes) if r is not None else b""
    try:
        cookies = r.raw.headers.getlist("Set-Cookie")
    except AttributeError:
        cookies = [v for k, v in r.headers.items() if k.lower() == "set-cookie"]
    return {
        "url_final": current,
        "status": r.status_code,
        "headers": {k.lower(): v for k, v in r.headers.items()},
        "set_cookies": cookies,
        "html": net.decode_body(body, r),
        "tamanho": len(body),
        "cadeia": chain,
    }


def title_of(html: str) -> str | None:
    m = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.I | re.S)
    return clean_text(m.group(1), 160) if m else None


def meta_of(html: str, name: str) -> str | None:
    pats = [rf'<meta[^>]+(?:name|property)=["\']{re.escape(name)}["\'][^>]+content=["\']([^"\']*)["\']',
            rf'<meta[^>]+content=["\']([^"\']*)["\'][^>]+(?:name|property)=["\']{re.escape(name)}["\']']
    for p in pats:
        m = re.search(p, html or "", re.I)
        if m:
            return clean_text(m.group(1), 200)
    return None


def detect_tech(headers: dict, cookies: list[str], html: str) -> list[dict]:
    found = []
    cookie_names = [c.split("=", 1)[0].strip() for c in cookies]
    gen = meta_of(html, "generator") or ""
    for name, sig in _tech().items():
        version = None
        hit = False
        for hname, rx in (sig.get("headers") or {}).items():
            for k, v in headers.items():
                if k.startswith(hname.lower()):
                    m = re.search(rx, v, re.I)
                    if m:
                        hit = True
                        if m.groups() and m.group(1):
                            version = m.group(1)
        for rx in sig.get("cookies") or []:
            if any(re.search(rx, cn, re.I) for cn in cookie_names):
                hit = True
        for rx in sig.get("html") or []:
            m = re.search(rx, html, re.I)
            if m:
                hit = True
                if m.groups() and m.group(1) and not version:
                    version = m.group(1)
        if sig.get("meta_generator") and gen:
            m = re.search(sig["meta_generator"], gen, re.I)
            if m:
                hit = True
                if m.groups() and m.group(1):
                    version = m.group(1)
        if hit:
            found.append({"nome": name, "categoria": sig.get("cat", ""), "versao": version})
    return sorted(found, key=lambda x: (x["categoria"], x["nome"]))


def find_socials(html: str) -> dict:
    out: dict = {}
    for name, rx in SOCIAL_PATTERNS:
        for m in re.finditer(rx, html or "", re.I):
            val = m.group(1).strip("/").rstrip(".")
            if val.lower() in SOCIAL_SKIP or len(val) < 2:
                continue
            out.setdefault(name, [])
            if val not in out[name]:
                out[name].append(val)
    return {k: v[:6] for k, v in out.items()}


def find_trackers(html: str) -> list[dict]:
    out, seen = [], set()
    for name, rx in TRACKER_PATTERNS:
        for m in re.finditer(rx, html or ""):
            val = m.group(1)
            if val in seen:
                continue
            seen.add(val)
            out.append({"tipo": name, "id": val})
    return out


def find_phones(html: str) -> list[str]:
    out = []
    for m in re.finditer(r'href=["\']tel:([+\d\s().-]{8,25})["\']', html or "", re.I):
        v = re.sub(r"[^\d+]", "", m.group(1))
        if v and v not in out:
            out.append(v)
    return out[:10]


def security_headers(headers: dict) -> dict:
    present = {v: (k in headers) for k, v in SECURITY_HEADERS.items()}
    leaks = []
    for h in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        v = headers.get(h)
        if v and re.search(r"\d", v):
            leaks.append(f"{h}: {v}")
    return {"presentes": present, "nota": sum(present.values()), "max": len(present), "versoes_expostas": leaks}


def cookie_flags(cookies: list[str]) -> list[dict]:
    out = []
    for c in cookies[:20]:
        name = c.split("=", 1)[0].strip()
        low = c.lower()
        out.append({"nome": name, "secure": "secure" in low, "httponly": "httponly" in low,
                    "samesite": (re.search(r"samesite=(\w+)", low) or [None, None])[1]})
    return out


def forms_info(html: str, page_url: str) -> dict:
    forms = re.findall(r"<form\b[^>]*>", html or "", re.I)
    actions = []
    host = urlsplit(page_url).hostname or ""
    external = []
    for f in forms:
        m = re.search(r'action=["\']([^"\']*)["\']', f, re.I)
        if m:
            act = urljoin(page_url, unescape(m.group(1)))
            actions.append(act)
            h = urlsplit(act).hostname or ""
            if h and h != host:
                external.append(act)
    return {
        "formularios": len(forms),
        "campos_senha": len(re.findall(r"<input\b[^>]*type=[\"']?password", html or "", re.I)),
        "acoes": actions[:10],
        "acoes_externas": external[:10],
        "iframes": len(re.findall(r"<iframe\b", html or "", re.I)),
    }


def tls_info(host: str, port: int = 443, timeout: float = 8) -> dict:
    """Certificado TLS do site (emissor, validade, nomes cobertos)."""
    out: dict = {"host": host}
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                out["protocolo"] = ssock.version()
                out["cifra"] = (ssock.cipher() or [None])[0]
        out["valido"] = True
    except ssl.SSLCertVerificationError as e:
        out["valido"] = False
        out["erro"] = f"certificado inválido: {getattr(e, 'verify_message', None) or str(e)[:120]}"
        return out
    except (OSError, ssl.SSLError) as e:
        out["erro"] = f"não foi possível conectar na porta {port}: {str(e)[:100]}"
        return out

    def name_of(seq):
        d = {}
        for rdn in seq or ():
            for k, v in rdn:
                d[k] = v
        return d
    subj, iss = name_of(cert.get("subject")), name_of(cert.get("issuer"))
    out["comum"] = subj.get("commonName")
    out["organizacao"] = subj.get("organizationName")
    out["emissor"] = iss.get("organizationName") or iss.get("commonName")
    out["emissor_cn"] = iss.get("commonName")
    out["sans"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    try:
        nb = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        na = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        out["emitido"] = nb.isoformat()
        out["expira"] = na.isoformat()
        out["dias_restantes"] = (na - now).days
        out["idade_dias"] = (now - nb).days
    except (KeyError, ValueError):
        pass
    return out


def robots(base_url: str) -> dict | None:
    try:
        r = net.get(urljoin(base_url, "/robots.txt"), ua="browser", timeout=10, kind="scan")
    except net.NetError:
        return None
    ctype = r.headers.get("Content-Type", "")
    if r.status_code != 200 or "html" in ctype.lower() or "<html" in r.text[:500].lower():
        return None
    dis, sitemaps = [], []
    for line in r.text.splitlines()[:2000]:
        line = line.split("#", 1)[0].strip()
        if line.lower().startswith("disallow:"):
            p = line.split(":", 1)[1].strip()
            if p and p != "/" and p not in dis:
                dis.append(p)
        elif line.lower().startswith("sitemap:"):
            sitemaps.append(line.split(":", 1)[1].strip())
    return {"bloqueados": dis[:40], "total_bloqueados": len(dis), "sitemaps": sitemaps[:10]}


def security_txt(base_url: str) -> list[str] | None:
    for path in ("/.well-known/security.txt", "/security.txt"):
        try:
            r = net.get(urljoin(base_url, path), ua="browser", timeout=10, kind="scan")
        except net.NetError:
            return None
        if r.status_code == 200 and "contact:" in r.text.lower() and "<html" not in r.text[:300].lower():
            return [ln.strip() for ln in r.text.splitlines()
                    if ln.lower().startswith(("contact:", "policy:", "expires:", "hiring:", "acknowledgments:"))][:10]
    return None


def favicon(base_url: str, html: str) -> dict | None:
    href = None
    m = re.search(r'<link[^>]+rel=["\'][^"\']*icon[^"\']*["\'][^>]*>', html or "", re.I)
    if m:
        h = re.search(r'href=["\']([^"\']+)["\']', m.group(0), re.I)
        if h:
            href = urljoin(base_url, unescape(h.group(1)))
    for url in [u for u in (href, urljoin(base_url, "/favicon.ico")) if u]:
        if url.startswith("data:"):
            continue
        try:
            r = net.get(url, ua="browser", timeout=10, kind="scan", stream=True)
        except net.NetError:
            continue
        if r.status_code != 200:
            r.close()
            continue
        data = net.read_limited(r, 2_000_000)
        if not data or data[:15].lower().startswith((b"<!doctype", b"<html")):
            continue
        h = mmh3_32(codecs.encode(data, "base64"))
        q = base64.b64encode(f'icon_hash="{h}"'.encode()).decode()
        return {"url": url, "hash": h,
                "shodan": f"https://www.shodan.io/search?query=http.favicon.hash%3A{h}",
                "fofa": f"https://fofa.info/result?qbase64={q}"}
    return None


def analyze(url: str, deep: bool = True) -> dict:
    """Análise completa de uma página (usada pelos módulos Domínio e Link)."""
    page = fetch(url)
    html = page["html"]
    out = {
        "url_final": page["url_final"],
        "status": page["status"],
        "cadeia": page["cadeia"],
        "titulo": title_of(html),
        "descricao": meta_of(html, "description") or meta_of(html, "og:description"),
        "gerador": meta_of(html, "generator"),
        "servidor": page["headers"].get("server"),
        "powered_by": page["headers"].get("x-powered-by"),
        "tecnologias": detect_tech(page["headers"], page["set_cookies"], html),
        "seguranca": security_headers(page["headers"]),
        "cookies": cookie_flags(page["set_cookies"]),
        "emails": find_emails(html)[:15],
        "telefones": find_phones(html),
        "redes_sociais": find_socials(html),
        "rastreadores": find_trackers(html),
        "formularios": forms_info(html, page["url_final"]),
        "tamanho": page["tamanho"],
        "_html": html,
    }
    if deep:
        base = page["url_final"]
        out["robots"] = robots(base)
        out["security_txt"] = security_txt(base)
        out["favicon"] = favicon(base, html)
    return out

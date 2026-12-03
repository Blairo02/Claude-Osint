"""Verifica se um username existe em um site (motor compatível com WhatsMyName e Sherlock)."""
from __future__ import annotations

import json
import random
import re
import string
import time
from dataclasses import dataclass
from urllib.parse import quote, quote_plus

import requests

from ..core import net
from .sites import Site

FOUND = "encontrado"
NOT_FOUND = "nao_encontrado"
UNCERTAIN = "inconclusivo"
BLOCKED = "bloqueado"
ERROR = "erro"
SKIPPED = "ignorado"
FALSE_POSITIVE = "falso_positivo"

LIMIT_BODY = 900_000
HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")

# páginas de bloqueio/anti-robô (Cloudflare, AWS WAF, PerimeterX, DataDome, DDoS-Guard, Incapsula...)
WAF_MARKERS = [
    b"challenge-platform", b"cf-browser-verification", b"<title>Just a moment...</title>",
    b"Attention Required! | Cloudflare", b"_cf_chl_opt", b'<span id="challenge-error-text">',
    b"AwsWafIntegration", b"perimeterxIdentifiers", b"_pxCaptcha", b"px-captcha",
    b"captcha-delivery.com", b"geo.captcha-delivery", b"ddos-guard", b"DDoS-Guard",
    b"Request unsuccessful. Incapsula", b"_Incapsula_Resource", b"sucuri_cloudproxy",
    b"Pardon Our Interruption", b"/cdn-cgi/challenge-platform", b"verify you are human",
    b"Verify you are human", b"are you a robot", b"Are you a robot",
]


@dataclass
class Hit:
    site: Site
    status: str
    url: str
    http: int | None = None
    detail: str = ""
    elapsed: float = 0.0


def random_username(length: int = 12) -> str:
    return random.choice("qxzj") + "".join(random.choices(string.ascii_lowercase, k=length - 1))


def _prepare_user(site: Site, user: str) -> str | None:
    u = user
    if site.strip:
        u = "".join(ch for ch in u if ch not in site.strip)
    if not u:
        return None
    if site.regex:
        try:
            if not re.search(site.regex, u):
                return None
        except re.error:
            pass
    return u


def _in_host(url: str) -> bool:
    idx = url.find("{u}")
    if idx < 0:
        return False
    start = url.find("://")
    start = start + 3 if start >= 0 else 0
    end = url.find("/", start)
    end = len(url) if end < 0 else end
    return start <= idx < end


def _fill(url: str, u: str) -> str | None:
    if _in_host(url):
        if not HOST_LABEL.match(u):
            return None
        return url.replace("{u}", u.lower())
    return url.replace("{u}", quote(u, safe="@._-~"))


def profile_url(site: Site, user: str) -> str:
    u = _prepare_user(site, user) or user
    return _fill(site.profile_url, u) or site.profile_url.replace("{u}", user)


def build_request(site: Site, user: str):
    u = _prepare_user(site, user)
    if u is None:
        return None
    url = _fill(site.check_url, u)
    if url is None:
        return None
    kw = {"allow_redirects": site.follow}
    if site.body is not None:
        b = site.body
        if b.lstrip().startswith(("{", "[")):
            kw["data"] = b.replace("{u}", json.dumps(u)[1:-1]).encode("utf-8")
        else:
            kw["data"] = b.replace("{u}", quote_plus(u))
    elif site.json_body is not None:
        from .sites import _deep_replace
        kw["json"] = _deep_replace(site.json_body, "{u}", u)
    return site.method, url, kw


def _read(resp: requests.Response, want: list[bytes], limit: int, stop) -> tuple[bytes, set]:
    buf = bytearray()
    found: set = set()
    maxlen = max((len(p) for p in want), default=1)
    try:
        for chunk in resp.iter_content(16384):
            if not chunk:
                continue
            start = max(0, len(buf) - maxlen + 1)
            buf += chunk
            if want:
                window = bytes(buf[start:])
                for p in want:
                    if p not in found and p in window:
                        found.add(p)
            if stop(found) or len(buf) >= limit:
                break
    except (requests.RequestException, OSError):
        pass
    return bytes(buf), found


def is_waf(body: bytes) -> bool:
    return any(m in body for m in WAF_MARKERS)


def check(site: Site, user: str, timeout: float = 12) -> Hit:
    shown = profile_url(site, user)
    req = build_request(site, user)
    if req is None:
        return Hit(site, SKIPPED, shown, None, "username não permitido neste site")
    method, url, kw = req
    t0 = time.monotonic()
    try:
        r = net.request(method, url, kind="scan", ua="browser", headers=site.headers or None,
                        timeout=(min(7.0, timeout), timeout), stream=True, **kw)
    except net.NetError as e:
        return Hit(site, ERROR, shown, None, str(e), time.monotonic() - t0)
    try:
        status = r.status_code
        result, detail = _decide(site, r, status, method, url, kw, timeout)
    finally:
        r.close()
    return Hit(site, result, shown, status, detail, time.monotonic() - t0)


def _decide(site: Site, r, status: int, method: str, url: str, kw: dict, timeout: float):
    if status == 429:
        return BLOCKED, "limite de consultas do site (HTTP 429)"
    if site.mode == "wmn":
        return _decide_wmn(site, r, status)
    if site.mode == "status":
        if status in site.error_codes:
            return NOT_FOUND, f"HTTP {status}"
        if status == 405 and method == "HEAD":
            try:
                r2 = net.request("GET", url, kind="scan", ua="browser", headers=site.headers or None,
                                 timeout=(min(7.0, timeout), timeout), stream=True, **kw)
            except net.NetError as e:
                return ERROR, str(e)
            try:
                return _decide(site, r2, r2.status_code, "GET", url, kw, timeout)
            finally:
                r2.close()
        if status in (403, 503) or status >= 500:
            return BLOCKED, f"HTTP {status}"
        if 200 <= status < 300:
            if method != "HEAD":
                body, _ = _read(r, [], 65536, lambda f: False)
                if is_waf(body):
                    return BLOCKED, "página anti-robô"
            return FOUND, f"HTTP {status}"
        return NOT_FOUND, f"HTTP {status}"
    if site.mode == "redirect":
        if 200 <= status < 300:
            body, _ = _read(r, [], 65536, lambda f: False)
            if is_waf(body):
                return BLOCKED, "página anti-robô"
            return FOUND, f"HTTP {status}"
        if status in (403, 503) or status >= 500:
            return BLOCKED, f"HTTP {status}"
        return NOT_FOUND, f"HTTP {status}"
    if site.mode == "message":
        msgs = [m.encode("utf-8") for m in site.error_msgs if m]
        body, found = _read(r, msgs, LIMIT_BODY, lambda f: bool(f))
        if found:
            return NOT_FOUND, "mensagem de 'não existe' na página"
        if is_waf(body):
            return BLOCKED, "página anti-robô"
        if status in (404, 410):
            return NOT_FOUND, f"HTTP {status}"
        if status in (401, 403) or status >= 500:
            return BLOCKED, f"HTTP {status}"
        return FOUND, f"HTTP {status}"
    return UNCERTAIN, "modo desconhecido"


def _decide_wmn(site: Site, r, status: int):
    e_ok = status in site.e_code
    m_ok = status in site.m_code
    e_pat = site.e_string.encode("utf-8") if site.e_string else b""
    m_pat = site.m_string.encode("utf-8") if site.m_string else b""
    if not e_ok and not m_ok:
        body, _ = _read(r, [], 65536, lambda f: False)
        if is_waf(body) or status in (403, 503):
            return BLOCKED, f"HTTP {status}"
        return UNCERTAIN, f"resposta inesperada (HTTP {status})"
    if e_ok and not e_pat:
        return FOUND, f"HTTP {status}"
    want = []
    if e_ok:
        want.append(e_pat)
    if m_ok and m_pat:
        want.append(m_pat)
    if e_ok:
        def stop(f):
            return e_pat in f
    else:
        def stop(f):
            return (not m_pat) or (m_pat in f)
    body, found = _read(r, want, LIMIT_BODY, stop)
    if e_ok and e_pat in found:
        return FOUND, f"HTTP {status}"
    if m_ok and (not m_pat or m_pat in found):
        return NOT_FOUND, f"HTTP {status}"
    if is_waf(body):
        return BLOCKED, "página anti-robô"
    return UNCERTAIN, f"conteúdo inesperado (HTTP {status})"

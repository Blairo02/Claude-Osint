"""Camada de rede: sessões HTTP com pool de conexões, retentativas e erros em português."""
from __future__ import annotations

import http.cookiejar
import random
import threading

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .. import REPO_URL, __version__
from .config import cfg

APP_UA = f"Claude-Osint/{__version__} (+{REPO_URL})"

BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/142.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/142.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/142.0.0.0 Safari/537.36",
]

BROWSER_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9,pt-BR;q=0.8",
    "Accept-Encoding": "gzip, deflate",
    "Upgrade-Insecure-Requests": "1",
}


class NetError(Exception):
    """Erro de rede já traduzido para uma mensagem amigável."""

    def __init__(self, msg: str, status: int | None = None):
        super().__init__(msg)
        self.status = status


_lock = threading.Lock()
_sessions: dict[str, requests.Session] = {}


def _new_session(kind: str) -> requests.Session:
    s = requests.Session()
    # nenhum cookie é guardado entre consultas (privacidade e respostas consistentes)
    s.cookies.set_policy(http.cookiejar.DefaultCookiePolicy(allowed_domains=[]))
    if kind == "api":
        retry = Retry(total=2, connect=2, read=1, status=1, backoff_factor=0.7,
                      status_forcelist=(500, 502, 503, 504),
                      allowed_methods=frozenset({"GET", "HEAD", "POST"}),
                      raise_on_status=False, respect_retry_after_header=False)
    else:  # "scan": verificação de sites, sem retentativa (velocidade)
        retry = Retry(total=0, connect=0, read=0, redirect=10, status=0, raise_on_status=False)
    pool = max(16, int(cfg.get("threads", 32) or 32) + 8)
    adapter = HTTPAdapter(pool_connections=pool, pool_maxsize=pool, max_retries=retry)
    s.mount("http://", adapter)
    s.mount("https://", adapter)
    return s


def session(kind: str = "api") -> requests.Session:
    with _lock:
        if kind not in _sessions:
            _sessions[kind] = _new_session(kind)
        return _sessions[kind]


def friendly(exc: BaseException) -> str:
    e = requests.exceptions
    text = str(exc)
    if isinstance(exc, e.SSLError):
        return "erro de certificado SSL/TLS"
    if isinstance(exc, (e.ConnectTimeout, e.ReadTimeout, e.Timeout)):
        return "tempo esgotado"
    if isinstance(exc, e.ProxyError):
        return "bloqueado pela rede/proxy"
    if isinstance(exc, e.TooManyRedirects):
        return "redirecionamentos demais"
    if isinstance(exc, e.ConnectionError):
        low = text.lower()
        if "name or service not known" in low or "nodename nor servname" in low or \
                "name resolution" in low or "getaddrinfo" in low or "no address associated" in low:
            return "domínio não encontrado (DNS)"
        if "refused" in low:
            return "conexão recusada"
        if "reset" in low:
            return "conexão interrompida"
        return "sem conexão ou site fora do ar"
    if isinstance(exc, e.InvalidURL) or isinstance(exc, e.MissingSchema):
        return "endereço inválido"
    return text[:150] or exc.__class__.__name__


def browser_ua() -> str:
    return random.choice(BROWSER_UAS)


def request(method: str, url: str, *, kind: str = "api", ua: str = "app", headers: dict | None = None,
            timeout=None, **kw) -> requests.Response:
    h = {"User-Agent": APP_UA}
    if ua == "browser":
        h = {"User-Agent": browser_ua(), **BROWSER_HEADERS}
    if headers:
        h.update(headers)
    t = timeout if timeout is not None else float(cfg.get("timeout", 12) or 12)
    if not isinstance(t, tuple):
        t = (min(7.0, float(t)), float(t))
    try:
        return session(kind).request(method, url, headers=h, timeout=t, **kw)
    except requests.RequestException as exc:
        raise NetError(friendly(exc)) from exc


def get(url: str, **kw) -> requests.Response:
    return request("GET", url, **kw)


def post(url: str, **kw) -> requests.Response:
    return request("POST", url, **kw)


def _http_error(status: int) -> str:
    return {
        400: "requisição inválida (HTTP 400)",
        401: "acesso negado: precisa de chave de API (HTTP 401)",
        403: "acesso bloqueado pelo serviço (HTTP 403)",
        404: "não encontrado (HTTP 404)",
        429: "limite de consultas atingido, tente mais tarde (HTTP 429)",
        500: "erro no serviço (HTTP 500)",
        502: "serviço indisponível (HTTP 502)",
        503: "serviço indisponível (HTTP 503)",
        504: "serviço demorou demais (HTTP 504)",
    }.get(status, f"HTTP {status}")


def fetch_json(url: str, ok=(200,), **kw):
    """Retorna (status, json). Lança NetError se o status não estiver em `ok`."""
    r = get(url, **kw)
    if r.status_code not in ok:
        raise NetError(_http_error(r.status_code), r.status_code)
    try:
        return r.status_code, r.json()
    except ValueError:
        if r.status_code == 200:
            raise NetError("resposta inválida do serviço (não é JSON)", r.status_code)
        return r.status_code, None


def get_json(url: str, **kw):
    return fetch_json(url, **kw)[1]


def post_json(url: str, ok=(200,), **kw):
    r = post(url, **kw)
    if r.status_code not in ok:
        raise NetError(_http_error(r.status_code), r.status_code)
    try:
        return r.json()
    except ValueError:
        raise NetError("resposta inválida do serviço (não é JSON)", r.status_code)


def get_text(url: str, ok=(200,), **kw) -> str:
    r = get(url, **kw)
    if r.status_code not in ok:
        raise NetError(_http_error(r.status_code), r.status_code)
    return r.text


def read_limited(resp: requests.Response, limit: int = 1_500_000) -> bytes:
    """Lê no máximo `limit` bytes do corpo (já descomprimido) e fecha a conexão."""
    chunks, total = [], 0
    try:
        for chunk in resp.iter_content(32768):
            if not chunk:
                continue
            chunks.append(chunk)
            total += len(chunk)
            if total >= limit:
                break
    except requests.RequestException:
        pass
    finally:
        resp.close()
    return b"".join(chunks)[:limit]


def decode_body(body: bytes, resp: requests.Response | None = None) -> str:
    enc = None
    if resp is not None:
        ctype = resp.headers.get("Content-Type", "")
        if "charset=" in ctype.lower():
            enc = ctype.lower().split("charset=")[-1].split(";")[0].strip().strip('"')
    if not enc:
        head = body[:3000].lower()
        idx = head.find(b"charset=")
        if idx != -1:
            enc = head[idx + 8: idx + 40].strip(b"\"' ").split(b'"')[0].split(b"'")[0]
            enc = enc.split(b";")[0].split(b" ")[0].split(b">")[0].split(b"/")[0].decode("ascii", "ignore")
    for e in (enc, "utf-8"):
        if not e:
            continue
        try:
            return body.decode(e, errors="replace")
        except LookupError:
            continue
    return body.decode("utf-8", errors="replace")

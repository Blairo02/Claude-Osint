"""Carrega e unifica as bases de sites (WhatsMyName + Sherlock + lista própria) para a busca de username."""
from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..core import bases, paths, psl

CALIB_FILE_NAME = "calibracao.json"

CATEGORIAS = {
    "social": "Redes sociais", "gaming": "Jogos", "tech": "Tecnologia", "hobby": "Hobbies",
    "coding": "Programação", "misc": "Outros", "finance": "Finanças", "business": "Negócios",
    "music": "Música", "shopping": "Compras", "images": "Imagens e fotos", "blog": "Blogs",
    "art": "Arte e design", "dating": "Relacionamentos", "video": "Vídeo", "political": "Política",
    "news": "Notícias", "archived": "Arquivados", "health": "Saúde", "search": "Busca",
    "xx nsfw xx": "Adulto (+18)", "nsfw": "Adulto (+18)",
}

# plataformas mais usadas (modo rápido). Comparado com o domínio registrável do perfil.
POPULARES = {
    "instagram.com", "tiktok.com", "x.com", "twitter.com", "facebook.com", "youtube.com", "twitch.tv",
    "twitchtracker.com", "kick.com", "reddit.com", "pinterest.com", "linkedin.com", "github.com",
    "gitlab.com", "t.me", "discord.com", "steamcommunity.com", "spotify.com", "soundcloud.com",
    "tumblr.com", "medium.com", "linktr.ee", "threads.net", "threads.com", "bsky.app", "mastodon.social",
    "snapchat.com", "vk.com", "flickr.com", "vimeo.com", "dailymotion.com", "deviantart.com",
    "behance.net", "dribbble.com", "wattpad.com", "letterboxd.com", "last.fm", "chess.com",
    "lichess.org", "roblox.com", "xboxgamertag.com", "psnprofiles.com", "patreon.com", "ko-fi.com",
    "buymeacoffee.com", "about.me", "gravatar.com", "keybase.io", "hackerone.com", "tryhackme.com",
    "leetcode.com", "codepen.io", "replit.com", "kaggle.com", "npmjs.com", "pypi.org", "docker.com",
    "quora.com", "slideshare.net", "scribd.com", "imgur.com", "giphy.com", "unsplash.com",
    "myanimelist.net", "anilist.co", "duolingo.com", "strava.com", "kwai.com", "trello.com",
    "itch.io", "gumroad.com", "substack.com", "blogspot.com", "wordpress.com", "fandom.com",
    "speedrun.com", "pastebin.com", "tellonym.me", "ok.ru", "telegram.me", "mojang.com", "namemc.com",
    "huggingface.co", "dev.to", "ycombinator.com", "codeberg.org", "bitbucket.org", "hackthebox.com",
    "mercadolivre.com.br", "filmow.com", "beacons.ai", "bio.link", "carrd.co", "tripadvisor.com",
    "etsy.com", "ebay.com", "wikipedia.org", "wikimedia.org", "archive.org", "cash.app", "venmo.com",
    "paypal.me", "fiverr.com", "freelancer.com", "upwork.com", "99freelas.com.br", "workana.com",
}


@dataclass
class Site:
    name: str
    check_url: str
    profile_url: str
    category: str
    source: str                     # local | wmn | sherlock
    mode: str                       # wmn | status | message | redirect
    method: str = "GET"
    body: str | None = None         # corpo em texto com {u}
    json_body: object = None        # corpo JSON com {u}
    headers: dict = field(default_factory=dict)
    follow: bool = True
    e_code: tuple = ()
    e_string: str = ""
    m_code: tuple = ()
    m_string: str = ""
    error_codes: tuple = ()
    error_msgs: tuple = ()
    regex: str | None = None
    strip: str = ""
    nsfw: bool = False
    known: tuple = ()
    protection: tuple = ()

    @property
    def key(self) -> str:
        return f"{self.source}:{self.name}"

    @property
    def category_pt(self) -> str:
        return CATEGORIAS.get(self.category.lower(), self.category.capitalize() or "Outros")

    @property
    def dedupe_key(self) -> str:
        return url_key(self.profile_url)

    @property
    def domain(self) -> str:
        host = (urlsplit(self.profile_url.replace("{u}", "usuario")).hostname or "").lower()
        try:
            return psl.registered_domain(host)
        except Exception:  # noqa: BLE001
            return host


def url_key(url: str) -> str:
    try:
        parts = urlsplit(url.replace("{u}", "QQUSERQQ"))
    except ValueError:
        return url
    host = (parts.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    path = parts.path.rstrip("/").lower()
    key = host + path
    if "qquserqq" in parts.query.lower():
        key += "?" + parts.query.lower()
    return key.replace("qquserqq", "*")


def _as_tuple_int(v) -> tuple:
    if v is None or v == "":
        return ()
    if isinstance(v, (list, tuple)):
        return tuple(int(x) for x in v if str(x).lstrip("-").isdigit())
    try:
        return (int(v),)
    except (TypeError, ValueError):
        return ()


def _as_tuple_str(v) -> tuple:
    if v is None:
        return ()
    if isinstance(v, str):
        return (v,)
    return tuple(str(x) for x in v if x)


def _deep_replace(obj, old: str, new: str):
    if isinstance(obj, str):
        return obj.replace(old, new)
    if isinstance(obj, list):
        return [_deep_replace(x, old, new) for x in obj]
    if isinstance(obj, dict):
        return {k: _deep_replace(v, old, new) for k, v in obj.items()}
    return obj


def _load_json(p) -> object | None:
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def load_local() -> list[Site]:
    data = _load_json(paths.PKG_DATA / "sites_local.json") or {}
    out = []
    for s in data.get("sites", []):
        try:
            cat = s.get("cat", "misc")
            out.append(Site(
                name=s["name"], check_url=s["check"], profile_url=s.get("url") or s["check"],
                category=cat, source="local", mode="wmn",
                method=s.get("method", "POST" if (s.get("body") or s.get("json")) else "GET"),
                body=s.get("body"), json_body=s.get("json"), headers=s.get("headers") or {},
                follow=bool(s.get("follow", False)),
                e_code=_as_tuple_int(s.get("e_code", 200)), e_string=s.get("e_string", ""),
                m_code=_as_tuple_int(s.get("m_code", 404)), m_string=s.get("m_string", ""),
                regex=s.get("regex"), strip=s.get("strip", ""), nsfw="nsfw" in cat.lower(),
                known=_as_tuple_str(s.get("known"))))
        except (KeyError, TypeError):
            continue
    return out


def load_wmn() -> list[Site]:
    data = _load_json(bases.path("wmn")) or {}
    out = []
    for s in data.get("sites", []) if isinstance(data, dict) else []:
        try:
            if s.get("valid") is False:
                continue
            cat = str(s.get("cat", "misc"))
            check = s["uri_check"].replace("{account}", "{u}")
            pretty = (s.get("uri_pretty") or s["uri_check"]).replace("{account}", "{u}")
            body = s.get("post_body")
            out.append(Site(
                name=s["name"], check_url=check, profile_url=pretty, category=cat, source="wmn", mode="wmn",
                method="POST" if body else "GET",
                body=body.replace("{account}", "{u}") if body else None,
                headers=s.get("headers") or {}, follow=False,
                e_code=_as_tuple_int(s.get("e_code")), e_string=s.get("e_string") or "",
                m_code=_as_tuple_int(s.get("m_code")), m_string=s.get("m_string") or "",
                strip=s.get("strip_bad_char") or "", nsfw="nsfw" in cat.lower(),
                known=_as_tuple_str(s.get("known")), protection=_as_tuple_str(s.get("protection"))))
        except (KeyError, TypeError, AttributeError):
            continue
    return out


def load_sherlock() -> list[Site]:
    data = _load_json(bases.path("sherlock")) or {}
    out = []
    if not isinstance(data, dict):
        return out
    modes = {"status_code": "status", "message": "message", "response_url": "redirect"}
    for name, v in data.items():
        if not isinstance(v, dict) or "url" not in v:
            continue
        try:
            et = v.get("errorType")
            if isinstance(et, list):
                et = "message" if "message" in et and v.get("errorMsg") else et[0]
            mode = modes.get(et)
            if not mode:
                continue
            url = v["url"].replace("{}", "{u}")
            probe = (v.get("urlProbe") or v["url"]).replace("{}", "{u}")
            method = (v.get("request_method") or ("HEAD" if mode == "status" else "GET")).upper()
            payload = v.get("request_payload")
            out.append(Site(
                name=name, check_url=probe, profile_url=url,
                category="nsfw" if v.get("isNSFW") else "misc", source="sherlock", mode=mode,
                method=method, json_body=_deep_replace(payload, "{}", "{u}") if payload else None,
                headers=v.get("headers") or {}, follow=(mode != "redirect"),
                error_codes=_as_tuple_int(v.get("errorCode")), error_msgs=_as_tuple_str(v.get("errorMsg")),
                regex=v.get("regexCheck"), nsfw=bool(v.get("isNSFW")),
                known=_as_tuple_str(v.get("username_claimed"))))
        except (KeyError, TypeError, AttributeError):
            continue
    return out


def load_all(include_nsfw: bool = False, quick: bool = False, use_calibration: bool = True,
             download_missing: bool = True) -> tuple[list[Site], dict]:
    """Retorna (sites, info) já sem duplicatas."""
    if download_missing:
        bases.ensure("wmn", max_age_days=30)
        bases.ensure("sherlock", max_age_days=30)
    groups = [("local", load_local()), ("wmn", load_wmn()), ("sherlock", load_sherlock())]
    seen_keys, seen_names = set(), set()
    calib = load_calibration() if use_calibration else {}
    bad = {k for k, v in calib.get("sites", {}).items() if v.get("status") in ("falso_positivo", "falha", "morto")}
    info = {"por_base": {}, "descartados_calibracao": 0, "duplicados": 0}
    sites: list[Site] = []
    for src, lst in groups:
        info["por_base"][src] = len(lst)
        for s in lst:
            nk = re.sub(r"[^a-z0-9]", "", s.name.lower())
            dk = s.dedupe_key
            if dk in seen_keys or (nk and nk in seen_names):
                info["duplicados"] += 1
                continue
            seen_keys.add(dk)
            if nk:
                seen_names.add(nk)
            if s.nsfw and not include_nsfw:
                continue
            if s.key in bad:
                info["descartados_calibracao"] += 1
                continue
            if quick and s.domain not in POPULARES:
                continue
            sites.append(s)
    info["total"] = len(sites)
    return sites, info


# ---------------------------------------------------------------- calibração (aprendizado local)

def _calib_path():
    return paths.BASES_DIR / CALIB_FILE_NAME


def load_calibration() -> dict:
    data = _load_json(_calib_path())
    return data if isinstance(data, dict) and isinstance(data.get("sites"), dict) else {"sites": {}}


def save_calibration(update: dict, replace: bool = False) -> None:
    """update: {site_key: {'status': ..., 'motivo': ...}}"""
    paths.ensure_dirs()
    data = {"sites": {}} if replace else load_calibration()
    now = time.strftime("%Y-%m-%d %H:%M")
    for k, v in update.items():
        v = dict(v)
        v["quando"] = now
        data["sites"][k] = v
    data["atualizado"] = now
    tmp = _calib_path().with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, _calib_path())


def clear_calibration() -> None:
    try:
        _calib_path().unlink()
    except OSError:
        pass

"""Coleta dados públicos extras dos perfis encontrados (APIs públicas das plataformas)."""
from __future__ import annotations

import html
import json
import re
from urllib.parse import quote

from ..core import net
from ..core.config import cfg
from ..core.util import clean_text, fmt_date, fmt_int, parallel

NOREPLY = ("noreply", "no-reply", "users.noreply.github.com", "localhost", "example.com", "(none)")


def _gh_headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    tok = cfg.api_key("github")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def _strip_html(s: str | None) -> str | None:
    if not s:
        return s
    return clean_text(re.sub(r"<[^>]+>", " ", s), 300)


def github(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://api.github.com/users/{quote(u)}", ok=(200, 404), headers=_gh_headers())
    if st != 200 or not j:
        return None
    campos = [("Nome", j.get("name")), ("Bio", clean_text(j.get("bio") or "", 300)), ("Empresa", j.get("company")),
              ("Local", j.get("location")), ("Site", j.get("blog")), ("E-mail público", j.get("email")),
              ("Twitter/X", j.get("twitter_username")), ("Repositórios públicos", j.get("public_repos")),
              ("Seguidores", j.get("followers")), ("Conta criada", fmt_date(j.get("created_at"))),
              ("Última atualização", fmt_date(j.get("updated_at")))]
    emails, nomes = {}, set()
    # 1) eventos públicos recentes
    try:
        st, events = net.fetch_json(f"https://api.github.com/users/{quote(u)}/events/public?per_page=100",
                                    ok=(200,), headers=_gh_headers())
        for ev in events or []:
            if ev.get("type") != "PushEvent":
                continue
            for c in (ev.get("payload") or {}).get("commits", []) or []:
                a = c.get("author") or {}
                _add_email(emails, nomes, a.get("email"), a.get("name"))
    except net.NetError:
        pass
    # 2) commits nos repositórios mais recentes (quando os eventos não trazem e-mails)
    if not emails:
        try:
            st, repos = net.fetch_json(f"https://api.github.com/users/{quote(u)}/repos?sort=pushed&per_page=10",
                                       ok=(200,), headers=_gh_headers())
            own = [r for r in repos or [] if not r.get("fork")][:3]
            for r in own:
                st, commits = net.fetch_json(
                    f"https://api.github.com/repos/{r['full_name']}/commits?author={quote(u)}&per_page=15",
                    ok=(200, 409), headers=_gh_headers())
                for c in commits or []:
                    a = (c.get("commit") or {}).get("author") or {}
                    _add_email(emails, nomes, a.get("email"), a.get("name"))
        except net.NetError:
            pass
    return {"campos": campos, "emails": sorted(emails), "nomes": sorted(nomes)}


def _add_email(emails: dict, nomes: set, email: str | None, name: str | None) -> None:
    if email and "@" in email and not any(n in email.lower() for n in NOREPLY):
        emails[email.lower()] = name
    if name:
        nomes.add(name)


def gitlab(u: str) -> dict | None:
    st, lst = net.fetch_json(f"https://gitlab.com/api/v4/users?username={quote(u)}", ok=(200,))
    if not lst:
        return None
    base = lst[0]
    try:
        st, j = net.fetch_json(f"https://gitlab.com/api/v4/users/{base['id']}", ok=(200,))
    except net.NetError:
        j = base
    j = j or base
    return {"campos": [("Nome", j.get("name")), ("Bio", _strip_html(j.get("bio"))), ("Local", j.get("location")),
                       ("Empresa", j.get("organization")), ("Cargo", j.get("job_title")),
                       ("E-mail público", j.get("public_email")), ("Site", j.get("website_url")),
                       ("LinkedIn", j.get("linkedin")), ("Twitter/X", j.get("twitter")),
                       ("Conta criada", fmt_date(j.get("created_at"))), ("Estado", j.get("state"))]}


def chesscom(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://api.chess.com/pub/player/{quote(u.lower())}", ok=(200, 404))
    if st != 200 or not j:
        return None
    country = (j.get("country") or "").rsplit("/", 1)[-1]
    return {"campos": [("Nome", j.get("name")), ("País", country), ("Local", j.get("location")),
                       ("Título", j.get("title")), ("Seguidores", j.get("followers")),
                       ("Entrou em", fmt_date(j.get("joined"))), ("Último acesso", fmt_date(j.get("last_online"), True)),
                       ("Streamer", j.get("is_streamer")), ("Twitch", j.get("twitch_url"))]}


def lichess(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://lichess.org/api/user/{quote(u)}", ok=(200, 404))
    if st != 200 or not j:
        return None
    p = j.get("profile") or {}
    nome = p.get("realName") or " ".join(x for x in (p.get("firstName"), p.get("lastName")) if x)
    return {"campos": [("Nome", nome), ("País", p.get("flag") or p.get("country")), ("Local", p.get("location")),
                       ("Bio", clean_text(p.get("bio") or "", 300)), ("Links", p.get("links")),
                       ("Conta criada", fmt_date(j.get("createdAt"))), ("Último acesso", fmt_date(j.get("seenAt"), True)),
                       ("Partidas", (j.get("count") or {}).get("all"))]}


def hackernews(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://hacker-news.firebaseio.com/v0/user/{quote(u)}.json", ok=(200,))
    if not j:
        return None
    return {"campos": [("Karma", j.get("karma")), ("Conta criada", fmt_date(j.get("created"))),
                       ("Sobre", _strip_html(j.get("about")))]}


def devto(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://dev.to/api/users/by_username?url={quote(u)}", ok=(200, 404))
    if st != 200 or not j:
        return None
    return {"campos": [("Nome", j.get("name")), ("Resumo", j.get("summary")), ("Local", j.get("location")),
                       ("Entrou em", j.get("joined_at")), ("Twitter/X", j.get("twitter_username")),
                       ("GitHub", j.get("github_username")), ("Site", j.get("website_url"))]}


def mastodon(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://mastodon.social/api/v1/accounts/lookup?acct={quote(u)}", ok=(200, 404))
    if st != 200 or not j:
        return None
    fields = [f"{f.get('name')}: {_strip_html(f.get('value'))}" for f in j.get("fields", []) or []]
    return {"campos": [("Nome", j.get("display_name")), ("Bio", _strip_html(j.get("note"))),
                       ("Campos do perfil", fields), ("Seguidores", j.get("followers_count")),
                       ("Publicações", j.get("statuses_count")), ("Conta criada", fmt_date(j.get("created_at"))),
                       ("Última publicação", fmt_date(j.get("last_status_at")))]}


def bluesky(u: str) -> dict | None:
    handle = u if "." in u else f"{u}.bsky.social"
    st, j = net.fetch_json("https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile",
                           params={"actor": handle}, ok=(200, 400))
    if st != 200 or not j:
        return None
    return {"campos": [("Nome", j.get("displayName")), ("Bio", clean_text(j.get("description") or "", 300)),
                       ("Seguidores", j.get("followersCount")), ("Seguindo", j.get("followsCount")),
                       ("Posts", j.get("postsCount")), ("Conta criada", fmt_date(j.get("createdAt"))),
                       ("DID", j.get("did"))]}


def dockerhub(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://hub.docker.com/v2/users/{quote(u)}/", ok=(200, 404))
    if st != 200 or not j:
        return None
    return {"campos": [("Nome", j.get("full_name")), ("Local", j.get("location")), ("Empresa", j.get("company")),
                       ("Site", j.get("profile_url")), ("Entrou em", fmt_date(j.get("date_joined")))]}


def roblox(u: str) -> dict | None:
    j = net.post_json("https://users.roblox.com/v1/usernames/users",
                      json={"usernames": [u], "excludeBannedUsers": False})
    data = (j or {}).get("data") or []
    if not data:
        return None
    uid = data[0].get("id")
    st, d = net.fetch_json(f"https://users.roblox.com/v1/users/{uid}", ok=(200,))
    d = d or {}
    return {"campos": [("ID", uid), ("Nome exibido", d.get("displayName") or data[0].get("displayName")),
                       ("Descrição", clean_text(d.get("description") or "", 300)),
                       ("Conta criada", fmt_date(d.get("created"))), ("Banido", d.get("isBanned")),
                       ("Perfil", f"https://www.roblox.com/users/{uid}/profile")]}


def duolingo(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://www.duolingo.com/2017-06-30/users?username={quote(u)}", ok=(200,),
                           ua="browser")
    users = (j or {}).get("users") or []
    if not users:
        return None
    x = users[0]
    cursos = [f"{c.get('title')} ({fmt_int(c.get('xp'))} XP)" for c in (x.get("courses") or [])[:6]]
    return {"campos": [("Nome", x.get("name")), ("Bio", x.get("bio")), ("Conta criada", fmt_date(x.get("creationDate"))),
                       ("Ofensiva (dias)", x.get("streak")), ("XP total", x.get("totalXp")),
                       ("Idioma nativo", x.get("fromLanguage")), ("Cursos", cursos), ("Super/Plus", x.get("hasPlus"))]}


def codeberg(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://codeberg.org/api/v1/users/{quote(u)}", ok=(200, 404))
    if st != 200 or not j:
        return None
    return {"campos": [("Nome", j.get("full_name")), ("Local", j.get("location")), ("Site", j.get("website")),
                       ("Descrição", j.get("description")), ("Conta criada", fmt_date(j.get("created")))]}


def speedrun(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://www.speedrun.com/api/v1/users/{quote(u)}", ok=(200, 404))
    d = (j or {}).get("data") if st == 200 else None
    if not d:
        return None
    loc = ((d.get("location") or {}).get("country") or {}).get("names", {}).get("international")
    return {"campos": [("Nome", (d.get("names") or {}).get("international")), ("País", loc),
                       ("Cadastro", fmt_date(d.get("signup"))),
                       ("Twitch", (d.get("twitch") or {}).get("uri")), ("YouTube", (d.get("youtube") or {}).get("uri")),
                       ("Twitter/X", (d.get("twitter") or {}).get("uri"))]}


def myanimelist(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://api.jikan.moe/v4/users/{quote(u)}", ok=(200, 404))
    d = (j or {}).get("data") if st == 200 else None
    if not d:
        return None
    return {"campos": [("Gênero", d.get("gender")), ("Aniversário", fmt_date(d.get("birthday"))),
                       ("Local", d.get("location")), ("Entrou em", fmt_date(d.get("joined"))),
                       ("Último acesso", fmt_date(d.get("last_online"), True))]}


def reddit(u: str) -> dict | None:
    st, j = net.fetch_json(f"https://www.reddit.com/user/{quote(u)}/about.json", ok=(200, 404), ua="browser")
    d = (j or {}).get("data") if st == 200 else None
    if not d:
        return None
    sub = d.get("subreddit") or {}
    return {"campos": [("Conta criada", fmt_date(d.get("created_utc"))), ("Karma total", d.get("total_karma")),
                       ("Karma (posts)", d.get("link_karma")), ("Karma (comentários)", d.get("comment_karma")),
                       ("E-mail verificado", d.get("has_verified_email")), ("Bio", sub.get("public_description")),
                       ("Nome exibido", sub.get("title"))]}


def keybase(u: str) -> dict | None:
    st, j = net.fetch_json("https://keybase.io/_/api/1.0/user/lookup.json",
                           params={"usernames": u, "fields": "basics,profile,proofs_summary"}, ok=(200,))
    them = (j or {}).get("them") or []
    if not them or not them[0]:
        return None
    t = them[0]
    prof = t.get("profile") or {}
    provas = []
    for p in ((t.get("proofs_summary") or {}).get("all") or []):
        provas.append(f"{p.get('proof_type')}: {p.get('nametag')} ({p.get('service_url')})")
    return {"campos": [("Nome", prof.get("full_name")), ("Local", prof.get("location")), ("Bio", prof.get("bio")),
                       ("Contas comprovadas", provas)]}


def steam(u: str) -> dict | None:
    r = net.get(f"https://steamcommunity.com/id/{quote(u)}", ua="browser", timeout=15)
    if r.status_code != 200:
        return None
    t = r.text
    m = re.search(r"g_rgProfileData\s*=\s*(\{.*?\});", t)
    if not m:
        return None
    try:
        d = json.loads(m.group(1))
    except ValueError:
        d = {}
    real = re.search(r'class="header_real_name[^"]*">\s*<bdi>(.*?)</bdi>', t, re.S)
    loc = re.search(r'class="header_location">\s*(.*?)\s*<', t, re.S)
    lvl = re.search(r'class="friendPlayerLevelNum">(\d+)<', t)
    return {"campos": [("Nome do perfil", d.get("personaname")), ("Nome real", html.unescape(real.group(1)).strip() if real else None),
                       ("Local", clean_text(loc.group(1)) if loc else None), ("SteamID64", d.get("steamid")),
                       ("Nível", lvl.group(1) if lvl else None)]}


def telegram(u: str) -> dict | None:
    r = net.get(f"https://t.me/{quote(u)}", ua="browser", timeout=15)
    if r.status_code != 200:
        return None
    t = r.text

    def meta(prop):
        m = re.search(rf'<meta property="{prop}" content="([^"]*)"', t)
        return html.unescape(m.group(1)).strip() if m else None
    extra = re.search(r'class="tgme_page_extra">\s*(.*?)\s*</div>', t, re.S)
    return {"campos": [("Nome", meta("og:title")), ("Descrição", meta("og:description")),
                       ("Info", clean_text(re.sub(r"<[^>]+>", " ", extra.group(1))) if extra else None)]}


def wikimedia(u: str) -> dict | None:
    st, j = net.fetch_json("https://meta.wikimedia.org/w/api.php",
                           params={"action": "query", "meta": "globaluserinfo", "guiuser": u,
                                   "guiprop": "editcount|merged", "format": "json"}, ok=(200,))
    g = ((j or {}).get("query") or {}).get("globaluserinfo") or {}
    if not g or "missing" in g:
        return None
    wikis = sorted((m for m in g.get("merged", []) if m.get("editcount")), key=lambda m: -m["editcount"])[:5]
    return {"campos": [("Conta criada", fmt_date(g.get("registration"))), ("Edições", g.get("editcount")),
                       ("Wiki principal", g.get("home")),
                       ("Mais ativo em", [f"{w.get('wiki')} ({w.get('editcount')})" for w in wikis])]}


# domínio registrável do perfil -> função
ENRICHERS = {
    "github.com": github, "gitlab.com": gitlab, "chess.com": chesscom, "lichess.org": lichess,
    "ycombinator.com": hackernews, "dev.to": devto, "mastodon.social": mastodon, "bsky.app": bluesky,
    "docker.com": dockerhub, "roblox.com": roblox, "duolingo.com": duolingo, "codeberg.org": codeberg,
    "speedrun.com": speedrun, "myanimelist.net": myanimelist, "reddit.com": reddit, "keybase.io": keybase,
    "steamcommunity.com": steam, "t.me": telegram, "wikimedia.org": wikimedia,
}


def enrich(found_hits, username: str) -> dict:
    """Retorna {nome_do_site: {'campos': [...], 'emails': [...], ...}} para os perfis encontrados."""
    tasks = {}
    used = set()
    for h in found_hits:
        fn = ENRICHERS.get(h.site.domain)
        if not fn or fn in used:
            continue
        used.add(fn)
        tasks[h.site.name] = (lambda f=fn: f(username))
    res = parallel(tasks, max_workers=8)
    out = {}
    for name, (data, err) in res.items():
        if data and any(v not in (None, "", [], {}) for _k, v in data.get("campos", [])):
            out[name] = data
    return out

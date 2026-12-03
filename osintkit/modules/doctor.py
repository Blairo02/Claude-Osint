"""Diagnóstico: verifica Python, dependências, internet, serviços usados, bases e pastas."""
from __future__ import annotations

import importlib
import os
import platform
import shutil
import sys

from rich.text import Text

from .. import __version__
from ..core import bases, net, paths, termux, ui
from ..core.config import API_KEYS_INFO, cfg
from ..core.util import parallel

SERVICOS = [
    ("DNS (Google DoH)", "https://dns.google/resolve?name=example.com&type=A"),
    ("WHOIS/RDAP", "https://rdap.org/domain/example.com"),
    ("Certificados (crt.sh)", "https://crt.sh/?q=example.com&output=json&exclude=expired"),
    ("Geolocalização de IP", "http://ip-api.com/json/1.1.1.1?fields=status"),
    ("Wayback Machine", "https://archive.org/wayback/available?url=example.com"),
    ("BrasilAPI (CNPJ/CEP)", "https://brasilapi.com.br/api/ddd/v1/11"),
    ("GitHub (bases de sites)", "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/README.md"),
    ("Senhas vazadas (HIBP)", "https://api.pwnedpasswords.com/range/21BD1"),
    ("Vazamentos de e-mail (XposedOrNot)", "https://api.xposedornot.com/v1/check-email/teste@example.com"),
    ("Gravatar", "https://www.gravatar.com/avatar/00000000000000000000000000000000?d=404"),
]


def _check(url: str) -> str:
    r = net.get(url, timeout=(6, 12), stream=True)
    st = r.status_code
    r.close()
    if st >= 500:
        raise net.NetError(f"serviço com erro (HTTP {st})")
    if st in (401, 403, 429) and "xposedornot" not in url:
        raise net.NetError(f"bloqueado/limitado (HTTP {st})")
    return f"HTTP {st}"


def coletar() -> dict:
    d: dict = {"versao": __version__, "python": sys.version.split()[0], "sistema": platform.platform(),
               "termux": termux.is_termux()}
    deps = {}
    for mod, pkg in (("requests", "requests"), ("rich", "rich"), ("phonenumbers", "phonenumbers"),
                     ("pypdf", "pypdf"), ("certifi", "certifi")):
        try:
            m = importlib.import_module(mod)
            deps[pkg] = getattr(m, "__version__", "ok")
        except ImportError:
            deps[pkg] = None
    d["dependencias"] = deps
    d["ferramentas"] = {t: bool(shutil.which(t)) for t in ("git", "termux-open-url", "termux-open", "xdg-open")}
    res = parallel({name: (lambda u=url: _check(u)) for name, url in SERVICOS}, max_workers=10)
    d["servicos"] = {name: {"ok": err is None, "detalhe": val or err} for name, (val, err) in res.items()}
    d["bases"] = []
    for bid, name, _u, _f, _v in bases.BASES:
        a = bases.age_days(bid)
        d["bases"].append({"nome": name, "idade_dias": round(a, 1) if a is not None else None})
    rd = paths.reports_dir()
    d["pastas"] = {"dados": str(paths.DATA_DIR), "relatorios": str(rd),
                   "relatorios_gravavel": os.access(rd, os.W_OK),
                   "armazenamento_android": (paths.HOME / "storage" / "shared").is_dir()}
    d["chaves"] = {API_KEYS_INFO[k][0]: bool(cfg.api_key(k)) for k in API_KEYS_INFO}
    d["_resumo"] = f"{sum(1 for v in d['servicos'].values() if v['ok'])}/{len(SERVICOS)} serviços acessíveis"
    return d


def exibir(d: dict, c=ui.console) -> None:
    def mark(ok):
        return ("✓ ", "ok") if ok else ("✗ ", "erro")
    ui.section(c, "Diagnóstico")
    ui.kv(c, [("Claude-Osint", d["versao"]), ("Python", d["python"]), ("Sistema", d["sistema"]),
              ("Termux", d["termux"])])
    ui.section(c, "Dependências")
    for pkg, ver in d["dependencias"].items():
        c.print(Text.assemble(mark(ver), (pkg, ""), (f"  {ver}" if ver else "  NÃO INSTALADO", "dim" if ver else "erro")))
    if not all(d["dependencias"].values()):
        ui.warn(c, "Corrija com: pip install -r requirements.txt  (ou rode o install.sh de novo)")
    ui.section(c, "Internet e serviços")
    for name, r in d["servicos"].items():
        c.print(Text.assemble(mark(r["ok"]), (name, ""), (f"  {r['detalhe']}", "dim")))
    if not any(r["ok"] for r in d["servicos"].values()):
        ui.err(c, "Nenhum serviço respondeu: verifique a internet, VPN ou DNS privado.")
    ui.section(c, "Bases de dados")
    for b in d["bases"]:
        a = b["idade_dias"]
        c.print(Text.assemble(mark(a is not None), (b["nome"], ""),
                              (f"  atualizada há {a:.0f} dia(s)" if a is not None else "  não baixada ainda", "dim")))
    if any(b["idade_dias"] is None or b["idade_dias"] > 30 for b in d["bases"]):
        ui.info(c, "Atualize em: menu → Atualizar ferramenta e bases.")
    ui.section(c, "Pastas")
    p = d["pastas"]
    ui.kv(c, [("Dados", p["dados"]), ("Relatórios", p["relatorios"]), ("Pode gravar", p["relatorios_gravavel"])])
    if d["termux"] and not p["armazenamento_android"]:
        ui.warn(c, "Sem acesso à memória do celular: rode  termux-setup-storage  para salvar relatórios em Download/.")
    if d["termux"] and not d["ferramentas"].get("termux-open-url"):
        ui.warn(c, "Para abrir links/relatórios no navegador: pkg install termux-tools")
    ui.section(c, "Chaves de API (opcionais)")
    for name, ok in d["chaves"].items():
        c.print(Text.assemble(mark(ok) if ok else ("- ", "dim"), (name, ""),
                              ("  configurada" if ok else "  não configurada", "dim")))

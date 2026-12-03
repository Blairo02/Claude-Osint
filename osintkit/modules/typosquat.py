"""Procura domínios parecidos já registrados (typosquatting / phishing), estilo dnstwist."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn

from ..core import dns, psl, rdap, report, ui
from ..core.util import fmt_date, from_idna, normalize_domain

TOOL = "typosquatting"

KEYBOARD = {
    "q": "12wa", "w": "23qeas", "e": "34wrsd", "r": "45etdf", "t": "56ryfg", "y": "67tugh", "u": "78yihj",
    "i": "89uojk", "o": "90ipkl", "p": "0ol", "a": "qwsz", "s": "weadzx", "d": "erfcxs", "f": "rtgvcd",
    "g": "tyhbvf", "h": "yujnbg", "j": "uikmnh", "k": "iolmj", "l": "opk", "z": "asx", "x": "zsdc",
    "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk", "1": "2q", "2": "13qw", "3": "24we",
    "4": "35er", "5": "46rt", "6": "57ty", "7": "68yu", "8": "79ui", "9": "80io", "0": "9op",
}
HOMOGLYPHS = {
    "a": ["4", "à", "á", "â", "ã", "ä", "å", "ɑ", "а"], "b": ["d", "lb", "ib", "ʙ", "6"], "c": ["e", "ϲ", "с"],
    "d": ["b", "cl", "dl", "ԁ"], "e": ["c", "3", "é", "ê", "ë", "è", "е"], "g": ["q", "9", "ɡ"],
    "h": ["lh", "ih", "һ"], "i": ["1", "l", "í", "ï", "ı", "і"], "k": ["lk", "ik", "lc"], "l": ["1", "i", "ӏ"],
    "m": ["n", "nn", "rn", "rr"], "n": ["m", "r", "ո"], "o": ["0", "ó", "ô", "õ", "ö", "ο", "о"],
    "p": ["ρ", "р"], "q": ["g", "զ"], "r": ["ʀ", "г"], "s": ["5", "ѕ"], "t": ["7", "τ"], "u": ["v", "ü", "ú", "μ", "υ"],
    "v": ["u", "ν"], "w": ["vv", "ѡ"], "x": ["х"], "y": ["ʏ", "у"], "z": ["2", "ʐ"],
}
TLDS = ["com", "com.br", "net", "org", "br", "net.br", "org.br", "info", "online", "site", "store", "shop",
        "app", "xyz", "top", "io", "co", "me", "vip", "live", "click", "link", "website", "digital", "cc", "pro",
        "biz", "tech", "icu", "cfd", "sbs", "lat", "help", "support"]
AFFIXES = ["seguro", "segura", "login", "online", "app", "oficial", "suporte", "atendimento", "pix", "br",
           "brasil", "conta", "acesso", "cliente", "clientes", "promo", "premio", "beneficios", "web", "portal",
           "token", "auth", "secure", "verify", "pagamento", "pay", "desbloqueio", "2via"]


def permutations(domain: str, max_total: int = 900) -> dict:
    sub, name, suffix = psl.split(domain)
    if not name:
        return {}
    out: dict = {}

    def add(n, technique, tld=None):
        n = n.strip("-.")
        if not n or n == name and (tld or suffix) == suffix:
            return
        cand = f"{n}.{tld or suffix}"
        try:
            ascii_c = cand.encode("idna").decode("ascii")
        except UnicodeError:
            return
        if len(ascii_c) > 253 or any(len(p) > 63 for p in ascii_c.split(".")):
            return
        if ascii_c not in out and ascii_c != domain:
            out[ascii_c] = technique
    for i in range(len(name)):  # omissão
        add(name[:i] + name[i + 1:], "letra omitida")
    for i in range(len(name)):  # repetição
        add(name[:i] + name[i] + name[i:], "letra repetida")
    for i in range(len(name) - 1):  # troca
        add(name[:i] + name[i + 1] + name[i] + name[i + 2:], "letras trocadas")
    for i, ch in enumerate(name):  # teclado
        for k in KEYBOARD.get(ch, ""):
            add(name[:i] + k + name[i + 1:], "tecla vizinha")
            add(name[:i] + k + name[i:], "tecla extra")
    for i, ch in enumerate(name):  # homóglifos
        for h in HOMOGLYPHS.get(ch, []):
            add(name[:i] + h + name[i + 1:], "caractere parecido" if h.isascii() else "caractere unicode (IDN)")
    for src, dst in (("rn", "m"), ("m", "rn"), ("w", "vv"), ("vv", "w"), ("cl", "d"), ("d", "cl"), ("ii", "u")):
        if src in name:
            add(name.replace(src, dst, 1), "caractere parecido")
    for i in range(1, len(name)):  # hífen
        add(name[:i] + "-" + name[i:], "hífen inserido")
    vowels = "aeiou"
    for i, ch in enumerate(name):  # vogal trocada
        if ch in vowels:
            for v in vowels:
                if v != ch:
                    add(name[:i] + v + name[i + 1:], "vogal trocada")
    for i, ch in enumerate(name):  # bitsquatting
        for b in range(8):
            f = chr(ord(ch) ^ (1 << b))
            if f.isascii() and (f.islower() or f.isdigit() or f == "-"):
                add(name[:i] + f + name[i + 1:], "bitsquatting")
    for a in AFFIXES:  # palavras comuns em golpes
        add(f"{name}-{a}", "palavra de golpe")
        add(f"{name}{a}", "palavra de golpe")
        add(f"{a}-{name}", "palavra de golpe")
    for t in TLDS:  # outras extensões
        if t != suffix:
            add(name, "outra extensão", t)
    items = list(out.items())
    priority = {"outra extensão": 0, "palavra de golpe": 1, "letra omitida": 2, "letras trocadas": 2,
                "letra repetida": 3, "caractere parecido": 3, "hífen inserido": 4, "tecla vizinha": 5,
                "vogal trocada": 6, "caractere unicode (IDN)": 7, "tecla extra": 8, "bitsquatting": 9}
    items.sort(key=lambda kv: priority.get(kv[1], 9))
    return dict(items[:max_total])


def check(domain: str, cands: dict, workers: int = 32, progress=None) -> list[dict]:
    found = []

    def one(item):
        cand, tech = item
        r = dns.query(cand, "A")
        if r.nxdomain or r.status == -1:
            return None
        ips = r.values("A")
        if r.ok and not ips:
            ns = dns.records(cand, "NS")
            if not ns and not dns.records(cand, "MX"):
                return None
        mx = dns.records(cand, "MX")
        return {"dominio": cand, "unicode": from_idna(cand), "tecnica": tech, "ips": ips, "mx": bool(mx)}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for res in ex.map(one, cands.items()):
            if progress:
                progress()
            if res:
                found.append(res)
    return found


def coletar(alvo: str, max_total: int = 900, datas: bool = True) -> dict:
    host = normalize_domain(alvo)
    if not host:
        raise RuntimeError("domínio inválido")
    reg = psl.registered_domain(host)
    cands = permutations(reg, max_total)
    if ui.console.is_terminal:
        prog = Progress(SpinnerColumn(), TextColumn("Testando variações"), BarColumn(bar_width=None),
                        MofNCompleteColumn(), console=ui.console, transient=True, expand=True)
        with prog:
            t = prog.add_task("t", total=len(cands))
            found = check(reg, cands, progress=lambda: prog.update(t, advance=1))
    else:
        found = check(reg, cands)
    if datas and found:
        with ui.spinner("Buscando data de criação dos domínios encontrados..."):
            def created(f):
                try:
                    raw = rdap.domain_raw(f["dominio"])
                    f["criado"] = rdap.summarize_domain(raw).get("criado") if raw else None
                except Exception:  # noqa: BLE001
                    f["criado"] = None
                return f
            with ThreadPoolExecutor(max_workers=8) as ex:
                found = list(ex.map(created, found[:60])) + found[60:]
    found.sort(key=lambda f: (f.get("criado") or "0000"), reverse=True)
    return {"dominio": reg, "testados": len(cands), "registrados": found,
            "_resumo": f"{len(found)} domínios parecidos registrados de {len(cands)} testados"}


def exibir(d: dict, c=ui.console) -> None:
    ui.section(c, f"Domínios parecidos com {d['dominio']}")
    regs = d["registrados"]
    ui.kv(c, [("Variações testadas", d["testados"]), ("Registradas", len(regs))])
    if not regs:
        ui.ok(c, "Nenhuma variação registrada encontrada.")
        return
    ui.dim(c, "Mais recentes primeiro. 'MX' = pode enviar/receber e-mails (risco de phishing por e-mail).")
    for f in regs:
        tag = []
        if f.get("mx"):
            tag.append("MX")
        if f.get("criado"):
            tag.append(f"criado {fmt_date(f['criado'])}")
        name = f["unicode"] if f["unicode"] != f["dominio"] else f["dominio"]
        c.print(f"[aviso]•[/] [destaque]{ui.esc(name)}[/] [dim]{ui.esc(f['tecnica'])}"
                f"{' — ' + ui.esc(', '.join(tag)) if tag else ''}[/]")
        if f["unicode"] != f["dominio"]:
            ui.dim(c, f"    ({f['dominio']})")
        if f.get("ips"):
            ui.dim(c, f"    IP: {', '.join(f['ips'][:3])}")


def interativo(alvo: str | None = None) -> None:
    c = ui.console
    if not alvo:
        ui.section(c, "Domínios falsos / typosquatting")
        alvo = ui.ask("Domínio da marca (ex.: meubanco.com.br)")
    try:
        d = coletar(alvo)
    except RuntimeError as e:
        ui.err(c, str(e))
        return
    exibir(d, c)
    report.finish(TOOL, d["dominio"], d, exibir)

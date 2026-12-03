"""Análise de número de telefone: validade, tipo, região/DDD, operadora de origem, formatos e buscas."""
from __future__ import annotations

import json
import re
from urllib.parse import quote

from rich.text import Text

from ..core import net, paths, report, ui

TOOL = "telefone"

TYPES_PT = {0: "fixo", 1: "celular", 2: "fixo ou celular", 3: "gratuito (0800)", 4: "tarifado (premium)",
            5: "custo compartilhado (0300/4004)", 6: "VoIP (internet)", 7: "número pessoal", 8: "pager",
            9: "UAN (empresa)", 10: "correio de voz", 27: "emergência", 28: "código curto", 99: "desconhecido"}


def _ddd_table() -> dict:
    try:
        with open(paths.PKG_DATA / "ddd.json", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def coletar(raw: str, default_region: str = "BR") -> dict:
    try:
        import phonenumbers
        from phonenumbers import PhoneNumberFormat, carrier, geocoder, timezone
    except ImportError:
        raise RuntimeError("biblioteca 'phonenumbers' não instalada. Rode: pip install phonenumbers")
    raw = (raw or "").strip()
    digits = re.sub(r"\D", "", raw)
    if not digits:
        raise RuntimeError("digite um número de telefone")
    candidates = [raw]
    if not raw.startswith("+") and digits.startswith("55") and len(digits) in (12, 13):
        candidates.insert(0, "+" + digits)
    p = None
    for cand in candidates:
        try:
            p = phonenumbers.parse(cand, default_region)
            if phonenumbers.is_valid_number(p):
                break
        except phonenumbers.NumberParseException:
            continue
    if p is None:
        raise RuntimeError("número não reconhecido. Use o formato +55 11 91234-5678")
    region = phonenumbers.region_code_for_number(p)
    valid = phonenumbers.is_valid_number(p)
    ntype = phonenumbers.number_type(p)
    nsn = phonenumbers.national_significant_number(p)
    e164 = phonenumbers.format_number(p, PhoneNumberFormat.E164)
    d = {
        "entrada": raw,
        "valido": valid,
        "possivel": phonenumbers.is_possible_number(p),
        "pais_codigo": region,
        "codigo_pais": p.country_code,
        "tipo": TYPES_PT.get(int(ntype), str(ntype)),
        "regiao": geocoder.description_for_number(p, "pt") or None,
        "operadora_original": carrier.name_for_number(p, "pt") or None,
        "fusos": [t for t in timezone.time_zones_for_number(p) if t != "Etc/Unknown"],
        "e164": e164,
        "internacional": phonenumbers.format_number(p, PhoneNumberFormat.INTERNATIONAL),
        "nacional": phonenumbers.format_number(p, PhoneNumberFormat.NATIONAL),
        "nsn": nsn,
    }
    if region == "BR":
        ddd = nsn[:2]
        info = _ddd_table().get(ddd)
        if info:
            d["ddd"] = {"codigo": ddd, "uf": info[0], "area": info[1]}
        local = nsn[2:]
        if len(local) == 8 and local[0] in "6789":
            d["aviso"] = "celular no formato antigo (sem o 9 na frente). Formato atual: " \
                         f"({ddd}) 9{local[:4]}-{local[4:]}"
        fmts = [e164, f"+55 {ddd} {local[:-4]}-{local[-4:]}", f"({ddd}) {local[:-4]}-{local[-4:]}",
                f"{ddd}{local}", f"{local[:-4]}-{local[-4:]}", local]
    else:
        fmts = [e164, d["internacional"], d["nacional"], nsn]
    seen, variants = set(), []
    for f in fmts:
        if f not in seen:
            seen.add(f)
            variants.append(f)
    d["formatos"] = variants
    q = " OR ".join(f'"{v}"' for v in variants[:4])
    num = e164.lstrip("+")
    d["links"] = [
        ("WhatsApp (abre conversa; mostra foto/nome se público)", f"https://wa.me/{num}"),
        ("Telegram (só se o número for público)", f"https://t.me/+{num}"),
        ("Google (todos os formatos)", f"https://www.google.com/search?q={quote(q)}"),
        ("Bing", f"https://www.bing.com/search?q={quote(q)}"),
        ("Google em redes sociais e anúncios",
         "https://www.google.com/search?q=" + quote(f'({q}) (site:facebook.com OR site:instagram.com OR '
                                                     f'site:olx.com.br OR site:linkedin.com OR site:mercadolivre.com.br)')),
    ]
    d["_resumo"] = f"{e164}: {d['tipo']}, {d.get('regiao') or region}"
    return d


def ddd_cidades(ddd: str) -> list[str]:
    try:
        st, j = net.fetch_json(f"https://brasilapi.com.br/api/ddd/v1/{ddd}", ok=(200,), timeout=15)
        return sorted((j or {}).get("cities") or [])
    except net.NetError:
        return []


def exibir(d: dict, c=ui.console) -> None:
    ui.section(c, f"Telefone: {d['internacional']}")
    c.print(Text.assemble(("Válido: ", "chave"), ("sim" if d["valido"] else "NÃO", "ok" if d["valido"] else "erro"),
                          ("  (existe na numeração do país)" if d["valido"] else
                           "  (não segue o plano de numeração — pode ser falso/digitado errado)", "dim")))
    ddd = d.get("ddd") or {}
    ui.kv(c, [
        ("Tipo", d["tipo"]),
        ("País", f"{d['pais_codigo']} (+{d['codigo_pais']})"),
        ("Região", d.get("regiao")),
        ("DDD", f"{ddd['codigo']} — {ddd['uf']}: {ddd['area']}" if ddd else None),
        ("Operadora de origem", d.get("operadora_original")),
        ("Fuso horário", d.get("fusos")),
    ])
    if d.get("operadora_original"):
        ui.dim(c, "  A operadora mostrada é a de origem da faixa; o número pode ter sido portado para outra.")
    if d.get("aviso"):
        ui.warn(c, d["aviso"])
    if d.get("cidades"):
        ui.kv(c, [("Cidades do DDD", ", ".join(d["cidades"][:25]) + (" ..." if len(d["cidades"]) > 25 else ""))])
    ui.section(c, "Formatos para pesquisar")
    for f in d["formatos"]:
        ui.bullet(c, f)
    ui.section(c, "Links de investigação")
    for label, url in d["links"]:
        ui.link_line(c, label, url)
    ui.dim(c, "Dica: salve o número nos contatos e abra o WhatsApp/Telegram para ver foto e recado públicos.")


def interativo() -> None:
    c = ui.console
    ui.section(c, "Investigar telefone")
    raw = ui.ask("Número (ex.: +55 11 91234-5678 ou 11912345678)")
    try:
        d = coletar(raw)
    except RuntimeError as e:
        ui.err(c, str(e))
        return
    if d.get("ddd"):
        with ui.spinner("Buscando cidades do DDD..."):
            d["cidades"] = ddd_cidades(d["ddd"]["codigo"])
    exibir(d, c)
    report.finish(TOOL, d["e164"], d, exibir)

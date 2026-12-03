"""Consultas brasileiras: CNPJ, CEP, DDD, bancos, CPF (validação), PIX copia-e-cola e boleto (decodificação)."""
from __future__ import annotations

import base64
import json
import re
from datetime import date, timedelta
from urllib.parse import quote, quote_plus

from rich.text import Text

from ..core import net, paths, report, ui
from ..core.util import age, fmt_date, is_email, parse_date

TOOL = "brasil"

def brl(v) -> str | None:
    """'1234.5' -> 'R$ 1.234,50'."""
    try:
        f = float(str(v).replace(",", "."))
    except (TypeError, ValueError):
        return None if v in (None, "") else str(v)
    return "R$ " + f"{f:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")


# ---------------------------------------------------------------- CNPJ

_CNPJ_W1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
_CNPJ_W2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]


def limpa_cnpj(s: str) -> str:
    return re.sub(r"[^0-9A-Za-z]", "", s or "").upper()


def cnpj_valido(s: str) -> bool:
    """Valida CNPJ numérico e o novo CNPJ alfanumérico (letras valem código ASCII - 48)."""
    c = limpa_cnpj(s)
    if len(c) != 14 or not re.fullmatch(r"[0-9A-Z]{12}[0-9]{2}", c) or len(set(c)) == 1:
        return False
    v = [ord(ch) - 48 for ch in c]

    def dv(weights):
        r = sum(a * b for a, b in zip(v, weights)) % 11
        return 0 if r < 2 else 11 - r
    return dv(_CNPJ_W1) == v[12] and dv(_CNPJ_W2) == v[13]


def fmt_cnpj(c: str) -> str:
    c = limpa_cnpj(c)
    return f"{c[:2]}.{c[2:5]}.{c[5:8]}/{c[8:12]}-{c[12:]}" if len(c) == 14 else c


def _fone(ddd_num) -> str | None:
    d = re.sub(r"\D", "", str(ddd_num or ""))
    if len(d) < 10:
        return None
    return f"({d[:2]}) {d[2:-4]}-{d[-4:]}"


def _cnpj_brasilapi(c: str) -> dict | None:
    st, j = net.fetch_json(f"https://brasilapi.com.br/api/cnpj/v1/{c}", ok=(200, 404), timeout=(8, 25))
    if st == 404 or not j:
        return None
    end = " ".join(x for x in [j.get("descricao_tipo_de_logradouro"), j.get("logradouro")] if x)
    return {
        "cnpj": c, "tipo": j.get("descricao_identificador_matriz_filial"),
        "razao_social": j.get("razao_social"), "nome_fantasia": j.get("nome_fantasia"),
        "situacao": j.get("descricao_situacao_cadastral"), "data_situacao": j.get("data_situacao_cadastral"),
        "motivo_situacao": j.get("descricao_motivo_situacao_cadastral"),
        "abertura": j.get("data_inicio_atividade"), "natureza_juridica": j.get("natureza_juridica"),
        "porte": j.get("porte") or j.get("descricao_porte"), "capital_social": j.get("capital_social"),
        "simples": j.get("opcao_pelo_simples"), "mei": j.get("opcao_pelo_mei"),
        "cnae_principal": f"{j.get('cnae_fiscal')} - {j.get('cnae_fiscal_descricao')}" if j.get("cnae_fiscal") else None,
        "cnaes_secundarios": [f"{x.get('codigo')} - {x.get('descricao')}" for x in j.get("cnaes_secundarios") or []
                              if x.get("codigo")],
        "logradouro": end or None, "numero": j.get("numero"), "complemento": j.get("complemento"),
        "bairro": j.get("bairro"), "municipio": j.get("municipio"), "uf": j.get("uf"), "cep": j.get("cep"),
        "telefones": [t for t in (_fone(j.get("ddd_telefone_1")), _fone(j.get("ddd_telefone_2"))) if t],
        "email": (j.get("email") or "").lower() or None,
        "socios": [{"nome": s.get("nome_socio"), "qualificacao": s.get("qualificacao_socio"),
                    "entrada": s.get("data_entrada_sociedade"), "faixa_etaria": s.get("faixa_etaria"),
                    "documento": s.get("cnpj_cpf_do_socio")} for s in j.get("qsa") or []],
        "fonte": "BrasilAPI (Receita Federal)",
    }


def _cnpj_ws(c: str) -> dict | None:
    st, j = net.fetch_json(f"https://publica.cnpj.ws/cnpj/{c}", ok=(200, 404), timeout=(8, 25))
    if st == 404 or not j:
        return None
    e = j.get("estabelecimento") or {}
    ap = e.get("atividade_principal") or {}
    simp = j.get("simples") or {}
    return {
        "cnpj": c, "tipo": e.get("tipo"), "razao_social": j.get("razao_social"),
        "nome_fantasia": e.get("nome_fantasia"), "situacao": e.get("situacao_cadastral"),
        "data_situacao": e.get("data_situacao_cadastral"), "motivo_situacao": None,
        "abertura": e.get("data_inicio_atividade"),
        "natureza_juridica": (j.get("natureza_juridica") or {}).get("descricao"),
        "porte": (j.get("porte") or {}).get("descricao"), "capital_social": j.get("capital_social"),
        "simples": simp.get("simples") == "Sim" if simp else None, "mei": simp.get("mei") == "Sim" if simp else None,
        "cnae_principal": f"{ap.get('subclasse') or ap.get('id')} - {ap.get('descricao')}" if ap else None,
        "cnaes_secundarios": [f"{x.get('subclasse') or x.get('id')} - {x.get('descricao')}"
                              for x in e.get("atividades_secundarias") or []],
        "logradouro": " ".join(x for x in [e.get("tipo_logradouro"), e.get("logradouro")] if x) or None,
        "numero": e.get("numero"), "complemento": e.get("complemento"), "bairro": e.get("bairro"),
        "municipio": (e.get("cidade") or {}).get("nome"), "uf": (e.get("estado") or {}).get("sigla"),
        "cep": e.get("cep"),
        "telefones": [t for t in (_fone(f"{e.get('ddd1') or ''}{e.get('telefone1') or ''}"),
                                  _fone(f"{e.get('ddd2') or ''}{e.get('telefone2') or ''}")) if t],
        "email": (e.get("email") or "").lower() or None,
        "socios": [{"nome": s.get("nome"), "qualificacao": (s.get("qualificacao_socio") or {}).get("descricao"),
                    "entrada": s.get("data_entrada"), "faixa_etaria": s.get("faixa_etaria"),
                    "documento": s.get("cpf_cnpj_socio")} for s in j.get("socios") or []],
        "fonte": "CNPJ.ws (Receita Federal)",
    }


def _receitaws(c: str) -> dict | None:
    st, j = net.fetch_json(f"https://receitaws.com.br/v1/cnpj/{c}", ok=(200, 404), timeout=(8, 25))
    if st == 404 or not j or j.get("status") == "ERROR":
        return None
    ap = (j.get("atividade_principal") or [{}])[0]
    return {
        "cnpj": c, "tipo": j.get("tipo"), "razao_social": j.get("nome"), "nome_fantasia": j.get("fantasia"),
        "situacao": j.get("situacao"), "data_situacao": j.get("data_situacao"),
        "motivo_situacao": j.get("motivo_situacao"), "abertura": j.get("abertura"),
        "natureza_juridica": j.get("natureza_juridica"), "porte": j.get("porte"),
        "capital_social": j.get("capital_social"),
        "simples": (j.get("simples") or {}).get("optante"), "mei": (j.get("simei") or {}).get("optante"),
        "cnae_principal": f"{ap.get('code')} - {ap.get('text')}" if ap.get("code") else None,
        "cnaes_secundarios": [f"{x.get('code')} - {x.get('text')}" for x in j.get("atividades_secundarias") or []
                              if x.get("code") and x.get("code") != "00.00-0-00"],
        "logradouro": j.get("logradouro"), "numero": j.get("numero"), "complemento": j.get("complemento"),
        "bairro": j.get("bairro"), "municipio": j.get("municipio"), "uf": j.get("uf"), "cep": j.get("cep"),
        "telefones": [t.strip() for t in (j.get("telefone") or "").split("/") if t.strip()],
        "email": (j.get("email") or "").lower() or None,
        "socios": [{"nome": s.get("nome"), "qualificacao": s.get("qual")} for s in j.get("qsa") or []],
        "fonte": "ReceitaWS",
    }


FREE_MAIL = {"gmail.com", "hotmail.com", "outlook.com", "yahoo.com", "yahoo.com.br", "bol.com.br", "uol.com.br",
             "terra.com.br", "ig.com.br", "live.com", "icloud.com", "globo.com", "globomail.com", "hotmail.com.br",
             "msn.com", "r7.com", "zipmail.com.br", "outlook.com.br", "protonmail.com", "proton.me"}


def cnpj(alvo: str) -> dict:
    c = limpa_cnpj(alvo)
    if not cnpj_valido(c):
        raise RuntimeError("CNPJ inválido (confira os dígitos verificadores)")
    erros = []
    for fn in (_cnpj_brasilapi, _cnpj_ws, _receitaws):
        try:
            d = fn(c)
        except net.NetError as e:
            erros.append(f"{fn.__name__.strip('_')}: {e}")
            continue
        if d:
            break
    else:
        if erros:
            raise RuntimeError("serviços de CNPJ indisponíveis: " + "; ".join(erros))
        raise RuntimeError("CNPJ não encontrado na base da Receita Federal")
    d["cnpj_formatado"] = fmt_cnpj(c)
    d["raiz"] = c[:8]
    end = ", ".join(str(x) for x in [d.get("logradouro"), d.get("numero"), d.get("complemento"), d.get("bairro"),
                                     d.get("municipio"), d.get("uf")] if x)
    d["endereco"] = end or None
    email_dom = d["email"].split("@")[-1] if d.get("email") and "@" in d["email"] else None
    d["dominio_email"] = email_dom if email_dom and email_dom not in FREE_MAIL else None
    nome = d.get("nome_fantasia") or d.get("razao_social") or ""
    d["links"] = [
        ("Comprovante na Receita Federal", "https://solucoes.receita.fazenda.gov.br/servicos/cnpjreva/cnpjreva_solicitacao.asp"),
        ("Mapa do endereço", f"https://www.google.com/maps/search/?api=1&query={quote_plus(end)}") if end else None,
        ("Processos (JusBrasil)", f"https://www.jusbrasil.com.br/busca?q={quote_plus(fmt_cnpj(c))}"),
        ("Reclamações (Reclame Aqui)", f"https://www.reclameaqui.com.br/busca/?q={quote_plus(nome)}") if nome else None,
        ("Google (nome + CNPJ)", "https://www.google.com/search?q=" + quote_plus(f'"{fmt_cnpj(c)}" OR "{c}"')),
        ("Portal da Transparência (sanções/contratos)", f"https://portaldatransparencia.gov.br/busca?termo={c}"),
    ]
    d["links"] = [x for x in d["links"] if x]
    d["_resumo"] = f"{d.get('razao_social')} — {d.get('situacao')}"
    return d


def exibir_cnpj(d: dict, c=ui.console) -> None:
    ui.section(c, f"CNPJ {d['cnpj_formatado']}")
    sit = (d.get("situacao") or "").upper()
    style = "ok" if sit == "ATIVA" else "erro"
    c.print(Text.assemble(("Situação: ", "chave"), (sit or "?", style),
                          (f"  desde {fmt_date(d.get('data_situacao'))}" if d.get("data_situacao") else "", "dim")))
    if sit and sit != "ATIVA" and d.get("motivo_situacao") and d["motivo_situacao"] != "SEM MOTIVO":
        ui.warn(c, f"Motivo: {d['motivo_situacao']}")
    abertura = d.get("abertura")
    ui.kv(c, [
        ("Razão social", d.get("razao_social")), ("Nome fantasia", d.get("nome_fantasia")),
        ("Tipo", d.get("tipo")),
        ("Abertura", f"{fmt_date(abertura)} ({age(abertura)})" if parse_date(abertura) else abertura),
        ("Natureza jurídica", d.get("natureza_juridica")), ("Porte", d.get("porte")),
        ("Capital social", brl(d.get("capital_social"))),
        ("Simples / MEI", f"{'sim' if d.get('simples') else 'não'} / {'sim' if d.get('mei') else 'não'}"
         if d.get("simples") is not None else None),
        ("Atividade principal", d.get("cnae_principal")),
        ("Endereço", d.get("endereco")), ("CEP", d.get("cep")),
        ("Telefones", d.get("telefones")), ("E-mail", d.get("email")),
    ])
    days = None
    dt = parse_date(abertura)
    if dt:
        days = (date.today() - dt.date()).days
    if days is not None and days < 180:
        ui.warn(c, f"Empresa aberta há apenas {days} dias — cuidado com vendas e cobranças.")
    if d.get("cnaes_secundarios"):
        ui.section(c, f"Atividades secundárias ({len(d['cnaes_secundarios'])})")
        for x in d["cnaes_secundarios"][:20]:
            ui.bullet(c, x)
    if d.get("socios"):
        ui.section(c, f"Sócios e administradores ({len(d['socios'])})")
        for s in d["socios"]:
            c.print(Text.assemble(("• ", "info"), (str(s.get("nome")), "destaque"),
                                  (f"  {s.get('qualificacao') or ''}", "dim")))
            extra = [x for x in [f"desde {fmt_date(s['entrada'])}" if s.get("entrada") else None,
                                 s.get("faixa_etaria") if s.get("faixa_etaria") not in (None, "Não se aplica") else None]
                     if x]
            if extra:
                c.print(Text("    " + " • ".join(extra), style="dim"))
    if d.get("dominio_email"):
        ui.info(c, f"Domínio do e-mail da empresa: {d['dominio_email']} (investigue no menu Domínio)")
    ui.section(c, "Links")
    for label, url in d.get("links", []):
        ui.link_line(c, label, url)
    ui.dim(c, f"Fonte: {d.get('fonte')}. Dados públicos do Cadastro Nacional da Pessoa Jurídica.")


# ---------------------------------------------------------------- CEP

def cep(alvo: str) -> dict:
    c = re.sub(r"\D", "", alvo or "")
    if len(c) != 8:
        raise RuntimeError("CEP deve ter 8 dígitos")
    d: dict = {"cep": f"{c[:5]}-{c[5:]}"}
    erros = []
    try:
        st, j = net.fetch_json(f"https://brasilapi.com.br/api/cep/v2/{c}", ok=(200, 404), timeout=(8, 20))
        if st == 200 and j:
            coords = ((j.get("location") or {}).get("coordinates") or {})
            d.update({"logradouro": j.get("street"), "bairro": j.get("neighborhood"), "cidade": j.get("city"),
                      "uf": j.get("state"), "lat": coords.get("latitude"), "lon": coords.get("longitude"),
                      "fonte": "BrasilAPI"})
    except net.NetError as e:
        erros.append(str(e))
    try:
        st, j = net.fetch_json(f"https://viacep.com.br/ws/{c}/json/", ok=(200, 400), timeout=(8, 20))
        if st == 200 and j and not j.get("erro"):
            for k, v in (("logradouro", j.get("logradouro")), ("bairro", j.get("bairro")),
                         ("cidade", j.get("localidade")), ("uf", j.get("uf"))):
                if v and not d.get(k):
                    d[k] = v
            d.update({"complemento": j.get("complemento") or None, "ibge": j.get("ibge"), "ddd": j.get("ddd"),
                      "estado": j.get("estado"), "regiao": j.get("regiao")})
            d.setdefault("fonte", "ViaCEP")
    except net.NetError as e:
        erros.append(str(e))
    if not d.get("cidade"):
        if erros:
            raise RuntimeError("serviços de CEP indisponíveis: " + "; ".join(erros))
        raise RuntimeError("CEP não encontrado")
    end = ", ".join(x for x in [d.get("logradouro"), d.get("bairro"), d.get("cidade"), d.get("uf")] if x)
    d["endereco"] = end
    links = [("Google Maps", f"https://www.google.com/maps/search/?api=1&query={quote_plus(end + ' ' + d['cep'])}")]
    if d.get("lat") and d.get("lon"):
        links.append(("OpenStreetMap", f"https://www.openstreetmap.org/?mlat={d['lat']}&mlon={d['lon']}#map=17/"
                                       f"{d['lat']}/{d['lon']}"))
        links.append(("Street View", f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={d['lat']},{d['lon']}"))
    d["links"] = links
    d["_resumo"] = end
    return d


def cep_por_endereco(uf: str, cidade: str, rua: str) -> list[dict]:
    if len(cidade) < 3 or len(rua) < 3:
        raise RuntimeError("cidade e rua precisam de pelo menos 3 letras")
    st, j = net.fetch_json(f"https://viacep.com.br/ws/{quote(uf.upper())}/{quote(cidade)}/{quote(rua)}/json/",
                           ok=(200, 400), timeout=(8, 20))
    if st != 200 or not isinstance(j, list):
        return []
    return [{"cep": x.get("cep"), "logradouro": x.get("logradouro"), "complemento": x.get("complemento"),
             "bairro": x.get("bairro"), "cidade": x.get("localidade"), "uf": x.get("uf")} for x in j]


def exibir_cep(d: dict, c=ui.console) -> None:
    ui.section(c, f"CEP {d['cep']}")
    ui.kv(c, [("Logradouro", d.get("logradouro")), ("Complemento", d.get("complemento")), ("Bairro", d.get("bairro")),
              ("Cidade", d.get("cidade")), ("Estado", f"{d.get('estado') or ''} ({d.get('uf')})".strip()),
              ("Região", d.get("regiao")), ("DDD", d.get("ddd")), ("Código IBGE", d.get("ibge")),
              ("Coordenadas", f"{d['lat']}, {d['lon']}" if d.get("lat") else None)])
    if not d.get("logradouro"):
        ui.dim(c, "CEP geral da cidade (sem rua específica).")
    for label, url in d.get("links", []):
        ui.link_line(c, label, url)


# ---------------------------------------------------------------- DDD e bancos

def ddd(alvo: str) -> dict:
    code = re.sub(r"\D", "", alvo or "")[:2]
    if len(code) != 2:
        raise RuntimeError("DDD deve ter 2 dígitos")
    try:
        with open(paths.PKG_DATA / "ddd.json", encoding="utf-8") as f:
            local = json.load(f).get(code)
    except (OSError, ValueError):
        local = None
    d = {"ddd": code, "uf": local[0] if local else None, "area": local[1] if local else None, "cidades": []}
    try:
        st, j = net.fetch_json(f"https://brasilapi.com.br/api/ddd/v1/{code}", ok=(200, 404), timeout=(8, 20))
        if st == 200 and j:
            d["uf"] = d["uf"] or j.get("state")
            d["cidades"] = sorted(j.get("cities") or [])
    except net.NetError as e:
        d["erro"] = str(e)
    if not d["uf"]:
        raise RuntimeError("DDD não existe")
    d["_resumo"] = f"{d['uf']} — {len(d['cidades'])} cidades"
    return d


def exibir_ddd(d: dict, c=ui.console) -> None:
    ui.section(c, f"DDD {d['ddd']}")
    ui.kv(c, [("Estado", d.get("uf")), ("Região", d.get("area")), ("Cidades", len(d["cidades"]) or None)])
    if d["cidades"]:
        c.print(Text(", ".join(x.title() for x in d["cidades"])), overflow="fold")
    elif d.get("erro"):
        ui.warn(c, f"Lista de cidades indisponível: {d['erro']}")


BANCOS = {
    "001": "Banco do Brasil", "033": "Santander", "104": "Caixa Econômica Federal", "237": "Bradesco",
    "341": "Itaú Unibanco", "260": "Nu Pagamentos (Nubank)", "077": "Banco Inter", "336": "C6 Bank",
    "380": "PicPay", "323": "Mercado Pago", "290": "PagSeguro (PagBank)", "756": "Sicoob", "748": "Sicredi",
    "208": "BTG Pactual", "102": "XP Investimentos", "422": "Safra", "041": "Banrisul", "070": "BRB",
    "004": "Banco do Nordeste", "021": "Banestes", "197": "Stone", "403": "Cora", "655": "Banco BV",
    "212": "Banco Original", "623": "Banco Pan", "318": "Banco BMG", "389": "Banco Mercantil", "707": "Daycoval",
    "637": "Sofisa", "136": "Unicred", "133": "Cresol", "085": "Ailos", "097": "Credisis", "274": "Money Plus",
    "301": "BPP (Dock)", "332": "Acesso Soluções", "364": "Efí (Gerencianet)", "383": "Juno (Ebanx)",
    "450": "Fitbank", "461": "Asaas", "536": "Neon", "735": "Neon (Banco Neon)", "613": "Omni", "626": "C6 Consig",
    "746": "Modal", "752": "BNP Paribas", "745": "Citibank", "399": "Kirton", "081": "BancoSeguro",
    "084": "Uniprime", "099": "Uniprime Central", "125": "Banco Genial", "218": "Banco BS2", "082": "Topázio",
    "329": "QI SCD", "348": "XP (Banco XP)", "435": "Delcred", "465": "Capital Consig", "477": "Citibank N.A.",
}


def banco(alvo: str) -> dict:
    code = re.sub(r"\D", "", alvo or "")
    if not code:
        raise RuntimeError("digite o código do banco (ex.: 260)")
    code3 = code.zfill(3)[-3:] if len(code) <= 3 else code
    d = {"codigo": code3, "nome": BANCOS.get(code3)}
    try:
        st, j = net.fetch_json(f"https://brasilapi.com.br/api/banks/v1/{int(code)}", ok=(200, 404), timeout=(8, 20))
        if st == 200 and j:
            d.update({"nome": d["nome"] or j.get("name"), "nome_completo": j.get("fullName"), "ispb": j.get("ispb")})
    except (net.NetError, ValueError) as e:
        d["erro"] = str(e)
    if not d.get("nome") and not d.get("nome_completo"):
        raise RuntimeError("banco não encontrado")
    d["_resumo"] = d.get("nome") or d.get("nome_completo")
    return d


def exibir_banco(d: dict, c=ui.console) -> None:
    ui.section(c, f"Banco {d['codigo']}")
    ui.kv(c, [("Nome", d.get("nome")), ("Razão social", d.get("nome_completo")), ("ISPB", d.get("ispb"))])


# ---------------------------------------------------------------- CPF (só validação, offline)

CPF_REGIAO = {"0": "RS", "1": "DF, GO, MS, MT e TO", "2": "AC, AM, AP, PA, RO e RR", "3": "CE, MA e PI",
              "4": "AL, PB, PE e RN", "5": "BA e SE", "6": "MG", "7": "ES e RJ", "8": "SP", "9": "PR e SC"}


def cpf_valido(s: str) -> bool:
    d = re.sub(r"\D", "", s or "")
    if len(d) != 11 or len(set(d)) == 1:
        return False
    for n in (9, 10):
        tot = sum(int(d[i]) * (n + 1 - i) for i in range(n))
        if (tot * 10) % 11 % 10 != int(d[n]):
            return False
    return True


def cpf_info(s: str) -> dict:
    d = re.sub(r"\D", "", s or "")
    ok = cpf_valido(d)
    out = {"cpf": f"{d[:3]}.{d[3:6]}.{d[6:9]}-{d[9:]}" if len(d) == 11 else d, "valido": ok}
    if ok:
        out["regiao_fiscal"] = CPF_REGIAO[d[8]]
    out["_resumo"] = "válido" if ok else "inválido"
    return out


# ---------------------------------------------------------------- PIX copia e cola (BR Code / EMV)

def _tlv(s: str) -> list[tuple[str, str]]:
    out, i = [], 0
    while i + 4 <= len(s):
        tag, ln = s[i:i + 2], s[i + 2:i + 4]
        if not (tag.isdigit() and ln.isdigit()):
            raise ValueError("formato inválido")
        n = int(ln)
        val = s[i + 4:i + 4 + n]
        if len(val) != n:
            raise ValueError("código cortado/incompleto")
        out.append((tag, val))
        i += 4 + n
    if i != len(s):
        raise ValueError("sobra de caracteres no código")
    return out


def crc16_ccitt(data: str) -> str:
    crc = 0xFFFF
    for byte in data.encode("utf-8"):
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) if crc & 0x8000 else (crc << 1)
            crc &= 0xFFFF
    return f"{crc:04X}"


def tipo_chave(k: str) -> str:
    k = (k or "").strip()
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", k):
        return "aleatória (EVP)"
    if is_email(k):
        return "e-mail"
    if k.startswith("+"):
        return "telefone"
    if re.fullmatch(r"\d{11}", k) and cpf_valido(k):
        return "CPF"
    if cnpj_valido(k):
        return "CNPJ"
    return "desconhecido"


def _jws_payload(text: str) -> dict | None:
    parts = text.strip().split(".")
    if len(parts) != 3:
        return None
    seg = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(seg))
    except (ValueError, TypeError):
        return None


def pix(codigo: str, consultar_dinamico: bool = True) -> dict:
    s = (codigo or "").strip().replace("\n", "").replace("\r", "")
    if not s.startswith("000201"):
        raise RuntimeError("isso não parece um PIX copia e cola (deve começar com 000201)")
    try:
        top = _tlv(s)
    except ValueError as e:
        raise RuntimeError(f"PIX copia e cola inválido: {e}")
    tags = dict(top)
    d: dict = {"codigo": s, "avisos": []}
    crc = tags.get("63")
    d["crc_ok"] = bool(crc) and crc.upper() == crc16_ccitt(s[: s.rfind("6304") + 4])
    if not d["crc_ok"]:
        d["avisos"].append("código de verificação (CRC) não confere: o código foi alterado ou copiado errado")
    d["tipo"] = {"11": "estático (pode ser pago várias vezes)", "12": "dinâmico (uso único)"}.get(tags.get("01", ""),
                                                                                                "estático")
    for tag, val in top:
        if 26 <= int(tag) <= 51:
            try:
                sub = dict(_tlv(val))
            except ValueError:
                continue
            if sub.get("00", "").lower() == "br.gov.bcb.pix":
                d["chave"] = sub.get("01")
                d["descricao"] = sub.get("02")
                d["url_dinamica"] = sub.get("25")
                d["fss"] = sub.get("03")
    if d.get("chave"):
        d["tipo_chave"] = tipo_chave(d["chave"])
    d["valor"] = tags.get("54")
    d["recebedor"] = tags.get("59")
    d["cidade"] = tags.get("60")
    d["cep"] = tags.get("61")
    d["moeda"] = "BRL" if tags.get("53") == "986" else tags.get("53")
    d["pais"] = tags.get("58")
    if tags.get("62"):
        try:
            txid = dict(_tlv(tags["62"])).get("05")
            d["txid"] = txid if txid and txid != "***" else None
        except ValueError:
            pass
    if not d.get("chave") and not d.get("url_dinamica"):
        d["avisos"].append("não tem chave PIX nem URL de cobrança: código suspeito")
    if d.get("url_dinamica") and consultar_dinamico:
        url = d["url_dinamica"]
        url = url if url.startswith("http") else "https://" + url
        try:
            r = net.get(url, timeout=(8, 20), headers={"Accept": "application/jose, application/json, */*"})
            payload = _jws_payload(r.text) if r.status_code == 200 else None
            if payload:
                d["cobranca"] = {
                    "chave": payload.get("chave"), "valor": (payload.get("valor") or {}).get("original"),
                    "txid": payload.get("txid"), "status": payload.get("status"),
                    "solicitacao": payload.get("solicitacaoPagador"),
                    "criacao": (payload.get("calendario") or {}).get("criacao"),
                    "expiracao": (payload.get("calendario") or {}).get("expiracao"),
                    "vencimento": (payload.get("calendario") or {}).get("dataDeVencimento"),
                    "recebedor": (payload.get("recebedor") or {}).get("nome") or
                                 (payload.get("recebedor") or {}).get("nomeFantasia"),
                    "devedor": (payload.get("devedor") or {}).get("nome"),
                }
            else:
                d["erro_dinamico"] = f"não foi possível ler a cobrança (HTTP {r.status_code})"
        except net.NetError as e:
            d["erro_dinamico"] = str(e)
    if d.get("tipo_chave") == "CNPJ":
        d["dica"] = "A chave é um CNPJ: consulte a empresa no menu CNPJ para ver se é quem diz ser."
    d["_resumo"] = f"{d.get('recebedor')} — {brl(d.get('valor')) or 'valor livre'}"
    return d


def exibir_pix(d: dict, c=ui.console) -> None:
    ui.section(c, "PIX copia e cola")
    if d.get("crc_ok"):
        ui.ok(c, "Código íntegro (CRC confere).")
    for a in d.get("avisos", []):
        ui.err(c, a)
    valor = d.get("valor")
    ui.kv(c, [("Recebedor", d.get("recebedor")), ("Cidade", d.get("cidade")), ("CEP", d.get("cep")),
              ("Chave PIX", f"{d['chave']} ({d.get('tipo_chave')})" if d.get("chave") else None),
              ("Valor", brl(valor) if valor else "livre (quem paga digita)"),
              ("Tipo", d.get("tipo")), ("Descrição", d.get("descricao")), ("Identificador", d.get("txid")),
              ("Cobrança em", d.get("url_dinamica"))])
    cob = d.get("cobranca")
    if cob:
        ui.section(c, "Dados da cobrança (lidos do banco do recebedor)")
        ui.kv(c, [("Recebedor", cob.get("recebedor")), ("Chave", cob.get("chave")),
                  ("Valor", brl(cob.get("valor"))), ("Situação", cob.get("status")),
                  ("Mensagem", cob.get("solicitacao")), ("Devedor", cob.get("devedor")),
                  ("Criada em", fmt_date(cob.get("criacao"), True)), ("Vencimento", fmt_date(cob.get("vencimento"))),
                  ("Expira em (s)", cob.get("expiracao"))])
    elif d.get("erro_dinamico"):
        ui.dim(c, f"Cobrança dinâmica: {d['erro_dinamico']}")
    if d.get("dica"):
        ui.info(c, d["dica"])
    ui.dim(c, "Confira se o nome do recebedor é quem você espera ANTES de pagar. Golpistas usam nomes parecidos.")


# ---------------------------------------------------------------- boleto

def _mod10(num: str) -> int:
    tot, w = 0, 2
    for ch in reversed(num):
        p = int(ch) * w
        tot += p // 10 + p % 10
        w = 1 if w == 2 else 2
    return (10 - tot % 10) % 10


def _mod11_banco(num: str) -> int:
    tot, w = 0, 2
    for ch in reversed(num):
        tot += int(ch) * w
        w = 2 if w == 9 else w + 1
    dv = 11 - tot % 11
    return 1 if dv in (0, 10, 11) else dv


def _mod11_arrec(num: str) -> int:
    tot, w = 0, 2
    for ch in reversed(num):
        tot += int(ch) * w
        w = 2 if w == 9 else w + 1
    r = tot % 11
    return 0 if r in (0, 1) else (1 if r == 10 else 11 - r)


def _vencimento(fator: int) -> str | None:
    if fator == 0:
        return None
    antigo = date(1997, 10, 7) + timedelta(days=fator)
    novo = date(2025, 2, 22) + timedelta(days=fator - 1000) if fator >= 1000 else None
    hoje = date.today()
    melhor = antigo
    if novo and abs((novo - hoje).days) < abs((antigo - hoje).days):
        melhor = novo
    return melhor.isoformat()


SEGMENTOS = {"1": "Prefeituras", "2": "Saneamento (água/esgoto)", "3": "Energia elétrica e gás",
             "4": "Telecomunicações", "5": "Órgãos governamentais", "6": "Carnês e empresas (CNPJ)",
             "7": "Multas de trânsito", "9": "Uso exclusivo do banco"}


def boleto(linha: str) -> dict:
    n = re.sub(r"\D", "", linha or "")
    d: dict = {"entrada": n, "avisos": []}
    if n.startswith("8") and len(n) in (44, 48):
        if len(n) == 48:
            blocos = [n[i:i + 12] for i in range(0, 48, 12)]
            barra = "".join(b[:11] for b in blocos)
        else:
            blocos, barra = [], n
        ref = barra[2]
        dvf = _mod10 if ref in "67" else _mod11_arrec
        for i, b in enumerate(blocos, 1):
            if dvf(b[:11]) != int(b[11]):
                d["avisos"].append(f"dígito do bloco {i} não confere (digitação errada ou boleto adulterado)")
        geral = dvf(barra[:3] + barra[4:])
        d["dv_ok"] = geral == int(barra[3])
        if not d["dv_ok"]:
            d["avisos"].append("dígito verificador geral não confere")
        d.update({"tipo": "arrecadação (contas de consumo, tributos, multas)", "codigo_barras": barra,
                  "segmento": SEGMENTOS.get(barra[1], barra[1]),
                  "valor": f"{int(barra[4:15]) / 100:.2f}" if ref in "68" else None,
                  "empresa_id": barra[15:23] if barra[1] == "6" else barra[15:19]})
        if barra[1] == "6":
            d["cnpj_raiz"] = barra[15:23]
    elif len(n) in (47, 44):
        if len(n) == 47:
            c1, c2, c3 = n[0:10], n[10:21], n[21:32]
            for i, campo in enumerate((c1, c2, c3), 1):
                if _mod10(campo[:-1]) != int(campo[-1]):
                    d["avisos"].append(f"dígito do campo {i} não confere (digitação errada ou boleto adulterado)")
            barra = n[0:4] + n[32] + n[33:47] + n[4:9] + n[10:20] + n[21:31]
        else:
            barra = n
        d["dv_ok"] = _mod11_banco(barra[:4] + barra[5:]) == int(barra[4])
        if not d["dv_ok"]:
            d["avisos"].append("dígito verificador geral não confere")
        cod = barra[:3]
        fator = int(barra[5:9])
        d.update({"tipo": "boleto bancário", "codigo_barras": barra, "banco_codigo": cod,
                  "banco": BANCOS.get(cod), "moeda": "Real" if barra[3] == "9" else barra[3],
                  "vencimento": _vencimento(fator), "valor": f"{int(barra[9:19]) / 100:.2f}",
                  "campo_livre": barra[19:]})
        if not d.get("banco"):
            try:
                d["banco"] = banco(cod).get("nome")
            except (RuntimeError, net.NetError):
                pass
    else:
        raise RuntimeError("linha digitável deve ter 47 (bancário) ou 48 (contas) dígitos; código de barras, 44")
    v = d.get("valor")
    d["_resumo"] = f"{d['tipo']} — {brl(v)}" if v else d["tipo"]
    return d


def exibir_boleto(d: dict, c=ui.console) -> None:
    ui.section(c, "Boleto")
    if d.get("dv_ok") and not d["avisos"]:
        ui.ok(c, "Números conferem (dígitos verificadores corretos).")
    for a in d["avisos"]:
        ui.err(c, a)
    venc = d.get("vencimento")
    ui.kv(c, [("Tipo", d.get("tipo")), ("Banco emissor", f"{d.get('banco_codigo')} - {d.get('banco') or '?'}"
                                         if d.get("banco_codigo") else None),
              ("Segmento", d.get("segmento")), ("Valor", brl(d.get("valor"))),
              ("Vencimento", fmt_date(venc) if venc else ("sem vencimento" if d.get("banco_codigo") else None)),
              ("CNPJ raiz do emissor", d.get("cnpj_raiz")), ("Código de barras", d.get("codigo_barras"))])
    ui.dim(c, "Golpe comum: boleto falso com banco/beneficiário diferente. Ao pagar, confira o nome do "
              "beneficiário mostrado pelo app do banco.")


# ---------------------------------------------------------------- menu

def interativo() -> None:
    c = ui.console
    ui.section(c, "Consultas Brasil")
    op = ui.ask_choice("Escolha", [("1", "CNPJ (empresa, sócios, situação)"), ("2", "CEP (endereço)"),
                                   ("3", "Buscar CEP pelo endereço"), ("4", "DDD (cidades)"),
                                   ("5", "Banco (código)"), ("6", "Validar CPF (offline)"),
                                   ("7", "Decodificar PIX copia e cola (antes de pagar)"),
                                   ("8", "Decodificar boleto (linha digitável)")], "1")
    try:
        if op == "1":
            alvo = ui.ask("CNPJ")
            with ui.spinner("Consultando a base da Receita Federal..."):
                d = cnpj(alvo)
            exibir_cnpj(d, c)
            report.finish(TOOL, d["cnpj_formatado"], d, exibir_cnpj)
        elif op == "2":
            with ui.spinner("Consultando CEP..."):
                d = cep(ui.ask("CEP"))
            exibir_cep(d, c)
            report.finish(TOOL, d["cep"], d, exibir_cep)
        elif op == "3":
            uf = ui.ask("UF (ex.: SP)")
            cidade = ui.ask("Cidade")
            rua = ui.ask("Rua (parte do nome)")
            with ui.spinner("Procurando..."):
                lst = cep_por_endereco(uf, cidade, rua)
            if not lst:
                ui.warn(c, "Nada encontrado.")
            for x in lst[:50]:
                c.print(Text.assemble((f"{x['cep']}  ", "chave"),
                                      (", ".join(v for v in [x["logradouro"], x["complemento"], x["bairro"]] if v), "")),
                        overflow="fold")
        elif op == "4":
            with ui.spinner("Consultando DDD..."):
                d = ddd(ui.ask("DDD"))
            exibir_ddd(d, c)
        elif op == "5":
            d = banco(ui.ask("Código do banco"))
            exibir_banco(d, c)
        elif op == "6":
            d = cpf_info(ui.ask("CPF"))
            ui.section(c, "CPF")
            if d["valido"]:
                ui.ok(c, f"{d['cpf']} é um CPF válido (dígitos conferem).")
                ui.kv(c, [("Região fiscal", d["regiao_fiscal"] + " (onde foi emitido)")])
            else:
                ui.err(c, f"{d['cpf']} é INVÁLIDO (número inventado ou digitado errado).")
            ui.dim(c, "Só a matemática do número é verificada; nenhum dado é consultado ou enviado.")
        elif op == "7":
            codigo = ui.ask("Cole o PIX copia e cola")
            with ui.spinner("Lendo o código..."):
                d = pix(codigo)
            exibir_pix(d, c)
            report.finish(TOOL, f"PIX {d.get('recebedor') or ''}".strip(), d, exibir_pix)
        elif op == "8":
            d = boleto(ui.ask("Linha digitável ou código de barras"))
            exibir_boleto(d, c)
            report.finish(TOOL, "boleto", d, exibir_boleto)
    except (RuntimeError, net.NetError) as e:
        ui.err(c, str(e))

"""Vazamentos: senha (k-anonimato, a senha nunca sai do aparelho) e e-mail (XposedOrNot / HIBP)."""
from __future__ import annotations

import getpass
import hashlib
import math
import re
from urllib.parse import quote

from rich.text import Text

from ..core import net, report, ui
from ..core.config import cfg
from ..core.util import fmt_int

TOOL = "vazamentos"

DATA_PT = {
    "email addresses": "e-mails", "passwords": "senhas", "usernames": "nomes de usuário", "names": "nomes",
    "phone numbers": "telefones", "ip addresses": "endereços IP", "dates of birth": "datas de nascimento",
    "physical addresses": "endereços", "genders": "gênero", "geographic locations": "localização",
    "password hints": "dicas de senha", "credit cards": "cartões de crédito", "partial credit card data":
    "dados parciais de cartão", "social media profiles": "perfis sociais", "job titles": "cargos",
    "employers": "empregadores", "government issued ids": "documentos (CPF/RG)", "bank account numbers":
    "contas bancárias", "security questions and answers": "perguntas de segurança", "device information":
    "dados do aparelho", "auth tokens": "tokens de acesso", "website activity": "atividade no site",
    "purchases": "compras", "salaries": "salários", "education levels": "escolaridade", "spoken languages":
    "idiomas", "marital statuses": "estado civil", "nationalities": "nacionalidade", "income levels": "renda",
    "occupations": "profissões", "avatars": "fotos de perfil", "private messages": "mensagens privadas",
    "browser user agent details": "navegador", "time zones": "fuso horário", "vehicle details": "veículos",
    "family members' names": "nomes de familiares", "religions": "religião", "sexual orientations":
    "orientação sexual", "biometric data": "dados biométricos", "historical passwords": "senhas antigas",
    "account balances": "saldos", "personal health data": "dados de saúde", "drinking habits": "hábitos",
    "physical attributes": "atributos físicos", "credit status information": "situação de crédito",
}

COMMON = ["123456", "senha", "password", "qwerty", "abc123", "111111", "brasil", "amor", "deus", "jesus",
          "flamengo", "corinthians", "palmeiras", "saopaulo", "vasco", "gremio", "cruzeiro", "admin", "iloveyou",
          "102030", "mudar", "teste", "welcome", "dragon", "princesa", "gabriel", "felipe", "mateus", "minecraft"]


def password_pwned(pw: str) -> int:
    """Quantas vezes a senha apareceu em vazamentos (HIBP Pwned Passwords).
    Só os 5 primeiros caracteres do hash SHA-1 são enviados."""
    h = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    prefix, suffix = h[:5], h[5:]
    r = net.get(f"https://api.pwnedpasswords.com/range/{prefix}", headers={"Add-Padding": "true"}, timeout=15)
    if r.status_code != 200:
        raise net.NetError(f"serviço indisponível (HTTP {r.status_code})")
    for line in r.text.splitlines():
        s, _, cnt = line.partition(":")
        if s.strip() == suffix:
            try:
                return int(cnt.strip())
            except ValueError:
                return 0
    return 0


def _crack_time(bits: float) -> str:
    secs = (2 ** bits) / 2 / 1e10  # 10 bilhões de tentativas/s (ataque offline com GPU)
    for unit, n in (("séculos", 3.15e9), ("anos", 3.15e7), ("dias", 86400), ("horas", 3600), ("minutos", 60)):
        if secs >= n:
            v = secs / n
            return ("mais de 1 milhão de séculos" if unit == "séculos" and v > 1e6 else f"~{v:,.0f} {unit}").replace(",", ".")
    return "menos de 1 minuto"


def strength(pw: str) -> dict:
    pool = 0
    if re.search(r"[a-z]", pw):
        pool += 26
    if re.search(r"[A-Z]", pw):
        pool += 26
    if re.search(r"\d", pw):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", pw):
        pool += 33
    bits = len(pw) * math.log2(pool) if pool else 0
    problems = []
    low = pw.lower()
    if len(pw) < 8:
        problems.append("muito curta (use 12+ caracteres)")
    elif len(pw) < 12:
        problems.append("poderia ser mais longa (12+ caracteres)")
    if re.search(r"(.)\1{2,}", pw):
        problems.append("caracteres repetidos")
        bits *= 0.8
    seqs = ["0123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm"]
    if any(low[i:i + 4] in s or low[i:i + 4][::-1] in s for s in seqs for i in range(max(0, len(low) - 3))):
        problems.append("sequência previsível (1234, abcd, qwerty)")
        bits *= 0.75
    if re.search(r"(19[5-9]\d|20[0-3]\d)", pw):
        problems.append("contém um ano (datas são fáceis de adivinhar)")
        bits *= 0.85
    if any(w in low for w in COMMON):
        problems.append("contém palavra/senha muito comum")
        bits *= 0.6
    if pool <= 36:
        problems.append("use letras maiúsculas, minúsculas, números e símbolos")
    if bits < 28:
        label = "muito fraca"
    elif bits < 40:
        label = "fraca"
    elif bits < 60:
        label = "razoável"
    elif bits < 80:
        label = "forte"
    else:
        label = "muito forte"
    return {"entropia_bits": round(bits, 1), "nivel": label, "problemas": problems,
            "tempo_quebra": _crack_time(bits)}


def xposedornot(email: str) -> dict:
    st, j = net.fetch_json("https://api.xposedornot.com/v1/breach-analytics", params={"email": email},
                           ok=(200, 404), timeout=25)
    if st == 404 or not j:
        return {"encontrado": False, "vazamentos": []}
    details = ((j.get("ExposedBreaches") or {}).get("breaches_details")) or []
    out = []
    for b in details:
        out.append({
            "nome": b.get("breach"), "dominio": b.get("domain"), "ano": b.get("xposed_date"),
            "registros": b.get("xposed_records"), "setor": b.get("industry"),
            "dados": [DATA_PT.get(x.strip().lower(), x.strip()) for x in (b.get("xposed_data") or "").split(";") if x.strip()],
            "senha": {"plaintext": "texto puro", "easytocrack": "fácil de quebrar",
                      "hardtocrack": "difícil de quebrar", "unknown": "desconhecido"}.get(b.get("password_risk"),
                                                                                         b.get("password_risk")),
            "verificado": b.get("verified"), "descricao": b.get("details"),
        })
    metrics = j.get("BreachMetrics") or {}
    risk = (metrics.get("risk") or [{}])[0] if isinstance(metrics.get("risk"), list) else {}
    pastes = (j.get("PastesSummary") or {}).get("cnt") or 0
    return {"encontrado": bool(out), "vazamentos": sorted(out, key=lambda x: str(x.get("ano") or ""), reverse=True),
            "risco": risk.get("risk_label"), "pastes": pastes}


def hibp(email: str) -> list | None:
    key = cfg.api_key("hibp")
    if not key:
        return None
    st, j = net.fetch_json(f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}",
                           params={"truncateResponse": "false"}, ok=(200, 404),
                           headers={"hibp-api-key": key, "user-agent": "Claude-Osint"})
    if st == 404:
        return []
    return [{"nome": b.get("Title") or b.get("Name"), "dominio": b.get("Domain"), "data": b.get("BreachDate"),
             "registros": b.get("PwnCount"), "dados": [DATA_PT.get(x.lower(), x) for x in b.get("DataClasses", [])],
             "verificado": b.get("IsVerified")} for b in j or []]


def exibir_senha(d: dict, c=ui.console) -> None:
    ui.section(c, "Verificação de senha")
    n = d.get("vezes")
    if n is None:
        ui.warn(c, f"Não foi possível consultar vazamentos: {d.get('erro')}")
    elif n > 0:
        ui.err(c, f"Esta senha apareceu {fmt_int(n)} vezes em vazamentos! Não use mais em lugar nenhum.")
    else:
        ui.ok(c, "Esta senha não aparece na base de vazamentos do Have I Been Pwned.")
    s = d["forca"]
    style = {"muito fraca": "erro", "fraca": "erro", "razoável": "aviso"}.get(s["nivel"], "ok")
    c.print(Text.assemble(("Força: ", "chave"), (s["nivel"].upper(), style),
                          (f"  (~{s['entropia_bits']} bits; quebra offline: {s['tempo_quebra']})", "dim")))
    for p in s["problemas"]:
        ui.bullet(c, p, mark="!", mark_style="aviso")
    ui.dim(c, "Privacidade: só os 5 primeiros caracteres do hash SHA-1 saem do aparelho (k-anonimato).")


def exibir_email(d: dict, c=ui.console) -> None:
    ui.section(c, f"Vazamentos do e-mail {d['email']}")
    x = d.get("xposedornot") or {}
    if d.get("erro_xon"):
        ui.warn(c, f"XposedOrNot indisponível: {d['erro_xon']}")
    vaz = x.get("vazamentos") or []
    h = d.get("hibp")
    if not vaz and not h:
        if not d.get("erro_xon"):
            ui.ok(c, "Nenhum vazamento público conhecido para este e-mail.")
    else:
        total = len(vaz) + len(h or [])
        ui.err(c, f"Encontrado em {total} vazamento(s). Troque as senhas dessas contas e ative 2FA.")
        if x.get("risco"):
            ui.kv(c, [("Nível de risco", x["risco"])])
        for b in vaz:
            c.print(Text.assemble(("• ", "erro"), (str(b.get("nome")), "destaque"),
                                  (f"  {b.get('ano') or ''}  {b.get('dominio') or ''}", "dim")))
            ui.kv(c, [("  Dados expostos", b.get("dados")), ("  Senhas", b.get("senha")),
                      ("  Registros", fmt_int(b["registros"]) if b.get("registros") else None)])
        for b in h or []:
            c.print(Text.assemble(("• ", "erro"), (str(b.get("nome")), "destaque"),
                                  (f"  {b.get('data') or ''}  (HIBP)", "dim")))
            ui.kv(c, [("  Dados expostos", b.get("dados"))])
    if x.get("pastes"):
        ui.warn(c, f"Também aparece em {x['pastes']} paste(s) públicos.")
    if h is None:
        ui.dim(c, "Dica: com uma chave do Have I Been Pwned (paga) em Configurações, a busca fica ainda mais completa.")


def coletar_email(email: str) -> dict:
    email = email.strip().lower()
    d = {"email": email}
    try:
        d["xposedornot"] = xposedornot(email)
    except net.NetError as e:
        d["erro_xon"] = str(e)
    try:
        d["hibp"] = hibp(email)
    except net.NetError as e:
        d["erro_hibp"] = str(e)
    n = len((d.get("xposedornot") or {}).get("vazamentos", [])) + len(d.get("hibp") or [])
    d["_resumo"] = f"{n} vazamentos"
    return d


def interativo() -> None:
    c = ui.console
    ui.section(c, "Vazamentos de dados")
    op = ui.ask_choice("O que verificar?", [("1", "Uma senha (a senha não é enviada)"),
                                            ("2", "Um e-mail")], "1")
    if op == "1":
        try:
            pw = getpass.getpass("Digite a senha (não aparece na tela): ")
        except (EOFError, KeyboardInterrupt):
            return
        if not pw:
            return
        d = {"forca": strength(pw)}
        with ui.spinner("Consultando base de senhas vazadas..."):
            try:
                d["vezes"] = password_pwned(pw)
            except net.NetError as e:
                d["vezes"] = None
                d["erro"] = str(e)
        del pw
        exibir_senha(d, c)
        return  # relatório de senha não é salvo por segurança
    email = ui.ask("E-mail")
    with ui.spinner("Consultando bases de vazamentos..."):
        d = coletar_email(email)
    exibir_email(d, c)
    report.finish(TOOL, email, d, exibir_email)

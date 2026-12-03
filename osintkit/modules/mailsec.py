"""Análise de segurança de e-mail de um domínio (MX, SPF, DMARC, DKIM) e provedores de e-mail/DNS."""
from __future__ import annotations

import re

from ..core import dns
from ..core.util import parallel

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2",
                  "smtp", "mandrill", "zoho", "protonmail", "protonmail2", "hs1", "hs2", "key1", "everlytickey1",
                  "titan1", "hostingermail1", "sendgrid", "mailjet", "amazonses", "cm", "sig1"]

MX_PROVIDERS = [
    ("google.com", "Google Workspace / Gmail"), ("googlemail.com", "Google Workspace / Gmail"),
    ("outlook.com", "Microsoft 365 / Outlook"), ("protection.outlook", "Microsoft 365 / Outlook"),
    ("zoho", "Zoho Mail"), ("titan.email", "Titan (Hostinger/HostGator)"), ("hostinger", "Hostinger"),
    ("secureserver.net", "GoDaddy"), ("locaweb", "Locaweb"), ("kinghost", "KingHost"), ("umbler", "Umbler"),
    ("uhserver", "UOL Host"), ("uolhost", "UOL Host"), ("hostgator", "HostGator"), ("websitewelcome", "HostGator"),
    ("registro.br", "Registro.br"), ("pphosted", "Proofpoint"), ("mimecast", "Mimecast"),
    ("amazonaws", "Amazon SES"), ("mailgun", "Mailgun"), ("sendgrid", "SendGrid"), ("yandex", "Yandex"),
    ("icloud.com", "iCloud"), ("protonmail", "Proton Mail"), ("proton.me", "Proton Mail"),
    ("mx.cloudflare.net", "Cloudflare Email Routing"), ("improvmx", "ImprovMX"), ("forwardemail", "Forward Email"),
    ("mail.ru", "Mail.ru"), ("yahoodns", "Yahoo"), ("messagelabs", "Broadcom/Symantec"),
    ("barracudanetworks", "Barracuda"), ("hostnet", "Hostnet"), ("ovh", "OVH"), ("ionos", "IONOS"),
]

NS_PROVIDERS = [
    ("cloudflare.com", "Cloudflare"), ("awsdns", "Amazon Route 53"), ("domaincontrol.com", "GoDaddy"),
    ("dns.br", "Registro.br"), ("registro.br", "Registro.br"), ("hostgator", "HostGator"), ("locaweb", "Locaweb"),
    ("azure-dns", "Microsoft Azure"), ("googledomains", "Google"), ("ns-cloud", "Google Cloud DNS"),
    ("wixdns", "Wix"), ("hostinger", "Hostinger"), ("dns-parking", "Hostinger"), ("vercel-dns", "Vercel"),
    ("netlify", "Netlify"), ("digitalocean", "DigitalOcean"), ("linode", "Linode/Akamai"), ("nsone", "NS1"),
    ("dnsimple", "DNSimple"), ("registrar-servers", "Namecheap"), ("kinghost", "KingHost"), ("umbler", "Umbler"),
    ("uolhost", "UOL Host"), ("ultradns", "UltraDNS"), ("akam.net", "Akamai"), ("dynect", "Oracle Dyn"),
    ("squarespacedns", "Squarespace"), ("shopify", "Shopify"), ("websitewelcome", "HostGator"),
]


def provider(hosts: list[str], table) -> list[str]:
    out = []
    for h in hosts:
        for pat, name in table:
            if pat in h.lower() and name not in out:
                out.append(name)
    return out


def _spf_eval(spf: str | None) -> dict:
    if not spf:
        return {"registro": None, "nivel": "ausente", "texto": "sem SPF: qualquer servidor pode enviar em nome do domínio"}
    m = re.search(r"([~+?-])?all\b", spf)
    q = m.group(1) if m else None
    includes = re.findall(r"\binclude:(\S+)", spf)
    lookups = len(includes) + len(re.findall(r"\b(?:a|mx|ptr|exists)(?::|\b)", spf)) + spf.count("redirect=")
    if q == "-":
        nivel, txt = "forte", "-all: rejeita servidores não autorizados"
    elif q == "~":
        nivel, txt = "médio", "~all: só marca como suspeito (softfail)"
    elif q == "?":
        nivel, txt = "fraco", "?all: neutro, não protege"
    elif q == "+":
        nivel, txt = "perigoso", "+all: autoriza QUALQUER servidor (falsificação liberada)"
    elif "redirect=" in spf:
        nivel, txt = "médio", "usa redirect para outra política"
    else:
        nivel, txt = "fraco", "sem regra 'all' no final"
    if lookups > 10:
        txt += f" — atenção: ~{lookups} consultas DNS (limite é 10)"
    return {"registro": spf, "nivel": nivel, "texto": txt, "includes": includes}


def _dmarc_eval(dmarc: str | None) -> dict:
    if not dmarc:
        return {"registro": None, "nivel": "ausente", "texto": "sem DMARC: e-mails falsos não são bloqueados"}
    tags = dict(re.findall(r"(\w+)\s*=\s*([^;]+)", dmarc))
    p = tags.get("p", "").strip().lower()
    pct = tags.get("pct", "100").strip()
    nivel = {"reject": "forte", "quarantine": "médio", "none": "fraco"}.get(p, "fraco")
    txt = {"reject": "p=reject: e-mails falsos são rejeitados",
           "quarantine": "p=quarantine: e-mails falsos vão para spam",
           "none": "p=none: só monitora, não bloqueia nada"}.get(p, "política inválida")
    if pct != "100":
        txt += f" (aplicada a só {pct}% das mensagens)"
    return {"registro": dmarc, "nivel": nivel, "texto": txt, "politica": p,
            "relatorios": [x.strip() for x in tags.get("rua", "").split(",") if x.strip()]}


def analyze(domain: str, check_dkim: bool = True) -> dict:
    tasks = {
        "mx": lambda: dns.mx_hosts(domain),
        "txt": lambda: dns.records(domain, "TXT"),
        "dmarc": lambda: dns.records(f"_dmarc.{domain}", "TXT"),
        "bimi": lambda: dns.records(f"default._bimi.{domain}", "TXT"),
        "mta_sts": lambda: dns.records(f"_mta-sts.{domain}", "TXT"),
    }
    if check_dkim:
        for sel in DKIM_SELECTORS:
            tasks[f"dkim:{sel}"] = (lambda s=sel: dns.records(f"{s}._domainkey.{domain}", "TXT"))
    res = parallel(tasks, max_workers=16)

    def val(k):
        return (res.get(k) or (None, None))[0] or []
    mx = val("mx")
    txt = val("txt")
    spf = next((t for t in txt if t.lower().startswith("v=spf1")), None)
    dmarc = next((t for t in val("dmarc") if t.lower().startswith("v=dmarc1")), None)
    dkim = [k.split(":", 1)[1] for k in res if k.startswith("dkim:") and
            any("p=" in t or "v=dkim1" in t.lower() for t in val(k))]
    spf_r, dmarc_r = _spf_eval(spf), _dmarc_eval(dmarc)
    if not mx:
        risco = "domínio não recebe e-mails (sem MX)"
    elif dmarc_r["nivel"] == "forte" and spf_r["nivel"] in ("forte", "médio"):
        risco = "baixo: é difícil falsificar e-mails deste domínio"
    elif dmarc_r["nivel"] in ("ausente", "fraco") or spf_r["nivel"] in ("ausente", "perigoso", "fraco"):
        risco = "ALTO: é possível enviar e-mails falsos se passando por este domínio (spoofing)"
    else:
        risco = "médio"
    verif = [t for t in txt if re.match(r"^(google-site-verification|facebook-domain-verification|MS=|"
                                        r"apple-domain-verification|atlassian-domain-verification|"
                                        r"docusign=|adobe-idp-site-verification|zoho-verification|"
                                        r"stripe-verification|globalsign|have-i-been-pwned|openai-domain|"
                                        r"_?[a-z0-9-]+-(?:site|domain)-verification)", t, re.I)]
    return {
        "mx": [f"{p} {h}" for p, h in mx],
        "provedor_email": provider([h for _p, h in mx], MX_PROVIDERS),
        "spf": spf_r,
        "dmarc": dmarc_r,
        "dkim_seletores": dkim,
        "bimi": bool(val("bimi")),
        "mta_sts": bool(val("mta_sts")),
        "verificacoes_txt": verif[:15],
        "risco_spoofing": risco,
    }

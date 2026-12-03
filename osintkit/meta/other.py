"""Outros formatos com valor investigativo: executáveis Windows (.exe/.dll), atalhos .lnk, bancos SQLite,
SVG/HTML salvos e textos (extração de e-mails, links, IPs, telefones e carteiras cripto)."""
from __future__ import annotations

import ipaddress
import re
import sqlite3
import struct
from datetime import datetime, timezone

from . import images
from .docs import USER_PATH, _filetime

# ---------------------------------------------------------------- indicadores (IOCs) em texto

IOC_PATTERNS = {
    "emails": re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b"),
    "links": re.compile(r"\b(?:https?|ftp)://[^\s\"'<>()\[\]{}\x00-\x1f\x7f]{3,2000}", re.I),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "bitcoin": re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "ethereum": re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    "tron": re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b"),
    "telefones_br": re.compile(r"(?<!\d)(?:\+?55[\s-]?)?\(?[1-9]{2}\)?[\s-]?9?\d{4}[\s-]?\d{4}(?!\d)"),
    "cpf": re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)"),
    "cnpj": re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}(?!\d)"),
    "chaves_pix_aleatorias": re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b"),
    "telegram": re.compile(r"(?:t\.me|telegram\.me)/[A-Za-z0-9_+]{4,64}", re.I),
    "whatsapp": re.compile(r"(?:wa\.me|api\.whatsapp\.com/send\?phone=|chat\.whatsapp\.com)/?[A-Za-z0-9+=]{6,64}",
                           re.I),
}
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58check(addr: str) -> bool:
    import hashlib
    n = 0
    for ch in addr:
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    return len(raw) == 25 and hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:]


def iocs(text: str, limit: int = 100) -> dict:
    out: dict = {}
    if not text:
        return out
    text = text[:5_000_000]
    for name, rx in IOC_PATTERNS.items():
        found = list(dict.fromkeys(m.group(0).strip(".,;:") for m in rx.finditer(text)))
        if name == "ipv4":
            found = [x for x in found if _public(x)]
        elif name == "bitcoin":
            found = [x for x in found if x.startswith("bc1") or _b58check(x)]
        elif name == "emails":
            found = [x for x in found if not re.search(r"\.(png|jpe?g|gif|svg|webp|css|js)$", x, re.I)]
        elif name == "telefones_br":
            found = [x for x in found if len(re.sub(r"\D", "", x)) in (10, 11, 12, 13)]
        elif name == "cpf":
            from ..modules.brasil import cpf_valido
            found = [x for x in found if cpf_valido(x)]
        elif name == "cnpj":
            from ..modules.brasil import cnpj_valido
            found = [x for x in found if cnpj_valido(x)]
        if found:
            out[name] = found[:limit]
    return out


def _public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


def analyze_text(data: bytes, res: dict) -> None:
    for enc in ("utf-8", "utf-16", "cp1252"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = data.decode("latin-1", "ignore")
    res["grupos"]["Texto"] = {"caracteres": len(text), "linhas": text.count("\n") + 1}
    found = iocs(text)
    if found:
        res["indicadores"] = found
    users = sorted({m.group(1) for m in USER_PATH.finditer(text[:2_000_000])})
    if users:
        res["usuarios_windows"] = users[:30]


# ---------------------------------------------------------------- SVG / HTML

def analyze_svg(data: bytes, res: dict) -> None:
    res["formato"] = "SVG"
    text = data[:5_000_000].decode("utf-8", "ignore")
    for tag, label in (("dc:creator", "autor"), ("dc:title", "titulo"), ("dc:date", "data_criacao"),
                       ("dc:rights", "copyright"), ("dc:description", "descricao")):
        m = re.search(rf"<{tag}\b[^>]*>(.*?)</{tag}>", text, re.S)
        if m:
            v = re.sub(r"<[^>]+>", " ", m.group(1)).strip()
            if v:
                res["chave"][label] = re.sub(r"\s+", " ", v)[:300]
    for pat, label in ((r"inkscape:version=\"([^\"]+)\"", "Inkscape"), (r"Generator: ([^-]+?) -->", None),
                       (r"<!-- Created with ([^>]+?) -->", None)):
        m = re.search(pat, text)
        if m:
            res["chave"].setdefault("software", f"{label} {m.group(1)}" if label else m.group(1).strip())
    m = re.search(r'sodipodi:docname="([^"]+)"', text)
    if m:
        res["chave"]["nome_original"] = m.group(1)
    m = re.search(r'inkscape:export-filename="([^"]+)"', text)
    if m:
        res["caminhos_locais"] = [m.group(1)]
    users = sorted({mm.group(1) for mm in USER_PATH.finditer(text)})
    if users:
        res["usuarios_windows"] = users
    if re.search(r"<script\b|\bon(?:load|click|mouseover|error)\s*=|javascript:", text, re.I):
        res["avisos"].append("SVG contém JavaScript: pode executar código ao ser aberto no navegador "
                             "(usado em golpes de phishing)")
    if re.search(r"<foreignObject\b", text, re.I):
        res["extras"].append("SVG com conteúdo HTML embutido (foreignObject)")
    links = re.findall(r'(?:xlink:)?href="(https?://[^"]+)"', text)
    if links:
        res["links"] = list(dict.fromkeys(links))[:100]
    if "<x:xmpmeta" in text:
        images.merge_xmp(res, data)


def analyze_html(data: bytes, res: dict) -> None:
    res["formato"] = "HTML"
    text = data[:8_000_000].decode("utf-8", "ignore")
    k = res["chave"]
    m = re.search(r"<title[^>]*>(.*?)</title>", text, re.S | re.I)
    if m:
        k["titulo"] = re.sub(r"\s+", " ", m.group(1)).strip()[:300]
    for name, label in (("generator", "software"), ("author", "autor"), ("description", "descricao"),
                        ("og:site_name", "site"), ("og:url", "url_original")):
        mm = re.search(rf'<meta[^>]+(?:name|property)=["\']{re.escape(name)}["\'][^>]*content=["\']([^"\']*)', text,
                       re.I) or re.search(rf'<meta[^>]+content=["\']([^"\']*)["\'][^>]*(?:name|property)='
                                          rf'["\']{re.escape(name)}["\']', text, re.I)
        if mm and mm.group(1).strip():
            k[label] = mm.group(1).strip()[:300]
    m = re.search(r"<!-- saved from url=\(\d+\)(\S+) -->", text)
    if m:
        k["salvo_de"] = m.group(1)
    m = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)', text, re.I)
    if m:
        k.setdefault("url_original", m.group(1))
    forms = re.findall(r"<form\b[^>]*>", text, re.I)
    pw = len(re.findall(r'type=["\']?password', text, re.I))
    actions = [a for f in forms for a in re.findall(r'action=["\']([^"\']+)', f, re.I)]
    if forms:
        res["grupos"]["Formulários"] = {"quantidade": len(forms), "campos_senha": pw, "envia_para": actions[:10]}
    if pw and any(a.startswith("http") for a in actions):
        res["avisos"].append("página com campo de SENHA que envia para outro site: típico de página de phishing")
    if re.search(r"atob\(|unescape\(|eval\(|document\.write\(unescape", text):
        res["extras"].append("JavaScript ofuscado (atob/eval/unescape)")
    if re.search(r"api\.telegram\.org/bot", text):
        res["avisos"].append("envia dados para um bot do Telegram (técnica comum de kits de phishing)")
    found = iocs(re.sub(r"<[^>]+>", " ", text) + " " + " ".join(re.findall(r'(?:href|src|action)=["\']([^"\']+)', text)))
    if found:
        res["indicadores"] = found


# ---------------------------------------------------------------- executável Windows (PE)

PE_MACHINES = {0x14C: "x86 (32 bits)", 0x8664: "x64 (64 bits)", 0x1C0: "ARM", 0xAA64: "ARM64", 0x200: "Itanium"}
VERSION_KEYS = ("CompanyName", "FileDescription", "FileVersion", "InternalName", "LegalCopyright",
                "OriginalFilename", "ProductName", "ProductVersion", "Comments", "LegalTrademarks", "PrivateBuild",
                "SpecialBuild")
VERSION_LABELS = {"CompanyName": "empresa", "FileDescription": "descricao", "FileVersion": "versao",
                  "InternalName": "nome_interno", "LegalCopyright": "copyright", "OriginalFilename": "nome_original",
                  "ProductName": "produto", "ProductVersion": "versao_produto", "Comments": "comentarios"}


def analyze_pe(data: bytes, res: dict) -> None:
    res["formato"] = "Executável Windows (PE)"
    res["avisos"].append("é um PROGRAMA do Windows: não execute se não confiar na origem")
    try:
        off = struct.unpack("<I", data[0x3C:0x40])[0]
        if data[off:off + 4] != b"PE\x00\x00":
            res["avisos"].append("cabeçalho PE inválido (pode ser outro tipo de executável MZ)")
            return
        machine, nsec, ts = struct.unpack("<HHI", data[off + 4:off + 12])
        chars = struct.unpack("<H", data[off + 22:off + 24])[0]
        magic = struct.unpack("<H", data[off + 24:off + 26])[0]
        g = res["grupos"].setdefault("Executável", {})
        g["arquitetura"] = PE_MACHINES.get(machine, hex(machine))
        g["tipo"] = "DLL (biblioteca)" if chars & 0x2000 else "programa (.exe)"
        g["secoes"] = nsec
        if 0 < ts < 0xFFFFFFF0:
            dt = datetime.fromtimestamp(ts, tz=timezone.utc)
            if 1995 <= dt.year <= datetime.now().year + 1:
                res["chave"]["data_compilacao"] = dt.isoformat()
            else:
                g["data_compilacao"] = f"inválida/forjada ({dt.year}) — comum em builds reprodutíveis ou malware"
        sub_off = off + 24 + 68
        if magic in (0x10B, 0x20B) and sub_off + 2 <= len(data):
            sub = struct.unpack("<H", data[sub_off:sub_off + 2])[0]
            g["subsistema"] = {2: "janela (GUI)", 3: "console", 1: "driver nativo", 10: "EFI"}.get(sub, str(sub))
        sec_start = off + 24 + struct.unpack("<H", data[off + 20:off + 22])[0]
        names = []
        for i in range(min(nsec, 40)):
            s = data[sec_start + i * 40:sec_start + i * 40 + 8].split(b"\x00")[0].decode("latin-1", "ignore")
            names.append(s)
        g["nomes_secoes"] = ", ".join(names)
        packers = [p for p, sig in (("UPX", "UPX"), ("Themida", ".themida"), ("VMProtect", ".vmp"),
                                    ("ASPack", ".aspack"), ("MPRESS", ".MPRESS"), ("Enigma", ".enigma"))
                   if any(n.startswith(sig) for n in names)]
        if packers:
            res["avisos"].append(f"executável compactado/protegido com {', '.join(packers)} (esconde o código)")
    except (struct.error, IndexError, ValueError, OverflowError, OSError):
        res["avisos"].append("cabeçalho do executável corrompido")
    _pe_strings(data, res)


def _pe_strings(data: bytes, res: dict) -> None:
    k = res["chave"]
    blob = data[:60_000_000]
    for key in VERSION_KEYS:
        pat = key.encode("utf-16-le") + b"\x00\x00"
        i = blob.find(pat)
        if i == -1:
            continue
        j = i + len(pat)
        while j < len(blob) - 1 and blob[j:j + 2] == b"\x00\x00" and (j - i) < len(pat) + 4:
            j += 2
        end = j
        while end < len(blob) - 1 and blob[end:end + 2] != b"\x00\x00" and end - j < 600:
            end += 2
        v = blob[j:end].decode("utf-16-le", "ignore").strip()
        if v and v.isprintable():
            k[VERSION_LABELS.get(key, key)] = v
    m = re.search(rb"RSDS.{20}([\x20-\x7e]{4,260}?\.pdb)\x00", blob, re.S)
    if m:
        pdb = m.group(1).decode("latin-1")
        k["caminho_pdb"] = pdb
        res["extras"].append("Caminho de compilação (PDB) gravado no programa: revela pasta/usuário do "
                             "computador de quem compilou")
        u = USER_PATH.search(pdb)
        if u:
            res["usuarios_windows"] = [u.group(1)]
    if b"_CorExeMain" in blob or b"mscoree.dll" in blob.lower():
        res["grupos"].setdefault("Executável", {})["plataforma"] = ".NET"
    if b"Go build ID:" in blob or b"runtime.gopanic" in blob:
        res["grupos"].setdefault("Executável", {})["linguagem"] = "Go"
    if b"PyInstaller" in blob or b"pyi-windows-manifest" in blob or b"_MEIPASS" in blob:
        res["grupos"].setdefault("Executável", {})["empacotador"] = "PyInstaller (Python)"
    if b"AutoIt" in blob[:5_000_000]:
        res["grupos"].setdefault("Executável", {})["linguagem"] = "AutoIt"
    found = iocs(blob[:20_000_000].decode("latin-1", "ignore"), limit=40)
    for key in ("links", "ipv4", "emails", "telegram", "bitcoin", "ethereum"):
        if found.get(key):
            res.setdefault("indicadores", {})[key] = found[key]


# ---------------------------------------------------------------- atalho do Windows (.lnk)

def analyze_lnk(data: bytes, res: dict) -> None:
    res["formato"] = "Atalho do Windows (.lnk)"
    k = res["chave"]
    if len(data) < 76 or struct.unpack("<I", data[:4])[0] != 0x4C:
        res["avisos"].append("atalho .lnk inválido")
        return
    flags = struct.unpack("<I", data[20:24])[0]
    for name, off in (("data_criacao_alvo", 28), ("data_acesso_alvo", 36), ("data_modificacao_alvo", 44)):
        v = _filetime(struct.unpack("<Q", data[off:off + 8])[0])
        if v:
            k[name] = v
    size = struct.unpack("<I", data[52:56])[0]
    if size:
        k["tamanho_alvo"] = size
    pos = 76
    unicode_ = bool(flags & 0x80)
    try:
        if flags & 0x01:
            pos += 2 + struct.unpack("<H", data[pos:pos + 2])[0]
        if flags & 0x02:
            li_size, li_hdr, li_flags, vol_off, base_off, net_off = struct.unpack("<IIIIII", data[pos:pos + 24])
            li = data[pos:pos + li_size]
            if base_off and li_flags & 1:
                k["caminho_alvo"] = li[base_off:].split(b"\x00")[0].decode("cp1252", "ignore")
                if li_hdr >= 0x24:
                    uoff = struct.unpack("<I", li[28:32])[0]
                    if uoff:
                        end = li.find(b"\x00\x00", uoff)
                        while end != -1 and (end - uoff) % 2:
                            end = li.find(b"\x00\x00", end + 1)
                        k["caminho_alvo"] = li[uoff:end].decode("utf-16-le", "ignore") or k["caminho_alvo"]
            if vol_off and li_flags & 1:
                v = li[vol_off:vol_off + 16]
                if len(v) >= 16:
                    dtype, serial = struct.unpack("<II", v[4:12])
                    k["disco"] = {0: "desconhecido", 1: "sem raiz", 2: "removível (pendrive)", 3: "disco fixo",
                                  4: "rede", 5: "CD/DVD", 6: "RAM"}.get(dtype, str(dtype))
                    k["serial_volume"] = f"{serial:08X}"
                    lab_off = struct.unpack("<I", v[12:16])[0]
                    label = li[vol_off + lab_off:].split(b"\x00")[0].decode("cp1252", "ignore")
                    if label:
                        k["rotulo_volume"] = label
            if net_off and li_flags & 2:
                n = li[net_off:]
                noff = struct.unpack("<I", n[8:12])[0]
                k["compartilhamento_rede"] = n[noff:].split(b"\x00")[0].decode("cp1252", "ignore")
            pos += li_size
        for bit, label in ((0x04, "descricao"), (0x08, "caminho_relativo"), (0x10, "pasta_trabalho"),
                           (0x20, "argumentos"), (0x40, "icone")):
            if flags & bit:
                n = struct.unpack("<H", data[pos:pos + 2])[0]
                ln = n * 2 if unicode_ else n
                k[label] = data[pos + 2:pos + 2 + ln].decode("utf-16-le" if unicode_ else "cp1252", "ignore")
                pos += 2 + ln
        while pos + 8 <= len(data):
            bsize, sig = struct.unpack("<II", data[pos:pos + 8])
            if bsize < 8:
                break
            block = data[pos:pos + bsize]
            if sig == 0xA0000003 and len(block) >= 96:  # TrackerDataBlock
                mid = block[16:32].split(b"\x00")[0].decode("cp1252", "ignore")
                if mid:
                    k["computador_origem"] = mid
                droid = block[48:64]
                if len(droid) == 16 and (droid[7] >> 4) == 1:  # UUID versão 1 contém o MAC
                    mac = droid[10:16]
                    k["mac_computador_origem"] = ":".join(f"{b:02X}" for b in mac)
            elif sig == 0xA0000001 and len(block) >= 268:  # EnvironmentVariableDataBlock
                env = block[8:268].split(b"\x00")[0].decode("cp1252", "ignore")
                if env:
                    k["variavel_ambiente"] = env
            pos += bsize
    except (struct.error, IndexError, ValueError):
        res["avisos"].append("atalho parcialmente corrompido")
    cmd = " ".join(str(k.get(x, "")) for x in ("caminho_alvo", "caminho_relativo", "argumentos")).lower()
    if re.search(r"powershell|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|curl|"
                 r"-enc|frombase64|invoke-|iex|downloadstring|\.hta|\.vbs|\.js\b", cmd):
        res["avisos"].append("ATALHO MALICIOSO PROVÁVEL: executa comandos (PowerShell/cmd/mshta...) ao ser aberto")
    if k.get("computador_origem") or k.get("mac_computador_origem"):
        res["extras"].append("O atalho guarda o NOME e o MAC do computador onde foi criado (pista de autoria)")
    users = sorted({m.group(1) for m in USER_PATH.finditer(" ".join(str(v) for v in k.values()))})
    if users:
        res["usuarios_windows"] = users
    found = iocs(" ".join(str(v) for v in k.values()))
    if found:
        res["indicadores"] = found


# ---------------------------------------------------------------- SQLite

KNOWN_DBS = (({"messages", "chat_list"}, "WhatsApp (msgstore.db)"), ({"wa_contacts"}, "WhatsApp contatos (wa.db)"),
             ({"moz_places"}, "histórico do Firefox"), ({"urls", "visits"}, "histórico do Chrome/Edge"),
             ({"logins"}, "senhas salvas do Chrome (criptografadas)"), ({"cookies"}, "cookies de navegador"),
             ({"ZSMSMESSAGE"}, "mensagens (iOS)"), ({"sms"}, "SMS (Android)"), ({"calls"}, "chamadas (Android)"),
             ({"messages", "chats"}, "app de mensagens"))


def analyze_sqlite(path: str, res: dict) -> None:
    res["formato"] = "Banco de dados SQLite"
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True, timeout=2)
    except sqlite3.Error as e:
        res["avisos"].append(f"não foi possível abrir: {e}")
        return
    try:
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' LIMIT 300")]
        counts = {}
        for t in tables[:60]:
            try:
                counts[t] = con.execute(f'SELECT COUNT(*) FROM "{t.replace(chr(34), "")}"').fetchone()[0]
            except sqlite3.Error:
                counts[t] = "?"
        res["grupos"]["Tabelas (registros)"] = counts
        names = set(tables)
        for need, label in KNOWN_DBS:
            if need <= names:
                res["extras"].append(f"Parece ser: {label}")
                break
        uv = con.execute("PRAGMA user_version").fetchone()[0]
        if uv:
            res["grupos"]["SQLite"] = {"versao_esquema_app": uv}
    except sqlite3.Error as e:
        res["avisos"].append(f"banco corrompido ou criptografado: {e}")
    finally:
        con.close()

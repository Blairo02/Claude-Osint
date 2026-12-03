"""Documentos: PDF, Office (docx/xlsx/pptx), LibreOffice (odt/ods/odp), Office antigo (doc/xls/ppt/msg),
RTF e e-mails (.eml). Autor, empresa, datas, impressora, caminhos locais, links, macros, histórico de edição."""
from __future__ import annotations

import email
import email.policy
import io
import re
import struct
import zipfile
from collections import Counter
from datetime import datetime, timedelta, timezone

from . import images
from . import xmp as xmpmod

MAX_XML = 8_000_000


def new_result(fmt: str) -> dict:
    return images.new_result(fmt)


def _xml(zf: zipfile.ZipFile, name: str) -> str | None:
    try:
        info = zf.getinfo(name)
    except KeyError:
        return None
    if info.file_size > MAX_XML:
        return None
    data = zf.read(name)
    if b"<!DOCTYPE" in data[:2000] or b"<!ENTITY" in data[:5000]:
        return None  # XML com DTD/entidades: ignorado por segurança
    return data.decode("utf-8", "ignore")


def _tag(xml: str, tag: str) -> list[str]:
    return [re.sub(r"<[^>]+>", "", m).strip() for m in
            re.findall(rf"<{re.escape(tag)}(?:\s[^>]*)?>(.*?)</{re.escape(tag)}>", xml or "", re.S)]


def _attr_all(xml: str, attr: str) -> list[str]:
    return re.findall(rf'\s{re.escape(attr)}="([^"]*)"', xml or "")


def _unxml(s: str) -> str:
    return (s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'")
            .replace("&amp;", "&"))


USER_PATH = re.compile(r"(?:[A-Za-z]:\\|\\\\|file:/+|/)(?:[^\\/\"<>|\r\n]+[\\/])*?"
                       r"(?:Users|Usuários|Documents and Settings|home)[\\/]([^\\/\"<>|\r\n]+)", re.I)


PLACEHOLDER_AUTHORS = {"autor", "author", "unknown", "desconhecido", "usuário", "usuario", "user"}


def _drop_placeholders(authors) -> None:
    """Remove nomes genéricos (inclusive o nome neutro gravado pela limpeza): não identificam ninguém."""
    for a in list(authors):
        if not a.strip() or a.strip().lower() in PLACEHOLDER_AUTHORS:
            del authors[a]


def _classify_target(t: str) -> tuple[str, str | None]:
    t = _unxml(t)
    m = USER_PATH.search(t)
    user = m.group(1) if m else None
    if t.lower().startswith(("http://", "https://", "ftp://", "mailto:")):
        return "link", user
    if t.startswith("\\\\") or t.lower().startswith("file:") or re.match(r"^[A-Za-z]:\\", t):
        return "caminho", user
    return "outro", user


# ---------------------------------------------------------------- imagens embutidas

def _embedded_images(zf: zipfile.ZipFile, names: list[str], res: dict, limit: int = 30) -> None:
    found = []
    for n in names:
        low = n.lower()
        if not low.endswith((".jpg", ".jpeg", ".png", ".webp", ".tif", ".tiff", ".heic")):
            continue
        if "/media/" not in low and not low.startswith(("pictures/", "word/media", "xl/media", "ppt/media")):
            continue
        info = zf.getinfo(n)
        if info.file_size > 30_000_000:
            continue
        try:
            data = zf.read(n)
            if data[:2] == b"\xff\xd8":
                r = images.analyze_jpeg(data)
            elif data[:8] == images.PNG_SIG:
                r = images.analyze_png(data)
            elif data[:4] == b"RIFF":
                r = images.analyze_webp(data)
            else:
                continue
        except (ValueError, struct.error, IndexError):
            continue
        k = r.get("chave") or {}
        item = {"arquivo": n, "tamanho": info.file_size}
        for key in ("fabricante", "modelo", "software", "data_original", "autor", "gps"):
            if k.get(key):
                item[key] = k[key]
        if len(item) > 2:
            found.append(item)
        if len(found) >= limit:
            break
    if found:
        res["imagens_embutidas"] = found
        if any(i.get("gps") for i in found):
            res["avisos"].append("fotos dentro do documento têm localização GPS")


# ---------------------------------------------------------------- Office (OOXML)

def analyze_ooxml(zf: zipfile.ZipFile, res: dict) -> None:
    names = zf.namelist()
    kind = "DOCX (Word)" if any(n.startswith("word/") for n in names) else \
        "XLSX (Excel)" if any(n.startswith("xl/") for n in names) else \
        "PPTX (PowerPoint)" if any(n.startswith("ppt/") for n in names) else \
        "VSDX (Visio)" if any(n.startswith("visio/") for n in names) else "Office Open XML"
    res["formato"] = kind
    k = res["chave"]
    core = _xml(zf, "docProps/core.xml") or ""
    for tag, label in (("dc:creator", "autor"), ("cp:lastModifiedBy", "ultimo_a_salvar"),
                       ("dcterms:created", "data_criacao"), ("dcterms:modified", "data_modificacao"),
                       ("cp:lastPrinted", "ultima_impressao"), ("cp:revision", "revisao"), ("dc:title", "titulo"),
                       ("dc:subject", "assunto"), ("cp:keywords", "palavras_chave"), ("dc:description", "descricao"),
                       ("cp:category", "categoria"), ("cp:contentStatus", "status"), ("dc:language", "idioma")):
        v = _tag(core, tag)
        if v and v[0]:
            k[label] = _unxml(v[0])
    app = _xml(zf, "docProps/app.xml") or ""
    for tag, label in (("Application", "software"), ("AppVersion", "versao_software"), ("Company", "empresa"),
                       ("Manager", "gerente"), ("TotalTime", "tempo_edicao_min"), ("Template", "modelo_documento"),
                       ("Pages", "paginas"), ("Words", "palavras"), ("Slides", "slides"),
                       ("HiddenSlides", "slides_ocultos"), ("Notes", "anotacoes"), ("DocSecurity", "seguranca"),
                       ("HyperlinkBase", "base_links")):
        v = _tag(app, tag)
        if v and v[0] and v[0] != "0":
            k[label] = _unxml(v[0])
    titles = _tag(app, "vt:lpstr")
    if titles and kind.startswith("XLSX"):
        res["grupos"]["Planilhas/partes"] = {"nomes": titles[:50]}
    custom = _xml(zf, "docProps/custom.xml") or ""
    props = re.findall(r'<property [^>]*name="([^"]*)"[^>]*>\s*<vt:\w+>(.*?)</vt:\w+>', custom, re.S)
    if props:
        res["grupos"]["Propriedades personalizadas"] = {_unxml(a): _unxml(b) for a, b in props[:60]}
    # autores de comentários, revisões e pessoas
    authors = Counter()
    for n in names:
        low = n.lower()
        if low.startswith(("word/comments", "word/document", "word/footnotes", "word/endnotes", "word/header",
                           "word/footer", "word/people")) and low.endswith(".xml"):
            x = _xml(zf, n) or ""
            for a in _attr_all(x, "w:author") + _attr_all(x, "w15:author"):
                if a:
                    authors[_unxml(a)] += 1
            for uid in _attr_all(x, "w15:userId"):
                if "@" in uid or "S-1-5" in uid:
                    res["grupos"].setdefault("Identidades", {}).setdefault("ids", [])
                    if uid not in res["grupos"]["Identidades"]["ids"]:
                        res["grupos"]["Identidades"]["ids"].append(_unxml(uid))
        elif re.match(r"xl/comments\d*\.xml|xl/threadedcomments/|xl/persons/", low):
            x = _xml(zf, n) or ""
            for a in _tag(x, "author") + _attr_all(x, "displayName"):
                if a:
                    authors[_unxml(a)] += 1
        elif low.startswith(("ppt/commentauthors.xml", "ppt/authors.xml")):
            x = _xml(zf, n) or ""
            for a in _attr_all(x, "name"):
                authors[_unxml(a)] += 1
    _drop_placeholders(authors)
    if authors:
        res["autores_internos"] = dict(authors.most_common(30))
    doc = _xml(zf, "word/document.xml") or ""
    ins, dels = len(re.findall(r"<w:ins\b", doc)), len(re.findall(r"<w:del\b", doc))
    if ins or dels:
        res["extras"].append(f"Controle de alterações ativo: {ins} inserções e {dels} exclusões ainda no arquivo "
                             "(texto apagado pode ser recuperado!)")
    if doc and re.search(r"<w:vanish/>", doc):
        res["extras"].append("Há texto oculto (formatação 'oculto') no documento")
    settings = _xml(zf, "word/settings.xml") or ""
    rsids = len(re.findall(r"<w:rsid ", settings))
    if rsids:
        res["grupos"].setdefault("Word", {})["sessoes_edicao"] = rsids
    wb = _xml(zf, "xl/workbook.xml") or ""
    hidden = re.findall(r'<sheet [^>]*name="([^"]*)"[^>]*state="(hidden|veryHidden)"', wb)
    if hidden:
        res["extras"].append("Planilhas ocultas: " + ", ".join(f"{_unxml(n)} ({s})" for n, s in hidden))
    # links externos e caminhos locais (podem revelar usuário/servidor)
    links, caminhos, vinculados, users = [], [], [], set()
    for n in names:
        if not n.endswith(".rels"):
            continue
        x = _xml(zf, n) or ""
        for rel in re.findall(r"<Relationship\b[^>]*>", x):
            if 'TargetMode="External"' not in rel:
                continue
            m = re.search(r'Target="([^"]*)"', rel)
            if not m:
                continue
            kind_t, user = _classify_target(m.group(1))
            t = _unxml(m.group(1))
            if user:
                users.add(user)
            if kind_t == "outro" and not re.search(r"[\\/]", t):
                vinculados.append(t)  # só o nome de um arquivo ao lado: não revela pasta/usuário
                continue
            (links if kind_t == "link" else caminhos).append(t)
    for v in (k.get("modelo_documento"), settings):
        for m in USER_PATH.finditer(v or ""):
            users.add(m.group(1))
    if vinculados:
        res["grupos"].setdefault("Vínculos externos", {})["arquivos_relativos"] = ", ".join(
            list(dict.fromkeys(vinculados))[:50])
    if links:
        res["links"] = list(dict.fromkeys(links))[:200]
    if caminhos:
        res["caminhos_locais"] = list(dict.fromkeys(caminhos))[:100]
    if users:
        res["usuarios_windows"] = sorted(users)
    # macros, objetos e impressora
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        res["avisos"].append("contém MACROS (VBA): não habilite conteúdo se não confiar na origem")
    if any("/activex/" in n.lower() for n in names):
        res["avisos"].append("contém controles ActiveX")
    emb = [n for n in names if "/embeddings/" in n.lower()]
    if emb:
        res["grupos"]["Objetos embutidos"] = {"arquivos": emb[:30]}
    for n in names:
        if "printersettings" in n.lower() and n.lower().endswith(".bin"):
            try:
                dev = zf.read(n)[:64].decode("utf-16-le", "ignore").split("\x00")[0].strip()
            except (KeyError, zipfile.BadZipFile):
                dev = ""
            if dev:
                k.setdefault("impressora", dev)
    try:
        thumb = next((n for n in names if n.lower().startswith("docprops/thumbnail")), None)
        if thumb:
            res["miniatura"] = zf.read(thumb)
    except (KeyError, zipfile.BadZipFile):
        pass
    _embedded_images(zf, names, res)


# ---------------------------------------------------------------- LibreOffice / OpenDocument

def analyze_odf(zf: zipfile.ZipFile, res: dict) -> None:
    names = zf.namelist()
    try:
        mime = zf.read("mimetype").decode("ascii", "ignore").strip()
    except KeyError:
        mime = ""
    res["formato"] = {"text": "ODT (Writer)", "spreadsheet": "ODS (Calc)", "presentation": "ODP (Impress)",
                      "graphics": "ODG (Draw)"}.get(mime.rsplit(".", 1)[-1], "OpenDocument")
    k = res["chave"]
    meta = _xml(zf, "meta.xml") or ""
    for tag, label in (("meta:initial-creator", "autor"), ("dc:creator", "ultimo_a_salvar"),
                       ("meta:creation-date", "data_criacao"), ("dc:date", "data_modificacao"),
                       ("meta:generator", "software"), ("meta:editing-cycles", "revisao"),
                       ("meta:editing-duration", "tempo_edicao"), ("meta:printed-by", "impresso_por"),
                       ("meta:print-date", "ultima_impressao"), ("dc:title", "titulo"), ("dc:subject", "assunto"),
                       ("dc:description", "descricao"), ("dc:language", "idioma")):
        v = _tag(meta, tag)
        if v and v[0]:
            k[label] = _unxml(v[0])
    kw = _tag(meta, "meta:keyword")
    if kw:
        k["palavras_chave"] = ", ".join(kw)
    ud = re.findall(r'<meta:user-defined [^>]*meta:name="([^"]*)"[^>]*>(.*?)</meta:user-defined>', meta, re.S)
    if ud:
        res["grupos"]["Propriedades personalizadas"] = {_unxml(a): _unxml(b) for a, b in ud[:60]}
    tpl = re.search(r'<meta:template [^>]*xlink:href="([^"]*)"', meta)
    if tpl:
        k["modelo_documento"] = _unxml(tpl.group(1))
    st = re.search(r"<meta:document-statistic ([^>]*)/>", meta)
    if st:
        res["grupos"]["Estatísticas"] = dict(re.findall(r'meta:([\w-]+)="([^"]*)"', st.group(1)))
    settings = _xml(zf, "settings.xml") or ""
    m = re.search(r'config:name="PrinterName"[^>]*>([^<]+)<', settings)
    if m:
        k["impressora"] = _unxml(m.group(1))
    users = {mm.group(1) for mm in USER_PATH.finditer((k.get("modelo_documento") or "") + settings)}
    if users:
        res["usuarios_windows"] = sorted(users)
    content = _xml(zf, "content.xml") or ""
    links = re.findall(r'xlink:href="(https?://[^"]+)"', content)
    if links:
        res["links"] = list(dict.fromkeys(_unxml(x) for x in links))[:200]
    authors = Counter(_unxml(a) for a in re.findall(
        r"<(?:office:annotation|office:change-info)\b.*?<dc:creator>([^<]*)</dc:creator>", content, re.S))
    _drop_placeholders(authors)
    if authors:
        res["autores_internos"] = dict(authors.most_common(30))
    changes = len(re.findall(r"<text:changed-region\b", content))
    if changes:
        res["extras"].append(f"Controle de alterações: {changes} mudanças registradas no arquivo")
    if any(n.lower().startswith("basic/") and n.lower().endswith(".xml") and "script-lb" not in n.lower()
           for n in names):
        res["avisos"].append("contém MACROS (LibreOffice Basic)")
    try:
        if "Thumbnails/thumbnail.png" in names:
            res["miniatura"] = zf.read("Thumbnails/thumbnail.png")
    except KeyError:
        pass
    _embedded_images(zf, names, res)


def analyze_zip(path_or_bytes, res: dict) -> None:
    with zipfile.ZipFile(path_or_bytes) as zf:
        names = zf.namelist()
        if "[Content_Types].xml" in names:
            analyze_ooxml(zf, res)
        elif "mimetype" in names and "meta.xml" in names:
            analyze_odf(zf, res)
        elif "AndroidManifest.xml" in names:
            res["formato"] = "APK (aplicativo Android)"
            res["avisos"].append("é um APLICATIVO Android: só instale se confiar na origem")
            certs = [n for n in names if n.upper().startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))]
            if certs:
                res["grupos"]["APK"] = {"certificados": certs}
        else:
            res["formato"] = "ZIP"
            exe = [n for n in names if n.lower().endswith((".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jar",
                                                            ".apk", ".msi", ".lnk", ".hta", ".ps1"))]
            if exe:
                res["avisos"].append("contém executáveis/scripts: " + ", ".join(exe[:10]))
            res["grupos"]["ZIP"] = {"arquivos": len(names), "primeiros": names[:40]}
            if zf.comment:
                res["texto"]["Comentário do ZIP"] = zf.comment.decode("utf-8", "ignore")[:1000]
        dates = sorted({datetime(*i.date_time) for i in zf.infolist() if i.date_time[0] > 1980})
        if dates:
            res["grupos"].setdefault("Datas internas do ZIP", {})["mais_antiga"] = dates[0].isoformat()
            res["grupos"]["Datas internas do ZIP"]["mais_recente"] = dates[-1].isoformat()
        systems = Counter({0: "MS-DOS/Windows", 3: "Unix/Linux/macOS", 19: "macOS"}.get(i.create_system,
                                                                                      str(i.create_system))
                          for i in zf.infolist())
        if systems:
            res["grupos"].setdefault("Datas internas do ZIP", {})["sistema_que_compactou"] = systems.most_common(1)[0][0]


# ---------------------------------------------------------------- PDF

PDF_KEYS = [("/JavaScript", "JavaScript"), ("/JS", "JavaScript (JS)"), ("/OpenAction", "ação ao abrir"),
            ("/AA", "ações automáticas"), ("/Launch", "abre programas"), ("/EmbeddedFile", "arquivos embutidos"),
            ("/URI", "links"), ("/SubmitForm", "envia formulário"), ("/RichMedia", "mídia Flash"),
            ("/XFA", "formulário XFA"), ("/AcroForm", "formulário"), ("/ObjStm", "objetos comprimidos"),
            ("/Encrypt", "criptografado")]


def pdf_date(v) -> str | None:
    if not v:
        return None
    s = str(v)
    m = re.match(r"^D?:?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?\s*([Zz+-])?(\d{2})?'?(\d{2})?'?", s)
    if not m:
        return s
    y, mo, d, h, mi, se, tz, th, tm = m.groups()
    out = f"{y}-{mo or '01'}-{d or '01'}T{h or '00'}:{mi or '00'}:{se or '00'}"
    if tz in ("Z", "z"):
        out += "+00:00"
    elif tz in ("+", "-") and th:
        out += f"{tz}{th}:{tm or '00'}"
    return out


def _pdf_raw_info(data: bytes) -> dict:
    out = {}
    for key in ("Title", "Author", "Subject", "Keywords", "Creator", "Producer", "CreationDate", "ModDate"):
        for m in re.finditer(rb"/" + key.encode() + rb"\s*(\((?:\\.|[^\\)])*\)|<[0-9A-Fa-f\s]*>)", data):
            raw = m.group(1)
            if raw.startswith(b"<"):
                hx = re.sub(rb"\s", b"", raw[1:-1])
                try:
                    b = bytes.fromhex(hx.decode())
                    val = b[2:].decode("utf-16-be", "ignore") if b.startswith(b"\xfe\xff") else b.decode("latin-1")
                except ValueError:
                    continue
            else:
                b = re.sub(rb"\\([nrtbf()\\])", lambda x: {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"",
                                                            b"f": b""}.get(x.group(1), x.group(1)), raw[1:-1])
                val = b[2:].decode("utf-16-be", "ignore") if b.startswith(b"\xfe\xff") else b.decode("latin-1")
            if val.strip():
                out["/" + key] = val.strip()
    return out


def analyze_pdf(path: str, data: bytes, res: dict) -> None:
    res["formato"] = "PDF"
    k = res["chave"]
    m = re.match(rb"%PDF-(\d\.\d)", data[:1024].lstrip())
    if m:
        res["grupos"].setdefault("PDF", {})["versao"] = m.group(1).decode()
    counts = {}
    for key, label in PDF_KEYS:
        n = len(re.findall(re.escape(key.encode()) + rb"(?![A-Za-z])", data))
        if n:
            counts[label] = n
    res["grupos"]["PDF (palavras-chave)"] = counts
    risky = [x for x in ("JavaScript", "JavaScript (JS)", "ação ao abrir", "abre programas", "arquivos embutidos",
                         "envia formulário", "mídia Flash") if x in counts]
    if any(x in risky for x in ("JavaScript", "JavaScript (JS)", "abre programas")) or \
            ("ação ao abrir" in risky and len(risky) > 1):
        res["avisos"].append("PDF com código/ações automáticas (" + ", ".join(risky) +
                             "): pode ser malicioso, não abra em leitor desatualizado")
    elif risky:
        res["extras"].append("Recursos ativos no PDF: " + ", ".join(risky))
    eofs = data.count(b"%%EOF")
    lin = b"/Linearized" in data[:2048]
    updates = max(0, eofs - 1 - (1 if lin else 0))
    if updates:
        res["extras"].append(f"Documento foi alterado/salvo {updates} vez(es) depois de criado (atualizações "
                             "incrementais — versões anteriores podem estar recuperáveis)")
    res["grupos"]["PDF"]["atualizacoes_incrementais"] = updates
    info, xmp_bytes, pages, uris, attach, text_emails = {}, None, None, [], [], []
    try:
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            res["grupos"]["PDF"]["criptografado"] = True
            try:
                ok = reader.decrypt("")
            except Exception:  # noqa: BLE001
                ok = 0
            if not ok:
                res["avisos"].append("PDF protegido por senha: só os metadados visíveis foram lidos")
                raise RuntimeError("senha")
        try:
            info = {str(a): str(b) for a, b in (reader.metadata or {}).items()}
        except Exception:  # noqa: BLE001
            info = {}
        try:
            md = reader.trailer["/Root"].get("/Metadata")
            if md is not None:
                xmp_bytes = md.get_object().get_data()
        except Exception:  # noqa: BLE001
            pass
        pages = len(reader.pages)
        for i, page in enumerate(reader.pages):
            if i >= 300 or len(uris) >= 300:
                break
            try:
                for a in page.get("/Annots") or []:
                    ao = a.get_object()
                    act = ao.get("/A")
                    if act is not None:
                        act = act.get_object()
                        if act.get("/URI"):
                            uris.append(str(act["/URI"]))
            except Exception:  # noqa: BLE001
                continue
        if i == 0 and pages:
            mb = reader.pages[0].mediabox
            w_mm, h_mm = float(mb.width) * 25.4 / 72, float(mb.height) * 25.4 / 72
            size = "A4" if abs(min(w_mm, h_mm) - 210) < 3 and abs(max(w_mm, h_mm) - 297) < 3 else \
                "Carta" if abs(min(w_mm, h_mm) - 216) < 3 and abs(max(w_mm, h_mm) - 279) < 3 else None
            res["grupos"]["PDF"]["pagina"] = f"{w_mm:.0f}x{h_mm:.0f} mm" + (f" ({size})" if size else "")
        try:
            attach = list((reader.attachments or {}).keys())
        except Exception:  # noqa: BLE001
            attach = []
        try:
            txt = ""
            for page in reader.pages[:15]:
                txt += (page.extract_text() or "") + "\n"
                if len(txt) > 400_000:
                    break
            from ..core.util import find_emails
            text_emails = find_emails(txt)[:50]
            if pages and not txt.strip():
                res["extras"].append("PDF sem texto (provavelmente digitalizado/escaneado ou só imagens)")
        except Exception:  # noqa: BLE001
            pass
    except ImportError:
        res["avisos"].append("instale 'pypdf' para análise completa de PDF (pip install pypdf)")
    except Exception:  # noqa: BLE001 - PDF corrompido/protegido: segue com leitura bruta
        pass
    if not info:
        info = _pdf_raw_info(data)
    if xmp_bytes is None:
        pkt = xmpmod.extract_packet(data)
        xmp_bytes = pkt
    res["grupos"]["Info do PDF"] = info
    for key, label in (("/Author", "autor"), ("/Creator", "software"), ("/Producer", "produtor"),
                       ("/Title", "titulo"), ("/Subject", "assunto"), ("/Keywords", "palavras_chave")):
        if info.get(key, "").strip():
            k[label] = info[key].strip()
    for key, label in (("/CreationDate", "data_criacao"), ("/ModDate", "data_modificacao")):
        if info.get(key):
            k[label] = pdf_date(info[key])
    if xmp_bytes:
        images.merge_xmp(res, xmp_bytes)
    if pages is not None:
        res["grupos"]["PDF"]["paginas"] = pages
    if uris:
        res["links"] = list(dict.fromkeys(uris))[:300]
    if attach:
        res["grupos"]["PDF"]["anexos"] = attach[:50]
        res["avisos"].append(f"PDF com {len(attach)} arquivo(s) anexado(s) dentro dele")
    if text_emails:
        res["emails_no_texto"] = text_emails
    prod = (k.get("produtor") or "") + " " + (k.get("software") or "")
    for sig, label in (("Microsoft", "Microsoft Office"), ("LibreOffice", "LibreOffice"), ("Google", "Google Docs"),
                       ("iLovePDF", "iLovePDF (site)"), ("Smallpdf", "Smallpdf (site)"), ("Canva", "Canva"),
                       ("Quartz", "macOS/iOS"), ("Skia", "Chrome (Imprimir como PDF)"), ("wkhtmltopdf", "gerado por site"),
                       ("TCPDF", "gerado por site (PHP)"), ("FPDF", "gerado por site (PHP)"), ("iText", "gerado por sistema (Java)"),
                       ("ReportLab", "gerado por sistema (Python)"), ("CamScanner", "CamScanner (app de celular)"),
                       ("Adobe Scan", "Adobe Scan (app)"), ("Photoshop", "Photoshop"), ("PDFsam", "PDFsam")):
        if sig.lower() in prod.lower():
            res["extras"].append(f"Origem provável: {label}")
            break


def strip_pdf(path: str, out_path: str) -> list[str]:
    from pypdf import PdfReader, PdfWriter
    reader = PdfReader(path, strict=False)
    if reader.is_encrypted and not reader.decrypt(""):
        raise RuntimeError("PDF protegido por senha")
    writer = PdfWriter(clone_from=reader)
    removed = []
    if reader.metadata:
        removed.append("Info (autor, programa, datas)")
    try:
        writer.metadata = None
    except Exception:  # noqa: BLE001
        writer.add_metadata({"/Producer": "", "/Creator": "", "/Author": ""})
    root = writer._root_object
    for key in ("/Metadata", "/PieceInfo"):
        if key in root:
            del root[key]
            removed.append("XMP" if key == "/Metadata" else "dados privados de programas")
    for page in writer.pages:
        for key in ("/Metadata", "/PieceInfo"):
            if key in page:
                del page[key]
    with open(out_path, "wb") as f:
        writer.write(f)
    return list(dict.fromkeys(removed)) or ["nada relevante encontrado"]


# ---------------------------------------------------------------- Office antigo (OLE2 / CFB)

FREESECT, ENDOFCHAIN = 0xFFFFFFFF, 0xFFFFFFFE


class CFB:
    """Leitor mínimo de Compound File Binary (doc, xls, ppt, msg)."""

    def __init__(self, data: bytes):
        if data[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
            raise ValueError("não é OLE2")
        self.d = data
        self.ss = 1 << struct.unpack("<H", data[30:32])[0]
        self.mss = 1 << struct.unpack("<H", data[32:34])[0]
        nfat, self.dir_start = struct.unpack("<I", data[44:48])[0], struct.unpack("<I", data[48:52])[0]
        self.cutoff = struct.unpack("<I", data[56:60])[0]
        mf_start, nmf = struct.unpack("<II", data[60:68])
        difat_start, ndifat = struct.unpack("<II", data[68:76])
        difat = list(struct.unpack("<109I", data[76:512]))
        s, guard = difat_start, 0
        while s not in (FREESECT, ENDOFCHAIN) and guard < ndifat + 1 and guard < 10000:
            sec = self._sector(s)
            vals = struct.unpack(f"<{self.ss // 4}I", sec)
            difat += vals[:-1]
            s = vals[-1]
            guard += 1
        self.fat = []
        for fs in difat[:nfat]:
            if fs in (FREESECT, ENDOFCHAIN):
                continue
            self.fat += struct.unpack(f"<{self.ss // 4}I", self._sector(fs))
        self.minifat = []
        if nmf and mf_start not in (FREESECT, ENDOFCHAIN):
            mf = self._chain(mf_start)
            self.minifat = list(struct.unpack(f"<{len(mf) // 4}I", mf[: len(mf) // 4 * 4]))
        dirdata = self._chain(self.dir_start)
        self.entries = []
        for i in range(len(dirdata) // 128):
            e = dirdata[i * 128:(i + 1) * 128]
            nlen = struct.unpack("<H", e[64:66])[0]
            name = e[:max(0, nlen - 2)].decode("utf-16-le", "ignore")
            typ = e[66]
            ctime, mtime = struct.unpack("<QQ", e[100:116])
            start, size = struct.unpack("<IQ", e[116:128])
            if self.ss == 512:
                size &= 0xFFFFFFFF
            left, right, child = struct.unpack("<III", e[68:80])
            self.entries.append({"nome": name, "tipo": typ, "inicio": start, "tamanho": size, "esq": left,
                                 "dir": right, "filho": child, "criado": _filetime(ctime),
                                 "modificado": _filetime(mtime)})
        root = self.entries[0] if self.entries else None
        self.ministream = self._chain(root["inicio"]) if root and root["tamanho"] else b""
        self.paths: dict[int, str] = {}
        if root:
            self._walk(root["filho"], "", set(), 0)
        for i, e in enumerate(self.entries[1:], 1):
            if e["tipo"] in (1, 2) and i not in self.paths:
                self.paths[i] = e["nome"]

    def _walk(self, idx: int, prefix: str, seen: set, depth: int) -> None:
        stack = [idx]
        while stack:
            i = stack.pop()
            if i >= len(self.entries) or i in seen or depth > 32:
                continue
            seen.add(i)
            e = self.entries[i]
            stack += [e["esq"], e["dir"]]
            path = prefix + e["nome"]
            self.paths[i] = path
            if e["tipo"] == 1:
                self._walk(e["filho"], path + "/", seen, depth + 1)

    def _sector(self, n: int) -> bytes:
        o = (n + 1) * self.ss
        return self.d[o:o + self.ss]

    def _chain(self, start: int, limit: int = 50_000_000) -> bytes:
        out, s, seen = bytearray(), start, set()
        while s not in (FREESECT, ENDOFCHAIN) and s < len(self.fat) and s not in seen and len(out) < limit:
            seen.add(s)
            out += self._sector(s)
            s = self.fat[s]
        if s not in (FREESECT, ENDOFCHAIN) and not self.fat:
            out += self._sector(start)
        return bytes(out)

    def _minichain(self, start: int) -> bytes:
        out, s, seen = bytearray(), start, set()
        while s not in (FREESECT, ENDOFCHAIN) and s < len(self.minifat) and s not in seen:
            seen.add(s)
            out += self.ministream[s * self.mss:(s + 1) * self.mss]
            s = self.minifat[s]
        return bytes(out)

    def read_entry(self, i: int) -> bytes:
        e = self.entries[i]
        data = self._minichain(e["inicio"]) if e["tamanho"] < self.cutoff else self._chain(e["inicio"])
        return data[:e["tamanho"]]

    def stream(self, name: str, exact: bool = False) -> bytes | None:
        """Lê um stream pelo caminho completo ('Pasta/Stream'); sem exact, aceita só o nome final."""
        for i, path in self.paths.items():
            if self.entries[i]["tipo"] == 2 and path == name:
                return self.read_entry(i)
        if not exact:
            for i, path in self.paths.items():
                if self.entries[i]["tipo"] == 2 and path.rsplit("/", 1)[-1] == name:
                    return self.read_entry(i)
        return None

    def names(self) -> list[str]:
        return [p for i, p in self.paths.items() if self.entries[i]["tipo"] in (1, 2)]

    def storages(self, prefix: str) -> list[str]:
        return sorted(p for i, p in self.paths.items() if self.entries[i]["tipo"] == 1 and "/" not in p
                      and p.startswith(prefix))


def _filetime(v: int) -> str | None:
    if not v or v > 2650467743990000000:
        return None
    try:
        dt = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=v // 10)
    except OverflowError:
        return None
    return dt.isoformat() if dt.year > 1980 else None


SUMMARY = {2: "titulo", 3: "assunto", 4: "autor", 5: "palavras_chave", 6: "comentarios", 7: "modelo_documento",
           8: "ultimo_a_salvar", 9: "revisao", 10: "tempo_edicao", 11: "ultima_impressao", 12: "data_criacao",
           13: "data_modificacao", 14: "paginas", 15: "palavras", 16: "caracteres", 18: "software", 19: "seguranca"}
DOCSUMMARY = {2: "categoria", 14: "gerente", 15: "empresa"}


def _propset(data: bytes, names: dict) -> dict:
    out = {}
    try:
        if len(data) < 48:
            return out
        nsets = struct.unpack("<I", data[24:28])[0]
        if nsets < 1:
            return out
        off = struct.unpack("<I", data[44:48])[0]
        n = struct.unpack("<I", data[off + 4:off + 8])[0]
        codepage = "cp1252"
        props = []
        for i in range(min(n, 200)):
            pid, poff = struct.unpack("<II", data[off + 8 + i * 8:off + 16 + i * 8])
            props.append((pid, off + poff))
        for pid, p in props:
            if pid == 1:
                cp = struct.unpack("<H", data[p + 4:p + 6])[0]
                codepage = {65001: "utf-8", 1200: "utf-16-le", 1252: "cp1252", 1250: "cp1250",
                            10000: "mac_roman"}.get(cp, "cp1252")
        for pid, p in props:
            if pid not in names:
                continue
            vt = struct.unpack("<I", data[p:p + 4])[0] & 0xFFFF
            if vt == 30:
                ln = struct.unpack("<I", data[p + 4:p + 8])[0]
                v = data[p + 8:p + 8 + ln].split(b"\x00")[0].decode(codepage, "ignore").strip()
            elif vt == 31:
                ln = struct.unpack("<I", data[p + 4:p + 8])[0]
                v = data[p + 8:p + 8 + ln * 2].decode("utf-16-le", "ignore").split("\x00")[0].strip()
            elif vt == 64:
                ft = struct.unpack("<Q", data[p + 4:p + 12])[0]
                if names[pid] == "tempo_edicao":
                    v = f"{ft // 600_000_000} min" if ft else None
                else:
                    v = _filetime(ft)
            elif vt in (3, 22):
                v = struct.unpack("<i", data[p + 4:p + 8])[0]
            elif vt == 2:
                v = struct.unpack("<h", data[p + 4:p + 6])[0]
            else:
                continue
            if v not in (None, "", 0):
                out[names[pid]] = v
    except (struct.error, IndexError):
        pass
    return out


def analyze_ole(data: bytes, res: dict) -> None:
    c = CFB(data)
    names = c.names()
    top = {n for n in names if "/" not in n}
    base = {n.rsplit("/", 1)[-1] for n in names}
    fmt = "DOC (Word antigo)" if "WordDocument" in top else "XLS (Excel antigo)" if \
        ("Workbook" in top or "Book" in top) else "PPT (PowerPoint antigo)" if "PowerPoint Document" in top \
        else "MSG (e-mail do Outlook)" if any(n.startswith("__substg1.0_") for n in top) else \
        "MSI (instalador Windows)" if "\x05SummaryInformation" in top and any(
            n.startswith("\u4840") for n in top) else "OLE2 (Office antigo)"
    res["formato"] = fmt
    k = res["chave"]
    si = c.stream("\x05SummaryInformation", exact=True)
    if si:
        k.update(_propset(si, SUMMARY))
    dsi = c.stream("\x05DocumentSummaryInformation", exact=True)
    if dsi:
        k.update(_propset(dsi, DOCSUMMARY))
    root = c.entries[0] if c.entries else {}
    if root.get("modificado"):
        res["grupos"].setdefault("OLE", {})["modificado_conteiner"] = root["modificado"]
    if base & {"Macros", "_VBA_PROJECT_CUR", "VBA", "_VBA_PROJECT", "dir"} and base & {"VBA", "_VBA_PROJECT"}:
        res["avisos"].append("contém MACROS (VBA): não habilite conteúdo se não confiar na origem")
    elif "Macros" in top or "_VBA_PROJECT_CUR" in top:
        res["avisos"].append("contém MACROS (VBA): não habilite conteúdo se não confiar na origem")
    if "\x01Ole10Native" in base or "ObjectPool" in top:
        res["extras"].append("Contém objetos embutidos (OLE)")
    if any("Equation Native" in n for n in base):
        res["avisos"].append("contém objeto 'Equation Editor' (usado em ataques antigos: CVE-2017-11882)")
    try:
        if fmt.startswith("MSG"):
            _msg(c, res)
        elif fmt.startswith("DOC"):
            _word97(c, res)
        elif fmt.startswith("XLS"):
            _excel97(c, res)
        elif fmt.startswith("PPT"):
            cu = c.stream("Current User", exact=True) or b""
            if len(cu) > 30:
                ln = struct.unpack("<H", cu[20:22])[0]
                name = cu[28:28 + ln].decode("cp1252", "ignore").strip("\x00 ")
                uni = cu[32 + ln:32 + 3 * ln].decode("utf-16-le", "ignore").strip("\x00 ")
                if uni or name:
                    k["usuario_que_salvou"] = uni or name
    except (struct.error, IndexError, ValueError):
        res["avisos"].append("estrutura interna do Office parcialmente corrompida")
    users = {m.group(1) for m in USER_PATH.finditer(" ".join(str(v) for v in (
        k.get("modelo_documento"), *(res.get("historico_salvamentos") or []))))}
    if users:
        res["usuarios_windows"] = sorted(set(res.get("usuarios_windows", [])) | users)


def _sttb(tbl: bytes, fc: int, lcb: int) -> list[str]:
    """String table (STTB) do Word binário."""
    if not lcb or fc + lcb > len(tbl) or lcb > 2_000_000:
        return []
    b, out = tbl[fc:fc + lcb], []
    try:
        ext = b[:2] == b"\xff\xff"
        p = 2 if ext else 0
        cdata, cbextra = struct.unpack("<HH", b[p:p + 4])
        p += 4
        for _ in range(min(cdata, 1000)):
            if ext:
                n = struct.unpack("<H", b[p:p + 2])[0]
                s = b[p + 2:p + 2 + n * 2].decode("utf-16-le", "ignore")
                p += 2 + n * 2
            else:
                n = b[p]
                s = b[p + 1:p + 1 + n].decode("cp1252", "ignore")
                p += 1 + n
            p += cbextra
            if p > len(b):
                break
            out.append(s)
    except (struct.error, IndexError):
        pass
    return out


WORD_VERSIONS = {0xC1: "Word 97", 0xD9: "Word 2000", 0x101: "Word 2002/XP", 0x10C: "Word 2003",
                 0x112: "Word 2007 ou mais novo"}


def _word97(c: CFB, res: dict) -> None:
    wd = c.stream("WordDocument", exact=True) or b""
    if len(wd) < 160 or struct.unpack("<H", wd[:2])[0] != 0xA5EC:
        return
    nfib, flags = struct.unpack("<H", wd[2:4])[0], struct.unpack("<H", wd[10:12])[0]
    g = res["grupos"].setdefault("Word", {})
    if flags & 0x0100:
        g["criptografado"] = True
        res["avisos"].append("documento Word protegido por senha")
        return
    if flags & 0x0004:
        g["salvo_rapido"] = "sim (pode conter texto apagado de versões anteriores)"
    tbl = c.stream("1Table" if flags & 0x0200 else "0Table", exact=True) or b""
    csw = struct.unpack("<H", wd[32:34])[0]
    pos = 34 + csw * 2
    cslw = struct.unpack("<H", wd[pos:pos + 2])[0]
    pos += 2 + cslw * 4
    cb = struct.unpack("<H", wd[pos:pos + 2])[0]
    base = pos + 2
    if csw >= 14 and csw * 2 + 34 <= len(wd):
        nfib_new = None
        end = base + cb * 8
        if end + 4 <= len(wd):
            cswnew = struct.unpack("<H", wd[end:end + 2])[0]
            if cswnew:
                nfib_new = struct.unpack("<H", wd[end + 2:end + 4])[0]
        g["versao_formato"] = WORD_VERSIONS.get(nfib_new or nfib, hex(nfib_new or nfib))

    def fclcb(i: int) -> tuple[int, int]:
        if i >= cb or base + i * 8 + 8 > len(wd):
            return 0, 0
        return struct.unpack("<II", wd[base + i * 8:base + i * 8 + 8])
    saved = _sttb(tbl, *fclcb(71))
    if len(saved) >= 2:
        hist = [f"{saved[i]} → {saved[i + 1]}" for i in range(0, len(saved) - 1, 2)]
        res["historico_salvamentos"] = hist
        res["extras"].append(f"Histórico dos últimos {len(hist)} salvamentos (autor e caminho do arquivo) "
                             "gravado dentro do .doc")
    owners_fc, owners_lcb = fclcb(36)
    owners, p = [], owners_fc
    while owners_lcb and p + 2 <= owners_fc + owners_lcb and p + 2 <= len(tbl) and len(owners) < 200:
        n = struct.unpack("<H", tbl[p:p + 2])[0]
        owners.append(tbl[p + 2:p + 2 + n * 2].decode("utf-16-le", "ignore"))
        p += 2 + n * 2
    rmark = [x for x in _sttb(tbl, *fclcb(51)) if x and x != "Unknown"]
    authors = Counter(x for x in owners + rmark if x.strip())
    _drop_placeholders(authors)
    if authors:
        res["autores_internos"] = dict(authors.most_common(30))
    assoc = _sttb(tbl, *fclcb(32))
    if len(assoc) > 1 and assoc[1]:
        res["chave"].setdefault("modelo_documento", assoc[1])
    if len(assoc) > 7 and assoc[7]:
        res["chave"].setdefault("ultimo_a_salvar", assoc[7])


def _excel97(c: CFB, res: dict) -> None:
    wb = c.stream("Workbook", exact=True) or c.stream("Book", exact=True) or b""
    p, n, sheets = 0, 0, []
    while p + 4 <= len(wb) and n < 5000:
        rt, ln = struct.unpack("<HH", wb[p:p + 4])
        body = wb[p + 4:p + 4 + ln]
        if rt == 0x005C and len(body) >= 3:  # WRITEACCESS: usuário que salvou
            cch, hi = struct.unpack("<H", body[:2])[0], body[2]
            name = body[3:3 + cch * 2].decode("utf-16-le", "ignore") if hi & 1 else \
                body[3:3 + cch].decode("cp1252", "ignore")
            if name.strip():
                res["chave"]["usuario_que_salvou"] = name.strip()
        elif rt == 0x002F:
            res["avisos"].append("planilha protegida por senha")
        elif rt == 0x0085 and len(body) >= 8:  # BOUNDSHEET
            state, cch, hi = body[4] & 3, body[6], body[7]
            nm = body[8:8 + cch * 2].decode("utf-16-le", "ignore") if hi & 1 else \
                body[8:8 + cch].decode("cp1252", "ignore")
            sheets.append((nm, state))
        elif rt == 0x000A and n > 0 and sheets:  # EOF do bloco global
            break
        p += 4 + ln
        n += 1
    if sheets:
        res["grupos"]["Planilhas/partes"] = {"nomes": [s for s, _ in sheets][:50]}
        hidden = [f"{s} ({'oculta' if st == 1 else 'muito oculta'})" for s, st in sheets if st]
        if hidden:
            res["extras"].append("Planilhas ocultas: " + ", ".join(hidden))


def _msg(c: CFB, res: dict) -> None:
    def prop(tag: str, base: str = "") -> str | None:
        for suf, enc in (("001F", "utf-16-le"), ("001E", "cp1252")):
            b = c.stream(f"{base}__substg1.0_{tag}{suf}", exact=True)
            if b:
                return b.decode(enc, "ignore").strip("\x00 ").strip()
        return None
    m = {"assunto": prop("0037"), "remetente": prop("0C1A"),
         "email_remetente": prop("5D01") or prop("0C1F") or prop("0065"), "para": prop("0E04"),
         "cc": prop("0E03"), "bcc": prop("0E02"), "id_mensagem": prop("1035")}
    e = res.setdefault("email", {})
    e.update({a: b for a, b in m.items() if b})
    props = c.stream("__properties_version1.0", exact=True) or b""
    for off in range(32, len(props) - 15, 16):
        tag = struct.unpack("<I", props[off:off + 4])[0]
        label = {0x00390040: "data_envio", 0x0E060040: "data_entrega", 0x30070040: "data_criacao"}.get(tag)
        if label:
            v = _filetime(struct.unpack("<Q", props[off + 8:off + 16])[0])
            if v:
                e[label] = v
    recips = []
    for st in c.storages("__recip_version1.0_"):
        name, addr = prop("3001", st + "/"), prop("39FE", st + "/") or prop("3003", st + "/")
        if name or addr:
            recips.append(f"{name or ''} <{addr}>".strip() if addr else name)
    if recips:
        e["destinatarios"] = recips[:100]
    atts = []
    for st in c.storages("__attach_version1.0_"):
        nm = prop("3707", st + "/") or prop("3704", st + "/") or prop("3001", st + "/")
        if nm:
            atts.append(nm)
    if atts:
        e["anexos"] = atts
        bad = [a for a in atts if re.search(r"\.(exe|scr|js|vbs|bat|cmd|jar|hta|lnk|iso|img|html?)$", a, re.I)]
        if bad:
            res["avisos"].append("anexos perigosos: " + ", ".join(bad[:5]))
    headers = prop("007D")
    if headers:
        analyze_headers(email.message_from_string(headers, policy=email.policy.default), res)
    body = prop("1000") or ""
    links = re.findall(r"https?://[^\s\"'<>]+", body)
    if links:
        res["links"] = list(dict.fromkeys(links))[:200]


# ---------------------------------------------------------------- e-mail (.eml) e cabeçalhos

IP_RE = re.compile(r"\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7})\]?")


def _public_ip(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast)


def analyze_headers(msg, res: dict) -> None:
    e = res.setdefault("email", {})
    for h, label in (("Subject", "assunto"), ("From", "remetente"), ("To", "para"), ("Cc", "cc"),
                     ("Reply-To", "responder_para"), ("Return-Path", "retorno"), ("Date", "data"),
                     ("Message-ID", "id_mensagem"), ("X-Mailer", "programa"), ("User-Agent", "programa"),
                     ("X-Originating-IP", "ip_origem_declarado"), ("X-Sender-IP", "ip_origem_declarado")):
        v = msg.get(h)
        if v and label not in e:
            e[label] = str(v)[:500]
    received = [str(x) for x in (msg.get_all("Received") or [])]
    hops = []
    for r in reversed(received):
        ips = [ip for ip in IP_RE.findall(r) if _public_ip(ip)]
        m_from = re.search(r"from\s+(\S+)", r)
        m_by = re.search(r"by\s+(\S+)", r)
        m_date = r.rsplit(";", 1)[-1].strip() if ";" in r else None
        hops.append({"de": m_from.group(1).rstrip(";") if m_from else None,
                     "por": m_by.group(1).rstrip(";") if m_by else None,
                     "ips": ips[:3], "data": m_date})
    if hops:
        e["caminho"] = hops
        first_ip = next((h["ips"][0] for h in hops if h["ips"]), None)
        if first_ip:
            e["ip_origem_provavel"] = first_ip
    auth = " ".join(str(x) for x in (msg.get_all("Authentication-Results") or []))
    if auth:
        e["autenticacao"] = {k: (re.search(rf"{k}=(\w+)", auth, re.I).group(1).lower()
                                 if re.search(rf"{k}=(\w+)", auth, re.I) else None) for k in ("spf", "dkim", "dmarc")}
        fails = [k for k, v in e["autenticacao"].items() if v in ("fail", "softfail", "none", "permerror")]
        if fails:
            res["avisos"].append("falha de autenticação do e-mail (" + ", ".join(fails) +
                                 "): remetente pode ser falso")
    frm, rp = str(msg.get("From") or ""), str(msg.get("Reply-To") or "")
    fdom = re.search(r"@([\w.-]+)", frm)
    rdom = re.search(r"@([\w.-]+)", rp)
    if fdom and rdom and fdom.group(1).lower() != rdom.group(1).lower():
        res["avisos"].append(f"'Responder para' ({rdom.group(1)}) é diferente do remetente ({fdom.group(1)}): "
                             "tática comum de golpe")


def analyze_eml(data: bytes, res: dict) -> None:
    res["formato"] = "E-mail (.eml)"
    msg = email.message_from_bytes(data, policy=email.policy.default)
    analyze_headers(msg, res)
    atts, links = [], []
    for part in msg.walk():
        fn = part.get_filename()
        if fn:
            atts.append(f"{fn} ({part.get_content_type()})")
        elif part.get_content_type() in ("text/plain", "text/html"):
            try:
                body = part.get_content()
            except (LookupError, ValueError):
                continue
            links += re.findall(r"https?://[^\s\"'<>]+", body or "")
    if atts:
        res["email"]["anexos"] = atts[:50]
        bad = [a for a in atts if re.search(r"\.(exe|scr|js|vbs|bat|cmd|jar|hta|lnk|iso|img|zip|rar|7z|html?)\b",
                                            a, re.I)]
        if bad:
            res["avisos"].append("anexos perigosos: " + ", ".join(bad[:5]))
    if links:
        res["links"] = list(dict.fromkeys(links))[:200]


# ---------------------------------------------------------------- RTF

def _rtf_group(text: str, start: int) -> str:
    """Conteúdo do grupo RTF que começa em text[start] == '{' (respeita chaves aninhadas e escapes)."""
    depth, i = 0, start
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
        i += 1
    return text[start + 1:]


def _rtf_text(s: str, cp: str = "cp1252") -> str:
    out, i = [], 0
    while i < len(s):
        ch = s[i]
        if ch == "\\":
            m = re.match(r"\\'([0-9a-fA-F]{2})", s[i:])
            if m:
                out.append(bytes.fromhex(m.group(1)).decode(cp, "ignore"))
                i += 4
                continue
            m = re.match(r"\\u(-?\d+) ?", s[i:])
            if m:
                n = int(m.group(1))
                out.append(chr(n + 65536 if n < 0 else n))
                i += len(m.group(0))
                if s[i:i + 2] == "\\'":
                    i += 4
                elif i < len(s) and s[i] not in "\\{}":
                    i += 1
                continue
            m = re.match(r"\\([a-zA-Z]+)(-?\d+)? ?", s[i:])
            if m:
                i += len(m.group(0))
                continue
            if i + 1 < len(s) and s[i + 1] in "\\{}":
                out.append(s[i + 1])
            i += 2
            continue
        if ch not in "{}\r\n":
            out.append(ch)
        i += 1
    return "".join(out).strip()


def analyze_rtf(data: bytes, res: dict) -> None:
    res["formato"] = "RTF"
    k = res["chave"]
    text = data[:5_000_000].decode("latin-1", "ignore")
    m = re.search(r"\\ansicpg(\d+)", text[:2000])
    cp = f"cp{m.group(1)}" if m and m.group(1) in ("1250", "1251", "1252", "1253", "1254", "1257") else "cp1252"
    i = text.find("{\\info")
    block = _rtf_group(text, i) if i != -1 else ""
    for tag, label in (("title", "titulo"), ("subject", "assunto"), ("author", "autor"),
                       ("operator", "ultimo_a_salvar"), ("keywords", "palavras_chave"), ("doccomm", "comentarios"),
                       ("comment", "comentarios"), ("company", "empresa"), ("manager", "gerente"),
                       ("category", "categoria"), ("hlinkbase", "base_links")):
        mm = re.search(r"\{(?:\\\*)?\\" + tag + r"[ \r\n]((?:\\.|[^{}\\]|\\[a-z]+-?\d* ?)*)\}", block)
        if mm:
            v = _rtf_text(mm.group(1), cp)
            if v:
                k.setdefault(label, v)
    for tag, label in (("creatim", "data_criacao"), ("revtim", "data_modificacao"), ("printim", "ultima_impressao")):
        mm = re.search(r"\{\\" + tag + r"((?:\\[a-z]+\d+\s*)+)\}", block)
        if mm:
            parts = dict(re.findall(r"\\([a-z]+)(\d+)", mm.group(1)))
            try:
                k[label] = datetime(int(parts.get("yr", 0)), int(parts.get("mo", 1)), int(parts.get("dy", 1)),
                                    int(parts.get("hr", 0)), int(parts.get("min", 0))).isoformat()
            except ValueError:
                pass
    for tag, label in (("edmins", "tempo_edicao_min"), ("nofpages", "paginas"), ("version", "revisao")):
        mm = re.search(r"\\" + tag + r"(\d+)", block)
        if mm and mm.group(1) != "0":
            k.setdefault(label, mm.group(1))
    gen = re.search(r"\{\\\*\\generator ([^;}]*)", text)
    if gen:
        k["software"] = gen.group(1).strip()
    users = {mm.group(1) for mm in USER_PATH.finditer(text[:200_000])}
    if users:
        res["usuarios_windows"] = sorted(users)
    links = re.findall(r'HYPERLINK\s+"([^"]+)"', text)
    if links:
        res["links"] = list(dict.fromkeys(links))[:200]
    if "\\objdata" in text or "\\object" in text:
        msg = "contém objetos embutidos (\\objdata)"
        if re.search(r"equation|0002ce02", text, re.I):
            msg += " do tipo Equation Editor: padrão de ataque conhecido (CVE-2017-11882)"
        if "\\objupdate" in text:
            msg += "; com atualização automática (\\objupdate), típico de documento malicioso"
        res["avisos"].append(msg)


# ---------------------------------------------------------------- limpeza (Office / LibreOffice / RTF)

_ANON = "Autor"


def _clean_core(x: str) -> str:
    for tag in ("dc:creator", "cp:lastModifiedBy", "cp:lastPrinted", "cp:revision", "dcterms:created",
                "dcterms:modified", "cp:keywords", "cp:category", "cp:contentStatus", "dc:description",
                "dc:subject", "dc:identifier", "cp:version", "dc:title"):
        x = re.sub(rf"<{re.escape(tag)}(?:\s[^>]*)?>.*?</{re.escape(tag)}>|<{re.escape(tag)}(?:\s[^>]*)?/>", "", x,
                   flags=re.S)
    return x


def _clean_app(x: str) -> str:
    # todos opcionais no esquema (Extended Properties): o documento continua válido sem eles
    for tag in ("Company", "Manager", "Template", "TotalTime", "HyperlinkBase", "HLinks", "Application",
                "AppVersion"):
        x = re.sub(rf"<{tag}>.*?</{tag}>|<{tag}/>", "", x, flags=re.S)
    return x


def _clean_authors(x: str) -> str:
    x = re.sub(r'(\s(?:w|w15|w16cid|w16cex)?:?(?:author|initials)=")[^"]*(")', rf"\g<1>{_ANON}\g<2>", x)
    x = re.sub(r'(\s(?:w15:)?(?:userId|providerId)=")[^"]*(")', r"\g<1>\g<2>", x)
    x = re.sub(r'\s(?:w:|w16du:)?date(?:Utc)?="[^"]*"', "", x)
    x = re.sub(r"<author>[^<]*</author>", f"<author>{_ANON}</author>", x)
    x = re.sub(r'(\s(?:displayName|userId)=")[^"]*(")', rf"\g<1>{_ANON}\g<2>", x)
    return x


def _clean_rels(x: str) -> str:
    def fix(m):
        rel = m.group(0)
        if 'TargetMode="External"' not in rel:
            return rel
        t = re.search(r'Target="([^"]*)"', rel)
        if not t:
            return rel
        kind, _ = _classify_target(t.group(1))
        if kind == "caminho":
            name = re.split(r"[\\/]", _unxml(t.group(1)))[-1] or "arquivo"
            return rel.replace(t.group(0), f'Target="{name}"')
        return rel
    return re.sub(r"<Relationship\b[^>]*>", fix, x)


def _clean_odf_meta(x: str) -> str:
    for tag in ("meta:initial-creator", "dc:creator", "meta:creation-date", "dc:date", "meta:editing-cycles",
                "meta:editing-duration", "meta:printed-by", "meta:print-date", "meta:user-defined", "dc:subject",
                "dc:description", "meta:keyword", "meta:generator", "dc:title"):
        x = re.sub(rf"<{re.escape(tag)}(?:\s[^>]*)?>.*?</{re.escape(tag)}>", "", x, flags=re.S)
    x = re.sub(r"<meta:template\b[^>]*/>", "", x)
    return x


def _clean_media(name: str, data: bytes) -> bytes:
    low = name.lower()
    try:
        if low.endswith((".jpg", ".jpeg")) and data[:2] == b"\xff\xd8":
            return images.strip_jpeg(data)[0]
        if low.endswith(".png") and data[:8] == images.PNG_SIG:
            return images.strip_png(data)[0]
        if low.endswith(".webp") and data[:4] == b"RIFF":
            return images.strip_webp(data)[0]
    except (ValueError, struct.error, IndexError):
        pass
    return data


def strip_zip(path: str, out_path: str) -> list[str]:
    """Remove autor, empresa, datas, impressora, caminhos e EXIF de fotos de DOCX/XLSX/PPTX/ODT/ODS/ODP."""
    removed = set()
    with zipfile.ZipFile(path) as zin, zipfile.ZipFile(out_path, "w") as zout:
        names = zin.namelist()
        is_odf = "mimetype" in names and "meta.xml" in names
        if not is_odf and "[Content_Types].xml" not in names:
            raise ValueError("não é um documento Office/LibreOffice")
        order = (["mimetype"] if is_odf else []) + [n for n in names if not (is_odf and n == "mimetype")]
        for n in order:
            info = zin.getinfo(n)
            data = zin.read(n)
            low = n.lower()
            new = data
            if low.endswith((".xml", ".rels")) and info.file_size < MAX_XML and b"<!DOCTYPE" not in data[:2000]:
                x = data.decode("utf-8", "ignore")
                y = x
                if low == "docprops/core.xml":
                    y = _clean_core(x)
                    removed.add("autor, título, último a salvar, datas e revisão")
                elif low == "docprops/app.xml":
                    y = _clean_app(x)
                    removed.add("empresa, gerente, modelo e tempo de edição")
                elif low == "docprops/custom.xml":
                    y = re.sub(r"<property\b.*?</property>", "", x, flags=re.S)
                    if y != x:
                        removed.add("propriedades personalizadas")
                elif low.endswith(".rels"):
                    y = _clean_rels(x)
                    if y != x:
                        removed.add("caminhos locais/de rede")
                elif low == "meta.xml" and is_odf:
                    y = _clean_odf_meta(x)
                    removed.add("autor, título, datas, impressão e programa")
                elif low == "settings.xml" and is_odf:
                    y = re.sub(r'(config:name="(?:PrinterName|PrinterSetup)"[^>]*>)[^<]*(<)', r"\g<1>\g<2>", x)
                    if y != x:
                        removed.add("impressora")
                elif low == "word/settings.xml":
                    y = re.sub(r"<w:rsids>.*?</w:rsids>", "", x, flags=re.S)
                    if y != x:
                        removed.add("identificadores de sessões de edição (rsid)")
                elif low.startswith(("word/", "xl/", "ppt/")) or (is_odf and low in ("content.xml", "styles.xml")):
                    y = _clean_authors(x)
                    if is_odf:
                        y = re.sub(r"(<office:change-info>.*?<dc:creator>)[^<]*(</dc:creator>)",
                                   rf"\g<1>{_ANON}\g<2>", y, flags=re.S)
                    if y != x:
                        removed.add("nomes de quem comentou/revisou")
                new = y.encode("utf-8") if y != x else data
            elif "printersettings" in low and low.endswith(".bin") and len(data) >= 64:
                new = b"\x00" * 64 + data[64:]
                removed.add("nome da impressora")
            elif "/media/" in low or low.startswith("pictures/"):
                new = _clean_media(n, data)
                if new != data:
                    removed.add("EXIF/GPS das fotos dentro do documento")
            zi = zipfile.ZipInfo(n, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_STORED if (is_odf and n == "mimetype") else info.compress_type
            zi.external_attr = info.external_attr & 0xFFFF0000 or (0o644 << 16)
            zi.create_system = 0
            zout.writestr(zi, new)
        removed.add("datas internas do ZIP")
    return sorted(removed)


def strip_rtf(path: str, out_path: str) -> list[str]:
    text = open(path, "rb").read().decode("latin-1")
    removed = []
    for marker, label in (("{\\info", "autor, empresa e datas"), ("{\\*\\rsidtbl", "identificadores de sessão"),
                          ("{\\*\\generator", "programa")):
        i = text.find(marker)
        if i != -1:
            grp = _rtf_group(text, i)
            text = text[:i] + text[i + len(grp) + 2:]
            removed.append(label)
    with open(out_path, "wb") as f:
        f.write(text.encode("latin-1"))
    return removed or ["nada relevante encontrado"]

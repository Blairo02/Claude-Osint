"""Tipo REAL do arquivo pela assinatura (magic bytes), extensão falsa e pistas no nome do arquivo."""
from __future__ import annotations

import os
import re
import zipfile
from datetime import datetime, timezone

# (assinatura, deslocamento, tipo, descrição, extensões esperadas)
MAGIC = [
    (b"\xff\xd8\xff", 0, "jpeg", "imagem JPEG", {"jpg", "jpeg", "jfif", "jpe"}),
    (b"\x89PNG\r\n\x1a\n", 0, "png", "imagem PNG", {"png"}),
    (b"GIF87a", 0, "gif", "imagem GIF", {"gif"}),
    (b"GIF89a", 0, "gif", "imagem GIF", {"gif"}),
    (b"BM", 0, "bmp", "imagem BMP", {"bmp", "dib"}),
    (b"II*\x00", 0, "tiff", "imagem TIFF / RAW", {"tif", "tiff", "dng", "nef", "cr2", "arw", "orf", "rw2"}),
    (b"MM\x00*", 0, "tiff", "imagem TIFF / RAW", {"tif", "tiff", "dng", "nef", "pef"}),
    (b"IIRO", 0, "tiff", "RAW Olympus", {"orf"}),
    (b"IIU\x00", 0, "tiff", "RAW Panasonic", {"rw2"}),
    (b"\x00\x00\x01\x00", 0, "ico", "ícone", {"ico"}),
    (b"8BPS", 0, "psd", "Photoshop PSD", {"psd", "psb"}),
    (b"%PDF-", 0, "pdf", "PDF", {"pdf", "ai"}),
    (b"PK\x03\x04", 0, "zip", "ZIP", None),
    (b"PK\x05\x06", 0, "zip", "ZIP vazio", None),
    (b"Rar!\x1a\x07", 0, "rar", "RAR", {"rar", "cbr"}),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z", "7-Zip", {"7z"}),
    (b"\x1f\x8b", 0, "gzip", "GZIP", {"gz", "tgz"}),
    (b"BZh", 0, "bzip2", "BZIP2", {"bz2", "tbz2"}),
    (b"\xfd7zXZ\x00", 0, "xz", "XZ", {"xz", "txz"}),
    (b"\x28\xb5\x2f\xfd", 0, "zstd", "Zstandard", {"zst"}),
    (b"ustar", 257, "tar", "TAR", {"tar"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "ole", "Office antigo (OLE2)", {"doc", "xls", "ppt", "msg", "msi", "dot",
                                                                           "xlt", "pps", "pot", "vsd", "pub", "wps"}),
    (b"{\\rtf", 0, "rtf", "RTF", {"rtf", "doc"}),
    (b"ID3", 0, "mp3", "áudio MP3 (ID3)", {"mp3"}),
    (b"fLaC", 0, "flac", "áudio FLAC", {"flac"}),
    (b"OggS", 0, "ogg", "áudio/vídeo Ogg", {"ogg", "oga", "opus", "ogv", "spx"}),
    (b"#!AMR", 0, "amr", "áudio AMR (gravação de chamada/voz)", {"amr"}),
    (b"MThd", 0, "midi", "MIDI", {"mid", "midi"}),
    (b"\x1aE\xdf\xa3", 0, "mkv", "vídeo Matroska/WebM", {"mkv", "webm", "mka"}),
    (b"FLV\x01", 0, "flv", "vídeo FLV", {"flv"}),
    (b"MZ", 0, "exe", "EXECUTÁVEL Windows", {"exe", "dll", "scr", "sys", "com", "ocx", "cpl", "efi"}),
    (b"\x7fELF", 0, "elf", "EXECUTÁVEL Linux/Android (ELF)", {"so", "elf", "bin", "o", ""}),
    (b"dex\n", 0, "dex", "código Android (DEX)", {"dex"}),
    (b"\xca\xfe\xba\xbe", 0, "macho", "executável macOS / Java class", {"class", "dylib"}),
    (b"\xcf\xfa\xed\xfe", 0, "macho", "executável macOS", {"dylib", ""}),
    (b"SQLite format 3\x00", 0, "sqlite", "banco de dados SQLite", {"db", "sqlite", "sqlite3", "db3"}),
    (b"wOFF", 0, "woff", "fonte WOFF", {"woff"}),
    (b"wOF2", 0, "woff2", "fonte WOFF2", {"woff2"}),
    (b"\x00\x01\x00\x00\x00", 0, "ttf", "fonte TrueType", {"ttf"}),
    (b"OTTO", 0, "otf", "fonte OpenType", {"otf"}),
    (b"-----BEGIN PGP", 0, "pgp", "chave/mensagem PGP", {"asc", "gpg", "pgp", "txt"}),
    (b"-----BEGIN ", 0, "pem", "certificado/chave PEM", {"pem", "crt", "key", "cer", "txt"}),
    (b"L\x00\x00\x00\x01\x14\x02\x00", 0, "lnk", "ATALHO Windows (.lnk)", {"lnk"}),
    (b"\x00\x00\x00\x0cjP  ", 0, "jp2", "imagem JPEG 2000", {"jp2", "j2k"}),
    (b"\xff\x0a", 0, "jxl", "imagem JPEG XL", {"jxl"}),
    (b"\x00\x00\x00\x0cJXL ", 0, "jxl", "imagem JPEG XL", {"jxl"}),
    (b"BEGIN:VCARD", 0, "vcf", "contato vCard", {"vcf"}),
    (b"BEGIN:VCALENDAR", 0, "ics", "calendário", {"ics"}),
]
FTYP_BRANDS = {
    "heic": ("heic", "imagem HEIC (iPhone/Android)", {"heic", "heif"}),
    "heix": ("heic", "imagem HEIC", {"heic", "heif"}), "heim": ("heic", "imagem HEIC", {"heic", "heif"}),
    "heis": ("heic", "imagem HEIC", {"heic", "heif"}), "hevc": ("heic", "sequência HEIC", {"heic", "heif"}),
    "mif1": ("heic", "imagem HEIF", {"heic", "heif", "avif"}), "msf1": ("heic", "sequência HEIF", {"heic", "heif"}),
    "avif": ("avif", "imagem AVIF", {"avif"}), "avis": ("avif", "animação AVIF", {"avif"}),
    "qt  ": ("mov", "vídeo QuickTime (iPhone)", {"mov", "qt"}),
    "M4A ": ("m4a", "áudio M4A/AAC", {"m4a", "m4b", "mp4", "aac"}), "M4B ": ("m4a", "audiolivro M4B", {"m4b", "m4a"}),
    "M4V ": ("mp4", "vídeo M4V", {"m4v", "mp4"}), "3gp4": ("3gp", "vídeo 3GP", {"3gp", "3gpp"}),
    "3gp5": ("3gp", "vídeo 3GP", {"3gp", "3gpp"}), "3g2a": ("3gp", "vídeo 3G2", {"3g2", "3gp"}),
    "crx ": ("cr3", "RAW Canon CR3", {"cr3"}),
}
TEXT_EXT = {"txt", "csv", "log", "json", "xml", "html", "htm", "md", "svg", "eml", "js", "css", "py", "sh", "ini", "cfg",
            "conf", "yaml", "yml", "srt", "vtt", "vcf", "ics", "tsv", "sql", "php", "bat", "ps1", "vbs"}
DANGEROUS = {"exe", "elf", "macho", "lnk", "dex"}


def sniff(path: str) -> dict:
    """Detecta o tipo real do arquivo. Devolve {tipo, descricao, extensao, extensao_confere, aviso?}."""
    with open(path, "rb") as f:
        head = f.read(4096)
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    out = {"tipo": None, "descricao": None, "extensao": ext or "(nenhuma)", "extensao_confere": True}
    expected = None
    if head[4:8] == b"ftyp":
        brand = head[8:12].decode("latin-1", "ignore")
        t = FTYP_BRANDS.get(brand)
        if not t:
            compat = head[16:64]
            t = next((FTYP_BRANDS[b] for b in ("heic", "mif1", "avif") if b.encode() in compat), None)
        out["tipo"], out["descricao"], expected = t or ("mp4", "vídeo/áudio MP4", {"mp4", "m4v", "m4a", "mov", "3gp"})
        out["marca_ftyp"] = brand.strip()
    elif head[:4] == b"RIFF":
        kind = head[8:12]
        t = {b"WEBP": ("webp", "imagem WebP", {"webp"}), b"WAVE": ("wav", "áudio WAV", {"wav", "wave"}),
             b"AVI ": ("avi", "vídeo AVI", {"avi"})}.get(kind, ("riff", "contêiner RIFF", None))
        out["tipo"], out["descricao"], expected = t
    elif len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0 and (head[1] & 0x06) and \
            (head[1] & 0x18) != 0x08:
        out["tipo"], out["descricao"], expected = "mp3", "áudio MPEG (MP3/AAC)", {"mp3", "aac", "mp2"}
    else:
        for sig, off, typ, desc, exts in MAGIC:
            if head[off:off + len(sig)] == sig:
                out["tipo"], out["descricao"], expected = typ, desc, exts
                break
    if out["tipo"] == "zip":
        out.update(_zip_kind(path))
        expected = out.pop("_exts", None)
    if out["tipo"] is None:
        txt = head.lstrip(b"\xef\xbb\xbf \t\r\n")
        low = txt[:400].lower()
        if low.startswith(b"<svg") or (low.startswith(b"<?xml") and b"<svg" in head.lower()):
            out["tipo"], out["descricao"], expected = "svg", "imagem SVG (pode conter scripts)", {"svg", "svgz"}
        elif low.startswith((b"<!doctype html", b"<html")) or b"<html" in low[:200]:
            out["tipo"], out["descricao"], expected = "html", "página HTML", {"html", "htm", "mht", "xhtml"}
        elif re.match(rb"^(?:received|return-path|delivered-to|from|x-[\w-]+|mime-version|message-id|date):", low,
                      re.I) and b"\n" in low:
            out["tipo"], out["descricao"], expected = "eml", "e-mail (.eml)", {"eml", "txt", "msg", "mht"}
        elif _looks_text(head):
            out["tipo"], out["descricao"], expected = "texto", "texto", TEXT_EXT
        else:
            out["tipo"], out["descricao"] = "desconhecido", "formato não identificado"
    if expected is not None and ext and ext not in expected:
        out["extensao_confere"] = False
        out["aviso"] = (f"o arquivo diz ser .{ext} mas na verdade é {out['descricao']}")
        if out["tipo"] in DANGEROUS or (out["tipo"] == "zip" and out.get("descricao", "").startswith("APK")):
            out["aviso"] = "PERIGO: " + out["aviso"] + " (extensão disfarçada é tática de golpe/malware)"
    elif out["tipo"] in DANGEROUS:
        out["aviso"] = f"é {out['descricao']}: só abra se confiar totalmente na origem"
    if re.search(r"\.(jpe?g|png|pdf|docx?|xlsx?|mp4|txt)\.(exe|scr|com|bat|cmd|js|vbs|apk|lnk|hta)$", path, re.I):
        out["aviso"] = "PERIGO: extensão dupla disfarçada (ex.: foto.jpg.exe): o arquivo NÃO é o que o nome sugere"
    if "‮" in path:
        out["aviso"] = "PERIGO: nome usa caractere invisível que inverte o texto (RTLO) para esconder a extensão real"
    return out


def _looks_text(b: bytes) -> bool:
    if not b:
        return False
    if b"\x00" in b[:1024] and not (b[:2] in (b"\xff\xfe", b"\xfe\xff")):
        return False
    try:
        b[:4000].decode("utf-8")
        return True
    except UnicodeDecodeError:
        printable = sum(32 <= c < 127 or c in (9, 10, 13) or c >= 160 for c in b[:2000])
        return printable / max(1, len(b[:2000])) > 0.9


def _zip_kind(path: str) -> dict:
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            if "[Content_Types].xml" in names:
                if any(n.startswith("word/") for n in names):
                    return {"tipo": "ooxml", "descricao": "documento Word (DOCX)",
                            "_exts": {"docx", "docm", "dotx", "dotm"}}
                if any(n.startswith("xl/") for n in names):
                    return {"tipo": "ooxml", "descricao": "planilha Excel (XLSX)", "_exts": {"xlsx", "xlsm", "xltx", "xltm"}}
                if any(n.startswith("ppt/") for n in names):
                    return {"tipo": "ooxml", "descricao": "apresentação PowerPoint (PPTX)",
                            "_exts": {"pptx", "pptm", "ppsx", "potx"}}
                if any(n.startswith("visio/") for n in names):
                    return {"tipo": "ooxml", "descricao": "desenho Visio (VSDX)", "_exts": {"vsdx"}}
                return {"tipo": "ooxml", "descricao": "Office Open XML", "_exts": None}
            if "mimetype" in names:
                mt = z.read("mimetype")[:100].decode("ascii", "ignore")
                if "opendocument" in mt:
                    sub = mt.rsplit(".", 1)[-1]
                    return {"tipo": "odf", "descricao": f"OpenDocument ({sub})",
                            "_exts": {"odt", "ods", "odp", "odg", "ott", "ots", "otp", "odf", "odb"}}
                if "epub" in mt:
                    return {"tipo": "epub", "descricao": "livro EPUB", "_exts": {"epub"}}
            if "AndroidManifest.xml" in names:
                return {"tipo": "apk", "descricao": "APK (aplicativo Android)", "_exts": {"apk", "xapk", "apks", "aab"}}
            if "META-INF/MANIFEST.MF" in names and any(n.endswith(".class") for n in names):
                return {"tipo": "jar", "descricao": "programa Java (JAR)", "_exts": {"jar", "war", "ear"}}
            if any(n.endswith(".kml") for n in names) and len(names) < 50:
                return {"tipo": "kmz", "descricao": "mapa KMZ (Google Earth)", "_exts": {"kmz", "zip"}}
            return {"tipo": "zip", "descricao": "arquivo ZIP", "_exts": {"zip", "cbz", "xpi", "crx", "kmz", "ipa",
                                                                      "nupkg", "whl", "sketch", "fig"}}
    except (zipfile.BadZipFile, OSError, KeyError):
        return {"tipo": "zip", "descricao": "ZIP (corrompido)", "_exts": None}


# ---------------------------------------------------------------- pistas no nome do arquivo

def _d(y, mo, d, h=0, mi=0, s=0) -> str | None:
    try:
        return datetime(int(y), int(mo), int(d), int(h), int(mi), int(s)).isoformat()
    except ValueError:
        return None


FILENAME_PATTERNS = [
    (r"(?:IMG|VID|AUD|PTT|STK|DOC)-(\d{4})(\d{2})(\d{2})-WA\d+", "WhatsApp (data em que foi recebido/enviado)",
     lambda m: _d(*m.groups())),
    (r"WhatsApp (?:Image|Video|Audio|Ptt) (\d{4})-(\d{2})-(\d{2}) at (\d{1,2})[.:](\d{2})[.:](\d{2})",
     "WhatsApp (data/hora do envio)", lambda m: _d(*m.groups())),
    (r"PXL_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})", "câmera do Google Pixel (horário UTC)",
     lambda m: _d(*m.groups())),
    (r"(?:IMG|VID|MVIMG|PANO|BURST)_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})",
     "câmera de celular Android", lambda m: _d(*m.groups())),
    (r"(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})", "câmera Samsung/Android", lambda m: _d(*m.groups())),
    (r"Screenshot_(\d{4})(\d{2})(\d{2})[-_](\d{2})(\d{2})(\d{2})(?:_(.+?))?(?:\.\w+)?$", "captura de tela Android",
     lambda m: _d(*m.groups()[:6])),
    (r"Screenshot_(\d{4})-(\d{2})-(\d{2})-(\d{2})-(\d{2})-(\d{2})", "captura de tela Android",
     lambda m: _d(*m.groups())),
    (r"Screenshot (\d{4})-(\d{2})-(\d{2}) at (\d{1,2})\.(\d{2})\.(\d{2})", "captura de tela macOS",
     lambda m: _d(*m.groups())),
    (r"Captura de [Tt]ela (\d{4})-(\d{2})-(\d{2}) (?:à|a)s? (\d{1,2})\.(\d{2})\.(\d{2})", "captura de tela macOS",
     lambda m: _d(*m.groups())),
    (r"Captura de tela (\d{4})-(\d{2})-(\d{2}) (\d{2})(\d{2})(\d{2})", "captura de tela Windows",
     lambda m: _d(*m.groups())),
    (r"Screenshot (\d{4})-(\d{2})-(\d{2}) (\d{2})(\d{2})(\d{2})", "captura de tela Windows",
     lambda m: _d(*m.groups())),
    (r"FB_IMG_(\d{13})", "imagem salva do Facebook", lambda m: _ms(m.group(1))),
    (r"received_(\d{15,17})", "imagem recebida no Messenger", lambda m: None),
    (r"signal-(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})(\d{2})", "Signal", lambda m: _d(*m.groups())),
    (r"photo_(\d{4})-(\d{2})-(\d{2})[ _](\d{2})-(\d{2})-(\d{2})", "Telegram (data do download/envio)",
     lambda m: _d(*m.groups())),
    (r"video_(\d{4})-(\d{2})-(\d{2})[ _](\d{2})-(\d{2})-(\d{2})", "Telegram", lambda m: _d(*m.groups())),
    (r"(?:^|[^\d])(1[4-9]\d{11})(?:[^\d]|$)", "carimbo de tempo em milissegundos (comum em apps)",
     lambda m: _ms(m.group(1))),
    (r"(?:^|[^\d])(1[4-9]\d{8})(?:[^\d]|$)", "carimbo de tempo Unix (comum em apps/sites)",
     lambda m: _ms(m.group(1) + "000")),
    (r"Snapchat-(\d{6,12})", "Snapchat", lambda m: None),
    (r"(?:^|_)(\d{8})_(\d{6})_(?:\d+_)?[a-z]{1,4}$", "app de câmera", lambda m: None),
    (r"DSC[_N]?\d{4,5}", "câmera digital (Sony/Nikon)", lambda m: None),
    (r"_?DSC\d{4}|IMG_\d{4}$", "câmera / iPhone (numeração sequencial)", lambda m: None),
    (r"GOPR\d{4}|GH\d{6}|GX\d{6}", "câmera GoPro", lambda m: None),
    (r"DJI_\d{4}", "drone DJI", lambda m: None),
]


def _ms(v: str) -> str | None:
    try:
        dt = datetime.fromtimestamp(int(v) / 1000, tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None
    return dt.isoformat() if 2012 <= dt.year <= datetime.now().year + 1 else None


def filename_clues(path: str) -> dict | None:
    name = os.path.basename(path)
    stem = os.path.splitext(name)[0]
    for pat, origin, fn in FILENAME_PATTERNS:
        m = re.search(pat, stem)
        if m:
            out = {"origem": origin}
            d = fn(m)
            if d:
                out["data"] = d
            if "Screenshot_" in stem:
                app = re.search(r"Screenshot_\d{8}[-_]\d{6}(?:_(.+))?$", stem)
                if app and app.group(1):
                    out["app_na_tela"] = app.group(1)
            if origin.startswith("WhatsApp"):
                out["observacao"] = ("o WhatsApp apaga EXIF/GPS das fotos enviadas, mas o nome mostra a data; "
                                     "como documento (sem compressão) os metadados originais podem permanecer")
            return out
    if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", stem, re.I):
        return {"origem": "nome é um hash (arquivo baixado de site/app)"}
    if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", stem, re.I):
        return {"origem": "nome é um UUID (exportado de app/iPhone/nuvem)"}
    return None

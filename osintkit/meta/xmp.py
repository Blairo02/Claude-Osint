"""Leitor de XMP (metadados Adobe/Google/IPTC em XML), tolerante a XML quebrado."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET

RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
NS = {
    "http://ns.adobe.com/xap/1.0/": "xmp", "http://purl.org/dc/elements/1.1/": "dc",
    "http://ns.adobe.com/photoshop/1.0/": "photoshop", "http://ns.adobe.com/xap/1.0/mm/": "xmpMM",
    "http://ns.adobe.com/xap/1.0/sType/ResourceEvent#": "stEvt",
    "http://ns.adobe.com/xap/1.0/sType/ResourceRef#": "stRef", "http://ns.adobe.com/exif/1.0/": "exif",
    "http://ns.adobe.com/tiff/1.0/": "tiff", "http://ns.adobe.com/exif/1.0/aux/": "aux",
    "http://ns.adobe.com/camera-raw-settings/1.0/": "crs",
    "http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/": "Iptc4xmpCore",
    "http://iptc.org/std/Iptc4xmpExt/2008-02-29/": "Iptc4xmpExt",
    "http://ns.google.com/photos/1.0/camera/": "GCamera", "http://ns.google.com/photos/1.0/container/": "Container",
    "http://ns.google.com/photos/1.0/container/item/": "Item", "http://ns.google.com/photos/1.0/panorama/": "GPano",
    "http://ns.google.com/photos/1.0/depthmap/": "GDepth", "http://ns.google.com/photos/1.0/image/": "GImage",
    "http://ns.adobe.com/xmp/note/": "xmpNote", "http://ns.adobe.com/pdf/1.3/": "pdf",
    "http://ns.adobe.com/xap/1.0/rights/": "xmpRights", "http://ns.useplus.org/ldf/xmp/1.0/": "plus",
    "http://ns.microsoft.com/photo/1.0/": "MicrosoftPhoto", "http://ns.microsoft.com/photo/1.2/": "MP",
    "http://ns.microsoft.com/photo/1.2/t/RegionInfo#": "MPRI", "http://ns.microsoft.com/photo/1.2/t/Region#": "MPReg",
    "http://cipa.jp/exif/1.0/": "exifEX", "http://www.metadataworkinggroup.com/schemas/regions/": "mwg-rs",
    "http://ns.adobe.com/xmp/sType/Area#": "stArea", "http://ns.adobe.com/lightroom/1.0/": "lr",
    "http://ns.adobe.com/xmp/1.0/DynamicMedia/": "xmpDM", "http://ns.adobe.com/xap/1.0/g/img/": "xmpGImg",
    "http://ns.adobe.com/illustrator/1.0/": "illustrator", "http://ns.adobe.com/xap/1.0/t/pg/": "xmpTPg",
    "http://ns.adobe.com/pdfx/1.3/": "pdfx", "http://www.aiim.org/pdfa/ns/id/": "pdfaid",
    "http://ns.apple.com/faceinfo/1.0/": "apple-fi", "http://ns.adobe.com/hdr-gain-map/1.0/": "hdrgm",
    "http://ns.apple.com/HDRGainMap/1.0/": "HDRGainMap", "http://ns.adobe.com/xap/1.0/bj/": "xmpBJ",
}
BIG = 1500


def extract_packet(data: bytes) -> bytes | None:
    i = data.find(b"<x:xmpmeta")
    if i == -1:
        i = data.find(b"<rdf:RDF")
        if i == -1:
            return None
        j = data.find(b"</rdf:RDF>", i)
        return data[i: j + 10] if j != -1 else None
    j = data.find(b"</x:xmpmeta>", i)
    return data[i: j + 12] if j != -1 else None


def _prefixes(text: str) -> dict:
    out = dict(NS)
    for pfx, uri in re.findall(r'xmlns:([\w.-]+)\s*=\s*["\']([^"\']+)["\']', text):
        out.setdefault(uri, pfx)
    return out


def _name(tag: str, pfx: dict) -> str:
    if tag.startswith("{"):
        uri, local = tag[1:].split("}", 1)
        return f"{pfx.get(uri, uri.rstrip('/#').rsplit('/', 1)[-1])}:{local}"
    return tag


def _short(v: str):
    v = v.strip()
    return f"<{len(v)} caracteres (dado binário)>" if len(v) > BIG else v


def _node(el, pfx):
    """Converte um elemento XMP em valor python (texto, lista ou dicionário)."""
    for kind in ("Alt", "Seq", "Bag"):
        c = el.find(f"{{{RDF}}}{kind}")
        if c is not None:
            items = []
            for li in c.findall(f"{{{RDF}}}li"):
                items.append(_node(li, pfx))
            if kind == "Alt" and len(items) == 1:
                return items[0]
            return items
    desc = el.find(f"{{{RDF}}}Description")
    if desc is not None or el.get(f"{{{RDF}}}parseType") == "Resource" or (len(el) and el.text is None) or \
            any(not k.startswith(f"{{{RDF}}}") and k != "{http://www.w3.org/XML/1998/namespace}lang" for k in el.attrib):
        src = desc if desc is not None else el
        d = {}
        for k, v in src.attrib.items():
            if not k.startswith(f"{{{RDF}}}") and not k.startswith("{http://www.w3.org/XML/1998/namespace}"):
                d[_name(k, pfx)] = _short(v)
        for ch in src:
            if ch.tag.startswith(f"{{{RDF}}}"):
                continue
            d[_name(ch.tag, pfx)] = _node(ch, pfx)
        if d:
            return d
    return _short(el.text or "")


def parse(data: bytes | str) -> dict:
    """Retorna {"prefixo:Nome": valor} com todas as propriedades do pacote XMP."""
    if isinstance(data, bytes):
        pkt = extract_packet(data) or data
        text = pkt.decode("utf-8", "ignore")
    else:
        text = data
    text = text.strip("\x00 \r\n\t")
    pfx = _prefixes(text)
    out: dict = {}
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return _regex_parse(text, pfx)
    for desc in root.iter(f"{{{RDF}}}Description"):
        for k, v in desc.attrib.items():
            if k.startswith(f"{{{RDF}}}") or k.startswith("{http://www.w3.org/XML/1998/namespace}"):
                continue
            out.setdefault(_name(k, pfx), _short(v))
        for ch in desc:
            name = _name(ch.tag, pfx)
            if name not in out:
                out[name] = _node(ch, pfx)
    return out


def _regex_parse(text: str, pfx: dict) -> dict:
    out = {}
    for k, v in re.findall(r'\s([A-Za-z][\w-]*:[A-Za-z][\w-]*)="([^"]*)"', text):
        if not k.startswith(("xmlns:", "rdf:", "xml:", "x:")):
            out.setdefault(k, _short(v))
    for k, v in re.findall(r"<([A-Za-z][\w-]*:[A-Za-z][\w-]*)>([^<]+)</\1>", text):
        if not k.startswith(("rdf:", "x:")):
            out.setdefault(k, _short(v))
    for k, body in re.findall(r"<([A-Za-z][\w-]*:[A-Za-z][\w-]*)>\s*<rdf:(?:Alt|Seq|Bag)>(.*?)</rdf:", text, re.S):
        items = [x.strip() for x in re.findall(r"<rdf:li[^>]*>([^<]*)</rdf:li>", body) if x.strip()]
        if items:
            out.setdefault(k, items if len(items) > 1 else items[0])
    return out


def xmp_gps(v) -> float | None:
    """'23,32.5S' ou '23,32,30S' -> decimal."""
    if not isinstance(v, str):
        return None
    m = re.match(r"^\s*(\d+(?:\.\d+)?)(?:,(\d+(?:\.\d+)?))?(?:,(\d+(?:\.\d+)?))?\s*([NSEW])\s*$", v)
    if not m:
        try:
            return float(v)
        except ValueError:
            return None
    d, mi, s, ref = m.groups()
    val = float(d) + float(mi or 0) / 60 + float(s or 0) / 3600
    return round(-val if ref in "SW" else val, 7)


def _flat(v) -> list[str]:
    if v is None:
        return []
    if isinstance(v, list):
        out = []
        for x in v:
            out += _flat(x)
        return out
    if isinstance(v, dict):
        return []
    s = str(v).strip()
    return [s] if s and not s.startswith("<") else []


AI_SOURCE = {"trainedalgorithmicmedia": "gerada por IA", "compositewithtrainedalgorithmicmedia":
             "montagem com partes geradas por IA", "algorithmicmedia": "gerada por algoritmo",
             "compositesynthetic": "montagem sintética"}
AI_TOOLS = ("midjourney", "dall-e", "dall·e", "openai", "chatgpt", "stable diffusion", "stability ai", "firefly",
            "imagen", "gemini", "google ai", "bing image creator", "designer", "leonardo", "novelai", "flux",
            "ideogram", "comfyui", "automatic1111", "invokeai", "dreamstudio", "nightcafe", "craiyon", "grok",
            "meta ai", "imagine with meta", "kling", "sora", "runway", "pika", "canva ai", "magic media")


def key_facts(x: dict) -> dict:
    """Extrai do XMP o que interessa para investigação."""
    k: dict = {}

    def first(*names):
        for n in names:
            vals = _flat(x.get(n))
            if vals:
                return vals[0]
        return None
    for label, names in (("software", ("xmp:CreatorTool", "tiff:Software", "pdf:Producer")),
                         ("fabricante", ("tiff:Make",)), ("modelo", ("tiff:Model",)),
                         ("lente", ("aux:Lens", "exifEX:LensModel")),
                         ("serie_camera", ("aux:SerialNumber", "exifEX:BodySerialNumber")),
                         ("data_criacao", ("xmp:CreateDate", "photoshop:DateCreated", "exif:DateTimeOriginal")),
                         ("data_modificacao", ("xmp:ModifyDate",)), ("data_metadados", ("xmp:MetadataDate",)),
                         ("titulo", ("dc:title",)), ("descricao", ("dc:description",)),
                         ("copyright", ("dc:rights", "xmpRights:Owner")), ("credito", ("photoshop:Credit",)),
                         ("fonte", ("photoshop:Source",)), ("cidade", ("photoshop:City",)),
                         ("estado", ("photoshop:State",)), ("pais", ("photoshop:Country",)),
                         ("local", ("Iptc4xmpCore:Location",)), ("id_documento", ("xmpMM:DocumentID",)),
                         ("id_original", ("xmpMM:OriginalDocumentID",)), ("produtor_pdf", ("pdf:Producer",)),
                         ("nota", ("xmpNote:HasExtendedXMP",))):
        v = first(*names)
        if v:
            k[label] = v
    authors = _flat(x.get("dc:creator")) + _flat(x.get("xmp:Author")) + _flat(x.get("photoshop:AuthorsPosition"))
    if authors:
        k["autores"] = list(dict.fromkeys(authors))
    contact = x.get("Iptc4xmpCore:CreatorContactInfo")
    if isinstance(contact, dict):
        ci = {kk.split(":")[-1]: vv for kk, vv in contact.items() if isinstance(vv, str) and vv}
        if ci:
            k["contato_autor"] = ci
    kws = _flat(x.get("dc:subject")) + _flat(x.get("lr:hierarchicalSubject"))
    if kws:
        k["palavras_chave"] = list(dict.fromkeys(kws))[:40]
    lat, lon = xmp_gps(x.get("exif:GPSLatitude")), xmp_gps(x.get("exif:GPSLongitude"))
    if lat is not None and lon is not None and not (lat == 0 and lon == 0):
        k["gps"] = {"lat": lat, "lon": lon, "fonte": "XMP"}
    # histórico de edição
    hist = x.get("xmpMM:History")
    events = []
    if isinstance(hist, list):
        for ev in hist:
            if isinstance(ev, dict):
                events.append({"acao": ev.get("stEvt:action"), "quando": ev.get("stEvt:when"),
                               "programa": ev.get("stEvt:softwareAgent"), "alterou": ev.get("stEvt:changed")})
    if events:
        k["historico"] = events
    derived = x.get("xmpMM:DerivedFrom")
    if isinstance(derived, dict):
        k["derivado_de"] = {kk.split(":")[-1]: vv for kk, vv in derived.items() if isinstance(vv, str)}
    # pessoas marcadas (Lightroom, Picasa, Google Fotos, Windows)
    people = []
    regs = x.get("mwg-rs:Regions")
    if isinstance(regs, dict):
        lst = regs.get("mwg-rs:RegionList")
        for r in lst if isinstance(lst, list) else []:
            if isinstance(r, dict) and r.get("mwg-rs:Name"):
                people.append(str(r["mwg-rs:Name"]))
    ri = x.get("MP:RegionInfo")
    if isinstance(ri, dict):
        lst = ri.get("MPRI:Regions")
        for r in lst if isinstance(lst, list) else []:
            if isinstance(r, dict) and r.get("MPReg:PersonDisplayName"):
                people.append(str(r["MPReg:PersonDisplayName"]))
    if people:
        k["pessoas_marcadas"] = list(dict.fromkeys(people))
    # Google: foto em movimento / panorama / profundidade
    extras = []
    if str(x.get("GCamera:MotionPhoto", "")) == "1" or str(x.get("GCamera:MicroVideo", "")) == "1":
        extras.append("Foto em movimento (Motion Photo): há um vídeo curto junto da foto")
    if x.get("GPano:ProjectionType"):
        extras.append(f"Panorama/360° ({x['GPano:ProjectionType']})")
    if x.get("GDepth:Format") or x.get("GDepth:Data"):
        extras.append("Mapa de profundidade (modo retrato)")
    if x.get("hdrgm:Version") or x.get("HDRGainMap:HDRGainMapVersion"):
        extras.append("Mapa de ganho HDR")
    if extras:
        k["extras"] = extras
    # indícios de IA
    ia = []
    for name in ("Iptc4xmpExt:DigitalSourceType", "plus:DigitalSourceType"):
        for v in _flat(x.get(name)):
            key = v.rstrip("/").rsplit("/", 1)[-1].lower()
            if key in AI_SOURCE:
                ia.append(f"XMP DigitalSourceType = {key} ({AI_SOURCE[key]})")
    blob = " ".join(_flat([x.get(n) for n in ("xmp:CreatorTool", "dc:description", "photoshop:Credit",
                                                "dc:creator", "tiff:Software", "Iptc4xmpCore:Instructions")])).lower()
    for t in AI_TOOLS:
        if t in blob:
            ia.append(f"menção a ferramenta de IA no XMP: {t}")
            break
    if ia:
        k["ia"] = ia
    return k

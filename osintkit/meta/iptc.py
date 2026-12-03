"""IPTC-IIM (legendas, autor, local, palavras-chave) e recursos Photoshop (APP13 / 8BIM)."""
from __future__ import annotations

import struct

DATASETS = {
    (2, 5): "titulo", (2, 25): "palavras_chave", (2, 40): "instrucoes", (2, 55): "data_criacao",
    (2, 60): "hora_criacao", (2, 62): "data_digital", (2, 63): "hora_digital", (2, 65): "programa",
    (2, 70): "versao_programa", (2, 80): "autor", (2, 85): "cargo_autor", (2, 90): "cidade", (2, 92): "sublocal",
    (2, 95): "estado", (2, 100): "codigo_pais", (2, 101): "pais", (2, 103): "referencia", (2, 105): "manchete",
    (2, 110): "credito", (2, 115): "fonte", (2, 116): "copyright", (2, 118): "contato", (2, 120): "legenda",
    (2, 122): "redator", (2, 15): "categoria", (2, 20): "categorias_extra", (2, 30): "data_liberacao",
    (2, 37): "data_expiracao", (2, 10): "urgencia", (2, 12): "assunto",
}
MULTI = {"palavras_chave", "autor", "cargo_autor", "contato", "categorias_extra", "redator", "assunto"}


def parse_iim(data: bytes) -> dict:
    out: dict = {}
    utf8 = b"\x1b%G" in data[:64]
    i = 0
    while i + 5 <= len(data):
        if data[i] != 0x1C:
            i += 1
            continue
        rec, ds = data[i + 1], data[i + 2]
        size = struct.unpack(">H", data[i + 3:i + 5])[0]
        hdr = 5
        if size & 0x8000:  # tamanho estendido
            n = size & 0x7FFF
            if n > 4 or i + 5 + n > len(data):
                break
            size = int.from_bytes(data[i + 5:i + 5 + n], "big")
            hdr += n
        raw = data[i + hdr:i + hdr + size]
        i += hdr + size
        name = DATASETS.get((rec, ds))
        if not name:
            continue
        txt = None
        for enc in (("utf-8",) if utf8 else ("utf-8", "latin-1")):
            try:
                txt = raw.decode(enc).strip("\x00 ").strip()
                break
            except UnicodeDecodeError:
                continue
        if not txt:
            continue
        if name in MULTI:
            out.setdefault(name, [])
            if txt not in out[name]:
                out[name].append(txt)
        else:
            out[name] = txt
    for d, t in (("data_criacao", "hora_criacao"), ("data_digital", "hora_digital")):
        v = out.get(d)
        if isinstance(v, str) and len(v) == 8 and v.isdigit():
            out[d] = f"{v[:4]}-{v[4:6]}-{v[6:]}"
            h = out.get(t)
            if isinstance(h, str) and len(h) >= 6 and h[:6].isdigit():
                tz = h[6:]
                out[d] += f"T{h[:2]}:{h[2:4]}:{h[4:6]}" + (f"{tz[:3]}:{tz[3:]}" if len(tz) == 5 else "")
                out.pop(t, None)
    return out


def parse_photoshop(data: bytes) -> dict:
    """APP13 'Photoshop 3.0': recursos 8BIM (IPTC 0x0404, miniatura 0x040C/0x0409...)."""
    res: dict = {"recursos": []}
    if data.startswith(b"Photoshop 3.0\x00"):
        data = data[14:]
    i = 0
    while i + 12 <= len(data):
        if data[i:i + 4] not in (b"8BIM", b"MeSa", b"PHUT", b"AgHg", b"DCSR"):
            break
        rid = struct.unpack(">H", data[i + 4:i + 6])[0]
        nlen = data[i + 6]
        nsize = nlen + 1
        if nsize % 2:
            nsize += 1
        p = i + 6 + nsize
        if p + 4 > len(data):
            break
        size = struct.unpack(">I", data[p:p + 4])[0]
        body = data[p + 4:p + 4 + size]
        res["recursos"].append(rid)
        if rid == 0x0404:
            res["iptc"] = parse_iim(body)
        elif rid in (0x040C, 0x0409) and len(body) > 28:
            j = body.find(b"\xff\xd8")
            if j != -1:
                res["miniatura"] = body[j:]
        elif rid == 0x0422:
            res["exif_bytes"] = body
        elif rid == 0x0424:
            res["xmp_bytes"] = body
        i = p + 4 + size + (size % 2)
    return res

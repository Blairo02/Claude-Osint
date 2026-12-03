"""Formato ISO BMFF: vídeos MP4/MOV/3GP, áudio M4A e fotos HEIC/AVIF (lido direto do arquivo, sem carregar tudo)."""
from __future__ import annotations

import re
import shutil
import struct
from datetime import datetime, timedelta, timezone

from . import exif as exifmod
from . import xmp as xmpmod

EPOCH_1904 = datetime(1904, 1, 1, tzinfo=timezone.utc)
XMP_UUID = bytes.fromhex("BE7ACFCB97A942E89C71999491E3AFAC")
CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"udta", b"edts", b"dinf", b"iprp", b"ipco",
              b"mvex", b"moof", b"traf", b"tref", b"sinf", b"schi", b"gmhd"}
UDTA_TEXT = {b"\xa9xyz": "gps_iso6709", b"\xa9mak": "fabricante", b"\xa9mod": "modelo", b"\xa9swr": "software",
             b"\xa9day": "data", b"\xa9too": "codificador", b"\xa9nam": "titulo", b"\xa9cmt": "comentario",
             b"\xa9ART": "artista", b"\xa9des": "descricao", b"\xa9aut": "autor", b"\xa9cpy": "copyright",
             b"\xa9fmt": "formato", b"\xa9inf": "informacao", b"\xa9req": "requisitos", b"\xa9wrt": "compositor",
             b"\xa9alb": "album", b"\xa9gen": "genero", b"\xa9enc": "codificado_por", b"\xa9dir": "diretor",
             b"\xa9prd": "produtor", b"\xa9snm": "nome_curto"}
SENSITIVE_KEYS = ("location", "make", "model", "software", "creationdate", "creation_time", "com.android.version",
                  "lens_model", "manufacturer", "capture.fps", "xiaomi", "samsung", "huawei",
                  "author", "artist", "content.identifier", "comment", "description", "com.android.manufacturer")
MAX_READ = 64 * 1024 * 1024


class Reader:
    def __init__(self, f, size: int):
        self.f, self.size = f, size

    def read(self, pos: int, n: int) -> bytes:
        self.f.seek(pos)
        return self.f.read(max(0, min(n, self.size - pos)))

    def boxes(self, start: int, end: int):
        pos = start
        while pos + 8 <= end:
            h = self.read(pos, 16)
            if len(h) < 8:
                return
            size, typ = struct.unpack(">I4s", h[:8])
            hdr = 8
            if size == 1:
                if len(h) < 16:
                    return
                size = struct.unpack(">Q", h[8:16])[0]
                hdr = 16
            elif size == 0:
                size = end - pos
            if size < hdr or pos + size > end + 8:
                return
            yield typ, pos, min(size, end - pos), hdr
            pos += size


def _time(v: int) -> str | None:
    if not v or v > 0xFFFFFFFFFF:
        return None
    try:
        dt = EPOCH_1904 + timedelta(seconds=v)
    except OverflowError:
        return None
    return dt.isoformat() if 1971 < dt.year < 2100 else None


def iso6709(s: str) -> dict | None:
    m = re.match(r"^\s*([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?", s or "")
    if not m:
        return None
    lat, lon = float(m.group(1)), float(m.group(2))

    def ddmm(v, lim):
        if abs(v) <= lim:
            return v
        a = abs(v)
        deg = int(a / 100)
        return (deg + (a - deg * 100) / 60) * (1 if v >= 0 else -1)
    lat, lon = ddmm(lat, 90), ddmm(lon, 180)
    if abs(lat) > 90 or abs(lon) > 180 or (lat == 0 and lon == 0):
        return None
    g = {"lat": round(lat, 7), "lon": round(lon, 7)}
    if m.group(3):
        g["altitude_m"] = round(float(m.group(3)), 1)
    return g


def _qt_text(b: bytes) -> str:
    """Texto do udta do QuickTime: [tamanho 2][idioma 2][texto] (ou só texto)."""
    if len(b) >= 4:
        ln = struct.unpack(">H", b[:2])[0]
        if 0 < ln <= len(b) - 4:
            return b[4:4 + ln].decode("utf-8", "ignore").strip("\x00 ")
    return b.decode("utf-8", "ignore").strip("\x00 ")


def _data_value(payload: bytes):
    """Conteúdo de uma caixa 'data' (iTunes/QuickTime)."""
    if len(payload) < 8:
        return None
    typ = int.from_bytes(payload[1:4], "big")
    v = payload[8:]
    if typ == 1:
        return v.decode("utf-8", "ignore").strip("\x00")
    if typ == 2:
        return v.decode("utf-16-be", "ignore").strip("\x00")
    if typ in (21, 22) and 0 < len(v) <= 8:
        return int.from_bytes(v, "big", signed=typ == 21)
    if typ == 23 and len(v) == 4:
        return round(struct.unpack(">f", v)[0], 6)
    if typ == 24 and len(v) == 8:
        return round(struct.unpack(">d", v)[0], 6)
    if typ in (13, 14):
        return f"<imagem {len(v)} bytes>"
    if 0 < len(v) <= 64 and all(32 <= c < 127 for c in v):
        return v.decode("ascii")
    return f"<{len(v)} bytes>"


def analyze(path: str, size: int) -> dict:
    res = {"formato": "MP4/MOV", "chave": {}, "grupos": {}, "texto": {}, "ia": [], "oculto": [], "avisos": [],
           "extras": [], "faixas": []}
    sensitive: list[tuple[int, int, str]] = []   # (posição, tamanho, tipo de limpeza)
    times: list[tuple[int, int]] = []
    with open(path, "rb") as f:
        r = Reader(f, size)
        top = list(r.boxes(0, size))
        types = [t for t, *_ in top]
        if not types or types[0] not in (b"ftyp", b"wide", b"free", b"moov", b"mdat", b"skip", b"pnot"):
            raise ValueError("não é um arquivo ISO BMFF")
        for typ, pos, bsize, hdr in top:
            if typ == b"ftyp":
                b = r.read(pos + hdr, min(bsize - hdr, 256))
                major = b[:4].decode("latin-1", "ignore").strip()
                compat = sorted({b[i:i + 4].decode("latin-1", "ignore").strip() for i in range(8, len(b) - 3, 4)})
                res["grupos"]["Contêiner"] = {"marca": major, "compativeis": ", ".join(compat)}
                if major in ("heic", "heix", "mif1", "msf1", "heim", "heis", "avif", "avis", "hevc", "hevx"):
                    res["formato"] = "AVIF" if major.startswith("avi") else "HEIC/HEIF"
                elif major == "qt":
                    res["formato"] = "MOV (QuickTime)"
                elif major.startswith("3g"):
                    res["formato"] = "3GP"
                elif major in ("M4A", "M4B", "M4P"):
                    res["formato"] = "M4A (áudio)"
                else:
                    res["formato"] = "MP4"
            elif typ == b"mdat":
                res["grupos"].setdefault("Contêiner", {})["dados_midia"] = bsize
        state = {"keys": [], "res": res, "sensitive": sensitive, "times": times}
        for typ, pos, bsize, hdr in top:
            if typ == b"moov":
                if bsize > MAX_READ * 4:
                    res["avisos"].append("cabeçalho do vídeo grande demais; lido parcialmente")
                _walk(r, pos + hdr, pos + bsize, state, [b"moov"])
            elif typ == b"meta":
                _heif_meta(r, pos, bsize, hdr, state)
            elif typ == b"uuid" and r.read(pos + hdr, 16) == XMP_UUID:
                xm = r.read(pos + hdr + 16, min(bsize - hdr - 16, 2_000_000))
                _merge_xmp(res, xm)
                sensitive.append((pos, bsize, "free"))
            elif typ == b"udta":
                _walk(r, pos + hdr, pos + bsize, state, [b"udta"])
    res["_limpar"] = {"regioes": sensitive, "tempos": times}
    k = res["chave"]
    if "gps_iso6709" in k:
        g = iso6709(k["gps_iso6709"])
        if g:
            g["fonte"] = "vídeo (ISO 6709)"
            k["gps"] = g
    return res


def _merge_xmp(res: dict, data: bytes) -> None:
    try:
        x = xmpmod.parse(data)
    except Exception:  # noqa: BLE001
        return
    if x:
        res.setdefault("xmp", {}).update(x)
        kf = xmpmod.key_facts(x)
        res["ia"] += kf.pop("ia", [])
        res["extras"] += kf.pop("extras", [])
        res.setdefault("xmp_chave", {}).update(kf)


def _walk(r: Reader, start: int, end: int, st: dict, path: list[bytes]) -> None:
    res = st["res"]
    k = res["chave"]
    for typ, pos, bsize, hdr in r.boxes(start, end):
        body_start = pos + hdr
        if typ in CONTAINERS:
            if typ == b"trak":
                res["faixas"].append({})
            _walk(r, body_start, pos + bsize, st, path + [typ])
            continue
        if bsize > MAX_READ and typ not in (b"meta",):
            continue
        if typ == b"mvhd":
            b = r.read(body_start, 40)
            if b and b[0] == 1 and len(b) >= 32:
                c, m, ts, dur = struct.unpack(">QQIQ", b[4:32])
                st["times"].append((body_start + 4, 16))
            elif len(b) >= 20:
                c, m, ts, dur = struct.unpack(">IIII", b[4:20])
                st["times"].append((body_start + 4, 8))
            else:
                continue
            if _time(c):
                k.setdefault("data_criacao_video", _time(c))
            if _time(m) and m != c:
                k.setdefault("data_modificacao_video", _time(m))
            if ts:
                res["grupos"].setdefault("Vídeo", {})["duracao_s"] = round(dur / ts, 2)
        elif typ == b"tkhd":
            b = r.read(body_start, bsize - hdr)
            if len(b) >= 84:
                w, h = struct.unpack(">II", b[-8:])
                if w and h and res["faixas"]:
                    res["faixas"][-1]["dimensoes"] = f"{w >> 16}x{h >> 16}"
                st["times"].append((body_start + 4, 16 if b[0] == 1 else 8))
        elif typ == b"mdhd":
            b = r.read(body_start, 4)
            if b:
                st["times"].append((body_start + 4, 16 if b[0] == 1 else 8))
        elif typ == b"hdlr" and res["faixas"] and path and path[-1] == b"mdia":
            b = r.read(body_start, 64)
            if len(b) >= 12:
                res["faixas"][-1]["tipo"] = {"vide": "vídeo", "soun": "áudio", "meta": "metadados", "text": "texto",
                                             "sbtl": "legenda", "tmcd": "timecode"}.get(
                    b[8:12].decode("latin-1", "ignore"), b[8:12].decode("latin-1", "ignore"))
        elif typ == b"stsd" and res["faixas"]:
            b = r.read(body_start, 16)
            if len(b) >= 16:
                res["faixas"][-1]["codec"] = b[12:16].decode("latin-1", "ignore").strip()
        elif typ in UDTA_TEXT and b"udta" in path:
            v = _qt_text(r.read(body_start, min(bsize - hdr, 4096)))
            if v:
                k.setdefault(UDTA_TEXT[typ], v)
            st["sensitive"].append((pos, bsize, "free"))  # toda etiqueta ©xxx do udta sai na limpeza
        elif typ == b"loci":
            b = r.read(body_start, min(bsize - hdr, 2048))
            try:
                rest = b[6:]
                name, _, rest = rest.partition(b"\x00")
                lon, lat, alt = struct.unpack(">iii", rest[1:13])
                g = {"lat": round(lat / 65536, 7), "lon": round(lon / 65536, 7), "altitude_m": round(alt / 65536, 1),
                     "fonte": "vídeo (3GPP loci)"}
                if name.strip():
                    g["nome_local"] = name.decode("utf-8", "ignore")
                if not (g["lat"] == 0 and g["lon"] == 0):
                    k.setdefault("gps", g)
            except struct.error:
                pass
            st["sensitive"].append((pos, bsize, "free"))
        elif typ in (b"auth", b"titl", b"dscp", b"cprt", b"perf", b"gnre", b"albm", b"yrrc", b"kywd"):
            b = r.read(body_start, min(bsize - hdr, 4096))
            txt = b[6:].decode("utf-8", "ignore").strip("\x00 ") if len(b) > 6 else ""
            if txt:
                k.setdefault({b"auth": "autor", b"titl": "titulo", b"dscp": "descricao", b"cprt": "copyright"}.get(
                    typ, typ.decode("latin-1")), txt)
            if typ == b"auth":
                st["sensitive"].append((pos, bsize, "free"))
        elif typ == b"smta":
            b = r.read(body_start, min(bsize - hdr, 65536))
            m = re.search(rb"(SM-[A-Z0-9]{3,8}|GT-[A-Z0-9]{3,8})", b)
            if m:
                k.setdefault("modelo", m.group(1).decode())
                k.setdefault("fabricante", "Samsung")
            st["sensitive"].append((pos, bsize, "free"))
        elif typ == b"XMP_":
            _merge_xmp(res, r.read(body_start, min(bsize - hdr, 2_000_000)))
            st["sensitive"].append((pos, bsize, "free"))
        elif typ == b"uuid" and r.read(body_start, 16) == XMP_UUID:
            _merge_xmp(res, r.read(body_start + 16, min(bsize - hdr - 16, 2_000_000)))
            st["sensitive"].append((pos, bsize, "free"))
        elif typ == b"meta":
            inner = r.read(body_start, 8)
            off = 0 if inner[4:8].isalpha() else 4
            _walk(r, body_start + off, pos + bsize, st, path + [b"meta"])
        elif typ == b"keys":
            b = r.read(body_start, min(bsize - hdr, 1_000_000))
            keys, p = [], 8
            while p + 8 <= len(b):
                ksize = struct.unpack(">I", b[p:p + 4])[0]
                if ksize < 8:
                    break
                keys.append(b[p + 8:p + ksize].decode("utf-8", "ignore"))
                p += ksize
            st["keys"] = keys
        elif typ == b"ilst":
            _ilst(r, body_start, pos + bsize, st)


def _ilst(r: Reader, start: int, end: int, st: dict) -> None:
    res = st["res"]
    md = res["grupos"].setdefault("Etiquetas (MP4/MOV/M4A)", {})
    for typ, pos, bsize, hdr in r.boxes(start, end):
        idx = struct.unpack(">I", typ)[0]
        if st["keys"] and 1 <= idx <= len(st["keys"]):
            name = st["keys"][idx - 1]
        else:
            name = UDTA_TEXT.get(typ) or typ.decode("latin-1", "ignore")
        for dtyp, dpos, dsize, dhdr in r.boxes(pos + hdr, pos + bsize):
            if dtyp != b"data" or dsize > 1_000_000:
                continue
            v = _data_value(r.read(dpos + dhdr, dsize - dhdr))
            if v in (None, ""):
                continue
            md[name] = v
            low = name.lower()
            # etiquetas descritivas (título, artista, codificador, local, aparelho...) são zeradas;
            # capa e dados técnicos de reprodução (----, ex.: iTunSMPB) ficam
            if typ not in (b"covr", b"----") or any(s in low for s in SENSITIVE_KEYS):
                st["sensitive"].append((dpos + dhdr + 8, dsize - dhdr - 8, "zero"))
            k = res["chave"]
            if low.endswith("location.iso6709") or low == "location" or name == "gps_iso6709":
                k.setdefault("gps_iso6709", str(v))
            elif low.endswith((".make", ".manufacturer")) or name == "fabricante":
                k.setdefault("fabricante", str(v))
            elif low.endswith(".model") or name == "modelo":
                k.setdefault("modelo", str(v))
            elif low.endswith(".software") or name == "software":
                k.setdefault("software", str(v))
            elif low.endswith("creationdate") or low in ("creation_time", "date"):
                k.setdefault("data_criacao_local", str(v))
            elif low == "com.android.version":
                k.setdefault("android", str(v))
            elif low.endswith("content.identifier"):
                res["extras"].append("Vídeo de Live Photo do iPhone (par de foto + vídeo)")
            elif name == "codificador" or low.endswith("encoder"):
                k.setdefault("codificador", str(v))
            elif name in ("artista", "autor", "codificado_por", "copyright", "titulo", "comentario",
                          "descricao", "data"):
                k.setdefault(name, str(v))
            elif low.endswith((".title", ".comment", ".description", ".author", ".artist", ".keywords")):
                k.setdefault({"title": "titulo", "comment": "comentario", "description": "descricao",
                              "author": "autor", "artist": "artista", "keywords": "palavras_chave"}[
                    low.rsplit(".", 1)[1]], str(v))


# ---------------------------------------------------------------- HEIF / AVIF

def _heif_meta(r: Reader, pos: int, bsize: int, hdr: int, st: dict) -> None:
    res = st["res"]
    start, end = pos + hdr + 4, pos + bsize
    items: dict[int, dict] = {}
    locs: dict[int, list] = {}
    dims = []
    for typ, p, s, h in r.boxes(start, end):
        b = r.read(p + h, min(s - h, 4_000_000))
        try:
            if typ == b"iinf":
                ver = b[0]
                q = 4 + (2 if ver == 0 else 4)
                for t2, p2, s2, h2 in r.boxes(p + h + q, p + s):
                    if t2 != b"infe":
                        continue
                    e = r.read(p2 + h2, min(s2 - h2, 4096))
                    v = e[0]
                    if v < 2:
                        continue
                    if v == 2:
                        iid = struct.unpack(">H", e[4:6])[0]
                        it = e[8:12]
                        rest = e[12:]
                    else:
                        iid = struct.unpack(">I", e[4:8])[0]
                        it = e[10:14]
                        rest = e[14:]
                    _name, _, rest = rest.partition(b"\x00")
                    ctype = rest.partition(b"\x00")[0].decode("latin-1", "ignore") if it == b"mime" else ""
                    items[iid] = {"tipo": it.decode("latin-1", "ignore"), "mime": ctype}
            elif typ == b"iloc":
                ver = b[0]
                osz, lsz = b[4] >> 4, b[4] & 15
                bsz, isz = b[5] >> 4, (b[5] & 15) if ver in (1, 2) else 0
                q = 6
                if ver < 2:
                    cnt = struct.unpack(">H", b[q:q + 2])[0]
                    q += 2
                else:
                    cnt = struct.unpack(">I", b[q:q + 4])[0]
                    q += 4

                def rd(n):
                    nonlocal q
                    v = int.from_bytes(b[q:q + n], "big") if n else 0
                    q += n
                    return v
                for _ in range(min(cnt, 10000)):
                    iid = rd(2 if ver < 2 else 4)
                    method = rd(2) & 15 if ver in (1, 2) else 0
                    rd(2)
                    base = rd(bsz)
                    ext = []
                    for _e in range(rd(2)):
                        if ver in (1, 2) and isz:
                            rd(isz)
                        eo, el = rd(osz), rd(lsz)
                        ext.append((base + eo, el))
                    if method == 0:
                        locs[iid] = ext
            elif typ == b"iprp":
                for t2, p2, s2, h2 in r.boxes(p + h, p + s):
                    if t2 == b"ipco":
                        for t3, p3, s3, h3 in r.boxes(p2 + h2, p2 + s2):
                            if t3 == b"ispe":
                                e = r.read(p3 + h3, 12)
                                if len(e) >= 12:
                                    dims.append(struct.unpack(">II", e[4:12]))
        except (struct.error, IndexError):
            res["avisos"].append("estrutura HEIF parcialmente corrompida")
    if dims:
        w, h = max(dims, key=lambda x: x[0] * x[1])
        res["dimensoes"] = (w, h)
    tiles = sum(1 for i in items.values() if i["tipo"] in ("hvc1", "av01"))
    if tiles > 1:
        res["grupos"].setdefault("HEIF", {})["blocos_imagem"] = tiles
    for iid, it in items.items():
        ext = locs.get(iid)
        if not ext:
            continue
        data = b"".join(r.read(o, min(ln, 8_000_000)) for o, ln in ext)
        if it["tipo"] == "Exif" and len(data) > 10:
            off = struct.unpack(">I", data[:4])[0]
            tiff = data[4 + off:] if 4 + off < len(data) else data[4:]
            if tiff.startswith(b"Exif\x00\x00"):
                tiff = tiff[6:]
            try:
                e = exifmod.parse(tiff)
                res["grupos"].update(e["legivel"])
                for kk, vv in e["chave"].items():
                    if kk == "camera":
                        res["chave"].setdefault("camera", {}).update(vv)
                    else:
                        res["chave"].setdefault(kk, vv)
                if e.get("miniatura"):
                    res["miniatura"] = e["miniatura"]
            except (ValueError, struct.error, IndexError):
                res["avisos"].append("EXIF do HEIC corrompido")
            st["sensitive"] += [(o, ln, "exif") for o, ln in ext]
        elif it["tipo"] == "mime" and "xml" in it["mime"]:
            _merge_xmp(res, data)
            st["sensitive"] += [(o, ln, "xmp") for o, ln in ext]


# ---------------------------------------------------------------- limpeza no lugar (sem mudar tamanhos)

_EMPTY_XMP = b"<x:xmpmeta xmlns:x='adobe:ns:meta/'/>"


def _box_label(t: bytes) -> str:
    extra = {b"loci": "local (loci)", b"\xa9xyz": "GPS", b"auth": "autor", b"smta": "dados Samsung",
             b"XMP_": "XMP", b"uuid": "XMP", b"titl": "título", b"dscp": "descrição", b"cprt": "copyright"}
    if t in extra:
        return extra[t]
    if t in UDTA_TEXT:
        return UDTA_TEXT[t].replace("_", " ").replace("gps iso6709", "GPS")
    return t.decode("latin-1", "ignore").replace("\xa9", "©")


def strip(path: str, out_path: str, res: dict, zero_times: bool = True) -> list[str]:
    """Copia o arquivo e apaga, sem mudar o tamanho de nada, GPS/aparelho/software/XMP (e datas de gravação)."""
    info = res.get("_limpar") or {}
    regions = info.get("regioes") or []
    times = info.get("tempos") or []
    shutil.copyfile(path, out_path)
    removed = []
    with open(out_path, "r+b") as f:
        for pos, size, kind in regions:
            if kind == "free":
                f.seek(pos)
                h = f.read(8)
                if len(h) < 8:
                    continue
                hdr = 16 if struct.unpack(">I", h[:4])[0] == 1 else 8
                f.seek(pos + 4)
                f.write(b"free")
                f.seek(pos + hdr)
                f.write(b"\x00" * (size - hdr))
                removed.append(_box_label(h[4:8]))
            elif kind == "zero":
                f.seek(pos)
                f.write(b"\x00" * size)
                removed.append("etiquetas (título, artista, aparelho, local, programa...)")
            elif kind == "exif":
                f.seek(pos)
                blank = struct.pack(">I", 6) + b"Exif\x00\x00" + b"MM\x00\x2a\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00"
                f.write(blank[:size] + b"\x00" * max(0, size - len(blank)))
                removed.append("EXIF")
            elif kind == "xmp":
                f.seek(pos)
                f.write((_EMPTY_XMP + b" " * size)[:size] if size >= len(_EMPTY_XMP) else b" " * size)
                removed.append("XMP")
        if zero_times:
            for pos, size in times:
                f.seek(pos)
                f.write(b"\x00" * size)
            if times:
                removed.append("datas de gravação")
    return list(dict.fromkeys(removed))

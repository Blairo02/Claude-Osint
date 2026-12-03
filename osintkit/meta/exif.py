"""Leitor de EXIF/TIFF em Python puro (IFD0, Exif, GPS, Interop, IFD1/miniatura, MPF)."""
from __future__ import annotations

import struct
from datetime import datetime, timezone
from fractions import Fraction

# (nome, rótulo em português) — só as tags úteis; as demais aparecem como 0xNNNN no relatório completo
TIFF_TAGS = {
    0x0100: "ImageWidth", 0x0101: "ImageLength", 0x0103: "Compression", 0x0106: "PhotometricInterpretation",
    0x010E: "ImageDescription", 0x010F: "Make", 0x0110: "Model", 0x0112: "Orientation", 0x0115: "SamplesPerPixel",
    0x011A: "XResolution", 0x011B: "YResolution", 0x0128: "ResolutionUnit", 0x0131: "Software", 0x0132: "DateTime",
    0x013B: "Artist", 0x013C: "HostComputer", 0x0201: "JPEGInterchangeFormat",
    0x0202: "JPEGInterchangeFormatLength", 0x0213: "YCbCrPositioning", 0x02BC: "XMP", 0x4746: "Rating",
    0x8298: "Copyright", 0x83BB: "IPTC", 0x8769: "ExifIFD", 0x8773: "ICCProfile", 0x8825: "GPSIFD",
    0x9C9B: "XPTitle", 0x9C9C: "XPComment", 0x9C9D: "XPAuthor", 0x9C9E: "XPKeywords", 0x9C9F: "XPSubject",
    0xA401: "CustomRendered", 0xC4A5: "PrintIM", 0xC612: "DNGVersion", 0xC614: "UniqueCameraModel",
    0xC62F: "CameraSerialNumber",
}
EXIF_TAGS = {
    0x829A: "ExposureTime", 0x829D: "FNumber", 0x8822: "ExposureProgram", 0x8827: "ISO", 0x8830: "SensitivityType",
    0x9000: "ExifVersion", 0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized", 0x9010: "OffsetTime",
    0x9011: "OffsetTimeOriginal", 0x9012: "OffsetTimeDigitized", 0x9101: "ComponentsConfiguration",
    0x9201: "ShutterSpeedValue", 0x9202: "ApertureValue", 0x9203: "BrightnessValue", 0x9204: "ExposureBiasValue",
    0x9205: "MaxApertureValue", 0x9206: "SubjectDistance", 0x9207: "MeteringMode", 0x9208: "LightSource",
    0x9209: "Flash", 0x920A: "FocalLength", 0x9214: "SubjectArea", 0x927C: "MakerNote", 0x9286: "UserComment",
    0x9290: "SubSecTime", 0x9291: "SubSecTimeOriginal", 0x9292: "SubSecTimeDigitized", 0xA000: "FlashpixVersion",
    0xA001: "ColorSpace", 0xA002: "PixelXDimension", 0xA003: "PixelYDimension", 0xA004: "RelatedSoundFile",
    0xA005: "InteropIFD", 0xA217: "SensingMethod", 0xA300: "FileSource", 0xA301: "SceneType",
    0xA401: "CustomRendered", 0xA402: "ExposureMode", 0xA403: "WhiteBalance", 0xA404: "DigitalZoomRatio",
    0xA405: "FocalLengthIn35mmFilm", 0xA406: "SceneCaptureType", 0xA420: "ImageUniqueID",
    0xA430: "CameraOwnerName", 0xA431: "BodySerialNumber", 0xA432: "LensSpecification", 0xA433: "LensMake",
    0xA434: "LensModel", 0xA435: "LensSerialNumber", 0xA436: "ImageTitle", 0xA437: "Photographer",
    0xA438: "ImageEditor", 0xA439: "CameraFirmware", 0xA43A: "RAWDevelopingSoftware",
    0xA43B: "ImageEditingSoftware", 0xA43C: "MetadataEditingSoftware", 0xA460: "CompositeImage",
    0x8832: "RecommendedExposureIndex",
}
GPS_TAGS = {
    0x00: "GPSVersionID", 0x01: "GPSLatitudeRef", 0x02: "GPSLatitude", 0x03: "GPSLongitudeRef",
    0x04: "GPSLongitude", 0x05: "GPSAltitudeRef", 0x06: "GPSAltitude", 0x07: "GPSTimeStamp", 0x08: "GPSSatellites",
    0x09: "GPSStatus", 0x0A: "GPSMeasureMode", 0x0B: "GPSDOP", 0x0C: "GPSSpeedRef", 0x0D: "GPSSpeed",
    0x0E: "GPSTrackRef", 0x0F: "GPSTrack", 0x10: "GPSImgDirectionRef", 0x11: "GPSImgDirection",
    0x12: "GPSMapDatum", 0x13: "GPSDestLatitudeRef", 0x14: "GPSDestLatitude", 0x15: "GPSDestLongitudeRef",
    0x16: "GPSDestLongitude", 0x17: "GPSDestBearingRef", 0x18: "GPSDestBearing", 0x1B: "GPSProcessingMethod",
    0x1C: "GPSAreaInformation", 0x1D: "GPSDateStamp", 0x1E: "GPSDifferential", 0x1F: "GPSHPositioningError",
}
INTEROP_TAGS = {0x01: "InteropIndex", 0x02: "InteropVersion"}
MPF_TAGS = {0xB000: "MPFVersion", 0xB001: "NumberOfImages", 0xB002: "MPEntry", 0xB003: "ImageUIDList",
            0xB004: "TotalFrames"}

ORIENTATION = {1: "normal", 2: "espelhada", 3: "girada 180°", 4: "espelhada vertical",
               5: "espelhada + girada 90°", 6: "girada 90° (horário)", 7: "espelhada + girada 270°",
               8: "girada 270° (horário)"}
EXPOSURE_PROGRAM = {0: "não definido", 1: "manual", 2: "automático", 3: "prioridade de abertura",
                    4: "prioridade de obturador", 5: "criativo", 6: "ação", 7: "retrato", 8: "paisagem"}
METERING = {0: "desconhecida", 1: "média", 2: "média ponderada ao centro", 3: "pontual", 4: "multi-pontual",
            5: "matricial", 6: "parcial", 255: "outra"}
WHITE_BALANCE = {0: "automático", 1: "manual"}
SCENE = {0: "padrão", 1: "paisagem", 2: "retrato", 3: "noturna"}
COLOR_SPACE = {1: "sRGB", 0xFFFF: "não calibrado (ex.: Display P3)"}

_TYPES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}
MAX_ENTRIES = 1000


def _text(b: bytes) -> str:
    b = b.split(b"\x00", 1)[0]
    for enc in ("utf-8", "latin-1"):
        try:
            return b.decode(enc).strip()
        except UnicodeDecodeError:
            continue
    return ""


class Rational(tuple):
    """Número racional do EXIF (numerador, denominador)."""


def _ratio(num: int, den: int):
    if den == 0:
        return None
    f = num / den
    return int(f) if f.is_integer() else round(f, 6)


class Tiff:
    def __init__(self, data: bytes):
        if data[:2] == b"II":
            self.e = "<"
        elif data[:2] == b"MM":
            self.e = ">"
        else:
            raise ValueError("cabeçalho TIFF inválido")
        if len(data) < 8 or struct.unpack(self.e + "H", data[2:4])[0] not in (42, 43):
            raise ValueError("cabeçalho TIFF inválido")
        self.d = data
        self.seen: set[int] = set()

    def u16(self, o: int) -> int:
        return struct.unpack_from(self.e + "H", self.d, o)[0]

    def u32(self, o: int) -> int:
        return struct.unpack_from(self.e + "I", self.d, o)[0]

    def first_ifd(self) -> int:
        return self.u32(4)

    def _value(self, typ: int, count: int, raw: bytes):
        e = self.e
        if typ == 2:
            return _text(raw)
        if typ in (1, 7):
            return raw
        if typ == 6:
            vals = struct.unpack(f"{e}{count}b", raw)
        elif typ == 3:
            vals = struct.unpack(f"{e}{count}H", raw)
        elif typ == 8:
            vals = struct.unpack(f"{e}{count}h", raw)
        elif typ in (4, 13):
            vals = struct.unpack(f"{e}{count}I", raw)
        elif typ == 9:
            vals = struct.unpack(f"{e}{count}i", raw)
        elif typ == 5:
            p = struct.unpack(f"{e}{count * 2}I", raw)
            vals = tuple(Rational((p[i], p[i + 1])) for i in range(0, len(p), 2))
        elif typ == 10:
            p = struct.unpack(f"{e}{count * 2}i", raw)
            vals = tuple(Rational((p[i], p[i + 1])) for i in range(0, len(p), 2))
        elif typ == 11:
            vals = struct.unpack(f"{e}{count}f", raw)
        elif typ == 12:
            vals = struct.unpack(f"{e}{count}d", raw)
        else:
            return raw
        return vals[0] if count == 1 else vals

    def ifd(self, off: int, names: dict) -> tuple[dict, dict, int]:
        """Lê um IFD. Retorna ({nome: valor}, {tag: (tipo, count, offset_valor)}, próximo IFD)."""
        out, raw_info = {}, {}
        if off in self.seen or off < 8 or off + 2 > len(self.d):
            return out, raw_info, 0
        self.seen.add(off)
        n = self.u16(off)
        if n > MAX_ENTRIES:
            return out, raw_info, 0
        for i in range(n):
            p = off + 2 + i * 12
            if p + 12 > len(self.d):
                break
            tag, typ, count = struct.unpack_from(self.e + "HHI", self.d, p)
            size = _TYPES.get(typ)
            if not size or count > 10_000_000:
                continue
            total = size * count
            voff = p + 8 if total <= 4 else self.u32(p + 8)
            if voff + total > len(self.d):
                continue
            raw = self.d[voff: voff + total]
            try:
                val = self._value(typ, count, raw)
            except struct.error:
                continue
            name = names.get(tag, f"0x{tag:04X}")
            out[name] = val
            raw_info[tag] = (typ, count, voff)
        nxt_p = off + 2 + n * 12
        nxt = self.u32(nxt_p) if nxt_p + 4 <= len(self.d) else 0
        return out, raw_info, nxt


def _user_comment(b) -> str | None:
    if not isinstance(b, (bytes, bytearray)) or len(b) < 8:
        return None
    head, body = bytes(b[:8]), bytes(b[8:])
    if head.startswith(b"ASCII"):
        s = _text(body)
    elif head.startswith(b"UNICODE"):
        enc = "utf-16-be" if body[:1] == b"\x00" else "utf-16-le"
        s = body.decode(enc, "ignore").replace("\x00", "").strip()
    else:
        s = _text(body)
    return s or None


def _xp(b) -> str | None:
    if isinstance(b, tuple):
        b = bytes(b)
    if not isinstance(b, (bytes, bytearray)):
        return None
    s = bytes(b).decode("utf-16-le", "ignore").replace("\x00", "").strip()
    return s or None


def gps_decimal(dms, ref) -> float | None:
    try:
        if isinstance(dms, tuple) and len(dms) == 3 and all(isinstance(x, tuple) for x in dms):
            d, m, s = (_ratio(*x) for x in dms)
            if None in (d, m, s):
                return None
            v = float(d) + float(m) / 60 + float(s) / 3600
        elif isinstance(dms, tuple) and len(dms) == 2 and isinstance(dms[0], int):
            v = _ratio(*dms)
            if v is None:
                return None
        else:
            return None
    except (TypeError, ValueError):
        return None
    if isinstance(ref, (bytes, str)) and str(ref if isinstance(ref, str) else ref.decode("ascii", "ignore"))[:1].upper() in "SW":
        v = -v
    return round(v, 7)


def _fmt_exposure(v) -> str | None:
    if not isinstance(v, tuple) or len(v) != 2 or not v[1]:
        return None
    if v[0] and v[0] < v[1]:
        f = Fraction(v[0], v[1]).limit_denominator(100000)
        return f"1/{round(1 / float(f))} s" if f.numerator == 1 or float(f) < 0.5 else f"{float(f):.2f} s"
    return f"{v[0] / v[1]:g} s"


def _norm(v):
    """Converte valores para algo legível/serializável (racionais viram número)."""
    if isinstance(v, Rational):
        return _ratio(*v)
    if isinstance(v, tuple):
        return [_norm(x) for x in v]
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v)
        if len(b) <= 64 and all(32 <= c < 127 or c == 0 for c in b):
            return _text(b)
        return f"<{len(b)} bytes>"
    return v


def parse(data: bytes) -> dict:
    """Lê um bloco TIFF/EXIF completo. Retorna grupos de tags, GPS em decimal, miniatura e campos-chave."""
    t = Tiff(data)
    res: dict = {"grupos": {}}
    ifd0, raw0, nxt = t.ifd(t.first_ifd(), TIFF_TAGS)
    res["grupos"]["IFD0"] = ifd0
    exif = gps = interop = ifd1 = {}
    if isinstance(ifd0.get("ExifIFD"), int):
        exif, _r, _n = t.ifd(ifd0["ExifIFD"], EXIF_TAGS)
        res["grupos"]["Exif"] = exif
        if isinstance(exif.get("InteropIFD"), int):
            interop, _r, _n = t.ifd(exif["InteropIFD"], INTEROP_TAGS)
            res["grupos"]["Interop"] = interop
    if isinstance(ifd0.get("GPSIFD"), int):
        gps, _r, _n = t.ifd(ifd0["GPSIFD"], GPS_TAGS)
        res["grupos"]["GPS"] = gps
    if nxt:
        ifd1, _r, _n = t.ifd(nxt, TIFF_TAGS)
        res["grupos"]["IFD1"] = ifd1
        off, ln = ifd1.get("JPEGInterchangeFormat"), ifd1.get("JPEGInterchangeFormatLength")
        if isinstance(off, int) and isinstance(ln, int) and 0 < ln < 2_000_000 and off + ln <= len(data):
            thumb = data[off: off + ln]
            if thumb[:2] == b"\xff\xd8":
                res["miniatura"] = thumb
    # ---- campos-chave
    k: dict = {}
    for src, name, label in ((ifd0, "Make", "fabricante"), (ifd0, "Model", "modelo"), (ifd0, "Software", "software"),
                             (ifd0, "Artist", "autor"), (ifd0, "Copyright", "copyright"),
                             (ifd0, "ImageDescription", "descricao"), (ifd0, "HostComputer", "computador"),
                             (exif, "LensMake", "lente_fabricante"), (exif, "LensModel", "lente"),
                             (exif, "BodySerialNumber", "serie_camera"), (exif, "LensSerialNumber", "serie_lente"),
                             (exif, "CameraOwnerName", "dono_camera"), (exif, "ImageUniqueID", "id_unico"),
                             (exif, "Photographer", "fotografo"), (exif, "ImageEditor", "editor"),
                             (exif, "ImageEditingSoftware", "software_edicao"),
                             (exif, "RAWDevelopingSoftware", "software_raw"),
                             (exif, "MetadataEditingSoftware", "software_metadados"),
                             (exif, "CameraFirmware", "firmware"), (ifd0, "CameraSerialNumber", "serie_camera")):
        v = src.get(name)
        if isinstance(v, str) and v.strip() and v.strip() not in ("0", "Unknown"):
            k.setdefault(label, v.strip())
    for name, label in (("XPAuthor", "autor_windows"), ("XPComment", "comentario_windows"),
                        ("XPTitle", "titulo_windows"), ("XPKeywords", "palavras_windows"),
                        ("XPSubject", "assunto_windows")):
        v = _xp(ifd0.get(name))
        if v:
            k[label] = v
    uc = _user_comment(exif.get("UserComment"))
    if uc:
        k["comentario"] = uc
    for name, label in (("DateTimeOriginal", "data_original"), ("DateTimeDigitized", "data_digitalizacao")):
        if isinstance(exif.get(name), str) and exif[name].strip(" :0"):
            k[label] = exif[name]
    if isinstance(ifd0.get("DateTime"), str) and ifd0["DateTime"].strip(" :0"):
        k["data_modificacao"] = ifd0["DateTime"]
    for name, label in (("OffsetTimeOriginal", "fuso_original"), ("OffsetTime", "fuso")):
        if isinstance(exif.get(name), str) and exif[name]:
            k.setdefault(label, exif[name])
    if isinstance(ifd0.get("Orientation"), int):
        k["orientacao"] = ifd0["Orientation"]
    # câmera
    cam = {}
    et = _fmt_exposure(exif.get("ExposureTime"))
    if et:
        cam["exposicao"] = et
    if isinstance(exif.get("FNumber"), tuple):
        fn = _ratio(*exif["FNumber"])
        if fn:
            cam["abertura"] = f"f/{fn:g}"
    iso = exif.get("ISO")
    if isinstance(iso, (int, tuple)):
        cam["iso"] = iso if isinstance(iso, int) else iso[0]
    if isinstance(exif.get("FocalLength"), tuple):
        fl = _ratio(*exif["FocalLength"])
        if fl:
            cam["distancia_focal"] = f"{fl:g} mm" + (f" (equiv. {exif['FocalLengthIn35mmFilm']} mm)"
                                                    if exif.get("FocalLengthIn35mmFilm") else "")
    if isinstance(exif.get("Flash"), int):
        cam["flash"] = "disparou" if exif["Flash"] & 1 else "não disparou"
    if isinstance(exif.get("DigitalZoomRatio"), tuple):
        z = _ratio(*exif["DigitalZoomRatio"])
        if z and z > 1:
            cam["zoom_digital"] = f"{z:g}x"
    if isinstance(exif.get("SceneCaptureType"), int) and exif["SceneCaptureType"] in SCENE:
        cam["cena"] = SCENE[exif["SceneCaptureType"]]
    if isinstance(exif.get("ColorSpace"), int):
        cam["espaco_cor"] = COLOR_SPACE.get(exif["ColorSpace"], exif["ColorSpace"])
    if isinstance(exif.get("PixelXDimension"), int) and isinstance(exif.get("PixelYDimension"), int):
        cam["dimensoes_exif"] = f"{exif['PixelXDimension']}x{exif['PixelYDimension']}"
    if exif.get("MakerNote"):
        mk = exif["MakerNote"]
        head = bytes(mk[:12]) if isinstance(mk, (bytes, bytearray)) else b""
        brand = next((b for sig, b in ((b"Apple iOS", "Apple"), (b"Nikon", "Nikon"), (b"OLYMPUS", "Olympus"),
                                       (b"FUJIFILM", "Fujifilm"), (b"Panasonic", "Panasonic"), (b"SONY", "Sony"),
                                       (b"LEICA", "Leica"), (b"Pentax", "Pentax"), (b"AOC", "Pentax"),
                                       (b"QVC", "Casio"), (b"SAMSUNG", "Samsung"), (b"HUAWEI", "Huawei"))
                      if head.startswith(sig)), None)
        cam["makernote"] = f"{len(mk)} bytes" + (f" ({brand})" if brand else "")
    k["camera"] = cam
    # GPS
    if gps:
        lat = gps_decimal(gps.get("GPSLatitude"), gps.get("GPSLatitudeRef"))
        lon = gps_decimal(gps.get("GPSLongitude"), gps.get("GPSLongitudeRef"))
        g: dict = {}
        if lat is not None and lon is not None and abs(lat) <= 90 and abs(lon) <= 180:
            if lat == 0 and lon == 0:
                g["aviso"] = "coordenadas zeradas (GPS sem sinal ou apagado)"
            else:
                g["lat"], g["lon"] = lat, lon
        alt = gps.get("GPSAltitude")
        if isinstance(alt, tuple) and len(alt) == 2:
            a = _ratio(*alt)
            if a is not None:
                ref = gps.get("GPSAltitudeRef")
                below = (ref == 1) or (isinstance(ref, (bytes, bytearray)) and ref[:1] == b"\x01")
                g["altitude_m"] = round(-a if below else a, 1)
        for name, label in (("GPSImgDirection", "direcao_graus"), ("GPSSpeed", "velocidade"),
                            ("GPSHPositioningError", "precisao_m"), ("GPSDOP", "dop")):
            v = gps.get(name)
            if isinstance(v, tuple) and len(v) == 2:
                r = _ratio(*v)
                if r is not None:
                    g[label] = round(r, 1)
        if "velocidade" in g:
            unit = {"K": "km/h", "M": "mph", "N": "nós"}.get(str(gps.get("GPSSpeedRef") or "K")[:1], "km/h")
            g["velocidade"] = f"{g['velocidade']:g} {unit}"
        ds, ts = gps.get("GPSDateStamp"), gps.get("GPSTimeStamp")
        if isinstance(ds, str) and isinstance(ts, tuple) and len(ts) == 3:
            try:
                h, m, s = (_ratio(*x) for x in ts)
                y, mo, d = (int(x) for x in ds.replace("-", ":").split(":")[:3])
                g["data_utc"] = datetime(y, mo, d, int(h), int(m), int(s or 0), tzinfo=timezone.utc).isoformat()
            except (TypeError, ValueError):
                pass
        pm = gps.get("GPSProcessingMethod")
        if pm:
            pmt = _user_comment(pm) if isinstance(pm, (bytes, bytearray)) else str(pm)
            if pmt:
                g["metodo"] = pmt
        if g:
            g["fonte"] = "EXIF"
            k["gps"] = g
    res["chave"] = k
    # versão legível de todos os grupos (para o relatório completo)
    legivel = {}
    for gname, tags in res["grupos"].items():
        legivel[gname] = {}
        for name, v in tags.items():
            if name in ("MakerNote", "PrintIM", "ICCProfile", "XMP", "IPTC"):
                legivel[gname][name] = f"<{len(v)} bytes>" if isinstance(v, (bytes, bytearray, tuple)) else v
                continue
            if name.startswith("XP"):
                legivel[gname][name] = _xp(v)
                continue
            if name == "UserComment":
                legivel[gname][name] = _user_comment(v)
                continue
            legivel[gname][name] = _norm(v)
    res["legivel"] = legivel
    xmp = ifd0.get("XMP")
    if isinstance(xmp, (bytes, bytearray, tuple)):
        res["xmp_bytes"] = bytes(xmp)
    iptc = ifd0.get("IPTC")
    if isinstance(iptc, (bytes, bytearray)) or (isinstance(iptc, tuple) and iptc and isinstance(iptc[0], int)):
        try:
            res["iptc_bytes"] = bytes(iptc) if not isinstance(iptc, tuple) else struct.pack(f"{t.e}{len(iptc)}I", *iptc)
        except struct.error:
            pass
    return res


def parse_mpf(data: bytes) -> dict | None:
    """MPF (Multi-Picture Format): imagens extras dentro do JPEG (mapa de profundidade, HDR, etc.)."""
    try:
        t = Tiff(data)
        tags, _raw, _n = t.ifd(t.first_ifd(), MPF_TAGS)
    except (ValueError, struct.error):
        return None
    n = tags.get("NumberOfImages")
    entries = []
    mp = tags.get("MPEntry")
    if isinstance(mp, (bytes, bytearray)) and isinstance(n, int):
        for i in range(min(n, 32)):
            chunk = bytes(mp[i * 16:(i + 1) * 16])
            if len(chunk) < 16:
                break
            attr, size, off = struct.unpack(t.e + "III", chunk[:12])
            kind = {0x030000: "principal", 0x010001: "miniatura grande", 0x010002: "miniatura Full HD",
                    0x020001: "panorama", 0x020002: "estéreo", 0x020003: "multiângulo"}.get(attr & 0xFFFFFF,
                                                                                          "extra (profundidade/HDR)")
            entries.append({"tipo": kind, "tamanho": size, "offset": off})
    return {"imagens": n, "entradas": entries}


def build_orientation_exif(orientation: int, big_endian: bool = False) -> bytes:
    """EXIF mínimo só com a orientação (usado ao limpar a foto sem deixá-la 'deitada')."""
    e = ">" if big_endian else "<"
    head = (b"MM" if big_endian else b"II") + struct.pack(e + "HI", 42, 8)
    ifd = struct.pack(e + "H", 1) + struct.pack(e + "HHI", 0x0112, 3, 1) + struct.pack(e + "HH", orientation, 0) + \
        struct.pack(e + "I", 0)
    return head + ifd

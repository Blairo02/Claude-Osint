"""Áudio: MP3 (ID3v1/ID3v2), FLAC, Ogg (Vorbis/Opus), WAV (LIST/INFO, bext) e M4A (via bmff).
Gravadores de celular e WhatsApp costumam deixar aparelho, data e às vezes localização."""
from __future__ import annotations

import base64
import re
import struct

from . import images

ID3_FRAMES = {
    "TIT2": "titulo", "TPE1": "artista", "TPE2": "artista_album", "TALB": "album", "TYER": "ano", "TDRC": "data_gravacao",
    "TDRL": "data_lancamento", "TDEN": "data_codificacao", "TDTG": "data_marcacao", "TCON": "genero",
    "TCOM": "compositor", "TENC": "codificado_por", "TSSE": "software", "TCOP": "copyright", "TPUB": "editora",
    "TOWN": "dono_arquivo", "TOFN": "nome_original", "TCMP": "compilacao", "TRCK": "faixa", "TLAN": "idioma",
    "TKEY": "tom", "TBPM": "bpm", "TMED": "midia", "TSRC": "isrc", "TPE3": "regente", "TEXT": "letrista",
    "TIT1": "grupo", "TIT3": "subtitulo", "TOAL": "album_original", "TOPE": "artista_original", "TORY": "ano_original",
    "TDOR": "data_original", "TFLT": "tipo_arquivo", "TLEN": "duracao_ms",
}
ID3_V22 = {"TT2": "TIT2", "TP1": "TPE1", "TP2": "TPE2", "TAL": "TALB", "TYE": "TYER", "TCO": "TCON",
           "TCM": "TCOM", "TEN": "TENC", "TSS": "TSSE", "TCR": "TCOP", "TPB": "TPUB", "TRK": "TRCK", "COM": "COMM",
           "PIC": "APIC", "TXX": "TXXX", "WXX": "WXXX", "ULT": "USLT", "TOF": "TOFN", "GEO": "GEOB", "PRI": "PRIV"}
GENRES = ["Blues", "Classic Rock", "Country", "Dance", "Disco", "Funk", "Grunge", "Hip-Hop", "Jazz", "Metal",
          "New Age", "Oldies", "Other", "Pop", "R&B", "Rap", "Reggae", "Rock", "Techno", "Industrial"]
VORBIS_MAP = {"title": "titulo", "artist": "artista", "album": "album", "date": "data_gravacao", "genre": "genero",
              "comment": "comentario", "description": "descricao", "encoder": "software", "encoded_by": "codificado_por",
              "copyright": "copyright", "location": "local", "contact": "contato", "organization": "organizacao",
              "performer": "interprete", "composer": "compositor", "albumartist": "artista_album",
              "tracknumber": "faixa", "isrc": "isrc", "language": "idioma", "creation_time": "data_criacao"}
WAV_INFO = {b"INAM": "titulo", b"IART": "artista", b"ICMT": "comentario", b"ICRD": "data_criacao",
            b"ISFT": "software", b"ICOP": "copyright", b"IENG": "engenheiro", b"ITCH": "tecnico", b"ISRC": "fonte",
            b"IPRD": "album", b"IGNR": "genero", b"IKEY": "palavras_chave", b"ISBJ": "assunto", b"ICMS": "encomendado_por",
            b"IARL": "local_arquivo", b"ITRK": "faixa", b"IPRT": "faixa"}


def _id3_text(b: bytes) -> str:
    if not b:
        return ""
    enc, body = b[0], b[1:]
    if enc == 1:
        s = body.decode("utf-16", "ignore")
    elif enc == 2:
        s = body.decode("utf-16-be", "ignore")
    elif enc == 3:
        s = body.decode("utf-8", "ignore")
    else:
        s = body.decode("latin-1", "ignore")
    parts = [p.strip() for p in s.split("\x00") if p.strip()]
    return " / ".join(parts)


def _split_term(body: bytes, enc: int) -> tuple[bytes, bytes]:
    """Separa a primeira string terminada (1 ou 2 bytes nulos conforme a codificação)."""
    if enc in (1, 2):
        i = 0
        while i + 1 < len(body):
            if body[i:i + 2] == b"\x00\x00":
                return body[:i], body[i + 2:]
            i += 2
        return body, b""
    i = body.find(b"\x00")
    return (body, b"") if i == -1 else (body[:i], body[i + 1:])


def _dec(b: bytes, enc: int) -> str:
    return b.decode({0: "latin-1", 1: "utf-16", 2: "utf-16-be", 3: "utf-8"}.get(enc, "latin-1"), "ignore").strip(
        "\x00 ").strip()


def _syncsafe(b: bytes) -> int:
    return (b[0] << 21) | (b[1] << 14) | (b[2] << 7) | b[3]


def parse_id3v2(data: bytes, res: dict) -> int:
    """Lê ID3v2 no início; devolve o tamanho total da tag (para pular até o áudio)."""
    if data[:3] != b"ID3" or len(data) < 10:
        return 0
    ver, flags = data[3], data[5]
    size = _syncsafe(data[6:10])
    total = 10 + size + (10 if flags & 0x10 else 0)
    tag = data[10:10 + size]
    if flags & 0x80 and ver < 4:  # unsynchronisation (v2.3: tag inteira)
        tag = tag.replace(b"\xff\x00", b"\xff")
    pos = 0
    if flags & 0x40 and ver >= 3 and len(tag) > 4:  # cabeçalho estendido
        ext = _syncsafe(tag[:4]) if ver == 4 else struct.unpack(">I", tag[:4])[0] + 4
        pos = ext
    k, g = res["chave"], res["grupos"].setdefault(f"ID3v2.{ver}", {})
    texts, n = {}, 0
    while pos + (6 if ver == 2 else 10) <= len(tag) and n < 500:
        n += 1
        if ver == 2:
            fid = tag[pos:pos + 3].decode("latin-1", "ignore")
            fsize = int.from_bytes(tag[pos + 3:pos + 6], "big")
            hdr, fflags = 6, 0
            fid = ID3_V22.get(fid, fid)
        else:
            fid = tag[pos:pos + 4].decode("latin-1", "ignore")
            fsize = _syncsafe(tag[pos + 4:pos + 8]) if ver == 4 else struct.unpack(">I", tag[pos + 4:pos + 8])[0]
            fflags = struct.unpack(">H", tag[pos + 8:pos + 10])[0]
            hdr = 10
        if not re.fullmatch(r"[A-Z0-9]{3,4}", fid) or fsize <= 0 or pos + hdr + fsize > len(tag):
            break
        body = tag[pos + hdr:pos + hdr + fsize]
        pos += hdr + fsize
        if ver == 4 and fflags & 0x0001 and len(body) > 4:  # data length indicator
            body = body[4:]
        if ver == 4 and fflags & 0x0002:
            body = body.replace(b"\xff\x00", b"\xff")
        if fflags & (0x0008 if ver == 4 else 0x0080):  # comprimido: ignorado
            continue
        if fid == "TXXX" and body:
            enc = body[0]
            desc, val = _split_term(body[1:], enc)
            d, v = _dec(desc, enc), _dec(val, enc)
            if v:
                texts[f"TXXX:{d}"] = v
        elif fid.startswith("T") and fid in ID3_FRAMES:
            v = _id3_text(body)
            if fid == "TCON":
                v = re.sub(r"^\((\d+)\)$", lambda m: GENRES[int(m.group(1))] if int(m.group(1)) < len(GENRES)
                           else m.group(0), v)
            if v:
                k.setdefault(ID3_FRAMES[fid], v)
        elif fid.startswith("T") and body:
            v = _id3_text(body)
            if v:
                texts[fid] = v
        elif fid in ("COMM", "USLT") and len(body) > 4:
            enc = body[0]
            desc, val = _split_term(body[4:], enc)
            v = _dec(val, enc)
            if v:
                key = "comentario" if fid == "COMM" else "letra"
                k.setdefault(key, v[:2000])
        elif fid in ("WXXX",) and body:
            enc = body[0]
            _, url = _split_term(body[1:], enc)
            u = url.decode("latin-1", "ignore").strip("\x00 ")
            if u:
                res.setdefault("links", []).append(u)
        elif fid.startswith("W") and body:
            u = body.decode("latin-1", "ignore").strip("\x00 ")
            if u:
                res.setdefault("links", []).append(u)
        elif fid == "APIC" and body:
            enc = body[0]
            if ver == 2:
                rest = body[5:]
            else:
                _, rest = _split_term(body[1:], 0)
                rest = rest[1:]
            _, img = _split_term(rest, enc)
            if img[:3] == b"\xff\xd8\xff" or img[:8] == images.PNG_SIG:
                res.setdefault("miniatura", img)
                g["capa"] = f"{len(img)} bytes"
        elif fid == "PRIV" and body:
            owner, val = _split_term(body, 0)
            o = owner.decode("latin-1", "ignore")
            g.setdefault("dados_privados", []).append(f"{o} ({len(val)} bytes)")
            if b"<x:xmpmeta" in val or b"<?xpacket" in val:
                images.merge_xmp(res, val)
        elif fid == "GEOB" and body:
            g.setdefault("objetos", []).append(f"{fsize} bytes")
        elif fid == "UFID" and body:
            owner, val = _split_term(body, 0)
            g["id_unico"] = f"{owner.decode('latin-1', 'ignore')}: {val[:64].decode('latin-1', 'ignore')}"
    if texts:
        g.update(texts)
    return total


def parse_id3v1(data: bytes, res: dict) -> None:
    t = data[-128:]
    if len(t) < 128 or t[:3] != b"TAG":
        return
    def s(a, b):
        return t[a:b].split(b"\x00")[0].decode("latin-1", "ignore").strip()
    k = res["chave"]
    for (a, b), key in (((3, 33), "titulo"), ((33, 63), "artista"), ((63, 93), "album"), ((93, 97), "ano"),
                        ((97, 127), "comentario")):
        v = s(a, b)
        if v:
            k.setdefault(key, v)
    res["grupos"]["ID3v1"] = {"presente": True}


MPEG_BITRATES = {1: [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
                 2: [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160]}
MPEG_RATES = {3: [44100, 48000, 32000], 2: [22050, 24000, 16000], 0: [11025, 12000, 8000]}


def mp3_info(data: bytes, start: int, res: dict) -> None:
    i = data.find(b"\xff", start)
    n = 0
    while i != -1 and i + 4 <= len(data) and n < 5000:
        h = struct.unpack(">I", data[i:i + 4])[0]
        if (h >> 21) & 0x7FF == 0x7FF and (h >> 17) & 3 == 1:  # Layer III
            ver = (h >> 19) & 3
            br_idx, sr_idx = (h >> 12) & 0xF, (h >> 10) & 3
            if ver != 1 and 0 < br_idx < 15 and sr_idx < 3:
                br = MPEG_BITRATES[1 if ver == 3 else 2][br_idx]
                sr = MPEG_RATES[ver][sr_idx]
                mode = (h >> 6) & 3
                g = res["grupos"].setdefault("Áudio", {})
                g.update({"codec": "MP3", "taxa_bits_kbps": br, "amostragem_hz": sr,
                          "canais": "mono" if mode == 3 else "estéreo"})
                frame = data[i:i + 200]
                for tagname in (b"Xing", b"Info"):
                    j = frame.find(tagname)
                    if j != -1 and len(frame) >= j + 12:
                        fl = struct.unpack(">I", frame[j + 4:j + 8])[0]
                        if fl & 1:
                            frames = struct.unpack(">I", frame[j + 8:j + 12])[0]
                            spf = 1152 if ver == 3 else 576
                            g["duracao_s"] = round(frames * spf / sr, 1)
                        g["vbr"] = tagname == b"Xing"
                lame = data[i:i + 400]
                m = re.search(rb"(LAME\d\.\d+[a-z]?|Lavf\d+\.\d+|Lavc\d+\.\d+)", lame)
                if m:
                    g["codificador"] = m.group(1).decode("latin-1")
                if "duracao_s" not in g and br:
                    g["duracao_s"] = round((len(data) - i) * 8 / (br * 1000), 1)
                return
        i = data.find(b"\xff", i + 1)
        n += 1


def analyze_mp3(data: bytes) -> dict:
    res = images.new_result("MP3")
    start = parse_id3v2(data, res)
    parse_id3v1(data, res)
    mp3_info(data, start, res)
    _summ(res)
    return res


def parse_vorbis_comment(b: bytes, res: dict, label: str) -> None:
    try:
        vlen = struct.unpack("<I", b[:4])[0]
        vendor = b[4:4 + vlen].decode("utf-8", "ignore")
        p = 4 + vlen
        n = struct.unpack("<I", b[p:p + 4])[0]
        p += 4
    except struct.error:
        return
    g = res["grupos"].setdefault(label, {})
    if vendor:
        g["codificador"] = vendor
    k = res["chave"]
    for _ in range(min(n, 1000)):
        if p + 4 > len(b):
            break
        ln = struct.unpack("<I", b[p:p + 4])[0]
        s = b[p + 4:p + 4 + ln].decode("utf-8", "ignore")
        p += 4 + ln
        if "=" not in s:
            continue
        key, val = s.split("=", 1)
        kl = key.lower()
        if kl == "metadata_block_picture":
            try:
                pic = base64.b64decode(val)
                tl = struct.unpack(">I", pic[4:8])[0]
                dl = struct.unpack(">I", pic[8 + tl:12 + tl])[0]
                q = 12 + tl + dl + 16
                il = struct.unpack(">I", pic[q:q + 4])[0]
                res.setdefault("miniatura", pic[q + 4:q + 4 + il])
            except (ValueError, struct.error):
                pass
            continue
        if kl in VORBIS_MAP:
            k.setdefault(VORBIS_MAP[kl], val[:2000])
        else:
            g[key] = val[:500]
        if kl == "location" or kl.endswith("gps") or "geo" in kl:
            res["avisos"].append(f"possível localização no áudio: {key}={val[:80]}")


def analyze_flac(data: bytes) -> dict:
    res = images.new_result("FLAC")
    start = parse_id3v2(data, res)
    p = start + 4
    if data[start:start + 4] != b"fLaC":
        res["avisos"].append("cabeçalho FLAC não encontrado")
        return res
    while p + 4 <= len(data):
        hdr = data[p]
        last, typ = hdr & 0x80, hdr & 0x7F
        ln = int.from_bytes(data[p + 1:p + 4], "big")
        body = data[p + 4:p + 4 + ln]
        if typ == 0 and len(body) >= 18:
            sr = int.from_bytes(body[10:13], "big") >> 4
            ch = ((body[12] >> 1) & 7) + 1
            bps = (((body[12] & 1) << 4) | (body[13] >> 4)) + 1
            total = ((body[13] & 0xF) << 32) | struct.unpack(">I", body[14:18])[0]
            res["grupos"]["Áudio"] = {"codec": "FLAC", "amostragem_hz": sr, "canais": ch, "bits": bps,
                                      "duracao_s": round(total / sr, 1) if sr else None}
        elif typ == 4:
            parse_vorbis_comment(body, res, "Vorbis comment")
        elif typ == 6 and len(body) > 32:
            try:
                ml = struct.unpack(">I", body[4:8])[0]
                dl = struct.unpack(">I", body[8 + ml:12 + ml])[0]
                q = 12 + ml + dl + 16
                il = struct.unpack(">I", body[q:q + 4])[0]
                res.setdefault("miniatura", body[q + 4:q + 4 + il])
            except struct.error:
                pass
        elif typ == 2 and len(body) >= 4:
            res["grupos"].setdefault("FLAC", {})["aplicacao"] = body[:4].decode("latin-1", "ignore")
        p += 4 + ln
        if last:
            break
    _summ(res)
    return res


def _ogg_packets(data: bytes, limit: int = 4):
    """Junta os primeiros pacotes lógicos de um Ogg (cabeçalhos)."""
    p, packets, cur = 0, [], b""
    while p + 27 <= len(data) and len(packets) < limit:
        if data[p:p + 4] != b"OggS":
            break
        nseg = data[p + 26]
        segs = data[p + 27:p + 27 + nseg]
        q = p + 27 + nseg
        for s in segs:
            cur += data[q:q + s]
            q += s
            if s < 255:
                packets.append(cur)
                cur = b""
                if len(packets) >= limit:
                    break
        p = q
    return packets


def analyze_ogg(data: bytes) -> dict:
    pk = _ogg_packets(data)
    fmt = "Ogg"
    res = images.new_result(fmt)
    if pk and pk[0].startswith(b"OpusHead"):
        res["formato"] = "Opus (Ogg)"
        h = pk[0]
        res["grupos"]["Áudio"] = {"codec": "Opus", "canais": h[9], "amostragem_original_hz":
                                  struct.unpack("<I", h[12:16])[0]}
        for x in pk[1:]:
            if x.startswith(b"OpusTags"):
                parse_vorbis_comment(x[8:], res, "Opus tags")
        enc = (res["grupos"].get("Opus tags") or {}).get("codificador", "")
        if "libopus" in enc.lower() and not res["chave"]:
            res["extras"].append("Áudio Opus sem etiquetas: padrão de mensagens de voz (WhatsApp/Telegram)")
    elif pk and pk[0][1:7] == b"vorbis":
        res["formato"] = "Vorbis (Ogg)"
        h = pk[0]
        res["grupos"]["Áudio"] = {"codec": "Vorbis", "canais": h[11],
                                  "amostragem_hz": struct.unpack("<I", h[12:16])[0]}
        for x in pk[1:]:
            if x[:7] == b"\x03vorbis":
                parse_vorbis_comment(x[7:], res, "Vorbis comment")
    _summ(res)
    return res


def analyze_wav(data: bytes) -> dict:
    res = images.new_result("WAV")
    k = res["chave"]
    p = 12
    while p + 8 <= len(data):
        cid, ln = data[p:p + 4], struct.unpack("<I", data[p + 4:p + 8])[0]
        body = data[p + 8:p + 8 + ln]
        if cid == b"fmt " and len(body) >= 16:
            fmt, ch, sr, brate, _, bits = struct.unpack("<HHIIHH", body[:16])
            res["grupos"]["Áudio"] = {"codec": {1: "PCM", 3: "PCM float", 6: "A-law", 7: "µ-law", 17: "ADPCM",
                                                85: "MP3"}.get(fmt, hex(fmt)), "canais": ch, "amostragem_hz": sr,
                                      "bits": bits}
            if brate:
                res["grupos"]["Áudio"]["_bps"] = brate
        elif cid == b"data":
            a = res["grupos"].get("Áudio", {})
            if a.get("_bps"):
                a["duracao_s"] = round(ln / a["_bps"], 1)
        elif cid == b"LIST" and body[:4] == b"INFO":
            q = 4
            while q + 8 <= len(body):
                sid, sl = body[q:q + 4], struct.unpack("<I", body[q + 4:q + 8])[0]
                v = body[q + 8:q + 8 + sl].split(b"\x00")[0].decode("latin-1", "ignore").strip()
                if v and sid in WAV_INFO:
                    k.setdefault(WAV_INFO[sid], v)
                q += 8 + sl + (sl & 1)
        elif cid == b"bext" and len(body) >= 346:  # Broadcast WAV (gravadores profissionais)
            def s(a, b):
                return body[a:b].split(b"\x00")[0].decode("latin-1", "ignore").strip()
            if s(0, 256):
                k.setdefault("descricao", s(0, 256))
            if s(256, 288):
                k.setdefault("software", s(256, 288))
            if s(320, 330):
                k.setdefault("data_criacao", (s(320, 330) + " " + s(330, 338)).strip())
            res["grupos"]["BWF"] = {"origem": s(256, 288), "referencia": s(288, 320)}
        elif cid in (b"_PMX", b"XMP ", b"iXML") and body:
            if cid == b"iXML":
                res["texto"]["iXML"] = body[:3000].decode("utf-8", "ignore")
            else:
                images.merge_xmp(res, body)
        elif cid == b"id3 " or cid == b"ID3 ":
            parse_id3v2(body, res)
        p += 8 + ln + (ln & 1)
        if ln > len(data):
            break
    a = res["grupos"].get("Áudio")
    if a:
        a.pop("_bps", None)
    _summ(res)
    return res


AUDIO_ORIGINS = ((r"whatsapp", "WhatsApp", False), (r"telegram", "Telegram", False),
                 (r"voice ?recorder|gravador", "Gravador de voz", False), (r"samsung", "Samsung", False),
                 (r"iphone|ios \d", "iPhone", False), (r"android", "Android", False),
                 (r"audacity", "Audacity", False), (r"fl studio", "FL Studio", False), (r"lavf|lavc|ffmpeg", "FFmpeg", False),
                 (r"suno\b", "Suno", True), (r"udio\.com|udio ai\b", "Udio", True),
                 (r"elevenlabs", "ElevenLabs (voz sintética)", True))


def _summ(res: dict) -> None:
    k = res["chave"]
    if res.get("links"):
        res["links"] = list(dict.fromkeys(res["links"]))[:50]
    blob = " ".join(str(v) for v in list(k.values()) + [
        v for g in res["grupos"].values() if isinstance(g, dict) for v in g.values()]).lower()
    for pat, label, ai in AUDIO_ORIGINS:
        if re.search(rf"\b(?:{pat})", blob):
            res["extras"].append(f"Origem provável: {label}" + (" (IA)" if ai else ""))
            if ai:
                res["ia"].append(f"metadados citam {label}: áudio possivelmente gerado por IA")
            break


# ---------------------------------------------------------------- limpeza

def strip_mp3(data: bytes) -> tuple[bytes, list[str]]:
    removed = []
    start = 0
    if data[:3] == b"ID3" and len(data) > 10:
        start = 10 + _syncsafe(data[6:10]) + (10 if data[5] & 0x10 else 0)
        removed.append("etiqueta ID3v2 (título, artista, capa, comentários, software)")
    end = len(data)
    if data[-128:-125] == b"TAG":
        end -= 128
        removed.append("etiqueta ID3v1")
    if data[end - 227:end - 224] == b"TAG+":
        end -= 227
    tail = data[max(start, end - 32):end]
    if b"APETAGEX" in tail:
        j = data.rfind(b"APETAGEX", start, end)
        if j != -1 and j + 32 <= end:
            size = struct.unpack("<I", data[j + 12:j + 16])[0]
            flags = struct.unpack("<I", data[j + 20:j + 24])[0]
            head = 32 if flags & 0x80000000 else 0
            new_end = j + 32 - size - head
            if start <= new_end < end:
                end = new_end
                removed.append("etiqueta APE")
    return data[start:end], removed or ["nada relevante encontrado"]


def strip_flac(data: bytes) -> tuple[bytes, list[str]]:
    start = 0
    removed = []
    if data[:3] == b"ID3":
        start = 10 + _syncsafe(data[6:10])
        removed.append("etiqueta ID3")
    if data[start:start + 4] != b"fLaC":
        raise ValueError("não é FLAC")
    p, blocks = start + 4, []
    while p + 4 <= len(data):
        hdr = data[p]
        typ, ln = hdr & 0x7F, int.from_bytes(data[p + 1:p + 4], "big")
        blocks.append((typ, data[p + 4:p + 4 + ln]))
        p += 4 + ln
        if hdr & 0x80:
            break
    keep = [b for b in blocks if b[0] in (0, 3)]  # STREAMINFO e SEEKTABLE
    if any(t == 4 for t, _ in blocks):
        removed.append("comentários (título, artista, software, local)")
    if any(t == 6 for t, _ in blocks):
        removed.append("imagem de capa")
    if any(t == 2 for t, _ in blocks):
        removed.append("dados de aplicativos")
    vendor = b"reference libFLAC"
    keep.append((4, struct.pack("<I", len(vendor)) + vendor + struct.pack("<I", 0)))
    out = bytearray(b"fLaC")
    for i, (typ, body) in enumerate(keep):
        out.append(typ | (0x80 if i == len(keep) - 1 else 0))
        out += len(body).to_bytes(3, "big") + body
    return bytes(out) + data[p:], removed or ["nada relevante encontrado"]


def strip_wav(data: bytes) -> tuple[bytes, list[str]]:
    if data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        raise ValueError("não é WAV")
    out, removed, p = bytearray(), [], 12
    while p + 8 <= len(data):
        cid, ln = data[p:p + 4], struct.unpack("<I", data[p + 4:p + 8])[0]
        chunk = data[p:p + 8 + ln + (ln & 1)]
        if cid in (b"fmt ", b"data", b"fact", b"cue ", b"smpl"):
            out += chunk
        else:
            removed.append(cid.decode("latin-1").strip())
        p += 8 + ln + (ln & 1)
    body = b"WAVE" + bytes(out)
    return b"RIFF" + struct.pack("<I", len(body)) + body, \
        [f"blocos {', '.join(removed)}"] if removed else ["nada relevante encontrado"]

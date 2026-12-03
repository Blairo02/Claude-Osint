"""Imagens: JPEG, PNG, WebP e GIF — leitura de metadados, conteúdo oculto e limpeza sem perda de qualidade."""
from __future__ import annotations

import json
import re
import struct
import zlib
from datetime import datetime, timezone

from . import exif as exifmod
from . import iptc as iptcmod
from . import xmp as xmpmod

STD_LUMA = [16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69, 56,
            14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104, 113, 92,
            49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99]
C2PA_GENERATORS = [(b"Adobe Firefly", "Adobe Firefly (IA)"), (b"Firefly", "Adobe Firefly (IA)"),
                   (b"OpenAI", "OpenAI / ChatGPT / DALL-E (IA)"), (b"DALL", "DALL-E (IA)"),
                   (b"ChatGPT", "ChatGPT (IA)"), (b"Bing Image Creator", "Bing Image Creator (IA)"),
                   (b"Microsoft Designer", "Microsoft Designer (IA)"), (b"Google", "Google"),
                   (b"Imagen", "Google Imagen (IA)"), (b"Gemini", "Google Gemini (IA)"),
                   (b"Midjourney", "Midjourney (IA)"), (b"Stability", "Stability AI (IA)"),
                   (b"Meta AI", "Meta AI (IA)"), (b"Photoshop", "Adobe Photoshop"),
                   (b"Lightroom", "Adobe Lightroom"), (b"Leica", "câmera Leica"), (b"Nikon", "câmera Nikon"),
                   (b"Sony", "câmera Sony"), (b"Canon", "câmera Canon"), (b"Samsung", "Samsung"),
                   (b"Truepic", "Truepic"), (b"Pixel", "Google Pixel"), (b"LinkedIn", "LinkedIn"),
                   (b"TikTok", "TikTok")]


def new_result(fmt: str) -> dict:
    return {"formato": fmt, "chave": {}, "grupos": {}, "texto": {}, "ia": [], "oculto": [], "avisos": [],
            "extras": []}


# ---------------------------------------------------------------- utilidades compartilhadas

def merge_exif(res: dict, tiff_bytes: bytes, origem: str = "EXIF") -> None:
    try:
        e = exifmod.parse(tiff_bytes)
    except (ValueError, struct.error, IndexError):
        res["avisos"].append(f"{origem} corrompido")
        return
    res["grupos"].update({f"{origem}:{k}" if origem != "EXIF" else k: v for k, v in e["legivel"].items()})
    for k, v in e["chave"].items():
        if k == "camera":
            res["chave"].setdefault("camera", {}).update(v)
        else:
            res["chave"].setdefault(k, v)
    if e.get("miniatura") and "miniatura" not in res:
        res["miniatura"] = e["miniatura"]
    if e.get("xmp_bytes"):
        merge_xmp(res, e["xmp_bytes"])
    if e.get("iptc_bytes"):
        res["iptc"] = {**iptcmod.parse_iim(e["iptc_bytes"]), **res.get("iptc", {})}


def merge_xmp(res: dict, data: bytes) -> None:
    try:
        x = xmpmod.parse(data)
    except Exception:  # noqa: BLE001 - XMP malformado nunca pode derrubar a análise
        res["avisos"].append("XMP malformado")
        return
    if not x:
        return
    res.setdefault("xmp", {}).update(x)
    k = xmpmod.key_facts(x)
    res["ia"] += k.pop("ia", [])
    res["extras"] += k.pop("extras", [])
    res.setdefault("xmp_chave", {}).update(k)


def c2pa_info(blob: bytes) -> dict | None:
    if b"c2pa" not in blob and b"jumb" not in blob:
        return None
    info: dict = {"presente": True, "geradores": []}
    for sig, name in C2PA_GENERATORS:
        if sig in blob and name not in info["geradores"]:
            info["geradores"].append(name)
    m = re.search(rb"claim_generator(?:_info)?.{1,12}?([\x20-\x7e]{3,100})", blob, re.S)
    if m:
        info["claim_generator"] = m.group(1).decode("ascii", "ignore").strip()
    ai = [k for k in (b"trainedAlgorithmicMedia", b"compositeWithTrainedAlgorithmicMedia", b"algorithmicMedia")
          if k in blob]
    if ai:
        info["ia"] = ai[0].decode()
    acts = sorted({a.decode() for a in re.findall(rb"c2pa\.(created|edited|opened|placed|converted|resized|"
                                                   rb"color_adjustments|cropped|filtered|drawing|published|"
                                                   rb"transcoded|repackaged|removed)", blob)})
    if acts:
        info["acoes"] = acts
    return info


def apply_c2pa(res: dict, blob: bytes) -> None:
    c = c2pa_info(blob)
    if not c:
        return
    res["c2pa"] = c
    gens = ", ".join(c["geradores"]) or c.get("claim_generator") or "?"
    res["extras"].append(f"Credencial de conteúdo C2PA (assinatura de origem): {gens}")
    if c.get("ia"):
        res["ia"].append(f"C2PA declara conteúdo gerado por IA ({c['ia']})")
    elif any("(IA)" in g for g in c["geradores"]):
        res["ia"].append("C2PA criado por ferramenta de IA: " + ", ".join(g for g in c["geradores"] if "(IA)" in g))


def parse_icc(b: bytes) -> dict | None:
    if len(b) < 132:
        return None
    out: dict = {}
    try:
        out["versao"] = f"{b[8]}.{b[9] >> 4}"
        man, creator = b[48:52].strip(b"\x00 "), b[80:84].strip(b"\x00 ")
        if man:
            out["fabricante"] = man.decode("ascii", "ignore")
        if creator:
            out["criador"] = creator.decode("ascii", "ignore")
        y, mo, d, h, mi, s = struct.unpack(">6H", b[24:36])
        if y > 1980:
            out["criado"] = f"{y:04d}-{mo:02d}-{d:02d}"
        n = struct.unpack(">I", b[128:132])[0]
        for i in range(min(n, 100)):
            sig, off, size = struct.unpack(">4sII", b[132 + i * 12:144 + i * 12])
            if sig not in (b"desc", b"cprt") or off + size > len(b):
                continue
            t = b[off:off + size]
            txt = None
            if t[:4] == b"desc" and len(t) > 12:
                ln = struct.unpack(">I", t[8:12])[0]
                txt = t[12:12 + ln].split(b"\x00")[0].decode("latin-1", "ignore")
            elif t[:4] == b"mluc" and len(t) > 28:
                rs, ro = struct.unpack(">I", t[20:24])[0], struct.unpack(">I", t[24:28])[0]
                txt = t[ro:ro + rs].decode("utf-16-be", "ignore")
            elif t[:4] == b"text":
                txt = t[8:].split(b"\x00")[0].decode("latin-1", "ignore")
            if txt:
                out["descricao" if sig == b"desc" else "copyright"] = txt.strip()
    except (struct.error, IndexError):
        pass
    return out or None


def analyze_trailer(res: dict, tail: bytes, after: str) -> None:
    """Dados depois do fim oficial da imagem: vídeo de foto em movimento, arquivos escondidos..."""
    if not tail or not tail.strip(b"\x00\r\n \xff"):
        return
    n = len(tail)
    found = []
    i = tail.find(b"ftyp")
    if 0 <= i <= 64 * 1024 * 1024 and i >= 4:
        found.append(("video", i - 4, "vídeo MP4 embutido (Motion Photo / Live Photo)"))
    for sig, label in ((b"PK\x03\x04", "arquivo ZIP escondido"), (b"Rar!\x1a\x07", "arquivo RAR escondido"),
                       (b"7z\xbc\xaf\x27\x1c", "arquivo 7z escondido"), (b"%PDF-", "PDF escondido"),
                       (b"MZ", None), (b"\xff\xd8\xff", "outra imagem JPEG (mapa de profundidade/HDR/miniatura)"),
                       (b"\x89PNG", "imagem PNG escondida")):
        j = tail.find(sig)
        if j != -1 and label:
            found.append(("arquivo", j, label))
    if tail.endswith(b"SEFT") or b"SEFH" in tail[-4096:]:
        found.append(("samsung", n, "bloco de dados Samsung (SEF)"))
        m = re.search(rb"Image_UTC_Data(\d{13})", tail)
        if m:
            ts = datetime.fromtimestamp(int(m.group(1)) / 1000, tz=timezone.utc).isoformat()
            res["chave"].setdefault("data_samsung_utc", ts)
        names = sorted({x.decode() for x in re.findall(rb"([A-Z][A-Za-z]+(?:_[A-Za-z0-9]+){1,4})\x00?",
                                                         tail[-65536:]) if x.endswith((b"_Info", b"_Data"))})
        if names:
            res["grupos"]["Samsung SEF"] = {"blocos": names}
    res["oculto"].append({"bytes": n, "depois_de": after,
                          "conteudo": [f[2] for f in sorted(found, key=lambda x: x[1])] or ["dados desconhecidos"],
                          "video_offset": next((f[1] for f in found if f[0] == "video"), None)})


def ai_from_text(res: dict, texts: dict) -> None:
    """PNG de IA: Stable Diffusion (A1111), ComfyUI, NovelAI, InvokeAI etc. guardam o prompt no arquivo."""
    low = {k.lower(): v for k, v in texts.items()}
    if "parameters" in low:
        p = low["parameters"]
        info = {"ferramenta": "Stable Diffusion (AUTOMATIC1111/Forge)"}
        prompt = p.split("\nNegative prompt:")[0].split("\nSteps:")[0].strip()
        info["prompt"] = prompt[:600]
        for key in ("Model", "Model hash", "Seed", "Sampler", "Steps", "CFG scale", "Size", "Version"):
            m = re.search(rf"(?:^|, |\n){re.escape(key)}: ([^,\n]+)", p)
            if m:
                info[key.lower().replace(" ", "_")] = m.group(1).strip()
        res["geracao_ia"] = info
        res["ia"].append("PNG com parâmetros de geração do Stable Diffusion (prompt incluído)")
    if "prompt" in low or "workflow" in low:
        info = {"ferramenta": "ComfyUI"}
        try:
            g = json.loads(low.get("prompt") or "{}")
            ckpts, prompts = [], []
            for node in (g.values() if isinstance(g, dict) else []):
                if not isinstance(node, dict):
                    continue
                ins = node.get("inputs") or {}
                if isinstance(ins.get("ckpt_name"), str):
                    ckpts.append(ins["ckpt_name"])
                if node.get("class_type", "").startswith("CLIPTextEncode") and isinstance(ins.get("text"), str):
                    prompts.append(ins["text"][:300])
            if ckpts:
                info["modelos"] = sorted(set(ckpts))
            if prompts:
                info["prompts"] = prompts[:4]
        except (ValueError, TypeError):
            pass
        res["geracao_ia"] = res.get("geracao_ia") or info
        res["ia"].append("PNG com fluxo de geração do ComfyUI")
    if str(low.get("software", "")).lower().startswith("novelai") or "novelai" in str(low.get("source", "")).lower():
        info = {"ferramenta": "NovelAI", "fonte": low.get("source")}
        try:
            cm = json.loads(low.get("comment") or "{}")
            info.update({"prompt": str(cm.get("prompt", ""))[:600], "seed": cm.get("seed"),
                         "passos": cm.get("steps")})
        except (ValueError, TypeError):
            pass
        res["geracao_ia"] = info
        res["ia"].append("imagem gerada no NovelAI")
    for key in ("invokeai_metadata", "sd-metadata", "dream", "invokeai_graph"):
        if key in low:
            res["geracao_ia"] = res.get("geracao_ia") or {"ferramenta": "InvokeAI", "dados": low[key][:600]}
            res["ia"].append("PNG com metadados do InvokeAI")
            break
    blob = " ".join(str(v) for v in texts.values()).lower()
    for t in ("midjourney", "dall-e", "dall·e", "openai", "firefly", "imagen", "leonardo.ai", "ideogram"):
        if t in blob:
            res["ia"].append(f"texto do arquivo menciona {t}")
            break


# ---------------------------------------------------------------- JPEG

def jpeg_segments(data: bytes):
    """Lista de segmentos (marcador, início, fim, início_payload, fim_payload) e posição do fim (EOI)."""
    if data[:2] != b"\xff\xd8":
        raise ValueError("não é JPEG")
    segs, i, n = [], 2, len(data)
    while i < n - 1:
        if data[i] != 0xFF:
            j = data.find(b"\xff", i)
            if j == -1:
                break
            i = j
            continue
        m = data[i + 1]
        if m == 0xFF:
            i += 1
            continue
        if m == 0xD9:
            segs.append((m, i, i + 2, i + 2, i + 2))
            return segs, i + 2
        if m == 0x01 or 0xD0 <= m <= 0xD7 or m == 0x00:
            i += 2
            continue
        if i + 4 > n:
            break
        ln = (data[i + 2] << 8) | data[i + 3]
        if ln < 2:
            break
        end = min(i + 2 + ln, n)
        if m == 0xDA:
            j = end
            while True:
                j = data.find(b"\xff", j)
                if j == -1 or j + 1 >= n:
                    j = n
                    break
                nx = data[j + 1]
                if nx == 0x00 or 0xD0 <= nx <= 0xD7:
                    j += 2
                    continue
                if nx == 0xFF:
                    j += 1
                    continue
                break
            segs.append((m, i, j, i + 4, end))
            i = j
            continue
        segs.append((m, i, end, i + 4, end))
        i = end
    return segs, None


def jpeg_quality(tables: list[list[int]]) -> int | None:
    if not tables or len(tables[0]) != 64:
        return None
    s = sum(tables[0]) * 100 / sum(STD_LUMA)
    if s <= 0:
        return None
    q = (200 - s) / 2 if s <= 100 else 5000 / s
    return max(1, min(100, round(q)))


def analyze_jpeg(data: bytes) -> dict:
    res = new_result("JPEG")
    segs, eoi = jpeg_segments(data)
    xmp_ext: dict[str, dict] = {}
    icc_parts = []
    app11 = b""
    tables = []
    comments = []
    apps = []
    for m, s, e, ps, pe in segs:
        p = data[ps:pe]
        if 0xE0 <= m <= 0xEF:
            apps.append(f"APP{m - 0xE0}")
        if m == 0xE1 and p.startswith(b"Exif\x00\x00"):
            merge_exif(res, p[6:])
        elif m == 0xE1 and p.startswith(b"http://ns.adobe.com/xap/1.0/\x00"):
            merge_xmp(res, p[29:])
        elif m == 0xE1 and p.startswith(b"http://ns.adobe.com/xmp/extension/\x00"):
            body = p[35:]
            if len(body) > 40:
                guid = body[:32].decode("ascii", "ignore")
                off = struct.unpack(">I", body[36:40])[0]
                xmp_ext.setdefault(guid, {})[off] = body[40:]
        elif m == 0xED:
            ps_res = iptcmod.parse_photoshop(p)
            if ps_res.get("iptc"):
                res["iptc"] = {**res.get("iptc", {}), **ps_res["iptc"]}
            if ps_res.get("miniatura") and "miniatura" not in res:
                res["miniatura"] = ps_res["miniatura"]
        elif m == 0xE2 and p.startswith(b"ICC_PROFILE\x00"):
            icc_parts.append((p[12], p[14:]))
        elif m == 0xE2 and p.startswith(b"MPF\x00"):
            mpf = exifmod.parse_mpf(p[4:])
            if mpf and (mpf.get("imagens") or 0) > 1:
                res["grupos"]["MPF"] = mpf
                res["extras"].append(f"Contém {mpf['imagens']} imagens (principal + extras: "
                                     + ", ".join(sorted({x['tipo'] for x in mpf['entradas'][1:]})) + ")")
        elif m == 0xEB:
            app11 += p
        elif m == 0xE0 and p.startswith(b"JFIF\x00") and len(p) >= 12:
            res["grupos"]["JFIF"] = {"versao": f"{p[5]}.{p[6]:02d}", "densidade": f"{struct.unpack('>H', p[8:10])[0]}x"
                                     f"{struct.unpack('>H', p[10:12])[0]} ({['sem unidade', 'dpi', 'dpcm'][min(p[7], 2)]})"}
        elif m == 0xEE and p.startswith(b"Adobe"):
            res["grupos"]["Adobe"] = {"transformacao": p[11] if len(p) > 11 else None}
        elif m == 0xFE:
            txt = p.decode("utf-8", "ignore").strip("\x00 \r\n")
            if txt:
                comments.append(txt[:500])
        elif m == 0xDB:
            j = 0
            while j < len(p):
                pq = p[j] >> 4
                size = 128 if pq else 64
                vals = list(p[j + 1:j + 1 + size]) if not pq else \
                    list(struct.unpack(">64H", p[j + 1:j + 1 + 128])) if len(p) >= j + 129 else []
                if vals:
                    tables.append(vals)
                j += 1 + size
        elif m in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF) and len(p) >= 6:
            h, w = struct.unpack(">HH", p[1:5])
            res["dimensoes"] = (w, h)
            res["grupos"].setdefault("JPEG", {})["codificacao"] = "progressiva" if m in (0xC2, 0xC6, 0xCA, 0xCE) \
                else "baseline"
            res["grupos"]["JPEG"]["componentes"] = p[5]
    for guid, parts in xmp_ext.items():
        merge_xmp(res, b"".join(parts[k] for k in sorted(parts)))
    if icc_parts:
        icc = parse_icc(b"".join(x[1] for x in sorted(icc_parts)))
        if icc:
            res["grupos"]["ICC"] = icc
    if app11:
        apply_c2pa(res, app11)
    if comments:
        res["texto"]["Comentário JPEG"] = " | ".join(comments)
        for cm in comments:
            if "gd-jpeg" in cm:
                res["extras"].append("Processada pela biblioteca PHP GD (comum em sites que redimensionam fotos)")
            elif "Lavc" in cm or "Lavf" in cm:
                res["extras"].append("Gerada pelo FFmpeg (frame de vídeo ou conversão)")
    q = jpeg_quality(tables)
    if q:
        res["grupos"].setdefault("JPEG", {})["qualidade_estimada"] = q
    res["grupos"].setdefault("JPEG", {})["segmentos"] = ", ".join(dict.fromkeys(apps)) or "nenhum APP"
    if eoi is None:
        res["avisos"].append("arquivo JPEG incompleto (sem marcador de fim)")
    else:
        analyze_trailer(res, data[eoi:], "fim do JPEG")
    if not any(k in res["chave"] for k in ("fabricante", "modelo", "data_original")) and not res.get("xmp"):
        res["extras"].append("Sem EXIF: foto provavelmente enviada por app (WhatsApp, Instagram, Facebook) "
                             "ou já limpa" + (f"; qualidade JPEG ~{q}" if q else ""))
    return res


def strip_jpeg(data: bytes, keep_orientation: bool = True) -> tuple[bytes, list[str]]:
    segs, eoi = jpeg_segments(data)
    orientation = None
    removed = []
    for m, s, e, ps, pe in segs:
        if m == 0xE1 and data[ps:pe].startswith(b"Exif\x00\x00"):
            try:
                orientation = exifmod.parse(data[ps + 6:pe])["chave"].get("orientacao")
            except (ValueError, struct.error, IndexError):
                pass
    out = [b"\xff\xd8"]
    inserted = False
    for m, s, e, ps, pe in segs:
        p = data[ps:pe]
        keep = m in (0xDB, 0xC4, 0xCC, 0xDD, 0xDA, 0xD9) or 0xC0 <= m <= 0xCF \
            or (m == 0xE0 and p.startswith(b"JFIF\x00")) or (m == 0xE2 and p.startswith(b"ICC_PROFILE\x00")) \
            or (m == 0xEE and p.startswith(b"Adobe"))
        if not keep:
            label = {0xE1: "EXIF/XMP", 0xED: "IPTC/Photoshop", 0xEB: "C2PA/JUMBF", 0xFE: "comentário",
                     0xE2: "MPF"}.get(m, f"APP{m - 0xE0}" if 0xE0 <= m <= 0xEF else f"marcador 0x{m:02X}")
            removed.append(label)
            continue
        if not inserted and m != 0xE0 and keep_orientation and orientation and orientation != 1:
            ex = b"Exif\x00\x00" + exifmod.build_orientation_exif(orientation)
            out.append(b"\xff\xe1" + struct.pack(">H", len(ex) + 2) + ex)
            inserted = True
        if not inserted and m != 0xE0:
            inserted = True
        out.append(data[s:e])
    if eoi is None:
        out.append(b"\xff\xd9")
    elif len(data) > eoi and data[eoi:].strip(b"\x00"):
        removed.append(f"{len(data) - eoi} bytes escondidos depois do fim da imagem")
    return b"".join(out), sorted(set(removed), key=removed.index)


# ---------------------------------------------------------------- PNG

PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_KEEP = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"sBIT", b"bKGD",
            b"pHYs", b"acTL", b"fcTL", b"fdAT", b"cICP", b"mDCv", b"cLLi"}


def _inflate(b: bytes, limit: int = 5_000_000) -> bytes:
    try:
        return zlib.decompressobj().decompress(b, limit)
    except zlib.error:
        return b""


def png_chunks(data: bytes):
    if not data.startswith(PNG_SIG):
        raise ValueError("não é PNG")
    pos, n, out = 8, len(data), []
    while pos + 12 <= n:
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        typ = data[pos + 4:pos + 8]
        end = pos + 12 + ln
        if end > n:
            out.append((typ, pos, n, data[pos + 8:n]))
            return out, None
        out.append((typ, pos, end, data[pos + 8:pos + 8 + ln]))
        pos = end
        if typ == b"IEND":
            return out, pos
    return out, None


def _raw_profile(txt: str) -> bytes | None:
    """ImageMagick guarda EXIF/XMP/IPTC como texto hexadecimal ('Raw profile type exif')."""
    parts = txt.strip().split("\n", 2)
    if len(parts) < 3:
        return None
    try:
        return bytes.fromhex(re.sub(r"\s+", "", parts[2]))
    except ValueError:
        return None


def analyze_png(data: bytes) -> dict:
    res = new_result("PNG")
    chunks, end = png_chunks(data)
    names = []
    cabx = b""
    for typ, s, e, body in chunks:
        names.append(typ.decode("latin-1"))
        try:
            if typ == b"IHDR" and len(body) >= 13:
                w, h, depth, ctype, _c, _f, inter = struct.unpack(">IIBBBBB", body[:13])
                res["dimensoes"] = (w, h)
                res["grupos"]["PNG"] = {"profundidade": depth, "tipo_cor": {0: "cinza", 2: "RGB", 3: "paleta",
                                                                             4: "cinza+alfa", 6: "RGBA"}.get(ctype),
                                        "entrelacado": bool(inter)}
            elif typ == b"tEXt":
                k, _, v = body.partition(b"\x00")
                res["texto"][k.decode("latin-1")] = v.decode("latin-1", "ignore")
            elif typ == b"zTXt":
                k, _, rest = body.partition(b"\x00")
                res["texto"][k.decode("latin-1")] = _inflate(rest[1:]).decode("latin-1", "ignore")
            elif typ == b"iTXt":
                k, _, rest = body.partition(b"\x00")
                comp = rest[0] if rest else 0
                rest = rest[2:]
                _lang, _, rest = rest.partition(b"\x00")
                _tk, _, txt = rest.partition(b"\x00")
                if comp:
                    txt = _inflate(txt)
                res["texto"][k.decode("latin-1")] = txt.decode("utf-8", "ignore")
            elif typ == b"eXIf":
                merge_exif(res, body)
            elif typ == b"tIME" and len(body) >= 7:
                y, mo, d, h, mi, sec = struct.unpack(">HBBBBB", body[:7])
                res["chave"]["data_modificacao_png"] = f"{y:04d}-{mo:02d}-{d:02d}T{h:02d}:{mi:02d}:{sec:02d}+00:00"
            elif typ == b"iCCP":
                pname, _, rest = body.partition(b"\x00")
                icc = parse_icc(_inflate(rest[1:])) or {}
                icc["nome"] = pname.decode("latin-1", "ignore")
                res["grupos"]["ICC"] = icc
            elif typ == b"pHYs" and len(body) >= 9:
                x, y, unit = struct.unpack(">IIB", body[:9])
                if unit == 1:
                    res["grupos"].setdefault("PNG", {})["dpi"] = round(x * 0.0254)
            elif typ == b"caBX":
                cabx += body
            elif typ == b"acTL" and len(body) >= 8:
                res["grupos"].setdefault("PNG", {})["animacao_quadros"] = struct.unpack(">I", body[:4])[0]
        except (struct.error, IndexError, ValueError):
            res["avisos"].append(f"bloco {typ.decode('latin-1')} corrompido")
    texts = res["texto"]
    for k in list(texts):
        lk = k.lower()
        if lk == "xml:com.adobe.xmp":
            merge_xmp(res, texts.pop(k).encode("utf-8"))
        elif lk.startswith("raw profile type "):
            raw = _raw_profile(texts.pop(k))
            kind = lk.rsplit(" ", 1)[-1]
            if raw and kind in ("exif", "app1"):
                merge_exif(res, raw[6:] if raw.startswith(b"Exif\x00\x00") else raw)
            elif raw and kind == "xmp":
                merge_xmp(res, raw)
            elif raw and kind == "iptc":
                ps = iptcmod.parse_photoshop(raw)
                res["iptc"] = ps.get("iptc") or iptcmod.parse_iim(raw)
        elif lk in ("date:create", "date:modify", "creation time", "date:timestamp"):
            res["chave"].setdefault({"date:create": "data_criacao_arquivo", "date:modify": "data_modificacao_arquivo",
                                     "creation time": "data_criacao", "date:timestamp": "data_marcacao"}[lk],
                                    texts[k])
        elif lk in ("software", "author", "title", "description", "copyright", "source", "comment"):
            pass
    for k, label in (("Software", "software"), ("Author", "autor"), ("Title", "titulo"),
                     ("Description", "descricao"), ("Copyright", "copyright")):
        if texts.get(k):
            res["chave"].setdefault(label, texts[k][:300])
    ai_from_text(res, texts)
    for k in list(texts):
        if len(texts[k]) > 3000:
            texts[k] = texts[k][:3000] + f"... (+{len(texts[k]) - 3000} caracteres)"
    if cabx:
        apply_c2pa(res, cabx)
    res["grupos"].setdefault("PNG", {})["blocos"] = ", ".join(dict.fromkeys(names))
    if end is None:
        res["avisos"].append("PNG incompleto (sem bloco IEND)")
    else:
        analyze_trailer(res, data[end:], "fim do PNG")
    return res


def strip_png(data: bytes) -> tuple[bytes, list[str]]:
    chunks, end = png_chunks(data)
    out, removed = [PNG_SIG], []
    for typ, s, e, body in chunks:
        if typ in PNG_KEEP or (typ[:1].isupper() and typ not in (b"eXIf",)):
            out.append(data[s:e])
        else:
            removed.append(typ.decode("latin-1"))
    if end is not None and data[end:].strip(b"\x00"):
        removed.append(f"{len(data) - end} bytes escondidos depois do fim")
    return b"".join(out), list(dict.fromkeys(removed))


# ---------------------------------------------------------------- WebP

def webp_chunks(data: bytes):
    if data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise ValueError("não é WebP")
    pos, n, out = 12, min(len(data), 8 + struct.unpack("<I", data[4:8])[0]), []
    while pos + 8 <= n:
        fourcc = data[pos:pos + 4]
        size = struct.unpack("<I", data[pos + 4:pos + 8])[0]
        end = pos + 8 + size + (size & 1)
        out.append((fourcc, pos, min(end, len(data)), data[pos + 8:pos + 8 + size]))
        pos = end
    return out, pos


def analyze_webp(data: bytes) -> dict:
    res = new_result("WebP")
    chunks, end = webp_chunks(data)
    names = []
    for fourcc, s, e, body in chunks:
        names.append(fourcc.decode("latin-1").strip())
        try:
            if fourcc == b"VP8X" and len(body) >= 10:
                flags = body[0]
                w = int.from_bytes(body[4:7], "little") + 1
                h = int.from_bytes(body[7:10], "little") + 1
                res["dimensoes"] = (w, h)
                res["grupos"]["WebP"] = {"animada": bool(flags & 2), "transparencia": bool(flags & 16)}
            elif fourcc == b"VP8 " and len(body) >= 10 and "dimensoes" not in res:
                w, h = struct.unpack("<HH", body[6:10])
                res["dimensoes"] = (w & 0x3FFF, h & 0x3FFF)
                res["grupos"].setdefault("WebP", {})["compressao"] = "com perdas (VP8)"
            elif fourcc == b"VP8L" and len(body) >= 5 and "dimensoes" not in res:
                b = int.from_bytes(body[1:5], "little")
                res["dimensoes"] = ((b & 0x3FFF) + 1, ((b >> 14) & 0x3FFF) + 1)
                res["grupos"].setdefault("WebP", {})["compressao"] = "sem perdas (VP8L)"
            elif fourcc == b"EXIF":
                merge_exif(res, body[6:] if body.startswith(b"Exif\x00\x00") else body)
            elif fourcc == b"XMP ":
                merge_xmp(res, body)
            elif fourcc == b"ICCP":
                icc = parse_icc(body)
                if icc:
                    res["grupos"]["ICC"] = icc
            elif fourcc == b"ANIM":
                res["grupos"].setdefault("WebP", {})["animada"] = True
        except (struct.error, IndexError):
            res["avisos"].append(f"bloco {fourcc!r} corrompido")
    res["grupos"].setdefault("WebP", {})["blocos"] = ", ".join(dict.fromkeys(names))
    analyze_trailer(res, data[end:], "fim do WebP")
    return res


def strip_webp(data: bytes, keep_orientation: bool = True) -> tuple[bytes, list[str]]:
    chunks, end = webp_chunks(data)
    orientation = None
    for fourcc, s, e, body in chunks:
        if fourcc == b"EXIF":
            try:
                orientation = exifmod.parse(body[6:] if body.startswith(b"Exif\x00\x00") else body)["chave"].get(
                    "orientacao")
            except (ValueError, struct.error, IndexError):
                pass
    keep_exif = keep_orientation and orientation and orientation != 1
    parts, removed = [], []
    for fourcc, s, e, body in chunks:
        if fourcc in (b"EXIF", b"XMP "):
            removed.append("EXIF" if fourcc == b"EXIF" else "XMP")
            continue
        if fourcc == b"VP8X" and len(body) >= 10:
            flags = body[0] & ~0x04 & ~0x08
            if keep_exif:
                flags |= 0x08
            body = bytes([flags]) + body[1:]
            parts.append(b"VP8X" + struct.pack("<I", len(body)) + body + (b"\x00" if len(body) & 1 else b""))
            continue
        parts.append(data[s:e])
    if keep_exif:
        ex = exifmod.build_orientation_exif(orientation)
        parts.append(b"EXIF" + struct.pack("<I", len(ex)) + ex + (b"\x00" if len(ex) & 1 else b""))
    body = b"WEBP" + b"".join(parts)
    if len(data) > end and data[end:].strip(b"\x00"):
        removed.append(f"{len(data) - end} bytes escondidos depois do fim")
    return b"RIFF" + struct.pack("<I", len(body)) + body, removed


# ---------------------------------------------------------------- GIF

def analyze_gif(data: bytes) -> dict:
    res = new_result("GIF")
    if data[:6] not in (b"GIF87a", b"GIF89a"):
        raise ValueError("não é GIF")
    w, h, flags = struct.unpack("<HHB", data[6:11])
    res["dimensoes"] = (w, h)
    pos = 13 + (3 * (2 ** ((flags & 7) + 1)) if flags & 0x80 else 0)
    frames, comments, apps = 0, [], []
    n = len(data)

    def subblocks(p):
        buf = bytearray()
        while p < n:
            ln = data[p]
            p += 1
            if ln == 0:
                break
            buf += data[p:p + ln]
            p += ln
        return bytes(buf), p
    end = None
    while pos < n:
        b = data[pos]
        if b == 0x3B:
            end = pos + 1
            break
        if b == 0x21 and pos + 1 < n:
            label = data[pos + 1]
            if label == 0xFF and pos + 14 <= n:
                ident = data[pos + 3:pos + 14]
                apps.append(ident.decode("latin-1", "ignore"))
                body, pos = subblocks(pos + 14)
                if ident.startswith(b"XMP Data"):
                    merge_xmp(res, body)
            else:
                body, pos = subblocks(pos + 2)
                if label == 0xFE:
                    comments.append(body.decode("utf-8", "ignore")[:500])
        elif b == 0x2C and pos + 10 <= n:
            frames += 1
            fl = data[pos + 9]
            pos += 10 + (3 * (2 ** ((fl & 7) + 1)) if fl & 0x80 else 0)
            _body, pos = subblocks(pos + 1)
        else:
            break
    res["grupos"]["GIF"] = {"versao": data[3:6].decode(), "quadros": frames, "extensoes": sorted(set(apps)) or None}
    if comments:
        res["texto"]["Comentário GIF"] = " | ".join(comments)
        res["chave"].setdefault("software", comments[0][:200])
    if end is not None:
        analyze_trailer(res, data[end:], "fim do GIF")
    return res

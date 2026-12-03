"""Metadados de qualquer arquivo: fotos, vídeos, áudio, documentos, e-mails, atalhos e executáveis.

analyze(caminho) -> dict com tudo que foi encontrado + "resumo" (quem, aparelho, quando, onde).
strip(caminho, saida) -> lista do que foi removido (limpeza sem perder qualidade)."""
from __future__ import annotations

import hashlib
import os
import re
import struct
import zipfile
from datetime import datetime, timezone

from . import audio, bmff, detect, docs, images, other
from . import xmp as xmpmod

READ_LIMIT = 250 * 1024 * 1024
BMFF_TYPES = {"mp4", "mov", "heic", "avif", "m4a", "3gp", "cr3"}
ZIP_TYPES = {"ooxml", "odf", "zip", "apk", "jar", "epub", "kmz"}
STRIP_SUPPORT = {"jpeg", "png", "webp", "pdf", "ooxml", "odf", "rtf", "mp3", "flac", "wav"} | BMFF_TYPES


def hashes(path: str) -> dict:
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            for x in h.values():
                x.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone().isoformat(timespec="seconds")


def analyze(path: str) -> dict:
    size = os.path.getsize(path)
    tipo = detect.sniff(path)
    t = tipo["tipo"]
    try:
        if t in BMFF_TYPES:
            res = bmff.analyze(path, size)
        elif t == "sqlite":
            res = images.new_result("SQLite")
            other.analyze_sqlite(path, res)
        elif t in ZIP_TYPES:
            res = images.new_result("ZIP")
            docs.analyze_zip(path, res)
        elif size > READ_LIMIT:
            res = images.new_result(tipo["descricao"])
            res["avisos"].append(f"arquivo muito grande ({size // 1048576} MB): só o tipo foi identificado")
        else:
            with open(path, "rb") as f:
                data = f.read()
            res = _analyze_bytes(t, data, path)
    except (ValueError, struct.error, IndexError, KeyError, zipfile.BadZipFile, EOFError, UnicodeError,
            OverflowError, RecursionError, MemoryError) as e:
        res = images.new_result(tipo.get("descricao") or "?")
        res["avisos"].append(f"arquivo corrompido ou formato inesperado ({e.__class__.__name__}: {str(e)[:150]})")
    st = os.stat(path)
    res["arquivo"] = {"nome": os.path.basename(path), "caminho": os.path.abspath(path), "tamanho": size,
                      "tipo_real": tipo["descricao"], "tipo": t, "extensao": tipo["extensao"],
                      "extensao_confere": tipo["extensao_confere"], "modificado_no_aparelho": _iso(st.st_mtime)}
    if tipo.get("marca_ftyp"):
        res["arquivo"]["marca"] = tipo["marca_ftyp"]
    if tipo.get("aviso"):
        res["avisos"].insert(0, tipo["aviso"])
    pista = detect.filename_clues(path)
    if pista:
        res["pista_nome"] = pista
    _thumb_check(res)
    res["limpeza_suportada"] = t in STRIP_SUPPORT
    res["resumo"] = resumo(res)
    return res


def _analyze_bytes(t: str, data: bytes, path: str) -> dict:
    ext = os.path.splitext(path)[1].lower()
    if t == "jpeg":
        return images.analyze_jpeg(data)
    if t == "png":
        return images.analyze_png(data)
    if t == "webp":
        return images.analyze_webp(data)
    if t == "gif":
        return images.analyze_gif(data)
    res = images.new_result(t.upper())
    if t == "tiff":
        res["formato"] = "TIFF / RAW"
        images.merge_exif(res, data)
    elif t == "psd":
        res["formato"] = "Photoshop (PSD)"
        cm = struct.unpack(">I", data[26:30])[0]
        rs = 30 + cm
        ln = struct.unpack(">I", data[rs:rs + 4])[0]
        from . import iptc as iptcmod
        ps = iptcmod.parse_photoshop(data[rs + 4:rs + 4 + ln])
        if ps.get("exif_bytes"):
            images.merge_exif(res, ps["exif_bytes"])
        if ps.get("xmp_bytes"):
            images.merge_xmp(res, ps["xmp_bytes"])
        if ps.get("iptc"):
            res["iptc"] = ps["iptc"]
        if ps.get("miniatura"):
            res["miniatura"] = ps["miniatura"]
    elif t == "pdf":
        docs.analyze_pdf(path, data, res)
    elif t == "ole":
        docs.analyze_ole(data, res)
    elif t == "rtf":
        docs.analyze_rtf(data, res)
    elif t == "eml" or (t == "texto" and ext in (".eml", ".mht")):
        docs.analyze_eml(data, res)
    elif t == "mp3":
        return audio.analyze_mp3(data)
    elif t == "flac":
        return audio.analyze_flac(data)
    elif t == "ogg":
        return audio.analyze_ogg(data)
    elif t == "wav":
        return audio.analyze_wav(data)
    elif t == "svg":
        other.analyze_svg(data, res)
    elif t == "html":
        other.analyze_html(data, res)
    elif t == "exe":
        other.analyze_pe(data, res)
    elif t == "lnk":
        other.analyze_lnk(data, res)
    elif t == "texto":
        res["formato"] = "Texto"
        other.analyze_text(data, res)
    else:
        res["formato"] = t.upper()
        pkt = xmpmod.extract_packet(data)
        if pkt:
            images.merge_xmp(res, pkt)
        strings = " ".join(x.decode("latin-1") for x in re.findall(rb"[\x20-\x7e]{6,}", data[:30_000_000]))
        found = other.iocs(strings, limit=40)
        found = {k: v for k, v in found.items() if k in ("links", "emails", "ipv4", "telegram", "bitcoin", "ethereum")}
        if found:
            res["indicadores"] = found
    return res


def _thumb_check(res: dict) -> None:
    th = res.get("miniatura")
    dims = res.get("dimensoes")
    if not th or not dims or th[:2] != b"\xff\xd8":
        return
    try:
        segs, _ = images.jpeg_segments(th)
    except (ValueError, struct.error, IndexError):
        return
    for m, s, e, ps, pe in segs:
        if m in (0xC0, 0xC1, 0xC2) and pe - ps >= 5:
            h, w = struct.unpack(">HH", th[ps + 1:ps + 5])
            if not (w and h and dims[0] and dims[1]):
                return
            r1, r2 = dims[0] / dims[1], w / h

            def close(a: float, b: float) -> bool:
                return abs(a - b) / max(a, b) <= 0.08
            if not close(r1, r2) and not close(r1, 1 / r2) and (w, h) not in ((160, 120), (120, 160)):
                res["avisos"].append(f"a MINIATURA embutida ({w}x{h}) tem proporção diferente da foto "
                                     f"({dims[0]}x{dims[1]}): possível corte/edição — a miniatura pode mostrar "
                                     "a versão ORIGINAL (salve a miniatura para ver)")
            res.setdefault("grupos", {}).setdefault("Miniatura", {})["dimensoes"] = f"{w}x{h}"
            return


def motion_video(path: str, res: dict) -> bytes | None:
    """Extrai o vídeo escondido de Motion Photo / foto em movimento (Google, Samsung, Xiaomi...)."""
    size = res.get("arquivo", {}).get("tamanho") or os.path.getsize(path)
    for item in res.get("oculto", []):
        off = item.get("video_offset")
        if off is None:
            continue
        start = size - item["bytes"] + off
        with open(path, "rb") as f:
            f.seek(start)
            data = f.read()
        p = 0
        while p + 8 <= len(data):
            bsize = struct.unpack(">I", data[p:p + 4])[0]
            typ = data[p + 4:p + 8]
            if bsize == 1 and p + 16 <= len(data):
                bsize = struct.unpack(">Q", data[p + 8:p + 16])[0]
            if bsize < 8 or not all(32 <= c < 127 or c == 0xA9 for c in typ) or p + bsize > len(data):
                break
            p += bsize
        return data[:p] if p else None
    return None


# ---------------------------------------------------------------- resumo

QUEM = [("autor", "Autor"), ("autores", "Autores"), ("ultimo_a_salvar", "Último a salvar"),
        ("usuario_que_salvou", "Usuário que salvou"), ("dono_camera", "Dono da câmera"), ("fotografo", "Fotógrafo"),
        ("autor_windows", "Autor (Windows)"), ("artista", "Artista"), ("copyright", "Copyright"),
        ("credito", "Crédito"), ("empresa", "Empresa"), ("gerente", "Gerente"), ("impresso_por", "Impresso por"),
        ("contato_autor", "Contato do autor"), ("contato", "Contato"), ("pessoas_marcadas", "Pessoas marcadas"),
        ("computador_origem", "PC de origem"), ("mac_computador_origem", "MAC do PC de origem"),
        ("dono_arquivo", "Dono do arquivo"), ("codificado_por", "Codificado por"), ("editor", "Editor"),
        ("compartilhamento_rede", "Pasta de rede")]
APARELHO = [("fabricante", "Fabricante"), ("modelo", "Modelo"), ("serie_camera", "Nº série câmera"),
            ("serie_lente", "Nº série lente"), ("lente", "Lente"), ("firmware", "Firmware"), ("android", "Android"),
            ("computador", "Computador"), ("software", "Programa"), ("programa", "Programa"),
            ("software_edicao", "Editado com"), ("software_raw", "Revelado com"), ("produtor", "Gerado por"),
            ("versao_software", "Versão programa"), ("impressora", "Impressora"), ("codificador", "Codificador"),
            ("produto", "Produto"), ("caminho_pdb", "Caminho compilação"), ("caminho_alvo", "Alvo do atalho"),
            ("argumentos", "Argumentos"), ("modelo_documento", "Modelo do doc.")]
QUANDO = [("data_original", "Foto tirada em"), ("data_criacao_local", "Gravado (hora local)"),
          ("data_criacao_video", "Vídeo gravado em"),
          ("data_digitalizacao", "Digitalizada em"), ("data_gravacao", "Gravado em"), ("data_criacao", "Criado em"),
          ("data_modificacao", "Modificado em"), ("data_modificacao_video", "Vídeo modificado"),
          ("ultima_impressao", "Última impressão"), ("data_compilacao", "Compilado em"),
          ("data_samsung_utc", "Data Samsung (UTC)"), ("data", "Data"), ("fuso_original", "Fuso horário"),
          ("tempo_edicao", "Tempo de edição"), ("tempo_edicao_min", "Edição (minutos)"),
          ("data_criacao_alvo", "Alvo criado em")]
TEXTOS = [("titulo", "Título"), ("titulo_windows", "Título (Windows)"), ("assunto", "Assunto"),
          ("assunto_windows", "Assunto (Windows)"), ("descricao", "Descrição"), ("legenda", "Legenda"),
          ("comentario", "Comentário"), ("comentarios", "Comentários"), ("palavras_chave", "Palavras-chave"),
          ("palavras_windows", "Palavras (Windows)")]
ONDE = [("local", "Local"), ("sublocal", "Sublocal"), ("cidade", "Cidade"), ("estado", "Estado"), ("pais", "País"),
        ("codigo_pais", "Código do país")]


def _fmt(v) -> str:
    if isinstance(v, (list, tuple)):
        return ", ".join(_fmt(x) for x in v if x not in (None, ""))
    if isinstance(v, dict):
        return "; ".join(f"{k}: {_fmt(x)}" for k, x in v.items() if x not in (None, ""))
    return str(v)


def resumo(res: dict) -> dict:
    sources = [res.get("chave") or {}, res.get("xmp_chave") or {}, res.get("iptc") or {}]

    def pick(rows):
        out, seen = [], set()
        for key, label in rows:
            for src in sources:
                v = src.get(key)
                if v not in (None, "", [], {}):
                    txt = _fmt(v).strip()
                    if txt and (label, txt.lower()) not in seen and len(txt) < 2000:
                        seen.add((label, txt.lower()))
                        out.append([label, txt])
                    break
        return out
    quem = pick(QUEM)
    if res.get("usuarios_windows"):
        quem.append(["Usuários Windows", ", ".join(res["usuarios_windows"])])
    if res.get("autores_internos"):
        quem.append(["Comentou/revisou", ", ".join(res["autores_internos"])])
    em = res.get("email") or {}
    for key, label in (("remetente", "Remetente"), ("email_remetente", "E-mail remetente"),
                       ("responder_para", "Responder para"), ("ip_origem_provavel", "IP de origem")):
        if em.get(key):
            quem.append([label, str(em[key])])
    aparelho = pick(APARELHO)
    quando = pick(QUANDO)
    gps = None
    for src in sources[:2]:
        g = src.get("gps")
        if isinstance(g, dict) and g.get("lat") is not None:
            gps = g
            break
    if gps and gps.get("data_utc"):
        quando.append(["Hora do GPS (UTC)", gps["data_utc"]])
    pista = res.get("pista_nome") or {}
    if pista.get("origem"):
        aparelho.append(["Origem (pelo nome)", pista["origem"]])
    if pista.get("data"):
        quando.append(["Data no nome", pista["data"]])
    if em.get("data"):
        quando.append(["E-mail enviado em", em["data"]])
    onde = pick(ONDE)
    textos = [[lbl, v if len(v) <= 300 else v[:297] + "..."] for lbl, v in pick(TEXTOS)]
    if res.get("caminhos_locais"):
        onde.append(["Caminhos locais/rede", ", ".join(res["caminhos_locais"][:5])])
    # nível de exposição de privacidade
    motivos = []
    if gps:
        motivos.append("localização GPS exata")
    if any(lbl in ("Nº série câmera", "Nº série lente") for lbl, _ in aparelho):
        motivos.append("número de série do aparelho")
    if quem:
        motivos.append("nomes/usuários de pessoas")
    if any(lbl in ("Fabricante", "Modelo") for lbl, _ in aparelho):
        motivos.append("modelo do aparelho")
    if quando:
        motivos.append("datas")
    if onde:
        motivos.append("local por texto")
    if textos:
        motivos.append("textos livres (título/comentário)")
    pessoal = [q for q in quem if q[0] not in ("Artista", "Copyright", "Crédito", "Codificado por")]
    if quem and not pessoal:
        motivos.remove("nomes/usuários de pessoas")
        motivos.append("créditos/artista")
    nivel = "alto" if (gps or any("série" in m for m in motivos) or pessoal) else "médio" if motivos else "baixo"
    return {"quem": quem, "aparelho": aparelho, "quando": quando, "onde": onde, "textos": textos, "gps": gps,
            "privacidade": {"nivel": nivel, "motivos": motivos}}


# ---------------------------------------------------------------- limpeza

def strip(path: str, out_path: str, res: dict | None = None) -> list[str]:
    """Cria uma cópia limpa. Lança ValueError se o formato não tiver limpeza suportada."""
    t = detect.sniff(path)["tipo"]
    if t in BMFF_TYPES:
        size = os.path.getsize(path)
        info = res if res and res.get("_limpar") else bmff.analyze(path, size)
        return bmff.strip(path, out_path, info) or ["nada relevante encontrado"]
    if t == "pdf":
        return docs.strip_pdf(path, out_path)
    if t in ("ooxml", "odf"):
        return docs.strip_zip(path, out_path)
    if t == "rtf":
        return docs.strip_rtf(path, out_path)
    fns = {"jpeg": images.strip_jpeg, "png": images.strip_png, "webp": images.strip_webp, "mp3": audio.strip_mp3,
           "flac": audio.strip_flac, "wav": audio.strip_wav}
    if t not in fns:
        raise ValueError("limpeza ainda não suportada para este tipo de arquivo "
                         "(dica: converta para JPG/PNG/PDF e limpe a cópia)")
    with open(path, "rb") as f:
        data = f.read()
    new, removed = fns[t](data)
    with open(out_path, "wb") as f:
        f.write(new)
    return removed or ["nada relevante encontrado"]

"""Metadados de arquivos: o que uma foto, vídeo, áudio ou documento revela (GPS, aparelho, autor, datas,
edição por IA, conteúdo escondido) + limpeza antes de compartilhar."""
from __future__ import annotations

import os
import re
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

from .. import meta
from ..core import net, paths, report, termux, ui
from ..core.config import cfg
from ..core.util import fmt_bytes, fmt_date, slug

TOOL = "metadados"
MAX_DOWNLOAD = 60 * 1024 * 1024
MEDIA_EXT = {".jpg", ".jpeg", ".png", ".webp", ".heic", ".heif", ".avif", ".gif", ".tif", ".tiff", ".dng", ".mp4",
             ".mov", ".3gp", ".m4a", ".mp3", ".opus", ".ogg", ".wav", ".flac", ".aac", ".amr", ".pdf", ".doc", ".docx",
             ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".odp", ".rtf", ".eml", ".msg", ".lnk", ".exe", ".apk",
             ".zip", ".svg", ".html", ".htm", ".txt", ".psd", ".db", ".sqlite"}


# ---------------------------------------------------------------- escolha do arquivo

def _candidate_dirs() -> list[Path]:
    h = Path.home()
    shared = h / "storage" / "shared"
    dirs = [h / "storage" / "dcim" / "Camera", shared / "DCIM" / "Camera", shared / "DCIM" / "Screenshots",
            shared / "Pictures" / "Screenshots", shared / "Pictures", shared / "Download", h / "storage" / "downloads",
            shared / "Android" / "media" / "com.whatsapp" / "WhatsApp" / "Media" / "WhatsApp Images",
            shared / "Android" / "media" / "com.whatsapp" / "WhatsApp" / "Media" / "WhatsApp Documents",
            shared / "Android" / "media" / "com.whatsapp" / "WhatsApp" / "Media" / "WhatsApp Video",
            shared / "WhatsApp" / "Media" / "WhatsApp Images", shared / "WhatsApp" / "Media" / "WhatsApp Documents",
            shared / "Telegram" / "Telegram Images", shared / "Telegram" / "Telegram Documents",
            shared / "Pictures" / "Telegram", shared / "Download" / "Telegram",
            h / "Downloads", h / "Imagens", h / "Pictures", h / "Documentos", h / "Documents", Path.cwd()]
    seen, out = set(), []
    for d in dirs:
        try:
            r = d.resolve()
            if r.is_dir() and r not in seen:
                seen.add(r)
                out.append(d)
        except OSError:
            continue
    return out


def recentes(limit: int = 15) -> list[Path]:
    files = []
    for d in _candidate_dirs():
        try:
            with os.scandir(d) as it:
                for e in it:
                    if e.is_file() and os.path.splitext(e.name)[1].lower() in MEDIA_EXT and not e.name.startswith("."):
                        files.append((e.stat().st_mtime, Path(e.path)))
        except OSError:
            continue
    files.sort(key=lambda x: x[0], reverse=True)
    out, seen = [], set()
    for _, p in files:
        if p.name not in seen:
            seen.add(p.name)
            out.append(p)
        if len(out) >= limit:
            break
    return out


def baixar(url: str) -> Path:
    """Baixa um arquivo (link direto) para analisar. Os metadados do arquivo original são preservados."""
    paths.ensure_dirs()
    dest_dir = paths.CACHE_DIR / "downloads"
    dest_dir.mkdir(parents=True, exist_ok=True)
    r = net.get(url, kind="scan", ua="browser", timeout=40, stream=True)
    if r.status_code != 200:
        r.close()
        raise RuntimeError(f"o site respondeu HTTP {r.status_code}")
    ctype = r.headers.get("content-type", "")
    if "text/html" in ctype:
        body = net.read_limited(r, 2_000_000)
        html = net.decode_body(body, r)
        m = re.search(r'<meta[^>]+property=["\']og:image["\'][^>]*content=["\']([^"\']+)', html, re.I) or \
            re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]*property=["\']og:image["\']', html, re.I)
        if m:
            raise RuntimeError("o link é uma PÁGINA, não um arquivo. Imagem principal da página: "
                               f"{m.group(1)}  (use esse link; redes sociais costumam apagar os metadados)")
        raise RuntimeError("o link é uma página da web, não um arquivo (use o link direto da imagem/arquivo)")
    data = net.read_limited(r, MAX_DOWNLOAD)
    if len(data) >= MAX_DOWNLOAD:
        raise RuntimeError(f"arquivo maior que {MAX_DOWNLOAD // 1048576} MB")
    name = os.path.basename(unquote(urlparse(r.url).path)) or "arquivo"
    name = re.sub(r"[^\w.\-]+", "_", name)[-80:] or "arquivo"
    dest = dest_dir / f"{int(time.time())}_{name}"
    dest.write_bytes(data)
    return dest


def escolher_arquivo() -> tuple[str, str | None] | None:
    c = ui.console
    rec = recentes()
    opts = []
    if rec:
        ui.info(c, "Arquivos recentes encontrados no aparelho:")
        for i, p in enumerate(rec, 1):
            try:
                st = p.stat()
                extra = f"{fmt_bytes(st.st_size)} · {datetime.fromtimestamp(st.st_mtime):%d/%m/%Y %H:%M}"
            except OSError:
                extra = ""
            ui.bullet(c, f"{p.name}  ", mark=f"[{i}]", mark_style="chave")
            ui.dim(c, f"      {p.parent}  {extra}")
            opts.append(str(i))
    elif termux.is_termux() and not (Path.home() / "storage").exists():
        ui.warn(c, "Sem acesso aos arquivos do celular. Rode 'termux-setup-storage' e permita o acesso.")
    ans = ui.ask("Número da lista, caminho do arquivo ou link (http...)")
    ans = ans.strip().strip('"').strip("'")
    if ans in opts:
        return str(rec[int(ans) - 1]), None
    if re.match(r"^https?://", ans, re.I):
        with ui.spinner("Baixando arquivo..."):
            p = baixar(ans)
        ui.ok(c, f"Baixado: {p.name} ({fmt_bytes(p.stat().st_size)})")
        return str(p), ans
    p = Path(os.path.expanduser(ans))
    if not p.exists():
        for d in _candidate_dirs():
            if (d / ans).exists():
                p = d / ans
                break
    if not p.is_file():
        raise RuntimeError("arquivo não encontrado")
    return str(p), None


# ---------------------------------------------------------------- coleta e enriquecimento

def coletar(path: str, url: str | None = None) -> dict:
    d = meta.analyze(path)
    d["hashes"] = meta.hashes(path)
    if url:
        d["arquivo"]["url_origem"] = url
    gps = d["resumo"].get("gps")
    if gps:
        lat, lon = gps["lat"], gps["lon"]
        d["mapas"] = {"Google Maps": f"https://www.google.com/maps?q={lat},{lon}",
                      "OpenStreetMap": f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=18/{lat}/{lon}",
                      "Street View": f"https://www.google.com/maps/@?api=1&map_action=pano&viewpoint={lat},{lon}"}
    if d["arquivo"]["tipo"] in ("jpeg", "png", "webp", "heic", "avif", "gif", "tiff"):
        d["busca_reversa"] = reverse_links(url)
    th = d.get("miniatura")
    if isinstance(th, (bytes, bytearray)):
        d["_miniatura_bytes"] = bytes(th)
        d["miniatura"] = f"{len(th)} bytes"
    d.pop("_limpar_cache", None)
    d["_resumo"] = _one_line(d)
    return d


def reverse_links(url: str | None) -> dict:
    if url:
        u = quote(url, safe="")
        return {"Google Lens": f"https://lens.google.com/uploadbyurl?url={u}",
                "Yandex": f"https://yandex.com/images/search?rpt=imageview&url={u}",
                "Bing": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{u}",
                "TinEye": f"https://tineye.com/search?url={u}"}
    return {"Google Lens (enviar foto)": "https://lens.google.com/",
            "Yandex Imagens (melhor p/ rostos e lugares)": "https://yandex.com/images/",
            "TinEye (cópias e versão mais antiga)": "https://tineye.com/",
            "Bing Visual Search": "https://www.bing.com/visualsearch"}


def endereco(lat: float, lon: float) -> str | None:
    try:
        j = net.get_json(f"https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat={lat}&lon={lon}&zoom=18"
                         "&accept-language=pt-BR", timeout=15)
    except net.NetError:
        return None
    return (j or {}).get("display_name")


def vt_hash(sha256: str) -> dict:
    from .ip import virustotal
    r = None
    if cfg.api_key("virustotal"):
        try:
            r = virustotal("files", sha256)
        except net.NetError as e:
            r = {"erro": str(e)}
    out = {"link": f"https://www.virustotal.com/gui/file/{sha256}"}
    if r:
        out.update(r)
    return out


def _one_line(d: dict) -> str:
    r = d["resumo"]
    bits = [d.get("formato") or d["arquivo"]["tipo_real"]]
    if r.get("gps"):
        bits.append(f"GPS {r['gps']['lat']:.5f},{r['gps']['lon']:.5f}")
    for lbl, v in r["aparelho"][:2]:
        bits.append(v)
    for lbl, v in r["quem"][:1]:
        bits.append(f"{lbl}: {v}")
    if d.get("avisos"):
        bits.append(f"{len(d['avisos'])} alerta(s)")
    return " · ".join(bits)[:200]


# ---------------------------------------------------------------- exibição

def _fmt_any(v) -> str:
    if isinstance(v, dict):
        return "; ".join(f"{k}: {_fmt_any(x)}" for k, x in v.items() if x not in (None, "", [], {}))
    if isinstance(v, (list, tuple)):
        return ", ".join(_fmt_any(x) for x in v if x not in (None, ""))
    return str(v)


def _quando(v) -> str:
    s = str(v)
    m = re.match(r"^(\d{4})[-:](\d{2})[-:](\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?$", s)
    if not m:
        return s
    y, mo, dd, h, mi, se, tz = m.groups()
    out = f"{dd}/{mo}/{y} {h}:{mi}" + (f":{se}" if se else "")
    if tz in ("Z", "+00:00", "+0000"):
        out += " (UTC)"
    elif tz:
        out += f" (fuso {tz})"
    elif s[4] == ":":
        out += " (hora do aparelho)"
    return out


def exibir(d: dict, c=ui.console, completo: bool | None = None) -> None:
    if completo is None:
        completo = bool(d.get("_completo"))
    a = d["arquivo"]
    r = d["resumo"]
    ui.section(c, f"Arquivo: {a['nome']}")
    tipo = a["tipo_real"] + ("" if a["extensao_confere"] else f"  (extensão .{a['extensao']} NÃO confere)")
    ui.kv(c, [("Tipo real", tipo), ("Formato", d.get("formato")), ("Tamanho", fmt_bytes(a["tamanho"])),
              ("Dimensões", "x".join(map(str, d["dimensoes"])) if d.get("dimensoes") else None),
              ("Salvo no aparelho", fmt_date(a.get("modificado_no_aparelho"), with_time=True)),
              ("Origem (link)", a.get("url_origem")),
              ("SHA-256", d.get("hashes", {}).get("sha256")), ("MD5", d.get("hashes", {}).get("md5"))])
    for w in d.get("avisos", []):
        ui.err(c, w)
    priv = r["privacidade"]
    c.print(ui.T("Exposição de dados: ", "bold"), ui.risk_badge(priv["nivel"]),
            ui.T("  " + (", ".join(priv["motivos"]) or "nenhum dado pessoal encontrado"), "dim"))
    if r["quem"]:
        ui.section(c, "Quem (pessoas, usuários, empresa)")
        ui.kv(c, r["quem"])
    if r["aparelho"]:
        ui.section(c, "Aparelho e programas")
        ui.kv(c, r["aparelho"])
    cam = (d.get("chave") or {}).get("camera")
    if cam:
        ui.kv(c, [("Câmera", _fmt_any({k: v for k, v in cam.items() if k != "makernote"}))])
    if r["quando"]:
        ui.section(c, "Quando")
        ui.kv(c, [(lbl, _quando(v)) for lbl, v in r["quando"]])
        if d.get("pista_nome", {}).get("observacao"):
            ui.dim(c, "  " + d["pista_nome"]["observacao"])
    if r.get("gps") or r["onde"]:
        ui.section(c, "Onde")
        g = r.get("gps") or {}
        if g:
            ui.kv(c, [("Coordenadas", f"{g['lat']:.6f}, {g['lon']:.6f}"), ("Fonte", g.get("fonte")),
                      ("Altitude", f"{g['altitude_m']} m" if g.get("altitude_m") not in (None, 0, 0.0) else None),
                      ("Direção da câmera", f"{g['direcao_graus']}°" if g.get("direcao_graus") is not None else None),
                      ("Precisão", f"{g['precisao_m']} m" if g.get("precisao_m") is not None else None),
                      ("Velocidade", g.get("velocidade")), ("Método", g.get("metodo")),
                      ("Endereço aproximado", d.get("endereco"))])
        if r["onde"]:
            ui.kv(c, r["onde"])
        for name, url in (d.get("mapas") or {}).items():
            ui.link_line(c, name, url)
    if r.get("textos"):
        ui.section(c, "Textos gravados no arquivo")
        ui.kv(c, r["textos"])
    if d.get("pista_nome") and d["pista_nome"].get("app_na_tela"):
        ui.kv(c, [("App na captura", d["pista_nome"]["app_na_tela"])])
    em = d.get("email")
    if em:
        ui.section(c, "E-mail")
        ui.kv(c, [(k.replace("_", " ").capitalize(), _fmt_any(em[k])) for k in
                  ("assunto", "remetente", "email_remetente", "responder_para", "retorno", "para", "destinatarios",
                   "cc", "data", "data_envio", "programa", "ip_origem_declarado", "ip_origem_provavel", "id_mensagem")
                  if em.get(k)])
        if em.get("autenticacao"):
            ui.kv(c, [("Autenticação", ", ".join(f"{k.upper()}={v or '?'}" for k, v in em["autenticacao"].items()))])
        for h in em.get("caminho", [])[:12]:
            ui.bullet(c, f"{h.get('de') or '?'} → {h.get('por') or '?'}  {', '.join(h.get('ips') or [])}  "
                         f"{h.get('data') or ''}", mark="↳")
        if em.get("anexos"):
            ui.kv(c, [("Anexos", ", ".join(em["anexos"]))])
    if d.get("ia") or d.get("geracao_ia"):
        ui.section(c, "Inteligência artificial / edição")
        for x in dict.fromkeys(d.get("ia", [])):
            ui.warn(c, x)
        if d.get("geracao_ia"):
            ui.kv(c, [(k, _fmt_any(v)) for k, v in d["geracao_ia"].items()])
    hist = (d.get("xmp_chave") or {}).get("historico")
    if hist:
        ui.section(c, "Histórico de edição (XMP)")
        for ev in hist[:20]:
            ui.bullet(c, " · ".join(str(x) for x in (ev.get("quando"), ev.get("acao"), ev.get("programa"),
                                                       ev.get("alterou")) if x))
    if d.get("historico_salvamentos"):
        ui.section(c, "Quem salvou o documento (últimos salvamentos)")
        for h in d["historico_salvamentos"]:
            ui.bullet(c, h)
    for o in d.get("oculto", []):
        ui.section(c, "Conteúdo escondido")
        ui.warn(c, f"{fmt_bytes(o['bytes'])} depois do {o['depois_de']}: {', '.join(o['conteudo'])}")
    if d.get("extras"):
        ui.section(c, "Observações")
        for x in dict.fromkeys(d["extras"]):
            ui.bullet(c, x)
    if d.get("indicadores"):
        ui.section(c, "Indicadores encontrados (e-mails, links, IPs, carteiras...)")
        ui.kv(c, [(k.replace("_", " "), ", ".join(v[:15]) + (f" (+{len(v) - 15})" if len(v) > 15 else ""))
                  for k, v in d["indicadores"].items()])
    for key, label in (("links", "Links no arquivo"), ("emails_no_texto", "E-mails no texto"),
                       ("caminhos_locais", "Caminhos locais/rede")):
        if d.get(key):
            ui.section(c, label)
            for x in d[key][: (200 if completo else 12)]:
                ui.url_line(c, x) if str(x).startswith("http") else ui.bullet(c, x)
            if not completo and len(d[key]) > 12:
                ui.dim(c, f"  ... +{len(d[key]) - 12} (veja tudo no relatório)")
    if d.get("imagens_embutidas"):
        ui.section(c, "Fotos dentro do documento (com metadados)")
        for im in d["imagens_embutidas"][:15]:
            ui.bullet(c, f"{im['arquivo']}: " + _fmt_any({k: v for k, v in im.items() if k not in ("arquivo",
                                                                                                  "tamanho")}))
    if d.get("faixas"):
        ui.kv(c, [("Faixas", "; ".join(_fmt_any(f) for f in d["faixas"] if f))])
    if d.get("vt"):
        v = d["vt"]
        ui.section(c, "VirusTotal")
        if v.get("encontrado") is False:
            ui.info(c, "arquivo nunca enviado ao VirusTotal (hash desconhecido)")
        elif v.get("encontrado"):
            msg = f"{v.get('malicioso', 0)} antivírus marcaram como malicioso, {v.get('suspeito', 0)} suspeito"
            (ui.err if v.get("malicioso") else ui.ok)(c, msg)
        ui.link_line(c, "Abrir", v["link"])
    if d.get("busca_reversa"):
        ui.section(c, "Busca reversa da imagem")
        for name, url in d["busca_reversa"].items():
            ui.link_line(c, name, url)
    if completo:
        ui.section(c, "Detalhes técnicos (todos os campos)")
        for gname, g in (d.get("grupos") or {}).items():
            if not g:
                continue
            c.print(ui.T(f"[{gname}]", "chave"))
            if isinstance(g, dict):
                ui.kv(c, [(k, _fmt_any(v)[:500]) for k, v in g.items() if v not in (None, "", [], {})])
            else:
                ui.bullet(c, _fmt_any(g)[:500])
        for key, label in (("iptc", "IPTC"), ("xmp", "XMP"), ("texto", "Textos")):
            if d.get(key):
                c.print(ui.T(f"[{label}]", "chave"))
                ui.kv(c, [(k, _fmt_any(v)[:800]) for k, v in d[key].items()])
    elif d.get("grupos"):
        ui.dim(c, f"  ({sum(len(g) for g in d['grupos'].values() if isinstance(g, dict))} campos técnicos ocultos — "
                  "use 'Ver todos os detalhes' ou salve o relatório)")


# ---------------------------------------------------------------- ações

def _out_path(path: str, suffix: str, ext: str | None = None) -> Path:
    p = Path(path)
    name = f"{p.stem}{suffix}{ext if ext is not None else p.suffix}"
    try:
        if os.access(p.parent, os.W_OK) and paths.CACHE_DIR not in p.parents:
            return p.parent / name
    except OSError:
        pass
    d = paths.reports_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d / name


def limpar(path: str, d: dict | None = None, c=ui.console) -> Path | None:
    out = _out_path(path, "_limpo")
    try:
        removed = meta.strip(path, str(out), d)
    except ValueError as e:
        ui.err(c, str(e))
        return None
    except Exception as e:  # noqa: BLE001 - nunca derrubar o menu por um arquivo estranho
        ui.err(c, f"falha ao limpar: {e}")
        if out.exists():
            out.unlink()
        return None
    after = meta.analyze(str(out))
    ui.ok(c, f"Cópia limpa salva: {out}")
    for x in removed:
        ui.bullet(c, f"removido: {x}", mark="✔", mark_style="ok")
    left = after["resumo"]
    by_name = {"Origem (pelo nome)", "Data no nome"}
    rest = [f"{lbl}: {v}" for lbl, v in left["quem"] + left["aparelho"] + left["onde"] + left.get("textos", [])
            if lbl not in by_name]
    nome = [f"{lbl.lower()}: {v}" for lbl, v in left["aparelho"] + left["quando"] if lbl in by_name]
    if left.get("gps"):
        ui.err(c, "ATENÇÃO: ainda há GPS na cópia")
    if rest:
        ui.warn(c, "Ainda restou: " + "; ".join(rest[:6]))
    else:
        ui.ok(c, "Nenhum dado pessoal restante nos metadados (o conteúdo visível não é alterado)")
    if nome:
        ui.warn(c, "O NOME do arquivo ainda revela " + "; ".join(nome) + ". Renomeie a cópia antes de enviar.")
    escondido = [x for x in dict.fromkeys(after.get("extras", []))
                 if "Controle de alterações" in x or "texto oculto" in x or x.startswith("Planilhas ocultas")]
    if escondido:
        ui.warn(c, "Ainda há conteúdo escondido (é conteúdo, não metadado; a limpeza não mexe): "
                   + "; ".join(escondido) + ". Resolva no editor (aceite/rejeite alterações, apague o "
                   "texto oculto, exclua ou reexiba planilhas) antes de compartilhar.")
    return out


def limpar_pasta(pasta: str, c=ui.console) -> None:
    p = Path(os.path.expanduser(pasta))
    if not p.is_dir():
        ui.err(c, "pasta não encontrada")
        return
    dest = p / "limpos"
    files = [f for f in sorted(p.iterdir()) if f.is_file() and f.suffix.lower() in MEDIA_EXT]
    if not files:
        ui.warn(c, "nenhum arquivo suportado na pasta")
        return
    dest.mkdir(exist_ok=True)
    ok = 0
    for f in files:
        try:
            meta.strip(str(f), str(dest / f.name))
            ok += 1
            ui.bullet(c, f.name, mark="✔", mark_style="ok")
        except Exception as e:  # noqa: BLE001
            ui.bullet(c, f"{f.name}: {e}", mark="✘", mark_style="erro")
    ui.ok(c, f"{ok}/{len(files)} arquivos limpos em {dest}")


def _save_bytes(path: str, data: bytes, suffix: str, ext: str) -> Path:
    out = _out_path(path, suffix, ext)
    out.write_bytes(data)
    return out


def _clean_for_report(d: dict) -> dict:
    out = {k: v for k, v in d.items() if not k.startswith("_") and k not in ("miniatura",)}
    out["_resumo"] = d.get("_resumo", "")
    return out


def interativo() -> None:
    c = ui.console
    ui.section(c, "Metadados de arquivos (foto, vídeo, áudio, documento, e-mail)")
    ui.dim(c, "Descobre GPS, aparelho, autor, datas, edição/IA e conteúdo escondido. Também limpa antes de postar.")
    ui.dim(c, "Dica: fotos enviadas por WhatsApp/Instagram/Facebook perdem o GPS. Envie 'como documento' para "
              "manter os originais.")
    modo = ui.ask_choice("Opção", [("1", "Analisar um arquivo (ou link direto)"),
                                   ("2", "Limpar metadados de uma pasta inteira"), ("0", "Voltar")], default="1")
    if modo == "0":
        return
    if modo == "2":
        limpar_pasta(ui.ask("Caminho da pasta (ex.: ~/storage/dcim/Camera)"), c)
        return
    try:
        sel = escolher_arquivo()
    except (RuntimeError, net.NetError) as e:
        ui.err(c, str(e))
        return
    if not sel:
        return
    path, url = sel
    with ui.spinner("Lendo metadados..."):
        d = coletar(path, url)
    exibir(d, c)
    while True:
        opts = [("1", "Limpar metadados (salvar cópia limpa)") if d.get("limpeza_suportada") else None,
                ("2", "Ver todos os detalhes técnicos"),
                ("3", "Buscar endereço do GPS (OpenStreetMap)") if d["resumo"].get("gps") and not d.get("endereco")
                else None,
                ("4", "Abrir localização no mapa") if d.get("mapas") and termux.can_open() else None,
                ("5", "Salvar miniatura embutida") if d.get("_miniatura_bytes") else None,
                ("6", "Extrair vídeo da foto em movimento") if any(o.get("video_offset") is not None
                                                                   for o in d.get("oculto", [])) else None,
                ("7", "Consultar no VirusTotal (hash)"),
                ("8", "Abrir busca reversa da imagem") if d.get("busca_reversa") and termux.can_open() else None,
                ("9", "Salvar relatório"), ("0", "Voltar")]
        opts = [o for o in opts if o]
        try:
            op = ui.ask_choice("Ação", opts, default="0")
        except KeyboardInterrupt:
            return
        if op == "0":
            break
        if op == "1":
            limpar(path, d, c)
        elif op == "2":
            exibir(d, c, completo=True)
        elif op == "3":
            g = d["resumo"]["gps"]
            with ui.spinner("Consultando OpenStreetMap..."):
                d["endereco"] = endereco(g["lat"], g["lon"])
            (ui.ok if d["endereco"] else ui.warn)(c, d["endereco"] or "endereço não encontrado")
        elif op == "4":
            termux.open_url(next(iter(d["mapas"].values())))
        elif op == "5":
            out = _save_bytes(path, d["_miniatura_bytes"], "_miniatura", ".jpg")
            ui.ok(c, f"Miniatura salva: {out}")
            ui.dim(c, "  compare com a foto: se for diferente, a imagem foi editada/cortada depois de tirada")
        elif op == "6":
            vid = meta.motion_video(path, d)
            if vid:
                out = _save_bytes(path, vid, "_video", ".mp4")
                ui.ok(c, f"Vídeo extraído: {out} ({fmt_bytes(len(vid))})")
            else:
                ui.warn(c, "não foi possível extrair o vídeo")
        elif op == "7":
            with ui.spinner("Consultando VirusTotal..."):
                d["vt"] = vt_hash(d["hashes"]["sha256"])
            if not cfg.api_key("virustotal"):
                ui.dim(c, "  (sem chave da API: configure em Configurações para ver o resultado aqui)")
            v = d["vt"]
            if v.get("encontrado"):
                msg = f"{v.get('malicioso', 0)} antivírus: malicioso; {v.get('suspeito', 0)}: suspeito"
                (ui.err if v.get("malicioso") else ui.ok)(c, msg)
            elif v.get("encontrado") is False:
                ui.info(c, "hash nunca visto no VirusTotal")
            ui.link_line(c, "VirusTotal", v["link"])
        elif op == "8":
            for u in d["busca_reversa"].values():
                termux.open_url(u)
                break
        elif op == "9":
            report.finish(TOOL, d["arquivo"]["nome"], {**_clean_for_report(d), "_completo": True},
                          exibir, save_now=True)
            return
    report.finish(TOOL, d["arquivo"]["nome"], {**_clean_for_report(d), "_completo": True}, exibir)


def cli(alvo: str, *, limpar_arquivo: bool = False, completo: bool = False, salvar: bool = False) -> int:
    c = ui.console
    try:
        if re.match(r"^https?://", alvo, re.I):
            path, url = str(baixar(alvo)), alvo
        else:
            path, url = os.path.expanduser(alvo), None
            if os.path.isdir(path):
                if limpar_arquivo:
                    limpar_pasta(path, c)
                    return 0
                ui.err(c, "informe um arquivo (para pasta use --limpar)")
                return 2
            if not os.path.isfile(path):
                ui.err(c, "arquivo não encontrado")
                return 2
    except (RuntimeError, net.NetError) as e:
        ui.err(c, str(e))
        return 1
    d = coletar(path, url)
    exibir(d, c, completo=completo)
    if limpar_arquivo:
        limpar(path, d, c)
    report.finish(TOOL, d["arquivo"]["nome"], {**_clean_for_report(d), "_completo": True}, exibir,
                  interactive=False, save_now=salvar)
    return 0


__all__ = ["coletar", "exibir", "interativo", "cli", "limpar", "limpar_pasta", "slug"]

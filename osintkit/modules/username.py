"""Busca de username em centenas de sites, com filtro anti-falso-positivo e dados extras dos perfis."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed

from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.text import Text

from ..core import report, ui
from ..core.config import cfg
from ..core.util import Timer
from . import checker, profiles, sites as sitesmod
from .checker import BLOCKED, ERROR, FALSE_POSITIVE, FOUND, NOT_FOUND, SKIPPED, UNCERTAIN

TOOL = "username"


def variations(username: str) -> list[str]:
    parts = [p for p in re.split(r"[._\-\s]+", username.strip()) if p]
    if len(parts) < 2:
        return []
    out = []
    for sep in ("", ".", "_", "-"):
        v = sep.join(parts)
        if v != username and v not in out:
            out.append(v)
    return out[:4]


def _run_checks(pairs, threads: int, timeout: float, on_hit=None) -> list:
    """pairs: [(site, username)] -> [Hit]"""
    out = []
    with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futs = [ex.submit(checker.check, s, u, timeout) for s, u in pairs]
        for fut in as_completed(futs):
            try:
                h = fut.result()
            except Exception as e:  # noqa: BLE001
                continue
            out.append(h)
            if on_hit:
                on_hit(h)
    return out


def verify_positives(hits: list, threads: int, timeout: float) -> int:
    """Confirma cada resultado positivo testando um username aleatório no mesmo site.
    Se o site também 'encontra' o aleatório, o resultado é descartado como falso positivo."""
    found = [h for h in hits if h.status == FOUND]
    pairs = []
    for h in found:
        rnd = None
        for length in (12, 9, 7, 5):
            cand = checker.random_username(length)
            if checker.build_request(h.site, cand) is not None:
                rnd = cand
                break
        if rnd:
            pairs.append((h, rnd))
    learned = {}
    removed = 0

    def task(h, rnd):
        return h, checker.check(h.site, rnd, timeout)

    with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        for fut in as_completed([ex.submit(task, h, r) for h, r in pairs]):
            try:
                h, v = fut.result()
            except Exception:  # noqa: BLE001
                continue
            if v.status == FOUND:
                h.status = FALSE_POSITIVE
                h.detail = "o site responde 'existe' para qualquer nome"
                learned[h.site.key] = {"status": "falso_positivo", "motivo": "aceita username aleatório"}
                removed += 1
    if learned:
        try:
            sitesmod.save_calibration(learned)
        except OSError:
            pass
    return removed


def coletar(username: str, quick: bool = False, include_nsfw: bool | None = None, use_calibration: bool = True,
            test_variations: bool = False, enrich: bool = True, progress: bool = True) -> dict:
    username = username.strip().lstrip("@")
    if include_nsfw is None:
        include_nsfw = bool(cfg.get("nsfw", False))
    threads = int(cfg.get("threads", 32) or 32)
    timeout = float(cfg.get("timeout", 12) or 12)
    with ui.spinner("Carregando bases de sites..."):
        site_list, info = sitesmod.load_all(include_nsfw=include_nsfw, quick=quick, use_calibration=use_calibration)
    if not site_list:
        raise RuntimeError("nenhuma base de sites disponível. Verifique a internet e use 'Atualizar bases'.")
    names = [username] + (variations(username) if test_variations else [])
    pairs = [(s, n) for n in names for s in site_list]
    found_count = [0]
    hits = []
    with Timer() as tm:
        if progress and ui.console.is_terminal:
            prog = Progress(SpinnerColumn(), BarColumn(bar_width=None), MofNCompleteColumn(),
                            TextColumn("[ok]✓ {task.fields[found]}"), TimeElapsedColumn(),
                            console=ui.console, transient=True, expand=True)
            with prog:
                task = prog.add_task("busca", total=len(pairs), found=0)

                def on_hit(h):
                    if h.status == FOUND:
                        found_count[0] += 1
                    prog.update(task, advance=1, found=found_count[0])
                hits = _run_checks(pairs, threads, timeout, on_hit)
            with ui.spinner("Confirmando resultados (anti-falso-positivo)..."):
                fp = verify_positives(hits, threads, timeout)
        else:
            hits = _run_checks(pairs, threads, timeout)
            fp = verify_positives(hits, threads, timeout)
    found = sorted([h for h in hits if h.status == FOUND], key=lambda h: (h.site.category_pt, h.site.name.lower()))
    extra = {}
    if enrich and found:
        with ui.spinner("Coletando dados públicos dos perfis encontrados..."):
            extra = profiles.enrich([h for h in found if h.url and username.lower() in h.url.lower()] or found,
                                    username)
    by_status = {}
    for h in hits:
        by_status[h.status] = by_status.get(h.status, 0) + 1
    emails = sorted({e for d in extra.values() for e in d.get("emails", [])})
    data = {
        "username": username,
        "variacoes": names[1:],
        "modo": "rápido" if quick else "completo",
        "sites_verificados": len(site_list),
        "consultas": len(pairs),
        "tempo_s": round(tm.elapsed, 1),
        "bases": info,
        "contagem": by_status,
        "falsos_positivos_removidos": fp,
        "encontrados": [{"site": h.site.name, "url": h.url, "categoria": h.site.category_pt,
                         "username": _which_name(h, names), "fonte": h.site.source, "http": h.http} for h in found],
        "bloqueados": sorted({h.site.name for h in hits if h.status == BLOCKED}),
        "inconclusivos": sorted({h.site.name for h in hits if h.status == UNCERTAIN}),
        "erros": sorted({h.site.name for h in hits if h.status == ERROR}),
        "detalhes_perfis": extra,
        "emails_encontrados": emails,
    }
    data["_resumo"] = f"{len(found)} perfis encontrados em {len(site_list)} sites"
    return data


def _which_name(hit, names: list[str]) -> str:
    low = hit.url.lower()
    for n in sorted(names, key=len, reverse=True):
        if n.lower() in low:
            return n
    return names[0]


def exibir(d: dict, c=ui.console) -> None:
    ui.section(c, f"Username: {d['username']}")
    enc = d["encontrados"]
    cont = d.get("contagem", {})
    ui.kv(c, [
        ("Encontrado em", Text(f"{len(enc)} sites", style="ok" if enc else "aviso")),
        ("Sites verificados", f"{d['sites_verificados']} ({d['modo']})"),
        ("Variações testadas", d.get("variacoes")),
        ("Tempo", f"{d['tempo_s']} s"),
        ("Falsos positivos", f"{d['falsos_positivos_removidos']} descartados automaticamente"
         if d.get("falsos_positivos_removidos") else None),
        ("Não verificáveis", f"{cont.get(BLOCKED, 0)} bloqueados, {cont.get(ERROR, 0)} com erro, "
                             f"{cont.get(UNCERTAIN, 0)} inconclusivos"),
    ])
    if not enc:
        ui.warn(c, "Nenhum perfil encontrado com esse username.")
    cat = None
    for e in enc:
        if e["categoria"] != cat:
            cat = e["categoria"]
            c.print(Text(f"\n{cat}", style="titulo"))
        name = e["site"] + (f"  ({e['username']})" if e["username"] != d["username"] else "")
        c.print(Text.assemble(("✓ ", "ok"), (name, "destaque")))
        ui.url_line(c, e["url"], 4)
    if d.get("detalhes_perfis"):
        ui.section(c, "Dados públicos dos perfis")
        for site, info in d["detalhes_perfis"].items():
            c.print(Text(site, style="destaque"))
            ui.kv(c, info.get("campos", []))
            if info.get("emails"):
                ui.kv(c, [("E-mails (commits)", info["emails"])])
            c.print()
    if d.get("emails_encontrados"):
        ui.info(c, "Dica: pesquise os e-mails encontrados no módulo E-mail (vazamentos, Gravatar, GitHub).")
    if d.get("bloqueados"):
        ui.dim(c, f"\nBloqueados/anti-robô ({len(d['bloqueados'])}): " + ", ".join(d["bloqueados"][:40])
               + (" ..." if len(d["bloqueados"]) > 40 else ""))


def calibrar(progress: bool = True) -> dict:
    """Testa cada site com um username que existe e outro aleatório. Sites que erram são desativados."""
    threads = int(cfg.get("threads", 32) or 32)
    timeout = float(cfg.get("timeout", 12) or 12)
    site_list, _ = sitesmod.load_all(include_nsfw=True, use_calibration=False)
    jobs = []
    for s in site_list:
        known = next((k for k in s.known if checker.build_request(s, k) is not None), None)
        rnd = next((r for r in (checker.random_username(n) for n in (12, 9, 7, 5))
                    if checker.build_request(s, r) is not None), None)
        if known and rnd:
            jobs.append((s, known, rnd))
    results = {}
    tagged = [(s, k, "known") for s, k, _ in jobs] + [(s, r, "rnd") for s, _, r in jobs]
    hits_by_key: dict = {}

    def task(s, u, tag):
        return s.key, tag, checker.check(s, u, timeout)

    def run(cb=None):
        with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
            for fut in as_completed([ex.submit(task, *x) for x in tagged]):
                try:
                    key, tag, h = fut.result()
                except Exception:  # noqa: BLE001
                    continue
                hits_by_key.setdefault(key, {})[tag] = h
                if cb:
                    cb()
    if progress and ui.console.is_terminal:
        prog = Progress(SpinnerColumn(), BarColumn(bar_width=None), MofNCompleteColumn(), TimeElapsedColumn(),
                        console=ui.console, transient=True, expand=True)
        with prog:
            t = prog.add_task("calibrando", total=len(tagged))
            run(lambda: prog.update(t, advance=1))
    else:
        run()
    resumo = {"ok": 0, "falso_positivo": 0, "falha": 0, "instavel": 0, "morto": 0}
    for key, d in hits_by_key.items():
        k, r = d.get("known"), d.get("rnd")
        if not k or not r:
            continue
        if k.status == FOUND and r.status == NOT_FOUND:
            st, why = "ok", ""
        elif k.status == FOUND and r.status == FOUND:
            st, why = "falso_positivo", "aceita username aleatório"
        elif k.status == ERROR and "DNS" in (k.detail or ""):
            st, why = "morto", k.detail
        elif k.status in (BLOCKED, ERROR, UNCERTAIN) or r.status in (BLOCKED, ERROR, UNCERTAIN):
            st, why = "instavel", k.detail or r.detail
        else:
            st, why = "falha", "não detecta perfil existente"
        results[key] = {"status": st, "motivo": why}
        resumo[st] += 1
    sitesmod.save_calibration(results, replace=True)
    return {"resumo": resumo, "total": len(jobs)}


def interativo() -> None:
    c = ui.console
    ui.section(c, "Busca de username")
    ui.dim(c, "Procura o mesmo nome de usuário em centenas de sites e redes sociais.")
    user = ui.ask("Username (sem @)").strip().lstrip("@")
    if not user:
        return
    modo = ui.ask_choice("Modo", [("1", "Completo — todas as bases (recomendado no Wi-Fi)"),
                                  ("2", "Rápido — só as principais plataformas")], "1")
    var = False
    if variations(user):
        var = ui.confirm(f"Testar também variações ({', '.join(variations(user)[:3])})?", default=False)
    try:
        d = coletar(user, quick=(modo == "2"), test_variations=var)
    except RuntimeError as e:
        ui.err(c, str(e))
        return
    exibir(d, c)
    report.finish(TOOL, user, d, exibir)


def interativo_calibrar() -> None:
    c = ui.console
    ui.section(c, "Calibrar sites (username)")
    ui.dim(c, "Testa cada site com um perfil que existe e um nome aleatório. Sites com erro de detecção são "
              "desativados nas próximas buscas. Leva de 1 a 3 minutos.")
    if not ui.confirm("Iniciar calibração?", default=True):
        return
    r = calibrar()
    res = r["resumo"]
    ui.ok(c, f"Calibração concluída: {r['total']} sites testados.")
    ui.kv(c, [("Funcionando", res["ok"]), ("Desativados (falso +)", res["falso_positivo"]),
              ("Desativados (falha)", res["falha"]), ("Fora do ar", res["morto"]),
              ("Instáveis (mantidos)", res["instavel"])])

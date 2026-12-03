"""Relatórios em HTML (abre no navegador do celular), TXT e JSON."""
from __future__ import annotations

import html as _html
import json
import re
from datetime import datetime
from pathlib import Path

from rich.terminal_theme import TerminalTheme

from .. import APP_NAME, __version__
from . import history, paths, termux, ui
from .util import slug

_THEME = TerminalTheme(
    (16, 18, 27), (226, 228, 240),
    [(30, 32, 44), (255, 85, 85), (80, 250, 123), (241, 250, 140), (98, 114, 244), (255, 121, 198),
     (139, 233, 253), (220, 220, 230)],
    [(98, 104, 128), (255, 110, 110), (105, 255, 148), (255, 255, 165), (124, 140, 255), (255, 146, 223),
     (164, 255, 255), (255, 255, 255)],
)

_TEMPLATE = """<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>@@TITLE@@</title>
<style>
{stylesheet}
body {{ color: {foreground}; background-color: {background}; margin: 0; padding: 14px; }}
.top {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; border-bottom: 1px solid #333a;
        padding-bottom: 10px; margin-bottom: 8px; }}
.top h1 {{ font-size: 18px; margin: 0 0 4px 0; color: #ff79c6; }}
.top p {{ margin: 0; font-size: 13px; opacity: .75; }}
pre {{ white-space: pre-wrap; word-break: break-word; font-size: 13px; line-height: 1.4; margin: 0; }}
a {{ color: #8be9fd; }}
</style></head><body>
<div class="top"><h1>@@TITLE@@</h1><p>@@SUB@@</p></div>
<pre style="font-family:ui-monospace,Menlo,'DejaVu Sans Mono',Consolas,monospace"><code style="font-family:inherit">{code}</code></pre>
</body></html>"""

_URL_RE = re.compile(r"(https?://[^\s<>\"']+)")


def _linkify(html_text: str) -> str:
    def rep(m):
        url = m.group(1)
        trail = ""
        while url and url[-1] in ".,);]":
            trail = url[-1] + trail
            url = url[:-1]
        return f'<a href="{url}" target="_blank" rel="noopener noreferrer">{url}</a>{trail}'
    return _URL_RE.sub(rep, html_text)


def _json_default(o):
    if isinstance(o, (set, tuple)):
        return list(o)
    if isinstance(o, bytes):
        return o.hex()
    if isinstance(o, (datetime, Path)):
        return str(o)
    return str(o)


def save(tool: str, target: str, data: dict, render) -> dict:
    """render: função (dados, console) que desenha o resultado. Gera HTML/TXT/JSON."""
    rc = ui.record_console(width=104)
    render(data, rc)
    when = datetime.now()
    title = f"{tool.capitalize()}: {target}"
    sub = f"{APP_NAME} v{__version__} • {when.strftime('%d/%m/%Y %H:%M')}"
    tpl = _TEMPLATE.replace("@@TITLE@@", _html.escape(title).replace("{", "{{").replace("}", "}}")) \
                   .replace("@@SUB@@", _html.escape(sub).replace("{", "{{").replace("}", "}}"))
    html_out = _linkify(rc.export_html(theme=_THEME, code_format=tpl, inline_styles=False, clear=False))
    text_out = rc.export_text(clear=True)
    base = paths.reports_dir() / f"{when.strftime('%Y%m%d-%H%M%S')}_{slug(tool, 20)}_{slug(target)}"
    files = {}
    try:
        p = base.with_suffix(".html")
        p.write_text(html_out, encoding="utf-8")
        files["html"] = str(p)
        p = base.with_suffix(".txt")
        p.write_text(f"{title}\n{sub}\n{'=' * 60}\n{text_out}", encoding="utf-8")
        files["txt"] = str(p)
        p = base.with_suffix(".json")
        p.write_text(json.dumps({"ferramenta": tool, "alvo": target, "data": when.isoformat(timespec="seconds"),
                                 "versao": __version__, "resultado": data},
                                indent=2, ensure_ascii=False, default=_json_default), encoding="utf-8")
        files["json"] = str(p)
    except OSError as e:
        files["erro"] = str(e)
    return files


def finish(tool: str, target: str, data: dict, render, *, interactive: bool = True, save_now: bool = False,
           summary: str = "") -> dict | None:
    """Registra no histórico e oferece salvar o relatório."""
    row = history.add(tool, target, summary or str(data.get("_resumo", "")))
    if not save_now and interactive:
        try:
            save_now = ui.confirm("Salvar relatório (HTML/TXT/JSON)?", default=False)
        except KeyboardInterrupt:
            return None
    if not save_now:
        return None
    files = save(tool, target, data, render)
    if "erro" in files:
        ui.err(ui.console, f"não foi possível salvar: {files['erro']}")
        return files
    history.set_report(row, files.get("html", ""))
    ui.ok(ui.console, f"Relatório salvo em: {files['html']}")
    ui.dim(ui.console, "  (também em .txt e .json na mesma pasta)")
    if interactive and termux.can_open():
        try:
            if ui.confirm("Abrir o relatório agora?", default=False):
                termux.open_file(files["html"])
        except KeyboardInterrupt:
            pass
    return files


def dumps(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False, default=_json_default)

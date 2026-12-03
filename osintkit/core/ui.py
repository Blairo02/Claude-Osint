"""Interface no terminal (rich), pensada para a tela estreita do celular."""
from __future__ import annotations

import io
import sys
from contextlib import contextmanager

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

from .. import __version__

THEME = Theme({
    "ok": "bold green",
    "erro": "bold red",
    "aviso": "bold yellow",
    "info": "cyan",
    "dim": "grey58",
    "titulo": "bold bright_magenta",
    "chave": "bold cyan",
    "link": "bright_blue",
    "destaque": "bold bright_white",
    "alto": "bold white on red",
    "medio": "bold black on yellow",
    "baixo": "bold black on green",
})

console = Console(theme=THEME, highlight=False)


def record_console(width: int = 110) -> Console:
    """Console 'invisível' que grava a saída para gerar relatórios TXT/HTML."""
    return Console(theme=THEME, record=True, width=width, file=io.StringIO(), highlight=False,
                   force_terminal=True, color_system="truecolor")


def T(value, style: str | None = None) -> Text:
    """Texto sem interpretação de markup (dados vindos da internet são sempre tratados assim)."""
    if isinstance(value, Text):
        return value
    return Text("" if value is None else str(value), style=style or "")


def fmt_value(v) -> Text | None:
    if v is None or v == "" or v == [] or v == {}:
        return None
    if isinstance(v, Text):
        return v
    if isinstance(v, bool):
        return Text("sim" if v else "não")
    if isinstance(v, (list, tuple, set)):
        items = [str(x) for x in v if x not in (None, "")]
        if not items:
            return None
        return Text(", ".join(items))
    return Text(str(v))


BANNER = r"""
  ___  ____ ___ _   _ _____
 / _ \/ ___|_ _| \ | |_   _|
| | | \___ \| ||  \| | | |
| |_| |___) | || |\  | | |
 \___/|____/___|_| \_| |_|"""


def banner(c: Console = console) -> None:
    colors = ["bright_magenta", "magenta", "bright_blue", "blue", "cyan", "bright_cyan"]
    for i, line in enumerate(BANNER.splitlines()[1:]):
        c.print(Text(line, style=f"bold {colors[i % len(colors)]}"))
    c.print(Text.assemble(("  Claude-Osint ", "bold white"), (f"v{__version__}", "dim"),
                          ("  •  Termux / Linux", "dim")))
    c.print(Text("  Use com ética: só dados públicos e alvos autorizados.", style="dim italic"))


def section(c: Console, title: str) -> None:
    c.print()
    c.rule(Text(f" {title} ", style="titulo"), style="magenta", align="left")


def kv(c: Console, rows, key_style: str = "chave") -> None:
    """Lista 'chave: valor' em 2 colunas; ignora valores vazios."""
    t = Table.grid(padding=(0, 1))
    t.add_column(style=key_style, no_wrap=True, max_width=22)
    t.add_column(overflow="fold")
    n = 0
    for row in rows:
        if not row:
            continue
        k, v = row[0], row[1]
        val = fmt_value(v)
        if val is None:
            continue
        t.add_row(Text(f"{k}:"), val)
        n += 1
    if n:
        c.print(t)


def ok(c: Console, msg) -> None:
    c.print(Text.assemble(("✓ ", "ok"), T(msg)))


def err(c: Console, msg) -> None:
    c.print(Text.assemble(("✗ ", "erro"), T(msg)))


def warn(c: Console, msg) -> None:
    c.print(Text.assemble(("! ", "aviso"), T(msg)))


def info(c: Console, msg) -> None:
    c.print(Text.assemble(("• ", "info"), T(msg)))


def dim(c: Console, msg) -> None:
    c.print(T(msg, "dim"))


def bullet(c: Console, text, style: str = "", mark: str = "•", mark_style: str = "info") -> None:
    c.print(Text.assemble((f"{mark} ", mark_style), T(text, style)))


def link_line(c: Console, label: str, url: str) -> None:
    c.print(Text.assemble((f"{label}: ", "chave"), (url, "link")), overflow="fold")


def url_line(c: Console, url: str, indent: int = 2) -> None:
    c.print(Text(" " * indent + url, style="link"), overflow="fold")


def risk_badge(level: str) -> Text:
    style = {"alto": "alto", "médio": "medio", "medio": "medio", "baixo": "baixo"}.get(level.lower(), "dim")
    return Text(f" {level.upper()} ", style=style)


def score_bar(score: int, width: int = 20) -> Text:
    score = max(0, min(100, int(score)))
    filled = round(score / 100 * width)
    color = "green" if score < 30 else ("yellow" if score < 60 else "red")
    return Text.assemble(("█" * filled, color), ("░" * (width - filled), "grey35"), (f" {score}/100", "bold"))


def simple_table(c: Console, headers, rows, styles=None) -> None:
    t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False, header_style="chave")
    for i, h in enumerate(headers):
        t.add_column(h, overflow="fold", style=(styles[i] if styles else None))
    for r in rows:
        t.add_row(*[fmt_value(x) or Text("-", "dim") for x in r])
    c.print(t)


def panel(c: Console, body, title: str | None = None, style: str = "magenta") -> None:
    c.print(Panel(body if isinstance(body, Text) else T(body), title=title, border_style=style,
                  box=box.ROUNDED, expand=True))


# ---------------------------------------------------------------- entrada do usuário

def _input(prompt: Text) -> str:
    console.print(prompt, end="")
    try:
        return input()
    except EOFError:
        raise KeyboardInterrupt


def ask(question: str, default: str | None = None, allow_empty: bool = False) -> str:
    while True:
        suffix = f" [{default}]" if default else ""
        ans = _input(Text.assemble(("? ", "info"), (question, "bold"), (suffix, "dim"), (" ", ""))).strip()
        if not ans and default is not None:
            return default
        if ans or allow_empty:
            return ans


def ask_choice(question: str, options: list[tuple[str, str]], default: str | None = None) -> str:
    """options: [(tecla, descrição)]; retorna a tecla escolhida."""
    for key, desc in options:
        console.print(Text.assemble((f"  [{key}] ", "chave"), (desc, "")))
    keys = [k for k, _ in options]
    while True:
        ans = ask(question, default)
        if ans in keys:
            return ans
        warn(console, "opção inválida")


def confirm(question: str, default: bool = False) -> bool:
    hint = "S/n" if default else "s/N"
    ans = _input(Text.assemble(("? ", "info"), (question, "bold"), (f" ({hint}) ", "dim"))).strip().lower()
    if not ans:
        return default
    return ans in ("s", "sim", "y", "yes")


def pause() -> None:
    try:
        _input(Text("\nPressione Enter para voltar ao menu...", style="dim"))
    except KeyboardInterrupt:
        pass


@contextmanager
def spinner(msg: str):
    if not sys.stdout.isatty():
        yield None
        return
    with console.status(Text(msg, style="info"), spinner="dots") as st:
        yield st


def esc(s) -> str:
    return escape(str(s))

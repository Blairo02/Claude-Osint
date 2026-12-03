"""Menu interativo e comandos diretos do Claude-Osint."""
from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
import traceback
from datetime import datetime

from rich.text import Text

from . import APP_NAME, REPO_URL, __version__
from .core import bases, history, net, paths, report, termux, ui
from .core.config import API_KEYS_INFO, cfg

ETICA = ("Use apenas com dados públicos e em alvos que você tem autorização para investigar (você mesmo, sua "
         "empresa, um cliente que contratou, ou para se proteger de golpes). Perseguir, expor ou assediar pessoas é "
         "crime (LGPD, Marco Civil da Internet e Código Penal art. 147-A, perseguição). Os resultados são indícios "
         "públicos, não provas: sempre confirme antes de agir.")


# ---------------------------------------------------------------- menu

MENU = [
    ("PESSOAS", [("1", "Username em redes sociais e sites", "username"),
                 ("2", "E-mail (contas, vazamentos, domínio)", "email"),
                 ("3", "Telefone (operadora, região, apps)", "telefone"),
                 ("4", "Vazamentos de senha / e-mail", "vazamentos")]),
    ("SITES E GOLPES", [("5", "Link suspeito (phishing / golpe)", "link"),
                        ("6", "Domínio / site (WHOIS, DNS, tecnologias)", "dominio"),
                        ("7", "IP (localização, provedor, reputação)", "ip"),
                        ("8", "Domínios falsos de uma marca", "typo"),
                        ("9", "Wayback Machine (versões antigas)", "wayback")]),
    ("ARQUIVOS E BUSCAS", [("10", "Metadados de foto, vídeo, documento", "meta"),
                           ("11", "Dorks (buscas avançadas prontas)", "dorks"),
                           ("12", "Brasil: CNPJ, CEP, PIX, boleto, CPF", "brasil")]),
]
SYSTEM = [("h", "Histórico"), ("c", "Configurações"), ("a", "Atualizar"), ("d", "Diagnóstico"),
          ("s", "Sobre / ética"), ("0", "Sair")]


def _tool(name: str):
    """Importa o módulo da ferramenta só quando usado (abre o menu mais rápido no celular)."""
    from importlib import import_module
    mod = {"username": "username", "email": "emailosint", "telefone": "phone", "vazamentos": "leaks",
           "link": "urlcheck", "dominio": "domain", "ip": "ip", "typo": "typosquat", "wayback": "wayback",
           "meta": "metadata", "dorks": "dorks", "brasil": "brasil", "doctor": "doctor"}[name]
    return import_module(f".modules.{mod}", __package__)


def show_menu(c=ui.console) -> None:
    c.print()
    for title, items in MENU:
        c.print(Text(f" {title}", style="titulo"))
        for key, desc, _ in items:
            c.print(Text.assemble((f"  {key:>2} ", "chave"), (desc, "")))
    c.print(Text(" SISTEMA", style="titulo"))
    line = Text("  ")
    for i, (key, desc) in enumerate(SYSTEM):
        line.append(f"{key}", style="chave")
        line.append(f" {desc}   ")
        if i % 3 == 2:
            c.print(line)
            line = Text("  ")
    if line.plain.strip():
        c.print(line)


def run_menu() -> int:
    c = ui.console
    paths.ensure_dirs()
    ui.banner(c)
    _first_run_hint(c)
    actions = {key: tool for _, items in MENU for key, _, tool in items}
    while True:
        show_menu(c)
        try:
            op = ui.ask("Escolha", default=None).strip().lower()
        except KeyboardInterrupt:
            c.print()
            return 0
        if op in ("0", "q", "sair", "exit"):
            ui.dim(c, "Até mais!")
            return 0
        try:
            if op in actions:
                _tool(actions[op]).interativo()
            elif op == "h":
                menu_historico()
            elif op == "c":
                menu_config()
            elif op == "a":
                atualizar()
            elif op == "d":
                diagnostico()
            elif op == "s":
                sobre()
            else:
                ui.warn(c, "opção inválida")
                continue
        except KeyboardInterrupt:
            c.print()
            ui.warn(c, "cancelado")
        except net.NetError as e:
            ui.err(c, f"Erro de conexão: {e}")
        except Exception as e:  # noqa: BLE001 - o menu nunca deve fechar por erro de uma ferramenta
            _crash(c, e)
        ui.pause()


def _first_run_hint(c) -> None:
    marker = paths.DATA_DIR / ".primeiro_uso"
    if marker.exists():
        return
    try:
        marker.write_text(datetime.now().isoformat())
    except OSError:
        pass
    ui.panel(c, ETICA, title="Antes de começar", style="yellow")
    if termux.is_termux() and not (paths.HOME / "storage" / "shared").is_dir():
        ui.info(c, "Dica: rode  termux-setup-storage  para salvar relatórios na pasta Download do celular "
                   "e analisar suas fotos/arquivos.")


def _crash(c, e: BaseException) -> None:
    log = paths.DATA_DIR / "erros.log"
    try:
        with open(log, "a", encoding="utf-8") as f:
            f.write(f"\n=== {datetime.now().isoformat()} v{__version__}\n{traceback.format_exc()}")
    except OSError:
        pass
    ui.err(c, f"Erro inesperado: {e.__class__.__name__}: {e}")
    ui.dim(c, f"  Detalhes salvos em {log}. Se repetir, relate em {REPO_URL}/issues (sem dados pessoais).")


# ---------------------------------------------------------------- sistema

def menu_historico() -> None:
    c = ui.console
    rows = history.recent(40)
    ui.section(c, "Histórico de buscas (fica só neste aparelho)")
    if not rows:
        ui.dim(c, "Nenhuma busca registrada." + ("" if cfg.get("historico", True) else " (histórico desativado)"))
        return
    for i, (rid, quando, tool, alvo, resumo, rel) in enumerate(rows, 1):
        c.print(Text.assemble((f"{i:>2} ", "chave"), (f"{quando}  ", "dim"), (f"{tool}: ", "info"), (alvo, "bold")))
        if resumo:
            ui.dim(c, f"     {resumo[:110]}")
        if rel:
            ui.dim(c, f"     relatório: {rel}")
    op = ui.ask_choice("Opção", [("1", "Abrir relatório de uma busca"), ("2", "Apagar todo o histórico"),
                                 ("0", "Voltar")], "0")
    if op == "1":
        n = ui.ask("Número")
        if n.isdigit() and 1 <= int(n) <= len(rows):
            rel = rows[int(n) - 1][5]
            if rel and os.path.exists(rel):
                if not termux.open_file(rel):
                    ui.info(c, f"Abra no navegador: {rel}")
            else:
                ui.warn(c, "essa busca não tem relatório salvo")
    elif op == "2" and ui.confirm("Apagar todo o histórico?", default=False):
        history.clear()
        ui.ok(c, "Histórico apagado.")


def menu_config() -> None:
    c = ui.console
    while True:
        ui.section(c, "Configurações")
        keys = list(API_KEYS_INFO)
        opts = []
        for i, k in enumerate(keys, 1):
            name, desc, _url = API_KEYS_INFO[k]
            st = "✓ configurada" if cfg.api_key(k) else "não configurada"
            c.print(Text.assemble((f"  [{i}] ", "chave"), (f"{name}", "bold"), (f" — {desc}", "dim"),
                                  (f"  ({st})", "ok" if cfg.api_key(k) else "dim")))
            opts.append(str(i))
        extras = [("n", f"Sites adultos na busca de username: {'SIM' if cfg.get('nsfw') else 'NÃO'}"),
                  ("t", f"Consultas simultâneas: {cfg.get('threads')}"),
                  ("p", f"Tempo limite por consulta: {cfg.get('timeout')} s"),
                  ("g", f"Guardar histórico: {'SIM' if cfg.get('historico', True) else 'NÃO'}"),
                  ("0", "Voltar")]
        for k, desc in extras:
            c.print(Text.assemble((f"  [{k}] ", "chave"), (desc, "")))
        ui.dim(c, "As chaves são opcionais e ficam só neste aparelho. Todas têm plano gratuito (exceto HIBP).")
        op = ui.ask("Opção", default="0").strip().lower()
        if op == "0":
            return
        if op in opts:
            k = keys[int(op) - 1]
            name, desc, url = API_KEYS_INFO[k]
            ui.link_line(c, f"Crie sua chave em", url)
            import getpass
            try:
                val = getpass.getpass(f"Cole a chave {name} (Enter = manter, '-' = apagar): ").strip()
            except (EOFError, KeyboardInterrupt):
                continue
            if val == "-":
                cfg.set_api_key(k, "")
                ui.ok(c, "Chave apagada.")
            elif val:
                cfg.set_api_key(k, val)
                ui.ok(c, "Chave salva.")
        elif op == "n":
            cfg.set("nsfw", not cfg.get("nsfw"))
        elif op == "g":
            cfg.set("historico", not cfg.get("historico", True))
        elif op in ("t", "p"):
            key, lo, hi = ("threads", 4, 64) if op == "t" else ("timeout", 4, 60)
            v = ui.ask(f"Novo valor ({lo}-{hi})", default=str(cfg.get(key)))
            if v.isdigit() and lo <= int(v) <= hi:
                cfg.set(key, int(v))
                ui.ok(c, "Salvo.")
            else:
                ui.warn(c, "valor inválido")


def _file_hash(p) -> str | None:
    try:
        return hashlib.sha256(open(p, "rb").read()).hexdigest()
    except OSError:
        return None


def _git_head(root) -> str:
    try:
        r = subprocess.run(["git", "-C", str(root), "rev-parse", "--short", "HEAD"], capture_output=True,
                           text=True, timeout=20)
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def atualizar(interactive: bool = True) -> int:
    c = ui.console
    ui.section(c, "Atualizar ferramenta e bases")
    root = paths.INSTALL_DIR
    code = 0
    if (root / ".git").is_dir():
        req = root / "requirements.txt"
        before = _file_hash(req)
        try:
            old = _git_head(root)
            with ui.spinner("Baixando a versão mais nova (git pull)..."):
                out = subprocess.run(["git", "-C", str(root), "pull", "--ff-only"], capture_output=True, text=True,
                                     timeout=180)
            if out.returncode == 0:
                new = _git_head(root)
                if old and old == new:
                    ui.ok(c, "Programa: já está na versão mais recente")
                else:
                    ui.ok(c, f"Programa atualizado ({old or '?'} → {new or '?'})")
            else:
                code = 1
                ui.err(c, "git pull falhou: " + (out.stderr.strip().splitlines() or ["erro"])[-1])
                ui.dim(c, f"  Se você alterou arquivos, reinstale: curl -fsSL {_install_url()} | bash")
        except (OSError, subprocess.TimeoutExpired) as e:
            code = 1
            ui.err(c, f"não foi possível rodar o git: {e}")
        if before != _file_hash(req) and req.exists():
            ui.info(c, "Dependências mudaram; instalando...")
            subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-r", str(req)], timeout=900)
    else:
        ui.warn(c, "Instalação sem git: para atualizar o programa rode o instalador novamente.")
    ui.info(c, "Atualizando bases (sites de username, listas)...")
    for name, ok, msg in bases.update_all():
        (ui.ok if ok else ui.err)(c, f"{name}: {msg}")
    if interactive:
        ui.dim(c, "Reabra o programa para usar a versão nova.")
    return code


def _install_url() -> str:
    return REPO_URL.replace("github.com", "raw.githubusercontent.com") + "/main/install.sh"


def diagnostico() -> int:
    doctor = _tool("doctor")
    with ui.spinner("Testando internet e serviços..."):
        d = doctor.coletar()
    doctor.exibir(d, ui.console)
    return 0


def sobre() -> None:
    c = ui.console
    ui.section(c, f"{APP_NAME} v{__version__}")
    ui.panel(c, ETICA, title="Uso ético", style="yellow")
    ui.kv(c, [("Projeto", REPO_URL), ("Dados", str(paths.DATA_DIR)), ("Relatórios", str(paths.reports_dir())),
              ("Licença", "MIT")])
    ui.dim(c, "Bases de terceiros: WhatsMyName (CC BY-SA 4.0), Sherlock (MIT), Public Suffix List (MPL 2.0), "
              "disposable-email-domains (CC0).")


# ---------------------------------------------------------------- comandos diretos

def _finish(args, tool: str, target: str, d: dict, render) -> int:
    if getattr(args, "json", False):
        print(report.dumps({k: v for k, v in d.items() if not k.startswith("_")}))
        history.add(tool, target, str(d.get("_resumo", "")))
        return 0
    render(d, ui.console)
    report.finish(tool, target, d, render, interactive=False, save_now=getattr(args, "salvar", False))
    return 0


def cmd(args) -> int:
    c = ui.console
    t = args.cmd
    if t in ("user", "username", "u"):
        m = _tool("username")
        d = m.coletar(args.alvo, quick=args.rapido, include_nsfw=args.nsfw or None, test_variations=args.variacoes,
                      progress=not args.json)
        return _finish(args, m.TOOL, args.alvo, d, m.exibir)
    if t in ("email", "e"):
        m = _tool("email")
        d = m.coletar(args.alvo)
        return _finish(args, m.TOOL, d["email"], d, m.exibir)
    if t in ("tel", "telefone", "phone"):
        m = _tool("telefone")
        d = m.coletar(args.alvo)
        if d.get("ddd"):
            d["cidades"] = m.ddd_cidades(d["ddd"]["codigo"])
        return _finish(args, m.TOOL, d["e164"], d, m.exibir)
    if t == "ip":
        m = _tool("ip")
        d = m.coletar(args.alvo or "")
        return _finish(args, m.TOOL, d.get("ip") or args.alvo or "meu IP", d, m.exibir)
    if t in ("dominio", "domain", "site"):
        m = _tool("dominio")
        d = m.coletar(args.alvo, completo=args.completo)
        return _finish(args, m.TOOL, d["dominio"], d, m.exibir)
    if t in ("typo", "typosquat"):
        m = _tool("typo")
        d = m.coletar(args.alvo)
        return _finish(args, m.TOOL, d["dominio"], d, m.exibir)
    if t in ("link", "url"):
        m = _tool("link")
        d = m.coletar(args.alvo)
        return _finish(args, m.TOOL, d["url"][:120], d, m.exibir)
    if t in ("vazou", "vazamento", "leak"):
        m = _tool("vazamentos")
        d = m.coletar_email(args.alvo)
        return _finish(args, m.TOOL, args.alvo, d, m.exibir_email)
    if t == "senha":
        import getpass
        m = _tool("vazamentos")
        pw = getpass.getpass("Senha (não aparece na tela; não é enviada): ")
        d = {"forca": m.strength(pw)}
        try:
            d["vezes"] = m.password_pwned(pw)
        except net.NetError as e:
            d["vezes"], d["erro"] = None, str(e)
        del pw
        m.exibir_senha(d, c)
        return 0
    if t == "wayback":
        m = _tool("wayback")
        from .core.util import normalize_url
        if args.salvar_agora:
            d = m.salvar_agora(normalize_url(args.alvo))
            if args.json:
                print(report.dumps(d))
            else:
                ui.kv(c, list(d.items()))
            return 0
        if args.versoes or "/" in args.alvo.split("://", 1)[-1].rstrip("/"):
            url = normalize_url(args.alvo)
            d = m.versoes(url)
            return _finish(args, m.TOOL, url, d, m.exibir_versoes)
        d = m.coletar_site(args.alvo)
        return _finish(args, m.TOOL, d["dominio"], d, m.exibir_site)
    if t in ("meta", "metadados", "exif"):
        m = _tool("meta")
        if args.json:
            path = args.alvo if not args.alvo.lower().startswith("http") else str(m.baixar(args.alvo))
            d = m.coletar(path)
            return _finish(args, m.TOOL, os.path.basename(path), m._clean_for_report(d), m.exibir)
        return m.cli(args.alvo, limpar_arquivo=args.limpar, completo=args.tudo, salvar=args.salvar)
    if t == "dorks":
        m = _tool("dorks")
        d = m.gerar(args.tipo, args.alvo)
        d["todos_motores"] = True
        return _finish(args, m.TOOL, f"{args.tipo}: {args.alvo}", d, m.exibir)
    if t in ("cnpj", "cep", "ddd", "banco", "cpf", "pix", "boleto"):
        m = _tool("brasil")
        if t == "cnpj":
            d = m.cnpj(args.alvo)
            return _finish(args, m.TOOL, d["cnpj_formatado"], d, m.exibir_cnpj)
        if t == "cep":
            d = m.cep(args.alvo)
            return _finish(args, m.TOOL, d["cep"], d, m.exibir_cep)
        if t == "ddd":
            d = m.ddd(args.alvo)
            return _finish(args, m.TOOL, f"DDD {args.alvo}", d, m.exibir_ddd)
        if t == "banco":
            d = m.banco(args.alvo)
            return _finish(args, m.TOOL, f"banco {args.alvo}", d, m.exibir_banco)
        if t == "cpf":
            d = m.cpf_info(args.alvo)
            if args.json:
                print(report.dumps(d))
            else:
                ui.kv(c, [(k, v) for k, v in d.items() if not k.startswith("_")])
            return 0 if d.get("valido") else 1
        if t == "pix":
            d = m.pix(args.alvo)
            return _finish(args, m.TOOL, "PIX", d, m.exibir_pix)
        d = m.boleto(args.alvo)
        return _finish(args, m.TOOL, "boleto", d, m.exibir_boleto)
    if t in ("doctor", "diagnostico"):
        return diagnostico()
    if t in ("atualizar", "update"):
        return atualizar(interactive=False)
    if t == "calibrar":
        _tool("username").interativo_calibrar()
        return 0
    if t in ("historico", "history"):
        if args.limpar:
            history.clear()
            ui.ok(c, "Histórico apagado.")
            return 0
        for rid, quando, tool, alvo, resumo, rel in history.recent(50):
            c.print(Text.assemble((f"{quando}  ", "dim"), (f"{tool}: ", "info"), (alvo, "bold"),
                                  (f"  {resumo[:80]}" if resumo else "", "dim")))
        return 0
    if t == "config":
        if args.chave:
            if "=" not in args.chave:
                ui.err(c, "use: osint config --chave virustotal=SUA_CHAVE")
                return 2
            k, v = args.chave.split("=", 1)
            if k not in API_KEYS_INFO:
                ui.err(c, f"chave desconhecida; opções: {', '.join(API_KEYS_INFO)}")
                return 2
            cfg.set_api_key(k, v)
            ui.ok(c, "Chave salva.")
            return 0
        menu_config()
        return 0
    if t in ("sobre", "etica"):
        sobre()
        return 0
    ui.err(c, f"comando desconhecido: {t}")
    return 2


class _PtFormatter(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, actions, groups, prefix="uso: ")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="osint", description=f"{APP_NAME} — kit de OSINT para Termux e Linux. "
                                "Sem argumentos abre o menu.", epilog="Exemplos: osint user fulano  |  "
                                "osint link https://site-suspeito.com  |  osint meta foto.jpg --limpar",
                                formatter_class=_PtFormatter, add_help=False)
    p.add_argument("-h", "--help", action="help", help="mostra esta ajuda")
    p._positionals.title = "comandos"
    p._optionals.title = "opções"
    p.add_argument("-v", "--version", action="version", version=f"{APP_NAME} {__version__}",
                   help="mostra a versão")
    p.add_argument("--sem-cor", action="store_true", help="desativa cores")
    sub = p.add_subparsers(dest="cmd", metavar="comando", parser_class=argparse.ArgumentParser)

    def add(name, help_, alvo=True, opcional=False, aliases=()):
        sp = sub.add_parser(name, help=help_, aliases=list(aliases))
        if alvo:
            sp.add_argument("alvo", nargs="?" if opcional else None, default=None)
        sp.add_argument("--json", action="store_true", help="saída em JSON (para scripts)")
        sp.add_argument("--salvar", action="store_true", help="salva relatório HTML/TXT/JSON")
        return sp
    sp = add("user", "busca um username em centenas de sites", aliases=("username", "u"))
    sp.add_argument("--rapido", action="store_true", help="só as principais plataformas")
    sp.add_argument("--nsfw", action="store_true", help="inclui sites adultos")
    sp.add_argument("--variacoes", action="store_true", help="testa variações do nome")
    add("email", "investiga um e-mail", aliases=("e",))
    add("tel", "investiga um telefone", aliases=("telefone",))
    add("ip", "investiga um IP ou domínio (vazio = seu IP)", opcional=True)
    sp = add("dominio", "investiga um domínio/site", aliases=("site",))
    sp.add_argument("--completo", action="store_true", help="inclui subdomínios, IP real e histórico")
    add("typo", "domínios falsos parecidos com uma marca")
    add("link", "analisa um link suspeito (phishing)", aliases=("url",))
    add("vazou", "vazamentos de um e-mail")
    add("senha", "verifica se uma senha já vazou (k-anonimato)", alvo=False)
    sp = add("wayback", "versões antigas e arquivos esquecidos de um site")
    sp.add_argument("--versoes", action="store_true", help="versões de uma página específica")
    sp.add_argument("--salvar-agora", action="store_true", help="arquiva a página agora no archive.org")
    sp = add("meta", "metadados de arquivo (foto, vídeo, PDF, Office...) ou link direto", aliases=("exif",))
    sp.add_argument("--limpar", action="store_true", help="cria cópia sem metadados (arquivo ou pasta)")
    sp.add_argument("--tudo", action="store_true", help="mostra todos os campos técnicos")
    sp = sub.add_parser("dorks", help="gera buscas avançadas (google dorks)")
    sp.add_argument("tipo", choices=["dominio", "pessoa", "usuario", "email", "arquivo"])
    sp.add_argument("alvo")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--salvar", action="store_true")
    for name, help_ in (("cnpj", "dados de empresa pelo CNPJ"), ("cep", "endereço pelo CEP"),
                        ("ddd", "cidades de um DDD"), ("banco", "banco pelo código"), ("cpf", "valida CPF (offline)"),
                        ("pix", "decodifica PIX copia e cola"), ("boleto", "decodifica linha digitável")):
        add(name, help_)
    sub.add_parser("doctor", help="diagnóstico de internet, dependências e bases", aliases=["diagnostico"])
    sub.add_parser("atualizar", help="atualiza o programa e as bases", aliases=["update"])
    sub.add_parser("calibrar", help="testa os sites da busca de username")
    sp = sub.add_parser("historico", help="mostra o histórico de buscas")
    sp.add_argument("--limpar", action="store_true")
    sp = sub.add_parser("config", help="configurações e chaves de API")
    sp.add_argument("--chave", help="nome=valor (ex.: virustotal=abc123)")
    sub.add_parser("sobre", help="versão, pastas e uso ético")
    return p


ALIASES = {"username": "user", "u": "user", "e": "email", "telefone": "tel", "site": "dominio", "url": "link",
           "exif": "meta", "diagnostico": "doctor", "update": "atualizar"}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.sem_cor or os.environ.get("NO_COLOR"):
        ui.console.no_color = True
    if not args.cmd:
        try:
            return run_menu()
        except KeyboardInterrupt:
            return 0
    args.cmd = ALIASES.get(args.cmd, args.cmd)
    for attr in ("json", "salvar", "rapido", "nsfw", "variacoes", "completo", "versoes", "salvar_agora", "limpar",
                 "tudo", "chave"):
        if not hasattr(args, attr):
            setattr(args, attr, None if attr == "chave" else False)
    paths.ensure_dirs()
    try:
        return cmd(args)
    except KeyboardInterrupt:
        ui.console.print()
        return 130
    except (RuntimeError, ValueError) as e:
        ui.err(ui.console, str(e))
        return 1
    except net.NetError as e:
        ui.err(ui.console, f"Erro de conexão: {e}")
        return 1
    except Exception as e:  # noqa: BLE001
        _crash(ui.console, e)
        return 1

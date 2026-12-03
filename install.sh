#!/usr/bin/env bash
# Instalador do Claude-Osint — Termux (Android, sem root) e Linux.
# Uso:  curl -fsSL https://raw.githubusercontent.com/Blairo02/Claude-Osint/main/install.sh | bash
# Opções (variáveis de ambiente): OSINT_DIR=pasta  OSINT_BRANCH=main  OSINT_SEM_BASES=1  OSINT_REPO=url-do-fork
#
# Tudo fica dentro de main() para que um download interrompido não execute só metade do script.

main() {
  set -euo pipefail
  local REPO="${OSINT_REPO:-https://github.com/Blairo02/Claude-Osint.git}"
  local BRANCH="${OSINT_BRANCH:-main}"
  local DIR="${OSINT_DIR:-$HOME/Claude-Osint}"
  local DATA="${OSINT_HOME:-$HOME/.claude-osint}"
  local VENV="$DIR/.venv"

  if [ -t 1 ]; then
    local G=$'\e[1;32m' R=$'\e[1;31m' Y=$'\e[1;33m' C=$'\e[1;36m' M=$'\e[1;35m' D=$'\e[2m' N=$'\e[0m'
  else
    local G="" R="" Y="" C="" M="" D="" N=""
  fi
  ok()   { printf '%s✓%s %s\n' "$G" "$N" "$*"; }
  info() { printf '%s›%s %s\n' "$C" "$N" "$*"; }
  warn() { printf '%s!%s %s\n' "$Y" "$N" "$*"; }
  die()  { printf '%s✗ %s%s\n' "$R" "$*" "$N" >&2; exit 1; }

  printf '\n%s  Claude-Osint — instalador%s\n' "$M" "$N"
  printf '%s  Use com ética: só dados públicos e alvos autorizados.%s\n\n' "$D" "$N"

  local TERMUX=0
  if [ -n "${PREFIX:-}" ] && [ -d "${PREFIX:-}" ] && echo "$PREFIX" | grep -q "com.termux"; then
    TERMUX=1
  elif command -v termux-info >/dev/null 2>&1; then
    TERMUX=1
  fi
  if [ "$(id -u)" = "0" ] && [ "$TERMUX" = "1" ]; then
    warn "Você está como root no Termux; não é necessário (nem recomendado)."
  fi

  # ---------------------------------------------------------------- dependências do sistema
  if [ "$TERMUX" = "1" ]; then
    info "Termux detectado. Instalando python e git (pode levar alguns minutos)..."
    export DEBIAN_FRONTEND=noninteractive
    pkg update -y -o Dpkg::Options::="--force-confnew" </dev/null >/dev/null 2>&1 || \
      warn "não consegui atualizar a lista de pacotes (tente 'termux-change-repo' se falhar)"
    pkg install -y -o Dpkg::Options::="--force-confnew" python git </dev/null >/dev/null 2>&1 || \
      pkg install -y python git </dev/null || die "falha ao instalar python/git. Rode: pkg update && pkg install python git"
  else
    local missing=""
    command -v python3 >/dev/null 2>&1 || missing="$missing python3"
    command -v git >/dev/null 2>&1 || missing="$missing git"
    if [ -n "$missing" ]; then
      if command -v apt-get >/dev/null 2>&1; then
        info "Instalando:$missing (pode pedir sua senha)"
        sudo apt-get update -y </dev/null && sudo apt-get install -y python3 python3-venv python3-pip git </dev/null || \
          die "instale manualmente:$missing"
      elif command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y python3 python3-pip git || die "instale manualmente:$missing"
      elif command -v pacman >/dev/null 2>&1; then
        sudo pacman -Sy --noconfirm python python-pip git || die "instale manualmente:$missing"
      elif command -v apk >/dev/null 2>&1; then
        sudo apk add python3 py3-pip git || die "instale manualmente:$missing"
      else
        die "instale manualmente:$missing e rode o instalador de novo"
      fi
    fi
  fi

  local PY
  PY="$(command -v python3 || command -v python || true)"
  [ -n "$PY" ] || die "python não encontrado"
  "$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || \
    die "é preciso Python 3.8 ou mais novo (você tem $("$PY" -V 2>&1))"
  ok "$("$PY" -V 2>&1) e git $(git --version | awk '{print $3}')"

  # ---------------------------------------------------------------- código
  if [ -d "$DIR/.git" ]; then
    info "Atualizando instalação existente em $DIR"
    git -C "$DIR" fetch -q --depth 1 origin "$BRANCH" && git -C "$DIR" reset -q --hard "origin/$BRANCH" || \
      die "falha ao atualizar o repositório em $DIR"
  else
    if [ -e "$DIR" ]; then
      local BAK
      BAK="$DIR.bak-$(date +%Y%m%d%H%M%S)"
      warn "$DIR já existe e não é uma instalação; movendo para $BAK"
      mv "$DIR" "$BAK"
    fi
    info "Baixando o Claude-Osint..."
    git clone -q --depth 1 -b "$BRANCH" "$REPO" "$DIR" || \
      die "falha ao baixar $REPO (o repositório está público? há internet?)"
  fi
  ok "código em $DIR"

  # ---------------------------------------------------------------- ambiente Python isolado
  mkdir -p "$DATA"
  if [ -d "$DATA/venv" ] && [ ! -d "$VENV" ]; then rm -rf "$DATA/venv"; fi
  local RUNPY=""
  if [ -x "$VENV/bin/python" ] && "$VENV/bin/python" -c 'import sys' >/dev/null 2>&1; then
    RUNPY="$VENV/bin/python"
  elif "$PY" -m venv "$VENV" >/dev/null 2>&1 && [ -x "$VENV/bin/python" ]; then
    RUNPY="$VENV/bin/python"
  else
    rm -rf "$VENV"
    warn "não consegui criar ambiente virtual (venv); instalando no Python do sistema"
    [ "$TERMUX" = "1" ] || warn "dica: sudo apt install python3-venv  e rode o instalador de novo"
    RUNPY="$PY"
  fi
  info "Instalando bibliotecas Python (requests, rich, phonenumbers, pypdf)..."
  local PIPLOG="$DATA/pip-install.log"
  if [ "$RUNPY" = "$VENV/bin/python" ]; then
    "$RUNPY" -m pip install -q --disable-pip-version-check -r "$DIR/requirements.txt" >"$PIPLOG" 2>&1 || {
      cat "$PIPLOG" >&2; die "falha no pip (veja acima). Verifique a internet e rode de novo."; }
  else
    local extra="--user"
    [ "$TERMUX" = "1" ] && extra=""
    # shellcheck disable=SC2086
    if ! "$RUNPY" -m pip install -q --disable-pip-version-check $extra -r "$DIR/requirements.txt" >"$PIPLOG" 2>&1; then
      if grep -qi "No module named pip" "$PIPLOG"; then
        die "pip não instalado. Rode: sudo apt install python3-pip python3-venv  (ou equivalente) e tente de novo"
      elif grep -qi "externally-managed" "$PIPLOG"; then
        # shellcheck disable=SC2086
        "$RUNPY" -m pip install -q --disable-pip-version-check $extra --break-system-packages \
          -r "$DIR/requirements.txt" >"$PIPLOG" 2>&1 || { cat "$PIPLOG" >&2; die "falha no pip"; }
      else
        cat "$PIPLOG" >&2
        die "falha no pip (veja acima)"
      fi
    fi
  fi
  "$RUNPY" -c 'import requests, rich, phonenumbers, pypdf' 2>/dev/null || die "bibliotecas não ficaram disponíveis"
  ok "bibliotecas instaladas"

  # ---------------------------------------------------------------- comando 'osint'
  local BIN
  if [ "$TERMUX" = "1" ]; then
    BIN="$PREFIX/bin"
  else
    BIN="$HOME/.local/bin"
  fi
  mkdir -p "$BIN"
  local SHELL_PATH="/bin/sh"
  [ "$TERMUX" = "1" ] && SHELL_PATH="$PREFIX/bin/sh"
  cat >"$BIN/osint" <<EOF
#!$SHELL_PATH
# Claude-Osint (gerado pelo instalador)
exec "$RUNPY" "$DIR/osint.py" "\$@"
EOF
  chmod 755 "$BIN/osint"
  ln -sf "$BIN/osint" "$BIN/claude-osint" 2>/dev/null || true
  ok "comando instalado: $BIN/osint"
  case ":$PATH:" in
    *":$BIN:"*) ;;
    *) warn "$BIN não está no PATH. Adicione ao ~/.bashrc:  export PATH=\"$BIN:\$PATH\"" ;;
  esac

  # ---------------------------------------------------------------- bases de dados
  if [ -z "${OSINT_SEM_BASES:-}" ]; then
    info "Baixando bases (sites para busca de username, listas)..."
    OSINT_HOME="$DATA" "$RUNPY" - "$DIR" <<'PYEOF' || warn "bases não baixadas agora; use 'osint atualizar' depois"
import sys
sys.path.insert(0, sys.argv[1])
from osintkit.core import bases
yes, no = ("\033[32m✓\033[0m", "\033[33m!\033[0m") if sys.stdout.isatty() else ("✓", "!")
for name, ok, msg in bases.update_all():
    print("  " + (yes if ok else no) + " " + name + ": " + msg)
PYEOF
  fi

  printf '\n%s Pronto!%s Para abrir digite: %sosint%s\n' "$G" "$N" "$C" "$N"
  printf '%s  Comandos diretos: osint user fulano | osint link URL | osint meta foto.jpg | osint --help%s\n' "$D" "$N"
  printf '%s  Atualizar: osint atualizar   Diagnóstico: osint doctor%s\n' "$D" "$N"
  if [ "$TERMUX" = "1" ] && [ ! -d "$HOME/storage/shared" ]; then
    printf '\n%s Recomendado:%s rode %stermux-setup-storage%s e permita o acesso, para salvar relatórios em\n' "$Y" "$N" "$C" "$N"
    printf '  Download/OSINT-Relatorios e analisar fotos e arquivos do celular.\n'
  fi
  printf '%s  Desinstalar: rm -rf "%s" "%s" "%s/osint" "%s/claude-osint"%s\n\n' "$D" "$DIR" "$DATA" "$BIN" "$BIN" "$N"
}

main "$@"
